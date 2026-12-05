package com.example.smartstudentid.apdu;

import com.example.smartstudentid.model.AttendanceCheckInResult;
import com.example.smartstudentid.model.AttendanceRecord;
import com.example.smartstudentid.model.AttendanceSessionRecord;
import com.example.smartstudentid.model.BookLoanRecord;
import com.example.smartstudentid.model.CourseAttendanceProgress;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.model.WalletTransactionRecord;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.reflect.TypeToken;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Type;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * Client responsible for transmitting APDU frames to the card on the PC Bridge Server's reader,
 * synchronizing relational records with the PC SQLite Database (`smartcard.db`),
 * auto-discovering the active bridge server endpoint (USB cable, emulator, or a search of the phone's Wi-Fi or hotspot),
 * and managing reusable byte buffers to prevent memory churn (OPT-05).
 */
public class ApduClient {

    private static ApduClient instance;

    // Bridge Server endpoints with a fixed address:
    // 1. USB cable with ADB reverse (127.0.0.1:8080)
    // 2. Android Studio Emulator loopback (10.0.2.2:8080)
    // On a Wi-Fi or hotspot the PC's address varies, so bridgeSearch looks for it.
    // Not final so that tests can keep away from a real bridge on this PC.
    static String[] candidateBaseUrls = new String[]{
            "http://127.0.0.1:8080",
            "http://10.0.2.2:8080"
    };
    static Supplier<String> bridgeSearch = new BridgeFinder()::find;

    private volatile String serverBaseUrl = "http://127.0.0.1:8080";
    private volatile String adminAuthToken = "";
    private volatile String activeSelectedAidHex = "";
    // The bridge whose card answered the last SELECT, or null when there is no card session.
    // Every other command goes only there, because PIN state and balance belong to that one card.
    private volatile String cardSession = null;
    private volatile String transientWalletPin = null;
    private volatile boolean autoWalletPinSyncBlocked = false;
    private final Gson gson = new Gson();

    // Reusable buffer for chunked avatar transfers to prevent memory churn (OPT-05)
    private final ByteArrayOutputStream reusableAvatarStream = new ByteArrayOutputStream(8192);

    private ApduClient() {
    }

    public static synchronized ApduClient getInstance() {
        if (instance == null) {
            instance = new ApduClient();
        }
        return instance;
    }

    public void setServerBaseUrl(String url) {
        if (url != null && !url.trim().isEmpty()) {
            this.serverBaseUrl = url.trim();
            endCardSession();
        }
    }

    public String getServerBaseUrl() {
        return serverBaseUrl;
    }

    public void setAdminAuthToken(String token) {
        this.adminAuthToken = token != null ? token.trim() : "";
    }

    public String getAdminAuthToken() {
        return adminAuthToken;
    }

    public void clearAdminAuthToken() {
        this.adminAuthToken = "";
    }

    /**
     * Builds and transmits a standard APDU command frame.
     */
    public CardResponse sendApdu(byte cla, byte ins, byte p1, byte p2, byte[] data) {
        int lc = (data != null) ? data.length : 0;
        byte[] frame = new byte[4 + (lc > 0 ? 1 + lc : 1)];
        frame[0] = cla;
        frame[1] = ins;
        frame[2] = p1;
        frame[3] = p2;
        if (lc > 0) {
            frame[4] = (byte) (lc & 0xFF);
            System.arraycopy(data, 0, frame, 5, lc);
        } else {
            frame[4] = 0x00;
        }
        return transmitRawFrame(frame);
    }

    public String getTransientWalletPin() {
        return transientWalletPin;
    }

    public void setTransientWalletPin(String walletPin) {
        this.transientWalletPin = walletPin;
        if (walletPin != null) {
            this.autoWalletPinSyncBlocked = false;
        }
    }

    public boolean isAutoWalletPinSyncBlocked() {
        return autoWalletPinSyncBlocked;
    }

    public void setAutoWalletPinSyncBlocked(boolean blocked) {
        this.autoWalletPinSyncBlocked = blocked;
    }

    public CardResponse selectCampusApplet() {
        return sendApdu(ApduCommands.CLA_ISO, ApduCommands.INS_SELECT,
                (byte) 0x04, (byte) 0x00, ApduCommands.APPLET_AID);
    }

    public CardResponse selectWalletApplet() {
        return sendApdu(ApduCommands.CLA_ISO, ApduCommands.INS_SELECT,
                (byte) 0x04, (byte) 0x00, ApduCommands.WALLET_APPLET_AID);
    }

    public synchronized void ensureCampusAppletSelected(String sessionPin) {
        if (!ApduCommands.APPLET_AID_HEX.equalsIgnoreCase(activeSelectedAidHex)) {
            selectCampusAppletWithPin(sessionPin);
        }
    }

    public synchronized void selectCampusAppletWithPin(String sessionPin) {
        if (selectCampusApplet().isSuccess() && sessionPin != null && !sessionPin.isEmpty()) {
            verifyPin(sessionPin);
        }
    }

    private CardResponse verifyPin(String pin) {
        return sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                (byte) 0x00, (byte) 0x00, pin.getBytes(StandardCharsets.UTF_8));
    }

    public synchronized CardResponse changeCampusPin(String oldPin, String newPin) {
        return changePin(selectCampusApplet(), oldPin, newPin);
    }

    public synchronized CardResponse changeWalletPin(String oldPin, String newPin) {
        return changePin(selectWalletApplet(), oldPin, newPin);
    }

    /**
     * The card changes a PIN only after a VERIFY, so the old PIN is checked first. A wrong one costs a single try and
     * its answer (63CX or 6983) is returned.
     */
    private CardResponse changePin(CardResponse selected, String oldPin, String newPin) {
        if (!selected.isSuccess()) {
            return selected;
        }
        CardResponse verified = verifyPin(oldPin);
        if (!verified.isSuccess()) {
            // The card is no longer unlocked: the next screen must select the applet and verify again.
            endCardSession();
            return verified;
        }
        byte[] oldBytes = oldPin.getBytes(StandardCharsets.UTF_8);
        byte[] newBytes = newPin.getBytes(StandardCharsets.UTF_8);
        byte[] payload = new byte[2 + oldBytes.length + newBytes.length];
        payload[0] = (byte) oldBytes.length;
        System.arraycopy(oldBytes, 0, payload, 1, oldBytes.length);
        payload[1 + oldBytes.length] = (byte) newBytes.length;
        System.arraycopy(newBytes, 0, payload, 2 + oldBytes.length, newBytes.length);
        return sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_CHANGE_PIN,
                (byte) 0x00, (byte) 0x00, payload);
    }

    /**
     * Opens the wallet without asking the student: with the wallet PIN typed earlier, else with the campus PIN, which
     * new cards share. The campus PIN is only a guess, so it is tried only while the wallet has all its tries left;
     * otherwise opening the app a few times would lock the wallet.
     *
     * @return the card's answer, or null when the student must type the wallet PIN
     */
    public synchronized CardResponse openWalletWithKnownPin(String campusPin) {
        boolean guess = transientWalletPin == null;
        String pin = guess ? campusPin : transientWalletPin;
        if (pin == null || pin.isEmpty() || (guess && autoWalletPinSyncBlocked)) {
            return null;
        }
        CardResponse selected = selectWalletApplet();
        if (!selected.isSuccess()) {
            return selected;
        }
        byte[] triesLeft = selected.getData();
        if (guess && (triesLeft.length == 0 || triesLeft[0] < ApduCommands.PIN_TRY_LIMIT)) {
            autoWalletPinSyncBlocked = true;
            return null;
        }
        CardResponse verified = verifyPin(pin);
        if (verified.isSuccess()) {
            setTransientWalletPin(pin);
        } else if (verified.connectionError() == null) {
            transientWalletPin = null;
            autoWalletPinSyncBlocked = true;
        }
        return verified;
    }

    /**
     * Transmits a raw APDU frame. A SELECT looks for a bridge (the current one, then the other known ones); later
     * commands go only to the card that answered it. Only a card answers: without one the result is
     * {@link ApduCommands#SW_NO_CARD} or {@link ApduCommands#SW_NO_READER}. A command is never sent twice: if its
     * answer is lost, the session ends and the result is {@link ApduCommands#SW_NO_RESPONSE}.
     */
    public synchronized CardResponse transmitRawFrame(byte[] frame) {
        long startNs = System.nanoTime();
        String cmdHex = ApduCommands.bytesToHex(frame);
        boolean isSelect = frame.length >= 5
                && frame[0] == ApduCommands.CLA_ISO && frame[1] == ApduCommands.INS_SELECT;

        if (isSelect) {
            endCardSession();
            CardResponse resp = discoverCard(cmdHex, frame, startNs);
            if (resp == null) {
                return withoutCard(ApduCommands.SW_NO_READER, cmdHex, startNs);
            }
            int lc = frame[4] & 0xFF;
            if (resp.isSuccess() && frame.length >= 5 + lc) {
                activeSelectedAidHex = ApduCommands.bytesToHexCompact(Arrays.copyOfRange(frame, 5, 5 + lc));
            }
            return resp;
        }

        if (cardSession == null) {
            CardResponse selected = selectCampusApplet();
            if (!selected.isSuccess()) {
                return selected;
            }
        }
        CardResponse resp = tryTransmitApdu(cardSession, cmdHex, frame, startNs);
        if (resp == null) {
            resp = withoutCard(ApduCommands.SW_NO_RESPONSE, cmdHex, startNs);
        }
        if (resp.getSw() == ApduCommands.SW_NO_RESPONSE || resp.getSw() == ApduCommands.SW_NO_CARD) {
            endCardSession();
        }
        return resp;
    }

    private void endCardSession() {
        cardSession = null;
        activeSelectedAidHex = "";
    }

    private static CardResponse withoutCard(int sw, String cmdHex, long startNs) {
        return new CardResponse(null, sw, (System.nanoTime() - startNs) / 1_000_000, cmdHex, "");
    }

    /** Returns null when no bridge was reached. A bridge with an empty reader ends the search too. */
    private CardResponse discoverCard(String cmdHex, byte[] frame, long startNs) {
        String bridge = serverBaseUrl;
        CardResponse resp = tryTransmitApdu(bridge, cmdHex, frame, startNs);
        for (int i = 0; resp == null && i < candidateBaseUrls.length; i++) {
            if (candidateBaseUrls[i].equalsIgnoreCase(serverBaseUrl)) continue;
            bridge = candidateBaseUrls[i];
            resp = tryTransmitApdu(bridge, cmdHex, frame, startNs);
        }
        if (resp == null && (bridge = searchLocalNetwork()) != null) {
            resp = tryTransmitApdu(bridge, cmdHex, frame, startNs);
        }
        if (resp != null) {
            serverBaseUrl = bridge;
            cardSession = resp.getSw() == ApduCommands.SW_NO_CARD ? null : bridge;
        }
        return resp;
    }

    /**
     * Looks for a bridge after the known ones failed. Returns null when the current one is running after all: it
     * refused the request or its answer was lost, and the same PC must not get the request again at another address.
     */
    private String searchLocalNetwork() {
        return BridgeFinder.isBridge(serverBaseUrl) ? null : bridgeSearch.get();
    }

    private static int apduReadTimeoutMs(byte[] frame) {
        if (frame[1] == ApduCommands.INS_SELECT) return 3500;
        boolean generatesKey = frame[1] == ApduCommands.INS_GET_PUBLIC_KEY && frame[2] == ApduCommands.P1_GEN_RSA_KEYPAIR;
        return generatesKey ? 30000 : 10000;
    }

    private CardResponse tryTransmitApdu(String baseUrl, String cmdHex, byte[] frame, long startNs) {
        try {
            URL url = new URL(baseUrl + "/api/apdu");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1800);
            conn.setReadTimeout(apduReadTimeoutMs(frame));
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setDoOutput(true);

            byte[] payload = ("{\"apdu\":\"" + cmdHex.replace(" ", "") + "\"}").getBytes(StandardCharsets.UTF_8);
            // Streaming mode stops HttpURLConnection from resending the body by itself.
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int status = conn.getResponseCode();
            if (status == HttpURLConnection.HTTP_CONFLICT) {
                return withoutCard(ApduCommands.SW_NO_CARD, cmdHex, startNs);
            }
            if (status == 200) {
                try (InputStream is = conn.getInputStream()) {
                    String respText = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
                    JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
                    byte[] dataBytes = ApduCommands.hexToBytes(obj.get("data").getAsString());
                    int sw = Integer.parseInt(obj.get("sw").getAsString(), 16);
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;
                    String rawRespHex = ApduCommands.bytesToHex(dataBytes)
                            + (dataBytes.length > 0 ? " " : "") + String.format("%04X", sw);
                    return new CardResponse(dataBytes, sw, elapsedMs, cmdHex, rawRespHex);
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /**
     * Uploads an avatar byte array across multiple APDU chunks (INS 0x22).
     *
     * @return the number of APDU packets sent, or -1 when the card rejects a chunk.
     */
    public int uploadAvatarInChunks(byte[] avatarBytes) {
        if (avatarBytes == null || avatarBytes.length == 0) {
            return 0;
        }
        int offset = 0;
        int packetCount = 0;
        while (offset < avatarBytes.length) {
            int len = Math.min(ApduCommands.MAX_AVATAR_CHUNK_SIZE, avatarBytes.length - offset);
            byte[] chunk = Arrays.copyOfRange(avatarBytes, offset, offset + len);
            byte p1 = (byte) ((offset >> 8) & 0xFF);
            byte p2 = (byte) (offset & 0xFF);
            CardResponse resp = sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_UPLOAD_AVATAR_CHUNK, p1, p2, chunk);
            if (!resp.isSuccess()) {
                return -1;
            }
            offset += len;
            packetCount++;
        }
        return packetCount;
    }

    /**
     * Downloads an avatar from the card in chunks (INS 0x23), optionally reusing the internal buffer (OPT-05).
     *
     * @return the stored bytes (empty when the card has no avatar), or null when the connection was lost.
     */
    public synchronized byte[] downloadAvatarInChunks(boolean reuseBuffer) {
        ByteArrayOutputStream out = reuseBuffer ? reusableAvatarStream : new ByteArrayOutputStream();
        if (reuseBuffer) {
            reusableAvatarStream.reset();
        }
        int offset = 0;
        while (offset < 8192) {
            byte p1 = (byte) ((offset >> 8) & 0xFF);
            byte p2 = (byte) (offset & 0xFF);
            CardResponse resp = sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_DOWNLOAD_AVATAR_CHUNK, p1, p2, new byte[]{(byte) 240});
            if (resp.connectionError() != null) {
                return null;
            }
            byte[] chunk = resp.getData();
            if (!resp.isSuccess() || chunk.length == 0) {
                break;
            }
            out.write(chunk, 0, chunk.length);
            offset += chunk.length;
            if (chunk.length < ApduCommands.MAX_AVATAR_CHUNK_SIZE) {
                break;
            }
        }
        return out.toByteArray();
    }

    /**
     * Mounts a student's virtual card on the PC Bridge Server's reader.
     */
    public void activateVirtualCard(String studentId, String pipeDelimitedInfo, String pin) {
        activateVirtualCardWithResult(studentId, pipeDelimitedInfo, pin);
    }

    public HttpJsonResult activateVirtualCardWithResult(String studentId, String pipeDelimitedInfo, String pin) {
        activeSelectedAidHex = "";
        transientWalletPin = null;
        autoWalletPinSyncBlocked = false;
        String json = String.format("{\"studentId\":\"%s\",\"studentInfo\":\"%s\",\"pin\":\"%s\"}",
                escapeJsonString(studentId), escapeJsonString(pipeDelimitedInfo), escapeJsonString(pin));
        return postJsonWithResult("/api/activate-card", json);
    }

    public HttpJsonResult activateVirtualCardForNewIssue(String studentId, String pipeDelimitedInfo, String pin) {
        activeSelectedAidHex = "";
        transientWalletPin = null;
        autoWalletPinSyncBlocked = false;
        String json = String.format("{\"studentId\":\"%s\",\"studentInfo\":\"%s\",\"pin\":\"%s\",\"prepareNewCard\":true}",
                escapeJsonString(studentId), escapeJsonString(pipeDelimitedInfo), escapeJsonString(pin));
        return postJsonWithResult("/api/activate-card", json);
    }

    public HttpJsonResult activateBlankCardForReissue(String studentId, String pipeDelimitedInfo, String pin) {
        activeSelectedAidHex = "";
        transientWalletPin = null;
        autoWalletPinSyncBlocked = false;
        String json = String.format("{\"studentId\":\"%s\",\"studentInfo\":\"%s\",\"pin\":\"%s\",\"freshBlankCard\":true}",
                escapeJsonString(studentId), escapeJsonString(pipeDelimitedInfo), escapeJsonString(pin));
        return postJsonWithResult("/api/activate-card", json);
    }

    // =========================================================================
    // RELATIONAL SQLITE SERVER SYNC API (`smartcard.db` on BridgeServer)
    // =========================================================================

    public void syncCardToServerDb(StudentCardRecord card) {
        if (card == null) return;
        postJsonSilently("/api/cards", gson.toJson(card));
    }

    public HttpJsonResult syncCardToServerDbWithResult(StudentCardRecord card) {
        return syncCardToServerDbWithResult(card, false);
    }

    public HttpJsonResult syncCardToServerDbWithResult(StudentCardRecord card, boolean createOnly) {
        return syncCardToServerDbWithResult(card, createOnly, card != null ? card.getWalletBalance() : 0);
    }

    public HttpJsonResult syncCardToServerDbWithResult(StudentCardRecord card, boolean createOnly, int initialBalance) {
        if (card == null) return new HttpJsonResult(400, "{\"message\":\"Dữ liệu thẻ không hợp lệ\"}");
        JsonObject payload = gson.toJsonTree(card).getAsJsonObject();
        if (createOnly) {
            payload.addProperty("createOnly", true);
            payload.addProperty("initialBalance", Math.max(0, initialBalance));
        }
        return postJsonWithResult("/api/cards", payload.toString());
    }

    /** @param walletPin the student's wallet PIN, needed only when their card is on the server's reader */
    public HttpJsonResult topUpCardOnServer(String studentId, int amount, String note, String walletPin) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId : "");
        obj.addProperty("amount", amount);
        obj.addProperty("note", note != null ? note : "");
        obj.addProperty("walletPin", walletPin != null ? walletPin : "");
        return postJsonWithResult("/api/cards/topup", obj.toString());
    }

    public HttpJsonResult revokeCardOnServer(String studentId, String reason) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId : "");
        obj.addProperty("reason", reason != null ? reason : "");
        return postJsonWithResult("/api/cards/revoke", obj.toString());
    }

    public HttpJsonResult reissueCardOnServer(String studentId, String campusModHex, String campusExpHex,
                                              String walletModHex, String walletExpHex) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId : "");
        obj.addProperty("publicKeyModulusHex", campusModHex != null ? campusModHex : "");
        obj.addProperty("publicKeyExponentHex", campusExpHex != null ? campusExpHex : "");
        obj.addProperty("walletPublicKeyModulusHex", walletModHex != null ? walletModHex : "");
        obj.addProperty("walletPublicKeyExponentHex", walletExpHex != null ? walletExpHex : "");
        return postJsonWithResult("/api/cards/reissue", obj.toString());
    }

    public HttpJsonResult syncPukLockStateOnServer(String studentId, boolean locked) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId : "");
        obj.addProperty("locked", locked);
        return postJsonWithResult("/api/cards/lock-state", obj.toString());
    }

    public List<StudentCardRecord> fetchCardsFromServerDb() {
        String resp = getJsonSilently("/api/cards");
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<StudentCardRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    public void syncUnblockCardOnServerDb(String studentId) {
        String json = String.format("{\"studentId\":\"%s\"}", escapeJsonString(studentId));
        postJsonSilently("/api/cards/unblock", json);
    }

    /**
     * Sends the admin PUK to lock (P1=01) or unblock/reset (P1=00) the active card (INS 0x12).
     */
    public CardResponse sendPukAdminAction(String puk, boolean lock) {
        return sendApdu(ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_UNBLOCK_CARD_PUK,
                lock ? ApduCommands.P1_PUK_LOCK : ApduCommands.P1_PUK_UNBLOCK,
                (byte) 0x00,
                puk != null ? puk.getBytes(StandardCharsets.UTF_8) : new byte[0]);
    }

    /**
     * Opens a transient PUK-authorized admin session (INS 0x12 P1=0x02) on SmartCampusApplet
     * without knowing or resetting the student's PIN.
     */
    public CardResponse openPukAdminSession(String puk) {
        return sendApdu(ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_UNBLOCK_CARD_PUK,
                ApduCommands.P1_PUK_ADMIN_SESSION,
                (byte) 0x00,
                puk != null ? puk.getBytes(StandardCharsets.UTF_8) : new byte[0]);
    }

    /**
     * Unlocks only BankWalletApplet using the Admin PUK without resetting SmartCampusApplet PIN.
     */
    public CardResponse unlockWalletOnlyWithPuk(String puk) {
        CardResponse selWallet = selectWalletApplet();
        if (!selWallet.isSuccess()) {
            return selWallet;
        }
        CardResponse walletResp = sendPukAdminAction(puk, false);
        selectCampusApplet();
        return walletResp;
    }

    public HttpJsonResult fetchCardPinStatus(String studentId) {
        String enc = "";
        try {
            enc = studentId != null ? URLEncoder.encode(studentId.trim(), "UTF-8") : "";
        } catch (Exception ignored) {
        }
        return getJsonWithResult("/api/cards/pin-status?studentId=" + enc);
    }

    public HttpJsonResult notifyPinChangedOnServer(String studentId) {
        String sid = studentId != null ? studentId.trim() : "";
        long tsSec = System.currentTimeMillis() / 1000L;
        String canonical = "PIN_CHANGED|" + sid + "|" + tsSec;
        CardResponse sigResp = sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_SIGN_CHALLENGE,
                (byte) 0x00,
                (byte) 0x00,
                canonical.getBytes(StandardCharsets.UTF_8)
        );
        String sigHex = (sigResp != null && sigResp.isSuccess() && sigResp.getData() != null)
                ? ApduCommands.bytesToHexCompact(sigResp.getData())
                : "";
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", sid);
        obj.addProperty("timestampSeconds", tsSec);
        obj.addProperty("rsaSignatureHex", sigHex);
        return postJsonWithResult("/api/cards/pin-changed", obj.toString());
    }

    /**
     * Flow 2: Requests a single-use 16-byte random authentication challenge from BridgeServer (Auth Server + ID DB).
     */
    public HttpJsonResult requestServerAuthChallenge(String studentId) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId.trim() : "");
        return postJsonWithResult("/api/auth/challenge", obj.toString());
    }

    /**
     * Flow 2: Submits the card chip's RSA-1024 signature to BridgeServer for verification against ID Database K_pub.
     */
    public HttpJsonResult verifyServerAuthChallenge(String challengeId, String studentId, String signatureHex) {
        JsonObject obj = new JsonObject();
        obj.addProperty("challengeId", challengeId != null ? challengeId.trim() : "");
        obj.addProperty("studentId", studentId != null ? studentId.trim() : "");
        obj.addProperty("signatureHex", signatureHex != null ? signatureHex.trim() : "");
        return postJsonWithResult("/api/auth/verify-challenge", obj.toString());
    }

    /**
     * Flow 3: Encrypts plaintext using the card's stored RSA-1024 Public Key (K_pub) on BridgeServer.
     */
    public HttpJsonResult encryptPlaintextWithServerPublicKey(String studentId, String plaintext) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId.trim() : "");
        obj.addProperty("plaintext", plaintext != null ? plaintext : "");
        return postJsonWithResult("/api/crypto/rsa-encrypt", obj.toString());
    }

    /**
     * Flow 3: Sends a 128-byte RSA-1024 PKCS#1 ciphertext to the card for decryption by K_priv (INS 0x15).
     */
    public CardResponse decryptWithCardRsaPrivateKey(byte[] ciphertext128) {
        return sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_RSA_DECRYPT,
                (byte) 0x00,
                (byte) 0x00,
                ciphertext128 != null ? ciphertext128 : new byte[0]
        );
    }

    public void syncUnblockAllCardsOnServerDb() {
        syncUnblockCardOnServerDb("");
    }

    public void syncAttendanceToServerDb(AttendanceRecord record) {
        if (record == null) return;
        postJsonSilently("/api/attendance", gson.toJson(record));
    }

    public List<AttendanceRecord> fetchAttendanceFromServerDb() {
        return fetchAttendanceByStudentFromServerDb(null);
    }

    public List<AttendanceRecord> fetchAttendanceByStudentFromServerDb(String studentId) {
        String path = (studentId != null && !studentId.trim().isEmpty())
                ? "/api/attendance?studentId=" + studentId.trim()
                : "/api/attendance";
        String resp = getJsonSilently(path);
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<AttendanceRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    public static class ActiveSessionsPayload {
        public boolean serverReachable;
        public long serverNowSec;
        public final List<String> enrolledCourseCodes = new ArrayList<>();
        public final List<String> enrolledCourseLabels = new ArrayList<>();
        public final List<CourseAttendanceProgress> enrolledCourseProgress = new ArrayList<>();
        public final List<AttendanceSessionRecord> activeSessions = new ArrayList<>();
    }

    public ActiveSessionsPayload fetchActiveAttendanceSessions(String studentId) {
        ActiveSessionsPayload payload = new ActiveSessionsPayload();
        String sid = (studentId != null && !studentId.trim().isEmpty()) ? studentId.trim() : "";
        String encodedSid;
        try {
            encodedSid = URLEncoder.encode(sid, "UTF-8");
        } catch (Exception e) {
            encodedSid = sid;
        }
        String resp = getJsonSilently("/api/attendance/active-sessions?studentId=" + encodedSid);
        if (resp == null || resp.isEmpty()) {
            payload.serverReachable = false;
            return payload;
        }
        try {
            JsonObject root = JsonParser.parseString(resp).getAsJsonObject();
            payload.serverReachable = true;
            if (root.has("serverNowSec") && !root.get("serverNowSec").isJsonNull()) {
                payload.serverNowSec = root.get("serverNowSec").getAsLong();
            }
            if (root.has("enrolledCourses") && root.get("enrolledCourses").isJsonArray()) {
                Type courseListType = new TypeToken<ArrayList<CourseAttendanceProgress>>() {}.getType();
                List<CourseAttendanceProgress> courseList = gson.fromJson(root.get("enrolledCourses"), courseListType);
                if (courseList != null) {
                    payload.enrolledCourseProgress.addAll(courseList);
                    for (CourseAttendanceProgress c : courseList) {
                        String code = c.getCourseCode() != null ? c.getCourseCode() : "";
                        String name = c.getCourseName() != null ? c.getCourseName() : "";
                        if (!code.isEmpty()) {
                            payload.enrolledCourseCodes.add(code);
                            payload.enrolledCourseLabels.add(name.isEmpty() ? code : (code + " - " + name));
                        }
                    }
                }
            }
            if (root.has("activeSessions") && root.get("activeSessions").isJsonArray()) {
                Type type = new TypeToken<ArrayList<AttendanceSessionRecord>>() {}.getType();
                List<AttendanceSessionRecord> sessions = gson.fromJson(root.get("activeSessions"), type);
                if (sessions != null) {
                    payload.activeSessions.addAll(sessions);
                }
            }
        } catch (Exception e) {
            payload.serverReachable = false;
        }
        return payload;
    }

    public AttendanceCheckInResult precheckAttendance(String studentId, int sessionId, String method,
                                                      String qrPayload, String otpCode) {
        JsonObject body = new JsonObject();
        body.addProperty("studentId", studentId != null ? studentId : "");
        body.addProperty("sessionId", sessionId);
        body.addProperty("method", method != null ? method : "");
        body.addProperty("qrPayload", qrPayload != null ? qrPayload : "");
        body.addProperty("otpCode", otpCode != null ? otpCode : "");
        return postAttendanceCheckInJson("/api/attendance/precheck", body.toString());
    }

    public AttendanceCheckInResult submitVerifiedAttendanceCheckIn(
            String studentId, int sessionId, String method, String qrPayload, String otpCode,
            long timeSlot, long timestampSeconds, String fullRsaSignatureHex) {
        JsonObject body = new JsonObject();
        body.addProperty("studentId", studentId != null ? studentId : "");
        body.addProperty("sessionId", sessionId);
        body.addProperty("method", method != null ? method : "");
        body.addProperty("qrPayload", qrPayload != null ? qrPayload : "");
        body.addProperty("otpCode", otpCode != null ? otpCode : "");
        body.addProperty("timeSlot", timeSlot);
        body.addProperty("timestampSeconds", timestampSeconds);
        body.addProperty("rsaSignatureHex", fullRsaSignatureHex != null ? fullRsaSignatureHex : "");
        return postAttendanceCheckInJson("/api/attendance/checkin", body.toString());
    }

    private AttendanceCheckInResult postAttendanceCheckInJson(String path, String jsonBody) {
        AttendanceCheckInResult res = tryPostAttendanceCheckIn(serverBaseUrl + path, jsonBody);
        if (res != null) return res;

        for (String candidate : candidateBaseUrls) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryPostAttendanceCheckIn(candidate + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }
        String found = searchLocalNetwork();
        if (found != null) {
            res = tryPostAttendanceCheckIn(found + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = found;
                return res;
            }
        }
        return AttendanceCheckInResult.error("OFFLINE",
                "Không kết nối được máy chủ điểm danh. Vui lòng kết nối mạng của phòng học rồi thử lại.");
    }

    private AttendanceCheckInResult tryPostAttendanceCheckIn(String fullUrl, String jsonBody) {
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(4000);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setDoOutput(true);
            byte[] payload = jsonBody.getBytes(StandardCharsets.UTF_8);
            // Streaming mode stops HttpURLConnection from resending the body by itself.
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int responseCode = conn.getResponseCode();
            InputStream is = (responseCode >= 200 && responseCode < 300)
                    ? conn.getInputStream()
                    : conn.getErrorStream();
            if (is == null) {
                return AttendanceCheckInResult.error("HTTP_" + responseCode,
                        "Máy chủ gặp lỗi. Vui lòng thử lại.");
            }
            String respStr = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
            AttendanceCheckInResult parsed = gson.fromJson(respStr, AttendanceCheckInResult.class);
            if (parsed == null) {
                return AttendanceCheckInResult.error("PARSE_ERROR",
                        "Máy chủ phản hồi không hợp lệ. Vui lòng thử lại.");
            }
            return parsed;
        } catch (Exception e) {
            return null;
        }
    }

    public void syncBookLoanToServerDb(BookLoanRecord book) {
        if (book == null) return;
        postJsonSilently("/api/books", gson.toJson(book));
    }

    public List<BookLoanRecord> fetchBooksFromServerDb() {
        String resp = getJsonSilently("/api/books");
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<BookLoanRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    public void syncWalletTransactionToServerDb(WalletTransactionRecord tx) {
        if (tx == null) return;
        postJsonSilently("/api/wallet", gson.toJson(tx));
    }

    public List<WalletTransactionRecord> fetchWalletTransactionsByStudent(String studentId) {
        String path = (studentId != null && !studentId.trim().isEmpty())
                ? "/api/wallet?studentId=" + studentId.trim()
                : "/api/wallet";
        String resp = getJsonSilently(path);
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<WalletTransactionRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    // =========================================================================
    // ADMIN AUTHENTICATION API (`admin_accounts` table in `smartcard.db`)
    // =========================================================================

    public static class AdminAuthResult {
        public boolean success;
        public String message;
        public String token;
        public String username;
        public String fullName;
        public String role;
        public String lastLogin;

        public AdminAuthResult(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }

    /**
     * Authenticates an administrator directly against the relational database on BridgeServer.
     * The server compares salted SHA-256 hashes stored in `admin_accounts`.
     */
    public AdminAuthResult authenticateAdmin(String username, String password) {
        String jsonBody = String.format("{\"username\":\"%s\",\"password\":\"%s\"}",
                escapeJsonString(username), escapeJsonString(password));

        AdminAuthResult res = tryPostAdminAuth(serverBaseUrl + "/api/auth/admin-login", jsonBody);
        if (res != null) return res;

        for (String candidate : candidateBaseUrls) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryPostAdminAuth(candidate + "/api/auth/admin-login", jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }

        String found = searchLocalNetwork();
        if (found != null) {
            res = tryPostAdminAuth(found + "/api/auth/admin-login", jsonBody);
            if (res != null) {
                this.serverBaseUrl = found;
                return res;
            }
        }
        return new AdminAuthResult(false, "Không kết nối được máy chủ. Vui lòng kiểm tra mạng rồi thử lại.");
    }

    private AdminAuthResult tryPostAdminAuth(String fullUrl, String jsonBody) {
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(4000);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setDoOutput(true);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
            }

            int responseCode = conn.getResponseCode();
            InputStream is = (responseCode >= 200 && responseCode < 300)
                    ? conn.getInputStream()
                    : conn.getErrorStream();

            if (is == null) return null;
            String respStr = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);

            JsonObject root = JsonParser.parseString(respStr).getAsJsonObject();
            String status = root.has("status") ? root.get("status").getAsString() : "";
            String message = root.has("message") ? root.get("message").getAsString() : "";

            if (responseCode == 200 && "success".equalsIgnoreCase(status)) {
                AdminAuthResult ok = new AdminAuthResult(true, message);
                if (root.has("token")) ok.token = root.get("token").getAsString();
                if (root.has("admin") && root.get("admin").isJsonObject()) {
                    JsonObject adm = root.getAsJsonObject("admin");
                    if (adm.has("username")) ok.username = adm.get("username").getAsString();
                    if (adm.has("fullName")) ok.fullName = adm.get("fullName").getAsString();
                    if (adm.has("role")) ok.role = adm.get("role").getAsString();
                    if (adm.has("lastLogin")) ok.lastLogin = adm.get("lastLogin").getAsString();
                }
                return ok;
            } else {
                return new AdminAuthResult(false, !message.isEmpty() ? message : "Tài khoản hoặc mật khẩu không đúng");
            }
        } catch (Exception e) {
            return null; // Network unreachable on this candidate URL, try next candidate
        }
    }

    public void logoutAdmin() {
        String token = this.adminAuthToken;
        if (token != null && !token.isEmpty()) {
            postJsonWithResult("/api/auth/admin-logout", "{}");
        }
        this.adminAuthToken = "";
    }

    public HttpJsonResult fetchAdminAccounts() {
        return getJsonWithResult("/api/admin/accounts");
    }

    public HttpJsonResult createAdminAccount(String username, String password, String fullName, String role) {
        JsonObject obj = new JsonObject();
        obj.addProperty("username", username != null ? username : "");
        obj.addProperty("password", password != null ? password : "");
        obj.addProperty("fullName", fullName != null ? fullName : "");
        obj.addProperty("role", role != null ? role : "");
        return postJsonWithResult("/api/admin/accounts", obj.toString());
    }

    public HttpJsonResult changeAdminPassword(String oldPassword, String newPassword) {
        JsonObject obj = new JsonObject();
        obj.addProperty("oldPassword", oldPassword != null ? oldPassword : "");
        obj.addProperty("newPassword", newPassword != null ? newPassword : "");
        return postJsonWithResult("/api/admin/change-password", obj.toString());
    }

    public HttpJsonResult fetchAuditLogs(String studentId, int limit) {
        StringBuilder path = new StringBuilder("/api/audit-logs?limit=").append(limit > 0 ? limit : 50);
        if (studentId != null && !studentId.trim().isEmpty()) {
            try {
                path.append("&studentId=").append(URLEncoder.encode(studentId.trim(), "UTF-8"));
            } catch (Exception ignored) {
            }
        }
        return getJsonWithResult(path.toString());
    }

    public HttpJsonResult fetchCardsWithResult() {
        return getJsonWithResult("/api/cards");
    }

    public HttpJsonResult fetchCardDetail(String studentId) {
        String encoded = "";
        try {
            encoded = studentId != null ? URLEncoder.encode(studentId.trim(), "UTF-8") : "";
        } catch (Exception ignored) {
        }
        return getJsonWithResult("/api/cards/detail?studentId=" + encoded);
    }

    public HttpJsonResult verifyIdentityQrOnServer(String qrPayload) {
        JsonObject obj = new JsonObject();
        obj.addProperty("qrPayload", qrPayload != null ? qrPayload : "");
        return postJsonWithResult("/api/identity/verify-qr", obj.toString());
    }

    public String fetchActiveReaderStudentId() {
        String resp = getJsonSilently("/api/status");
        if (resp != null && !resp.isEmpty()) {
            try {
                JsonObject obj = JsonParser.parseString(resp).getAsJsonObject();
                if (obj.has("activeStudentId") && !obj.get("activeStudentId").isJsonNull()) {
                    return obj.get("activeStudentId").getAsString();
                }
            } catch (Exception ignored) {
            }
        }
        return "";
    }

    public List<StudentCardRecord> parseCardsList(String jsonBody) {
        if (jsonBody == null || jsonBody.trim().isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<StudentCardRecord>>() {}.getType();
            return gson.fromJson(jsonBody, type);
        } catch (Exception e) {
            return null;
        }
    }

    public static class HttpJsonResult {
        public final int statusCode;
        public final String body;

        public HttpJsonResult(int statusCode, String body) {
            this.statusCode = statusCode;
            this.body = body != null ? body : "";
        }

        public boolean isOk() {
            return statusCode >= 200 && statusCode < 300;
        }

        public boolean isUnauthorized() {
            return statusCode == 401;
        }

        public boolean isForbidden() {
            return statusCode == 403;
        }

        public boolean isNetworkError() {
            return statusCode <= 0;
        }

        public String extractMessage(String fallback) {
            try {
                if (!body.isEmpty()) {
                    JsonObject obj = JsonParser.parseString(body).getAsJsonObject();
                    if (obj.has("message") && !obj.get("message").isJsonNull()) {
                        String msg = obj.get("message").getAsString();
                        if (!msg.isEmpty()) return msg;
                    }
                }
            } catch (Exception ignored) {
            }
            return fallback;
        }
    }

    public HttpJsonResult getJsonWithResult(String path) {
        return executeHttpWithResult("GET", path, null);
    }

    public HttpJsonResult postJsonWithResult(String path, String jsonBody) {
        return executeHttpWithResult("POST", path, jsonBody != null ? jsonBody : "{}");
    }

    public HttpJsonResult deleteJsonWithResult(String path) {
        return executeHttpWithResult("DELETE", path, null);
    }

    private static final String NO_SERVER_JSON = "{\"message\":\"Không kết nối được máy chủ. "
            + "Hãy kiểm tra máy chủ trên PC rồi thử lại.\"}";
    private static final String NO_REPLY_JSON = "{\"message\":\"Máy chủ không trả lời nên chưa biết kết quả. "
            + "Hãy kiểm tra lại trước khi thao tác lần nữa.\"}";

    private HttpJsonResult executeHttpWithResult(String method, String path, String jsonBody) {
        HttpJsonResult res = tryHttpWithResult(method, serverBaseUrl + path, jsonBody);
        if (res != null) return res;

        for (String candidate : candidateBaseUrls) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryHttpWithResult(method, candidate + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }
        String found = searchLocalNetwork();
        if (found != null) {
            res = tryHttpWithResult(method, found + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = found;
                return res;
            }
        }
        return new HttpJsonResult(0, NO_SERVER_JSON);
    }

    /**
     * Returns null when the next server may be tried: the server was not reached, or a GET failed.
     * Once a change was sent it is not sent again, because the server may have applied it.
     */
    private HttpJsonResult tryHttpWithResult(String method, String fullUrl, String jsonBody) {
        boolean changeSent = false;
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(2200);
            conn.setReadTimeout("GET".equals(method) ? 4000 : 15000);
            String token = this.adminAuthToken;
            if (token != null && !token.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (jsonBody != null && ("POST".equals(method) || "PUT".equals(method))) {
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setDoOutput(true);
                byte[] payload = jsonBody.getBytes(StandardCharsets.UTF_8);
                conn.setFixedLengthStreamingMode(payload.length);
                conn.connect();
                changeSent = true;
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(payload);
                }
            } else if (!"GET".equals(method)) {
                conn.connect();
                changeSent = true;
            }
            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
            String respBody = "";
            if (is != null) {
                try (InputStream stream = is) {
                    respBody = new String(StreamUtils.readFully(stream), StandardCharsets.UTF_8);
                }
            }
            return new HttpJsonResult(code, respBody);
        } catch (Exception ignored) {
            return changeSent ? new HttpJsonResult(0, NO_REPLY_JSON) : null;
        }
    }

    private String escapeJsonString(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    private void postJsonSilently(String path, String jsonBody) {
        postJsonWithResult(path, jsonBody);
    }

    private String getJsonSilently(String path) {
        String res = tryGet(serverBaseUrl + path);
        if (res != null) return res;

        for (String candidate : candidateBaseUrls) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryGet(candidate + path);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }
        String found = searchLocalNetwork();
        if (found != null) {
            res = tryGet(found + path);
            if (res != null) {
                this.serverBaseUrl = found;
                return res;
            }
        }
        return null;
    }

    private String tryGet(String fullUrl) {
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3500);
            String token = this.adminAuthToken;
            if (token != null && !token.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (conn.getResponseCode() == 200) {
                try (InputStream is = conn.getInputStream()) {
                    return new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private volatile String readerStudentInfo = "";
    private volatile String readerProblem = null;

    /** The profile line of the card on the reader at the last poll, or "" when no identified card was there. */
    public String getReaderStudentInfo() {
        return readerStudentInfo;
    }

    /** Why the last poll found no student's card on the reader, or null when it found one. */
    public String getReaderProblem() {
        return readerProblem;
    }

    /**
     * Returns the BridgeServer API version (2+ supports admin PUK lock), 1 for an outdated
     * server that predates the lock endpoint, or -1 when no server is reachable.
     */
    public int fetchBridgeApiVersion() {
        String respText = getJsonSilently("/api/status");
        if (respText == null || respText.isEmpty()) return -1;
        try {
            JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
            return obj.has("apiVersion") ? obj.get("apiVersion").getAsInt() : 1;
        } catch (Exception e) {
            return -1;
        }
    }

    private long lastSeenTapEventId = -1L;

    /**
     * Polls the PC Bridge Server (/api/status) to check if a new .scr card file was just loaded on PC/JCIDE.
     * Returns true when a new card load event is detected.
     */
    public boolean pollBridgeCardTapEvent() {
        String respText = getJsonSilently("/api/status");
        if (respText == null || respText.isEmpty()) {
            readerStudentInfo = "";
            readerProblem = CardResponse.NO_READER_MESSAGE;
            return false;
        }
        try {
            JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
            long remoteTapId = obj.has("tapEventId") ? obj.get("tapEventId").getAsLong() : 0L;
            String studentInfo = obj.has("activeStudentInfo") ? obj.get("activeStudentInfo").getAsString() : "";
            boolean cardPresent = !obj.has("cardPresent") || obj.get("cardPresent").getAsBoolean();
            boolean identified = cardPresent && studentInfo.contains("|");
            readerStudentInfo = identified ? studentInfo : "";
            readerProblem = identified ? null : cardPresent
                    ? "Thẻ trên đầu đọc chưa được cấp cho sinh viên nào." : CardResponse.NO_CARD_MESSAGE;

            if (lastSeenTapEventId == -1L) {
                lastSeenTapEventId = remoteTapId;
                return false;
            }
            if (remoteTapId > 0L && remoteTapId != lastSeenTapEventId) {
                lastSeenTapEventId = remoteTapId;
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }
}
