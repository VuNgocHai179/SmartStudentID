package com.example.smartstudentid.apdu;

import com.example.smartstudentid.model.AttendanceCheckInResult;
import com.example.smartstudentid.model.AttendanceRecord;
import com.example.smartstudentid.model.AttendanceSessionRecord;
import com.example.smartstudentid.model.BookLoanRecord;
import com.example.smartstudentid.model.LibraryRequestRecord;
import com.example.smartstudentid.model.LibraryTitleRecord;
import com.example.smartstudentid.model.CourseAttendanceProgress;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.model.WalletTransactionRecord;
import com.example.smartstudentid.wallet.WalletServerState;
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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/**
 * Client responsible for transmitting APDU frames to the card on the PC Bridge Server's reader,
 * synchronizing relational records with the PC SQLite Database (`smartcard.db`),
 * auto-discovering the active bridge server endpoint (USB cable, emulator, a search of the phone's Wi-Fi or hotspot, or the PC's VPN address),
 * and managing reusable byte buffers to prevent memory churn (OPT-05).
 */
public class ApduClient {

    private static ApduClient instance;

    // Bridge Server endpoints with a fixed address:
    // 1. USB cable with ADB reverse (127.0.0.1:8443)
    // 2. Android Studio Emulator loopback (10.0.2.2:8443)
    // On a Wi-Fi or hotspot the PC's address varies, so bridgeSearch looks for it, and tries its VPN address too.
    // Not final so that tests can keep away from a real bridge on this PC.
    static String[] candidateBaseUrls = new String[]{
            "https://127.0.0.1:8443",
            "https://10.0.2.2:8443"
    };
    static Supplier<String> bridgeSearch = new BridgeFinder()::find;
    static Supplier<String> localBridgeSearch = new BridgeFinder()::findLocal;

    private volatile String serverBaseUrl = "https://127.0.0.1:8443";
    private volatile String activeSelectedAidHex = "";
    // The bridge whose card answered the last SELECT, or null when there is no card session.
    // Every other command goes only there, because PIN state and balance belong to that one card.
    private volatile String cardSession = null;
    // Code the bridge gives the phone whose campus PIN the card accepted; the card signs a login challenge only with it
    private volatile String pinSession = null;
    // Kept as chars so a logout or a new card can overwrite them; callers still get a String copy
    private volatile char[] transientWalletPin = null;
    // Session the bridge gives a card that passed its RSA challenge; student records are only read with it
    private volatile String studentToken = null;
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
        char[] pin = transientWalletPin;
        return pin != null ? new String(pin) : null;
    }

    public void setTransientWalletPin(String walletPin) {
        clearTransientWalletPin();
        this.transientWalletPin = walletPin != null ? walletPin.toCharArray() : null;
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
        byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
        try {
            return sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, pinBytes);
        } finally {
            Arrays.fill(pinBytes, (byte) 0);
        }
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
        try {
            payload[0] = (byte) oldBytes.length;
            System.arraycopy(oldBytes, 0, payload, 1, oldBytes.length);
            payload[1 + oldBytes.length] = (byte) newBytes.length;
            System.arraycopy(newBytes, 0, payload, 2 + oldBytes.length, newBytes.length);
            return sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_CHANGE_PIN,
                    (byte) 0x00, (byte) 0x00, payload);
        } finally {
            Arrays.fill(oldBytes, (byte) 0);
            Arrays.fill(newBytes, (byte) 0);
            Arrays.fill(payload, (byte) 0);
        }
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
        String pin = guess ? campusPin : getTransientWalletPin();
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
            clearTransientWalletPin();
            autoWalletPinSyncBlocked = true;
        }
        return verified;
    }

    private static final byte[] HEX_ASCII = "0123456789ABCDEF".getBytes(StandardCharsets.US_ASCII);

    public static boolean carriesSecret(byte[] frame) {
        if (frame == null || frame.length <= 5 || (frame[0] & 0xFF) != 0x80) {
            return false;
        }
        int ins = frame[1] & 0xFF;
        if (ins == 0x10 || ins == 0x11 || ins == 0x12) {
            return true;
        }
        return ins == 0x16 && (frame[2] & 0xFF) == 0x00;
    }

    public static String safeCommandHex(byte[] frame) {
        if (frame == null) {
            return "";
        }
        if (!carriesSecret(frame)) {
            return ApduCommands.bytesToHex(frame);
        }
        StringBuilder sb = new StringBuilder(frame.length * 3);
        for (int i = 0; i < frame.length; i++) {
            if (i > 0) sb.append(' ');
            if (i < 5) {
                sb.append(String.format("%02X", frame[i] & 0xFF));
            } else {
                sb.append("**");
            }
        }
        return sb.toString();
    }

    private static byte[] buildApduJsonPayload(byte[] frame) {
        byte[] prefix = "{\"apdu\":\"".getBytes(StandardCharsets.US_ASCII);
        byte[] suffix = "\"}".getBytes(StandardCharsets.US_ASCII);
        byte[] payload = new byte[prefix.length + frame.length * 2 + suffix.length];
        System.arraycopy(prefix, 0, payload, 0, prefix.length);
        int pos = prefix.length;
        for (byte b : frame) {
            int v = b & 0xFF;
            payload[pos++] = HEX_ASCII[v >>> 4];
            payload[pos++] = HEX_ASCII[v & 0x0F];
        }
        System.arraycopy(suffix, 0, payload, pos, suffix.length);
        return payload;
    }

    /**
     * Transmits a raw APDU frame. A SELECT looks for a bridge (the current one, then the other known ones); later
     * commands go only to the card that answered it. Only a card answers: without one the result is
     * {@link ApduCommands#SW_NO_CARD} or {@link ApduCommands#SW_NO_READER}. A command is never sent twice: if its
     * answer is lost, the session ends and the result is {@link ApduCommands#SW_NO_RESPONSE}.
     */
    public synchronized CardResponse transmitRawFrame(byte[] frame) {
        long startNs = System.nanoTime();
        boolean secret = carriesSecret(frame);
        String safeCmdHex = safeCommandHex(frame);
        try {
            boolean isSelect = frame.length >= 5
                    && frame[0] == ApduCommands.CLA_ISO && frame[1] == ApduCommands.INS_SELECT;

            if (isSelect) {
                endCardSession();
                CardResponse resp = discoverCard(safeCmdHex, frame, startNs);
                if (resp == null) {
                    return withoutCard(ApduCommands.SW_NO_READER, safeCmdHex, startNs);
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
            CardResponse resp = tryTransmitApdu(cardSession, safeCmdHex, frame, startNs);
            if (resp == null) {
                resp = withoutCard(ApduCommands.SW_NO_RESPONSE, safeCmdHex, startNs);
            }
            if (resp.getSw() == ApduCommands.SW_NO_RESPONSE || resp.getSw() == ApduCommands.SW_NO_CARD) {
                endCardSession();
            }
            return resp;
        } finally {
            if (secret && frame != null) {
                Arrays.fill(frame, (byte) 0);
            }
        }
    }

    private synchronized void endCardSession() {
        cardSession = null;
        activeSelectedAidHex = "";
        pinSession = null;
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

    private CardResponse tryTransmitApdu(String baseUrl, String safeCmdHex, byte[] frame, long startNs) {
        byte[] payload = buildApduJsonPayload(frame);
        try {
            HttpURLConnection conn = BridgeTrust.open(baseUrl + "/api/apdu");
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1800);
            conn.setReadTimeout(apduReadTimeoutMs(frame));
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            authorize(conn);
            String openPinSession = pinSession;
            if (openPinSession != null && frame[1] == ApduCommands.INS_SIGN_CHALLENGE) {
                conn.setRequestProperty("X-Pin-Session", openPinSession);
            }
            conn.setDoOutput(true);

            // Streaming mode stops HttpURLConnection from resending the body by itself.
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int status = conn.getResponseCode();
            if (status == HttpURLConnection.HTTP_CONFLICT) {
                return withoutCard(ApduCommands.SW_NO_CARD, safeCmdHex, startNs);
            }
            if (status == 200) {
                try (InputStream is = conn.getInputStream()) {
                    String respText = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
                    JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
                    byte[] dataBytes = ApduCommands.hexToBytes(obj.get("data").getAsString());
                    int sw = Integer.parseInt(obj.get("sw").getAsString(), 16);
                    if (frame[1] == ApduCommands.INS_VERIFY_PIN) {
                        pinSession = obj.has("pinSession") ? obj.get("pinSession").getAsString() : null;
                    }
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;
                    String rawRespHex = ApduCommands.bytesToHex(dataBytes)
                            + (dataBytes.length > 0 ? " " : "") + String.format("%04X", sw);
                    return new CardResponse(dataBytes, sw, elapsedMs, safeCmdHex, rawRespHex);
                }
            }
        } catch (Exception ignored) {
        } finally {
            Arrays.fill(payload, (byte) 0);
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

    // =========================================================================
    // RELATIONAL SQLITE SERVER SYNC API (`smartcard.db` on BridgeServer)
    // =========================================================================

    public void syncCardToServerDb(StudentCardRecord card) {
        if (card == null) return;
        postJsonSilently("/api/cards", gson.toJson(card));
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

    public HttpJsonResult fetchCardPinStatus(String studentId) {
        String enc = "";
        try {
            enc = studentId != null ? URLEncoder.encode(studentId.trim(), "UTF-8") : "";
        } catch (Exception ignored) {
        }
        return getJsonWithResult("/api/cards/pin-status?studentId=" + enc);
    }

    /**
     * Asks the bridge whether it saw the card take the new PIN. The bridge relays the CHANGE PIN command itself, so
     * it clears the forced change from the chip's answer; nothing the phone signs can claim it.
     */
    public HttpJsonResult notifyPinChangedOnServer(String studentId) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId.trim() : "");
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
        HttpJsonResult result = postJsonWithResult("/api/auth/verify-challenge", obj.toString());
        String token = result.isOk() ? studentTokenOf(result.body) : null;
        if (token != null) studentToken = token;
        return result;
    }

    /** The studentToken of a verify-challenge reply, or null when the card was not verified. */
    static String studentTokenOf(String body) {
        try {
            JsonObject obj = JsonParser.parseString(body).getAsJsonObject();
            boolean verified = obj.has("verified") && obj.get("verified").getAsBoolean();
            if (!verified || !obj.has("studentToken") || obj.get("studentToken").isJsonNull()) return null;
            String token = obj.get("studentToken").getAsString().trim();
            return token.isEmpty() ? null : token;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Forgets the student session of the card that logged in, and the wallet PIN kept for it, so requests after a
     * logout are no longer sent as that student.
     */
    public void clearStudentSession() {
        String token = studentToken;
        studentToken = null;
        clearTransientWalletPin();
        if (token != null) {
            // The bridge drops the session at once, so a copied token stops working too
            String base = serverBaseUrl;
            logoutRunner.execute(() -> sendStudentLogout(base, token));
        }
    }

    /** Runs the logout request off the calling thread; tests run it in place. */
    static java.util.concurrent.Executor logoutRunner = task -> {
        Thread t = new Thread(task, "student-logout");
        t.setDaemon(true);
        t.start();
    };

    private static void sendStudentLogout(String baseUrl, String token) {
        HttpURLConnection conn = null;
        try {
            conn = BridgeTrust.open(baseUrl + "/api/auth/student-logout");
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3500);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Authorization", "Bearer " + token);
            try (java.io.OutputStream os = conn.getOutputStream()) {
                os.write("{}".getBytes(StandardCharsets.UTF_8));
            }
            conn.getResponseCode();
        } catch (Exception ignored) {
            // The session still ends on the bridge when it expires
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void clearTransientWalletPin() {
        char[] pin = transientWalletPin;
        transientWalletPin = null;
        if (pin != null) java.util.Arrays.fill(pin, '\0');
    }

    /** Sends the student session, when there is one, with a request to the bridge. */
    private void authorize(HttpURLConnection conn) {
        String token = studentToken;
        if (token != null) conn.setRequestProperty("Authorization", "Bearer " + token);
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

    /**
     * A check-in only counts from the class network. In class the app may still be talking to the bridge over its VPN
     * address; the refused request was not saved, so it is sent again to the bridge on the phone's own Wi-Fi.
     */
    private AttendanceCheckInResult postAttendanceCheckInJson(String path, String jsonBody) {
        AttendanceCheckInResult res = postAttendanceToAnyBridge(path, jsonBody);
        if (!"NOT_ON_CLASS_NETWORK".equals(res.getErrorCode())) return res;
        String local = localBridgeSearch.get();
        if (local == null || local.equalsIgnoreCase(serverBaseUrl)) return res;
        AttendanceCheckInResult retried = tryPostAttendanceCheckIn(local + path, jsonBody);
        if (retried == null) return res;
        this.serverBaseUrl = local;
        return retried;
    }

    private AttendanceCheckInResult postAttendanceToAnyBridge(String path, String jsonBody) {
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
            HttpURLConnection conn = BridgeTrust.open(fullUrl);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(4000);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            authorize(conn);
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

    /** Library titles with free copies and the student's own loans and holds; null when the bridge is out of reach. */
    public List<LibraryTitleRecord> fetchLibraryCatalog() {
        String resp = getJsonSilently("/api/library/catalog");
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<LibraryTitleRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    /** The student's last borrow and return requests, newest first; null when the bridge is out of reach. */
    public List<LibraryRequestRecord> fetchMyLibraryRequests() {
        String resp = getJsonSilently("/api/library/requests");
        if (resp == null || resp.isEmpty()) return null;
        try {
            Type type = new TypeToken<ArrayList<LibraryRequestRecord>>() {}.getType();
            return gson.fromJson(resp, type);
        } catch (Exception e) {
            return null;
        }
    }

    /** Asks the counter to lend these titles; their copies are held until the end of the day. */
    public HttpJsonResult createLibraryRequest(List<Integer> bookCodes) {
        JsonObject body = new JsonObject();
        JsonArray codes = new JsonArray();
        for (Integer code : bookCodes) codes.add(code);
        body.add("bookCodes", codes);
        return postJsonWithResult("/api/library/requests", body.toString());
    }

    /** Asks the counter to take these borrowed copies back; completed once the student taps the card at the counter. */
    public HttpJsonResult createLibraryReturnRequest(List<Integer> bookCodes) {
        JsonObject body = new JsonObject();
        body.addProperty("kind", "RETURN");
        JsonArray codes = new JsonArray();
        for (Integer code : bookCodes) codes.add(code);
        body.add("bookCodes", codes);
        return postJsonWithResult("/api/library/requests", body.toString());
    }

    public HttpJsonResult cancelLibraryRequest(long requestId) {
        JsonObject body = new JsonObject();
        body.addProperty("requestId", requestId);
        return postJsonWithResult("/api/library/requests/cancel", body.toString());
    }

    /** True when the bridge stored the transaction; the card has already applied it either way. */
    public boolean syncWalletTransactionToServerDb(WalletTransactionRecord tx) {
        if (tx == null) return false;
        return postJsonWithResult("/api/wallet", gson.toJson(tx)).isOk();
    }

    /** The wallet balance and newest transaction the bridge holds for the student, or null when it cannot be read. */
    public WalletServerState fetchWalletState(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        return WalletServerState.parse(getJsonSilently("/api/wallet/state?studentId=" + studentId.trim()));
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

        /** A string field of the JSON body, "" when it is missing. */
        public String extractString(String key) {
            try {
                if (!body.isEmpty()) {
                    JsonObject obj = JsonParser.parseString(body).getAsJsonObject();
                    if (obj.has(key) && !obj.get(key).isJsonNull()) return obj.get(key).getAsString();
                }
            } catch (Exception ignored) {
            }
            return "";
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

    /** Forgotten PIN, step 1: the bridge checks the card on the reader and emails a 6-digit code. */
    public HttpJsonResult requestPinResetOtp(String studentId, boolean wallet) {
        return postJsonWithResult("/api/student/pin-reset/start", "{\"studentId\":\"" + escapeJsonString(studentId)
                + "\",\"scope\":\"" + (wallet ? "WALLET" : "CARD") + "\"}");
    }

    /** Forgotten PIN, step 2: with the emailed code the bridge sets the new PIN on the card. */
    public HttpJsonResult confirmPinReset(String resetId, String otp, String newPin) {
        return postJsonWithResult("/api/student/pin-reset/confirm", "{\"resetId\":\"" + escapeJsonString(resetId)
                + "\",\"otp\":\"" + escapeJsonString(otp) + "\",\"newPin\":\"" + escapeJsonString(newPin) + "\"}");
    }

    /** The email the logged-in student gets reset codes at ("" when none is on file). */
    public HttpJsonResult fetchStudentEmail(String studentId) {
        String id = studentId == null ? "" : studentId.trim();
        try {
            id = java.net.URLEncoder.encode(id, "UTF-8");
        } catch (java.io.UnsupportedEncodingException ignored) {
            // UTF-8 is always there
        }
        return getJsonWithResult("/api/student/email?studentId=" + id);
    }

    /** Email change, step 1: the bridge checks the card and its PIN, then emails a code to the new address. */
    public HttpJsonResult startEmailChange(String studentId, String pin, String newEmail) {
        return postJsonWithResult("/api/student/email/start", "{\"studentId\":\"" + escapeJsonString(studentId)
                + "\",\"pin\":\"" + escapeJsonString(pin) + "\",\"email\":\"" + escapeJsonString(newEmail) + "\"}");
    }

    /** Email change, step 2: with the code from the new address the bridge stores it. */
    public HttpJsonResult confirmEmailChange(String changeId, String otp) {
        return postJsonWithResult("/api/student/email/confirm", "{\"changeId\":\"" + escapeJsonString(changeId)
                + "\",\"otp\":\"" + escapeJsonString(otp) + "\"}");
    }

    /** Online top-up orders of the logged-in student, with the amount paid but not on the card yet. */
    public HttpJsonResult fetchTopUpOrders() {
        return getJsonWithResult("/api/wallet/topup-orders");
    }

    /** Creates an order to pay by bank transfer; the card is not touched. */
    public HttpJsonResult createTopUpOrder(long amount) {
        return postJsonWithResult("/api/wallet/topup-orders", "{\"amount\":" + amount + "}");
    }

    /** Creates an order to pay a campus merchant straight from the student's bank account; the wallet is not used. */
    public HttpJsonResult createBankPayment(String merchantCode, long amount, String note) {
        return postJsonWithResult("/api/wallet/bank-payments", "{\"merchantCode\":\"" + escapeJsonString(merchantCode)
                + "\",\"amount\":" + amount + ",\"note\":\"" + escapeJsonString(note) + "\"}");
    }

    /** The balance the bridge keeps for the logged-in student, with its newest movements. */
    public HttpJsonResult fetchAccount() {
        return getJsonWithResult("/api/wallet/account");
    }

    /** Pays a merchant QR from the account. The same requestId sent again never pays twice. */
    public HttpJsonResult payFromAccount(String merchantCode, long amount, String note, String walletPin, String requestId) {
        return postJsonWithResult("/api/wallet/account/pay", "{\"merchantCode\":\"" + escapeJsonString(merchantCode)
                + "\",\"amount\":" + amount + ",\"note\":\"" + escapeJsonString(note)
                + "\",\"walletPin\":\"" + escapeJsonString(walletPin) + "\",\"requestId\":\"" + requestId + "\"}");
    }

    /** With the card on the phone: from then on the account is paid with the Wallet PIN alone. */
    public HttpJsonResult activateAccountPin(String walletPin) {
        return postJsonWithResult("/api/wallet/account/pin", "{\"walletPin\":\"" + escapeJsonString(walletPin) + "\"}");
    }

    /** Moves money from the account to the card on the phone; amount 0 only settles earlier moves with no answer. */
    public HttpJsonResult moveAccountToCard(long amount, String walletPin) {
        return postJsonWithResult("/api/wallet/account/to-card", "{\"amount\":" + amount
                + ",\"walletPin\":\"" + escapeJsonString(walletPin) + "\"}");
    }

    /** Fees the finance office asks the logged-in student to pay. */
    public HttpJsonResult fetchInvoices() {
        return getJsonWithResult("/api/student/invoices");
    }

    public HttpJsonResult payInvoiceFromAccount(long invoiceId, String walletPin, String requestId) {
        return postJsonWithResult("/api/student/invoices/account", "{\"invoiceId\":" + invoiceId
                + ",\"walletPin\":\"" + escapeJsonString(walletPin) + "\",\"requestId\":\"" + requestId + "\"}");
    }

    /** The bank transfer order of an invoice; asking again gives the one still open. */
    public HttpJsonResult createInvoiceTransfer(long invoiceId) {
        return postJsonWithResult("/api/student/invoices/bank", "{\"invoiceId\":" + invoiceId + "}");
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
            HttpURLConnection conn = BridgeTrust.open(fullUrl);
            conn.setRequestMethod(method);
            conn.setConnectTimeout(2200);
            conn.setReadTimeout("GET".equals(method) ? 4000 : 15000);
            authorize(conn);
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
            HttpURLConnection conn = BridgeTrust.open(fullUrl);
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3500);
            authorize(conn);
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
            // A card tapped at the library counter is not on this phone
            boolean cardPresent = (!obj.has("cardPresent") || obj.get("cardPresent").getAsBoolean())
                    && !"COUNTER".equals(cardSlotOf(obj));
            boolean identified = cardPresent && studentInfo.contains("|");
            readerStudentInfo = identified ? studentInfo : "";
            readerProblem = identified ? null : cardPresent
                    ? "Thẻ trên đầu đọc chưa được cấp cho sinh viên nào." : CardResponse.NO_CARD_MESSAGE;

            if ("COUNTER".equals(cardSlotOf(obj))) {
                lastSeenTapEventId = remoteTapId;
                return false;
            }
            if (lastSeenTapEventId == -1L) {
                // First answer from the bridge. Over a hotspot the app finds the PC some seconds after it starts, so
                // a card already on the phone was put there for this app and counts as a tap.
                lastSeenTapEventId = remoteTapId;
                return identified;
            }
            if (remoteTapId > 0L && remoteTapId != lastSeenTapEventId) {
                lastSeenTapEventId = remoteTapId;
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** Where the bridge says the card is: PHONE, COUNTER, PHYSICAL (a PC/SC card, for both), or "" for none. */
    private static String cardSlotOf(JsonObject status) {
        return status.has("cardSlot") && !status.get("cardSlot").isJsonNull() ? status.get("cardSlot").getAsString() : "";
    }

    /**
     * Tells the bridge this phone waits for a card, so the virtual card wallet lights up its phone side and a card
     * left there by the last action is taken off. Returns the tap event the new card must come after, or -1 when
     * no bridge answers.
     */
    public long startPhoneCardWait(String purpose) {
        endCardSession();
        HttpJsonResult res = postJsonWithResult("/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"START\",\"purpose\":\""
                + escapeJsonString(purpose) + "\"}");
        if (!res.isOk()) return -1L;
        try {
            JsonObject obj = JsonParser.parseString(res.body).getAsJsonObject();
            return obj.has("tapEventId") ? obj.get("tapEventId").getAsLong() : 0L;
        } catch (Exception e) {
            return 0L;
        }
    }

    /** Keeps the phone's wait alive on the wallet page; it never takes a card off. */
    public void refreshPhoneCardWait(String purpose) {
        postJsonSilently("/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"REFRESH\",\"purpose\":\""
                + escapeJsonString(purpose) + "\"}");
    }

    /** Ends the phone's wait. When done, the virtual card on the phone is taken off as the student would. */
    public void finishPhoneCardWait(boolean done) {
        if (done) endCardSession();
        postJsonSilently("/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"" + (done ? "DONE" : "CANCEL") + "\"}");
    }

    /**
     * True when a card is there for the phone: a PC/SC card, or a virtual card tapped on the phone after the given
     * tap event. A card on the library counter does not count.
     */
    public boolean phoneCardTappedSince(long sinceTapEventId) {
        String respText = getJsonSilently("/api/status");
        if (respText == null || respText.isEmpty()) return false;
        try {
            JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
            boolean cardPresent = !obj.has("cardPresent") || obj.get("cardPresent").getAsBoolean();
            if (!cardPresent) return false;
            String slot = cardSlotOf(obj);
            if ("PHYSICAL".equals(slot)) return true;
            long tapId = obj.has("tapEventId") ? obj.get("tapEventId").getAsLong() : 0L;
            return "PHONE".equals(slot) && tapId > sinceTapEventId;
        } catch (Exception e) {
            return false;
        }
    }
}
