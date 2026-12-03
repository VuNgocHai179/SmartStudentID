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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Client responsible for transmitting APDU frames to the PC Bridge Server (or local fallback simulator),
 * synchronizing relational records with the PC SQLite Database (`smartcard.db`),
 * auto-discovering the active bridge server endpoint (USB cable `127.0.0.1` vs Wi-Fi LAN `192.168.0.101`),
 * and managing reusable byte buffers to prevent memory churn (OPT-05).
 */
public class ApduClient {

    private static ApduClient instance;

    // Supported Bridge Server endpoints:
    // 1. USB cable with ADB reverse (127.0.0.1:8080)
    // 2. Wi-Fi Local Area Network (192.168.0.101:8080)
    // 3. Android Studio Emulator loopback (10.0.2.2:8080)
    private static final String[] CANDIDATE_BASE_URLS = new String[]{
            "http://127.0.0.1:8080",
            "http://192.168.0.101:8080",
            "http://10.0.2.2:8080"
    };

    private volatile String serverBaseUrl = "http://127.0.0.1:8080";
    private volatile String adminAuthToken = "";
    private volatile String activeSelectedAidHex = "";
    private volatile String transientWalletPin = null;
    private volatile boolean autoWalletPinSyncBlocked = false;
    private final Gson gson = new Gson();

    // Reusable buffer for chunked avatar transfers to prevent memory churn (OPT-05)
    private final ByteArrayOutputStream reusableAvatarStream = new ByteArrayOutputStream(8192);

    // Circular log of recent raw APDU commands/responses for the Security Lab viewer (SEC-01)
    private final List<String> recentApduLogs = new ArrayList<>();
    private static final int MAX_APDU_LOG_LINES = 30;

    // Local fallback simulator used when the Android device/emulator is offline from the PC Bridge
    private final LocalFallbackCardEngine localFallback = new LocalFallbackCardEngine();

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

    public synchronized CardResponse selectCampusApplet() {
        CardResponse resp = sendApdu(ApduCommands.CLA_ISO, ApduCommands.INS_SELECT,
                (byte) 0x04, (byte) 0x00, ApduCommands.APPLET_AID);
        if (resp.isSuccess()) {
            activeSelectedAidHex = ApduCommands.APPLET_AID_HEX;
        }
        return resp;
    }

    public synchronized CardResponse selectWalletApplet() {
        CardResponse resp = sendApdu(ApduCommands.CLA_ISO, ApduCommands.INS_SELECT,
                (byte) 0x04, (byte) 0x00, ApduCommands.WALLET_APPLET_AID);
        if (resp.isSuccess()) {
            activeSelectedAidHex = ApduCommands.WALLET_APPLET_AID_HEX;
        }
        return resp;
    }

    public synchronized void ensureCampusAppletSelected(String sessionPin) {
        if (!ApduCommands.APPLET_AID_HEX.equalsIgnoreCase(activeSelectedAidHex)) {
            selectCampusAppletWithPin(sessionPin);
        }
    }

    public synchronized void selectCampusAppletWithPin(String sessionPin) {
        selectCampusApplet();
        if (sessionPin != null && !sessionPin.isEmpty()) {
            sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, sessionPin.getBytes(StandardCharsets.UTF_8));
        }
    }

    /**
     * Transmits a raw APDU byte frame over HTTP to the Bridge Server, or falls back to the local card engine.
     */
    public synchronized CardResponse transmitRawFrame(byte[] frame) {
        long startNs = System.nanoTime();
        String cmdHex = ApduCommands.bytesToHex(frame);

        if (frame != null && frame.length >= 5
                && frame[0] == ApduCommands.CLA_ISO && frame[1] == ApduCommands.INS_SELECT) {
            int lc = frame[4] & 0xFF;
            if (frame.length >= 5 + lc && lc > 0) {
                activeSelectedAidHex = ApduCommands.bytesToHexCompact(Arrays.copyOfRange(frame, 5, 5 + lc));
            }
        }

        CardResponse remoteResp = tryTransmitApdu(serverBaseUrl, cmdHex, frame, startNs);
        if (remoteResp != null) {
            return remoteResp;
        }

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            remoteResp = tryTransmitApdu(candidate, cmdHex, frame, startNs);
            if (remoteResp != null) {
                this.serverBaseUrl = candidate;
                return remoteResp;
            }
        }

        byte[] fullResp = localFallback.processApdu(frame);
        long elapsedMs = Math.max(1, (System.nanoTime() - startNs) / 1_000_000);
        int sw = ApduCommands.SW_NO_ERROR;
        byte[] dataBytes = new byte[0];
        if (fullResp.length >= 2) {
            sw = ((fullResp[fullResp.length - 2] & 0xFF) << 8) | (fullResp[fullResp.length - 1] & 0xFF);
            dataBytes = Arrays.copyOf(fullResp, fullResp.length - 2);
        }
        String rawRespHex = ApduCommands.bytesToHex(dataBytes)
                + (dataBytes.length > 0 ? " " : "") + String.format("%04X", sw);
        recordApduLog(cmdHex, rawRespHex, elapsedMs);
        return new CardResponse(dataBytes, sw, elapsedMs, cmdHex, rawRespHex);
    }

    private CardResponse tryTransmitApdu(String baseUrl, String cmdHex, byte[] frame, long startNs) {
        try {
            URL url = new URL(baseUrl + "/api/apdu");
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1800);
            conn.setReadTimeout(3500);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setDoOutput(true);

            String payload = "{\"apdu\":\"" + cmdHex.replace(" ", "") + "\"}";
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload.getBytes(StandardCharsets.UTF_8));
            }

            if (conn.getResponseCode() == 200) {
                try (InputStream is = conn.getInputStream()) {
                    String respText = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
                    JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
                    byte[] dataBytes = ApduCommands.hexToBytes(obj.get("data").getAsString());
                    int sw = Integer.parseInt(obj.get("sw").getAsString(), 16);
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;
                    String rawRespHex = ApduCommands.bytesToHex(dataBytes)
                            + (dataBytes.length > 0 ? " " : "") + String.format("%04X", sw);
                    recordApduLog(cmdHex, rawRespHex, elapsedMs);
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
     * Switches the active virtual card on both the PC Bridge Server and local fallback engine.
     */
    public void activateVirtualCard(String studentId, String pipeDelimitedInfo, String pin) {
        activateVirtualCardWithResult(studentId, pipeDelimitedInfo, pin);
    }

    public HttpJsonResult activateVirtualCardWithResult(String studentId, String pipeDelimitedInfo, String pin) {
        activeSelectedAidHex = "";
        transientWalletPin = null;
        autoWalletPinSyncBlocked = false;
        localFallback.loadSnapshot(studentId, pipeDelimitedInfo, pin);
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
        HttpJsonResult res = postJsonWithResult("/api/activate-card", json);
        if (res.isOk() || res.isNetworkError()) {
            localFallback.loadSnapshot(studentId, pipeDelimitedInfo, pin);
        }
        return res;
    }

    public HttpJsonResult activateBlankCardForReissue(String studentId, String pipeDelimitedInfo, String pin) {
        activeSelectedAidHex = "";
        transientWalletPin = null;
        autoWalletPinSyncBlocked = false;
        String json = String.format("{\"studentId\":\"%s\",\"studentInfo\":\"%s\",\"pin\":\"%s\",\"freshBlankCard\":true}",
                escapeJsonString(studentId), escapeJsonString(pipeDelimitedInfo), escapeJsonString(pin));
        HttpJsonResult res = postJsonWithResult("/api/activate-card", json);
        if (res.isOk() || res.isNetworkError()) {
            localFallback.loadSnapshot(studentId, pipeDelimitedInfo, pin);
        }
        return res;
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
        HttpJsonResult res = postJsonWithResult("/api/cards", payload.toString());
        if (createOnly && res.isOk()) {
            localFallback.syncFallbackBalance(card.getStudentId(), Math.max(0, initialBalance));
        }
        return res;
    }

    public HttpJsonResult topUpCardOnServer(String studentId, int amount, String note) {
        JsonObject obj = new JsonObject();
        obj.addProperty("studentId", studentId != null ? studentId : "");
        obj.addProperty("amount", amount);
        obj.addProperty("note", note != null ? note : "");
        HttpJsonResult res = postJsonWithResult("/api/cards/topup", obj.toString());
        if (res.isOk() && studentId != null) {
            try {
                JsonObject body = com.google.gson.JsonParser.parseString(res.body).getAsJsonObject();
                if (body.has("balanceAfter")) {
                    localFallback.syncFallbackBalance(studentId, body.get("balanceAfter").getAsInt());
                }
            } catch (Exception ignored) {
            }
        }
        return res;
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

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryPostAttendanceCheckIn(candidate + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }
        return AttendanceCheckInResult.error("OFFLINE",
                "Không thể kết nối đến Máy chủ BridgeServer (cổng 8080). Vui lòng kết nối cùng mạng phòng học hoặc cáp USB.");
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
            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
            }

            int responseCode = conn.getResponseCode();
            InputStream is = (responseCode >= 200 && responseCode < 300)
                    ? conn.getInputStream()
                    : conn.getErrorStream();
            if (is == null) {
                return AttendanceCheckInResult.error("HTTP_" + responseCode,
                        "Lỗi máy chủ (Mã " + responseCode + ").");
            }
            String respStr = new String(StreamUtils.readFully(is), StandardCharsets.UTF_8);
            AttendanceCheckInResult parsed = gson.fromJson(respStr, AttendanceCheckInResult.class);
            if (parsed == null) {
                return AttendanceCheckInResult.error("PARSE_ERROR",
                        "Phản hồi máy chủ không hợp lệ (Mã " + responseCode + ").");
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

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryPostAdminAuth(candidate + "/api/auth/admin-login", jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }

        return new AdminAuthResult(false, "Không thể kết nối đến Máy chủ Trung tâm (BridgeServer). Vui lòng kiểm tra lại cáp kết nối hoặc mạng LAN.");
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
                return new AdminAuthResult(false, !message.isEmpty() ? message : "Tài khoản hoặc mật khẩu không đúng (Mã " + responseCode + ")");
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

    private HttpJsonResult executeHttpWithResult(String method, String path, String jsonBody) {
        HttpJsonResult res = tryHttpWithResult(method, serverBaseUrl + path, jsonBody);
        if (res != null) return res;

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryHttpWithResult(method, candidate + path, jsonBody);
            if (res != null) {
                this.serverBaseUrl = candidate;
                return res;
            }
        }
        return new HttpJsonResult(0, "");
    }

    private HttpJsonResult tryHttpWithResult(String method, String fullUrl, String jsonBody) {
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(2200);
            conn.setReadTimeout(4000);
            String token = this.adminAuthToken;
            if (token != null && !token.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (jsonBody != null && ("POST".equals(method) || "PUT".equals(method))) {
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setDoOutput(true);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
                }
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
            return null;
        }
    }

    private String escapeJsonString(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    private void postJsonSilently(String path, String jsonBody) {
        if (tryPost(serverBaseUrl + path, jsonBody)) return;

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            if (tryPost(candidate + path, jsonBody)) {
                this.serverBaseUrl = candidate;
                return;
            }
        }
    }

    private boolean tryPost(String fullUrl, String jsonBody) {
        try {
            URL url = new URL(fullUrl);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3500);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            String token = this.adminAuthToken;
            if (token != null && !token.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + token);
            }
            conn.setDoOutput(true);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
            }
            return conn.getResponseCode() == 200;
        } catch (Exception ignored) {
            return false;
        }
    }

    private String getJsonSilently(String path) {
        String res = tryGet(serverBaseUrl + path);
        if (res != null) return res;

        for (String candidate : CANDIDATE_BASE_URLS) {
            if (candidate.equalsIgnoreCase(serverBaseUrl)) continue;
            res = tryGet(candidate + path);
            if (res != null) {
                this.serverBaseUrl = candidate;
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

    private synchronized void recordApduLog(String cmdHex, String respHex, long timeMs) {
        if (recentApduLogs.size() >= MAX_APDU_LOG_LINES) {
            recentApduLogs.remove(0);
        }
        recentApduLogs.add(">> " + cmdHex + "\n<< " + respHex + " (" + timeMs + " ms)");
    }

    public synchronized List<String> getRecentApduLogs() {
        return Collections.unmodifiableList(new ArrayList<>(recentApduLogs));
    }

    /**
     * Embedded fallback smart card simulator mirroring SmartCampusApplet for offline emulator testing.
     */
    public String getActiveCardId() { return localFallback.activeCardId; }
    public String getActiveCardInfo() { return localFallback.activeInfoUtf8; }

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
        if (respText == null || respText.isEmpty()) return false;
        try {
            JsonObject obj = JsonParser.parseString(respText).getAsJsonObject();
            long remoteTapId = obj.has("tapEventId") ? obj.get("tapEventId").getAsLong() : 0L;
            String studentId = obj.has("activeStudentId") ? obj.get("activeStudentId").getAsString() : "";
            String studentInfo = obj.has("activeStudentInfo") ? obj.get("activeStudentInfo").getAsString() : "";

            if (!studentInfo.isEmpty() && studentInfo.contains("|")) {
                boolean cardChanged = !studentId.isEmpty() && !studentId.equalsIgnoreCase(localFallback.activeCardId);
                boolean newTapEvent = (lastSeenTapEventId != -1L && remoteTapId > 0L && remoteTapId != lastSeenTapEventId);
                if (cardChanged || newTapEvent) {
                    localFallback.loadSnapshot(studentId, studentInfo, "");
                }
            }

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

    private static class LocalFallbackCardEngine {
        boolean walletAppletSelected = false;

        String activeInfoUtf8 = "CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin";
        String activeCardId = "CT070318";
        String currentPin = "123456";
        final String adminPuk = "88888888";
        int pinTriesRemaining = 3;
        int pukTriesRemaining = 5;
        boolean pinValidated = false;
        boolean adminSessionValidated = false;
        boolean adminLocked = false;

        byte[] encryptedInfo = new byte[0];
        int plainInfoLen = 0;
        final byte[] avatarBuffer = new byte[8192];
        int avatarLength = 0;
        private final java.util.Map<String, byte[]> perCardAvatars = new java.util.HashMap<>();

        short trainingScore = 88;
        short attendanceCount = 12;
        byte labAccess = 1;
        final short[] borrowedBooks = new short[]{0x0102, 0x0205, 0, 0, 0};
        byte borrowedCount = 2;

        final byte[] activityLogs = new byte[70];
        byte logHead = 0;
        byte logCount = 0;

        KeyPair rsaKeyPair;
        private final java.util.Map<String, String> perCardPins = new java.util.HashMap<>();
        private final java.util.Map<String, Integer> perCardPinTries = new java.util.HashMap<>();
        private final java.util.Map<String, Boolean> perCardAdminLocked = new java.util.HashMap<>();
        private final java.util.Map<String, Integer> perCardPukTries = new java.util.HashMap<>();
        private final java.util.Map<String, String> perCardWalletPins = new java.util.HashMap<>();
        private final java.util.Map<String, Integer> perCardWalletPinTries = new java.util.HashMap<>();
        private final java.util.Map<String, Boolean> perCardWalletAdminLocked = new java.util.HashMap<>();
        private final java.util.Map<String, Integer> perCardWalletPukTries = new java.util.HashMap<>();

        // Independent BankWalletApplet fallback state
        String walletPin = "123456";
        int walletPinTries = 3;
        int walletPukTries = 5;
        boolean walletPinValidated = false;
        boolean walletAdminSessionValidated = false;
        boolean walletAdminLocked = false;
        int walletBalance = 500000;
        private final java.util.Map<String, Integer> perCardBalances = new java.util.HashMap<>();
        final byte[] walletLogs = new byte[70];
        byte walletLogHead = 0;
        byte walletLogCount = 0;
        KeyPair walletRsaKeyPair;

        LocalFallbackCardEngine() {
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(1024);
                rsaKeyPair = kpg.generateKeyPair();
                walletRsaKeyPair = kpg.generateKeyPair();
                loadSnapshot("CT070318", "CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin", "123456");
            } catch (Exception ignored) {
            }
        }

        private SecretKeySpec deriveAesKeyFromPin(String pin) throws Exception {
            byte[] sha1 = MessageDigest.getInstance("SHA-1").digest(pin.getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(Arrays.copyOf(sha1, 16), "AES");
        }

        private void saveCurrentCardRuntimeState() {
            if (activeCardId == null || activeCardId.trim().isEmpty()) return;
            String key = activeCardId.trim().toUpperCase(java.util.Locale.US);
            perCardPins.put(key, currentPin != null ? currentPin : "123456");
            perCardPinTries.put(key, pinTriesRemaining);
            perCardAdminLocked.put(key, adminLocked);
            perCardPukTries.put(key, pukTriesRemaining);
            perCardWalletPins.put(key, walletPin != null ? walletPin : "123456");
            perCardWalletPinTries.put(key, walletPinTries);
            perCardWalletAdminLocked.put(key, walletAdminLocked);
            perCardWalletPukTries.put(key, walletPukTries);
            perCardBalances.put(key, this.walletBalance);
            if (this.avatarLength > 0) {
                perCardAvatars.put(key, Arrays.copyOf(avatarBuffer, avatarLength));
            }
        }

        void loadSnapshot(String cardId, String infoUtf8, String pin) {
            boolean sameCard = cardId != null && cardId.equalsIgnoreCase(this.activeCardId);
            if (!sameCard && this.activeCardId != null) {
                saveCurrentCardRuntimeState();
            }
            this.activeCardId = cardId;
            this.activeInfoUtf8 = infoUtf8;
            String key = cardId != null ? cardId.trim().toUpperCase(java.util.Locale.US) : "";
            if (!sameCard) {
                Integer savedBalance = !key.isEmpty() ? perCardBalances.get(key) : null;
                this.walletBalance = savedBalance != null ? savedBalance : 0;
                byte[] saved = !key.isEmpty() ? perCardAvatars.get(key) : null;
                if (saved != null && saved.length <= avatarBuffer.length) {
                    System.arraycopy(saved, 0, avatarBuffer, 0, saved.length);
                    this.avatarLength = saved.length;
                } else {
                    this.avatarLength = 0;
                }
            }
            boolean explicitPin = pin != null && !pin.trim().isEmpty();
            this.pinValidated = false;
            this.adminSessionValidated = false;
            this.walletPinValidated = false;
            this.walletAdminSessionValidated = false;
            if (!sameCard || explicitPin) {
                String resolvedPin = explicitPin ? pin.trim()
                        : perCardPins.getOrDefault(key, "123456");
                this.currentPin = resolvedPin;
                this.pukTriesRemaining = perCardPukTries.getOrDefault(key, 5);
                this.adminLocked = perCardAdminLocked.getOrDefault(key, false);
                this.pinTriesRemaining = this.adminLocked ? 0 : perCardPinTries.getOrDefault(key, 3);
                this.walletPin = explicitPin ? pin.trim()
                        : perCardWalletPins.getOrDefault(key, resolvedPin);
                this.walletPukTries = perCardWalletPukTries.getOrDefault(key, 5);
                this.walletAdminLocked = perCardWalletAdminLocked.getOrDefault(key, false);
                this.walletPinTries = this.walletAdminLocked ? 0 : perCardWalletPinTries.getOrDefault(key, 3);
                saveCurrentCardRuntimeState();
            }
            encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
        }

        void syncFallbackBalance(String studentId, int balance) {
            if (studentId == null || studentId.trim().isEmpty()) return;
            perCardBalances.put(studentId.trim().toUpperCase(java.util.Locale.US), Math.max(0, balance));
            if (studentId.equalsIgnoreCase(this.activeCardId)) {
                this.walletBalance = Math.max(0, balance);
            }
        }

        private void encryptAndStoreInfo(byte[] plain) {
            try {
                plainInfoLen = plain.length;
                int paddedLen = ((plain.length + 16) / 16) * 16;
                byte padVal = (byte) (paddedLen - plain.length);
                byte[] padded = Arrays.copyOf(plain, paddedLen);
                Arrays.fill(padded, plain.length, paddedLen, padVal);

                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, deriveAesKeyFromPin(currentPin), new IvParameterSpec(new byte[16]));
                encryptedInfo = cipher.doFinal(padded);
            } catch (Exception ignored) {
            }
        }

        byte[] processApdu(byte[] apdu) {
            if (apdu == null || apdu.length < 4) return swOnly(0x6F00);
            int cla = apdu[0] & 0xFF;
            int ins = apdu[1] & 0xFF;
            int p1 = apdu[2] & 0xFF;
            int p2 = apdu[3] & 0xFF;
            int lc = (apdu.length > 4) ? (apdu[4] & 0xFF) : 0;
            byte[] cdata = (apdu.length >= 5 + lc && lc > 0)
                    ? Arrays.copyOfRange(apdu, 5, 5 + lc)
                    : new byte[0];

            if (cla == 0x00 && ins == 0xA4) {
                String aidHex = ApduCommands.bytesToHexCompact(cdata);
                pinValidated = false;
                adminSessionValidated = false;
                walletPinValidated = false;
                walletAdminSessionValidated = false;
                if (ApduCommands.WALLET_APPLET_AID_HEX.equalsIgnoreCase(aidHex)) {
                    walletAppletSelected = true;
                    return withSw(new byte[]{
                            (byte) (walletAdminLocked ? 0 : walletPinTries),
                            (byte) (walletAdminLocked ? 0 : 1)
                    }, 0x9000);
                }
                walletAppletSelected = false;
                return withSw(new byte[]{
                        (byte) (adminLocked ? 0 : pinTriesRemaining),
                        (byte) (plainInfoLen > 0 ? 1 : 0)
                }, 0x9000);
            }
            if (cla != 0x80) return swOnly(0x6E00);

            try {
                if (walletAppletSelected) {
                    return processWalletAppletApdu(ins, p1, cdata);
                }
                switch (ins) {
                    case 0x10: {
                        if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                        String inputPin = new String(cdata, StandardCharsets.UTF_8);
                        if (currentPin.equals(inputPin)) {
                            pinTriesRemaining = 3;
                            pinValidated = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(0x9000);
                        } else {
                            pinTriesRemaining--;
                            pinValidated = false;
                            if (pinTriesRemaining == 0) adminLocked = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                        }
                    }
                    case 0x11: {
                        if (adminLocked || !pinValidated) return swOnly(0x6982);
                        if (cdata.length < 2) return swOnly(0x6700);
                        int oldLen = cdata[0] & 0xFF;
                        if (1 + oldLen >= cdata.length) return swOnly(0x6700);
                        int newLen = cdata[1 + oldLen] & 0xFF;
                        if (2 + oldLen + newLen > cdata.length || newLen < 4 || newLen > 8) return swOnly(0x6700);
                        String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                        if (!currentPin.equals(oldPin)) {
                            pinValidated = false;
                            pinTriesRemaining = Math.max(0, pinTriesRemaining - 1);
                            if (pinTriesRemaining == 0) adminLocked = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                        }
                        byte[] plainSnapshot = null;
                        if (encryptedInfo != null && encryptedInfo.length > 0 && plainInfoLen > 0) {
                            Cipher decCipher = Cipher.getInstance("AES/CBC/NoPadding");
                            decCipher.init(Cipher.DECRYPT_MODE, deriveAesKeyFromPin(currentPin), new IvParameterSpec(new byte[16]));
                            plainSnapshot = Arrays.copyOf(decCipher.doFinal(encryptedInfo), plainInfoLen);
                        }
                        currentPin = new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8);
                        saveCurrentCardRuntimeState();
                        if (plainSnapshot != null) {
                            encryptAndStoreInfo(plainSnapshot);
                        }
                        return swOnly(0x9000);
                    }
                    case 0x12: {
                        if (p1 != 0x00 && p1 != 0x01 && p1 != 0x02) {
                            return swOnly(0x6A86);
                        }
                        if (pukTriesRemaining <= 0) {
                            adminSessionValidated = false;
                            return swOnly(0x6984);
                        }
                        String puk = new String(cdata, StandardCharsets.UTF_8);
                        if (puk.length() != 8 || !adminPuk.equals(puk)) {
                            adminSessionValidated = false;
                            pukTriesRemaining = Math.max(0, pukTriesRemaining - 1);
                            saveCurrentCardRuntimeState();
                            return swOnly(pukTriesRemaining == 0 ? 0x6984 : (0x63C0 | pukTriesRemaining));
                        }
                        pukTriesRemaining = 5;
                        if (p1 == 0x02) {
                            adminSessionValidated = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(0x9000);
                        }
                        adminSessionValidated = false;
                        if (p1 == 0x01) {
                            // P1=01: Admin PUK locks the card (all PIN operations rejected)
                            adminLocked = true;
                            pinTriesRemaining = 0;
                            pinValidated = false;
                        } else {
                            // P1=00: Admin PUK unblocks and restores the default PIN (matching JavaCard resetAndUnblock)
                            byte[] plainSnapshot = null;
                            if (encryptedInfo != null && encryptedInfo.length > 0 && plainInfoLen > 0) {
                                Cipher decCipher = Cipher.getInstance("AES/CBC/NoPadding");
                                decCipher.init(Cipher.DECRYPT_MODE, deriveAesKeyFromPin(currentPin), new IvParameterSpec(new byte[16]));
                                plainSnapshot = Arrays.copyOf(decCipher.doFinal(encryptedInfo), plainInfoLen);
                            }
                            adminLocked = false;
                            pinTriesRemaining = 3;
                            currentPin = "123456";
                            pinValidated = false;
                            if (plainSnapshot != null) {
                                encryptAndStoreInfo(plainSnapshot);
                            }
                        }
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    }
                    case 0x13: {
                        if (p1 == 0x00) {
                            if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                            kpg.initialize(1024);
                            rsaKeyPair = kpg.generateKeyPair();
                        }
                        RSAPublicKey pub = (RSAPublicKey) rsaKeyPair.getPublic();
                        if (p1 == 0x02) {
                            return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                        }
                        byte[] mod = pub.getModulus().toByteArray();
                        if (mod.length == 129 && mod[0] == 0) {
                            mod = Arrays.copyOfRange(mod, 1, 129);
                        }
                        return withSw(mod, 0x9000);
                    }
                    case 0x14: {
                        if (cdata.length < 16) return swOnly(0x6700);
                        if (cdata.length > 16 && (!pinValidated || adminLocked)) return swOnly(0x6982);
                        Signature sig = Signature.getInstance("SHA1withRSA");
                        sig.initSign(rsaKeyPair.getPrivate());
                        sig.update(cdata);
                        return withSw(sig.sign(), 0x9000);
                    }
                    case 0x15: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        if (cdata.length != 128) return swOnly(0x6700);
                        try {
                            Cipher rsaDec = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                            rsaDec.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate());
                            byte[] plain = rsaDec.doFinal(cdata);
                            return withSw(plain, 0x9000);
                        } catch (Exception e) {
                            return swOnly(0x6984);
                        }
                    }
                    case 0x20: {
                        if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                        encryptAndStoreInfo(cdata);
                        return swOnly(0x9000);
                    }
                    case 0x21: {
                        if (p1 == 0x01) return withSw(encryptedInfo, 0x9000);
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, deriveAesKeyFromPin(currentPin), new IvParameterSpec(new byte[16]));
                        byte[] dec = cipher.doFinal(encryptedInfo);
                        return withSw(Arrays.copyOf(dec, plainInfoLen), 0x9000);
                    }
                    case 0x22: {
                        if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                        int offset = (p1 << 8) | p2;
                        if (offset + cdata.length <= avatarBuffer.length) {
                            System.arraycopy(cdata, 0, avatarBuffer, offset, cdata.length);
                            if (offset == 0 || offset + cdata.length > avatarLength) {
                                avatarLength = offset + cdata.length;
                            }
                            if (activeCardId != null) {
                                perCardAvatars.put(activeCardId.toUpperCase(java.util.Locale.US),
                                        Arrays.copyOf(avatarBuffer, avatarLength));
                            }
                        }
                        return swOnly(0x9000);
                    }
                    case 0x23: {
                        int offset = (p1 << 8) | p2;
                        if (offset >= avatarLength) return withSw(new byte[0], 0x9000);
                        int len = Math.min(240, avatarLength - offset);
                        return withSw(Arrays.copyOfRange(avatarBuffer, offset, offset + len), 0x9000);
                    }
                    case 0x30: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        bos.write((trainingScore >> 8) & 0xFF);
                        bos.write(trainingScore & 0xFF);
                        bos.write((attendanceCount >> 8) & 0xFF);
                        bos.write(attendanceCount & 0xFF);
                        bos.write(labAccess);
                        bos.write(borrowedCount);
                        for (int i = 0; i < borrowedCount; i++) {
                            bos.write((borrowedBooks[i] >> 8) & 0xFF);
                            bos.write(borrowedBooks[i] & 0xFF);
                        }
                        return withSw(bos.toByteArray(), 0x9000);
                    }
                    case 0x31:
                    case 0x32: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        if (ins == 0x31 && p1 == 0x01) {
                            attendanceCount++;
                            if (trainingScore < 100) trainingScore++;
                            addLog((byte) 1, cdata);
                        } else if (ins == 0x31 && p1 == 0x02 && borrowedCount < 5 && cdata.length >= 2) {
                            short bookCode = (short) (((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF));
                            borrowedBooks[borrowedCount++] = bookCode;
                            addLog((byte) 2, cdata);
                        } else if (ins == 0x32 && p1 == 0x01 && borrowedCount > 0) {
                            borrowedCount--;
                            addLog((byte) 3, cdata);
                        } else {
                            addLog((byte) 4, cdata);
                        }
                        Signature sig = Signature.getInstance("SHA1withRSA");
                        sig.initSign(rsaKeyPair.getPrivate());
                        sig.update(cdata);
                        return withSw(sig.sign(), 0x9000);
                    }
                    case 0x33: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        bos.write(logCount);
                        for (int i = 0; i < logCount; i++) {
                            int idx = (logHead - 1 - i + 10) % 10;
                            bos.write(activityLogs, idx * 7, 7);
                        }
                        return withSw(bos.toByteArray(), 0x9000);
                    }
                    default:
                        return swOnly(0x6D00);
                }
            } catch (Exception e) {
                return swOnly(0x6F00);
            }
        }

        private byte[] processWalletAppletApdu(int ins, int p1, byte[] cdata) throws Exception {
            switch (ins) {
                case 0x10: {
                    if (walletAdminLocked || walletPinTries == 0) return swOnly(0x6983);
                    String inputPin = new String(cdata, StandardCharsets.UTF_8);
                    if (walletPin.equals(inputPin)) {
                        walletPinTries = 3;
                        walletPinValidated = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    } else {
                        walletPinTries--;
                        walletPinValidated = false;
                        if (walletPinTries == 0) walletAdminLocked = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(walletPinTries == 0 ? 0x6983 : (0x63C0 | walletPinTries));
                    }
                }
                case 0x11: {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    if (cdata.length < 2) return swOnly(0x6700);
                    int oldLen = cdata[0] & 0xFF;
                    if (1 + oldLen >= cdata.length) return swOnly(0x6700);
                    int newLen = cdata[1 + oldLen] & 0xFF;
                    if (2 + oldLen + newLen > cdata.length || newLen < 4 || newLen > 8) return swOnly(0x6700);
                    String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                    if (!walletPin.equals(oldPin)) {
                        walletPinValidated = false;
                        walletPinTries = Math.max(0, walletPinTries - 1);
                        if (walletPinTries == 0) walletAdminLocked = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(walletPinTries == 0 ? 0x6983 : (0x63C0 | walletPinTries));
                    }
                    walletPin = new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8);
                    saveCurrentCardRuntimeState();
                    return swOnly(0x9000);
                }
                case 0x12: {
                    if (p1 != 0x00 && p1 != 0x01) {
                        return swOnly(0x6A86);
                    }
                    if (walletPukTries <= 0) {
                        walletAdminSessionValidated = false;
                        return swOnly(0x6984);
                    }
                    String puk = new String(cdata, StandardCharsets.UTF_8);
                    if (puk.length() != 8 || !adminPuk.equals(puk)) {
                        walletAdminSessionValidated = false;
                        walletPukTries = Math.max(0, walletPukTries - 1);
                        saveCurrentCardRuntimeState();
                        return swOnly(walletPukTries == 0 ? 0x6984 : (0x63C0 | walletPukTries));
                    }
                    walletPukTries = 5;
                    walletAdminSessionValidated = false;
                    if (p1 == 0x01) {
                        walletAdminLocked = true;
                        walletPinTries = 0;
                        walletPinValidated = false;
                    } else {
                        walletAdminLocked = false;
                        walletPinTries = 3;
                        walletPin = "123456";
                        walletPinValidated = false;
                    }
                    saveCurrentCardRuntimeState();
                    return swOnly(0x9000);
                }
                case 0x13: {
                    if (p1 == 0x00) {
                        if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                        kpg.initialize(1024);
                        walletRsaKeyPair = kpg.generateKeyPair();
                    }
                    RSAPublicKey pub = (RSAPublicKey) walletRsaKeyPair.getPublic();
                    if (p1 == 0x02) {
                        return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                    }
                    byte[] mod = pub.getModulus().toByteArray();
                    if (mod.length == 129 && mod[0] == 0) {
                        mod = Arrays.copyOfRange(mod, 1, 129);
                    }
                    return withSw(mod, 0x9000);
                }
                case 0x33: {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    bos.write(walletLogCount);
                    for (int i = 0; i < walletLogCount; i++) {
                        int idx = (walletLogHead - 1 - i + 10) % 10;
                        bos.write(walletLogs, idx * 7, 7);
                    }
                    return withSw(bos.toByteArray(), 0x9000);
                }
                case 0x40:
                    return handleWalletMutation(true, cdata);
                case 0x41:
                    return handleWalletMutation(false, cdata);
                case 0x42: {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    return withSw(new byte[]{
                            (byte) ((walletBalance >> 24) & 0xFF),
                            (byte) ((walletBalance >> 16) & 0xFF),
                            (byte) ((walletBalance >> 8) & 0xFF),
                            (byte) (walletBalance & 0xFF)
                    }, 0x9000);
                }
                default:
                    return swOnly(0x6D00);
            }
        }

        private static final int MAX_WALLET_BALANCE = 50_000_000;

        private byte[] handleWalletMutation(boolean isCredit, byte[] cdata) throws Exception {
            if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
            if (cdata.length < 8) return swOnly(0x6700);
            int amount = ((cdata[0] & 0xFF) << 24)
                    | ((cdata[1] & 0xFF) << 16)
                    | ((cdata[2] & 0xFF) << 8)
                    | (cdata[3] & 0xFF);
            int tsInt = ((cdata[4] & 0xFF) << 24)
                    | ((cdata[5] & 0xFF) << 16)
                    | ((cdata[6] & 0xFF) << 8)
                    | (cdata[7] & 0xFF);
            if (amount <= 0) return swOnly(0x6984);

            if (isCredit) {
                if ((long) walletBalance + amount > MAX_WALLET_BALANCE) {
                    return swOnly(ApduCommands.SW_FILE_FULL);
                }
                walletBalance += amount;
            } else {
                if (walletBalance < amount) return swOnly(ApduCommands.SW_CONDITIONS_NOT_SATISFIED);
                walletBalance -= amount;
            }
            if (activeCardId != null) {
                perCardBalances.put(activeCardId.toUpperCase(java.util.Locale.US), walletBalance);
            }

            byte logType = (byte) (isCredit ? 5 : 6);
            byte logCode = (byte) (isCredit ? ApduCommands.INS_WALLET_CREDIT : ApduCommands.INS_WALLET_DEBIT);
            addWalletLog(logType, new byte[]{0x00, logCode, cdata[4], cdata[5], cdata[6], cdata[7]});

            byte[] canonicalPayload = ApduCommands.buildCanonicalWalletReceipt(logCode, amount, walletBalance, tsInt);
            Signature sig = Signature.getInstance("SHA1withRSA");
            sig.initSign(walletRsaKeyPair.getPrivate());
            sig.update(canonicalPayload);
            return withSw(sig.sign(), 0x9000);
        }

        private void addWalletLog(byte type, byte[] cdata) {
            int pos = walletLogHead * 7;
            walletLogs[pos] = type;
            int copyLen = Math.min(6, cdata.length);
            System.arraycopy(cdata, 0, walletLogs, pos + 1, copyLen);
            walletLogHead = (byte) ((walletLogHead + 1) % 10);
            if (walletLogCount < 10) walletLogCount++;
        }

        private void addLog(byte type, byte[] cdata) {
            int pos = logHead * 7;
            activityLogs[pos] = type;
            int copyLen = Math.min(6, cdata.length);
            System.arraycopy(cdata, 0, activityLogs, pos + 1, copyLen);
            logHead = (byte) ((logHead + 1) % 10);
            if (logCount < 10) logCount++;
        }

        private byte[] swOnly(int sw) {
            return new byte[]{(byte) ((sw >> 8) & 0xFF), (byte) (sw & 0xFF)};
        }

        private byte[] withSw(byte[] data, int sw) {
            byte[] res = Arrays.copyOf(data, data.length + 2);
            res[data.length] = (byte) ((sw >> 8) & 0xFF);
            res[data.length + 1] = (byte) (sw & 0xFF);
            return res;
        }
    }
}
