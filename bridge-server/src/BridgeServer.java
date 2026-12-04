import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

/**
 * ============================================================================
 * PC BRIDGE & JCIDE CARD LOADER SERVER + SQLITE DB ENGINE (SC-07)
 * Default port: 8080 (Web UI: http://localhost:8080 | Phone USB: 127.0.0.1:8080)
 * ============================================================================
 * - Connects to JCIDE Simulator via PC/SC (javax.smartcardio) or built-in emulator.
 * - Manages relational data in SQLite (`bridge-server/data/smartcard.db`) via JDBC
 *   with 4 tables: `cards`, `attendance_logs`, `book_loans`, `card_audit_logs`.
 * - Supports loading .scr APDU script files directly from PC/JCIDE and
 *   automatically triggering the PIN popup on the connected Android phone!
 */
public class BridgeServer {

    private static final int PORT = 8080;
    private static final File SCRIPTS_DIR = new File("javacard-applet/scripts");

    private static final VirtualSmartCardEmulator virtualCard = new VirtualSmartCardEmulator(true);
    private static CardChannel pcscChannel = null;
    private static String activeReaderName = "Virtual-JCIDE-Fallback-Engine";

    // Increments whenever a card file (.scr) is loaded or tapped from PC / JCIDE
    private static volatile long tapEventId = 0L;
    private static volatile long libraryEventId = 0L;
    private static volatile String lastObservedJcideInfo = "";
    private static volatile boolean dbInitialized = false;

    private static final long ADMIN_SESSION_TTL_MS = 8L * 3600L * 1000L;
    private static final ConcurrentHashMap<String, AdminSession> activeAdminSessions = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> consumedIdentityQrNonces = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> consumedPinChangeProofs = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AuthChallenge> pendingAuthChallenges = new ConcurrentHashMap<>();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String CARD_PIN_PATTERN = "[0-9]{6}";
    private static final int MAX_APDU_TRACE = 200;
    private static final ArrayDeque<ApduTraceEntry> apduTraceLog = new ArrayDeque<>();
    private static final AtomicLong apduTraceSeq = new AtomicLong(0L);

    static class ApduTraceEntry {
        final long seq;
        final long tsMs;
        final String source;
        final String reader;
        final String label;
        final String category;
        final String cmdHex;
        final String respDataHex;
        final int respDataLen;
        final String swHex;
        final long timeMs;

        ApduTraceEntry(long seq, long tsMs, String source, String reader, String label, String category,
                       String cmdHex, String respDataHex, int respDataLen, String swHex, long timeMs) {
            this.seq = seq;
            this.tsMs = tsMs;
            this.source = source;
            this.reader = reader;
            this.label = label;
            this.category = category;
            this.cmdHex = cmdHex;
            this.respDataHex = respDataHex;
            this.respDataLen = respDataLen;
            this.swHex = swHex;
            this.timeMs = timeMs;
        }
    }

    static class AuthChallenge {
        final String studentId;
        final byte[] challengeBytes;
        final long expiresAtMs;

        AuthChallenge(String studentId, byte[] challengeBytes, long expiresAtMs) {
            this.studentId = studentId;
            this.challengeBytes = challengeBytes;
            this.expiresAtMs = expiresAtMs;
        }
    }

    static class AdminSession {
        final String token;
        final String username;
        final String fullName;
        final String role;
        volatile long expiresAtMs;

        AdminSession(String token, String username, String fullName, String role, long expiresAtMs) {
            this.token = token;
            this.username = username;
            this.fullName = fullName;
            this.role = role;
            this.expiresAtMs = expiresAtMs;
        }
    }

    public static void main(String[] args) throws Exception {
        // Initialize SQLite Relational Database (smartcard.db)
        DatabaseManager.initDatabase();
        dbInitialized = true;
        virtualCard.reloadAvatarFromDatabase();
        virtualCard.reloadWalletBalanceFromDatabase();
        virtualCard.reloadBorrowedBooksFromDatabase();
        virtualCard.reloadAcademicStatusFromDatabase();
        virtualCard.applyLockState(DatabaseManager.isCardLocked(virtualCard.activeCardId)
                || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(virtualCard.activeCardId)));
        syncVirtualCardPublicKeyToDb(false);
        syncVirtualWalletPublicKeyToDb(false);

        tryConnectPcscReader();
        startJcideMonitorThread();

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);

        // 0. Web Console at http://localhost:8080 for loading .scr files & inspecting SQLite DB
        server.createContext("/", exchange -> {
            if (!"/".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Not Found\"}");
                return;
            }
            byte[] html = buildPcLoaderHtml().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, html.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(html);
            }
        });

        // 1. Endpoint for checking Bridge & Card Reader connection status + tapEventId for phone auto-popup
        server.createContext("/api/status", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            String json = String.format(
                    "{\"status\":\"ONLINE\",\"apiVersion\":5,\"applets\":[\"SmartCampusApplet\",\"BankWalletApplet\"],"
                            + "\"dbEngine\":\"SQLite (smartcard.db)\",\"reader\":\"%s\","
                            + "\"activeStudentId\":\"%s\",\"activeStudentInfo\":\"%s\",\"pinTries\":%d,\"tapEventId\":%d,\"libraryEventId\":%d}",
                    escapeJson(activeReaderName),
                    escapeJson(virtualCard.activeCardId),
                    escapeJson(virtualCard.activeInfoUtf8),
                    virtualCard.pinTriesRemaining,
                    tapEventId,
                    libraryEventId
            );
            sendJson(exchange, 200, json);
        });

        // 2. Endpoint for executing a .scr APDU script file (by file name or raw script content)
        server.createContext("/api/load-scr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String fileName = extractJsonString(body, "fileName");
            String scriptContent = extractJsonString(body, "scriptContent");

            if (!fileName.isEmpty() && scriptContent.isEmpty()) {
                File f = new File(SCRIPTS_DIR, fileName);
                if (f.exists()) {
                    scriptContent = Files.readString(f.toPath(), StandardCharsets.UTF_8);
                }
            }

            List<String> logs = executeScrScript(scriptContent);
            virtualCard.useKeyPairOfActiveCard();
            virtualCard.ephemeralIssuance = false;
            virtualCard.applyLockState(DatabaseManager.isCardLocked(virtualCard.activeCardId));
            syncActiveCardInfoToDatabase();
            virtualCard.reloadAvatarFromDatabase();
            virtualCard.reloadWalletBalanceFromDatabase();
            virtualCard.reloadBorrowedBooksFromDatabase();
            virtualCard.reloadAcademicStatusFromDatabase();
            tapEventId = System.currentTimeMillis();

            StringBuilder logJson = new StringBuilder("[");
            for (int i = 0; i < logs.size(); i++) {
                if (i > 0) logJson.append(",");
                logJson.append("\"").append(escapeJson(logs.get(i))).append("\"");
            }
            logJson.append("]");

            String resp = String.format(
                    "{\"loaded\":true,\"tapEventId\":%d,\"activeStudentId\":\"%s\",\"activeStudentInfo\":\"%s\",\"logs\":%s}",
                    tapEventId,
                    escapeJson(virtualCard.activeCardId),
                    escapeJson(virtualCard.activeInfoUtf8),
                    logJson
            );
            sendJson(exchange, 200, resp);
        });

        // 3. Endpoint for transmitting raw APDU commands (Hex request -> Hex response)
        server.createContext("/api/apdu", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/apdu".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String cmdHex = extractJsonString(body, "apdu");
            byte[] cmdBytes = hexToBytes(cmdHex);

            long startNs = System.nanoTime();
            byte[] fullResp = transmitApdu(cmdBytes);
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;

            int sw = 0x9000;
            byte[] dataBytes = new byte[0];
            if (fullResp.length >= 2) {
                sw = ((fullResp[fullResp.length - 2] & 0xFF) << 8) | (fullResp[fullResp.length - 1] & 0xFF);
                dataBytes = Arrays.copyOf(fullResp, fullResp.length - 2);
            }

            recordApduTrace("PHONE", cmdBytes, dataBytes, sw, elapsedMs);
            String respJson = String.format(
                    "{\"command\":\"%s\",\"data\":\"%s\",\"sw\":\"%04X\",\"timeMs\":%d,\"reader\":\"%s\"}",
                    bytesToHex(cmdBytes), bytesToHex(dataBytes), sw, elapsedMs, escapeJson(activeReaderName)
            );
            sendJson(exchange, 200, respJson);
        });

        // 3a. Live APDU Monitor stream & clear endpoints for PC Web Console
        server.createContext("/api/apdu/logs", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/apdu/logs".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            long sinceSeq = parseLongSafe(getQueryParam(exchange.getRequestURI().getQuery(), "since"), 0L);
            sendJson(exchange, 200, getApduTraceJsonSince(sinceSeq));
        });

        server.createContext("/api/apdu/logs/clear", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/apdu/logs/clear".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            clearApduTrace();
            sendJson(exchange, 200, "{\"cleared\":true}");
        });

        // 3b. Quick chip inspection from PC Web Console (80 21 01 raw AES, 80 13 01/02 RSA public key)
        server.createContext("/api/apdu/inspect", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/apdu/inspect".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(Locale.ROOT);
            sendJson(exchange, 200, inspectCardForMonitor(action));
        });

        // 4. Endpoint for retrieving or upserting Student Cards in SQLite (`cards` table)
        server.createContext("/api/cards", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            // Java HttpServer matches contexts by prefix: do not let unknown /api/cards/* paths
            // fall through into the POST upsert handler (which could overwrite card fields).
            if (!"/api/cards".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
                if (staff == null) return;
                sendJson(exchange, 200, DatabaseManager.getAllCardsJson());
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
                if (staff == null) return;
                String body = readBody(exchange);
                String studentId = extractJsonString(body, "studentId");
                String fullName = extractJsonString(body, "fullName");
                String dob = extractJsonString(body, "dob");
                String className = extractJsonString(body, "className");
                String department = extractJsonString(body, "department");
                String defaultPin = extractJsonString(body, "defaultPin");
                boolean cardLocked = extractJsonBoolean(body, "cardLocked", false);
                boolean createOnly = extractJsonBoolean(body, "createOnly", false);
                boolean labAccessGranted = extractJsonBoolean(body, "labAccessGranted", true);
                int trainingScore = extractJsonInt(body, "trainingScore", 85);
                int attendanceCount = extractJsonInt(body, "attendanceCount", 0);
                long initialBalanceLong = extractJsonLong(body, "initialBalance", 0L);
                String modHex = extractJsonString(body, "publicKeyModulusHex");
                String expHex = extractJsonString(body, "publicKeyExponentHex");
                String walletModHex = extractJsonString(body, "walletPublicKeyModulusHex");
                String walletExpHex = extractJsonString(body, "walletPublicKeyExponentHex");
                String cipherHex = extractJsonString(body, "rawAesCiphertextHex");

                if (studentId.trim().isEmpty()) {
                    sendJson(exchange, 400, "{\"saved\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                    return;
                }
                if (createOnly && (initialBalanceLong < 0L || initialBalanceLong > 50_000_000L)) {
                    sendJson(exchange, 400, "{\"saved\":false,\"errorCode\":\"INVALID_INITIAL_BALANCE\",\"message\":\"Số dư ban đầu phải từ 0 đến 50.000.000 đ.\"}");
                    return;
                }
                int initialBalance = (int) initialBalanceLong;
                int res = DatabaseManager.upsertCardAtomic(studentId, fullName, dob, className,
                        department, defaultPin, cardLocked, trainingScore, attendanceCount,
                        labAccessGranted, modHex, expHex, cipherHex, createOnly, createOnly ? initialBalance : 0);
                if (res == 0) {
                    sendJson(exchange, 409, "{\"saved\":false,\"errorCode\":\"CARD_ALREADY_EXISTS\",\"message\":\"Mã sinh viên " + escapeJson(studentId) + " đã tồn tại trong hệ thống.\"}");
                    return;
                }
                if (res == -1) {
                    sendJson(exchange, 403, "{\"saved\":false,\"errorCode\":\"CARD_REVOKED\",\"message\":\"Thẻ đã bị thu hồi vĩnh viễn. Vui lòng dùng chức năng Cấp lại thẻ mới.\"}");
                    return;
                }
                if (res != 1) {
                    sendJson(exchange, 500, "{\"saved\":false,\"errorCode\":\"DB_ERROR\",\"message\":\"Lỗi lưu dữ liệu thẻ.\"}");
                    return;
                }
                if (!walletModHex.isEmpty() && !walletExpHex.isEmpty()) {
                    DatabaseManager.updateWalletPublicKey(studentId, walletModHex, walletExpHex);
                }
                if (studentId.equalsIgnoreCase(virtualCard.activeCardId)) {
                    virtualCard.ephemeralIssuance = false;
                    virtualCard.saveActiveKeyPairsToCache();
                    virtualCard.persistAvatarIfNeeded();
                    virtualCard.reloadWalletBalanceFromDatabase();
                    virtualCard.reloadAcademicStatusFromDatabase();
                }
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role,
                        createOnly ? "ISSUE_CARD" : "UPDATE_CARD", studentId,
                        (createOnly ? "Phát hành thẻ mới: " : "Cập nhật hồ sơ thẻ: ") + studentId + " (" + fullName + ")");
                sendJson(exchange, 200, "{\"saved\":true,\"db\":\"smartcard.db\"}");
            } else if ("DELETE".equalsIgnoreCase(exchange.getRequestMethod())) {
                AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
                if (staff == null) return;
                String sid = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
                boolean revoked = DatabaseManager.revokeCard(sid, "Thu hồi thẻ qua quản trị", staff.username, staff.role);
                if (revoked) {
                    virtualCard.syncCardLockStateFromServer(sid, true, true);
                }
                sendJson(exchange, 200, "{\"deleted\":" + revoked + ",\"revoked\":" + revoked + ",\"studentId\":\"" + escapeJson(sid) + "\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 5. Endpoint for unblocking PIN-locked cards in SQLite (`cards` table)
        server.createContext("/api/cards/unblock", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            if (studentId.isEmpty()) {
                studentId = virtualCard.activeCardId;
            }
            String curStatus = DatabaseManager.getCardStatus(studentId);
            if ("REVOKED".equals(curStatus)) {
                sendJson(exchange, 409, "{\"unblocked\":false,\"errorCode\":\"CARD_REVOKED\",\"message\":\"Thẻ đã bị thu hồi vĩnh viễn. Vui lòng dùng chức năng Cấp lại thẻ mới.\"}");
                return;
            }
            boolean ok = DatabaseManager.unblockCardByPuk(studentId);
            if (ok) {
                virtualCard.syncCardLockStateFromServer(studentId, false, true);
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "UNBLOCK_BY_PUK", studentId,
                        "Mở khóa thẻ bằng PUK: " + studentId);
            }
            sendJson(exchange, 200, "{\"unblocked\":" + ok + ",\"studentId\":\"" + escapeJson(studentId) + "\",\"db\":\"smartcard.db\"}");
        });

        // 5b. Endpoint: Soft-revoke a student card (preserves all academic & financial history)
        server.createContext("/api/cards/revoke", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            String reason = extractJsonString(body, "reason");
            if (studentId.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"revoked\":false,\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            boolean ok = DatabaseManager.revokeCard(studentId, reason, staff.username, staff.role);
            if (!ok) {
                sendJson(exchange, 404, "{\"revoked\":false,\"message\":\"Không tìm thấy thẻ sinh viên " + escapeJson(studentId) + ".\"}");
                return;
            }
            if (studentId != null && !studentId.trim().isEmpty()) {
                virtualCard.syncCardLockStateFromServer(studentId, true, true);
            }
            sendJson(exchange, 200, "{\"revoked\":true,\"studentId\":\"" + escapeJson(studentId) + "\"}");
        });

        // 5c. Endpoint: Re-issue a new physical/virtual card for an existing student
        server.createContext("/api/cards/reissue", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            String modHex = extractJsonString(body, "publicKeyModulusHex");
            String expHex = extractJsonString(body, "publicKeyExponentHex");
            String walletModHex = extractJsonString(body, "walletPublicKeyModulusHex");
            String walletExpHex = extractJsonString(body, "walletPublicKeyExponentHex");
            if (studentId.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"reissued\":false,\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            String newSerial = DatabaseManager.generateCardSerial(studentId);
            String savedSerial = DatabaseManager.reissueCard(
                    studentId, newSerial, modHex, expHex, walletModHex, walletExpHex,
                    staff.username, staff.role);
            if (savedSerial == null) {
                sendJson(exchange, 404, "{\"reissued\":false,\"message\":\"Không tìm thấy hồ sơ sinh viên " + escapeJson(studentId) + ".\"}");
                return;
            }
            virtualCard.resetCardRuntimeStateForReissue(studentId);
            sendJson(exchange, 200, "{\"reissued\":true,\"studentId\":\"" + escapeJson(studentId)
                    + "\",\"cardSerial\":\"" + escapeJson(savedSerial) + "\"}");
        });

        // 5d. Endpoint: Explicit PUK lock/unlock state sync + audit log (works for both PC/SC & virtual cards)
        server.createContext("/api/cards/lock-state", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            boolean locked = extractJsonBoolean(body, "locked", false);
            if (studentId.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"updated\":false,\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            String curStatus = DatabaseManager.getCardStatus(studentId);
            if (curStatus == null) {
                sendJson(exchange, 404, "{\"updated\":false,\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            if ("REVOKED".equals(curStatus)) {
                sendJson(exchange, 409, "{\"updated\":false,\"errorCode\":\"CARD_REVOKED\",\"message\":\"Thẻ đã bị thu hồi vĩnh viễn. Vui lòng Cấp lại thẻ mới.\"}");
                return;
            }
            boolean ok;
            if (locked) {
                ok = DatabaseManager.lockCardByPuk(studentId, staff.username, staff.role);
            } else {
                ok = DatabaseManager.unblockCardByPuk(studentId);
                if (ok) {
                    DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "UNBLOCK_BY_PUK", studentId,
                            "Mở khóa thẻ bằng PUK: " + studentId);
                }
            }
            if (ok) {
                virtualCard.syncCardLockStateFromServer(studentId, locked, false);
            }
            sendJson(exchange, 200, "{\"updated\":" + ok + ",\"locked\":" + locked
                    + ",\"studentId\":\"" + escapeJson(studentId) + "\"}");
        });

        // 5e. Endpoint: Authoritative Admin Counter Cash-In Top-Up
        server.createContext("/api/cards/topup", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            int amount = extractJsonInt(body, "amount", 0);
            String note = extractJsonString(body, "note");
            String walletPin = extractJsonString(body, "walletPin");

            DatabaseManager.TopUpResult r;
            synchronized (BridgeServer.class) {
                if (pcscChannel != null) {
                    r = topUpPhysicalCard(studentId, amount, note, walletPin, staff.username, staff.role);
                } else {
                    r = DatabaseManager.topUpCardWallet(studentId, amount, note, staff.username, staff.role);
                    if (r.ok && r.studentId.equalsIgnoreCase(virtualCard.activeCardId)) {
                        virtualCard.walletBalance = r.balanceAfter;
                    }
                }
            }
            if (!r.ok) {
                sendJson(exchange, r.httpStatus, String.format(
                        "{\"ok\":false,\"errorCode\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(r.errorCode), escapeJson(r.message)));
                return;
            }
            sendJson(exchange, 200, String.format(
                    "{\"ok\":true,\"studentId\":\"%s\",\"balanceBefore\":%d,\"balanceAfter\":%d,\"txRef\":\"%s\",\"message\":\"%s\"}",
                    escapeJson(r.studentId), r.balanceBefore, r.balanceAfter,
                    escapeJson(r.txRef), escapeJson(r.message)));
        });

        // 5f. Endpoint: Full card detail (card profile + wallet txns + loans + attendance + audit)
        server.createContext("/api/cards/detail", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/cards/detail".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String studentId = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
            if (studentId.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            String detailJson = DatabaseManager.getCardDetailJson(studentId);
            if (detailJson == null) {
                sendJson(exchange, 404, "{\"error\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            sendJson(exchange, 200, detailJson);
        });

        // 5g. Endpoint: Verify RSA-1024 signed Student Identity QR (`SSID2|studentId|ts|nonce|sigBase64Url`)
        server.createContext("/api/identity/verify-qr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/identity/verify-qr".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String qrPayload = extractJsonString(body, "qrPayload").trim();
            if (qrPayload.isEmpty()) {
                sendJson(exchange, 400, "{\"valid\":false,\"status\":\"BAD_REQUEST\",\"message\":\"Thiếu dữ liệu mã QR.\"}");
                return;
            }
            String[] parts = qrPayload.split("\\|", -1);
            if (parts.length != 5 || !"SSID2".equals(parts[0]) || parts[1].trim().isEmpty()
                    || parts[3].trim().isEmpty() || parts[4].trim().isEmpty()) {
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"INVALID_FORMAT\",\"message\":\"Định dạng QR định danh không hợp lệ (yêu cầu SSID2).\"}");
                return;
            }
            String studentId = parts[1].trim();
            String nonce = parts[3].trim();
            long tsSec;
            try {
                tsSec = Long.parseLong(parts[2].trim());
            } catch (NumberFormatException e) {
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"INVALID_FORMAT\",\"message\":\"Dấu thời gian QR không hợp lệ.\"}");
                return;
            }
            byte[] sigBytes;
            try {
                sigBytes = Base64.getUrlDecoder().decode(parts[4].trim());
            } catch (IllegalArgumentException e) {
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"INVALID_SIGNATURE\",\"message\":\"Mã QR định danh bị lỗi, không đọc được.\"}");
                return;
            }
            if (sigBytes.length != 128) {
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"INVALID_SIGNATURE\",\"message\":\"Mã QR định danh bị lỗi, không đọc được.\"}");
                return;
            }

            long nowSec = System.currentTimeMillis() / 1000L;
            if (tsSec > nowSec + 15L || (nowSec - tsSec) > 120L) {
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", studentId,
                        "Từ chối mã QR định danh: đã hết hiệu lực");
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"QR_EXPIRED\",\"studentId\":\""
                        + escapeJson(studentId) + "\",\"message\":\"Mã QR định danh đã hết hiệu lực quá 120 giây.\"}");
                return;
            }

            DatabaseManager.CardVerifyMeta meta = DatabaseManager.getCardVerifyMeta(studentId);
            if (meta == null) {
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", studentId,
                        "Từ chối mã QR định danh: không có thẻ này trên hệ thống");
                sendJson(exchange, 200, "{\"valid\":false,\"status\":\"NOT_FOUND\",\"studentId\":\""
                        + escapeJson(studentId) + "\",\"message\":\"Không tìm thấy thẻ sinh viên " + escapeJson(studentId) + ".\"}");
                return;
            }
            if ("DB_ERROR".equals(meta.effectiveStatus)) {
                sendJson(exchange, 500, "{\"valid\":false,\"status\":\"DB_ERROR\",\"message\":\"Máy chủ không kiểm tra được thẻ. Vui lòng thử lại.\"}");
                return;
            }

            if (!"ACTIVE".equals(meta.effectiveStatus)) {
                String msg = "REVOKED".equals(meta.effectiveStatus)
                        ? ("Thẻ đã bị thu hồi" + (meta.revokeReason.isEmpty() ? "" : ": " + meta.revokeReason))
                        : ("EXPIRED".equals(meta.effectiveStatus) ? "Thẻ đã hết hạn sử dụng" : "Thẻ đang bị khóa PIN");
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", meta.studentId,
                        "Từ chối mã QR định danh: " + msg);
                sendJson(exchange, 200, String.format(
                        "{\"valid\":false,\"status\":\"%s\",\"studentId\":\"%s\",\"fullName\":\"%s\","
                                + "\"className\":\"%s\",\"department\":\"%s\",\"cardSerial\":\"%s\","
                                + "\"cardStatus\":\"%s\",\"message\":\"%s\"}",
                        escapeJson(meta.effectiveStatus), escapeJson(meta.studentId), escapeJson(meta.fullName),
                        escapeJson(meta.className), escapeJson(meta.department), escapeJson(meta.cardSerial),
                        escapeJson(meta.effectiveStatus), escapeJson(msg)));
                return;
            }

            String unsigned = parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + parts[3];
            boolean sigValid = verifyIdentityQrSignature(
                    meta.studentId, unsigned.getBytes(StandardCharsets.UTF_8), sigBytes);
            if (!sigValid) {
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", meta.studentId,
                        "Cảnh báo: mã QR định danh không phải do thẻ này tạo");
                sendJson(exchange, 200, String.format(
                        "{\"valid\":false,\"status\":\"INVALID_SIGNATURE\",\"studentId\":\"%s\",\"fullName\":\"%s\","
                                + "\"cardSerial\":\"%s\",\"cardStatus\":\"%s\","
                                + "\"message\":\"CẢNH BÁO: Mã QR này không phải do thẻ đã đăng ký tạo ra!\"}",
                        escapeJson(meta.studentId), escapeJson(meta.fullName),
                        escapeJson(meta.cardSerial), escapeJson(meta.effectiveStatus)));
                return;
            }

            consumedIdentityQrNonces.entrySet().removeIf(e -> e.getValue() < nowSec);
            String nonceKey = meta.studentId.toUpperCase(Locale.ROOT) + "|" + nonce;
            if (consumedIdentityQrNonces.putIfAbsent(nonceKey, tsSec + 120L) != null) {
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", meta.studentId,
                        "Từ chối mã QR định danh: đã được quét trước đó");
                sendJson(exchange, 200, String.format(
                        "{\"valid\":false,\"status\":\"QR_REPLAYED\",\"studentId\":\"%s\",\"fullName\":\"%s\","
                                + "\"cardSerial\":\"%s\",\"cardStatus\":\"%s\","
                                + "\"message\":\"Mã QR định danh này đã được quét trước đó. Vui lòng đợi mã QR mới sau 30 giây.\"}",
                        escapeJson(meta.studentId), escapeJson(meta.fullName),
                        escapeJson(meta.cardSerial), escapeJson(meta.effectiveStatus)));
                return;
            }

            DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "VERIFY_IDENTITY_QR", meta.studentId,
                    "Thẻ sinh viên hợp lệ");
            sendJson(exchange, 200, String.format(
                    "{\"valid\":true,\"status\":\"VALID\",\"studentId\":\"%s\",\"fullName\":\"%s\","
                            + "\"className\":\"%s\",\"department\":\"%s\",\"cardSerial\":\"%s\","
                            + "\"cardStatus\":\"%s\",\"labAccessGranted\":%s,"
                            + "\"message\":\"Thẻ sinh viên hợp lệ.\"}",
                    escapeJson(meta.studentId), escapeJson(meta.fullName), escapeJson(meta.className),
                    escapeJson(meta.department), escapeJson(meta.cardSerial), escapeJson(meta.effectiveStatus),
                    meta.labAccessGranted));
        });

        // 5h. Endpoint: Student PIN change completion & forced PIN change status
        server.createContext("/api/cards/pin-status", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/cards/pin-status".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String studentId = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
            if (studentId.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"MISSING_STUDENT_ID\"}");
                return;
            }
            boolean isAdmin = hasValidAdminSession(exchange);
            boolean isActiveReaderCard = virtualCard != null && virtualCard.activeCardId != null
                    && studentId.trim().equalsIgnoreCase(virtualCard.activeCardId);
            if (!isAdmin && !isActiveReaderCard) {
                sendJson(exchange, 403, "{\"error\":\"FORBIDDEN\",\"message\":\"Chỉ có thể kiểm tra trạng thái PIN cho thẻ đang gắn trên đầu đọc hoặc với phiên quản trị.\"}");
                return;
            }
            String json = DatabaseManager.getCardPinStatusJson(studentId);
            if (json == null) {
                sendJson(exchange, 404, "{\"error\":\"CARD_NOT_FOUND\"}");
                return;
            }
            sendJson(exchange, 200, json);
        });

        server.createContext("/api/cards/pin-changed", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/cards/pin-changed".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId").trim();
            long tsSec = extractJsonLong(body, "timestampSeconds", 0L);
            String sigHex = extractJsonString(body, "rsaSignatureHex").replaceAll("[^0-9A-Fa-f]", "");
            if (studentId.isEmpty() || tsSec <= 0L || sigHex.length() != 256) {
                sendJson(exchange, 400, "{\"updated\":false,\"errorCode\":\"MISSING_CARD_PROOF\",\"message\":\"Thiếu xác nhận đổi PIN từ thẻ. Vui lòng thử lại.\"}");
                return;
            }
            long nowSec = System.currentTimeMillis() / 1000L;
            if (tsSec > nowSec + 15L || (nowSec - tsSec) > 120L) {
                sendJson(exchange, 400, "{\"updated\":false,\"errorCode\":\"TIMESTAMP_EXPIRED\",\"message\":\"Xác nhận đổi PIN từ thẻ đã hết hiệu lực. Vui lòng thử lại.\"}");
                return;
            }
            String st = DatabaseManager.getCardStatus(studentId);
            if ("REVOKED".equals(st) || "EXPIRED".equals(st) || "PIN_LOCKED".equals(st)) {
                sendJson(exchange, 403, "{\"updated\":false,\"errorCode\":\"CARD_" + st + "\",\"message\":\"" + blockedCardMessage(st) + "\"}");
                return;
            }
            byte[] sigBytes = hexToBytes(sigHex);
            byte[] proofPayload = ("PIN_CHANGED|" + studentId + "|" + tsSec).getBytes(StandardCharsets.UTF_8);
            if (!verifyIdentityQrSignature(studentId, proofPayload, sigBytes)) {
                sendJson(exchange, 403, "{\"updated\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được thẻ khi đổi PIN.\"}");
                return;
            }
            consumedPinChangeProofs.entrySet().removeIf(e -> e.getValue() < nowSec);
            String proofKey = studentId.toUpperCase(Locale.ROOT) + "|" + sigHex;
            if (consumedPinChangeProofs.putIfAbsent(proofKey, tsSec + 120L) != null) {
                sendJson(exchange, 409, "{\"updated\":false,\"errorCode\":\"PIN_PROOF_REPLAYED\",\"message\":\"Chứng từ xác nhận đổi PIN này đã được sử dụng.\"}");
                return;
            }
            boolean updated = DatabaseManager.markPinChanged(studentId, sigHex);
            if (!updated) {
                sendJson(exchange, 404, "{\"updated\":false,\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            sendJson(exchange, 200, "{\"updated\":true,\"mustChangePin\":false,\"studentId\":\""
                    + escapeJson(studentId) + "\"}");
        });

        // 6. Endpoint for Attendance History in SQLite (`attendance_logs` table)
        server.createContext("/api/attendance", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String studentIdFilter = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
                sendJson(exchange, 200, DatabaseManager.getAttendanceJsonByStudent(studentIdFilter.isEmpty() ? null : studentIdFilter));
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"USE_VERIFIED_CHECKIN\",\"message\":\"Vui lòng sử dụng /api/attendance/checkin gắn với phiên điểm danh đang mở.\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 6a. Endpoint: List semester courses (`courses` table)
        server.createContext("/api/courses", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/courses".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, DatabaseManager.getAllCoursesJson());
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 6b. Endpoint: Open or list Lecturer Attendance Sessions
        server.createContext("/api/attendance/sessions", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/sessions".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER");
            if (staff == null) return;
            long nowSec = System.currentTimeMillis() / 1000L;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                List<DatabaseManager.AttendanceSession> sessions = DatabaseManager.getAllAttendanceSessions();
                StringBuilder sb = new StringBuilder();
                sb.append("{\"serverNowSec\":").append(nowSec).append(",\"sessions\":[");
                for (int i = 0; i < sessions.size(); i++) {
                    if (i > 0) sb.append(",");
                    sb.append(formatSessionJson(sessions.get(i), nowSec));
                }
                sb.append("]}");
                sendJson(exchange, 200, sb.toString());
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                String body = readBody(exchange);
                String courseCode = extractJsonString(body, "courseCode");
                int durationMinutes = extractJsonInt(body, "durationMinutes", 15);
                int rotationSeconds = extractJsonInt(body, "rotationSeconds", 20);
                if (courseCode.isEmpty()) {
                    sendJson(exchange, 400, "{\"opened\":false,\"message\":\"Vui lòng chọn mã học phần.\"}");
                    return;
                }
                DatabaseManager.AttendanceSession created = DatabaseManager.openAttendanceSession(
                        courseCode, durationMinutes, rotationSeconds);
                if (created == null) {
                    sendJson(exchange, 404, "{\"opened\":false,\"message\":\"Không tìm thấy học phần " + escapeJson(courseCode) + ".\"}");
                    return;
                }
                nowSec = System.currentTimeMillis() / 1000L;
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "OPEN_ATT_SESSION", "",
                        "Mở phiên điểm danh #" + created.id + " môn " + created.courseCode);
                sendJson(exchange, 200, "{\"opened\":true,\"serverNowSec\":" + nowSec
                        + ",\"session\":" + formatSessionJson(created, nowSec) + "}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 6c. Endpoint: Close an Attendance Session
        server.createContext("/api/attendance/sessions/close", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/sessions/close".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            int sessionId = extractJsonInt(body, "sessionId", 0);
            boolean closed = DatabaseManager.closeAttendanceSession(sessionId);
            if (closed) {
                DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "CLOSE_ATT_SESSION", "",
                        "Đóng phiên điểm danh #" + sessionId);
            }
            sendJson(exchange, 200, "{\"closed\":" + closed + ",\"sessionId\":" + sessionId + "}");
        });

        // 6d. Endpoint: Live Session Roster for Lecturer Dashboard
        server.createContext("/api/attendance/sessions/roster", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/sessions/roster".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String sidParam = getQueryParam(exchange.getRequestURI().getQuery(), "sessionId");
            int sessionId = parseIntSafe(sidParam, 0);
            sendJson(exchange, 200, DatabaseManager.getSessionRosterJson(sessionId));
        });

        // 6e. Endpoint: Render rotating HMAC-SHA256 QR as crisp inline SVG (offline, zero CDN, staff-authenticated)
        server.createContext("/api/attendance/session-qr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/session-qr".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String sidParam = getQueryParam(exchange.getRequestURI().getQuery(), "sessionId");
            int sessionId = parseIntSafe(sidParam, 0);
            DatabaseManager.AttendanceSession session = DatabaseManager.getAttendanceSessionById(sessionId);
            long nowSec = System.currentTimeMillis() / 1000L;
            if (session == null || !"OPEN".equalsIgnoreCase(session.status) || nowSec >= session.expiresAt) {
                sendJson(exchange, 404, "{\"error\":\"SESSION_CLOSED\",\"message\":\"Phiên điểm danh không tồn tại hoặc đã đóng.\"}");
                return;
            }
            int rot = Math.max(10, session.rotationSeconds);
            long slot = nowSec / rot;
            String qrContent = buildSessionQrPayload(session, slot);
            String svg = renderQrSvg(qrContent, 280);
            byte[] bytes = svg.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "image/svg+xml; charset=utf-8");
            exchange.getResponseHeaders().set("Cache-Control", "no-store, no-cache, must-revalidate");
            exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        // 6f. Endpoint: Student active open sessions filtered by `enrollments`
        server.createContext("/api/attendance/active-sessions", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/active-sessions".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String studentId = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
            if (studentId.isEmpty()) {
                studentId = virtualCard.activeCardId;
            }
            long nowSec = System.currentTimeMillis() / 1000L;
            List<DatabaseManager.AttendanceSession> active = DatabaseManager.getActiveSessionsForStudent(studentId);
            String enrolledCoursesJson = DatabaseManager.getEnrolledCoursesJson(studentId);

            StringBuilder sb = new StringBuilder();
            sb.append("{")
                    .append("\"studentId\":\"").append(escapeJson(studentId)).append("\",")
                    .append("\"serverNowSec\":").append(nowSec).append(",")
                    .append("\"enrolledCourses\":").append(enrolledCoursesJson).append(",")
                    .append("\"activeSessions\":[");
            for (int i = 0; i < active.size(); i++) {
                if (i > 0) sb.append(",");
                DatabaseManager.AttendanceSession s = active.get(i);
                DatabaseManager.SessionCheckInInfo info = DatabaseManager.getStudentSessionCheckInInfo(s.id, studentId);
                boolean checkedIn = info != null;
                long remSession = Math.max(0L, s.expiresAt - nowSec);
                sb.append("{")
                        .append("\"sessionId\":").append(s.id).append(",")
                        .append("\"courseCode\":\"").append(escapeJson(s.courseCode)).append("\",")
                        .append("\"courseName\":\"").append(escapeJson(s.courseName)).append("\",")
                        .append("\"room\":\"").append(escapeJson(s.room)).append("\",")
                        .append("\"lecturerName\":\"").append(escapeJson(s.lecturerName)).append("\",")
                        .append("\"openedAt\":").append(s.openedAt).append(",")
                        .append("\"expiresAt\":").append(s.expiresAt).append(",")
                        .append("\"remainingSessionSec\":").append(remSession).append(",")
                        .append("\"rotationSeconds\":").append(s.rotationSeconds).append(",")
                        .append("\"alreadyCheckedIn\":").append(checkedIn).append(",")
                        .append("\"checkedInAt\":").append(checkedIn ? info.timestampSeconds : 0L).append(",")
                        .append("\"checkinMethod\":\"").append(escapeJson(checkedIn ? info.checkinMethod : "")).append("\"")
                        .append("}");
            }
            sb.append("]}");
            sendJson(exchange, 200, sb.toString());
        });

        // 6g. Endpoint: 4-Layer Pre-check before sending INS 0x31 APDU to smart card
        server.createContext("/api/attendance/precheck", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/precheck".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            int sessionId = extractJsonInt(body, "sessionId", 0);
            String method = extractJsonString(body, "method");
            String qrPayload = extractJsonString(body, "qrPayload");
            String otpCode = extractJsonString(body, "otpCode");
            if (studentId.isEmpty()) {
                studentId = virtualCard.activeCardId;
            }

            long nowSec = System.currentTimeMillis() / 1000L;
            AttendancePrecheckResult v = validateAttendancePreconditions(
                    studentId, sessionId, method, qrPayload, otpCode, nowSec);
            if (!v.ok) {
                String errJson = String.format(
                        "{\"ok\":false,\"errorCode\":\"%s\",\"message\":\"%s\",\"serverNowSec\":%d}",
                        escapeJson(v.errorCode), escapeJson(v.message), nowSec);
                sendJson(exchange, v.httpStatus, errJson);
                return;
            }
            String okJson = String.format(
                    "{\"ok\":true,\"sessionId\":%d,\"courseCode\":\"%s\",\"courseName\":\"%s\","
                            + "\"timeSlot\":%d,\"serverNowSec\":%d}",
                    v.session.id, escapeJson(v.session.courseCode), escapeJson(v.session.courseName),
                    v.resolvedTimeSlot, nowSec);
            sendJson(exchange, 200, okJson);
        });

        // 6h. Endpoint: 5-Layer Verified Attendance Check-In (Session + Enrollment + Anti-Replay + Unique + RSA-1024)
        server.createContext("/api/attendance/checkin", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/checkin".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            int sessionId = extractJsonInt(body, "sessionId", 0);
            String method = extractJsonString(body, "method");
            String qrPayload = extractJsonString(body, "qrPayload");
            String otpCode = extractJsonString(body, "otpCode");
            long clientTimeSlot = extractJsonLong(body, "timeSlot", 0L);
            long timestampSeconds = extractJsonLong(body, "timestampSeconds", 0L);
            String sigHex = extractJsonString(body, "rsaSignatureHex");

            long nowSec = System.currentTimeMillis() / 1000L;
            if (studentId.isEmpty()) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }

            AttendancePrecheckResult v = validateAttendancePreconditions(
                    studentId, sessionId, method, qrPayload, otpCode, nowSec);
            if (!v.ok) {
                String errJson = String.format(
                        "{\"ok\":false,\"errorCode\":\"%s\",\"message\":\"%s\",\"serverNowSec\":%d}",
                        escapeJson(v.errorCode), escapeJson(v.message), nowSec);
                sendJson(exchange, v.httpStatus, errJson);
                return;
            }

            if (timestampSeconds <= 0 || Math.abs(nowSec - timestampSeconds) > 300) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"TIMESTAMP_EXPIRED\",\"message\":\"Thời gian giao dịch không hợp lệ hoặc đã quá hạn.\"}");
                return;
            }

            String normMethod = method != null ? method.trim().toUpperCase(Locale.ROOT) : "";
            if ("QR_SCAN".equals(normMethod) && clientTimeSlot != v.resolvedTimeSlot) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"QR_SLOT_MISMATCH\",\"message\":\"Khung thời gian QR không khớp với chữ ký.\"}");
                return;
            }

            byte[] canonicalPayload = buildCanonicalAttendancePayload(
                    v.session.id, (int) timestampSeconds, (int) v.resolvedTimeSlot);
            boolean rsaVerified = verifyAttendanceSignatureOnServer(studentId, canonicalPayload, sigHex);
            if (!rsaVerified) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được thẻ sinh viên. Vui lòng đăng nhập lại bằng thẻ.\"}");
                return;
            }

            DatabaseManager.CheckInCommitResult commit = DatabaseManager.insertVerifiedSessionAttendance(
                    v.session.id, studentId, v.session.courseCode, v.session.courseName,
                    timestampSeconds, sigHex.replaceAll("\\s+", ""), normMethod);

            if (commit.duplicate) {
                sendJson(exchange, 409, "{\"ok\":false,\"errorCode\":\"ALREADY_CHECKED_IN\",\"message\":\"Bạn đã điểm danh buổi học này rồi.\"}");
                return;
            }
            if (!commit.saved) {
                sendJson(exchange, 500, "{\"ok\":false,\"errorCode\":\"DB_ERROR\",\"message\":\"" + escapeJson(commit.errorMessage) + "\"}");
                return;
            }

            String okResp = String.format(
                    "{\"ok\":true,\"saved\":true,\"verifiedByServer\":true,\"sessionId\":%d,"
                            + "\"courseCode\":\"%s\",\"courseName\":\"%s\",\"method\":\"%s\","
                            + "\"attendanceCount\":%d,\"trainingScore\":%d,"
                            + "\"message\":\"Điểm danh thành công!\"}",
                    v.session.id,
                    escapeJson(v.session.courseCode),
                    escapeJson(v.session.courseName),
                    escapeJson(normMethod),
                    commit.attendanceCount,
                    commit.trainingScore);
            sendJson(exchange, 200, okResp);
        });

        // 7. Endpoint for Library Book Loans in SQLite (`book_loans` table)
        server.createContext("/api/books", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, DatabaseManager.getAllBooksJson());
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                String body = readBody(exchange);
                int bookCode = extractJsonInt(body, "bookCode", 0x0102);
                String studentId = extractJsonString(body, "studentId");
                String bookTitle = extractJsonString(body, "bookTitle");
                String author = extractJsonString(body, "author");
                boolean borrowed = extractJsonBoolean(body, "borrowed", false);
                long ts = extractJsonLong(body, "timestampSeconds", System.currentTimeMillis() / 1000L);
                String sigHex = extractJsonString(body, "rsaSignatureHex");

                String targetSid = studentId.isEmpty() ? virtualCard.activeCardId : studentId;
                String cardStatus = DatabaseManager.getCardStatus(targetSid);
                if (cardStatus == null) {
                    sendJson(exchange, 404, "{\"saved\":false,\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                    return;
                }
                if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                    sendJson(exchange, 403, "{\"saved\":false,\"errorCode\":\"CARD_" + cardStatus
                            + "\",\"message\":\"Thẻ sinh viên đã bị thu hồi hoặc hết hạn, không thể giao dịch thư viện.\"}");
                    return;
                }

                byte[] bookPayload = new byte[]{
                        (byte) ((bookCode >> 8) & 0xFF),
                        (byte) (bookCode & 0xFF),
                        (byte) ((ts >> 24) & 0xFF),
                        (byte) ((ts >> 16) & 0xFF),
                        (byte) ((ts >> 8) & 0xFF),
                        (byte) (ts & 0xFF)
                };
                if (!verifyAttendanceSignatureOnServer(targetSid, bookPayload, sigHex)) {
                    sendJson(exchange, 403, "{\"saved\":false,\"verifiedByServer\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được thẻ cho giao dịch thư viện.\"}");
                    return;
                }

                long dueTs = borrowed ? (ts + 14L * 86400L) : 0L;
                boolean ok = DatabaseManager.updateBookLoan(
                        bookCode,
                        targetSid,
                        bookTitle, author, borrowed, ts, dueTs, sigHex, true);
                if (ok) {
                    libraryEventId = System.currentTimeMillis();
                }
                sendJson(exchange, 200, "{\"saved\":" + ok + ",\"db\":\"smartcard.db\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 7a. Library Kiosk Card Reader status & real APDU transaction endpoint (Cách 1)
        server.createContext("/api/library/status", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LIBRARIAN");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String activeId = virtualCard.activeCardId != null ? virtualCard.activeCardId : "";
            boolean locked = DatabaseManager.isCardLocked(activeId) || virtualCard.adminLocked;
            String json = "{"
                    + "\"reader\":\"" + escapeJson(activeReaderName) + "\","
                    + "\"activeStudentId\":\"" + escapeJson(activeId) + "\","
                    + "\"activeStudentInfo\":\"" + escapeJson(virtualCard.activeInfoUtf8) + "\","
                    + "\"cardLocked\":" + locked + ","
                    + "\"libraryEventId\":" + libraryEventId + ","
                    + "\"books\":" + DatabaseManager.getAllBooksJson()
                    + "}";
            sendJson(exchange, 200, json);
        });

        server.createContext("/api/library/kiosk-transact", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(java.util.Locale.US);
            int bookCode = extractJsonInt(body, "bookCode", 0);
            String pinInput = extractJsonString(body, "pin").trim();
            if (!pinInput.isEmpty() && !pinInput.matches(CARD_PIN_PATTERN)) {
                sendJson(exchange, 400, "{\"success\":false,\"message\":\"Mã PIN thẻ phải gồm đúng 6 chữ số.\"}");
                return;
            }

            if (!"BORROW".equals(action) && !"RETURN".equals(action)) {
                sendJson(exchange, 400, "{\"success\":false,\"message\":\"Hành động không hợp lệ (chỉ hỗ trợ BORROW hoặc RETURN).\"}");
                return;
            }
            boolean isBorrow = "BORROW".equals(action);

            String activeStudentId = virtualCard.activeCardId != null ? virtualCard.activeCardId.trim() : "";
            if (activeStudentId.isEmpty()) {
                sendJson(exchange, 200, "{\"success\":false,\"message\":\"Chưa có thẻ sinh viên nào gắn trên đầu đọc.\"}");
                return;
            }
            String cardStatus = DatabaseManager.getCardStatus(activeStudentId);
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                sendJson(exchange, 200, "{\"success\":false,\"message\":\"Thẻ (" + escapeJson(activeStudentId) + ") đã " + ("REVOKED".equals(cardStatus) ? "bị thu hồi" : "hết hạn") + ", không thể mượn/trả sách.\"}");
                return;
            }

            DatabaseManager.BookRecord book = DatabaseManager.getBookByCode(bookCode);
            if (book == null) {
                sendJson(exchange, 200, "{\"success\":false,\"message\":\"Không tìm thấy sách mã 0x" + String.format("%04X", bookCode) + " trong thư viện.\"}");
                return;
            }
            if (isBorrow && book.borrowed) {
                if (activeStudentId.equalsIgnoreCase(book.studentId)) {
                    sendJson(exchange, 200, "{\"success\":false,\"message\":\"Thẻ hiện tại (" + escapeJson(activeStudentId) + ") đang mượn cuốn sách này rồi.\"}");
                } else {
                    sendJson(exchange, 200, "{\"success\":false,\"message\":\"Sách đang được sinh viên " + escapeJson(book.studentId) + " mượn.\"}");
                }
                return;
            }
            if (!isBorrow && (!book.borrowed || !activeStudentId.equalsIgnoreCase(book.studentId))) {
                sendJson(exchange, 200, "{\"success\":false,\"message\":\"Thẻ hiện tại (" + escapeJson(activeStudentId) + ") không đứng tên mượn cuốn sách này.\"}");
                return;
            }

            String pinToUse = pinInput;
            if (pinToUse.isEmpty()) {
                String dbPin = DatabaseManager.getCardDefaultPin(activeStudentId);
                pinToUse = (dbPin != null && !dbPin.isEmpty()) ? dbPin : "123456";
            }

            List<String> apduTrace = new ArrayList<>();
            long ts = System.currentTimeMillis() / 1000L;
            byte[] payload = new byte[]{
                    (byte) ((bookCode >> 8) & 0xFF),
                    (byte) (bookCode & 0xFF),
                    (byte) ((ts >> 24) & 0xFF),
                    (byte) ((ts >> 16) & 0xFF),
                    (byte) ((ts >> 8) & 0xFF),
                    (byte) (ts & 0xFF)
            };
            byte[] sigBytes;
            int chipBorrowedCount = 0;
            StringBuilder chipCodesJson = new StringBuilder("[");

            synchronized (BridgeServer.class) {
                // 1. SELECT SmartCampusApplet (AID ...06 01)
                byte[] selectCmd = hexToBytes("00A404000AA00000006203010C060100");
                byte[] selectResp = transmitApdu(selectCmd);
                int selectSw = extractSw(selectResp);
                apduTrace.add(formatApduTraceLine("SELECT SmartCampusApplet", selectCmd, selectResp));
                if (selectSw != 0x9000) {
                    String swHex = String.format("%04X", selectSw);
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, swHex,
                            "Đầu đọc không chọn được SmartCampusApplet (SW=" + swHex + ").", apduTrace));
                    return;
                }

                // 2. VERIFY PIN (INS 0x10)
                byte[] pinBytes = pinToUse.getBytes(StandardCharsets.UTF_8);
                byte[] verifyCmd = new byte[5 + pinBytes.length];
                verifyCmd[0] = (byte) 0x80;
                verifyCmd[1] = (byte) 0x10;
                verifyCmd[2] = 0x00;
                verifyCmd[3] = 0x00;
                verifyCmd[4] = (byte) pinBytes.length;
                System.arraycopy(pinBytes, 0, verifyCmd, 5, pinBytes.length);
                byte[] verifyResp = transmitApdu(verifyCmd);
                int verifySw = extractSw(verifyResp);
                apduTrace.add(formatApduTraceLine("VERIFY PIN (INS 0x10)", verifyCmd, verifyResp));
                if (verifySw == 0x6983 || verifySw == 0x6982) {
                    String swHex = String.format("%04X", verifySw);
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Thẻ đang bị khóa PIN/PUK.", apduTrace));
                    return;
                }
                if ((verifySw & 0xFFF0) == 0x63C0) {
                    String swHex = String.format("%04X", verifySw);
                    int triesLeft = verifySw & 0x0F;
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Sai mã PIN, còn " + triesLeft + " lần thử.", apduTrace));
                    return;
                }
                if (verifySw != 0x9000) {
                    String swHex = String.format("%04X", verifySw);
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Xác thực PIN thất bại.", apduTrace));
                    return;
                }

                // 3. BORROW (INS 0x31, P1=0x02) or RETURN (INS 0x32, P1=0x01)
                byte[] txCmd = new byte[12];
                txCmd[0] = (byte) 0x80;
                txCmd[1] = (byte) (isBorrow ? 0x31 : 0x32);
                txCmd[2] = (byte) (isBorrow ? 0x02 : 0x01);
                txCmd[3] = 0x00;
                txCmd[4] = 0x06;
                System.arraycopy(payload, 0, txCmd, 5, 6);
                txCmd[11] = 0x00;
                byte[] txResp = transmitApdu(txCmd);
                int txSw = extractSw(txResp);
                apduTrace.add(formatApduTraceLine(isBorrow ? "BORROW BOOK (INS 0x31 P1=02)" : "RETURN BOOK (INS 0x32 P1=01)", txCmd, txResp));
                if (txSw == 0x6A84) {
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, "6A84",
                            "CHIP TỪ CHỐI (SW=6A84): Thẻ đã đạt hạn mức tối đa 5/5 cuốn trong EEPROM!", apduTrace));
                    return;
                }
                if (txSw != 0x9000) {
                    String swHex = String.format("%04X", txSw);
                    sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Không thể thực hiện giao dịch trên thẻ.", apduTrace));
                    return;
                }

                sigBytes = txResp.length >= 2 ? Arrays.copyOf(txResp, txResp.length - 2) : new byte[0];

                // 5. Read EEPROM status (INS 0x30) to confirm updated on-chip book list
                byte[] statusCmd = new byte[]{(byte) 0x80, 0x30, 0x00, 0x00, 0x00};
                byte[] statusResp = transmitApdu(statusCmd);
                int statusSw = extractSw(statusResp);
                apduTrace.add(formatApduTraceLine("READ EEPROM STATUS (INS 0x30)", statusCmd, statusResp));
                if (statusSw == 0x9000 && statusResp.length >= 8) {
                    byte[] statusData = Arrays.copyOf(statusResp, statusResp.length - 2);
                    chipBorrowedCount = statusData[5] & 0xFF;
                    int offset = 6;
                    boolean firstCode = true;
                    for (int i = 0; i < chipBorrowedCount && offset + 1 < statusData.length; i++) {
                        int code = ((statusData[offset] & 0xFF) << 8) | (statusData[offset + 1] & 0xFF);
                        if (!firstCode) chipCodesJson.append(",");
                        firstCode = false;
                        chipCodesJson.append("\"").append(String.format("0x%04X", code)).append("\"");
                        offset += 2;
                    }
                }
                chipCodesJson.append("]");
            }

            String sigHex = bytesToHex(sigBytes);
            // 4. Verify RSA-1024 signature on server
            boolean rsaVerified = verifyAttendanceSignatureOnServer(activeStudentId, payload, sigHex);
            if (!rsaVerified) {
                sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, "RSA_INVALID",
                        "Chữ ký RSA-1024 từ thẻ không hợp lệ, giao dịch bị từ chối.", apduTrace));
                return;
            }

            // 6. Persist to SQLite & notify polling clients
            long dueTs = isBorrow ? (ts + 14L * 86400L) : 0L;
            DatabaseManager.updateBookLoan(
                    bookCode, activeStudentId, book.bookTitle, book.author,
                    isBorrow, ts, dueTs, sigHex, true);
            libraryEventId = System.currentTimeMillis();

            String msg = (isBorrow ? "Mượn sách thành công qua đầu đọc: " : "Trả sách thành công qua đầu đọc: ")
                    + book.bookTitle + " (" + (rsaVerified ? "RSA-1024 hợp lệ" : "Đã ký trên chip") + ")";
            StringBuilder traceJson = new StringBuilder("[");
            for (int i = 0; i < apduTrace.size(); i++) {
                if (i > 0) traceJson.append(",");
                traceJson.append("\"").append(escapeJson(apduTrace.get(i))).append("\"");
            }
            traceJson.append("]");

            String okJson = "{"
                    + "\"success\":true,"
                    + "\"action\":\"" + action + "\","
                    + "\"bookCode\":" + bookCode + ","
                    + "\"bookTitle\":\"" + escapeJson(book.bookTitle) + "\","
                    + "\"studentId\":\"" + escapeJson(activeStudentId) + "\","
                    + "\"reader\":\"" + escapeJson(activeReaderName) + "\","
                    + "\"swHex\":\"9000\","
                    + "\"rsaVerified\":" + rsaVerified + ","
                    + "\"rsaSignatureHex\":\"" + escapeJson(sigHex) + "\","
                    + "\"timestampSeconds\":" + ts + ","
                    + "\"dueTimestampSeconds\":" + dueTs + ","
                    + "\"chipBorrowedCount\":" + chipBorrowedCount + ","
                    + "\"chipBorrowedCodes\":" + chipCodesJson + ","
                    + "\"libraryEventId\":" + libraryEventId + ","
                    + "\"apduTrace\":" + traceJson + ","
                    + "\"message\":\"" + escapeJson(msg) + "\""
                    + "}";
            sendJson(exchange, 200, okJson);
        });

        // 7b. Endpoint for E-Wallet Transactions in SQLite (`wallet_transactions` & `cards.wallet_balance`)
        server.createContext("/api/wallet", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String query = exchange.getRequestURI().getQuery();
                String studentIdFilter = null;
                if (query != null && query.startsWith("studentId=")) {
                    studentIdFilter = query.substring("studentId=".length());
                }
                sendJson(exchange, 200, DatabaseManager.getWalletTransactionsJsonByStudent(studentIdFilter));
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                String body = readBody(exchange);
                String studentId = extractJsonString(body, "studentId");
                String txType = extractJsonString(body, "txType");
                int amount = extractJsonInt(body, "amount", 0);
                int balanceBefore = extractJsonInt(body, "balanceBefore", 0);
                int balanceAfter = extractJsonInt(body, "balanceAfter", virtualCard.walletBalance);
                String txRef = extractJsonString(body, "txRef");
                String counterparty = extractJsonString(body, "counterparty");
                String description = extractJsonString(body, "description");
                long ts = extractJsonLong(body, "timestampSeconds", System.currentTimeMillis() / 1000L);
                String sigHex = extractJsonString(body, "rsaSignatureHex");

                String resolvedStudentId = studentId.isEmpty() ? virtualCard.activeCardId : studentId;
                String cardStatus = DatabaseManager.getCardStatus(resolvedStudentId);
                if (cardStatus == null) {
                    sendJson(exchange, 404, "{\"saved\":false,\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                    return;
                }
                if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                    sendJson(exchange, 403, "{\"saved\":false,\"errorCode\":\"CARD_REVOKED\",\"message\":\"Thẻ đã bị thu hồi hoặc hết hạn, giao dịch ví bị từ chối.\"}");
                    return;
                }
                String lowerParty = counterparty != null ? counterparty.toLowerCase(Locale.ROOT) : "";
                if (lowerParty.contains("quầy") || lowerParty.contains("tài vụ")) {
                    sendJson(exchange, 403, "{\"saved\":false,\"errorCode\":\"COUNTER_ADMIN_ONLY\",\"message\":\"Nạp tiền tại quầy chỉ được thực hiện bởi Quản trị viên qua /api/cards/topup.\"}");
                    return;
                }
                boolean isCredit = !"DEBIT".equalsIgnoreCase(txType);
                boolean rsaVerified = verifyWalletReceiptOnServer(resolvedStudentId, isCredit, amount, balanceAfter, ts, sigHex);
                if (!rsaVerified) {
                    sendJson(exchange, 403, "{\"saved\":false,\"verifiedByServer\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được giao dịch từ thẻ.\"}");
                    return;
                }

                boolean ok = DatabaseManager.recordWalletTransaction(
                        resolvedStudentId,
                        txType, amount, balanceAfter, description, ts, sigHex, true,
                        txRef, balanceBefore, counterparty);
                if (!ok) {
                    sendJson(exchange, 400, "{\"saved\":false,\"errorCode\":\"INVALID_TX\",\"message\":\"Tham số giao dịch ví không hợp lệ.\"}");
                    return;
                }
                sendJson(exchange, 200, "{\"saved\":true,\"verifiedByServer\":true,\"db\":\"smartcard.db\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 8. Endpoint for full SQLite Database Summary (`cards`, `attendance_logs`, `book_loans`, `card_audit_logs`)
        server.createContext("/api/db-summary", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            String dbJson = DatabaseManager.getDatabaseSummaryJson("SUPER_ADMIN".equalsIgnoreCase(staff.role));
            String augmentedJson = "{\"activeStudentId\":\"" + escapeJson(virtualCard.activeCardId)
                    + "\",\"activeStudentInfo\":\"" + escapeJson(virtualCard.activeInfoUtf8) + "\","
                    + dbJson.substring(1);
            sendJson(exchange, 200, augmentedJson);
        });

        // 8b. SQLite Explorer: list all tables with row/column counts & DDL (SUPER_ADMIN only)
        server.createContext("/api/db/tables", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN");
            if (staff == null) return;
            sendJson(exchange, 200, DatabaseManager.getExplorerTablesJson());
        });

        // 8c. SQLite Explorer: inspect schema & paginated rows of a specific table (SUPER_ADMIN only)
        server.createContext("/api/db/table", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN");
            if (staff == null) return;
            String query = exchange.getRequestURI().getRawQuery();
            String name = getQueryParam(query, "name");
            int limit = parseIntSafe(getQueryParam(query, "limit"), 50);
            int offset = parseIntSafe(getQueryParam(query, "offset"), 0);
            String search = getQueryParam(query, "q");
            String json = DatabaseManager.getExplorerTableDataJson(name, limit, offset, search);
            int status = json.startsWith("{\"error\":") ? 404 : 200;
            sendJson(exchange, status, json);
        });

        // 8d. SQLite Explorer: execute strictly read-only SQL query (SUPER_ADMIN only)
        server.createContext("/api/db/query", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN");
            if (staff == null) return;
            String body = readBody(exchange);
            String sql = extractJsonString(body, "sql");
            int maxRows = extractJsonInt(body, "maxRows", 100);
            String json = DatabaseManager.executeReadOnlySqlJson(sql, maxRows);
            int status = json.startsWith("{\"ok\":true") ? 200 : 400;
            sendJson(exchange, status, json);
        });

        // 8e. SQLite Explorer: download a consistent WAL-consolidated smartcard.db snapshot (SUPER_ADMIN only)
        server.createContext("/api/db/download", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN");
            if (staff == null) return;
            try {
                byte[] bytes = DatabaseManager.createConsistentDbSnapshotBytes();
                exchange.getResponseHeaders().set("Content-Type", "application/x-sqlite3");
                exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"smartcard.db\"");
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                exchange.sendResponseHeaders(200, bytes.length);
                try (java.io.OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            } catch (Exception e) {
                sendJson(exchange, 500, "{\"error\":\"Không thể tạo bản sao lưu smartcard.db: " + escapeJson(e.getMessage()) + "\"}");
            }
        });

        // 9. Endpoint for switching the active virtual card in the reader (SC-07)
        server.createContext("/api/activate-card", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN");
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId");
            String infoPlain = extractJsonString(body, "studentInfo");
            String pin = extractJsonString(body, "pin");
            boolean prepareNewCard = extractJsonBoolean(body, "prepareNewCard", false);
            boolean freshBlankCard = extractJsonBoolean(body, "freshBlankCard", false);

            if (prepareNewCard) {
                if (DatabaseManager.cardExists(studentId)) {
                    sendJson(exchange, 409, "{\"activated\":false,\"errorCode\":\"CARD_ALREADY_EXISTS\",\"message\":\"Mã sinh viên " + escapeJson(studentId) + " đã tồn tại trong hệ thống.\"}");
                    return;
                }
                virtualCard.loadBlankForIssuance(studentId, infoPlain, pin.isEmpty() ? "123456" : pin, false);
                tapEventId = System.currentTimeMillis();
                sendJson(exchange, 200, String.format("{\"activated\":true,\"ephemeral\":true,\"studentId\":\"%s\",\"tapEventId\":%d}",
                        escapeJson(studentId), tapEventId));
                return;
            }
            if (freshBlankCard) {
                if (!DatabaseManager.cardExists(studentId)) {
                    sendJson(exchange, 404, "{\"activated\":false,\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy hồ sơ sinh viên " + escapeJson(studentId) + ".\"}");
                    return;
                }
                virtualCard.loadBlankForIssuance(studentId, infoPlain, pin.isEmpty() ? "123456" : pin, true);
                tapEventId = System.currentTimeMillis();
                sendJson(exchange, 200, String.format("{\"activated\":true,\"ephemeral\":true,\"studentId\":\"%s\",\"tapEventId\":%d}",
                        escapeJson(studentId), tapEventId));
                return;
            }

            virtualCard.ephemeralIssuance = false;
            virtualCard.loadSnapshot(studentId, infoPlain, pin);
            virtualCard.applyLockState(DatabaseManager.isCardLocked(studentId)
                    || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(studentId)));
            syncActiveCardInfoToDatabase();
            tapEventId = System.currentTimeMillis();
            sendJson(exchange, 200, String.format("{\"activated\":true,\"studentId\":\"%s\",\"tapEventId\":%d}",
                    escapeJson(studentId), tapEventId));
        });

        // 10. Endpoint: Admin Login Authentication against SQLite DB
        server.createContext("/api/auth/admin-login", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\":\"error\",\"message\":\"Method Not Allowed\"}");
                return;
            }
            try {
                String body = readBody(exchange);
                String username = extractJsonString(body, "username");
                String password = extractJsonString(body, "password");

                if (username == null || username.trim().isEmpty() || password == null || password.trim().isEmpty()) {
                    sendJson(exchange, 400, "{\"status\":\"error\",\"message\":\"Vui lòng nhập tên đăng nhập và mật khẩu\"}");
                    return;
                }

                DatabaseManager.AdminUser admin = DatabaseManager.authenticateAdmin(username.trim(), password);
                if (admin != null) {
                    String token = java.util.UUID.randomUUID().toString();
                    long expiresAt = System.currentTimeMillis() + ADMIN_SESSION_TTL_MS;
                    activeAdminSessions.put(token, new AdminSession(token, admin.username, admin.fullName, admin.role, expiresAt));
                    String resp = String.format(
                            "{\"status\":\"success\",\"message\":\"Đăng nhập quản trị viên thành công\","
                                    + "\"token\":\"%s\",\"expiresAt\":%d,\"admin\":{\"id\":%d,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"lastLogin\":\"%s\"}}",
                            token, expiresAt, admin.id, escapeJson(admin.username), escapeJson(admin.fullName), escapeJson(admin.role), escapeJson(admin.lastLogin)
                    );
                    sendJson(exchange, 200, resp);
                } else {
                    sendJson(exchange, 401, "{\"status\":\"error\",\"message\":\"Tên đăng nhập hoặc mật khẩu quản trị viên không chính xác\"}");
                }
            } catch (Exception e) {
                System.err.println("[ADMIN AUTH] Login error: " + e.getMessage());
                sendJson(exchange, 500, "{\"status\":\"error\",\"message\":\"Máy chủ không đăng nhập được. Vui lòng thử lại.\"}");
            }
        });

        // 10b. Endpoint: Admin Logout (invalidate Bearer token)
        server.createContext("/api/auth/admin-logout", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"status\":\"error\",\"message\":\"Method Not Allowed\"}");
                return;
            }
            String token = extractBearerToken(exchange);
            if (token != null && !token.isEmpty()) {
                AdminSession removed = activeAdminSessions.remove(token);
                if (removed != null) {
                    DatabaseManager.insertAdminAuditLog(removed.username, removed.role, "ADMIN_LOGOUT", "",
                            "Đăng xuất phiên quản trị: " + removed.username);
                }
            }
            sendJson(exchange, 200, "{\"status\":\"success\",\"loggedOut\":true}");
        });

        // 10c. Endpoint: Validate current session token & return staff profile
        server.createContext("/api/auth/me", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange);
            if (staff == null) return;
            String resp = String.format(
                    "{\"authenticated\":true,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"expiresAt\":%d}",
                    escapeJson(staff.username), escapeJson(staff.fullName), escapeJson(staff.role), staff.expiresAtMs
            );
            sendJson(exchange, 200, resp);
        });

        // 11. Endpoint: List or Create Staff/Admin accounts in SQLite DB (SUPER_ADMIN only)
        server.createContext("/api/admin/accounts", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/admin/accounts".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN");
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, DatabaseManager.getAllAdminAccountsJson());
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                String body = readBody(exchange);
                String username = extractJsonString(body, "username");
                String password = extractJsonString(body, "password");
                String fullName = extractJsonString(body, "fullName");
                String role = extractJsonString(body, "role");
                String resultJson = DatabaseManager.createAdminAccount(
                        username, password, fullName, role, staff.username, staff.role);
                int status = resultJson.contains("\"created\":true") ? 200 : 400;
                sendJson(exchange, status, resultJson);
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 11b. Endpoint: Change authenticated staff member's own password
        server.createContext("/api/admin/change-password", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireRoles(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String oldPassword = extractJsonString(body, "oldPassword");
            String newPassword = extractJsonString(body, "newPassword");
            String resultJson = DatabaseManager.changeAdminPassword(staff.username, oldPassword, newPassword);
            int status = resultJson.contains("\"changed\":true") ? 200 : 400;
            sendJson(exchange, status, resultJson);
        });

        // 12. Endpoint: Unified Card & Admin Audit Logs
        server.createContext("/api/audit-logs", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/audit-logs".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireRoles(exchange, "SUPER_ADMIN", "CARD_ADMIN");
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String query = exchange.getRequestURI().getQuery();
            String studentId = getQueryParam(query, "studentId");
            int limit = parseIntSafe(getQueryParam(query, "limit"), 50);
            sendJson(exchange, 200, DatabaseManager.getAuditLogsJson(studentId, limit));
        });

        // 13. Flow 2: Authentication Server + ID Database RSA-1024 Challenge-Response
        server.createContext("/api/auth/challenge", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/auth/challenge".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId").trim();
            if (studentId.isEmpty() && virtualCard != null && virtualCard.activeCardId != null) {
                studentId = virtualCard.activeCardId.trim();
            }
            if (studentId.isEmpty()) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên để khởi tạo thử thách xác thực.\"}");
                return;
            }
            String cardStatus = DatabaseManager.getCardStatus(studentId);
            if (cardStatus == null) {
                sendJson(exchange, 404, "{\"ok\":false,\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ " + escapeJson(studentId) + " trên hệ thống.\"}");
                return;
            }
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus) || "PIN_LOCKED".equals(cardStatus)) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"CARD_" + cardStatus
                        + "\",\"message\":\"Thẻ " + escapeJson(studentId) + " đang ở trạng thái " + cardStatus + ", từ chối cấp thử thách đăng nhập.\"}");
                return;
            }
            String canonicalStudentId = DatabaseManager.resolveCanonicalStudentId(studentId);
            if (canonicalStudentId == null || canonicalStudentId.isEmpty()) {
                canonicalStudentId = studentId;
            }

            long nowMs = System.currentTimeMillis();
            pendingAuthChallenges.entrySet().removeIf(e -> nowMs > e.getValue().expiresAtMs);

            byte[] idBytes = new byte[16];
            byte[] challengeBytes = new byte[16];
            SECURE_RANDOM.nextBytes(idBytes);
            SECURE_RANDOM.nextBytes(challengeBytes);
            String challengeId = bytesToHex(idBytes);
            pendingAuthChallenges.put(challengeId, new AuthChallenge(canonicalStudentId, challengeBytes, nowMs + 60_000L));

            sendJson(exchange, 200, String.format(
                    "{\"ok\":true,\"challengeId\":\"%s\",\"studentId\":\"%s\",\"challengeHex\":\"%s\",\"expiresInSeconds\":60}",
                    escapeJson(challengeId), escapeJson(canonicalStudentId), bytesToHex(challengeBytes)));
        });

        server.createContext("/api/auth/verify-challenge", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/auth/verify-challenge".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String challengeId = extractJsonString(body, "challengeId").trim();
            String studentId = extractJsonString(body, "studentId").trim();
            String sigHex = extractJsonString(body, "signatureHex").replaceAll("[^0-9A-Fa-f]", "");

            AuthChallenge ch = challengeId.isEmpty() ? null : pendingAuthChallenges.remove(challengeId);
            if (ch == null || System.currentTimeMillis() > ch.expiresAtMs) {
                sendJson(exchange, 401, "{\"verified\":false,\"errorCode\":\"CHALLENGE_EXPIRED\",\"message\":\"Lượt xác thực đã hết hạn. Vui lòng thử lại.\"}");
                return;
            }
            if (studentId.isEmpty() || !ch.studentId.equalsIgnoreCase(studentId)) {
                sendJson(exchange, 400, "{\"verified\":false,\"errorCode\":\"STUDENT_MISMATCH\",\"message\":\"Thẻ trên đầu đọc không khớp với sinh viên đang đăng nhập.\"}");
                return;
            }
            if (sigHex.length() != 256) {
                sendJson(exchange, 400, "{\"verified\":false,\"errorCode\":\"INVALID_SIGNATURE_FORMAT\",\"message\":\"Thẻ trả lời không đúng. Vui lòng đặt lại thẻ và thử lại.\"}");
                return;
            }
            String cardStatus = DatabaseManager.getCardStatus(ch.studentId);
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus) || "PIN_LOCKED".equals(cardStatus)) {
                sendJson(exchange, 403, "{\"verified\":false,\"errorCode\":\"CARD_" + cardStatus
                        + "\",\"message\":\"" + blockedCardMessage(cardStatus) + "\"}");
                return;
            }

            byte[] sigBytes = hexToBytes(sigHex);
            boolean sigValid = verifyIdentityQrSignature(ch.studentId, ch.challengeBytes, sigBytes);
            if (!sigValid) {
                DatabaseManager.recordApduTransaction(ch.studentId, "RSA_AUTH_FAILED", 0x0014,
                        "Đăng nhập bằng thẻ thất bại: thẻ không khớp với thẻ đã đăng ký", sigHex);
                sendJson(exchange, 403, "{\"verified\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Thẻ trên đầu đọc không khớp với thẻ đã đăng ký.\"}");
                return;
            }

            DatabaseManager.CardPublicKeyRecord dbKey = getReaderCardPublicKey(ch.studentId);
            String modHex = dbKey != null && dbKey.modulusHex != null ? dbKey.modulusHex : "";

            sendJson(exchange, 200, String.format(
                    "{\"verified\":true,\"authMode\":\"SERVER_ID_DB\",\"studentId\":\"%s\","
                            + "\"publicKeyModulusHex\":\"%s\","
                            + "\"message\":\"Xác thực thẻ thành công!\"}",
                    escapeJson(ch.studentId), escapeJson(modHex)));
        });

        // 14. Flow 3: Asymmetric RSA-1024 Public-Key Encryption (Side A encrypts with K_pub from ID DB)
        server.createContext("/api/crypto/rsa-encrypt", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/crypto/rsa-encrypt".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String studentId = extractJsonString(body, "studentId").trim();
            if (studentId.isEmpty() && virtualCard != null && virtualCard.activeCardId != null) {
                studentId = virtualCard.activeCardId.trim();
            }
            String plaintext = extractJsonString(body, "plaintext");
            if (studentId.isEmpty()) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            boolean isAdmin = hasValidAdminSession(exchange);
            boolean isActiveCard = virtualCard != null && virtualCard.activeCardId != null
                    && studentId.equalsIgnoreCase(virtualCard.activeCardId);
            if (!isAdmin && !isActiveCard) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"FORBIDDEN\",\"message\":\"Chỉ mã hóa cho thẻ đang gắn trên đầu đọc hoặc với phiên quản trị.\"}");
                return;
            }
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            if (plainBytes.length == 0 || plainBytes.length > 117) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"INVALID_PLAINTEXT_LENGTH\",\"message\":\"Dữ liệu rõ cho RSA-1024 PKCS#1 v1.5 phải từ 1 đến 117 byte UTF-8 (hiện có " + plainBytes.length + " byte).\"}");
                return;
            }
            String cardStatus = DatabaseManager.getCardStatus(studentId);
            if (cardStatus == null) {
                sendJson(exchange, 404, "{\"ok\":false,\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ " + escapeJson(studentId) + ".\"}");
                return;
            }
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"CARD_" + cardStatus + "\",\"message\":\"Thẻ ở trạng thái " + cardStatus + ", không thể mã hóa.\"}");
                return;
            }

            try {
                PublicKey pubKey = null;
                String keySource = "ID_DATABASE";
                String modHex = "";
                DatabaseManager.CardPublicKeyRecord dbKey = getReaderCardPublicKey(studentId);
                if (dbKey != null && dbKey.modulusHex != null && dbKey.exponentHex != null) {
                    String cleanMod = dbKey.modulusHex.replaceAll("[^0-9A-Fa-f]", "");
                    String cleanExp = dbKey.exponentHex.replaceAll("[^0-9A-Fa-f]", "");
                    if (cleanMod.length() >= 256 && !cleanExp.isEmpty()) {
                        byte[] modBytes = hexToBytes(cleanMod);
                        byte[] expBytes = hexToBytes(cleanExp);
                        RSAPublicKeySpec spec = new RSAPublicKeySpec(new BigInteger(1, modBytes), new BigInteger(1, expBytes));
                        pubKey = KeyFactory.getInstance("RSA").generatePublic(spec);
                        modHex = cleanMod;
                    }
                }
                if (pubKey == null && isActiveCard && pcscChannel != null) {
                    synchronized (BridgeServer.class) {
                        try {
                            pcscChannel.transmit(new CommandAPDU(hexToBytes("00A404000AA00000006203010C060100")));
                            ResponseAPDU modResp = pcscChannel.transmit(new CommandAPDU(new byte[]{(byte) 0x80, 0x13, 0x01, 0x00, 0x00}));
                            ResponseAPDU expResp = pcscChannel.transmit(new CommandAPDU(new byte[]{(byte) 0x80, 0x13, 0x02, 0x00, 0x00}));
                            if (modResp.getSW() == 0x9000 && expResp.getSW() == 0x9000) {
                                String pModHex = bytesToHex(modResp.getData());
                                String pExpHex = bytesToHex(expResp.getData());
                                String cleanMod = pModHex.replaceAll("[^0-9A-Fa-f]", "");
                                String cleanExp = pExpHex.replaceAll("[^0-9A-Fa-f]", "");
                                if (cleanMod.length() >= 256 && !cleanExp.isEmpty()) {
                                    RSAPublicKeySpec spec = new RSAPublicKeySpec(
                                            new BigInteger(1, hexToBytes(cleanMod)),
                                            new BigInteger(1, hexToBytes(cleanExp)));
                                    pubKey = KeyFactory.getInstance("RSA").generatePublic(spec);
                                    modHex = cleanMod;
                                    DatabaseManager.updateCardPublicKey(studentId, pModHex, pExpHex);
                                    keySource = "PCSC_SYNCED_ID_DB";
                                }
                            }
                        } catch (Exception ignored) {
                        }
                    }
                }
                if (pubKey == null && isActiveCard && pcscChannel == null && virtualCard.rsaKeyPair != null) {
                    pubKey = virtualCard.rsaKeyPair.getPublic();
                    RSAPublicKey rsaPub = (RSAPublicKey) pubKey;
                    modHex = bytesToHex(extractRsaModulusBytes(rsaPub));
                    DatabaseManager.updateCardPublicKey(studentId, modHex, bytesToHex(rsaPub.getPublicExponent().toByteArray()));
                    keySource = "READER_SYNCED_ID_DB";
                }
                if (pubKey == null) {
                    sendJson(exchange, 409, "{\"ok\":false,\"errorCode\":\"NO_PUBLIC_KEY\",\"message\":\"Thẻ chưa có khóa công khai RSA-1024 trong ID Database.\"}");
                    return;
                }

                Cipher rsaEnc = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                rsaEnc.init(Cipher.ENCRYPT_MODE, pubKey);
                byte[] cipherBytes = rsaEnc.doFinal(plainBytes);
                String cipherHex = bytesToHex(cipherBytes);
                String cipherB64 = Base64.getEncoder().encodeToString(cipherBytes);
                String fingerprint = modHex.length() >= 16 ? modHex.substring(0, 16) + "..." : modHex;

                sendJson(exchange, 200, String.format(
                        "{\"ok\":true,\"studentId\":\"%s\",\"algorithm\":\"RSA/ECB/PKCS1Padding (1024-bit)\","
                                + "\"keySource\":\"%s\",\"plaintextBytes\":%d,"
                                + "\"ciphertextHex\":\"%s\",\"ciphertextBase64\":\"%s\",\"publicKeyFingerprint\":\"%s\"}",
                        escapeJson(studentId), keySource, plainBytes.length,
                        cipherHex, escapeJson(cipherB64), escapeJson(fingerprint)));
            } catch (Exception e) {
                sendJson(exchange, 500, "{\"ok\":false,\"errorCode\":\"ENCRYPT_ERROR\",\"message\":\"Lỗi mã hóa RSA-1024: " + escapeJson(e.getMessage()) + "\"}");
            }
        });

        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("==================================================================");
        System.out.println(" SMART STUDENT ID - PC BRIDGE & SQLITE DB SERVER ON PORT " + PORT);
        System.out.println(" Web Loader & SQLite UI : http://localhost:8080");
        System.out.println(" SQLite Database File   : bridge-server/data/smartcard.db");
        System.out.println(" Active Card Reader     : " + activeReaderName);
        System.out.println("==================================================================");
        Thread.currentThread().join();
    }

    private static void syncActiveCardInfoToDatabase() {
        if (virtualCard != null && virtualCard.ephemeralIssuance) {
            return;
        }
        String info = virtualCard.activeInfoUtf8;
        if (info != null && info.contains("|")) {
            String[] p = info.split("\\|");
            String sid = p.length > 0 ? p[0] : virtualCard.activeCardId;
            String name = p.length > 1 ? p[1] : "";
            String dob = p.length > 2 ? p[2] : "";
            String cls = p.length > 3 ? p[3] : "";
            String dept = p.length > 4 ? p[4] : "";
            DatabaseManager.syncMountedCard(sid, name, dob, cls, dept,
                    virtualCard.adminLocked || virtualCard.pinTriesRemaining == 0,
                    virtualCard.trainingScore, virtualCard.attendanceCount,
                    bytesToHex(virtualCard.encryptedInfo));
            virtualCard.persistAvatarIfNeeded();
            syncVirtualCardPublicKeyToDb(false);
            syncVirtualWalletPublicKeyToDb(false);
        }
    }

    /**
     * Parses and executes a JCIDE .scr script file (each APDU line ending with ';').
     */
    private static synchronized List<String> executeScrScript(String scriptContent) {
        List<String> logs = new ArrayList<>();
        if (scriptContent == null || scriptContent.isEmpty()) {
            return logs;
        }
        String[] lines = scriptContent.split("\\r?\\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("//") || line.startsWith("#") || line.startsWith("/*")) {
                continue;
            }
            int commentIdx = line.indexOf("//");
            if (commentIdx >= 0) {
                line = line.substring(0, commentIdx).trim();
            }
            line = line.replace(";", "").trim();
            if (line.isEmpty()) continue;

            byte[] cmdBytes = hexToBytes(line);
            if (cmdBytes.length < 4) continue;

            byte[] resp = transmitApdu(cmdBytes);
            int sw = 0x9000;
            byte[] data = new byte[0];
            if (resp.length >= 2) {
                sw = ((resp[resp.length - 2] & 0xFF) << 8) | (resp[resp.length - 1] & 0xFF);
                data = Arrays.copyOf(resp, resp.length - 2);
            }
            logs.add(String.format(">> %s  ==>  << %s (SW=%04X)", bytesToHex(cmdBytes), bytesToHex(data), sw));
        }
        return logs;
    }

    /**
     * Monitors PC/SC reader availability without spamming APDU logs on the JCIDE console.
     */
    private static void startJcideMonitorThread() {
        Thread monitor = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(2000);
                    if (pcscChannel == null) {
                        tryConnectPcscReader();
                    }
                } catch (Exception ignored) {
                }
            }
        });
        monitor.setDaemon(true);
        monitor.start();
    }

    private static synchronized void tryConnectPcscReader() {
        try {
            TerminalFactory factory = TerminalFactory.getDefault();
            List<CardTerminal> terminals = factory.terminals().list();
            for (CardTerminal terminal : terminals) {
                if (terminal.isCardPresent()) {
                    Card card = terminal.connect("*");
                    CardChannel ch = card.getBasicChannel();
                    // Select default SmartCampusApplet AID upon attaching to PC/SC reader
                    try {
                        ch.transmit(new CommandAPDU(hexToBytes("00A404000AA00000006203010C060100")));
                    } catch (Exception ignored) {
                    }
                    pcscChannel = ch;
                    activeReaderName = terminal.getName();
                    return;
                }
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * Sends a command to the card on the PC/SC reader, or to the virtual card when there is none.
     * When the reader fails, only a SELECT moves on to the virtual card. Any other command may already have
     * run on the chip, so it answers 6F00 instead of running a second time on a different card.
     */
    private static synchronized byte[] transmitApdu(byte[] cmdBytes) {
        if (pcscChannel != null) {
            try {
                ResponseAPDU resp = pcscChannel.transmit(new CommandAPDU(cmdBytes));
                return resp.getBytes();
            } catch (Exception e) {
                dropPcscReader();
                boolean isSelect = cmdBytes.length >= 2 && cmdBytes[0] == 0x00 && cmdBytes[1] == (byte) 0xA4;
                if (!isSelect) return new byte[]{0x6F, 0x00};
            }
        }
        return virtualCard.processApdu(cmdBytes);
    }

    private static synchronized void dropPcscReader() {
        pcscChannel = null;
        activeReaderName = "Virtual-JCIDE-Fallback-Engine";
        // Clears a PIN that was verified on the virtual card before the reader was attached.
        virtualCard.processApdu(hexToBytes("00A404000AA00000006203010C060100"));
    }

    /**
     * Counter top-up for the card on the PC/SC reader: credits the chip first (INS 0x40), then stores the
     * signed receipt, so the chip and the DB hold the same balance.
     */
    private static synchronized DatabaseManager.TopUpResult topUpPhysicalCard(
            String studentId, int amount, String note, String walletPin, String actor, String role) {
        String sid = studentId != null ? studentId.trim() : "";
        if (amount <= 0 || amount > 50_000_000) {
            return topUpError(400, "INVALID_AMOUNT", "Số tiền nạp không hợp lệ (1 - 50.000.000 đ).", sid);
        }
        String cardStatus = DatabaseManager.getCardStatus(sid);
        if (cardStatus == null) {
            return topUpError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".", sid);
        }
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return topUpError(403, "CARD_" + cardStatus, "Thẻ đã bị thu hồi hoặc hết hạn, không thể nạp tiền.", sid);
        }
        if (walletPin == null || !walletPin.matches(CARD_PIN_PATTERN)) {
            return topUpError(400, "WALLET_PIN_REQUIRED",
                    "Đang có thẻ trên đầu đọc: sinh viên cần nhập PIN ví (6 chữ số) để nạp tiền vào chip.", sid);
        }

        boolean creditSent = false;
        try {
            pcscChannel.transmit(new CommandAPDU(hexToBytes("00A404000AA00000006203010C060100")));
            DatabaseManager.CardPublicKeyRecord campusKey = readChipPublicKey();
            ResponseAPDU select = pcscChannel.transmit(new CommandAPDU(hexToBytes("00A404000AA00000006203010C070100")));
            DatabaseManager.CardPublicKeyRecord walletKey = select.getSW() == 0x9000 ? readChipPublicKey() : null;
            if (walletKey == null) {
                return topUpError(502, "WALLET_NOT_AVAILABLE", "Không đọc được ví trên thẻ.", sid);
            }
            if (!isSameKey(campusKey, DatabaseManager.getCardPublicKey(sid))
                    && !isSameKey(walletKey, DatabaseManager.getWalletPublicKey(sid))) {
                return topUpError(409, "CARD_MISMATCH", "Thẻ trên đầu đọc không phải thẻ đã đăng ký của " + sid
                        + ". Hãy đặt đúng thẻ, hoặc đăng nhập một lần bằng thẻ này để máy chủ ghi nhận.", sid);
            }

            int pinSw = pcscChannel.transmit(new CommandAPDU(0x80, 0x10, 0, 0,
                    walletPin.getBytes(StandardCharsets.UTF_8))).getSW();
            if ((pinSw & 0xFFF0) == 0x63C0) {
                return topUpError(403, "WALLET_PIN_WRONG",
                        "PIN ví không đúng, còn " + (pinSw & 0x0F) + " lần thử.", sid);
            }
            if (pinSw != 0x9000) {
                return topUpError(403, "WALLET_LOCKED",
                        "Ví trên thẻ đang bị khóa.", sid);
            }

            ResponseAPDU balance = pcscChannel.transmit(new CommandAPDU(hexToBytes("8042000000")));
            if (balance.getSW() != 0x9000 || balance.getData().length < 4) {
                return topUpError(502, "WALLET_NOT_AVAILABLE", "Không đọc được số dư trên thẻ.", sid);
            }
            int before = ByteBuffer.wrap(balance.getData()).getInt();
            if ((long) before + amount > 50_000_000L) {
                return topUpError(400, "OVER_LIMIT", "Số dư sau nạp vượt hạn mức 50.000.000 đ.", sid);
            }
            int after = before + amount;
            long ts = System.currentTimeMillis() / 1000L;

            creditSent = true;
            ResponseAPDU credit = pcscChannel.transmit(new CommandAPDU(0x80, 0x40, 0, 0,
                    ByteBuffer.allocate(8).putInt(amount).putInt((int) ts).array(), 256));
            if (credit.getSW() != 0x9000 && credit.getSW() != 0x6F00) {
                return topUpError(502, "CHIP_REFUSED",
                        "Thẻ từ chối nạp tiền, số dư không đổi.", sid);
            }
            if (credit.getSW() == 0x6F00 || !verifyWithHexKey(walletKey.modulusHex, walletKey.exponentHex,
                    buildCanonicalWalletReceipt((byte) 0x40, amount, after, (int) ts), credit.getData())) {
                return topUpError(502, "RESULT_UNKNOWN",
                        "Thẻ không trả biên lai hợp lệ, chưa biết kết quả. Hãy kiểm tra số dư trên thẻ trước khi nạp lại.", sid);
            }

            String txRef = DatabaseManager.generateBankTxRef(ts, amount);
            String cleanNote = note != null && !note.trim().isEmpty() ? note.trim() : "Nạp tiền mặt tại quầy quản trị";
            DatabaseManager.updateWalletPublicKey(sid, walletKey.modulusHex, walletKey.exponentHex);
            boolean stored = DatabaseManager.updateCardWalletBalance(sid, before)
                    && DatabaseManager.recordWalletTransaction(sid, "CREDIT", amount, after, cleanNote, ts,
                    bytesToHex(credit.getData()), true, txRef, before, "Quầy giao dịch - " + actor);
            if (!stored) {
                return topUpError(500, "DB_ERROR",
                        "Thẻ ĐÃ được nạp tiền nhưng máy chủ chưa lưu được giao dịch. Không nạp lại.", sid);
            }
            DatabaseManager.insertAdminAuditLog(actor, role, "ADMIN_TOPUP", sid,
                    "Nạp " + DatabaseManager.formatVnd(amount) + " vào thẻ tại quầy: " + cleanNote);
            return new DatabaseManager.TopUpResult(true, 200, "", "Nạp tiền vào thẻ thành công!",
                    sid, before, after, txRef);
        } catch (Exception e) {
            dropPcscReader();
            return creditSent
                    ? topUpError(502, "RESULT_UNKNOWN", "Mất kết nối thẻ khi đang nạp, chưa biết kết quả. "
                            + "Hãy kiểm tra số dư trên thẻ trước khi nạp lại.", sid)
                    : topUpError(502, "READER_LOST", "Mất kết nối với thẻ trên đầu đọc, chưa nạp tiền.", sid);
        } finally {
            if (pcscChannel != null) {
                // Ends the wallet PIN session and goes back to the applet that is selected by default.
                transmitApdu(hexToBytes("00A404000AA00000006203010C060100"));
            }
        }
    }

    private static String blockedCardMessage(String status) {
        return "REVOKED".equals(status) ? "Thẻ đã bị thu hồi."
                : "EXPIRED".equals(status) ? "Thẻ đã hết hạn sử dụng."
                : "Thẻ đang bị khóa PIN.";
    }

    private static DatabaseManager.TopUpResult topUpError(int httpStatus, String code, String message, String studentId) {
        return new DatabaseManager.TopUpResult(false, httpStatus, code, message, studentId, 0, 0, "");
    }

    /** Public key of the applet selected on the PC/SC card, or null when it does not give one. */
    private static DatabaseManager.CardPublicKeyRecord readChipPublicKey() throws CardException {
        ResponseAPDU mod = pcscChannel.transmit(new CommandAPDU(hexToBytes("8013010000")));
        ResponseAPDU exp = pcscChannel.transmit(new CommandAPDU(hexToBytes("8013020000")));
        if (mod.getSW() != 0x9000 || exp.getSW() != 0x9000) return null;
        return new DatabaseManager.CardPublicKeyRecord(bytesToHex(mod.getData()), bytesToHex(exp.getData()));
    }

    private static boolean isSameKey(DatabaseManager.CardPublicKeyRecord chipKey, DatabaseManager.CardPublicKeyRecord dbKey) {
        if (chipKey == null || dbKey == null || dbKey.modulusHex == null) return false;
        String dbModulus = dbKey.modulusHex.replaceAll("[^0-9A-Fa-f]", "");
        return !dbModulus.isEmpty()
                && new BigInteger(1, hexToBytes(chipKey.modulusHex)).equals(new BigInteger(dbModulus, 16));
    }

    private static String buildPcLoaderHtml() {
        String headAndBody = "<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                + "<title>Smart Student ID — Trạm Đầu Đọc PC</title>"
                + "<style>"
                + "*{box-sizing:border-box;}"
                + "body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;}"
                + ".topbar{position:sticky;top:0;z-index:50;background:rgba(255,255,255,0.95);backdrop-filter:blur(8px);border-bottom:1px solid #e2e8f0;}"
                + ".topbar-inner{max-width:1220px;margin:0 auto;padding:14px 24px;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;}"
                + ".brand{display:flex;align-items:center;gap:12px;}"
                + ".brand-ico{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#1d4ed8);color:#fff;display:flex;align-items:center;justify-content:center;font-size:20px;box-shadow:0 4px 12px rgba(37,99,235,0.25);}"
                + ".brand-title{font-size:17px;font-weight:800;color:#0f172a;line-height:1.2;}"
                + ".brand-sub{font-size:12px;color:#64748b;margin-top:2px;}"
                + ".top-pill{display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:999px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:12.5px;font-weight:700;}"
                + ".top-pill.locked{background:#fef2f2;border-color:#fecaca;color:#991b1b;}"
                + ".nav-wrap{max-width:1220px;margin:18px auto 0;padding:0 24px;}"
                + ".tab-bar{display:flex;gap:8px;flex-wrap:wrap;background:#e2e8f0;padding:5px;border-radius:14px;width:fit-content;max-width:100%;}"
                + ".tab-btn{border:none;background:transparent;color:#475569;padding:9px 16px;border-radius:10px;font-size:13.5px;font-weight:700;cursor:pointer;display:inline-flex;align-items:center;gap:8px;transition:0.15s;font-family:inherit;}"
                + ".tab-btn:hover{color:#0f172a;background:rgba(255,255,255,0.55);}"
                + ".tab-btn.active{background:#fff;color:#1d4ed8;box-shadow:0 2px 8px rgba(15,23,42,0.08);}"
                + ".tab-badge{font-size:11px;font-weight:800;padding:2px 7px;border-radius:99px;background:#dbeafe;color:#1d4ed8;}"
                + ".tab-badge.green{background:#dcfce7;color:#047857;}"
                + ".main-wrap{max-width:1220px;margin:16px auto 36px;padding:0 24px;}"
                + ".tab-panel{display:none;}"
                + ".tab-panel.active{display:block;}"
                + ".panel-card{background:#fff;border:1px solid #e2e8f0;border-radius:18px;padding:22px;box-shadow:0 4px 18px rgba(15,23,42,0.04);}"
                + ".panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:16px;}"
                + ".panel-title{font-size:17px;font-weight:800;color:#0f172a;margin:0;}"
                + ".panel-sub{font-size:12.5px;color:#64748b;margin-top:3px;}"
                + ".kiosk-grid{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(330px,1fr);gap:18px;align-items:start;}"
                + "@media(max-width:980px){.kiosk-grid{grid-template-columns:1fr;}}"
                + ".kiosk-toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:10px 12px;margin-bottom:14px;}"
                + ".kiosk-select,.kiosk-input{padding:8px 11px;border-radius:9px;border:1px solid #cbd5e1;font-size:13px;background:#fff;color:#0f172a;font-family:inherit;}"
                + ".kiosk-select{font-weight:600;min-width:210px;flex:1;}"
                + ".kiosk-input{width:190px;}"
                + ".step-row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;}"
                + ".step-chip{font-size:11px;font-weight:700;padding:4px 9px;border-radius:8px;background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;}"
                + ".att-toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:16px;background:#f8fafc;border:1px solid #e2e8f0;padding:12px;border-radius:14px;}"
                + ".att-toolbar select,.att-toolbar button{padding:9px 14px;border-radius:10px;font-size:13px;font-family:inherit;}"
                + ".att-toolbar select{border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-weight:600;}"
                + ".btn-primary{background:#2563eb;color:#fff;border:none;font-weight:700;cursor:pointer;padding:8px 13px;border-radius:9px;font-size:12.5px;font-family:inherit;}"
                + ".btn-primary:hover{background:#1d4ed8;}"
                + ".btn-danger{background:#dc2626;color:#fff;border:none;font-weight:700;cursor:pointer;padding:8px 13px;border-radius:9px;font-size:12.5px;font-family:inherit;}"
                + ".btn-soft{background:#eff6ff;color:#1d4ed8;border:1px solid #bfdbfe;font-weight:700;cursor:pointer;padding:8px 13px;border-radius:9px;font-size:12.5px;font-family:inherit;}"
                + ".btn-soft:hover{background:#dbeafe;}"
                + ".proj-grid{display:grid;grid-template-columns:320px 1fr;gap:18px;align-items:start;}"
                + "@media(max-width:860px){.proj-grid{grid-template-columns:1fr;}}"
                + ".qr-card{background:#f8fafc;border:1px solid #cbd5e1;border-radius:16px;padding:18px;text-align:center;}"
                + ".qr-img{width:240px;height:240px;display:block;margin:10px auto;border:1px solid #e2e8f0;border-radius:12px;background:#fff;}"
                + ".otp-box{background:#eff6ff;border:1px solid #bfdbfe;border-radius:12px;padding:10px 14px;margin-top:12px;}"
                + ".otp-val{font-size:28px;font-weight:800;letter-spacing:5px;color:#1d4ed8;font-family:Consolas,monospace;}"
                + ".bar-bg{height:8px;background:#e2e8f0;border-radius:99px;overflow:hidden;margin:10px 0 6px;}"
                + ".bar-fill{height:100%;background:#2563eb;width:100%;transition:width 0.25s linear;}"
                + ".roster-card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:16px;overflow-x:auto;}"
                + ".pill-ok{background:#ecfdf5;color:#047857;padding:3px 9px;border-radius:99px;font-weight:700;font-size:11px;display:inline-block;white-space:nowrap;}"
                + ".pill-wait{background:#f1f5f9;color:#64748b;padding:3px 9px;border-radius:99px;font-weight:700;font-size:11px;display:inline-block;white-space:nowrap;}"
                + ".pill-warn{background:#fef2f2;color:#b91c1c;padding:3px 9px;border-radius:99px;font-weight:700;font-size:11px;display:inline-block;white-space:nowrap;}"
                + ".kiosk-banner{padding:12px 14px;border-radius:12px;font-size:13px;font-weight:600;margin-bottom:12px;display:none;line-height:1.45;}"
                + ".kiosk-banner.ok{display:block;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;}"
                + ".kiosk-banner.err{display:block;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;}"
                + ".fs-modal{display:none;position:fixed;inset:0;background:#ffffff;z-index:9999;padding:32px;flex-direction:column;align-items:center;justify-content:center;text-align:center;}"
                + ".fs-qr{width:min(58vh,420px);height:min(58vh,420px);border:2px solid #cbd5e1;border-radius:20px;padding:12px;background:#fff;}"
                + ".cards-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;}"
                + "@media(max-width:820px){.cards-grid{grid-template-columns:1fr;}}"
                + ".card-btn{display:flex;align-items:center;justify-content:space-between;gap:12px;width:100%;padding:15px 16px;border-radius:14px;border:1px solid #cbd5e1;background:#f8fafc;cursor:pointer;text-align:left;transition:0.15s;}"
                + ".card-btn:hover{background:#eff6ff;border-color:#2563eb;}"
                + ".name{font-weight:700;font-size:15px;color:#0f172a;} .sub{font-size:12.5px;color:#475569;margin-top:3px;}"
                + ".badge{background:#2563eb;color:#fff;padding:7px 12px;border-radius:9px;font-weight:700;font-size:12px;white-space:nowrap;}"
                + ".upload-box{margin-top:16px;padding:18px;border:2px dashed #cbd5e1;border-radius:14px;background:#f8fafc;text-align:center;font-size:13px;color:#475569;}"
                + "pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:12px;font-size:12px;line-height:1.5;overflow-x:auto;margin:0;min-height:140px;max-height:360px;white-space:pre-wrap;word-break:break-all;}"
                + ".table-wrap{overflow-x:auto;border:1px solid #e2e8f0;border-radius:12px;}"
                + "table{width:100%;border-collapse:collapse;font-size:13px;background:#fff;}"
                + "th,td{border-bottom:1px solid #e2e8f0;padding:11px 12px;text-align:left;vertical-align:middle;}"
                + "tbody tr:last-child td{border-bottom:none;}"
                + "tbody tr:hover{background:#f8fafc;}"
                + "th{background:#f8fafc;font-weight:700;color:#475569;font-size:12px;text-transform:uppercase;letter-spacing:0.03em;}"
                + ".code-pill{font-family:Consolas,monospace;font-weight:700;font-size:12px;background:#f1f5f9;color:#334155;padding:3px 8px;border-radius:6px;}"
                + ".stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px;}"
                + "@media(max-width:760px){.stats{grid-template-columns:repeat(2,1fr);}}"
                + ".stat-card{background:#f8fafc;border:1px solid #e2e8f0;padding:14px 16px;border-radius:14px;}"
                + ".stat-lbl{font-size:12px;color:#64748b;font-weight:600;}"
                + ".stat-val{font-size:22px;font-weight:800;color:#2563eb;margin-top:4px;}"
                + ".staff-box{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}"
                + ".role-pill{display:inline-flex;align-items:center;gap:6px;padding:7px 12px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-size:12px;font-weight:700;}"
                + ".auth-overlay{position:fixed;inset:0;z-index:10050;background:rgba(15,23,42,0.72);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;padding:20px;}"
                + ".auth-card{width:100%;max-width:410px;background:#fff;border-radius:20px;padding:26px;border:1px solid #e2e8f0;box-shadow:0 20px 50px rgba(15,23,42,0.28);}"
                + ".auth-field{width:100%;padding:11px 13px;border-radius:10px;border:1px solid #cbd5e1;font-size:14px;font-family:inherit;margin-top:6px;}"
                + ".auth-err{margin-top:12px;padding:10px 12px;border-radius:10px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;font-size:12.5px;font-weight:600;display:none;}"
                + ".auth-hint{margin-top:14px;padding:10px 12px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0;color:#475569;font-size:11.5px;line-height:1.5;}"
                + ".inspect-bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:14px;padding:12px;margin-bottom:12px;}"
                + ".inspect-res{background:#0f172a;color:#e2e8f0;border-radius:12px;padding:13px 15px;font-family:Consolas,monospace;font-size:12px;line-height:1.55;margin-bottom:14px;display:none;word-break:break-all;}"
                + ".apdu-toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:10px;}"
                + ".apdu-stream{background:#0b1120;color:#e2e8f0;border-radius:14px;padding:12px;height:440px;overflow-y:auto;font-family:Consolas,monospace;font-size:12.5px;line-height:1.5;border:1px solid #1e293b;}"
                + ".apdu-row{padding:10px 12px;border-radius:10px;background:#111c33;border:1px solid #1e293b;margin-bottom:8px;}"
                + ".apdu-row-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:5px;}"
                + ".apdu-tag{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#1e293b;color:#93c5fd;}"
                + ".apdu-src-phone{background:#1e3a8a;color:#bfdbfe;}"
                + ".apdu-src-pc{background:#312e81;color:#ddd6fe;}"
                + ".apdu-sw-ok{background:#065f46;color:#a7f3d0;}"
                + ".apdu-sw-warn{background:#92400e;color:#fde68a;}"
                + ".apdu-sw-err{background:#881337;color:#fecdd3;}"
                + ".apdu-hex{color:#cbd5e1;word-break:break-all;font-size:12px;}"
                + ".db-explorer-grid{display:grid;grid-template-columns:235px minmax(0,1fr);gap:16px;align-items:start;}"
                + "@media(max-width:900px){.db-explorer-grid{grid-template-columns:1fr;}}"
                + ".db-table-list{display:flex;flex-direction:column;gap:6px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:14px;padding:10px;max-height:580px;overflow-y:auto;}"
                + ".db-table-item{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;padding:9px 11px;border-radius:10px;border:1px solid transparent;background:transparent;color:#334155;font-size:12.5px;font-weight:700;cursor:pointer;text-align:left;font-family:Consolas,monospace;transition:0.15s;}"
                + ".db-table-item:hover{background:#eff6ff;color:#1d4ed8;border-color:#dbeafe;}"
                + ".db-table-item.active{background:#2563eb;color:#fff;border-color:#2563eb;}"
                + ".db-table-cnt{font-family:inherit;font-size:11px;font-weight:700;padding:2px 7px;border-radius:999px;background:#e2e8f0;color:#475569;flex-shrink:0;}"
                + ".db-table-item.active .db-table-cnt{background:rgba(255,255,255,0.22);color:#fff;}"
                + ".db-subtabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;border-bottom:1px solid #e2e8f0;padding-bottom:10px;align-items:center;justify-content:space-between;}"
                + ".db-subtab-group{display:flex;gap:6px;flex-wrap:wrap;}"
                + ".db-subtab{border:1px solid #cbd5e1;background:#f8fafc;color:#475569;padding:7px 12px;border-radius:9px;font-size:12.5px;font-weight:700;cursor:pointer;font-family:inherit;}"
                + ".db-subtab.active{background:#0f172a;color:#fff;border-color:#0f172a;}"
                + ".db-toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:10px;}"
                + ".db-search{flex:1;min-width:200px;padding:8px 11px;border-radius:9px;border:1px solid #cbd5e1;font-size:13px;font-family:inherit;}"
                + ".db-null{color:#94a3b8;font-style:italic;font-family:Consolas,monospace;font-size:11.5px;}"
                + ".db-cell-btn{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:3px 7px;font-family:Consolas,monospace;font-size:11.5px;color:#1e293b;cursor:pointer;text-align:left;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block;vertical-align:middle;}"
                + ".db-cell-btn:hover{background:#eff6ff;border-color:#93c5fd;color:#1d4ed8;}"
                + ".db-sql-box{width:100%;min-height:92px;padding:11px 13px;border-radius:12px;border:1px solid #cbd5e1;background:#0f172a;color:#e2e8f0;font-family:Consolas,monospace;font-size:13px;line-height:1.5;resize:vertical;}"
                + ".db-chip-row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;}"
                + ".db-chip{background:#f1f5f9;border:1px solid #cbd5e1;color:#334155;border-radius:999px;padding:4px 10px;font-size:11.5px;font-weight:700;cursor:pointer;font-family:Consolas,monospace;}"
                + ".db-chip:hover{background:#eff6ff;border-color:#93c5fd;color:#1d4ed8;}"
                + ".cell-modal-overlay{position:fixed;inset:0;z-index:10060;background:rgba(15,23,42,0.68);backdrop-filter:blur(3px);display:none;align-items:center;justify-content:center;padding:20px;}"
                + ".cell-modal-card{width:100%;max-width:740px;max-height:86vh;background:#fff;border-radius:18px;padding:22px;border:1px solid #e2e8f0;box-shadow:0 24px 60px rgba(15,23,42,0.32);display:flex;flex-direction:column;gap:12px;}"
                + "</style></head><body>"
                + "<header class='topbar'><div class='topbar-inner'>"
                + "  <div class='brand'>"
                + "    <div class='brand-ico'>💳</div>"
                + "    <div><div class='brand-title'>Smart Student ID — Trạm Đầu Đọc PC</div><div class='brand-sub'>SQLite 3NF (smartcard.db) • Cổng 8080</div></div>"
                + "  </div>"
                + "  <div class='staff-box'>"
                + "    <div id='topActiveCardBadge' class='top-pill'>Đang đọc thẻ...</div>"
                + "    <div id='staffInfoPill' class='role-pill' style='display:none;'></div>"
                + "    <button id='btnWebLogout' class='btn-soft' style='display:none;padding:7px 12px;' onclick='doStaffLogout()'>Đăng xuất</button>"
                + "  </div>"
                + "</div></header>"
                + "<div id='staffLoginModal' class='auth-overlay'>"
                + "  <div class='auth-card'>"
                + "    <div style='font-size:20px;font-weight:800;color:#0f172a;'>Đăng nhập Cổng Quản Trị PC</div>"
                + "    <div style='font-size:13px;color:#64748b;margin-top:4px;'>Đăng nhập bằng tài khoản Quản trị viên (Admin)</div>"
                + "    <div id='webLoginErr' class='auth-err'></div>"
                + "    <div style='margin-top:16px;'><label style='font-size:12.5px;font-weight:700;color:#334155;'>Tên đăng nhập</label>"
                + "      <input id='webLoginUser' class='auth-field' type='text' placeholder='admin' autocomplete='username'/></div>"
                + "    <div style='margin-top:12px;'><label style='font-size:12.5px;font-weight:700;color:#334155;'>Mật khẩu</label>"
                + "      <input id='webLoginPass' class='auth-field' type='password' placeholder='Nhập mật khẩu' autocomplete='current-password' onkeydown=\"if(event.key==='Enter')doStaffLogin()\"/></div>"
                + "    <button class='btn-primary' style='width:100%;margin-top:18px;padding:12px;font-size:14px;border-radius:12px;' onclick='doStaffLogin()'>Đăng nhập hệ thống</button>"
                + "    <div class='auth-hint'><b>Tài khoản quản trị:</b> <code>admin / admin123</code></div>"
                + "  </div>"
                + "</div>"
                + "<div id='cellInspectorModal' class='cell-modal-overlay' onclick=\"if(event.target===this)closeCellModal()\">"
                + "  <div class='cell-modal-card'>"
                + "    <div style='display:flex;justify-content:space-between;align-items:center;gap:10px;'>"
                + "      <div><div id='cellModalTitle' style='font-size:16px;font-weight:800;color:#0f172a;'>Chi tiết giá trị ô</div>"
                + "      <div id='cellModalMeta' style='font-size:12px;color:#64748b;margin-top:2px;'></div></div>"
                + "      <div style='display:flex;gap:8px;'>"
                + "        <button class='btn-soft' onclick='copyCellModalText()'>📋 Sao chép</button>"
                + "        <button class='btn-primary' onclick='closeCellModal()'>Đóng</button>"
                + "      </div>"
                + "    </div>"
                + "    <div id='cellModalPreviewWrap' style='display:none;text-align:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:12px;'>"
                + "      <img id='cellModalImg' alt='Avatar preview' style='max-width:160px;max-height:160px;border-radius:12px;border:1px solid #cbd5e1;'/>"
                + "    </div>"
                + "    <pre id='cellModalContent' style='max-height:52vh;min-height:100px;overflow-y:auto;'></pre>"
                + "  </div>"
                + "</div>"
                + "<div class='nav-wrap'><nav class='tab-bar'>"
                + "  <button id='tab-btn-cards' class='tab-btn active' onclick=\"switchTab('cards')\">💳 Đầu đọc &amp; Nạp thẻ</button>"
                + "  <button id='tab-btn-kiosk' class='tab-btn' onclick=\"switchTab('kiosk')\">📚 Quầy Thư viện <span id='tabBadgeKiosk' class='tab-badge'>0/5</span></button>"
                + "  <button id='tab-btn-attendance' class='tab-btn' onclick=\"switchTab('attendance')\">🎓 Điểm danh QR <span id='tabBadgeAtt' class='tab-badge' style='display:none;'>Đang mở</span></button>"
                + "  <button id='tab-btn-database' class='tab-btn' onclick=\"switchTab('database')\">🗄️ Cơ sở dữ liệu <span id='tabBadgeDb' class='tab-badge'>0</span></button>"
                + "  <button id='tab-btn-monitor' class='tab-btn' onclick=\"switchTab('monitor')\">📡 Live APDU Monitor <span id='tabBadgeApdu' class='tab-badge green'>0</span></button>"
                + "</nav></div>"
                + "<main class='main-wrap'>"
                // TAB 2: LIBRARY KIOSK
                + "<section id='tab-kiosk' class='tab-panel'>"
                + "  <div class='kiosk-grid'>"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'>"
                + "        <div><h2 class='panel-title'>Quầy Thủ Thư — Đầu Đọc Mượn / Trả Sách</h2><div id='kioskCardStatus' class='panel-sub'>Đang đọc thẻ trên đầu đọc...</div><div id='kioskReaderMeta' class='panel-sub'></div></div>"
                + "        <button class='btn-soft' onclick='refreshLibraryKiosk()'>Làm mới</button>"
                + "      </div>"
                + "      <div class='kiosk-toolbar'>"
                + "        <select id='kioskCardQuickSelect' class='kiosk-select' onchange='onQuickCardSwitch()'></select>"
                + "        <input id='kioskPinInput' class='kiosk-input' type='password' inputmode='numeric' maxlength='6' placeholder='PIN thẻ 6 số (trống = PIN mặc định)'/>"
                + "      </div>"
                + "      <div class='table-wrap'><table><thead><tr><th>Mã</th><th>Tên sách &amp; Tác giả</th><th>Trạng thái</th><th>Chữ ký RSA</th><th>Đầu đọc</th></tr></thead>"
                + "      <tbody id='kioskBooksBody'></tbody></table></div>"
                + "    </div>"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'>"
                + "        <div><h2 class='panel-title'>Trạm Giao Dịch Thẻ &amp; APDU Trace</h2><div class='panel-sub'>Theo dõi quá trình chip xử lý lệnh và ký RSA-1024</div></div>"
                + "        <button class='btn-soft' style='padding:6px 10px;font-size:11.5px;' onclick=\"document.getElementById('kioskApduLog').textContent='Đã xóa log. Sẵn sàng quẹt thẻ...';document.getElementById('kioskResultBanner').className='kiosk-banner';\">Xóa log</button>"
                + "      </div>"
                + "      <div class='step-row'>"
                + "        <span class='step-chip'>1. SELECT</span>"
                + "        <span class='step-chip'>2. VERIFY PIN</span>"
                + "        <span class='step-chip'>3. INS 0x31/32</span>"
                + "        <span class='step-chip'>4. RSA-1024</span>"
                + "        <span class='step-chip'>5. INS 0x30</span>"
                + "      </div>"
                + "      <div id='kioskResultBanner' class='kiosk-banner'></div>"
                + "      <pre id='kioskApduLog'>Sẵn sàng quẹt thẻ tại Quầy Thư viện.\nChọn một cuốn sách ở cột bên trái để thực hiện giao dịch APDU...</pre>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB 2: ATTENDANCE PROJECTOR
                + "<section id='tab-attendance' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Điểm Danh Lớp Học &amp; Chiếu Mã QR Động (Giảng viên)</h2><div class='panel-sub'>Phiên điểm danh xoay QR HMAC chống gian lận &amp; ký RSA-1024 trên thẻ</div></div></div>"
                + "    <div class='att-toolbar'>"
                + "      <select id='attCourseSelect' style='flex:1;min-width:260px;'></select>"
                + "      <select id='attDurationSelect'><option value='5'>5 phút</option><option value='10'>10 phút</option><option value='15' selected>15 phút</option><option value='30'>30 phút</option></select>"
                + "      <select id='attRotationSelect'><option value='15'>Đổi QR mỗi 15s</option><option value='20' selected>Đổi QR mỗi 20s</option><option value='30'>Đổi QR mỗi 30s</option></select>"
                + "      <button class='btn-primary' onclick='openAttSession()'>Mở phiên &amp; Chiếu QR</button>"
                + "      <button class='btn-danger' id='btnCloseSession' style='display:none;' onclick='closeAttSession()'>Đóng phiên</button>"
                + "      <button class='btn-soft' id='btnFullscreenProj' style='display:none;' onclick='openFullscreenProjector()'>Phóng to máy chiếu</button>"
                + "    </div>"
                + "    <div id='noSessionBanner' style='padding:22px;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:14px;color:#475569;font-size:13.5px;text-align:center;'>Chưa có phiên điểm danh nào đang mở. Chọn môn học và nhấn <strong>Mở phiên &amp; Chiếu QR</strong> để sinh viên toàn lớp quét đồng thời.</div>"
                + "    <div id='projectorBox' class='proj-grid' style='display:none;'>"
                + "      <div class='qr-card'>"
                + "        <div id='projCourseTitle' style='font-weight:800;font-size:15px;color:#0f172a;'></div>"
                + "        <div id='projCourseMeta' style='font-size:12px;color:#64748b;margin-top:3px;'></div>"
                + "        <div id='projSessionRemaining' style='display:inline-block;margin-top:8px;padding:4px 10px;border-radius:99px;background:#ecfdf5;color:#047857;font-size:12px;font-weight:700;'></div>"
                + "        <img id='projectorQrImg' class='qr-img' alt='Mã QR điểm danh lớp học'/>"
                + "        <div class='bar-bg'><div id='projQrBar' class='bar-fill'></div></div>"
                + "        <div id='projQrCountdown' style='font-size:12px;font-weight:700;color:#2563eb;'></div>"
                + "        <div class='otp-box'><div style='font-size:11px;color:#475569;font-weight:600;'>MÃ DỰ PHÒNG 6 SỐ (NẾU CAMERA MỜ)</div><div id='projOtpCode' class='otp-val'>------</div></div>"
                + "      </div>"
                + "      <div class='roster-card'>"
                + "        <div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;'>"
                + "          <strong id='projCountText' style='font-size:15px;color:#0f172a;'>Đã điểm danh: 0 / 0 sinh viên</strong>"
                + "          <button class='btn-soft' style='padding:6px 12px;font-size:12px;' onclick='refreshSessions()'>Làm mới</button>"
                + "        </div>"
                + "        <div class='table-wrap'><table><thead><tr><th>MSSV</th><th>Họ tên</th><th>Lớp</th><th>Trạng thái</th><th>Phương thức</th><th>Thời gian</th><th>RSA-1024</th></tr></thead>"
                + "        <tbody id='projRosterBody'></tbody></table></div>"
                + "      </div>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB 1: CARDS & SCR LOADER
                + "<section id='tab-cards' class='tab-panel active'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Đầu Đọc Thẻ &amp; Bộ Nạp Kịch Bản JCIDE (.scr)</h2><div class='panel-sub'>Chọn thẻ sinh viên để gắn lên đầu đọc ảo hoặc nạp trực tiếp từ file kịch bản APDU</div></div></div>"
                + "    <div id='cardsListContainer' class='cards-grid'>Đang tải danh sách thẻ từ SQLite...</div>"
                + "    <div class='upload-box'><strong>Hoặc chọn bất kỳ file kịch bản <code>.scr</code> nào từ máy tính của bạn:</strong><br><br>"
                + "    <input type='file' id='scrFile' accept='.scr,.txt' onchange='uploadCustomScr(this)'/></div>"
                + "    <pre id='logBox' style='margin-top:16px;'>Sẵn sàng nạp thẻ...</pre>"
                + "  </div>"
                + "</section>"
                // TAB 4: SQLITE DATABASE
                + "<section id='tab-database' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Cơ Sở Dữ Liệu Quan Hệ SQLite (smartcard.db)</h2><div class='panel-sub'>Lưu trữ tập trung trạng thái thẻ, ví điện tử, mượn sách và nhật ký kiểm toán</div></div><button class='btn-soft' onclick='refreshDb()'>Làm mới</button></div>"
                + "    <div class='stats'>"
                + "      <div class='stat-card'><div class='stat-lbl'>Tổng thẻ (cards)</div><div class='stat-val' id='stCards'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Lượt điểm danh</div><div class='stat-val' id='stAtt'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Sách đang mượn</div><div class='stat-val' id='stBooks'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Nhật ký bảo mật</div><div class='stat-val' id='stAudit'>-</div></div>"
                + "    </div>"
                + "    <div class='table-wrap'><table><thead><tr><th>MSSV (PK)</th><th>Số Serial</th><th>Họ và Tên</th><th>Ngày sinh</th><th>Lớp</th><th>Khoa</th><th>Số dư Ví</th><th>Điểm RL</th><th>Điểm danh</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>"
                + "    <tbody id='cardsTableBody'></tbody></table></div>"
                + "  </div>"
                + "  <div class='panel-card' style='margin-top:18px;'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Trình Duyệt Toàn Bộ SQLite (smartcard.db)</h2><div id='dbExplorerMeta' class='panel-sub'>Đang tải danh sách toàn bộ bảng từ smartcard.db...</div></div>"
                + "      <div style='display:flex;gap:8px;flex-wrap:wrap;'>"
                + "        <button class='btn-soft' onclick='refreshDbExplorer(true)'>Làm mới bảng</button>"
                + "        <button class='btn-primary' onclick='downloadSqliteDb()'>⬇ Tải file smartcard.db</button>"
                + "      </div>"
                + "    </div>"
                + "    <div class='db-explorer-grid'>"
                + "      <div>"
                + "        <div style='font-size:12px;font-weight:800;color:#475569;text-transform:uppercase;margin-bottom:8px;'>Danh sách bảng</div>"
                + "        <div id='dbTableList' class='db-table-list'>Đang tải...</div>"
                + "      </div>"
                + "      <div style='min-width:0;'>"
                + "        <div class='db-subtabs'>"
                + "          <div class='db-subtab-group'>"
                + "            <button id='dbSubBtnData' class='db-subtab active' onclick=\"switchDbSubTab('data')\">📋 Dữ liệu bảng</button>"
                + "            <button id='dbSubBtnSchema' class='db-subtab' onclick=\"switchDbSubTab('schema')\">🧱 Cấu trúc &amp; DDL</button>"
                + "            <button id='dbSubBtnSql' class='db-subtab' onclick=\"switchDbSubTab('sql')\">⚡ Truy vấn SQL (SELECT)</button>"
                + "          </div>"
                + "          <span id='dbActiveTableBadge' class='code-pill'>cards</span>"
                + "        </div>"
                + "        <div id='dbViewData'>"
                + "          <div class='db-toolbar'>"
                + "            <input id='dbSearchInput' class='db-search' type='text' placeholder='Lọc nhanh theo bất kỳ cột nào trong bảng đang chọn...' onkeydown=\"if(event.key==='Enter')applyDbSearch()\"/>"
                + "            <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>"
                + "              <button class='btn-primary' onclick='applyDbSearch()'>Tìm</button>"
                + "              <button class='btn-soft' onclick='clearDbSearch()'>Xóa lọc</button>"
                + "              <span id='dbPageInfo' style='font-size:12px;color:#475569;font-weight:700;margin-left:6px;'>0 dòng</span>"
                + "              <button id='dbPrevBtn' class='btn-soft' onclick='pageDbTable(-1)'>◀ Trước</button>"
                + "              <button id='dbNextBtn' class='btn-soft' onclick='pageDbTable(1)'>Sau ▶</button>"
                + "            </div>"
                + "          </div>"
                + "          <div class='table-wrap' style='max-height:460px;overflow:auto;'><table><thead id='dbRawHead'></thead><tbody id='dbRawBody'></tbody></table></div>"
                + "        </div>"
                + "        <div id='dbViewSchema' style='display:none;'>"
                + "          <div class='table-wrap' style='margin-bottom:12px;'><table><thead><tr><th>#</th><th>Tên cột</th><th>Kiểu dữ liệu</th><th>PK</th><th>NOT NULL</th><th>Mặc định</th><th>Khóa ngoại</th></tr></thead><tbody id='dbSchemaBody'></tbody></table></div>"
                + "          <div style='font-size:12px;font-weight:800;color:#475569;margin-bottom:6px;'>LỆNH TẠO BẢNG (CREATE TABLE DDL)</div>"
                + "          <pre id='dbDdlBox' style='min-height:90px;'></pre>"
                + "        </div>"
                + "        <div id='dbViewSql' style='display:none;'>"
                + "          <div class='db-chip-row' id='dbSqlPresetChips'></div>"
                + "          <textarea id='dbSqlInput' class='db-sql-box' placeholder='SELECT * FROM cards LIMIT 50;' onkeydown=\"if((event.ctrlKey||event.metaKey)&&event.key==='Enter')runReadOnlySql()\">SELECT * FROM cards ORDER BY created_at DESC LIMIT 50;</textarea>"
                + "          <div style='display:flex;justify-content:space-between;align-items:center;gap:10px;margin:10px 0;flex-wrap:wrap;'>"
                + "            <div id='dbSqlMeta' style='font-size:12.5px;color:#475569;font-weight:600;'>Chỉ cho phép câu lệnh chỉ đọc: SELECT, WITH, PRAGMA, EXPLAIN (Ctrl+Enter để chạy)</div>"
                + "            <button class='btn-primary' onclick='runReadOnlySql()'>▶ Chạy SELECT</button>"
                + "          </div>"
                + "          <div class='table-wrap' style='max-height:420px;overflow:auto;'><table><thead id='dbSqlHead'></thead><tbody id='dbSqlBody'></tbody></table></div>"
                + "        </div>"
                + "      </div>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB 5: LIVE APDU MONITOR
                + "<section id='tab-monitor' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Live APDU Monitor &amp; Soi Dữ Liệu Chip Trực Tiếp</h2><div id='apduMonitorMeta' class='panel-sub'>Nhận trực tiếp mọi gói lệnh APDU từ điện thoại qua /api/apdu theo thời gian thực</div></div>"
                + "      <div style='display:flex;gap:8px;flex-wrap:wrap;'>"
                + "        <button id='btnToggleApduPause' class='btn-soft' onclick='toggleApduPause()'>⏸ Tạm dừng</button>"
                + "        <button class='btn-danger' onclick='clearApduMonitor()'>Xóa log</button>"
                + "      </div>"
                + "    </div>"
                + "    <div class='inspect-bar'>"
                + "      <span style='font-size:12.5px;font-weight:800;color:#0f172a;'>Kiểm chứng nhanh trên Chip:</span>"
                + "      <button class='btn-primary' onclick=\"inspectChip('AES_RAW')\">🔒 Đọc bản mã AES thô (80 21 01)</button>"
                + "      <button class='btn-soft' onclick=\"inspectChip('RSA_CAMPUS')\">🔑 Đọc Public Key RSA Campus (80 13 01/02)</button>"
                + "      <button class='btn-soft' onclick=\"inspectChip('RSA_WALLET')\">💳 Đọc Public Key RSA Ví (80 13 01/02)</button>"
                + "    </div>"
                + "    <div id='inspectResultBox' class='inspect-res'></div>"
                + "    <div class='apdu-toolbar'>"
                + "      <div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap;'>"
                + "        <label style='font-size:12.5px;font-weight:700;color:#475569;'>Lọc nhóm lệnh:</label>"
                + "        <select id='apduFilterSelect' class='kiosk-select' style='min-width:170px;flex:none;' onchange='renderApduEntries()'>"
                + "          <option value='ALL'>Tất cả gói APDU</option>"
                + "          <option value='PIN'>PIN &amp; PUK (0x10-0x12)</option>"
                + "          <option value='DATA'>Hồ sơ AES &amp; Ảnh (0x20-0x23)</option>"
                + "          <option value='RSA'>RSA-1024 (0x13-0x15)</option>"
                + "          <option value='WALLET'>Ví điện tử (0x40-0x42)</option>"
                + "          <option value='CAMPUS'>Điểm danh &amp; Thư viện (0x30-0x33)</option>"
                + "          <option value='SELECT'>SELECT Applet (00 A4)</option>"
                + "        </select>"
                + "      </div>"
                + "      <span id='apduCountInfo' style='font-size:12px;color:#64748b;font-weight:700;'>0 gói APDU</span>"
                + "    </div>"
                + "    <div id='apduStreamBox' class='apdu-stream'><div style='color:#94a3b8;'>Đang chờ lệnh APDU từ điện thoại hoặc nút kiểm chứng nhanh...</div></div>"
                + "  </div>"
                + "</section>"
                + "</main>"
                + "<div id='fsProjectorModal' class='fs-modal'>"
                + "  <div id='fsCourseTitle' style='font-size:28px;font-weight:800;color:#0f172a;'></div>"
                + "  <div id='fsCourseMeta' style='font-size:16px;color:#475569;margin-top:6px;'></div>"
                + "  <img id='fsQrImg' class='fs-qr' style='margin-top:18px;' alt='QR Máy chiếu'/>"
                + "  <div style='width:340px;margin-top:12px;'><div class='bar-bg'><div id='fsQrBar' class='bar-fill'></div></div><div id='fsQrCountdown' style='font-size:15px;font-weight:700;color:#2563eb;'></div></div>"
                + "  <div class='otp-box' style='min-width:280px;margin-top:14px;'><div style='font-size:13px;color:#475569;font-weight:700;'>MÃ DỰ PHÒNG 6 SỐ</div><div id='fsOtpCode' class='otp-val' style='font-size:38px;'>------</div></div>"
                + "  <div id='fsCountText' style='font-size:20px;font-weight:800;color:#047857;margin-top:14px;'></div>"
                + "  <button class='btn-soft' style='margin-top:18px;padding:10px 24px;border-radius:10px;font-size:14px;' onclick='closeFullscreenProjector()'>Thu nhỏ</button>"
                + "</div>";
        String scriptPart = "<script>"
                + "let activeSession=null; let lastRenderedSlot=-1; let lastRenderedSid=-1; let serverClockOffsetSec=0; let cachedCards=[];"
                + "let staffToken=''; let staffProfile=null;"
                + "let apduEntries=[]; let lastApduSeq=0; let apduPaused=false; let lastAesCipherHex='';"
                + "let dbExplorerTables=[]; let dbActiveTable=''; let dbTableOffset=0; const dbTableLimit=50; let dbTableTotalRows=0; let dbSubTab='data';"
                + "let dbRenderedCols=[]; let dbRenderedRows=[]; let dbSqlRenderedCols=[]; let dbSqlRenderedRows=[]; let cellModalRawText='';"
                + "try{staffToken=sessionStorage.getItem('smartid_staff_token')||'';}catch(e){}"
                + "function escHtml(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;');}"
                + "function clearStaffUiState(){"
                + "  closeFullscreenProjector(); closeCellModal(); activeSession=null; lastRenderedSlot=-1; lastRenderedSid=-1; cachedCards=[];"
                + "  dbExplorerTables=[]; dbActiveTable=''; dbTableOffset=0; dbTableTotalRows=0; dbRenderedCols=[]; dbRenderedRows=[]; dbSqlRenderedCols=[]; dbSqlRenderedRows=[];"
                + "  ['cardsListContainer','cardsTableBody','kioskBooksBody','projRosterBody','dbTableList','dbRawHead','dbRawBody','dbSchemaBody','dbSqlHead','dbSqlBody'].forEach(id=>{const el=document.getElementById(id);if(el)el.innerHTML='';});"
                + "  const ddl=document.getElementById('dbDdlBox'); if(ddl)ddl.textContent='';"
                + "  const dbm=document.getElementById('dbExplorerMeta'); if(dbm)dbm.textContent='';"
                + "  const pQr=document.getElementById('projectorQrImg'); if(pQr)pQr.removeAttribute('src');"
                + "  const fQr=document.getElementById('fsQrImg'); if(fQr)fQr.removeAttribute('src');"
                + "  const b=document.getElementById('topActiveCardBadge'); if(b){b.className='top-pill';b.textContent='Chưa đăng nhập';}"
                + "  const l1=document.getElementById('logBox'); if(l1)l1.textContent='Sẵn sàng nạp thẻ...';"
                + "  const l2=document.getElementById('kioskApduLog'); if(l2)l2.textContent='Sẵn sàng quẹt thẻ tại Quầy Thư viện.';"
                + "  apduEntries=[]; lastApduSeq=0; lastAesCipherHex='';"
                + "  const ab=document.getElementById('apduStreamBox'); if(ab)ab.innerHTML='<div style=\"color:#94a3b8;\">Đang chờ lệnh APDU từ điện thoại...</div>';"
                + "  const ir=document.getElementById('inspectResultBox'); if(ir){ir.style.display='none';ir.textContent='';}"
                + "  const tb=document.getElementById('tabBadgeApdu'); if(tb)tb.textContent='0';"
                + "}"
                + "function getAllowedTabs(role){"
                + "  if(role==='LECTURER') return ['cards','attendance','monitor'];"
                + "  if(role==='LIBRARIAN') return ['cards','kiosk','monitor'];"
                + "  if(role==='SUPER_ADMIN'||role==='CARD_ADMIN') return ['cards','kiosk','attendance','database','monitor'];"
                + "  return ['cards','monitor'];"
                + "}"
                + "function applyStaffUi(){"
                + "  const modal=document.getElementById('staffLoginModal');"
                + "  const pill=document.getElementById('staffInfoPill');"
                + "  const btnOut=document.getElementById('btnWebLogout');"
                + "  if(!staffToken||!staffProfile){"
                + "    clearStaffUiState();"
                + "    modal.style.display='flex'; pill.style.display='none'; btnOut.style.display='none';"
                + "    return;"
                + "  }"
                + "  modal.style.display='none';"
                + "  pill.style.display='inline-flex'; pill.textContent=staffProfile.fullName+' ('+staffProfile.role+')';"
                + "  btnOut.style.display='inline-block';"
                + "  const allowed=getAllowedTabs(staffProfile.role);"
                + "  ['cards','kiosk','attendance','database','monitor'].forEach(t=>{"
                + "    const b=document.getElementById('tab-btn-'+t);"
                + "    if(b) b.style.display=allowed.includes(t)?'inline-flex':'none';"
                + "  });"
                + "  let curTab=''; try{curTab=localStorage.getItem('smartid_pc_tab_v2')||'';}catch(e){}"
                + "  if(!allowed.includes(curTab)){"
                + "    curTab=staffProfile.role==='LECTURER'?'attendance':(staffProfile.role==='LIBRARIAN'?'kiosk':'cards');"
                + "  }"
                + "  switchTab(curTab);"
                + "}"
                + "async function authFetch(url,opts){"
                + "  const options=Object.assign({},opts||{});"
                + "  const headers=Object.assign({},options.headers||{});"
                + "  if(staffToken) headers['Authorization']='Bearer '+staffToken;"
                + "  options.headers=headers;"
                + "  const r=await fetch(url,options);"
                + "  if(r.status===401){"
                + "    staffToken=''; staffProfile=null;"
                + "    try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}"
                + "    applyStaffUi();"
                + "  }"
                + "  return r;"
                + "}"
                + "async function doStaffLogin(){"
                + "  const u=document.getElementById('webLoginUser').value.trim();"
                + "  const p=document.getElementById('webLoginPass').value;"
                + "  const err=document.getElementById('webLoginErr');"
                + "  err.style.display='none';"
                + "  if(!u||!p){err.textContent='Vui lòng nhập tên đăng nhập và mật khẩu.';err.style.display='block';return;}"
                + "  try{"
                + "    const r=await fetch('/api/auth/admin-login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});"
                + "    const d=await r.json();"
                + "    if(r.ok&&d.status==='success'&&d.token){"
                + "      staffToken=d.token; staffProfile=d.admin||{username:u,fullName:u,role:'CARD_ADMIN'};"
                + "      try{sessionStorage.setItem('smartid_staff_token',staffToken);}catch(e){}"
                + "      document.getElementById('webLoginPass').value='';"
                + "      applyStaffUi(); loadInitialStaffData();"
                + "    }else{"
                + "      err.textContent=d.message||'Đăng nhập thất bại.'; err.style.display='block';"
                + "    }"
                + "  }catch(e){err.textContent='Không kết nối được BridgeServer.';err.style.display='block';}"
                + "}"
                + "async function doStaffLogout(){"
                + "  try{await authFetch('/api/auth/admin-logout',{method:'POST'});}catch(e){}"
                + "  staffToken=''; staffProfile=null;"
                + "  try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}"
                + "  applyStaffUi();"
                + "}"
                + "function switchTab(name){"
                + "  const valid=['cards','kiosk','attendance','database','monitor'];"
                + "  const allowed=staffProfile?getAllowedTabs(staffProfile.role):['cards'];"
                + "  const target=(valid.includes(name)&&allowed.includes(name))?name:allowed[0];"
                + "  valid.forEach(t=>{"
                + "    const p=document.getElementById('tab-'+t); const b=document.getElementById('tab-btn-'+t);"
                + "    if(p) p.classList.toggle('active',t===target);"
                + "    if(b) b.classList.toggle('active',t===target);"
                + "  });"
                + "  try{localStorage.setItem('smartid_pc_tab_v2',target);}catch(e){}"
                + "  if(target==='database'&&staffToken) refreshDbExplorer(true);"
                + "}"
                + "async function loadCourses(){"
                + "  try{"
                + "    const r=await fetch('/api/courses'); const list=await r.json();"
                + "    const sel=document.getElementById('attCourseSelect'); sel.innerHTML='';"
                + "    (list||[]).forEach(c=>{"
                + "      const o=document.createElement('option'); o.value=c.courseCode;"
                + "      o.textContent=`${c.courseCode} - ${c.courseName} (${c.room} • ${c.enrolledCount} SV)`;"
                + "      sel.appendChild(o);"
                + "    });"
                + "  }catch(e){}"
                + "}"
                + "async function openAttSession(){"
                + "  const courseCode=document.getElementById('attCourseSelect').value;"
                + "  const durationMinutes=parseInt(document.getElementById('attDurationSelect').value,10)||15;"
                + "  const rotationSeconds=parseInt(document.getElementById('attRotationSelect').value,10)||20;"
                + "  const r=await authFetch('/api/attendance/sessions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({courseCode,durationMinutes,rotationSeconds})});"
                + "  const d=await r.json();"
                + "  if(!d.opened){alert(d.message||'Không mở được phiên điểm danh');return;}"
                + "  lastRenderedSlot=-1; lastRenderedSid=-1;"
                + "  await refreshSessions();"
                + "}"
                + "async function closeAttSession(){"
                + "  if(!activeSession)return;"
                + "  await authFetch('/api/attendance/sessions/close',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:activeSession.sessionId})});"
                + "  activeSession=null; closeFullscreenProjector(); await refreshSessions();"
                + "}"
                + "function formatOtp(code){if(!code||code.length!==6)return code||'------';return code.slice(0,3)+' '+code.slice(3);}"
                + "function fmtTimeSec(ts){if(!ts)return '-';const dt=new Date(ts*1000);return dt.toLocaleTimeString('vi-VN',{hour12:false});}"
                + "function methodLabel(m){if(m==='QR_SCAN')return 'QR Camera';if(m==='OTP_CODE')return 'Mã 6 số';if(m==='CARD_READER')return 'Đầu đọc thẻ';return m||'-';}"
                + "async function refreshSessions(){"
                + "  if(!staffToken||!staffProfile)return;"
                + "  if(!getAllowedTabs(staffProfile.role).includes('attendance'))return;"
                + "  try{"
                + "    const r=await authFetch('/api/attendance/sessions'); if(!r.ok)return; const d=await r.json();"
                + "    if(d.serverNowSec){serverClockOffsetSec=d.serverNowSec-Math.floor(Date.now()/1000);}"
                + "    const open=(d.sessions||[]).find(s=>s.status==='OPEN'&&s.remainingSec>0);"
                + "    activeSession=open||null;"
                + "    renderProjectorState();"
                + "    if(activeSession){await refreshRoster(activeSession.sessionId);}"
                + "  }catch(e){}"
                + "}"
                + "async function loadProtectedSessionQr(sessionId, slot){"
                + "  try{"
                + "    const r=await authFetch(`/api/attendance/session-qr?sessionId=${sessionId}&slot=${slot}&t=${Date.now()}`);"
                + "    if(!r.ok) return;"
                + "    const svgText=await r.text();"
                + "    const dataUrl='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svgText);"
                + "    document.getElementById('projectorQrImg').src=dataUrl;"
                + "    document.getElementById('fsQrImg').src=dataUrl;"
                + "  }catch(e){}"
                + "}"
                + "function renderProjectorState(){"
                + "  const box=document.getElementById('projectorBox'); const none=document.getElementById('noSessionBanner');"
                + "  const btnClose=document.getElementById('btnCloseSession'); const btnFs=document.getElementById('btnFullscreenProj');"
                + "  const badgeAtt=document.getElementById('tabBadgeAtt');"
                + "  if(!activeSession){"
                + "    box.style.display='none'; none.style.display='block'; btnClose.style.display='none'; btnFs.style.display='none';"
                + "    badgeAtt.style.display='none'; return;"
                + "  }"
                + "  box.style.display='grid'; none.style.display='none'; btnClose.style.display='inline-block'; btnFs.style.display='inline-block';"
                + "  badgeAtt.style.display='inline-block'; badgeAtt.className='tab-badge green';"
                + "  const title=`${activeSession.courseCode} - ${activeSession.courseName}`;"
                + "  const meta=`${activeSession.room} • ${activeSession.lecturerName} • Phiên #${activeSession.sessionId}`;"
                + "  document.getElementById('projCourseTitle').textContent=title;"
                + "  document.getElementById('projCourseMeta').textContent=meta;"
                + "  document.getElementById('fsCourseTitle').textContent=title;"
                + "  document.getElementById('fsCourseMeta').textContent=meta;"
                + "  document.getElementById('projOtpCode').textContent=formatOtp(activeSession.otpCode);"
                + "  document.getElementById('fsOtpCode').textContent=formatOtp(activeSession.otpCode);"
                + "  const cntTxt=`Đã điểm danh: ${activeSession.checkedInCount} / ${activeSession.enrolledCount} sinh viên`;"
                + "  document.getElementById('projCountText').textContent=cntTxt;"
                + "  document.getElementById('fsCountText').textContent=cntTxt;"
                + "  if(lastRenderedSid!==activeSession.sessionId||lastRenderedSlot!==activeSession.timeSlot){"
                + "    lastRenderedSid=activeSession.sessionId; lastRenderedSlot=activeSession.timeSlot;"
                + "    loadProtectedSessionQr(activeSession.sessionId, activeSession.timeSlot);"
                + "  }"
                + "  tickAttendanceCountdowns();"
                + "}"
                + "function tickAttendanceCountdowns(){"
                + "  if(!activeSession)return;"
                + "  const nowSec=Math.floor(Date.now()/1000)+serverClockOffsetSec;"
                + "  const sessRem=Math.max(0,activeSession.expiresAt-nowSec);"
                + "  const mins=Math.floor(sessRem/60); const secs=sessRem%60;"
                + "  document.getElementById('projSessionRemaining').textContent=`Phiên còn lại: ${String(mins).padStart(2,'0')}:${String(secs).padStart(2,'0')}`;"
                + "  const rot=Math.max(10,activeSession.rotationSeconds||20);"
                + "  const curSlot=Math.floor(nowSec/rot);"
                + "  const slotRem=rot-(nowSec%rot);"
                + "  const pct=Math.max(0,Math.min(100,(slotRem*100)/rot));"
                + "  document.getElementById('projQrBar').style.width=pct+'%';"
                + "  document.getElementById('fsQrBar').style.width=pct+'%';"
                + "  const txt=`Đổi mã QR sau ${slotRem}s (Chu kỳ ${rot}s)`;"
                + "  document.getElementById('projQrCountdown').textContent=txt;"
                + "  document.getElementById('fsQrCountdown').textContent=txt;"
                + "  if(curSlot!==activeSession.timeSlot||sessRem===0){refreshSessions();}"
                + "}"
                + "async function refreshRoster(sessionId){"
                + "  if(!staffToken)return;"
                + "  try{"
                + "    const r=await authFetch('/api/attendance/sessions/roster?sessionId='+sessionId);"
                + "    if(!r.ok)return;"
                + "    const rows=await r.json(); const tb=document.getElementById('projRosterBody'); tb.innerHTML='';"
                + "    let checked=0;"
                + "    (rows||[]).forEach(item=>{"
                + "      if(item.checkedIn) checked++;"
                + "      const tr=document.createElement('tr');"
                + "      tr.innerHTML=`<td><b>${escHtml(item.studentId)}</b></td><td>${escHtml(item.fullName)}</td><td>${escHtml(item.className)}</td><td>${item.checkedIn?'<span class=\"pill-ok\">✓ Có mặt</span>':'<span class=\"pill-wait\">Chờ điểm danh</span>'}</td><td>${item.checkedIn?methodLabel(item.checkinMethod):'-'}</td><td>${item.checkedIn?fmtTimeSec(item.timestampSeconds):'-'}</td><td>${item.checkedIn?(item.verifiedByServer?'✅ Hợp lệ':'❌ Lỗi'):'-'}</td>`;"
                + "      tb.appendChild(tr);"
                + "    });"
                + "    const cntTxt=`Đã điểm danh: ${checked} / ${(rows||[]).length} sinh viên`;"
                + "    document.getElementById('projCountText').textContent=cntTxt;"
                + "    document.getElementById('fsCountText').textContent=cntTxt;"
                + "  }catch(e){}"
                + "}"
                + "function openFullscreenProjector(){if(activeSession)document.getElementById('fsProjectorModal').style.display='flex';}"
                + "function closeFullscreenProjector(){document.getElementById('fsProjectorModal').style.display='none';}"
                + "function updateTopPill(studentId, fullName, locked){"
                + "  const pill=document.getElementById('topActiveCardBadge');"
                + "  if(!studentId){pill.className='top-pill';pill.textContent='Chưa có thẻ trên đầu đọc';return;}"
                + "  pill.className='top-pill'+(locked?' locked':'');"
                + "  pill.textContent=(locked?'🔒 ':'● ')+'Thẻ: '+studentId+(fullName?(' • '+fullName):'')+(locked?' (Đã khóa)':' (Sẵn sàng)');"
                + "}"
                + "async function onQuickCardSwitch(){"
                + "  const sel=document.getElementById('kioskCardQuickSelect');"
                + "  const id=sel.value;"
                + "  const card=cachedCards.find(c=>c.studentId===id);"
                + "  if(!card)return;"
                + "  const info=`${card.studentId}|${card.fullName}|${card.dob}|${card.className}|${card.department}`;"
                + "  await activateCard(card.studentId,info,'');"
                + "}"
                + "function activateCardByIndex(idx){"
                + "  const c=cachedCards[idx]; if(!c)return;"
                + "  activateCard(c.studentId,`${c.studentId}|${c.fullName}|${c.dob}|${c.className}|${c.department}`,'');"
                + "}"
                + "function deleteCardByIndex(idx){"
                + "  const c=cachedCards[idx]; if(!c)return;"
                + "  deleteCard(c.studentId);"
                + "}"
                + "function statusPillHtml(c){"
                + "  const st=(c.cardStatus||(c.cardLocked?'PIN_LOCKED':'ACTIVE')).toUpperCase();"
                + "  if(st==='REVOKED') return '<span class=\"pill-warn\">🚫 Đã thu hồi</span>';"
                + "  if(st==='EXPIRED') return '<span class=\"pill-wait\">⌛ Hết hạn</span>';"
                + "  if(st==='PIN_LOCKED'||c.cardLocked) return '<span class=\"pill-warn\">🔒 Khóa PIN</span>';"
                + "  return '<span class=\"pill-ok\">✅ Hoạt động</span>';"
                + "}"
                + "async function refreshDb(){"
                + "  if(!staffToken||!staffProfile)return;"
                + "  const r=await authFetch('/api/db-summary');"
                + "  if(!r.ok)return;"
                + "  const d=await r.json();"
                + "  cachedCards=d.cards||[];"
                + "  document.getElementById('stCards').textContent=d.totalCards+' thẻ';"
                + "  document.getElementById('stAtt').textContent=d.totalAttendance+' lượt';"
                + "  document.getElementById('stBooks').textContent=d.borrowedBooks+' cuốn';"
                + "  document.getElementById('stAudit').textContent=d.totalAuditLogs+' bản ghi';"
                + "  document.getElementById('tabBadgeDb').textContent=d.totalCards;"
                + "  refreshDbExplorer(false);"
                + "  const activeCard=cachedCards.find(c=>c.studentId===d.activeStudentId);"
                + "  updateTopPill(d.activeStudentId, activeCard?activeCard.fullName:'', activeCard?!!activeCard.cardLocked:false);"
                + "  const qSel=document.getElementById('kioskCardQuickSelect');"
                + "  if(qSel&&document.activeElement!==qSel){"
                + "    qSel.innerHTML='';"
                + "    cachedCards.forEach(c=>{"
                + "      const o=document.createElement('option'); o.value=c.studentId;"
                + "      o.textContent=`${c.studentId} — ${c.fullName}${c.cardLocked?' (Khóa)':''}`;"
                + "      if(c.studentId===d.activeStudentId) o.selected=true;"
                + "      qSel.appendChild(o);"
                + "    });"
                + "  }"
                + "  const cont=document.getElementById('cardsListContainer'); cont.innerHTML='';"
                + "  cachedCards.forEach((c,idx)=>{"
                + "    const isCur=(d.activeStudentId===c.studentId);"
                + "    const div=document.createElement('div');"
                + "    div.className='card-btn'+(isCur?' active-card':'');"
                + "    if(isCur) div.style='border-color:#10b981;background:#ecfdf5;';"
                + "    div.onclick=()=>activateCardByIndex(idx);"
                + "    div.innerHTML=`<div><div class='name'>${idx+1}. ${escHtml(c.fullName)} • ${escHtml(c.studentId)} ${isCur?'<span style=\"color:#059669;font-size:11.5px;margin-left:6px;\">● ĐANG GẮN</span>':''}</div><div class='sub'>Serial: ${escHtml(c.cardSerial||'-')} • Lớp: ${escHtml(c.className)} • Ví: ${(c.walletBalance??0).toLocaleString('vi-VN')} đ</div></div><button class='badge' style='cursor:pointer;border:none;background:${isCur?'#059669':'#2563eb'}'>${isCur?'Đang chọn':'Nạp thẻ ➔'}</button>`;"
                + "    cont.appendChild(div);"
                + "  });"
                + "  const tb=document.getElementById('cardsTableBody'); tb.innerHTML='';"
                + "  const canMutate=staffProfile&&(staffProfile.role==='SUPER_ADMIN'||staffProfile.role==='CARD_ADMIN');"
                + "  cachedCards.forEach((c,idx)=>{"
                + "    const tr=document.createElement('tr');"
                + "    const isRevoked=(c.cardStatus==='REVOKED');"
                + "    const revBtn=(canMutate&&!isRevoked)?`<button class='badge' style='cursor:pointer;border:none;background:#dc2626;padding:5px 10px;font-size:11px;margin-left:4px;' onclick='deleteCardByIndex(${idx})'>Thu hồi</button>`:'';"
                + "    tr.innerHTML=`<td><b>${escHtml(c.studentId)}</b></td><td><span class='code-pill'>${escHtml(c.cardSerial||'-')}</span></td><td>${escHtml(c.fullName)}</td><td>${escHtml(c.dob)}</td><td>${escHtml(c.className)}</td><td>${escHtml(c.department)}</td><td><b>${(c.walletBalance??0).toLocaleString('vi-VN')} đ</b></td><td>${c.trainingScore}</td><td>${c.attendanceCount}</td><td>${statusPillHtml(c)}</td><td style='white-space:nowrap;'><button class='badge' style='cursor:pointer;border:none;padding:5px 10px;font-size:11px;' onclick='activateCardByIndex(${idx})'>Nạp</button> ${revBtn}</td>`;"
                + "    tb.appendChild(tr);"
                + "  });"
                + "}"
                + "async function activateCard(id,info,pin){"
                + "  document.getElementById('logBox').textContent='Đang kích hoạt nạp thẻ '+id+' vào đầu đọc ảo/điện thoại...';"
                + "  const r=await authFetch('/api/activate-card',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({studentId:id,studentInfo:info,pin:pin})});"
                + "  if(!r.ok){const d=await r.json();document.getElementById('logBox').textContent='✗ '+(d.message||'Không có quyền nạp thẻ');return;}"
                + "  const d=await r.json();"
                + "  document.getElementById('logBox').textContent='✓ ĐÃ NẠP THẺ VÀO ĐẦU ĐỌC: '+id+'\\nĐiện thoại có thể quét thẻ và đăng nhập vào sinh viên này ngay lập tức!';"
                + "  refreshDb();"
                + "  refreshLibraryKiosk();"
                + "}"
                + "async function refreshLibraryKiosk(){"
                + "  if(!staffToken||!staffProfile)return;"
                + "  if(!getAllowedTabs(staffProfile.role).includes('kiosk'))return;"
                + "  try{"
                + "    const r=await authFetch('/api/library/status');"
                + "    if(!r.ok)return;"
                + "    const d=await r.json();"
                + "    const books=d.books||[];"
                + "    const activeId=d.activeStudentId||'';"
                + "    const myCount=books.filter(b=>b.borrowed&&b.studentId===activeId).length;"
                + "    document.getElementById('tabBadgeKiosk').textContent=`${myCount}/5`;"
                + "    const lockBadge=d.cardLocked?'<span class=\"pill-warn\">🔒 THẺ ĐANG KHÓA</span>':'<span class=\"pill-ok\">✅ Sẵn sàng</span>';"
                + "    document.getElementById('kioskCardStatus').innerHTML=`Thẻ trên đầu đọc: <b style='color:#2563eb;'>${escHtml(activeId||'Chưa có thẻ')}</b> • Hạn mức: <b>${myCount}/5 cuốn</b> ${lockBadge}`;"
                + "    document.getElementById('kioskReaderMeta').textContent=`Đầu đọc: ${d.reader||'-'} • Dữ liệu thẻ: ${d.activeStudentInfo||'-'}`;"
                + "    const tb=document.getElementById('kioskBooksBody'); tb.innerHTML='';"
                + "    books.forEach(b=>{"
                + "      const hex='0x'+b.bookCode.toString(16).toUpperCase().padStart(4,'0');"
                + "      const isMine=b.borrowed&&b.studentId===activeId;"
                + "      let statusHtml='<span class=\"pill-ok\">Có sẵn</span>';"
                + "      let actionHtml=`<button class='btn-primary' style='padding:6px 11px;font-size:12px;' onclick=\"kioskTransact('BORROW',${b.bookCode})\">Quẹt thẻ mượn</button>`;"
                + "      if(isMine){"
                + "        statusHtml='<span class=\"pill-ok\" style=\"background:#eff6ff;color:#1d4ed8;\">Đang mượn</span>';"
                + "        actionHtml=`<button class='btn-soft' style='padding:6px 11px;font-size:12px;' onclick=\"kioskTransact('RETURN',${b.bookCode})\">Quẹt thẻ trả</button>`;"
                + "      }else if(b.borrowed){"
                + "        statusHtml=`<span class=\"pill-wait\">${escHtml(b.studentId||'SV khác')} đang mượn</span>`;"
                + "        actionHtml=`<button class='btn-soft' disabled style='opacity:0.55;cursor:not-allowed;padding:6px 11px;font-size:12px;'>Đã mượn</button>`;"
                + "      }"
                + "      const rsaCell=(b.borrowed&&b.rsaSignatureHex)?(b.verifiedByServer?'<span class=\"pill-ok\">RSA-1024 ✓</span>':'<span class=\"pill-wait\">Đã ký chip</span>'):'-';"
                + "      const tr=document.createElement('tr');"
                + "      tr.innerHTML=`<td><span class='code-pill'>${hex}</span></td><td><b>${escHtml(b.bookTitle)}</b><div style='font-size:11.5px;color:#64748b;margin-top:2px;'>${escHtml(b.author)}</div></td><td>${statusHtml}</td><td>${rsaCell}</td><td style='white-space:nowrap;'>${actionHtml}</td>`;"
                + "      tb.appendChild(tr);"
                + "    });"
                + "  }catch(e){}"
                + "}"
                + "async function kioskTransact(action,bookCode){"
                + "  const pin=document.getElementById('kioskPinInput').value.trim();"
                + "  const banner=document.getElementById('kioskResultBanner');"
                + "  const logEl=document.getElementById('kioskApduLog');"
                + "  logEl.textContent='Đang gửi chuỗi lệnh APDU qua đầu đọc tới SmartCampusApplet...';"
                + "  try{"
                + "    const r=await authFetch('/api/library/kiosk-transact',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,bookCode,pin})});"
                + "    const d=await r.json();"
                + "    banner.className='kiosk-banner '+(d.success?'ok':'err');"
                + "    if(d.success){"
                + "      const codes=(d.chipBorrowedCodes||[]).join(', ')||'Trống';"
                + "      banner.textContent=`✓ ${d.message} | SW=${d.swHex} | EEPROM thẻ: ${d.chipBorrowedCount}/5 cuốn (${codes})`;"
                + "    }else{"
                + "      banner.textContent=`✗ ${d.message||'Giao dịch thất bại'}`;"
                + "    }"
                + "    const traceText=(d.apduTrace&&d.apduTrace.length)?d.apduTrace.join('\\n'):(d.message||'');"
                + "    logEl.textContent=traceText;"
                + "    refreshLibraryKiosk();"
                + "    refreshDb();"
                + "  }catch(err){"
                + "    banner.className='kiosk-banner err';"
                + "    banner.textContent='✗ Lỗi kết nối đầu đọc: '+err;"
                + "  }"
                + "}"
                + "async function deleteCard(id){"
                + "  const reason=prompt('Nhập lý do thu hồi thẻ '+id+' (VD: Mất thẻ, Hỏng chip, Thôi học):','Mất thẻ');"
                + "  if(reason===null)return;"
                + "  const r=await authFetch('/api/cards/revoke',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({studentId:id,reason:reason.trim()||'Thu hồi thẻ qua quản trị'})});"
                + "  const d=await r.json();"
                + "  if(!r.ok||!d.revoked){alert(d.message||'Không thể thu hồi thẻ.');return;}"
                + "  alert('Đã thu hồi thẻ '+id+' (dữ liệu học vụ & ví vẫn được bảo toàn)!');"
                + "  refreshDb();"
                + "}"
                + "function uploadCustomScr(input){"
                + "  if(!input.files||!input.files[0])return;"
                + "  const reader=new FileReader();"
                + "  reader.onload=async(e)=>{"
                + "    const text=e.target.result;"
                + "    const r=await authFetch('/api/load-scr',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scriptContent:text})});"
                + "    const d=await r.json();"
                + "    if(!r.ok){document.getElementById('logBox').textContent='✗ '+(d.message||'Không có quyền nạp .scr');return;}"
                + "    document.getElementById('logBox').textContent='✓ ĐÃ NẠP FILE .SCR & CẬP NHẬT SQLITE:\\nSinh viên: '+d.activeStudentInfo+'\\n\\n'+d.logs.join('\\n');"
                + "    refreshDb();"
                + "  };"
                + "  reader.readAsText(input.files[0],'UTF-8');"
                + "}"
                + "function loadInitialStaffData(){"
                + "  loadCourses(); refreshSessions(); refreshDb(); refreshLibraryKiosk(); pollApduMonitor();"
                + "}"
                + "function swBadgeClass(sw){"
                + "  if(sw==='9000') return 'apdu-sw-ok';"
                + "  if(sw&&sw.startsWith('63')) return 'apdu-sw-warn';"
                + "  return 'apdu-sw-err';"
                + "}"
                + "function renderApduEntries(){"
                + "  const box=document.getElementById('apduStreamBox'); if(!box)return;"
                + "  const filter=(document.getElementById('apduFilterSelect')?.value)||'ALL';"
                + "  const list=filter==='ALL'?apduEntries:apduEntries.filter(e=>e.category===filter);"
                + "  document.getElementById('apduCountInfo').textContent=`${list.length} / ${apduEntries.length} gói APDU`;"
                + "  document.getElementById('tabBadgeApdu').textContent=String(apduEntries.length);"
                + "  if(!list.length){box.innerHTML='<div style=\"color:#94a3b8;\">Chưa có gói APDU nào khớp bộ lọc. Hãy thao tác trên điện thoại hoặc bấm Kiểm chứng nhanh...</div>';return;}"
                + "  const html=list.slice().reverse().map(e=>{"
                + "    const t=new Date(e.tsMs).toLocaleTimeString('vi-VN',{hour12:false});"
                + "    const srcCls=e.source==='PHONE'?'apdu-src-phone':'apdu-src-pc';"
                + "    const respShow=e.respDataHex?(e.respDataHex+' ('+e.respDataLen+'B)'):'<empty>';"
                + "    return `<div class='apdu-row'>"
                + "      <div class='apdu-row-head'>"
                + "        <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>"
                + "          <span style='color:#64748b;font-weight:700;'>#${e.seq}</span>"
                + "          <span style='color:#94a3b8;'>${escHtml(t)}</span>"
                + "          <span class='apdu-tag ${srcCls}'>${escHtml(e.source)}</span>"
                + "          <span style='font-weight:700;color:#f8fafc;'>${escHtml(e.label)}</span>"
                + "        </div>"
                + "        <div style='display:flex;gap:6px;align-items:center;'>"
                + "          <span class='apdu-tag ${swBadgeClass(e.sw)}'>SW=${escHtml(e.sw)}</span>"
                + "          <span style='color:#94a3b8;font-size:11px;'>${e.timeMs} ms</span>"
                + "        </div>"
                + "      </div>"
                + "      <div class='apdu-hex'><span style='color:#38bdf8;font-weight:700;'>&gt;&gt;</span> ${escHtml(e.cmdHex)}</div>"
                + "      <div class='apdu-hex'><span style='color:#34d399;font-weight:700;'>&lt;&lt;</span> ${escHtml(respShow)}</div>"
                + "    </div>`;"
                + "  }).join('');"
                + "  box.innerHTML=html;"
                + "}"
                + "async function pollApduMonitor(){"
                + "  if(!staffToken||!staffProfile||apduPaused)return;"
                + "  try{"
                + "    const r=await authFetch('/api/apdu/logs?since='+lastApduSeq);"
                + "    if(!r.ok)return;"
                + "    const d=await r.json();"
                + "    const meta=document.getElementById('apduMonitorMeta');"
                + "    if(meta)meta.textContent=`Đầu đọc: ${d.reader||'-'} • Thẻ active: ${d.activeStudentId||'-'} • Đang theo dõi trực tiếp /api/apdu`;"
                + "    if(Array.isArray(d.entries)&&d.entries.length>0){"
                + "      d.entries.forEach(item=>{apduEntries.push(item);});"
                + "      if(apduEntries.length>200) apduEntries=apduEntries.slice(apduEntries.length-200);"
                + "      lastApduSeq=d.lastSeq||lastApduSeq;"
                + "      renderApduEntries();"
                + "    }"
                + "  }catch(e){}"
                + "}"
                + "function toggleApduPause(){"
                + "  apduPaused=!apduPaused;"
                + "  const btn=document.getElementById('btnToggleApduPause');"
                + "  if(btn) btn.textContent=apduPaused?'▶ Tiếp tục':'⏸ Tạm dừng';"
                + "}"
                + "async function clearApduMonitor(){"
                + "  try{await authFetch('/api/apdu/logs/clear',{method:'POST'});}catch(e){}"
                + "  apduEntries=[]; lastApduSeq=0; renderApduEntries();"
                + "}"
                + "async function inspectChip(action){"
                + "  const box=document.getElementById('inspectResultBox');"
                + "  box.style.display='block';"
                + "  box.textContent='Đang gửi lệnh kiểm chứng trực tiếp xuống thẻ...';"
                + "  try{"
                + "    const r=await authFetch('/api/apdu/inspect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action})});"
                + "    const d=await r.json();"
                + "    if(action==='AES_RAW'){"
                + "      if(d.ok){"
                + "        let diff='';"
                + "        if(lastAesCipherHex){diff=(lastAesCipherHex!==d.cipherHex)?'\\n[SO SÁNH] ✓ BẢN MÃ AES ĐÃ THAY ĐỔI HOÀN TOÀN SO VỚI LẦN ĐỌC TRƯỚC!':'\\n[SO SÁNH] Bản mã giống lần đọc trước (chưa đổi PIN/hồ sơ).';}"
                + "        lastAesCipherHex=d.cipherHex;"
                + "        box.innerHTML=`<span style='color:#34d399;font-weight:700;'>✓ Đọc bản mã AES-128 CBC từ EEPROM (80 21 01) thành công (SW=${escHtml(d.sw)} • ${d.cipherLen} byte)</span><br>Thẻ: <b>${escHtml(d.activeStudentId)}</b> • Đầu đọc: ${escHtml(d.reader)}<br>Ciphertext Hex: <span style='color:#fde68a;'>${escHtml(d.cipherHex)}</span>${diff?('<br><span style=\"color:#38bdf8;font-weight:700;\">'+escHtml(diff.trim())+'</span>'):''}`;"
                + "      }else{"
                + "        box.innerHTML=`<span style='color:#fda4af;font-weight:700;'>✗ Không đọc được bản mã AES (SW=${escHtml(d.sw)})</span>`;"
                + "      }"
                + "    }else if(action==='RSA_CAMPUS'||action==='RSA_WALLET'){"
                + "      const title=action==='RSA_WALLET'?'BankWalletApplet (...07 01)':'SmartCampusApplet (...06 01)';"
                + "      if(d.ok){"
                + "        box.innerHTML=`<span style='color:#34d399;font-weight:700;'>✓ Public Key RSA-1024 — ${escHtml(title)} (SW=${escHtml(d.sw)})</span><br>Modulus N (${d.modulusLen}B): <span style='color:#fde68a;'>${escHtml(d.modulusHex)}</span><br>Exponent E: <span style='color:#38bdf8;'>${escHtml(d.exponentHex)}</span>`;"
                + "      }else{"
                + "        box.innerHTML=`<span style='color:#fda4af;font-weight:700;'>✗ Không đọc được Public Key RSA (${escHtml(title)}, SW=${escHtml(d.sw)})</span>`;"
                + "      }"
                + "    }"
                + "    pollApduMonitor();"
                + "  }catch(err){box.textContent='Lỗi kết nối BridgeServer: '+err;}"
                + "}"
                + "function formatBytes(b){if(!b||b<1024)return (b||0)+' B';if(b<1048576)return (b/1024).toFixed(1)+' KB';return (b/1048576).toFixed(2)+' MB';}"
                + "function switchDbSubTab(tab){"
                + "  dbSubTab=tab;"
                + "  document.getElementById('dbViewData').style.display=(tab==='data')?'block':'none';"
                + "  document.getElementById('dbViewSchema').style.display=(tab==='schema')?'block':'none';"
                + "  document.getElementById('dbViewSql').style.display=(tab==='sql')?'block':'none';"
                + "  document.getElementById('dbSubBtnData').classList.toggle('active',tab==='data');"
                + "  document.getElementById('dbSubBtnSchema').classList.toggle('active',tab==='schema');"
                + "  document.getElementById('dbSubBtnSql').classList.toggle('active',tab==='sql');"
                + "}"
                + "function renderDbTableList(){"
                + "  const box=document.getElementById('dbTableList'); if(!box)return;"
                + "  box.innerHTML='';"
                + "  const chips=document.getElementById('dbSqlPresetChips');"
                + "  if(chips) chips.innerHTML='';"
                + "  dbExplorerTables.forEach(t=>{"
                + "    const b=document.createElement('button');"
                + "    b.className='db-table-item'+(t.name===dbActiveTable?' active':'');"
                + "    b.onclick=()=>selectDbTable(t.name);"
                + "    b.innerHTML=`<span style='overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'>${escHtml(t.name)}</span><span class='db-table-cnt'>${t.rowCount}</span>`;"
                + "    box.appendChild(b);"
                + "    if(chips){"
                + "      const c=document.createElement('button'); c.className='db-chip'; c.textContent=t.name;"
                + "      c.onclick=()=>{document.getElementById('dbSqlInput').value='SELECT * FROM \"'+t.name+'\" LIMIT 50;';runReadOnlySql();};"
                + "      chips.appendChild(c);"
                + "    }"
                + "  });"
                + "}"
                + "async function refreshDbExplorer(reloadActive){"
                + "  if(!staffToken||!staffProfile||staffProfile.role!=='SUPER_ADMIN')return;"
                + "  try{"
                + "    const r=await authFetch('/api/db/tables');"
                + "    if(!r.ok)return;"
                + "    const d=await r.json();"
                + "    dbExplorerTables=d.tables||[];"
                + "    const meta=document.getElementById('dbExplorerMeta');"
                + "    if(meta) meta.textContent=`Tệp: ${d.dbPath||'smartcard.db'} • Dung lượng: ${formatBytes(d.fileSizeBytes)} • ${dbExplorerTables.length} bảng`;"
                + "    const names=dbExplorerTables.map(t=>t.name);"
                + "    let needLoad=!!reloadActive;"
                + "    if(!dbActiveTable||!names.includes(dbActiveTable)){"
                + "      dbActiveTable=names.includes('cards')?'cards':(names[0]||'');"
                + "      dbTableOffset=0; needLoad=true;"
                + "    }"
                + "    renderDbTableList();"
                + "    if(needLoad&&dbActiveTable) loadDbTableData();"
                + "  }catch(e){}"
                + "}"
                + "function selectDbTable(name){"
                + "  dbActiveTable=name; dbTableOffset=0;"
                + "  const inp=document.getElementById('dbSearchInput'); if(inp)inp.value='';"
                + "  renderDbTableList();"
                + "  loadDbTableData();"
                + "}"
                + "function applyDbSearch(){dbTableOffset=0; loadDbTableData();}"
                + "function clearDbSearch(){const inp=document.getElementById('dbSearchInput');if(inp)inp.value='';dbTableOffset=0;loadDbTableData();}"
                + "function pageDbTable(dir){"
                + "  const next=dbTableOffset+(dir*dbTableLimit);"
                + "  if(next<0||next>=dbTableTotalRows)return;"
                + "  dbTableOffset=next; loadDbTableData();"
                + "}"
                + "function renderExplorerGrid(headId,bodyId,cols,rows,sourceKey){"
                + "  const hd=document.getElementById(headId); const bd=document.getElementById(bodyId);"
                + "  if(!hd||!bd)return;"
                + "  hd.innerHTML=''; bd.innerHTML='';"
                + "  if(!cols||!cols.length){bd.innerHTML='<tr><td style=\"color:#64748b;\">Không có cột nào.</td></tr>';return;}"
                + "  const htr=document.createElement('tr');"
                + "  cols.forEach(c=>{const th=document.createElement('th');th.textContent=c;htr.appendChild(th);});"
                + "  hd.appendChild(htr);"
                + "  if(!rows||!rows.length){"
                + "    bd.innerHTML=`<tr><td colspan='${cols.length}' style='text-align:center;color:#64748b;padding:20px;'>Không có dữ liệu phù hợp.</td></tr>`;"
                + "    return;"
                + "  }"
                + "  rows.forEach((row,rIdx)=>{"
                + "    const tr=document.createElement('tr');"
                + "    cols.forEach((colName,cIdx)=>{"
                + "      const td=document.createElement('td');"
                + "      const val=row[cIdx];"
                + "      if(val===null||val===undefined){"
                + "        td.innerHTML='<span class=\"db-null\">NULL</span>';"
                + "      }else{"
                + "        const s=String(val);"
                + "        const isLong=s.length>36||colName.indexOf('avatar')>=0||colName.indexOf('key')>=0||colName.indexOf('signature')>=0||colName.indexOf('ciphertext')>=0;"
                + "        if(isLong){"
                + "          const preview=s.length>42?s.slice(0,42)+'…':s;"
                + "          td.innerHTML=`<button class='db-cell-btn' title='Bấm để xem đầy đủ (${s.length} ký tự)' onclick=\"openCellModal('${sourceKey}',${rIdx},${cIdx})\">${escHtml(preview)}</button>`;"
                + "        }else{"
                + "          td.textContent=s;"
                + "        }"
                + "      }"
                + "      tr.appendChild(td);"
                + "    });"
                + "    bd.appendChild(tr);"
                + "  });"
                + "}"
                + "async function loadDbTableData(){"
                + "  if(!staffToken||!dbActiveTable)return;"
                + "  const badge=document.getElementById('dbActiveTableBadge'); if(badge)badge.textContent=dbActiveTable;"
                + "  const q=document.getElementById('dbSearchInput')?document.getElementById('dbSearchInput').value.trim():'';"
                + "  try{"
                + "    const url=`/api/db/table?name=${encodeURIComponent(dbActiveTable)}&limit=${dbTableLimit}&offset=${dbTableOffset}&q=${encodeURIComponent(q)}`;"
                + "    const r=await authFetch(url);"
                + "    const d=await r.json();"
                + "    if(!r.ok||d.error){"
                + "      document.getElementById('dbRawBody').innerHTML=`<tr><td style='color:#b91c1c;padding:16px;'>${escHtml(d.error||'Lỗi tải bảng')}</td></tr>`;"
                + "      return;"
                + "    }"
                + "    dbTableTotalRows=d.totalRows||0;"
                + "    dbRenderedCols=d.columns||[]; dbRenderedRows=d.rows||[];"
                + "    renderExplorerGrid('dbRawHead','dbRawBody',dbRenderedCols,dbRenderedRows,'table');"
                + "    const from=dbTableTotalRows===0?0:(dbTableOffset+1);"
                + "    const to=Math.min(dbTableTotalRows,dbTableOffset+dbRenderedRows.length);"
                + "    document.getElementById('dbPageInfo').textContent=`${from}-${to} / ${dbTableTotalRows} dòng`;"
                + "    document.getElementById('dbPrevBtn').disabled=(dbTableOffset<=0);"
                + "    document.getElementById('dbNextBtn').disabled=(dbTableOffset+dbTableLimit>=dbTableTotalRows);"
                + "    const sb=document.getElementById('dbSchemaBody'); if(sb){sb.innerHTML='';(d.schema||[]).forEach(col=>{"
                + "      const tr=document.createElement('tr');"
                + "      tr.innerHTML=`<td>${col.cid}</td><td><b>${escHtml(col.name)}</b></td><td><span class='code-pill'>${escHtml(col.type||'TEXT')}</span></td><td>${col.pk?'<span class=\"pill-ok\">PK</span>':'-'}</td><td>${col.notNull?'Có':'Không'}</td><td>${col.defaultValue===null?'<span class=\"db-null\">NULL</span>':escHtml(col.defaultValue)}</td><td>${col.fk?escHtml(col.fk):'-'}</td>`;"
                + "      sb.appendChild(tr);"
                + "    });}"
                + "    const ddl=document.getElementById('dbDdlBox'); if(ddl)ddl.textContent=d.ddl||'(Không có DDL)';"
                + "  }catch(e){}"
                + "}"
                + "async function runReadOnlySql(){"
                + "  if(!staffToken)return;"
                + "  const sql=document.getElementById('dbSqlInput').value;"
                + "  const meta=document.getElementById('dbSqlMeta');"
                + "  meta.style.color='#475569'; meta.textContent='Đang thực thi truy vấn...';"
                + "  try{"
                + "    const r=await authFetch('/api/db/query',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sql,maxRows:100})});"
                + "    const d=await r.json();"
                + "    if(!r.ok||!d.ok){"
                + "      meta.style.color='#b91c1c'; meta.textContent='✗ '+(d.error||'Lỗi SQL');"
                + "      document.getElementById('dbSqlHead').innerHTML=''; document.getElementById('dbSqlBody').innerHTML='';"
                + "      return;"
                + "    }"
                + "    dbSqlRenderedCols=d.columns||[]; dbSqlRenderedRows=d.rows||[];"
                + "    renderExplorerGrid('dbSqlHead','dbSqlBody',dbSqlRenderedCols,dbSqlRenderedRows,'sql');"
                + "    meta.style.color='#047857';"
                + "    meta.textContent=`✓ Trả về ${d.rowCount} dòng trong ${d.elapsedMs} ms${d.truncated?' (giới hạn hiển thị 100 dòng)':''}`;"
                + "  }catch(e){meta.style.color='#b91c1c';meta.textContent='✗ Lỗi kết nối BridgeServer';}"
                + "}"
                + "function openCellModal(sourceKey,rIdx,cIdx){"
                + "  const cols=sourceKey==='sql'?dbSqlRenderedCols:dbRenderedCols;"
                + "  const rows=sourceKey==='sql'?dbSqlRenderedRows:dbRenderedRows;"
                + "  if(!rows[rIdx])return;"
                + "  const colName=cols[cIdx]||('Cột '+cIdx);"
                + "  const raw=rows[rIdx][cIdx];"
                + "  const txt=raw===null||raw===undefined?'NULL':String(raw);"
                + "  cellModalRawText=txt;"
                + "  document.getElementById('cellModalTitle').textContent='Cột: '+colName;"
                + "  document.getElementById('cellModalMeta').textContent=`Bảng: ${sourceKey==='sql'?'SQL Query':dbActiveTable} • Độ dài: ${txt.length} ký tự`;"
                + "  document.getElementById('cellModalContent').textContent=txt;"
                + "  const wrap=document.getElementById('cellModalPreviewWrap');"
                + "  const img=document.getElementById('cellModalImg');"
                + "  const clean=txt.replace(/\\s+/g,'');"
                + "  const looksImg=clean.length>20&&(clean.startsWith('UklGR')||clean.startsWith('iVBOR')||clean.startsWith('/9j/')||clean.startsWith('data:image/'));"
                + "  if(looksImg){"
                + "    img.src=clean.startsWith('data:image/')?clean:('data:image/webp;base64,'+clean);"
                + "    wrap.style.display='block';"
                + "  }else{"
                + "    img.removeAttribute('src'); wrap.style.display='none';"
                + "  }"
                + "  document.getElementById('cellInspectorModal').style.display='flex';"
                + "}"
                + "function closeCellModal(){const m=document.getElementById('cellInspectorModal');if(m)m.style.display='none';}"
                + "async function copyCellModalText(){try{await navigator.clipboard.writeText(cellModalRawText);}catch(e){}}"
                + "async function downloadSqliteDb(){"
                + "  if(!staffToken)return;"
                + "  try{"
                + "    const r=await authFetch('/api/db/download');"
                + "    if(!r.ok){alert('Không thể tải smartcard.db');return;}"
                + "    const blob=await r.blob();"
                + "    const url=URL.createObjectURL(blob);"
                + "    const a=document.createElement('a'); a.href=url; a.download='smartcard.db';"
                + "    document.body.appendChild(a); a.click(); a.remove();"
                + "    setTimeout(()=>URL.revokeObjectURL(url),1500);"
                + "  }catch(e){alert('Lỗi tải file SQLite: '+e);}"
                + "}"
                + "document.addEventListener('keydown',e=>{if(e.key==='Escape')closeCellModal();});"
                + "async function initWebConsole(){"
                + "  if(staffToken){"
                + "    try{"
                + "      const r=await fetch('/api/auth/me',{headers:{'Authorization':'Bearer '+staffToken}});"
                + "      if(r.ok){staffProfile=await r.json();applyStaffUi();loadInitialStaffData();return;}"
                + "    }catch(e){}"
                + "    staffToken=''; staffProfile=null;"
                + "    try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}"
                + "  }"
                + "  applyStaffUi();"
                + "}"
                + "initWebConsole();"
                + "setInterval(tickAttendanceCountdowns, 1000);"
                + "setInterval(refreshSessions, 2000);"
                + "setInterval(refreshDb, 3000);"
                + "setInterval(refreshLibraryKiosk, 3000);"
                + "setInterval(pollApduMonitor, 700);"
                + "</script></body></html>";
        return headAndBody + scriptPart;
    }

    private static boolean handleCorsAndPreflight(HttpExchange exchange) throws IOException {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return true;
        }
        return false;
    }

    private static String extractBearerToken(HttpExchange exchange) {
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth == null) return null;
        String trimmed = auth.trim();
        if (trimmed.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return trimmed.substring(7).trim();
        }
        return null;
    }

    private static boolean hasValidAdminSession(HttpExchange exchange) {
        long now = System.currentTimeMillis();
        activeAdminSessions.entrySet().removeIf(e -> now > e.getValue().expiresAtMs);
        String token = extractBearerToken(exchange);
        if (token == null || token.isEmpty()) return false;
        AdminSession session = activeAdminSessions.get(token);
        return session != null && now <= session.expiresAtMs;
    }

    private static AdminSession requireRoles(HttpExchange exchange, String... allowedRoles) throws IOException {
        long now = System.currentTimeMillis();
        activeAdminSessions.entrySet().removeIf(e -> now > e.getValue().expiresAtMs);
        String token = extractBearerToken(exchange);
        if (token == null || token.isEmpty()) {
            sendJson(exchange, 401, "{\"status\":\"error\",\"errorCode\":\"UNAUTHORIZED\",\"message\":\"Yêu cầu đăng nhập quản trị viên.\"}");
            return null;
        }
        AdminSession session = activeAdminSessions.get(token);
        if (session == null || now > session.expiresAtMs) {
            if (session != null) activeAdminSessions.remove(token);
            sendJson(exchange, 401, "{\"status\":\"error\",\"errorCode\":\"SESSION_EXPIRED\",\"message\":\"Phiên làm việc đã hết hạn. Vui lòng đăng nhập lại.\"}");
            return null;
        }
        session.expiresAtMs = now + ADMIN_SESSION_TTL_MS;
        if (allowedRoles != null && allowedRoles.length > 0) {
            boolean allowed = false;
            for (String role : allowedRoles) {
                if (role.equalsIgnoreCase(session.role)) {
                    allowed = true;
                    break;
                }
            }
            if (!allowed) {
                sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"FORBIDDEN\",\"message\":\"Tài khoản (" + escapeJson(session.role) + ") không có quyền thực hiện thao tác này.\"}");
                return null;
            }
        }
        return session;
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    private static String extractJsonString(String json, String key) {
        if (json == null || key == null) return "";
        String pattern = "\"" + key + "\"";
        int idx = json.indexOf(pattern);
        if (idx < 0) return "";
        int colon = json.indexOf(':', idx + pattern.length());
        if (colon < 0) return "";
        int start = colon + 1;
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) {
            start++;
        }
        if (start >= json.length() || json.charAt(start) != '"') {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = start + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '\\' && i + 1 < json.length()) {
                char next = json.charAt(++i);
                if (next == 'n') sb.append('\n');
                else if (next == 'r') sb.append('\r');
                else if (next == 't') sb.append('\t');
                else if (next == 'u' && i + 4 < json.length()) {
                    try {
                        sb.append((char) Integer.parseInt(json.substring(i + 1, i + 5), 16));
                        i += 4;
                    } catch (NumberFormatException ignored) {
                        sb.append('u');
                    }
                } else sb.append(next);
            } else if (c == '"') {
                break;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static int extractJsonInt(String json, String key, int defaultVal) {
        String raw = extractJsonRawPrimitive(json, key);
        if (raw.isEmpty()) return defaultVal;
        try {
            return Integer.parseInt(raw);
        } catch (Exception e) {
            return defaultVal;
        }
    }

    private static long extractJsonLong(String json, String key, long defaultVal) {
        String raw = extractJsonRawPrimitive(json, key);
        if (raw.isEmpty()) return defaultVal;
        try {
            return Long.parseLong(raw);
        } catch (Exception e) {
            return defaultVal;
        }
    }

    private static boolean extractJsonBoolean(String json, String key, boolean defaultVal) {
        String raw = extractJsonRawPrimitive(json, key);
        if (raw.isEmpty()) return defaultVal;
        return "true".equalsIgnoreCase(raw) || "1".equals(raw);
    }

    private static String extractJsonRawPrimitive(String json, String key) {
        String pattern = "\"" + key + "\"";
        int idx = json.indexOf(pattern);
        if (idx < 0) return "";
        int colon = json.indexOf(':', idx + pattern.length());
        if (colon < 0) return "";
        int start = colon + 1;
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) {
            start++;
        }
        if (start >= json.length()) return "";
        if (json.charAt(start) == '"') {
            return extractJsonString(json, key);
        }
        int end = start;
        while (end < json.length() && ",}\r\n\t ".indexOf(json.charAt(end)) < 0) {
            end++;
        }
        return json.substring(start, end).trim();
    }

    private static byte[] hexToBytes(String hex) {
        String clean = hex.replaceAll("[^0-9A-Fa-f]", "");
        int len = clean.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(clean.charAt(i), 16) << 4)
                    + Character.digit(clean.charAt(i + 1), 16));
        }
        return out;
    }

    private static byte[] buildCanonicalWalletReceipt(byte insCode, int amount, int newBalance, int tsInt) {
        return new byte[]{
                insCode,
                (byte) ((amount >> 24) & 0xFF),
                (byte) ((amount >> 16) & 0xFF),
                (byte) ((amount >> 8) & 0xFF),
                (byte) (amount & 0xFF),
                (byte) ((newBalance >> 24) & 0xFF),
                (byte) ((newBalance >> 16) & 0xFF),
                (byte) ((newBalance >> 8) & 0xFF),
                (byte) (newBalance & 0xFF),
                (byte) ((tsInt >> 24) & 0xFF),
                (byte) ((tsInt >> 16) & 0xFF),
                (byte) ((tsInt >> 8) & 0xFF),
                (byte) (tsInt & 0xFF)
        };
    }

    private static synchronized boolean verifyWalletReceiptOnServer(
            String studentId, boolean isCredit, int amount, int balanceAfter, long ts, String sigHex) {
        if (sigHex == null || sigHex.trim().length() < 64) {
            return false;
        }
        String cleanSig = sigHex.replaceAll("[^0-9A-Fa-f]", "");
        if (cleanSig.length() != 256) {
            return false;
        }
        byte[] sigBytes = hexToBytes(cleanSig);
        if (sigBytes.length != 128) {
            return false;
        }
        byte[] canonicalPayload = buildCanonicalWalletReceipt(
                (byte) (isCredit ? 0x40 : 0x41), amount, balanceAfter, (int) ts);

        DatabaseManager.CardPublicKeyRecord virtualKey = getVirtualWalletPublicKey(studentId);
        if (virtualKey != null && verifyWithHexKey(virtualKey.modulusHex, virtualKey.exponentHex, canonicalPayload, sigBytes)) {
            return true;
        }

        try {
            DatabaseManager.CardPublicKeyRecord dbKey = DatabaseManager.getWalletPublicKey(studentId);
            if (dbKey != null && verifyWithHexKey(dbKey.modulusHex, dbKey.exponentHex, canonicalPayload, sigBytes)) {
                return true;
            }
        } catch (Exception ignored) {
        }

        return false;
    }

    private static String getQueryParam(String query, String key) {
        if (query == null || query.isEmpty() || key == null) return "";
        for (String part : query.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                try {
                    String k = java.net.URLDecoder.decode(part.substring(0, eq), StandardCharsets.UTF_8);
                    if (key.equals(k)) {
                        return java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8).trim();
                    }
                } catch (IllegalArgumentException ignored) {
                    return "";
                }
            }
        }
        return "";
    }

    private static int parseIntSafe(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) return fallback;
        try {
            return Integer.parseInt(raw.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    private static long parseLongSafe(String raw, long fallback) {
        if (raw == null || raw.trim().isEmpty()) return fallback;
        try {
            return Long.parseLong(raw.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    private static int extractSw(byte[] resp) {
        if (resp == null || resp.length < 2) return 0x6F00;
        return ((resp[resp.length - 2] & 0xFF) << 8) | (resp[resp.length - 1] & 0xFF);
    }

    private static String formatApduTraceLine(String label, byte[] cmd, byte[] resp) {
        int sw = extractSw(resp);
        byte[] data = (resp != null && resp.length >= 2)
                ? Arrays.copyOf(resp, resp.length - 2)
                : new byte[0];
        String dataHex = bytesToHex(data);
        if (dataHex.length() > 64) {
            dataHex = dataHex.substring(0, 64) + "...(" + data.length + "B)";
        }
        return String.format("[%s] >> %s | << %s (SW=%04X)",
                label, bytesToHex(cmd), dataHex.isEmpty() ? "<empty>" : dataHex, sw);
    }

    private static String bytesToHexSpaced(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 3);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(String.format("%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    private static String[] describeApdu(byte[] cmdBytes) {
        if (cmdBytes == null || cmdBytes.length < 4) {
            return new String[]{"RAW APDU", "OTHER"};
        }
        int cla = cmdBytes[0] & 0xFF;
        int ins = cmdBytes[1] & 0xFF;
        int p1 = cmdBytes[2] & 0xFF;
        if (cla == 0x00 && ins == 0xA4) {
            String cmdHex = bytesToHex(cmdBytes);
            if (cmdHex.contains(VirtualSmartCardEmulator.WALLET_AID_HEX)) {
                return new String[]{"SELECT BankWalletApplet (...07 01)", "SELECT"};
            }
            if (cmdHex.contains(VirtualSmartCardEmulator.CAMPUS_AID_HEX)) {
                return new String[]{"SELECT SmartCampusApplet (...06 01)", "SELECT"};
            }
            return new String[]{"SELECT Applet (0xA4)", "SELECT"};
        }
        switch (ins) {
            case 0x10:
                return new String[]{"VERIFY_PIN (0x10)", "PIN"};
            case 0x11:
                return new String[]{"CHANGE_PIN + Re-encrypt (0x11)", "PIN"};
            case 0x12:
                return new String[]{p1 == 1 ? "PUK_LOCK (0x12 P1=01)" : (p1 == 2 ? "PUK_ADMIN_SESSION (0x12 P1=02)" : "UNBLOCK_PIN_PUK (0x12 P1=00)"), "PIN"};
            case 0x13:
                return new String[]{p1 == 0 ? "GEN_RSA_KEYPAIR (0x13 P1=00)" : (p1 == 1 ? "GET_RSA_MODULUS (0x13 P1=01)" : "GET_RSA_EXPONENT (0x13 P1=02)"), "RSA"};
            case 0x14:
                return new String[]{"SIGN_CHALLENGE RSA-1024 (0x14)", "RSA"};
            case 0x15:
                return new String[]{"RSA_DECRYPT K_priv (0x15)", "RSA"};
            case 0x20:
                return new String[]{"SET_STUDENT_INFO AES-128 (0x20)", "DATA"};
            case 0x21:
                return new String[]{p1 == 1 ? "GET_RAW_AES_CIPHERTEXT (0x21 P1=01)" : "GET_DECRYPTED_PROFILE (0x21 P1=00)", "DATA"};
            case 0x22:
                return new String[]{"UPLOAD_AVATAR_CHUNK AES-CTR (0x22)", "DATA"};
            case 0x23:
                return new String[]{"DOWNLOAD_AVATAR_CHUNK AES-CTR (0x23)", "DATA"};
            case 0x30:
                return new String[]{"GET_ACADEMIC_LIBRARY_STATUS (0x30)", "CAMPUS"};
            case 0x31:
                return new String[]{p1 == 2 ? "BORROW_BOOK + RSA (0x31 P1=02)" : "ATTENDANCE_SIGN + RSA (0x31 P1=01)", "CAMPUS"};
            case 0x32:
                return new String[]{p1 == 1 ? "RETURN_BOOK + RSA (0x32 P1=01)" : "LAB_ACCESS + RSA (0x32 P1=02)", "CAMPUS"};
            case 0x33:
                return new String[]{"GET_ACTIVITY_LOG (0x33)", "CAMPUS"};
            case 0x40:
                return new String[]{"WALLET_CREDIT + RSA (0x40)", "WALLET"};
            case 0x41:
                return new String[]{"WALLET_DEBIT + RSA (0x41)", "WALLET"};
            case 0x42:
                return new String[]{"WALLET_GET_BALANCE (0x42)", "WALLET"};
            default:
                return new String[]{String.format("APDU INS=0x%02X P1=0x%02X", ins, p1), "OTHER"};
        }
    }

    static synchronized void recordApduTrace(String source, byte[] cmdBytes, byte[] dataBytes, int sw, long elapsedMs) {
        String[] meta = describeApdu(cmdBytes);
        long seq = apduTraceSeq.incrementAndGet();
        String dataHex = bytesToHexSpaced(dataBytes);
        ApduTraceEntry entry = new ApduTraceEntry(
                seq,
                System.currentTimeMillis(),
                source != null ? source : "BRIDGE",
                activeReaderName,
                meta[0],
                meta[1],
                bytesToHexSpaced(cmdBytes),
                dataHex,
                dataBytes != null ? dataBytes.length : 0,
                String.format("%04X", sw & 0xFFFF),
                elapsedMs
        );
        if (apduTraceLog.size() >= MAX_APDU_TRACE) {
            apduTraceLog.removeFirst();
        }
        apduTraceLog.addLast(entry);
    }

    static synchronized void clearApduTrace() {
        apduTraceLog.clear();
    }

    static synchronized String getApduTraceJsonSince(long sinceSeq) {
        StringBuilder entries = new StringBuilder("[");
        boolean first = true;
        long maxSeq = sinceSeq;
        for (ApduTraceEntry e : apduTraceLog) {
            if (e.seq > maxSeq) maxSeq = e.seq;
            if (e.seq <= sinceSeq) continue;
            if (!first) entries.append(",");
            first = false;
            entries.append("{")
                    .append("\"seq\":").append(e.seq).append(",")
                    .append("\"tsMs\":").append(e.tsMs).append(",")
                    .append("\"source\":\"").append(escapeJson(e.source)).append("\",")
                    .append("\"reader\":\"").append(escapeJson(e.reader)).append("\",")
                    .append("\"label\":\"").append(escapeJson(e.label)).append("\",")
                    .append("\"category\":\"").append(escapeJson(e.category)).append("\",")
                    .append("\"cmdHex\":\"").append(escapeJson(e.cmdHex)).append("\",")
                    .append("\"respDataHex\":\"").append(escapeJson(e.respDataHex)).append("\",")
                    .append("\"respDataLen\":").append(e.respDataLen).append(",")
                    .append("\"sw\":\"").append(escapeJson(e.swHex)).append("\",")
                    .append("\"timeMs\":").append(e.timeMs)
                    .append("}");
        }
        entries.append("]");
        return "{"
                + "\"reader\":\"" + escapeJson(activeReaderName) + "\","
                + "\"activeStudentId\":\"" + escapeJson(virtualCard.activeCardId) + "\","
                + "\"lastSeq\":" + maxSeq + ","
                + "\"total\":" + apduTraceLog.size() + ","
                + "\"entries\":" + entries
                + "}";
    }

    private static synchronized byte[] transmitAndTraceInspect(byte[] cmdBytes) {
        long startNs = System.nanoTime();
        byte[] fullResp = transmitApdu(cmdBytes);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;
        int sw = extractSw(fullResp);
        byte[] dataBytes = (fullResp != null && fullResp.length >= 2)
                ? Arrays.copyOf(fullResp, fullResp.length - 2)
                : new byte[0];
        recordApduTrace("PC_INSPECT", cmdBytes, dataBytes, sw, elapsedMs);
        return fullResp;
    }

    private static synchronized String inspectCardForMonitor(String action) {
        if ("AES_RAW".equals(action)) {
            byte[] cmd = hexToBytes("8021010000");
            byte[] resp = transmitAndTraceInspect(cmd);
            int sw = extractSw(resp);
            if (sw == 0x6D00 || sw == 0x6E00) {
                transmitAndTraceInspect(hexToBytes("00A404000AA00000006203010C060100"));
                resp = transmitAndTraceInspect(cmd);
                sw = extractSw(resp);
            }
            byte[] data = (resp != null && resp.length >= 2) ? Arrays.copyOf(resp, resp.length - 2) : new byte[0];
            return String.format(
                    "{\"ok\":%s,\"action\":\"AES_RAW\",\"sw\":\"%04X\",\"cipherHex\":\"%s\",\"cipherLen\":%d,\"reader\":\"%s\",\"activeStudentId\":\"%s\"}",
                    sw == 0x9000, sw, bytesToHex(data), data.length,
                    escapeJson(activeReaderName), escapeJson(virtualCard.activeCardId));
        }
        if ("RSA_CAMPUS".equals(action) || "RSA_WALLET".equals(action)) {
            boolean isWallet = "RSA_WALLET".equals(action);
            if (isWallet) {
                transmitAndTraceInspect(hexToBytes("00A404000AA00000006203010C070100"));
            }
            byte[] modCmd = hexToBytes("8013010000");
            byte[] modResp = transmitAndTraceInspect(modCmd);
            int modSw = extractSw(modResp);
            if (!isWallet && (modSw == 0x6D00 || modSw == 0x6E00)) {
                transmitAndTraceInspect(hexToBytes("00A404000AA00000006203010C060100"));
                modResp = transmitAndTraceInspect(modCmd);
                modSw = extractSw(modResp);
            }
            byte[] expResp = transmitAndTraceInspect(hexToBytes("8013020000"));
            int expSw = extractSw(expResp);
            byte[] modData = (modResp != null && modResp.length >= 2) ? Arrays.copyOf(modResp, modResp.length - 2) : new byte[0];
            byte[] expData = (expResp != null && expResp.length >= 2) ? Arrays.copyOf(expResp, expResp.length - 2) : new byte[0];
            boolean ok = modSw == 0x9000 && expSw == 0x9000;
            return String.format(
                    "{\"ok\":%s,\"action\":\"%s\",\"sw\":\"%04X\",\"modulusHex\":\"%s\",\"modulusLen\":%d,\"exponentHex\":\"%s\",\"reader\":\"%s\",\"activeStudentId\":\"%s\"}",
                    ok, action, ok ? 0x9000 : (modSw != 0x9000 ? modSw : expSw),
                    bytesToHex(modData), modData.length, bytesToHex(expData),
                    escapeJson(activeReaderName), escapeJson(virtualCard.activeCardId));
        }
        return "{\"ok\":false,\"error\":\"UNKNOWN_ACTION\",\"message\":\"Hành động inspect không hợp lệ.\"}";
    }

    private static String buildKioskErrorJson(String action, DatabaseManager.BookRecord book,
                                              String studentId, String swHex,
                                              String message, List<String> apduTrace) {
        StringBuilder traceJson = new StringBuilder("[");
        for (int i = 0; i < apduTrace.size(); i++) {
            if (i > 0) traceJson.append(",");
            traceJson.append("\"").append(escapeJson(apduTrace.get(i))).append("\"");
        }
        traceJson.append("]");
        return "{"
                + "\"success\":false,"
                + "\"action\":\"" + escapeJson(action) + "\","
                + "\"bookCode\":" + book.bookCode + ","
                + "\"bookTitle\":\"" + escapeJson(book.bookTitle) + "\","
                + "\"studentId\":\"" + escapeJson(studentId) + "\","
                + "\"reader\":\"" + escapeJson(activeReaderName) + "\","
                + "\"swHex\":\"" + escapeJson(swHex) + "\","
                + "\"rsaVerified\":false,"
                + "\"apduTrace\":" + traceJson + ","
                + "\"message\":\"" + escapeJson(message) + "\""
                + "}";
    }

    private static byte[] buildCanonicalAttendancePayload(int sessionId, int tsInt, int timeSlotInt) {
        return new byte[]{
                (byte) ((sessionId >> 8) & 0xFF),
                (byte) (sessionId & 0xFF),
                (byte) ((tsInt >> 24) & 0xFF),
                (byte) ((tsInt >> 16) & 0xFF),
                (byte) ((tsInt >> 8) & 0xFF),
                (byte) (tsInt & 0xFF),
                (byte) ((timeSlotInt >> 24) & 0xFF),
                (byte) ((timeSlotInt >> 16) & 0xFF),
                (byte) ((timeSlotInt >> 8) & 0xFF),
                (byte) (timeSlotInt & 0xFF)
        };
    }

    private static byte[] extractRsaModulusBytes(RSAPublicKey pub) {
        byte[] mod = pub.getModulus().toByteArray();
        if (mod.length == 129 && mod[0] == 0) {
            mod = Arrays.copyOfRange(mod, 1, 129);
        }
        return mod;
    }

    private static void syncVirtualCardPublicKeyToDb(boolean forceOverwrite) {
        if (!dbInitialized || virtualCard == null || virtualCard.rsaKeyPair == null
                || virtualCard.ephemeralIssuance) return;
        String sid = virtualCard.activeCardId;
        if (sid == null || sid.trim().isEmpty()) return;
        try {
            if (!forceOverwrite && pcscChannel != null) {
                return;
            }
            if (!forceOverwrite) {
                DatabaseManager.CardPublicKeyRecord existing = DatabaseManager.getCardPublicKey(sid);
                if (existing != null) {
                    String modClean = existing.modulusHex.replaceAll("[^0-9A-Fa-f]", "");
                    if (!existing.modulusHex.contains("...") && modClean.length() >= 256
                            && !existing.exponentHex.trim().isEmpty()) {
                        return;
                    }
                }
            }
            RSAPublicKey pub = (RSAPublicKey) virtualCard.rsaKeyPair.getPublic();
            String modHex = bytesToHex(extractRsaModulusBytes(pub));
            String expHex = bytesToHex(pub.getPublicExponent().toByteArray());
            DatabaseManager.updateCardPublicKey(sid, modHex, expHex);
        } catch (Exception ignored) {
        }
    }

    private static void syncVirtualWalletPublicKeyToDb(boolean forceOverwrite) {
        if (!dbInitialized || virtualCard == null || virtualCard.walletRsaKeyPair == null
                || virtualCard.ephemeralIssuance) return;
        String sid = virtualCard.activeCardId;
        if (sid == null || sid.trim().isEmpty()) return;
        try {
            if (!forceOverwrite && pcscChannel != null) {
                return;
            }
            if (!forceOverwrite) {
                DatabaseManager.CardPublicKeyRecord existing = DatabaseManager.getWalletPublicKey(sid);
                if (existing != null) {
                    String modClean = existing.modulusHex.replaceAll("[^0-9A-Fa-f]", "");
                    if (!existing.modulusHex.contains("...") && modClean.length() >= 256
                            && !existing.exponentHex.trim().isEmpty()) {
                        return;
                    }
                }
            }
            RSAPublicKey pub = (RSAPublicKey) virtualCard.walletRsaKeyPair.getPublic();
            String modHex = bytesToHex(extractRsaModulusBytes(pub));
            String expHex = bytesToHex(pub.getPublicExponent().toByteArray());
            DatabaseManager.updateWalletPublicKey(sid, modHex, expHex);
        } catch (Exception ignored) {
        }
    }

    private static boolean verifyWithHexKey(String modHex, String expHex, byte[] payload, byte[] sigBytes) {
        if (modHex == null || expHex == null) return false;
        String cleanMod = modHex.replaceAll("[^0-9A-Fa-f]", "");
        String cleanExp = expHex.replaceAll("[^0-9A-Fa-f]", "");
        if (cleanMod.length() < 64 || cleanExp.isEmpty()) return false;
        try {
            BigInteger mod = new BigInteger(1, hexToBytes(cleanMod));
            BigInteger exp = new BigInteger(1, hexToBytes(cleanExp));
            PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(mod, exp));
            Signature verifier = Signature.getInstance("SHA1withRSA");
            verifier.initVerify(pub);
            verifier.update(payload);
            return verifier.verify(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Returns the key of the virtual card that staff mounted for this student, or null when a PC/SC
     * reader is attached or that card was never mounted. Virtual keys live only as long as this
     * process, while the DB may hold the key of an earlier run or of the physical chip.
     * Looks up by student ID on purpose: INS 0x20 can rename the mounted card without changing its key.
     */
    private static DatabaseManager.CardPublicKeyRecord getVirtualCardPublicKey(String studentId) {
        if (pcscChannel != null || studentId == null) return null;
        KeyPair pair = virtualCard.perCardRsaKeyPairs.get(studentId.trim().toUpperCase(Locale.ROOT));
        if (pair == null) return null;
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        return new DatabaseManager.CardPublicKeyRecord(
                bytesToHex(extractRsaModulusBytes(pub)), bytesToHex(pub.getPublicExponent().toByteArray()));
    }

    /**
     * Returns the wallet key of the virtual card that staff mounted for this student, or null when a PC/SC
     * reader is attached or that card was never mounted.
     */
    private static DatabaseManager.CardPublicKeyRecord getVirtualWalletPublicKey(String studentId) {
        if (pcscChannel != null || studentId == null) return null;
        KeyPair pair = virtualCard.perCardWalletRsaKeyPairs.get(studentId.trim().toUpperCase(Locale.ROOT));
        if (pair == null) return null;
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        return new DatabaseManager.CardPublicKeyRecord(
                bytesToHex(extractRsaModulusBytes(pub)), bytesToHex(pub.getPublicExponent().toByteArray()));
    }

    /** Public key of the card that answers APDUs for this student: virtual card first, then the DB. */
    private static DatabaseManager.CardPublicKeyRecord getReaderCardPublicKey(String studentId) {
        DatabaseManager.CardPublicKeyRecord virtualKey = getVirtualCardPublicKey(studentId);
        return virtualKey != null ? virtualKey : DatabaseManager.getCardPublicKey(studentId);
    }

    private static boolean verifyIdentityQrSignature(String studentId, byte[] payload, byte[] sigBytes) {
        if (studentId == null || payload == null || sigBytes == null || sigBytes.length != 128) {
            return false;
        }
        DatabaseManager.CardPublicKeyRecord virtualKey = getVirtualCardPublicKey(studentId);
        if (virtualKey != null && verifyWithHexKey(virtualKey.modulusHex, virtualKey.exponentHex, payload, sigBytes)) {
            return true;
        }
        try {
            DatabaseManager.CardPublicKeyRecord dbKey = DatabaseManager.getCardPublicKey(studentId);
            if (dbKey != null && dbKey.modulusHex != null) {
                String cleanMod = dbKey.modulusHex.replaceAll("[^0-9A-Fa-f]", "");
                if (!dbKey.modulusHex.contains("...") && cleanMod.length() >= 256
                        && dbKey.exponentHex != null && !dbKey.exponentHex.trim().isEmpty()) {
                    return verifyWithHexKey(dbKey.modulusHex, dbKey.exponentHex, payload, sigBytes);
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        if (pcscChannel != null) {
            synchronized (BridgeServer.class) {
                try {
                    pcscChannel.transmit(new CommandAPDU(hexToBytes("00A404000AA00000006203010C060100")));
                    ResponseAPDU modResp = pcscChannel.transmit(new CommandAPDU(new byte[]{(byte) 0x80, 0x13, 0x01, 0x00, 0x00}));
                    ResponseAPDU expResp = pcscChannel.transmit(new CommandAPDU(new byte[]{(byte) 0x80, 0x13, 0x02, 0x00, 0x00}));
                    if (modResp.getSW() == 0x9000 && expResp.getSW() == 0x9000) {
                        String modHex = bytesToHex(modResp.getData());
                        String expHex = bytesToHex(expResp.getData());
                        return verifyWithHexKey(modHex, expHex, payload, sigBytes);
                    }
                } catch (Exception ignored) {
                }
            }
            return false;
        }
        if (virtualCard != null && virtualCard.rsaKeyPair != null
                && studentId.equalsIgnoreCase(virtualCard.activeCardId)) {
            try {
                Signature verifier = Signature.getInstance("SHA1withRSA");
                verifier.initVerify(virtualCard.rsaKeyPair.getPublic());
                verifier.update(payload);
                return verifier.verify(sigBytes);
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    private static boolean verifyAttendanceSignatureOnServer(String studentId, byte[] canonicalPayload, String sigHex) {
        if (sigHex == null || canonicalPayload == null) return false;
        String cleanSig = sigHex.replaceAll("[^0-9A-Fa-f]", "");
        if (cleanSig.length() != 256) return false;
        byte[] sigBytes = hexToBytes(cleanSig);
        if (sigBytes.length != 128) return false;

        DatabaseManager.CardPublicKeyRecord virtualKey = getVirtualCardPublicKey(studentId);
        if (virtualKey != null && verifyWithHexKey(virtualKey.modulusHex, virtualKey.exponentHex, canonicalPayload, sigBytes)) {
            return true;
        }

        try {
            DatabaseManager.CardPublicKeyRecord dbKey = DatabaseManager.getCardPublicKey(studentId);
            if (dbKey != null && verifyWithHexKey(dbKey.modulusHex, dbKey.exponentHex, canonicalPayload, sigBytes)) {
                return true;
            }
        } catch (Exception ignored) {
        }

        return false;
    }

    private static byte[] computeAttendanceHmacBytes(String secretHex, int sessionId, String courseCode, long timeSlot) {
        try {
            byte[] keyBytes = hexToBytes(secretHex != null ? secretHex : "");
            if (keyBytes.length == 0) {
                keyBytes = "SMART_STUDENT_ATTENDANCE".getBytes(StandardCharsets.UTF_8);
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
            String msg = sessionId + "|" + (courseCode != null ? courseCode : "") + "|" + timeSlot;
            return mac.doFinal(msg.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new byte[32];
        }
    }

    private static String computeQrTokenHex(DatabaseManager.AttendanceSession s, long timeSlot) {
        byte[] hmac = computeAttendanceHmacBytes(s.sessionSecret, s.id, s.courseCode, timeSlot);
        byte[] prefix = Arrays.copyOf(hmac, 8);
        return bytesToHex(prefix);
    }

    private static String buildSessionQrPayload(DatabaseManager.AttendanceSession s, long timeSlot) {
        return "ATT|" + s.id + "|" + s.courseCode + "|" + timeSlot + "|" + computeQrTokenHex(s, timeSlot);
    }

    private static String computeSessionOtp6Digits(DatabaseManager.AttendanceSession s, long timeSlot) {
        byte[] hmac = computeAttendanceHmacBytes(s.sessionSecret, s.id, s.courseCode, timeSlot);
        int offset = hmac[hmac.length - 1] & 0x0F;
        int binary = ((hmac[offset] & 0x7F) << 24)
                | ((hmac[offset + 1] & 0xFF) << 16)
                | ((hmac[offset + 2] & 0xFF) << 8)
                | (hmac[offset + 3] & 0xFF);
        int otp = binary % 1_000_000;
        return String.format(Locale.US, "%06d", otp);
    }

    private static String renderQrSvg(String content, int sizePx) {
        try {
            Map<EncodeHintType, Object> hints = new LinkedHashMap<>();
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
            hints.put(EncodeHintType.MARGIN, 2);
            hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
            BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, hints);
            int w = matrix.getWidth();
            int h = matrix.getHeight();
            StringBuilder path = new StringBuilder();
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    if (matrix.get(x, y)) {
                        path.append('M').append(x).append(',').append(y).append("h1v1h-1z");
                    }
                }
            }
            return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " + w + " " + h
                    + "\" width=\"" + sizePx + "\" height=\"" + sizePx + "\" shape-rendering=\"crispEdges\">"
                    + "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"
                    + "<path fill=\"#0f172a\" d=\"" + path + "\"/></svg>";
        } catch (Exception e) {
            return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + sizePx + "\" height=\"" + sizePx + "\"></svg>";
        }
    }

    private static String formatSessionJson(DatabaseManager.AttendanceSession s, long nowSec) {
        int rot = Math.max(10, s.rotationSeconds);
        long slot = nowSec / rot;
        long slotRem = rot - (nowSec % rot);
        long sessRem = Math.max(0L, s.expiresAt - nowSec);
        String qrPayload = "OPEN".equalsIgnoreCase(s.status) && sessRem > 0 ? buildSessionQrPayload(s, slot) : "";
        String otpCode = "OPEN".equalsIgnoreCase(s.status) && sessRem > 0 ? computeSessionOtp6Digits(s, slot) : "";
        int checkedIn = DatabaseManager.countCheckedInForSession(s.id);
        int enrolled = DatabaseManager.countEnrolledForCourse(s.courseCode);
        return "{"
                + "\"sessionId\":" + s.id + ","
                + "\"courseCode\":\"" + escapeJson(s.courseCode) + "\","
                + "\"courseName\":\"" + escapeJson(s.courseName) + "\","
                + "\"room\":\"" + escapeJson(s.room) + "\","
                + "\"lecturerName\":\"" + escapeJson(s.lecturerName) + "\","
                + "\"openedAt\":" + s.openedAt + ","
                + "\"expiresAt\":" + s.expiresAt + ","
                + "\"remainingSec\":" + sessRem + ","
                + "\"rotationSeconds\":" + rot + ","
                + "\"status\":\"" + escapeJson(s.status) + "\","
                + "\"timeSlot\":" + slot + ","
                + "\"slotRemainingSec\":" + slotRem + ","
                + "\"qrPayload\":\"" + escapeJson(qrPayload) + "\","
                + "\"otpCode\":\"" + escapeJson(otpCode) + "\","
                + "\"checkedInCount\":" + checkedIn + ","
                + "\"enrolledCount\":" + enrolled
                + "}";
    }

    private static class AttendancePrecheckResult {
        final boolean ok;
        final int httpStatus;
        final String errorCode;
        final String message;
        final DatabaseManager.AttendanceSession session;
        final long resolvedTimeSlot;

        AttendancePrecheckResult(boolean ok, int httpStatus, String errorCode, String message,
                                 DatabaseManager.AttendanceSession session, long resolvedTimeSlot) {
            this.ok = ok;
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
            this.message = message;
            this.session = session;
            this.resolvedTimeSlot = resolvedTimeSlot;
        }

        static AttendancePrecheckResult fail(int status, String code, String msg) {
            return new AttendancePrecheckResult(false, status, code, msg, null, 0L);
        }

        static AttendancePrecheckResult pass(DatabaseManager.AttendanceSession session, long resolvedTimeSlot) {
            return new AttendancePrecheckResult(true, 200, "", "", session, resolvedTimeSlot);
        }
    }

    private static AttendancePrecheckResult validateAttendancePreconditions(
            String studentId, int sessionId, String method, String qrPayload, String otpCode, long nowSec) {
        String normMethod = method != null ? method.trim().toUpperCase(Locale.ROOT) : "";
        if (!"QR_SCAN".equals(normMethod) && !"OTP_CODE".equals(normMethod) && !"CARD_READER".equals(normMethod)) {
            return AttendancePrecheckResult.fail(400, "INVALID_METHOD", "Phương thức điểm danh không hợp lệ.");
        }

        String[] qrParts = null;
        int effectiveSessionId = sessionId;
        long parsedSlot = 0L;
        if ("QR_SCAN".equals(normMethod)) {
            if (qrPayload == null || qrPayload.trim().isEmpty()) {
                return AttendancePrecheckResult.fail(400, "QR_INVALID", "Thiếu dữ liệu mã QR điểm danh.");
            }
            qrParts = qrPayload.trim().split("\\|", -1);
            if (qrParts.length != 5 || !"ATT".equals(qrParts[0])) {
                return AttendancePrecheckResult.fail(400, "QR_INVALID", "Mã QR không đúng định dạng điểm danh lớp học.");
            }
            int qrSid = parseIntSafe(qrParts[1], -1);
            parsedSlot = parseLongSafe(qrParts[3], -1L);
            if (qrSid <= 0 || parsedSlot < 0) {
                return AttendancePrecheckResult.fail(400, "QR_INVALID", "Nội dung mã QR điểm danh không hợp lệ.");
            }
            if (sessionId > 0 && qrSid != sessionId) {
                return AttendancePrecheckResult.fail(400, "QR_SESSION_MISMATCH", "Mã QR không thuộc ca học đã chọn.");
            }
            if (effectiveSessionId <= 0) {
                effectiveSessionId = qrSid;
            }
        }

        DatabaseManager.AttendanceSession session = DatabaseManager.getAttendanceSessionById(effectiveSessionId);
        if (session == null || !"OPEN".equalsIgnoreCase(session.status) || nowSec >= session.expiresAt) {
            return AttendancePrecheckResult.fail(400, "SESSION_CLOSED", "Phiên điểm danh đã đóng hoặc đã hết thời gian.");
        }

        if (!DatabaseManager.isStudentEnrolled(studentId, session.courseCode)) {
            return AttendancePrecheckResult.fail(403, "NOT_ENROLLED",
                    "Sinh viên " + studentId + " chưa đăng ký học phần " + session.courseCode + ".");
        }

        String cardStatus = DatabaseManager.getCardStatus(studentId);
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return AttendancePrecheckResult.fail(403, "CARD_REVOKED",
                    "Thẻ sinh viên đã bị thu hồi hoặc hết hạn, không thể điểm danh.");
        }

        long resolvedSlot = 0L;
        int rot = Math.max(10, session.rotationSeconds);
        long currentSlot = nowSec / rot;

        if ("QR_SCAN".equals(normMethod)) {
            if (!qrParts[2].equalsIgnoreCase(session.courseCode)) {
                return AttendancePrecheckResult.fail(400, "QR_INVALID", "Mã học phần trên QR không khớp phiên điểm danh.");
            }
            if (parsedSlot < currentSlot - 1 || parsedSlot > currentSlot + 1) {
                return AttendancePrecheckResult.fail(400, "QR_EXPIRED",
                        "Mã QR điểm danh đã hết hạn (chống chụp ảnh gửi hộ). Vui lòng quét lại mã mới trên màn chiếu.");
            }
            String expectedToken = computeQrTokenHex(session, parsedSlot);
            String providedToken = qrParts[4].trim().toUpperCase(Locale.ROOT);
            if (!MessageDigest.isEqual(
                    expectedToken.getBytes(StandardCharsets.UTF_8),
                    providedToken.getBytes(StandardCharsets.UTF_8))) {
                return AttendancePrecheckResult.fail(400, "QR_INVALID", "Mã xác thực HMAC trên QR không hợp lệ.");
            }
            resolvedSlot = parsedSlot;
        } else if ("OTP_CODE".equals(normMethod)) {
            String cleanOtp = otpCode != null ? otpCode.replaceAll("\\s+", "") : "";
            if (!cleanOtp.matches("\\d{6}")) {
                return AttendancePrecheckResult.fail(400, "OTP_INVALID", "Mã điểm danh dự phòng phải gồm đúng 6 chữ số.");
            }
            String otpCur = computeSessionOtp6Digits(session, currentSlot);
            String otpPrev = computeSessionOtp6Digits(session, currentSlot - 1);
            byte[] providedBytes = cleanOtp.getBytes(StandardCharsets.UTF_8);
            boolean matchCur = MessageDigest.isEqual(otpCur.getBytes(StandardCharsets.UTF_8), providedBytes);
            boolean matchPrev = MessageDigest.isEqual(otpPrev.getBytes(StandardCharsets.UTF_8), providedBytes);
            if (!matchCur && !matchPrev) {
                return AttendancePrecheckResult.fail(400, "OTP_INVALID", "Mã điểm danh 6 số không đúng hoặc đã hết hạn.");
            }
            resolvedSlot = 0L;
        } else {
            resolvedSlot = 0L;
        }

        if (DatabaseManager.hasStudentCheckedIn(session.id, studentId)) {
            return AttendancePrecheckResult.fail(409, "ALREADY_CHECKED_IN", "Bạn đã điểm danh buổi học này rồi.");
        }

        return AttendancePrecheckResult.pass(session, resolvedSlot);
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }

    static class VirtualSmartCardEmulator {
        static final String CAMPUS_AID_HEX = "A00000006203010C0601";
        static final String WALLET_AID_HEX = "A00000006203010C0701";
        private static final File EEPROM_DIR = new File("bridge-server/data/virtual-eeprom");
        private final boolean persistEeprom;

        boolean walletAppletSelected = false;

        // Applet 1: SmartCampusApplet state (PINs stored solely as salted hashes, never plaintext)
        String activeCardId = "CT070318";
        String activeInfoUtf8 = "CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin";
        final String adminPuk = "88888888";
        int pinTriesRemaining = 3;
        int pukTriesRemaining = 5;
        boolean pinValidated = false;
        boolean adminSessionValidated = false;
        boolean adminLocked = false;

        byte[] encryptedInfo = new byte[0];
        int plainInfoLen = 0;
        byte[] avatarBuffer = new byte[8192];
        int avatarLength = 0;
        boolean avatarDirty = false;
        boolean ephemeralIssuance = false;

        short trainingScore = 88;
        short attendanceCount = 12;
        byte labAccess = 1;
        short[] borrowedBooks = new short[]{0x0102, 0x0205, 0, 0, 0};
        byte borrowedCount = 2;

        final byte[] activityLogs = new byte[70];
        byte logHead = 0;
        byte logCount = 0;

        KeyPair rsaKeyPair;
        final Map<String, KeyPair> perCardRsaKeyPairs = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, KeyPair> perCardWalletRsaKeyPairs = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardPinSalts = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardPinHashes = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardAesKeys = new java.util.concurrent.ConcurrentHashMap<>();
        byte[] activePinSalt = new byte[16];
        byte[] activePinHash = new byte[32];
        byte[] activeAesKey = new byte[16];
        final Map<String, Integer> perCardPinTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Boolean> perCardAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardPukTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardWalletPinSalts = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardWalletPinHashes = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardWalletPinTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Boolean> perCardWalletAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardWalletPukTries = new java.util.concurrent.ConcurrentHashMap<>();

        // Applet 2: BankWalletApplet state (isolated by Applet Firewall)
        byte[] activeWalletPinSalt = new byte[16];
        byte[] activeWalletPinHash = new byte[32];
        int walletPinTries = 3;
        int walletPukTries = 5;
        boolean walletPinValidated = false;
        boolean walletAdminSessionValidated = false;
        boolean walletAdminLocked = false;
        int walletBalance = 500000;
        final byte[] walletLogs = new byte[70];
        byte walletLogHead = 0;
        byte walletLogCount = 0;
        KeyPair walletRsaKeyPair;

        VirtualSmartCardEmulator() {
            this(false);
        }

        VirtualSmartCardEmulator(boolean persistEeprom) {
            this.persistEeprom = persistEeprom;
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(1024);
                rsaKeyPair = kpg.generateKeyPair();
                walletRsaKeyPair = kpg.generateKeyPair();
                loadSnapshot("CT070318", "CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin", "");
            } catch (Exception ignored) {
            }
        }

        private static byte[] hashScopedPin(byte[] salt, String scope, String pin) {
            try {
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                if (salt != null) sha.update(salt);
                sha.update(scope.getBytes(StandardCharsets.UTF_8));
                sha.update((pin != null ? pin : "").getBytes(StandardCharsets.UTF_8));
                return sha.digest();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        private static byte[] deriveAesKeyBytes(byte[] salt, String pin) {
            try {
                MessageDigest sha = MessageDigest.getInstance("SHA-1");
                if (salt != null) sha.update(salt);
                byte[] sha1 = sha.digest((pin != null ? pin : "").getBytes(StandardCharsets.UTF_8));
                return Arrays.copyOf(sha1, 16);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        private boolean verifyCampusPin(String pin) {
            if (pin == null || activePinHash == null || activePinHash.length == 0) return false;
            return MessageDigest.isEqual(activePinHash, hashScopedPin(activePinSalt, "CAMPUS_PIN:", pin));
        }

        private boolean verifyWalletPin(String pin) {
            if (pin == null || activeWalletPinHash == null || activeWalletPinHash.length == 0) return false;
            return MessageDigest.isEqual(activeWalletPinHash, hashScopedPin(activeWalletPinSalt, "WALLET_PIN:", pin));
        }

        private void setActiveCampusPin(String pin) {
            String safePin = (pin != null && !pin.isEmpty()) ? pin : "123456";
            if (this.activePinSalt == null || this.activePinSalt.length != 16) {
                this.activePinSalt = new byte[16];
                SECURE_RANDOM.nextBytes(this.activePinSalt);
            }
            this.activePinHash = hashScopedPin(this.activePinSalt, "CAMPUS_PIN:", safePin);
            this.activeAesKey = deriveAesKeyBytes(this.activePinSalt, safePin);
        }

        private void setActiveWalletPin(String pin) {
            String safePin = (pin != null && !pin.isEmpty()) ? pin : "123456";
            if (this.activeWalletPinSalt == null || this.activeWalletPinSalt.length != 16) {
                this.activeWalletPinSalt = new byte[16];
                SECURE_RANDOM.nextBytes(this.activeWalletPinSalt);
            }
            this.activeWalletPinHash = hashScopedPin(this.activeWalletPinSalt, "WALLET_PIN:", safePin);
        }

        private SecretKeySpec activeAesKeySpec() {
            return new SecretKeySpec(activeAesKey, "AES");
        }

        private static File eepromFileFor(String cardKey) {
            String safe = cardKey.replaceAll("[^A-Za-z0-9_-]", "_");
            return new File(EEPROM_DIR, safe + ".eeprom.properties");
        }

        void clearPersistedEeprom(String studentId) {
            if (!persistEeprom || studentId == null || studentId.trim().isEmpty()) return;
            File f = eepromFileFor(studentId.trim().toUpperCase(Locale.ROOT));
            if (f.exists()) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
        }

        private static void encodeKeyPair(Properties props, String prefix, KeyPair kp) {
            if (kp == null) return;
            if (kp.getPrivate() != null) {
                props.setProperty(prefix + ".rsaPriv", Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
            }
            if (kp.getPublic() != null) {
                props.setProperty(prefix + ".rsaPub", Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
            }
        }

        private static KeyPair decodeKeyPair(Properties props, String prefix) {
            String privB64 = props.getProperty(prefix + ".rsaPriv");
            String pubB64 = props.getProperty(prefix + ".rsaPub");
            if (privB64 == null || pubB64 == null || privB64.isEmpty() || pubB64.isEmpty()) return null;
            try {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privB64)));
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pubB64)));
                return new KeyPair(pub, priv);
            } catch (Exception e) {
                return null;
            }
        }

        private synchronized void loadCardEepromFromDiskIfPresent(String key) {
            if (!persistEeprom || key == null || key.isEmpty() || perCardPinHashes.containsKey(key)) {
                return;
            }
            File f = eepromFileFor(key);
            if (!f.isFile()) return;
            try {
                String content = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
                Properties props = new Properties();
                props.load(new StringReader(content));

                byte[] cSalt = decodeB64Fixed(props.getProperty("campus.pinSalt"), 16);
                byte[] cHash = decodeB64Fixed(props.getProperty("campus.pinHash"), 32);
                byte[] cAes = decodeB64Fixed(props.getProperty("campus.aesKey"), 16);
                if (cSalt != null && cHash != null && cAes != null) {
                    perCardPinSalts.put(key, cSalt);
                    perCardPinHashes.put(key, cHash);
                    perCardAesKeys.put(key, cAes);
                }
                if (props.containsKey("campus.pinTries")) {
                    perCardPinTries.put(key, parseIntSafe(props.getProperty("campus.pinTries"), 3));
                }
                if (props.containsKey("campus.pukTries")) {
                    perCardPukTries.put(key, parseIntSafe(props.getProperty("campus.pukTries"), 5));
                }
                if (props.containsKey("campus.adminLocked")) {
                    perCardAdminLocked.put(key, Boolean.parseBoolean(props.getProperty("campus.adminLocked")));
                }
                KeyPair cKp = decodeKeyPair(props, "campus");
                if (cKp != null) perCardRsaKeyPairs.put(key, cKp);

                byte[] wSalt = decodeB64Fixed(props.getProperty("wallet.pinSalt"), 16);
                byte[] wHash = decodeB64Fixed(props.getProperty("wallet.pinHash"), 32);
                if (wSalt != null && wHash != null) {
                    perCardWalletPinSalts.put(key, wSalt);
                    perCardWalletPinHashes.put(key, wHash);
                }
                if (props.containsKey("wallet.pinTries")) {
                    perCardWalletPinTries.put(key, parseIntSafe(props.getProperty("wallet.pinTries"), 3));
                }
                if (props.containsKey("wallet.pukTries")) {
                    perCardWalletPukTries.put(key, parseIntSafe(props.getProperty("wallet.pukTries"), 5));
                }
                if (props.containsKey("wallet.adminLocked")) {
                    perCardWalletAdminLocked.put(key, Boolean.parseBoolean(props.getProperty("wallet.adminLocked")));
                }
                KeyPair wKp = decodeKeyPair(props, "wallet");
                if (wKp != null) perCardWalletRsaKeyPairs.put(key, wKp);
            } catch (Exception ignored) {
            }
        }

        private static byte[] decodeB64Fixed(String b64, int expectedLen) {
            if (b64 == null || b64.isEmpty()) return null;
            try {
                byte[] decoded = Base64.getDecoder().decode(b64);
                return decoded.length == expectedLen ? decoded : null;
            } catch (Exception e) {
                return null;
            }
        }

        private synchronized void persistCardEepromToDisk(String rawKey) {
            if (!persistEeprom || rawKey == null || rawKey.trim().isEmpty()) return;
            String key = rawKey.trim().toUpperCase(Locale.ROOT);
            try {
                if (!EEPROM_DIR.exists() && !EEPROM_DIR.mkdirs()) return;
                Properties props = new Properties();
                byte[] cSalt = perCardPinSalts.get(key);
                byte[] cHash = perCardPinHashes.get(key);
                byte[] cAes = perCardAesKeys.get(key);
                if (cSalt != null) props.setProperty("campus.pinSalt", Base64.getEncoder().encodeToString(cSalt));
                if (cHash != null) props.setProperty("campus.pinHash", Base64.getEncoder().encodeToString(cHash));
                if (cAes != null) props.setProperty("campus.aesKey", Base64.getEncoder().encodeToString(cAes));
                props.setProperty("campus.pinTries", String.valueOf(perCardPinTries.getOrDefault(key, 3)));
                props.setProperty("campus.pukTries", String.valueOf(perCardPukTries.getOrDefault(key, 5)));
                props.setProperty("campus.adminLocked", String.valueOf(perCardAdminLocked.getOrDefault(key, false)));
                encodeKeyPair(props, "campus", perCardRsaKeyPairs.get(key));

                byte[] wSalt = perCardWalletPinSalts.get(key);
                byte[] wHash = perCardWalletPinHashes.get(key);
                if (wSalt != null) props.setProperty("wallet.pinSalt", Base64.getEncoder().encodeToString(wSalt));
                if (wHash != null) props.setProperty("wallet.pinHash", Base64.getEncoder().encodeToString(wHash));
                props.setProperty("wallet.pinTries", String.valueOf(perCardWalletPinTries.getOrDefault(key, 3)));
                props.setProperty("wallet.pukTries", String.valueOf(perCardWalletPukTries.getOrDefault(key, 5)));
                props.setProperty("wallet.adminLocked", String.valueOf(perCardWalletAdminLocked.getOrDefault(key, false)));
                encodeKeyPair(props, "wallet", perCardWalletRsaKeyPairs.get(key));

                if (key.equalsIgnoreCase(activeCardId) && encryptedInfo != null && encryptedInfo.length > 0) {
                    props.setProperty("campus.encryptedInfo", Base64.getEncoder().encodeToString(encryptedInfo));
                    props.setProperty("campus.plainInfoLen", String.valueOf(plainInfoLen));
                }

                StringWriter sw = new StringWriter();
                props.store(sw, "Virtual Smart Card EEPROM (salted hashes only, no plaintext PINs)");
                File target = eepromFileFor(key);
                File tmp = new File(EEPROM_DIR, target.getName() + ".tmp");
                Files.write(tmp.toPath(), sw.toString().getBytes(StandardCharsets.UTF_8));
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
            } catch (Exception ignored) {
            }
        }

        void resetCardRuntimeStateForReissue(String studentId) {
            if (studentId == null || studentId.trim().isEmpty()) return;
            String key = studentId.trim().toUpperCase(Locale.ROOT);
            perCardPinTries.put(key, 3);
            perCardWalletPinTries.put(key, 3);
            perCardAdminLocked.put(key, false);
            perCardWalletAdminLocked.put(key, false);
            perCardPukTries.put(key, 5);
            perCardWalletPukTries.put(key, 5);
            if (studentId.equalsIgnoreCase(activeCardId)) {
                this.ephemeralIssuance = false;
                this.adminLocked = false;
                this.walletAdminLocked = false;
                this.pinValidated = false;
                this.walletPinValidated = false;
                this.adminSessionValidated = false;
                this.walletAdminSessionValidated = false;
                setActiveCampusPin("123456");
                setActiveWalletPin("123456");
                this.pinTriesRemaining = 3;
                this.walletPinTries = 3;
                this.pukTriesRemaining = 5;
                this.walletPukTries = 5;
                saveActiveKeyPairsToCache();
                persistAvatarIfNeeded();
            } else {
                perCardRsaKeyPairs.remove(key);
                perCardWalletRsaKeyPairs.remove(key);
                perCardPinSalts.remove(key);
                perCardPinHashes.remove(key);
                perCardAesKeys.remove(key);
                perCardWalletPinSalts.remove(key);
                perCardWalletPinHashes.remove(key);
                clearPersistedEeprom(studentId);
            }
        }

        void saveActiveKeyPairsToCache() {
            if (activeCardId == null || activeCardId.trim().isEmpty()) return;
            saveCurrentCardRuntimeState();
        }

        void syncCardLockStateFromServer(String studentId, boolean locked, boolean includeWallet) {
            if (studentId == null || studentId.trim().isEmpty()) return;
            String key = studentId.trim().toUpperCase(Locale.ROOT);
            loadCardEepromFromDiskIfPresent(key);
            perCardAdminLocked.put(key, locked);
            perCardPinTries.put(key, locked ? 0 : 3);
            if (!locked) {
                byte[] cSalt = perCardPinSalts.computeIfAbsent(key, k -> {
                    byte[] s = new byte[16];
                    SECURE_RANDOM.nextBytes(s);
                    return s;
                });
                perCardPinHashes.put(key, hashScopedPin(cSalt, "CAMPUS_PIN:", "123456"));
                perCardAesKeys.put(key, deriveAesKeyBytes(cSalt, "123456"));
            }
            if (includeWallet) {
                perCardWalletAdminLocked.put(key, locked);
                perCardWalletPinTries.put(key, locked ? 0 : 3);
                if (!locked) {
                    byte[] wSalt = perCardWalletPinSalts.computeIfAbsent(key, k -> {
                        byte[] s = new byte[16];
                        SECURE_RANDOM.nextBytes(s);
                        return s;
                    });
                    perCardWalletPinHashes.put(key, hashScopedPin(wSalt, "WALLET_PIN:", "123456"));
                }
            }
            if (studentId.equalsIgnoreCase(activeCardId)) {
                byte[] plainSnapshot = null;
                if (!locked && encryptedInfo != null && encryptedInfo.length > 0 && plainInfoLen > 0) {
                    try {
                        Cipher decCipher = Cipher.getInstance("AES/CBC/NoPadding");
                        decCipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                                new javax.crypto.spec.IvParameterSpec(new byte[16]));
                        plainSnapshot = Arrays.copyOf(decCipher.doFinal(encryptedInfo), plainInfoLen);
                    } catch (Exception ignored) {
                    }
                }
                this.adminLocked = locked;
                this.pinValidated = false;
                this.adminSessionValidated = false;
                this.pinTriesRemaining = locked ? 0 : 3;
                if (!locked) {
                    setActiveCampusPin("123456");
                    if (plainSnapshot != null) {
                        encryptAndStoreInfo(plainSnapshot);
                    }
                }
                if (includeWallet) {
                    this.walletAdminLocked = locked;
                    this.walletPinValidated = false;
                    this.walletAdminSessionValidated = false;
                    this.walletPinTries = locked ? 0 : 3;
                    if (!locked) {
                        setActiveWalletPin("123456");
                    }
                }
                saveCurrentCardRuntimeState();
            } else {
                persistCardEepromToDisk(key);
            }
        }

        private void saveCurrentCardRuntimeState() {
            if (ephemeralIssuance || activeCardId == null || activeCardId.trim().isEmpty()) {
                return;
            }
            String key = activeCardId.trim().toUpperCase(Locale.ROOT);
            if (rsaKeyPair != null) perCardRsaKeyPairs.put(key, rsaKeyPair);
            if (walletRsaKeyPair != null) perCardWalletRsaKeyPairs.put(key, walletRsaKeyPair);
            if (activePinSalt != null && activePinSalt.length == 16) perCardPinSalts.put(key, activePinSalt);
            if (activePinHash != null && activePinHash.length == 32) perCardPinHashes.put(key, activePinHash);
            if (activeAesKey != null && activeAesKey.length == 16) perCardAesKeys.put(key, activeAesKey);
            perCardPinTries.put(key, pinTriesRemaining);
            perCardAdminLocked.put(key, adminLocked);
            perCardPukTries.put(key, pukTriesRemaining);
            if (activeWalletPinSalt != null && activeWalletPinSalt.length == 16) {
                perCardWalletPinSalts.put(key, activeWalletPinSalt);
            }
            if (activeWalletPinHash != null && activeWalletPinHash.length == 32) {
                perCardWalletPinHashes.put(key, activeWalletPinHash);
            }
            perCardWalletPinTries.put(key, walletPinTries);
            perCardWalletAdminLocked.put(key, walletAdminLocked);
            perCardWalletPukTries.put(key, walletPukTries);
            persistCardEepromToDisk(key);
        }

        /** Switches to the RSA key pairs and per-card PIN salts of the mounted card, loading EEPROM from disk if present. */
        void useKeyPairOfActiveCard() {
            if (activeCardId == null || activeCardId.trim().isEmpty()) return;
            String key = activeCardId.trim().toUpperCase(Locale.ROOT);
            loadCardEepromFromDiskIfPresent(key);
            KeyPair cachedKp = perCardRsaKeyPairs.computeIfAbsent(key, k -> {
                try {
                    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                    kpg.initialize(1024);
                    return kpg.generateKeyPair();
                } catch (Exception e) {
                    return rsaKeyPair;
                }
            });
            if (cachedKp != null) this.rsaKeyPair = cachedKp;

            KeyPair cachedWalletKp = perCardWalletRsaKeyPairs.computeIfAbsent(key, k -> {
                try {
                    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                    kpg.initialize(1024);
                    return kpg.generateKeyPair();
                } catch (Exception e) {
                    return walletRsaKeyPair;
                }
            });
            if (cachedWalletKp != null) this.walletRsaKeyPair = cachedWalletKp;

            this.activePinSalt = perCardPinSalts.computeIfAbsent(key, k -> {
                byte[] salt = new byte[16];
                SECURE_RANDOM.nextBytes(salt);
                return salt;
            });
            this.activeWalletPinSalt = perCardWalletPinSalts.computeIfAbsent(key, k -> {
                byte[] salt = new byte[16];
                SECURE_RANDOM.nextBytes(salt);
                return salt;
            });
        }

        void loadSnapshot(String cardId, String infoUtf8, String pin) {
            boolean sameCard = cardId != null && cardId.equalsIgnoreCase(this.activeCardId);
            boolean wasEphemeral = this.ephemeralIssuance;
            if (!sameCard && !wasEphemeral) {
                persistAvatarIfNeeded();
                saveCurrentCardRuntimeState();
            }
            this.ephemeralIssuance = false;
            this.adminSessionValidated = false;
            this.walletAdminSessionValidated = false;
            this.pinValidated = false;
            this.walletPinValidated = false;
            this.activeCardId = cardId;
            String key = cardId != null ? cardId.trim().toUpperCase(Locale.ROOT) : "";
            useKeyPairOfActiveCard();
            this.activeInfoUtf8 = infoUtf8;
            boolean explicitPin = pin != null && !pin.trim().isEmpty();
            boolean lockedInDb = (dbInitialized && DatabaseManager.isCardLocked(cardId))
                    || (dbInitialized && "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(cardId)));
            if (sameCard && !wasEphemeral && !explicitPin && perCardPinHashes.containsKey(key)) {
                this.activePinHash = perCardPinHashes.get(key);
                this.activeAesKey = perCardAesKeys.get(key);
                if (perCardWalletPinHashes.containsKey(key)) {
                    this.activeWalletPinHash = perCardWalletPinHashes.get(key);
                }
                if (lockedInDb) {
                    this.adminLocked = true;
                    this.pinTriesRemaining = 0;
                }
            } else {
                String fallbackPin = explicitPin ? pin.trim()
                        : (dbInitialized ? DatabaseManager.getCardDefaultPin(cardId) : "123456");
                if (explicitPin) {
                    setActiveCampusPin(fallbackPin);
                    setActiveWalletPin(fallbackPin);
                } else if (perCardPinHashes.containsKey(key) && perCardAesKeys.containsKey(key)) {
                    this.activePinHash = perCardPinHashes.get(key);
                    this.activeAesKey = perCardAesKeys.get(key);
                    if (perCardWalletPinHashes.containsKey(key)) {
                        this.activeWalletPinHash = perCardWalletPinHashes.get(key);
                    } else {
                        setActiveWalletPin(fallbackPin);
                    }
                } else {
                    setActiveCampusPin(fallbackPin);
                    setActiveWalletPin(fallbackPin);
                }
                this.pukTriesRemaining = perCardPukTries.getOrDefault(key, 5);
                this.adminLocked = dbInitialized ? lockedInDb : perCardAdminLocked.getOrDefault(key, false);
                this.pinTriesRemaining = this.adminLocked ? 0 : perCardPinTries.getOrDefault(key, 3);
                this.walletPukTries = perCardWalletPukTries.getOrDefault(key, 5);
                this.walletAdminLocked = lockedInDb || perCardWalletAdminLocked.getOrDefault(key, false);
                this.walletPinTries = this.walletAdminLocked ? 0 : perCardWalletPinTries.getOrDefault(key, 3);
                saveCurrentCardRuntimeState();
            }
            encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
            if (!sameCard || this.avatarLength == 0) {
                reloadAvatarFromDatabase();
            }
            reloadWalletBalanceFromDatabase();
            reloadBorrowedBooksFromDatabase();
            reloadAcademicStatusFromDatabase();
            syncVirtualCardPublicKeyToDb(false);
            syncVirtualWalletPublicKeyToDb(false);
        }

        void reloadAcademicStatusFromDatabase() {
            if (!dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
                return;
            }
            int[] flags = DatabaseManager.getCardAcademicFlags(activeCardId);
            if (flags != null && flags.length >= 3) {
                this.trainingScore = (short) Math.max(0, Math.min(100, flags[0]));
                this.attendanceCount = (short) Math.max(0, flags[1]);
                this.labAccess = (byte) (flags[2] != 0 ? 1 : 0);
            }
        }

        void loadBlankForIssuance(String cardId, String infoUtf8, String pin, boolean preserveExistingAssets) {
            boolean sameCard = cardId != null && cardId.equalsIgnoreCase(this.activeCardId);
            if (!sameCard && !this.ephemeralIssuance) {
                persistAvatarIfNeeded();
                saveCurrentCardRuntimeState();
            }
            this.ephemeralIssuance = true;
            this.walletAppletSelected = false;
            this.activeCardId = cardId;
            this.activeInfoUtf8 = infoUtf8;
            String initPin = (pin != null && !pin.isEmpty()) ? pin : "123456";
            this.activePinSalt = new byte[16];
            SECURE_RANDOM.nextBytes(this.activePinSalt);
            this.activeWalletPinSalt = new byte[16];
            SECURE_RANDOM.nextBytes(this.activeWalletPinSalt);
            setActiveCampusPin(initPin);
            setActiveWalletPin(initPin);
            this.adminLocked = false;
            this.walletAdminLocked = false;
            this.pinTriesRemaining = 3;
            this.walletPinTries = 3;
            this.pukTriesRemaining = 5;
            this.walletPukTries = 5;
            this.pinValidated = false;
            this.adminSessionValidated = false;
            this.walletPinValidated = false;
            this.walletAdminSessionValidated = false;
            this.avatarDirty = false;
            encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
            if (preserveExistingAssets) {
                if (!sameCard || this.avatarLength == 0) {
                    reloadAvatarFromDatabase();
                }
                reloadWalletBalanceFromDatabase();
                reloadBorrowedBooksFromDatabase();
            } else {
                this.avatarLength = 0;
                this.walletBalance = 0;
                Arrays.fill(this.borrowedBooks, (short) 0);
                this.borrowedCount = 0;
            }
        }

        void reloadWalletBalanceFromDatabase() {
            if (!dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
                this.walletBalance = 0;
                return;
            }
            try {
                this.walletBalance = DatabaseManager.getCardWalletBalance(activeCardId);
            } catch (Exception ignored) {
            }
        }

        void reloadBorrowedBooksFromDatabase() {
            Arrays.fill(this.borrowedBooks, (short) 0);
            this.borrowedCount = 0;
            if (!dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
                return;
            }
            try {
                List<Integer> codes = DatabaseManager.getBorrowedBookCodesForStudent(activeCardId);
                for (int i = 0; i < codes.size() && i < 5; i++) {
                    this.borrowedBooks[i] = (short) (codes.get(i) & 0xFFFF);
                    this.borrowedCount++;
                }
            } catch (Exception ignored) {
            }
        }

        void persistAvatarIfNeeded() {
            if (ephemeralIssuance || !avatarDirty || activeCardId == null || activeCardId.trim().isEmpty() || avatarLength <= 0) {
                return;
            }
            try {
                byte[] currentBytes = Arrays.copyOf(avatarBuffer, avatarLength);
                String b64 = Base64.getEncoder().encodeToString(currentBytes);
                boolean updated = DatabaseManager.saveCardAvatarBase64(activeCardId, b64);
                if (!updated) {
                    syncActiveCardInfoToDatabase();
                    DatabaseManager.saveCardAvatarBase64(activeCardId, b64);
                }
                avatarDirty = false;
            } catch (Exception ignored) {
            }
        }

        void reloadAvatarFromDatabase() {
            this.avatarLength = 0;
            this.avatarDirty = false;
            if (activeCardId == null || activeCardId.trim().isEmpty()) {
                return;
            }
            try {
                String b64 = DatabaseManager.getCardAvatarBase64(activeCardId);
                if (b64 != null && !b64.isEmpty()) {
                    byte[] decoded = Base64.getDecoder().decode(b64);
                    if (decoded.length > 0 && decoded.length <= avatarBuffer.length) {
                        System.arraycopy(decoded, 0, avatarBuffer, 0, decoded.length);
                        this.avatarLength = decoded.length;
                    }
                }
            } catch (Exception ignored) {
            }
        }

        /**
         * Restores the persistent PUK lock state when a card is mounted on the virtual reader.
         */
        void applyLockState(boolean locked) {
            this.adminLocked = locked;
            this.pinValidated = false;
            if (locked) {
                this.pinTriesRemaining = 0;
            }
            saveCurrentCardRuntimeState();
        }

        private void encryptAndStoreInfo(byte[] plain) {
            try {
                String utf8 = new String(plain, StandardCharsets.UTF_8).trim();
                if (utf8.contains("|")) {
                    this.activeInfoUtf8 = utf8;
                    String[] parts = utf8.split("\\|");
                    if (parts.length > 0 && !parts[0].isEmpty()) {
                        this.activeCardId = parts[0];
                    }
                }
                plainInfoLen = plain.length;
                int paddedLen = ((plain.length + 16) / 16) * 16;
                byte padVal = (byte) (paddedLen - plain.length);
                byte[] padded = Arrays.copyOf(plain, paddedLen);
                Arrays.fill(padded, plain.length, paddedLen, padVal);

                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, activeAesKeySpec(),
                        new javax.crypto.spec.IvParameterSpec(new byte[16]));
                encryptedInfo = cipher.doFinal(padded);
            } catch (Exception ignored) {
            }
        }

        byte[] processApdu(byte[] apdu) {
            if (apdu == null || apdu.length < 4) {
                return swOnly(0x6F00);
            }
            int cla = apdu[0] & 0xFF;
            int ins = apdu[1] & 0xFF;
            int p1 = apdu[2] & 0xFF;
            int p2 = apdu[3] & 0xFF;
            int lc = (apdu.length > 4) ? (apdu[4] & 0xFF) : 0;
            byte[] cdata = (apdu.length >= 5 + lc && lc > 0)
                    ? Arrays.copyOfRange(apdu, 5, 5 + lc)
                    : new byte[0];

            if (cla == 0x00 && ins == 0xA4) {
                String aidHex = bytesToHex(cdata);
                // Switching active applet resets PIN & Admin validation flags (Java Card CLEAR_ON_DESELECT)
                pinValidated = false;
                adminSessionValidated = false;
                walletPinValidated = false;
                walletAdminSessionValidated = false;
                if (WALLET_AID_HEX.equalsIgnoreCase(aidHex)) {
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
            if (cla != 0x80) {
                return swOnly(0x6E00);
            }

            try {
                if (walletAppletSelected) {
                    return processWalletAppletApdu(ins, p1, p2, cdata);
                }
                return processCampusAppletApdu(ins, p1, p2, cdata);
            } catch (Exception e) {
                return swOnly(0x6F00);
            }
        }

        private byte[] processWalletAppletApdu(int ins, int p1, int p2, byte[] cdata) throws Exception {
            switch (ins) {
                case 0x10: {
                    if (walletAdminLocked || walletPinTries == 0) return swOnly(0x6983);
                    String inputPin = new String(cdata, StandardCharsets.UTF_8);
                    if (verifyWalletPin(inputPin)) {
                        walletPinTries = 3;
                        walletPinValidated = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    } else {
                        walletPinTries--;
                        walletPinValidated = false;
                        if (walletPinTries == 0) {
                            walletAdminLocked = true;
                        }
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
                    if (2 + oldLen + newLen != cdata.length || newLen < 4 || newLen > 8) return swOnly(0x6700);
                    String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                    if (!verifyWalletPin(oldPin)) {
                        walletPinValidated = false;
                        walletPinTries = Math.max(0, walletPinTries - 1);
                        if (walletPinTries == 0) {
                            walletAdminLocked = true;
                        }
                        saveCurrentCardRuntimeState();
                        return swOnly(walletPinTries == 0 ? 0x6983 : (0x63C0 | walletPinTries));
                    }
                    setActiveWalletPin(new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8));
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
                        String curStatus = DatabaseManager.getCardStatus(activeCardId);
                        if ("REVOKED".equals(curStatus)) {
                            return swOnly(0x6985);
                        }
                        walletAdminLocked = false;
                        walletPinTries = 3;
                        setActiveWalletPin("123456");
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
                        if (!ephemeralIssuance && activeCardId != null && !activeCardId.trim().isEmpty()) {
                            saveCurrentCardRuntimeState();
                        }
                        syncVirtualWalletPublicKeyToDb(true);
                    } else {
                        syncVirtualWalletPublicKeyToDb(false);
                    }
                    RSAPublicKey pub = (RSAPublicKey) walletRsaKeyPair.getPublic();
                    if (p1 == 0x02) {
                        return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                    }
                    return withSw(extractRsaModulusBytes(pub), 0x9000);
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

        private byte[] processCampusAppletApdu(int ins, int p1, int p2, byte[] cdata) throws Exception {
            switch (ins) {
                    case 0x10: {
                        if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                        String inputPin = new String(cdata, StandardCharsets.UTF_8);
                        if (verifyCampusPin(inputPin)) {
                            pinTriesRemaining = 3;
                            pinValidated = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(0x9000);
                        } else {
                            pinTriesRemaining--;
                            pinValidated = false;
                            if (pinTriesRemaining == 0) {
                                adminLocked = true;
                                DatabaseManager.updateCardLockState(activeCardId, true);
                            }
                            saveCurrentCardRuntimeState();
                            return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                        }
                    }
                    case 0x11: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        if (cdata.length < 2) return swOnly(0x6700);
                        int oldLen = cdata[0] & 0xFF;
                        if (1 + oldLen >= cdata.length) return swOnly(0x6700);
                        byte newLen = cdata[1 + oldLen];
                        if (2 + oldLen + (newLen & 0xFF) != cdata.length
                                || newLen < 4 || newLen > 8) return swOnly(0x6700);
                        String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                        if (!verifyCampusPin(oldPin)) {
                            pinValidated = false;
                            pinTriesRemaining = Math.max(0, pinTriesRemaining - 1);
                            if (pinTriesRemaining == 0) {
                                adminLocked = true;
                                DatabaseManager.updateCardLockState(activeCardId, true);
                            }
                            saveCurrentCardRuntimeState();
                            return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                        }
                        byte[] plainSnapshot = null;
                        if (encryptedInfo != null && encryptedInfo.length > 0 && plainInfoLen > 0) {
                            Cipher decCipher = Cipher.getInstance("AES/CBC/NoPadding");
                            decCipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                                    new javax.crypto.spec.IvParameterSpec(new byte[16]));
                            plainSnapshot = Arrays.copyOf(decCipher.doFinal(encryptedInfo), plainInfoLen);
                        }
                        setActiveCampusPin(new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8));
                        if (plainSnapshot != null) {
                            encryptAndStoreInfo(plainSnapshot);
                            syncActiveCardInfoToDatabase();
                        }
                        saveCurrentCardRuntimeState();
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
                            String curStatus = DatabaseManager.getCardStatus(activeCardId);
                            if ("REVOKED".equals(curStatus)) {
                                return swOnly(0x6985);
                            }
                            adminSessionValidated = true;
                            saveCurrentCardRuntimeState();
                            return swOnly(0x9000);
                        }
                        adminSessionValidated = false;
                        if (p1 == 0x01) {
                            adminLocked = true;
                            pinTriesRemaining = 0;
                            pinValidated = false;
                            DatabaseManager.updateCardLockState(activeCardId, true);
                        } else {
                            String curStatus = DatabaseManager.getCardStatus(activeCardId);
                            if ("REVOKED".equals(curStatus)) {
                                return swOnly(0x6985);
                            }
                            byte[] plainSnapshot = null;
                            if (encryptedInfo != null && encryptedInfo.length > 0 && plainInfoLen > 0) {
                                Cipher decCipher = Cipher.getInstance("AES/CBC/NoPadding");
                                decCipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                                        new javax.crypto.spec.IvParameterSpec(new byte[16]));
                                plainSnapshot = Arrays.copyOf(decCipher.doFinal(encryptedInfo), plainInfoLen);
                            }
                            adminLocked = false;
                            pinTriesRemaining = 3;
                            setActiveCampusPin("123456");
                            pinValidated = false;
                            if (plainSnapshot != null) {
                                encryptAndStoreInfo(plainSnapshot);
                            }
                            DatabaseManager.updateCardUnblockFromApdu(activeCardId);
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
                            if (!ephemeralIssuance && activeCardId != null && !activeCardId.trim().isEmpty()) {
                                saveCurrentCardRuntimeState();
                            }
                            syncVirtualCardPublicKeyToDb(true);
                        } else {
                            syncVirtualCardPublicKeyToDb(false);
                        }
                        RSAPublicKey pub = (RSAPublicKey) rsaKeyPair.getPublic();
                        if (p1 == 0x02) {
                            return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                        }
                        return withSw(extractRsaModulusBytes(pub), 0x9000);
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
                        syncActiveCardInfoToDatabase();
                        tapEventId = System.currentTimeMillis();
                        return swOnly(0x9000);
                    }
                    case 0x21: {
                        if (p1 == 0x01) {
                            return withSw(encryptedInfo, 0x9000);
                        }
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                                new javax.crypto.spec.IvParameterSpec(new byte[16]));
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
                            avatarDirty = true;
                            if (cdata.length < 240 || offset + cdata.length >= avatarBuffer.length) {
                                persistAvatarIfNeeded();
                            }
                        }
                        return swOnly(0x9000);
                    }
                    case 0x23: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        int offset = (p1 << 8) | p2;
                        if (offset == 0) {
                            if (avatarDirty) {
                                persistAvatarIfNeeded();
                            }
                            if (avatarLength == 0) {
                                reloadAvatarFromDatabase();
                            }
                        }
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
                        if (cdata.length < 6) return swOnly(0x6700);

                        if (ins == 0x31 && p1 == 0x01) {
                            attendanceCount++;
                            if (trainingScore < 100) trainingScore++;
                            addLog((byte) 1, cdata);
                        } else if (ins == 0x31 && p1 == 0x02) {
                            if (borrowedCount >= 5) {
                                return swOnly(0x6A84);
                            }
                            short bookCode = (short) (((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF));
                            for (int i = 0; i < borrowedCount; i++) {
                                if (borrowedBooks[i] == bookCode) {
                                    return swOnly(0x6985);
                                }
                            }
                            borrowedBooks[borrowedCount++] = bookCode;
                            addLog((byte) 2, cdata);
                        } else if (ins == 0x32 && p1 == 0x01) {
                            short bookCode = (short) (((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF));
                            int foundIdx = -1;
                            for (int i = 0; i < borrowedCount; i++) {
                                if (borrowedBooks[i] == bookCode) {
                                    foundIdx = i;
                                    break;
                                }
                            }
                            if (foundIdx < 0) {
                                return swOnly(0x6A83);
                            }
                            for (int i = foundIdx; i < borrowedCount - 1; i++) {
                                borrowedBooks[i] = borrowedBooks[i + 1];
                            }
                            borrowedBooks[borrowedCount - 1] = 0;
                            borrowedCount--;
                            addLog((byte) 3, cdata);
                        } else {
                            return swOnly(0x6A86);
                        }

                        Signature sig = Signature.getInstance("SHA1withRSA");
                        sig.initSign(rsaKeyPair.getPrivate());
                        sig.update(cdata);
                        byte[] sigBytes = sig.sign();
                        return withSw(sigBytes, 0x9000);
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
        }

        private static final int MAX_WALLET_BALANCE = 50_000_000;

        private byte[] handleWalletMutation(boolean isCredit, byte[] cdata) throws Exception {
            if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
            String cardStatus = DatabaseManager.getCardStatus(activeCardId);
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                return swOnly(0x6985);
            }
            if (cdata.length < 8) return swOnly(0x6700);
            int amount = ((cdata[0] & 0xFF) << 24)
                    | ((cdata[1] & 0xFF) << 16)
                    | ((cdata[2] & 0xFF) << 8)
                    | (cdata[3] & 0xFF);
            long ts = ((long) (cdata[4] & 0xFF) << 24)
                    | ((long) (cdata[5] & 0xFF) << 16)
                    | ((long) (cdata[6] & 0xFF) << 8)
                    | (cdata[7] & 0xFF);
            if (ts <= 0) ts = System.currentTimeMillis() / 1000L;
            if (amount <= 0) return swOnly(0x6984);

            int balanceBefore = walletBalance;
            if (isCredit) {
                if ((long) walletBalance + amount > MAX_WALLET_BALANCE) return swOnly(0x6A84);
                walletBalance += amount;
            } else {
                if (walletBalance < amount) return swOnly(0x6985);
                walletBalance -= amount;
            }

            byte logCode = (byte) (isCredit ? 0x40 : 0x41);
            byte[] receiptPayload = buildCanonicalWalletReceipt(logCode, amount, walletBalance, (int) ts);
            Signature sig = Signature.getInstance("SHA1withRSA");
            sig.initSign(walletRsaKeyPair.getPrivate());
            sig.update(receiptPayload);
            byte[] sigBytes = sig.sign();
            String sigHex = bytesToHex(sigBytes);

            byte logType = (byte) (isCredit ? 5 : 6);
            addWalletLog(logType, new byte[]{0x00, logCode, receiptPayload[9], receiptPayload[10], receiptPayload[11], receiptPayload[12]});
            DatabaseManager.recordChipWalletMutation(
                    activeCardId,
                    isCredit ? "CREDIT" : "DEBIT",
                    amount,
                    walletBalance,
                    ts,
                    sigHex,
                    balanceBefore
            );
            return withSw(sigBytes, 0x9000);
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
