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
import java.net.InetAddress;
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
import javax.smartcardio.CardException;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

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

    private static final CardReader cardReader = new CardReader();
    /**
     * True while the virtual card takes the place of a card on the reader. A PC/SC card replaces it, and it
     * comes back only when staff mount a card, so it never answers for a card that was just taken out.
     */
    private static volatile boolean virtualCardInserted = false;
    /** Where the virtual card was tapped: the phone, the library counter, the POS, or nowhere. The card itself is shared. */
    static final String SLOT_PHONE = "PHONE";
    static final String SLOT_COUNTER = "COUNTER";
    /** The card terminal at a service counter (Dịch vụ › Ví & thanh toán): the student pays there with the card. */
    static final String SLOT_POS = "POS";
    private static volatile String virtualCardSlot = "";
    /** Who waits for a card on each side, so the wallet page can show it: slot -> {purpose, since ms}. */
    private static final Map<String, String[]> cardWaits = new java.util.concurrent.ConcurrentHashMap<>();
    private static final long CARD_WAIT_TTL_MS = 120_000L;

    // Increments whenever a card file (.scr) is loaded or tapped from PC / JCIDE
    private static volatile long tapEventId = 0L;
    private static volatile long libraryEventId = 0L;
    private static volatile String lastObservedJcideInfo = "";
    private static volatile boolean dbInitialized = false;

    private static final long ADMIN_SESSION_TTL_MS = 8L * 3600L * 1000L;
    private static final ConcurrentHashMap<String, AdminSession> activeAdminSessions = new ConcurrentHashMap<>();
    /** Bearer token of a student whose card passed the RSA challenge of /api/auth/verify-challenge -> student id and expiry. */
    private static final long STUDENT_SESSION_TTL_MS = 2L * 3600L * 1000L;
    private static final ConcurrentHashMap<String, Map.Entry<String, Long>> studentSessions = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> consumedPinChangeProofs = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AuthChallenge> pendingAuthChallenges = new ConcurrentHashMap<>();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int CARD_PIN_LENGTH = 6;
    private static final String CARD_PIN_PATTERN = "[0-9]{" + CARD_PIN_LENGTH + "}";
    /** Largest profile INS 0x20 stores: a 16-byte IV and the padded profile must fit 256 bytes, so 239. */
    private static final int MAX_PROFILE_BYTES = 239;
    private static final String SELECT_CAMPUS_HEX = "00A404000AA00000006203010C060100";
    private static final String SELECT_WALLET_HEX = "00A404000AA00000006203010C070100";
    /** PIN of both applets on a new chip. */
    private static final String DEFAULT_PIN = "123456";
    private static final int MAX_APDU_TRACE = 200;
    private static final ArrayDeque<ApduTraceEntry> apduTraceLog = new ArrayDeque<>();
    private static final AtomicLong apduTraceSeq = new AtomicLong(0L);
    /** Keep this last: its constructor uses the fields above, SECURE_RANDOM among them. */
    private static final VirtualSmartCardEmulator virtualCard = new VirtualSmartCardEmulator(true);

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
        final String cmdMeaning;
        final String respMeaning;
        final String swMeaning;

        ApduTraceEntry(long seq, long tsMs, String source, String reader, String label, String category,
                       String cmdHex, String respDataHex, int respDataLen, String swHex, long timeMs,
                       String cmdMeaning, String respMeaning, String swMeaning) {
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
            this.cmdMeaning = cmdMeaning;
            this.respMeaning = respMeaning;
            this.swMeaning = swMeaning;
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
        /** Opened with the default password: only change-password, /api/auth/me and logout are allowed. */
        volatile boolean mustChangePassword;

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
        virtualCard.reloadBorrowedBooksFromDatabase();
        virtualCard.reloadAcademicStatusFromDatabase();
        virtualCard.applyLockState(DatabaseManager.isCardLocked(virtualCard.activeCardId)
                || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(virtualCard.activeCardId)));
        syncVirtualCardPublicKeyToDb(false);
        syncVirtualWalletPublicKeyToDb(false);

        checkReader();
        startJcideMonitorThread();
        MailSender.writeTemplateIfMissing();

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);
        registerEndpoints(server);
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("==================================================================");
        System.out.println(" SMART STUDENT ID - PC BRIDGE & SQLITE DB SERVER ON PORT " + PORT);
        System.out.println(" Web Loader & SQLite UI : http://localhost:8080");
        System.out.println(" SQLite Database File   : bridge-server/data/smartcard.db");
        System.out.println(" Active Card Reader     : " + readerName());
        System.out.println("==================================================================");
        Thread.currentThread().join();
    }

    /** Every HTTP endpoint of the bridge. Tests register them on a server of their own. */
    static void registerEndpoints(HttpServer server) {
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

        // 0b. Virtual card wallet: stands in for tapping a student card on the phone's NFC. Only from this PC.
        server.createContext("/simulator", exchange -> {
            if (!simulatorClientAllowed(exchange)) return;
            if (!"/simulator".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Not Found\"}");
                return;
            }
            byte[] html = buildSimulatorHtml().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, html.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(html);
            }
        });
        server.createContext("/api/simulator/", exchange -> {
            if (!simulatorClientAllowed(exchange)) return;
            String path = exchange.getRequestURI().getPath();
            boolean get = "GET".equalsIgnoreCase(exchange.getRequestMethod());
            if ("/api/simulator/cards".equals(path)) {
                if (get) sendJson(exchange, 200, simulatorStateJson());
                else sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            if (!"/api/simulator/tap".equals(path) && !"/api/simulator/remove".equals(path)
                    && !"/api/simulator/pos-pay".equals(path)) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            // A JSON body cannot come from a plain form on another site, so no page can tap a card behind your back.
            String type = exchange.getRequestHeaders().getFirst("Content-Type");
            if (type == null || !type.toLowerCase(Locale.ROOT).startsWith("application/json")) {
                sendJson(exchange, 415, "{\"errorCode\":\"JSON_REQUIRED\",\"message\":\"Yêu cầu phải gửi dạng JSON.\"}");
                return;
            }
            String body = readBody(exchange);
            Map.Entry<Integer, String> result;
            if ("/api/simulator/pos-pay".equals(path)) {
                // The student types the wallet PIN on the POS for the charge the counter set
                result = payPosOrder(extractJsonInt(body, "orderId", -1), extractJsonString(body, "walletPin"));
            } else {
                result = "/api/simulator/tap".equals(path)
                        ? simulatorTap(extractJsonString(body, "studentId"), extractJsonString(body, "slot"))
                        : Map.entry(200, simulatorRemove());
            }
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // The app (phone side), the library counter or the POS (staff only) waits for a card to be tapped on its side
        server.createContext("/api/card-wait", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String slot = normalizeSlot(extractJsonString(body, "slot"));
            if ((SLOT_COUNTER.equals(slot) || SLOT_POS.equals(slot)) && requireAdmin(exchange) == null) return;
            Map.Entry<Integer, String> result = cardWait(extractJsonString(body, "slot"),
                    extractJsonString(body, "action"), extractJsonString(body, "purpose"));
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 1. Endpoint for checking Bridge & Card Reader connection status + tapEventId for phone auto-popup
        server.createContext("/api/status", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            String json = String.format(
                    "{\"status\":\"ONLINE\",\"apiVersion\":5,\"cardPresent\":%b,\"applets\":[\"SmartCampusApplet\",\"BankWalletApplet\"],"
                            + "\"dbEngine\":\"SQLite (smartcard.db)\",\"reader\":\"%s\","
                            + "\"activeStudentId\":\"%s\",\"activeStudentInfo\":\"%s\",\"pinTries\":%d,\"tapEventId\":%d,\"libraryEventId\":%d,\"cardSlot\":\"%s\"}",
                    isCardOnReader(),
                    escapeJson(readerName()),
                    escapeJson(readerStudentId()),
                    escapeJson(hasValidAdminSession(exchange) ? readerStudentInfo() : publicReaderStudentInfo(readerStudentInfo())),
                    isVirtualCardOnReader() ? virtualCard.pinTriesRemaining : -1,
                    tapEventId,
                    libraryEventId,
                    currentCardSlot()
            );
            sendJson(exchange, 200, json);
        });

        // 2. Endpoint for executing a .scr APDU script file (by file name or raw script content)
        server.createContext("/api/load-scr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireDev(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String fileName = extractJsonString(body, "fileName");
            String scriptContent = extractJsonString(body, "scriptContent");

            if (!fileName.isEmpty() && scriptContent.isEmpty()) {
                File f = scriptFileIn(SCRIPTS_DIR, fileName);
                if (f == null) {
                    sendJson(exchange, 400, "{\"errorCode\":\"BAD_SCRIPT_PATH\",\"message\":\"Chỉ nạp được script trong thư mục scripts.\"}");
                    return;
                }
                if (f.exists()) {
                    scriptContent = Files.readString(f.toPath(), StandardCharsets.UTF_8);
                }
            }

            List<String> logs = loadScrScript(scriptContent);

            StringBuilder logJson = new StringBuilder("[");
            for (int i = 0; i < logs.size(); i++) {
                if (i > 0) logJson.append(",");
                logJson.append("\"").append(escapeJson(logs.get(i))).append("\"");
            }
            logJson.append("]");

            String resp = String.format(
                    "{\"loaded\":true,\"tapEventId\":%d,\"activeStudentId\":\"%s\",\"activeStudentInfo\":\"%s\",\"logs\":%s}",
                    tapEventId,
                    escapeJson(readerStudentId()),
                    escapeJson(readerStudentInfo()),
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
            if (isIssuerOnlyApdu(cmdBytes)) {
                sendJson(exchange, 403, "{\"errorCode\":\"ISSUER_ONLY\",\"message\":\"Lệnh này chỉ được thực hiện tại quầy quản trị.\"}");
                return;
            }
            // Before login only the card challenge may be run; every other command needs the session of the
            // student whose card is on the reader (or an admin session)
            if (!isPreLoginApdu(cmdBytes) && !hasValidAdminSession(exchange)) {
                String owner = readerStudentId();
                // A blank or unregistered card has no owner to match, so only the admin console may write to it
                if (owner.isEmpty()) {
                    sendJson(exchange, 403, "{\"errorCode\":\"CARD_NOT_ISSUED\",\"message\":\"Thẻ trên đầu đọc chưa được phát hành cho sinh viên nào.\"}");
                    return;
                }
                if (requireViewer(exchange, owner) == null) return;
            }

            long startNs = System.nanoTime();
            byte[] fullResp = transmitForPhone(cmdBytes);
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000;
            if (fullResp == null) {
                sendJson(exchange, 409, "{\"errorCode\":\"NO_CARD\",\"message\":\"Chưa có thẻ trên đầu đọc.\"}");
                return;
            }

            int sw = 0x9000;
            byte[] dataBytes = new byte[0];
            if (fullResp.length >= 2) {
                sw = ((fullResp[fullResp.length - 2] & 0xFF) << 8) | (fullResp[fullResp.length - 1] & 0xFF);
                dataBytes = Arrays.copyOf(fullResp, fullResp.length - 2);
            }

            recordApduTrace("PHONE", cmdBytes, dataBytes, sw, elapsedMs);
            learnWalletPinFromPhone(cmdBytes, sw);
            String respJson = String.format(
                    "{\"command\":\"%s\",\"data\":\"%s\",\"sw\":\"%04X\",\"timeMs\":%d,\"reader\":\"%s\"}",
                    traceCommandHex(cmdBytes).replace(" ", ""), bytesToHex(dataBytes), sw, elapsedMs, escapeJson(readerName())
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
            AdminSession staff = requireDev(exchange);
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
            AdminSession staff = requireDev(exchange);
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
            AdminSession staff = requireDev(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(Locale.ROOT);
            sendJson(exchange, 200, inspectCardForMonitor(action));
        });

        // 3c. Full on-chip memory dump (SmartCampusApplet + BankWalletApplet + Virtual EEPROM)
        server.createContext("/api/chip/dump", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/chip/dump".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireDev(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String campusPin = extractJsonString(body, "campusPin").trim();
            String walletPin = extractJsonString(body, "walletPin").trim();
            if (!campusPin.isEmpty() && !campusPin.matches(CARD_PIN_PATTERN)) {
                sendJson(exchange, 400, "{\"ok\":false,\"message\":\"PIN Thẻ SV phải gồm đúng 6 chữ số.\"}");
                return;
            }
            if (!walletPin.isEmpty() && !walletPin.matches(CARD_PIN_PATTERN)) {
                sendJson(exchange, 400, "{\"ok\":false,\"message\":\"PIN Ví phải gồm đúng 6 chữ số.\"}");
                return;
            }
            sendJson(exchange, 200, dumpActiveChipJson(campusPin, walletPin));
        });

        // 4. Endpoint for retrieving or upserting Student Cards in SQLite (`cards` table)
        server.createContext("/api/cards", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            // Java HttpServer matches contexts by prefix: unknown /api/cards/* paths get a 404.
            if (!"/api/cards".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                AdminSession staff = requireAdmin(exchange);
                if (staff == null) return;
                sendJson(exchange, 200, DatabaseManager.getAllCardsJson());
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendGone(exchange, "Hãy dùng Phát hành thẻ hoặc Sửa thông tin thẻ (/api/admin/cards/issue, /api/admin/cards/update).");
            } else if ("DELETE".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendGone(exchange, "Hãy dùng Thu hồi thẻ (/api/cards/revoke) với mật khẩu quản trị.");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 5. Endpoint for unblocking PIN-locked cards in SQLite (`cards` table)
        server.createContext("/api/cards/unblock", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            sendGone(exchange, "Hãy mở khóa thẻ bằng PUK trong Quản lý thẻ (/api/admin/cards/puk) với mật khẩu quản trị.");
        });

        // 5b. Endpoint: Soft-revoke a student card (preserves all academic & financial history)
        server.createContext("/api/cards/revoke", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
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
            // Revoking cannot be undone, so the admin confirms with their own password as for the PUK actions.
            Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), studentId.trim());
            if (denied != null) {
                sendJson(exchange, denied.getKey(), denied.getValue());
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
            sendGone(exchange, "Hãy dùng Cấp lại thẻ (/api/admin/cards/reissue) với mật khẩu quản trị.");
        });

        // 5c2. Endpoint: Re-issue an existing student onto the blank chip on the PC/SC reader, from the web page
        server.createContext("/api/cards/write-blank", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String sid = extractJsonString(body, "studentId").trim();
            // Writing a blank chip is a reissue: the old card stops working, so it needs the admin password.
            Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), sid);
            if (denied != null) {
                sendJson(exchange, denied.getKey(), denied.getValue());
                return;
            }
            Map.Entry<Integer, String> result = writeBlankChip(sid, staff.username, staff.role);
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 5d. Endpoint: Explicit PUK lock/unlock state sync + audit log (works for both PC/SC & virtual cards)
        server.createContext("/api/cards/lock-state", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            sendGone(exchange, "Hãy khóa / mở khóa thẻ bằng PUK trong Quản lý thẻ (/api/admin/cards/puk) với mật khẩu quản trị.");
        });

        // 5e. Counter top-up is gone: money goes in by online top-up only, and the server holds the balance.
        server.createContext("/api/cards/topup", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            sendJson(exchange, 410, "{\"ok\":false,\"errorCode\":\"COUNTER_TOPUP_REMOVED\","
                    + "\"message\":\"Đã bỏ nạp tiền tại quầy. Sinh viên nạp online trong ứng dụng.\"}");
        });

        // 5e2. Card administration of the web console. The app has no admin screens any more.
        server.createContext("/api/admin/cards/", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String sid = extractJsonString(body, "studentId").trim();
            String fullName = extractJsonString(body, "fullName").trim();
            String dob = extractJsonString(body, "dob").trim();
            String className = extractJsonString(body, "className").trim();
            String department = extractJsonString(body, "department").trim();
            String avatar = extractJsonString(body, "avatarBase64");
            String path = exchange.getRequestURI().getPath();
            String puk = "";
            if ("/api/admin/cards/reissue".equals(path)) {
                // A reissue disables the old card for good, so the admin confirms with their own password.
                Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), sid);
                if (denied != null) {
                    sendJson(exchange, denied.getKey(), denied.getValue());
                    return;
                }
            }
            if ("/api/admin/cards/update".equals(path) || "/api/admin/cards/puk".equals(path)) {
                // The admin confirms with their own password; the card's PUK never leaves the server.
                Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), sid);
                if (denied != null) {
                    sendJson(exchange, denied.getKey(), denied.getValue());
                    return;
                }
                puk = issuerPukOf(sid);
                if (puk.isEmpty() && DatabaseManager.getCardStatus(sid) != null) {
                    sendJson(exchange, 409, adminCardResult(409,
                            "Máy chủ không lưu mã PUK của thẻ này. Hãy dùng chức năng Cấp lại thẻ.").getValue());
                    return;
                }
            }
            boolean issueOrUpdate = "/api/admin/cards/issue".equals(path) || "/api/admin/cards/update".equals(path);
            boolean emailSent = body.contains("\"email\"");
            String email = extractJsonString(body, "email").trim();
            if (issueOrUpdate && !email.isEmpty() && !MailSender.isPlainAddress(email)) {
                sendJson(exchange, 400, adminCardResult(400,
                        "Email không hợp lệ. Nhập dạng ten@truong.edu.vn, dùng để gửi mã đặt lại PIN.").getValue());
                return;
            }
            Map.Entry<Integer, String> result;
            switch (path) {
                case "/api/admin/cards/issue":
                    result = issueCard(sid, fullName, dob, className, department,
                            extractJsonLong(body, "initialBalance", 0L), avatar,
                            extractJsonString(body, "target"), staff.username, staff.role);
                    break;
                case "/api/admin/cards/update":
                    result = updateCardInfo(sid, fullName, dob, className, department,
                            extractJsonInt(body, "trainingScore", -1), avatar, puk, staff.username, staff.role);
                    break;
                case "/api/admin/cards/puk":
                    result = pukCardAction(sid, puk, extractJsonString(body, "action").trim(), staff.username, staff.role);
                    break;
                case "/api/admin/cards/reissue":
                    result = reissueCardOnReader(sid, staff.username, staff.role);
                    break;
                default:
                    result = Map.entry(404, "{\"error\":\"Endpoint not found\"}");
            }
            if (issueOrUpdate && emailSent && result.getKey() == 200) {
                DatabaseManager.setCardEmail(sid, email);
            }
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 5f. Endpoint: Full card detail (card profile + wallet txns + loans + attendance + audit)
        server.createContext("/api/cards/detail", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/cards/detail".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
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
            boolean isActiveReaderCard = studentId.trim().equalsIgnoreCase(readerStudentId());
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
            if (!verifyCardSignature(studentId, proofPayload, sigBytes)) {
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

        // Forgotten PIN: the student proves the card on the reader and a code sent to their email
        server.createContext("/api/student/pin-reset/start", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/student/pin-reset/start".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            Map.Entry<Integer, String> r = startPinReset(extractJsonString(body, "studentId").trim(),
                    extractJsonString(body, "scope").trim().toUpperCase(Locale.ROOT));
            sendJson(exchange, r.getKey(), r.getValue());
        });

        server.createContext("/api/student/pin-reset/confirm", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/student/pin-reset/confirm".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            Map.Entry<Integer, String> r = confirmPinReset(extractJsonString(body, "resetId").trim(),
                    extractJsonString(body, "otp").trim(), extractJsonString(body, "newPin").trim());
            sendJson(exchange, r.getKey(), r.getValue());
        });

        // The logged-in student's email for the reset code: read it, then change it with the PIN and a code
        server.createContext("/api/student/email", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/student/email".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String requested = getQueryParam(exchange.getRequestURI().getQuery(), "studentId").trim();
            String viewer = requireViewer(exchange, requested);
            if (viewer == null) return;
            String sid = viewer.isEmpty() ? requested : viewer;
            if (sid.isEmpty()) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            String canonical = DatabaseManager.resolveCanonicalStudentId(sid);
            if (canonical == null || canonical.isEmpty()) canonical = sid;
            sendJson(exchange, 200, "{\"ok\":true,\"email\":\"" + escapeJson(DatabaseManager.getCardEmail(canonical)) + "\"}");
        });

        server.createContext("/api/student/email/start", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/student/email/start".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String viewer = requireViewer(exchange, extractJsonString(body, "studentId").trim());
            if (viewer == null) return;
            if (viewer.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên đăng nhập bằng thẻ mới tự đổi email được.\"}");
                return;
            }
            Map.Entry<Integer, String> r = startEmailChange(viewer, extractJsonString(body, "pin").trim(),
                    extractJsonString(body, "email"));
            sendJson(exchange, r.getKey(), r.getValue());
        });

        server.createContext("/api/student/email/confirm", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/student/email/confirm".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String viewer = requireViewer(exchange, "");
            if (viewer == null) return;
            if (viewer.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên đăng nhập bằng thẻ mới tự đổi email được.\"}");
                return;
            }
            Map.Entry<Integer, String> r = confirmEmailChange(viewer, extractJsonString(body, "changeId").trim(),
                    extractJsonString(body, "otp").trim());
            sendJson(exchange, r.getKey(), r.getValue());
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
                String viewer = requireViewer(exchange, studentIdFilter);
                if (viewer == null) return;
                if (!viewer.isEmpty()) studentIdFilter = viewer;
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
            AdminSession staff = requireAdmin(exchange);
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
            AdminSession staff = requireAdmin(exchange);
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
            AdminSession staff = requireAdmin(exchange);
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
            AdminSession staff = requireAdmin(exchange);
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
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        // 6e2. Endpoint: payment QR a campus merchant shows to students (staff only). Without a code it lists the
        // merchants; with one it returns the SSPAY payload and its SVG. The student's phone reads it and pays through /api/wallet/pay.
        server.createContext("/api/wallet/merchant-qr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/merchant-qr".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String query = exchange.getRequestURI().getQuery();
            String code = getQueryParam(query, "code");
            if (code == null || code.trim().isEmpty()) {
                StringBuilder sb = new StringBuilder("{\"merchants\":[");
                for (int i = 0; i < PAYMENT_MERCHANTS.length; i++) {
                    if (i > 0) sb.append(',');
                    sb.append("{\"code\":\"").append(escapeJson(PAYMENT_MERCHANTS[i][0]))
                            .append("\",\"name\":\"").append(escapeJson(PAYMENT_MERCHANTS[i][1])).append("\"}");
                }
                sendJson(exchange, 200, sb.append("]}").toString());
                return;
            }
            String rawAmount = getQueryParam(query, "amount");
            int amount = (rawAmount == null || rawAmount.trim().isEmpty()) ? 0 : parseIntSafe(rawAmount.trim(), -1);
            String payload = buildMerchantPaymentQr(code.trim(), amount, getQueryParam(query, "note"));
            if (payload == null) {
                sendJson(exchange, 400, "{\"errorCode\":\"INVALID_PAYMENT_QR\",\"message\":\"Đơn vị thu không có trong danh mục, "
                        + "hoặc số tiền không phải bội số 1.000 đ trong khoảng 1.000 - 10.000.000 đ.\"}");
                return;
            }
            sendJson(exchange, 200, "{\"ok\":true,\"payload\":\"" + escapeJson(payload)
                    + "\",\"svg\":\"" + escapeJson(renderQrSvg(payload, 280)) + "\"}");
        });

        // 6e3. Wallet account: the balance the server holds. A student sees their own; staff give ?studentId=.
        server.createContext("/api/wallet/account", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String requested = getQueryParam(exchange.getRequestURI().getQuery(), "studentId");
            String viewer = requireViewer(exchange, requested != null ? requested : "");
            if (viewer == null) return;
            String sid = viewer.isEmpty() ? (requested != null ? requested.trim() : "") : viewer;
            if (sid.isEmpty() || DatabaseManager.getCardStatus(sid) == null) {
                sendJson(exchange, 404, "{\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            if (!viewer.isEmpty()) DatabaseManager.applyPaidTopUpOrders(sid, System.currentTimeMillis() / 1000L);
            sendJson(exchange, 200, "{\"studentId\":\"" + escapeJson(sid) + "\",\"balance\":"
                    + DatabaseManager.getCardWalletBalance(sid) + ",\"maxBalance\":" + DatabaseManager.MAX_WALLET_BALANCE
                    + ",\"cardStatus\":\"" + escapeJson(DatabaseManager.getCardStatus(sid)) + "\"}");
        });

        // 6e4. The student pays a merchant QR from the phone with the wallet PIN alone; the card pays only at the POS.
        server.createContext("/api/wallet/pay", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String sid = requireViewer(exchange, "");
            if (sid == null) return;
            if (sid.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên mới thanh toán bằng ví.\"}");
                return;
            }
            String body = readBodyLimited(exchange, 1024);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            Map.Entry<Integer, String> r = payWalletByPin(sid, extractJsonString(body, "merchantCode"),
                    extractJsonInt(body, "amount", 0), extractJsonString(body, "note"),
                    extractJsonString(body, "walletPin"), extractJsonString(body, "requestId"));
            sendJson(exchange, r.getKey(), r.getValue());
        });

        // 6e4b. Payment requests: the counter asks one student to pay (POST, staff), and the QR it shows carries the
        // request id. GET: a student gets their open requests, staff get one request by ?id= to see whether it is paid.
        server.createContext("/api/wallet/payment-requests", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/payment-requests".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            long now = System.currentTimeMillis() / 1000L;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String id = getQueryParam(exchange.getRequestURI().getQuery(), "id");
                if (id != null && !id.trim().isEmpty()) {
                    if (requireAdmin(exchange) == null) return;
                    DatabaseManager.PaymentRequest req = DatabaseManager.getPaymentRequest(id, now);
                    if (req == null) {
                        sendJson(exchange, 404, "{\"errorCode\":\"REQUEST_NOT_FOUND\",\"message\":\"Không tìm thấy đơn thanh toán.\"}");
                        return;
                    }
                    sendJson(exchange, 200, "{\"request\":" + paymentRequestJson(req) + "}");
                    return;
                }
                String sid = requireViewer(exchange, "");
                if (sid == null) return;
                if (sid.isEmpty()) {
                    sendJson(exchange, 400, "{\"errorCode\":\"ID_REQUIRED\",\"message\":\"Thiếu mã đơn thanh toán.\"}");
                    return;
                }
                StringBuilder sb = new StringBuilder("{\"requests\":[");
                List<DatabaseManager.PaymentRequest> open = DatabaseManager.listOpenPaymentRequests(sid, now);
                for (int i = 0; i < open.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(paymentRequestJson(open.get(i)));
                }
                sendJson(exchange, 200, sb.append("]}").toString());
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            String body = readBodyLimited(exchange, 1024);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            Map.Entry<Integer, String> r = createPaymentRequest(extractJsonString(body, "studentId"),
                    extractJsonString(body, "merchantCode"), extractJsonInt(body, "amount", 0),
                    extractJsonString(body, "note"), staff.username, now);
            sendJson(exchange, r.getKey(), r.getValue());
        });

        // 6e5. POS at the service counter (staff only). GET: the card on the POS and its balance. POST: charge it
        // with the wallet PIN the student types; the chip signs, the server checks the signature and debits.
        server.createContext("/api/wallet/pos-charge", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/pos-charge".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, posStatusJson());
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBodyLimited(exchange, 1024);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            // START puts the charge on the POS, where the student types the wallet PIN; CANCEL takes it off
            String action = extractJsonString(body, "action");
            Map.Entry<Integer, String> r;
            if ("START".equalsIgnoreCase(action)) {
                r = startPosOrder(extractJsonString(body, "merchantCode"), extractJsonInt(body, "amount", 0),
                        extractJsonString(body, "note"), extractJsonString(body, "requestId"), staff.username, staff.role);
            } else if ("CANCEL".equalsIgnoreCase(action)) {
                r = cancelPosOrder();
            } else {
                r = chargeWalletCard(null, SLOT_POS, extractJsonString(body, "merchantCode"),
                        extractJsonInt(body, "amount", 0), extractJsonString(body, "note"),
                        extractJsonString(body, "walletPin"), staff.username, staff.role, extractJsonString(body, "requestId"));
            }
            sendJson(exchange, r.getKey(), r.getValue());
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
            String viewer = requireViewer(exchange, studentId);
            if (viewer == null) return;
            if (studentId.isEmpty()) {
                studentId = viewer.isEmpty() ? readerStudentId() : viewer;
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
            String viewer = requireViewer(exchange, studentId);
            if (viewer == null) return;
            if (studentId.isEmpty()) {
                studentId = viewer.isEmpty() ? readerStudentId() : viewer;
            }

            long nowSec = System.currentTimeMillis() / 1000L;
            AttendancePrecheckResult v = validateAttendancePreconditions(
                    studentId, sessionId, method, qrPayload, otpCode, nowSec, hasValidAdminSession(exchange));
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
            String viewer = requireViewer(exchange, studentId);
            if (viewer == null) return;

            AttendancePrecheckResult v = validateAttendancePreconditions(
                    studentId, sessionId, method, qrPayload, otpCode, nowSec, hasValidAdminSession(exchange));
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
            // QR and the 6-digit code prove the student is in the room; the card session from the card login says who
            // it is, so they need no card at hand. Tapping the card (and the lecturer's reader) is signed by the card.
            String unsigned = sigHex == null ? "" : sigHex.trim();
            boolean sessionOnly = unsigned.isEmpty() && !viewer.isEmpty()
                    && ("QR_SCAN".equals(normMethod) || "OTP_CODE".equals(normMethod));
            boolean rsaVerified = sessionOnly
                    || verifyAttendanceSignatureOnServer(studentId, 0x31, 0x01, canonicalPayload, sigHex);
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
                String viewer = requireViewer(exchange, "");
                if (viewer == null) return;
                sendJson(exchange, 200, DatabaseManager.getBooksJson(viewer.isEmpty() ? null : viewer));
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                String body = readBody(exchange);
                int bookCode = extractJsonInt(body, "bookCode", 0x0102);
                String studentId = extractJsonString(body, "studentId");
                String bookTitle = extractJsonString(body, "bookTitle");
                String author = extractJsonString(body, "author");
                boolean borrowed = extractJsonBoolean(body, "borrowed", false);
                long ts = extractJsonLong(body, "timestampSeconds", System.currentTimeMillis() / 1000L);
                String sigHex = extractJsonString(body, "rsaSignatureHex");

                String targetSid = studentId.isEmpty() ? readerStudentId() : studentId;
                String viewer = requireViewer(exchange, targetSid);
                if (viewer == null) return;
                if (targetSid.isEmpty()) targetSid = viewer;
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
                // A borrow receipt is signed as 31 02, a return as 32 01: a borrow signature cannot mark the book returned
                if (!verifyAttendanceSignatureOnServer(targetSid, borrowed ? 0x31 : 0x32, borrowed ? 0x02 : 0x01,
                        bookPayload, sigHex)) {
                    sendJson(exchange, 403, "{\"saved\":false,\"verifiedByServer\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được thẻ cho giao dịch thư viện.\"}");
                    return;
                }

                // A receipt is accepted only while fresh and only if it is newer than the last one stored for the
                // book, so an old return receipt cannot be sent again to clear a later loan
                String staleReason = bookReceiptRejection(ts, System.currentTimeMillis() / 1000L,
                        DatabaseManager.getBookLoanTimestamp(bookCode));
                if (staleReason != null) {
                    sendJson(exchange, 409, "{\"saved\":false,\"errorCode\":\"" + staleReason
                            + "\",\"message\":\"Biên nhận thư viện đã cũ hoặc đã dùng rồi.\"}");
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
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String activeId = readerStudentId();
            boolean locked = DatabaseManager.isCardLocked(activeId)
                    || (isVirtualCardOnReader() && virtualCard.adminLocked);
            String json = "{"
                    + "\"reader\":\"" + escapeJson(readerName()) + "\","
                    + "\"activeStudentId\":\"" + escapeJson(activeId) + "\","
                    + "\"activeStudentInfo\":\"" + escapeJson(readerStudentInfo()) + "\","
                    + "\"cardPresent\":" + isCardOnReader() + ","
                    + "\"cardLocked\":" + locked + ","
                    + "\"libraryEventId\":" + libraryEventId + ","
                    + "\"tapEventId\":" + tapEventId + ","
                    + "\"cardSlot\":\"" + currentCardSlot() + "\","
                    + "\"books\":" + DatabaseManager.getAllBooksJson()
                    + "}";
            sendJson(exchange, 200, json);
        });

        server.createContext("/api/reader/card", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(Locale.ROOT);
            String puk = "";
            if ("UNBLOCK".equals(action)) {
                // Like the card administration: the admin confirms with their own password and the server
                // sends the card's own PUK, so a PUK is never typed here.
                Map.Entry<Integer, String> denied = readerUnblockError(staff, extractJsonString(body, "adminPassword"));
                if (denied != null) {
                    sendJson(exchange, denied.getKey(), readerCardJson(false, denied.getValue(), 0, null, "", null, false));
                    return;
                }
                puk = issuerPukOf(readerStudentId());
            }
            sendJson(exchange, 200, operateReaderCard(action,
                    extractJsonString(body, "pin"), extractJsonString(body, "newPin"), puk,
                    new String[]{extractJsonString(body, "studentId").trim(), extractJsonString(body, "fullName").trim(),
                            extractJsonString(body, "dob").trim(), extractJsonString(body, "className").trim(),
                            extractJsonString(body, "department").trim()},
                    staff.username, staff.role));
        });

        server.createContext("/api/library/kiosk-transact", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(java.util.Locale.US);
            int bookCode = extractJsonInt(body, "bookCode", 0);
            if (!"BORROW".equals(action) && !"RETURN".equals(action)) {
                sendJson(exchange, 400, "{\"success\":false,\"message\":\"Hành động không hợp lệ (chỉ hỗ trợ BORROW hoặc RETURN).\"}");
                return;
            }
            // Both borrowing and returning at the counter need only the card on the reader, no PIN
            String pinInput = "";
            boolean isBorrow = "BORROW".equals(action);

            String activeStudentId = readerStudentId();
            if (activeStudentId.isEmpty()) {
                sendJson(exchange, 200, "{\"success\":false,\"message\":\"" + (isCardOnReader()
                        ? "Thẻ trên đầu đọc chưa được cấp cho sinh viên nào." : "Chưa có thẻ trên đầu đọc.") + "\"}");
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

            if (isBorrow) {
                long holding = DatabaseManager.libraryRequestHolding(bookCode, System.currentTimeMillis() / 1000L);
                if (holding != 0) {
                    sendJson(exchange, 200, "{\"success\":false,\"errorCode\":\"BOOK_HELD\",\"message\":\"Cuốn này đang được giữ cho yêu cầu mượn"
                            + (holding > 0 ? " #" + holding : "") + ". Hãy duyệt yêu cầu đó ở mục Yêu cầu mượn.\"}");
                    return;
                }
            }

            List<String> apduTrace = new ArrayList<>();
            ChipBookTx chip = runChipBookTx(isBorrow, bookCode, pinInput, activeStudentId, apduTrace);
            if (chip.error != null) {
                sendJson(exchange, 200, buildKioskErrorJson(action, book, activeStudentId, chip.swHex, chip.error, apduTrace));
                return;
            }
            long ts = chip.ts;
            byte[] payload = chip.payload;
            byte[] sigBytes = chip.sig;
            int chipBorrowedCount = chip.chipBorrowedCount;
            String chipCodesJson = chip.chipCodesJson;

            String sigHex = bytesToHex(sigBytes);
            // 4. Verify RSA-1024 signature on server
            boolean rsaVerified = verifyAttendanceSignatureOnServer(activeStudentId,
                    isBorrow ? 0x31 : 0x32, isBorrow ? 0x02 : 0x01, payload, sigHex);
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
            if (chipBorrowedCount < 0) {
                List<Integer> held = DatabaseManager.getBorrowedBookCodes(activeStudentId);
                chipBorrowedCount = held.size();
                chipCodesJson = bookCodesHexJson(held);
            }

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
                    + "\"reader\":\"" + escapeJson(readerName()) + "\","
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

        // 7a2. Library titles and borrow requests: the phone asks, the counter lends after a card tap
        server.createContext("/api/library/catalog", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String viewer = requireViewer(exchange, "");
            if (viewer == null) return;
            String json = DatabaseManager.getLibraryCatalogJson(viewer, System.currentTimeMillis() / 1000L);
            if (json == null) {
                sendJson(exchange, 500, "{\"errorCode\":\"DB_ERROR\",\"message\":\"Không đọc được danh mục sách.\"}");
                return;
            }
            sendJson(exchange, 200, json);
        });

        server.createContext("/api/library/requests", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            long now = System.currentTimeMillis() / 1000L;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String viewer = requireViewer(exchange, "");
                if (viewer == null) return;
                String json = DatabaseManager.getLibraryRequestsJson(viewer.isEmpty() ? null : viewer, now);
                if (json == null) {
                    sendJson(exchange, 500, "{\"errorCode\":\"DB_ERROR\",\"message\":\"Không đọc được yêu cầu mượn.\"}");
                    return;
                }
                sendJson(exchange, 200, json);
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String viewer = requireViewer(exchange, "");
            if (viewer == null) return;
            if (viewer.isEmpty()) {
                sendJson(exchange, 403, "{\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Sinh viên gửi yêu cầu mượn từ ứng dụng.\"}");
                return;
            }
            String cardStatus = DatabaseManager.getCardStatus(viewer);
            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
                sendJson(exchange, 403, "{\"errorCode\":\"CARD_" + cardStatus
                        + "\",\"message\":\"Thẻ sinh viên đã bị thu hồi hoặc hết hạn, không thể mượn sách.\"}");
                return;
            }
            String reqBody = readBody(exchange);
            boolean giveBack = "RETURN".equalsIgnoreCase(extractJsonString(reqBody, "kind").trim());
            DatabaseManager.LibraryResult r = giveBack
                    ? DatabaseManager.createLibraryReturnRequest(viewer, extractJsonIntArray(reqBody, "bookCodes"), now, libraryHoldUntil(now))
                    : DatabaseManager.createLibraryRequest(viewer, extractJsonIntArray(reqBody, "bookCodes"), now, libraryHoldUntil(now));
            if (!r.ok()) {
                sendJson(exchange, r.httpStatus, "{\"errorCode\":\"" + r.errorCode + "\",\"message\":\"" + escapeJson(r.message) + "\"}");
                return;
            }
            libraryEventId = System.currentTimeMillis();
            sendJson(exchange, 200, "{\"requestId\":" + r.requestId + ",\"kind\":\"" + (giveBack ? "RETURN" : "BORROW")
                    + "\",\"status\":\"PENDING\",\"expiresAt\":"
                    + libraryHoldUntil(now) + ",\"message\":\"" + escapeJson(r.message) + "\"}");
        });

        server.createContext("/api/library/requests/cancel", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String viewer = requireViewer(exchange, "");
            if (viewer == null) return;
            if (viewer.isEmpty()) {
                sendJson(exchange, 403, "{\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Quầy dùng nút Từ chối để đóng yêu cầu.\"}");
                return;
            }
            long id = extractJsonLong(readBody(exchange), "requestId", 0L);
            sendLibraryClose(exchange, DatabaseManager.closeLibraryRequest(id, viewer, "CANCELLED", viewer,
                    "Sinh viên huỷ yêu cầu.", System.currentTimeMillis() / 1000L), "CANCELLED");
        });

        server.createContext("/api/library/requests/reject", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String reason = extractJsonString(body, "reason").trim();
            if (reason.length() > 200) reason = reason.substring(0, 200);
            sendLibraryClose(exchange, DatabaseManager.closeLibraryRequest(extractJsonLong(body, "requestId", 0L), null,
                    "REJECTED", staff.username, reason.isEmpty() ? "Quầy từ chối yêu cầu." : reason,
                    System.currentTimeMillis() / 1000L), "REJECTED");
        });

        server.createContext("/api/library/requests/approve", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            long requestId = extractJsonLong(readBody(exchange), "requestId", 0L);
            String result = approveLibraryRequest(requestId, staff.username, exchange);
            if (result != null) sendJson(exchange, 200, result);
        });

        server.createContext("/api/library/copies", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            int code = DatabaseManager.addLibraryCopy(extractJsonInt(readBody(exchange), "bookCode", 0));
            if (code == 0) {
                sendJson(exchange, 404, "{\"errorCode\":\"BOOK_NOT_FOUND\",\"message\":\"Không tìm thấy sách để thêm bản.\"}");
                return;
            }
            libraryEventId = System.currentTimeMillis();
            sendJson(exchange, 200, "{\"bookCode\":" + code + ",\"message\":\"Đã thêm bản mã 0x" + String.format("%04X", code) + ".\"}");
        });

        // 7b. Wallet history. The balance is `cards.wallet_balance`: the server holds the money, the chip signs payments.
        server.createContext("/api/wallet", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String query = exchange.getRequestURI().getQuery();
                String studentIdFilter = null;
                if (query != null && query.startsWith("studentId=")) {
                    studentIdFilter = query.substring("studentId=".length());
                }
                String viewer = requireViewer(exchange, studentIdFilter != null ? studentIdFilter : "");
                if (viewer == null) return;
                if (!viewer.isEmpty()) studentIdFilter = viewer;
                sendJson(exchange, 200, DatabaseManager.getWalletTransactionsJsonByStudent(studentIdFilter));
            } else if ("POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                // The chip no longer keeps a balance, so a receipt from the phone cannot move money any more
                sendJson(exchange, 410, "{\"saved\":false,\"errorCode\":\"WALLET_RECEIPTS_REMOVED\","
                        + "\"message\":\"Số dư ví do máy chủ giữ. Hãy thanh toán qua /api/wallet/pay.\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 7b. Online top-up: orders of the student, the signed gateway notice and the sandbox bank pages.
        server.createContext("/api/wallet/topup-orders", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            String path = exchange.getRequestURI().getPath();
            boolean claim = "/api/wallet/topup-orders/claim".equals(path);
            if (!claim && !"/api/wallet/topup-orders".equals(path)) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            String sid = requireViewer(exchange, "");
            if (sid == null) return;
            if (sid.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên mới nạp tiền online.\"}");
                return;
            }
            String method = exchange.getRequestMethod();
            if (claim) {
                sendJson(exchange, 410, "{\"ok\":false,\"errorCode\":\"CLAIM_REMOVED\","
                        + "\"message\":\"Tiền nạp online tự vào ví ngay khi thanh toán, không cần chạm thẻ.\"}");
                return;
            }
            if ("GET".equalsIgnoreCase(method)) {
                // A paid order that could not go in before (wallet limit) is tried again
                DatabaseManager.applyPaidTopUpOrders(sid, System.currentTimeMillis() / 1000L);
                StringBuilder sb = new StringBuilder("{\"orders\":[");
                List<DatabaseManager.TopUpOrder> orders = DatabaseManager.listTopUpOrders(sid, null, 20,
                        System.currentTimeMillis() / 1000L);
                for (int i = 0; i < orders.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(topUpOrderJson(orders.get(i)));
                }
                sendJson(exchange, 200, sb.append("],").append(topUpPendingFields(sid))
                        .append(",\"sandbox\":").append(isSandboxGatewayEnabled()).append('}').toString());
                return;
            }
            if (!"POST".equalsIgnoreCase(method)) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBodyLimited(exchange, 1024);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            DatabaseManager.TopUpOrderResult r = DatabaseManager.createTopUpOrder(sid,
                    extractJsonInt(body, "amount", 0), System.currentTimeMillis() / 1000L);
            if (!r.ok) {
                sendJson(exchange, r.httpStatus, "{\"ok\":false,\"errorCode\":\"" + escapeJson(r.errorCode)
                        + "\",\"message\":\"" + escapeJson(r.message) + "\"}");
                return;
            }
            sendJson(exchange, 200, "{\"ok\":true,\"order\":" + topUpOrderJson(r.order) + "}");
        });

        server.createContext("/api/payment-gateway/webhook", exchange -> {
            if (!"/api/payment-gateway/webhook".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBodyLimited(exchange, 4096);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            Map.Entry<Integer, String> r = handleGatewayWebhook(
                    exchange.getRequestHeaders().getFirst("X-Gateway-Timestamp"),
                    exchange.getRequestHeaders().getFirst("X-Gateway-Signature"),
                    body, System.currentTimeMillis() / 1000L);
            sendJson(exchange, r.getKey(), r.getValue());
        });

        server.createContext("/sandbox-bank/pay", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if (!isSandboxGatewayEnabled()
                    || (!"/sandbox-bank/pay".equals(path) && !"/sandbox-bank/pay/confirm".equals(path))) {
                sendSandboxHtml(exchange, 404, sandboxBankPage(null, "Cổng thử nghiệm không bật."));
                return;
            }
            if ("/sandbox-bank/pay".equals(path)) {
                if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                    sendSandboxHtml(exchange, 405, sandboxBankPage(null, ""));
                    return;
                }
                DatabaseManager.TopUpOrder order = DatabaseManager.getTopUpOrder(
                        getQueryParam(exchange.getRequestURI().getQuery(), "order"));
                sendSandboxHtml(exchange, order == null ? 404 : 200, sandboxBankPage(order, ""));
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendSandboxHtml(exchange, 405, sandboxBankPage(null, ""));
                return;
            }
            String body = readBodyLimited(exchange, 256);
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("order=(" + DatabaseManager.TOPUP_ORDER_ID_PATTERN + ")").matcher(body == null ? "" : body.trim());
            if (!m.matches()) {
                sendSandboxHtml(exchange, 400, sandboxBankPage(null, "Yêu cầu không hợp lệ."));
                return;
            }
            Map.Entry<Integer, String> r = sandboxPayOrder(m.group(1), System.currentTimeMillis() / 1000L);
            String code = extractJsonString(r.getValue(), "errorCode");
            String notice = r.getKey() == 200 ? "Đã thanh toán. Tiền đã vào ví, hãy quay lại ứng dụng."
                    : "ORDER_EXPIRED".equals(code) ? "Lệnh nạp đã hết hạn, hãy tạo lệnh mới."
                    : "ALREADY_PAID".equals(code) ? "Lệnh nạp này đã được thanh toán."
                    : "Không thanh toán được lệnh nạp này.";
            sendSandboxHtml(exchange, r.getKey(), sandboxBankPage(DatabaseManager.getTopUpOrder(m.group(1)), notice));
        });

        // 8. Endpoint for full SQLite Database Summary (`cards`, `attendance_logs`, `book_loans`, `card_audit_logs`)
        server.createContext("/api/db-summary", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            String dbJson = DatabaseManager.getDatabaseSummaryJson(true);
            String augmentedJson = "{\"cardPresent\":" + isCardOnReader()
                    + ",\"physicalReader\":" + cardReader.isAttached()
                    + ",\"activeStudentId\":\"" + escapeJson(readerStudentId())
                    + "\",\"activeStudentInfo\":\"" + escapeJson(readerStudentInfo()) + "\","
                    + dbJson.substring(1);
            sendJson(exchange, 200, augmentedJson);
        });

        // 8b. SQLite Explorer: list all tables with row/column counts & DDL (admin only)
        server.createContext("/api/db/tables", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireDev(exchange);
            if (staff == null) return;
            sendJson(exchange, 200, DatabaseManager.getExplorerTablesJson());
        });

        // 8c. SQLite Explorer: inspect schema & paginated rows of a specific table (admin only)
        server.createContext("/api/db/table", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireDev(exchange);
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

        // 8d. SQLite Explorer: execute strictly read-only SQL query (admin only)
        server.createContext("/api/db/query", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireDev(exchange);
            if (staff == null) return;
            String body = readBody(exchange);
            String sql = extractJsonString(body, "sql");
            int maxRows = extractJsonInt(body, "maxRows", 100);
            String json = DatabaseManager.executeReadOnlySqlJson(sql, maxRows);
            int status = json.startsWith("{\"ok\":true") ? 200 : 400;
            sendJson(exchange, status, json);
        });

        // 8e. SQLite Explorer: download a consistent WAL-consolidated smartcard.db snapshot (admin only)
        server.createContext("/api/db/download", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            AdminSession staff = requireDev(exchange);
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

                String throttleKey = adminLoginThrottleKey(exchange, username);
                long retryAfterMs = adminLoginRetryAfterMs(throttleKey, System.currentTimeMillis());
                if (retryAfterMs > 0) {
                    long retrySec = (retryAfterMs + 999) / 1000;
                    exchange.getResponseHeaders().set("Retry-After", String.valueOf(retrySec));
                    sendJson(exchange, 429, "{\"status\":\"error\",\"errorCode\":\"TOO_MANY_ATTEMPTS\",\"retryAfterSec\":" + retrySec
                            + ",\"message\":\"Sai mật khẩu quá nhiều lần. Thử lại sau " + retrySec + " giây.\"}");
                    return;
                }
                DatabaseManager.AdminUser admin = DatabaseManager.authenticateAdmin(username.trim(), password);
                if (admin != null) {
                    clearAdminLoginFailures(throttleKey);
                    String token = java.util.UUID.randomUUID().toString();
                    long expiresAt = System.currentTimeMillis() + ADMIN_SESSION_TTL_MS;
                    AdminSession session = new AdminSession(token, admin.username, admin.fullName, admin.role, expiresAt);
                    session.mustChangePassword = admin.mustChangePassword;
                    activeAdminSessions.put(token, session);
                    String resp = String.format(
                            "{\"status\":\"success\",\"message\":\"Đăng nhập quản trị viên thành công\","
                                    + "\"token\":\"%s\",\"expiresAt\":%d,\"mustChangePassword\":%b,\"admin\":{\"id\":%d,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"lastLogin\":\"%s\"}}",
                            token, expiresAt, admin.mustChangePassword, admin.id, escapeJson(admin.username), escapeJson(admin.fullName), escapeJson(admin.role), escapeJson(admin.lastLogin)
                    );
                    sendJson(exchange, 200, resp);
                } else {
                    recordAdminLoginFailure(throttleKey, System.currentTimeMillis());
                    sendJson(exchange, 401, "{\"status\":\"error\",\"message\":\"Tên đăng nhập hoặc mật khẩu quản trị viên không chính xác\"}");
                }
            } catch (Exception e) {
                System.err.println("[ADMIN AUTH] Login error: " + e.getMessage());
                sendJson(exchange, 500, "{\"status\":\"error\",\"message\":\"Máy chủ không đăng nhập được. Vui lòng thử lại.\"}");
            }
        });

        // 10b. Endpoint: Admin Logout (invalidate Bearer token)
        // Ends the student session the phone holds, so a token kept after logout stops working at once
        server.createContext("/api/auth/student-logout", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String token = extractBearerToken(exchange);
            if (token != null) studentSessions.remove(token);
            sendJson(exchange, 200, "{\"loggedOut\":true}");
        });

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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.DEV_ROLE);
            if (staff == null) return;
            String resp = String.format(
                    "{\"authenticated\":true,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"expiresAt\":%d,\"mustChangePassword\":%b}",
                    escapeJson(staff.username), escapeJson(staff.fullName), escapeJson(staff.role), staff.expiresAtMs,
                    staff.mustChangePassword
            );
            sendJson(exchange, 200, resp);
        });

        // 11b. Endpoint: Change authenticated staff member's own password
        server.createContext("/api/admin/change-password", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.DEV_ROLE);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String oldPassword = extractJsonString(body, "oldPassword");
            String newPassword = extractJsonString(body, "newPassword");
            String resultJson = DatabaseManager.changeAdminPassword(staff.username, oldPassword, newPassword);
            boolean changed = resultJson.contains("\"changed\":true");
            if (changed) staff.mustChangePassword = false;
            int status = changed ? 200 : 400;
            sendJson(exchange, status, resultJson);
        });

        // 12. Endpoint: Unified Card & Admin Audit Logs
        server.createContext("/api/audit-logs", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/audit-logs".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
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
            if (studentId.isEmpty()) {
                studentId = readerStudentId();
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
            boolean sigValid = verifyCardSignature(ch.studentId, ch.challengeBytes, sigBytes);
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
                            + "\"publicKeyModulusHex\":\"%s\",\"studentToken\":\"%s\","
                            + "\"message\":\"Xác thực thẻ thành công!\"}",
                    escapeJson(ch.studentId), escapeJson(modHex), newStudentSession(ch.studentId)));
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
            if (studentId.isEmpty()) {
                studentId = readerStudentId();
            }
            String plaintext = extractJsonString(body, "plaintext");
            if (studentId.isEmpty()) {
                sendJson(exchange, 400, "{\"ok\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            boolean isAdmin = hasValidAdminSession(exchange);
            boolean isActiveCard = studentId.equalsIgnoreCase(readerStudentId());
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
                if (pubKey == null && isActiveCard && isVirtualCardOnReader() && virtualCard.rsaKeyPair != null) {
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
    }

    private static boolean isVirtualCardOnReader() {
        return virtualCardInserted && !cardReader.isAttached();
    }

    private static boolean isCardOnReader() {
        return cardReader.isAttached() || virtualCardInserted;
    }

    private static String readerName() {
        return cardReader.isAttached() ? cardReader.name()
                : virtualCardInserted ? "Thẻ mô phỏng trên máy chủ" : "Chưa có thẻ";
    }

    /** Student who owns the card on the reader, or empty when there is no card or its key is not registered. */
    private static String readerStudentId() {
        if (isVirtualCardOnReader()) return virtualCard.activeCardId != null ? virtualCard.activeCardId.trim() : "";
        return readerStudentInfo().split("\\|", -1)[0];
    }

    /** "studentId|fullName|dob|className|department" of that student. The DB knows it for a PC/SC card. */
    private static String readerStudentInfo() {
        if (isVirtualCardOnReader()) return virtualCard.activeInfoUtf8;
        return cardReader.isAttached() ? DatabaseManager.findCardInfoByPublicKey(cardReader.campusModulusHex()) : "";
    }

    /**
     * Puts the virtual card of a student on the reader. With a PC/SC card there, the virtual card stays out:
     * the request succeeds only when that card is the right one for it.
     */
    private static synchronized Map.Entry<Integer, String> mountCard(String studentId, String infoPlain, String pin,
                                                                     boolean prepareNewCard, boolean freshBlankCard) {
        boolean issuing = prepareNewCard || freshBlankCard;
        if (prepareNewCard && DatabaseManager.cardExists(studentId)) {
            return mountError(409, "CARD_ALREADY_EXISTS", "Mã sinh viên " + studentId + " đã tồn tại trong hệ thống.");
        }
        if (!prepareNewCard && freshBlankCard && !DatabaseManager.cardExists(studentId)) {
            return mountError(404, "CARD_NOT_FOUND", "Không tìm thấy hồ sơ sinh viên " + studentId + ".");
        }
        if (cardReader.isAttached()) {
            String owner = readerStudentId();
            boolean rightCard = owner.isEmpty() ? issuing : !prepareNewCard && owner.equalsIgnoreCase(studentId.trim());
            if (!rightCard) {
                return mountError(409, "CARD_MISMATCH", owner.isEmpty()
                        ? "Thẻ trên đầu đọc chưa được cấp cho sinh viên nào. Hãy đặt thẻ của " + studentId + "."
                        : "Thẻ trên đầu đọc là của " + owner + ". Hãy đặt "
                                + (issuing ? "thẻ trắng." : "thẻ của " + studentId + "."));
            }
        } else if (issuing) {
            virtualCard.loadBlankForIssuance(studentId, infoPlain, pin.isEmpty() ? "123456" : pin, !prepareNewCard);
            virtualCardInserted = true;
            virtualCardSlot = SLOT_COUNTER;
        } else {
            virtualCard.ephemeralIssuance = false;
            virtualCard.loadSnapshot(studentId, infoPlain, pin);
            virtualCard.applyLockState(DatabaseManager.isCardLocked(studentId)
                    || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(studentId)));
            syncActiveCardInfoToDatabase();
            virtualCardInserted = true;
            virtualCardSlot = SLOT_COUNTER;
        }
        tapEventId = System.currentTimeMillis();
        return Map.entry(200, String.format("{\"activated\":true,%s\"studentId\":\"%s\",\"tapEventId\":%d}",
                issuing ? "\"ephemeral\":true," : "", escapeJson(studentId), tapEventId));
    }

    private static Map.Entry<Integer, String> mountError(int httpStatus, String code, String message) {
        return Map.entry(httpStatus, "{\"activated\":false,\"errorCode\":\"" + code
                + "\",\"message\":\"" + escapeJson(message) + "\"}");
    }

    /** The technical tools (APDU monitor, chip memory, JCIDE scripts, SQLite browser) need the developer account on this PC. */
    private static AdminSession requireDev(HttpExchange exchange) throws IOException {
        InetSocketAddress remote = exchange.getRemoteAddress();
        if (!isSimulatorClient(remote == null ? null : remote.getAddress())) {
            sendJson(exchange, 403, "{\"errorCode\":\"DEV_TOOLS_LOCAL_ONLY\",\"message\":\"Công cụ kỹ thuật chỉ mở được trên máy chạy BridgeServer.\"}");
            return null;
        }
        return requireStaff(exchange, DatabaseManager.DEV_ROLE);
    }

    /** The virtual card wallet is a test tool on the PC that runs the bridge, so it answers only to that PC. */
    static boolean isSimulatorClient(InetAddress address) {
        return address != null && address.isLoopbackAddress();
    }

    private static boolean simulatorClientAllowed(HttpExchange exchange) throws IOException {
        InetSocketAddress remote = exchange.getRemoteAddress();
        if (isSimulatorClient(remote == null ? null : remote.getAddress())) return true;
        sendJson(exchange, 403, "{\"errorCode\":\"SIMULATOR_LOCAL_ONLY\",\"message\":\"Ví thẻ ảo chỉ mở được trên máy chạy BridgeServer (http://localhost:"
                + PORT + "/simulator).\"}");
        return false;
    }

    /** Cards in the wallet, the one now tapped on the phone, and whether a PC/SC card takes its place. */
    private static synchronized String simulatorStateJson() {
        String current = isVirtualCardOnReader() && virtualCard.activeCardId != null ? virtualCard.activeCardId.trim() : "";
        return "{\"physicalReader\":" + cardReader.isAttached() + ",\"currentStudentId\":\"" + escapeJson(current)
                + "\",\"slot\":\"" + (current.isEmpty() ? "" : virtualCardSlot) + "\",\"waits\":" + cardWaitsJson()
                + ",\"posOrder\":" + pendingPosOrderJson()
                + ",\"cards\":" + DatabaseManager.getWalletCardsJson() + "}";
    }

    /** PHYSICAL for a PC/SC card (it answers both sides), else where the virtual card was tapped, or "" for none. */
    static String currentCardSlot() {
        if (cardReader.isAttached()) return "PHYSICAL";
        return virtualCardInserted ? virtualCardSlot : "";
    }

    private static String normalizeSlot(String slot) {
        String s = slot == null ? "" : slot.trim().toUpperCase(Locale.ROOT);
        return SLOT_PHONE.equals(s) || SLOT_COUNTER.equals(s) || SLOT_POS.equals(s) ? s : null;
    }

    private static String cardWaitsJson() {
        long now = System.currentTimeMillis();
        cardWaits.entrySet().removeIf(e -> now - Long.parseLong(e.getValue()[1]) > CARD_WAIT_TTL_MS);
        StringBuilder sb = new StringBuilder("{");
        for (String slot : new String[]{SLOT_PHONE, SLOT_COUNTER, SLOT_POS}) {
            String[] w = cardWaits.get(slot);
            if (w == null) continue;
            if (sb.length() > 1) sb.append(',');
            sb.append('"').append(slot).append("\":{\"purpose\":\"").append(escapeJson(w[0]))
                    .append("\",\"since\":").append(w[1]).append('}');
        }
        return sb.append('}').toString();
    }

    /**
     * The app or the counter starts waiting for a card, stops, or is done with it. Starting takes away a virtual
     * card left on that side by the last action, so only a new tap goes on; done takes the card off that side.
     */
    static synchronized Map.Entry<Integer, String> cardWait(String slotText, String actionText, String purposeText) {
        String slot = normalizeSlot(slotText);
        if (slot == null) return Map.entry(400, "{\"errorCode\":\"BAD_SLOT\",\"message\":\"Chỉ có khe PHONE, COUNTER hoặc POS.\"}");
        String action = actionText == null ? "" : actionText.trim().toUpperCase(Locale.ROOT);
        if ("START".equals(action)) {
            takeVirtualCardFrom(slot);
            cardWaits.put(slot, new String[]{cleanWaitPurpose(purposeText), String.valueOf(System.currentTimeMillis())});
        } else if ("REFRESH".equals(action)) {
            // Keeps a wait alive without taking a card off; a card already on that side needs no wait
            if (isVirtualCardOnReader() && slot.equals(virtualCardSlot)) cardWaits.remove(slot);
            else cardWaits.put(slot, new String[]{cleanWaitPurpose(purposeText), String.valueOf(System.currentTimeMillis())});
        } else if ("CANCEL".equals(action)) {
            cardWaits.remove(slot);
        } else if ("DONE".equals(action)) {
            cardWaits.remove(slot);
            takeVirtualCardFrom(slot);
        } else {
            return Map.entry(400, "{\"errorCode\":\"BAD_ACTION\",\"message\":\"Hành động phải là START, CANCEL hoặc DONE.\"}");
        }
        return Map.entry(200, "{\"slot\":\"" + slot + "\",\"waiting\":" + cardWaits.containsKey(slot)
                + ",\"cardSlot\":\"" + currentCardSlot() + "\",\"tapEventId\":" + tapEventId + "}");
    }

    /** The purpose is shown on the wallet page, so it stays short plain text. */
    private static String cleanWaitPurpose(String purposeText) {
        String purpose = (purposeText == null ? "" : purposeText).replaceAll("[\\p{Cntrl}<>\"'&\\\\]", "").trim();
        return purpose.length() > 80 ? purpose.substring(0, 80) : purpose;
    }

    private static void takeVirtualCardFrom(String slot) {
        if (isVirtualCardOnReader() && slot.equals(virtualCardSlot)) simulatorRemove();
    }

    /** Taps one card of the wallet on the phone; the card tapped before it is taken away. */
    private static synchronized Map.Entry<Integer, String> simulatorTap(String studentId, String slotText) {
        String slot = slotText == null || slotText.trim().isEmpty() ? SLOT_PHONE : normalizeSlot(slotText);
        if (slot == null) return mountError(400, "BAD_SLOT", "Chỉ chạm được vào điện thoại, đầu đọc quầy thư viện hoặc máy POS.");
        String sid = studentId == null ? "" : studentId.trim();
        if (sid.isEmpty()) return mountError(400, "STUDENT_ID_REQUIRED", "Hãy chọn một thẻ trong ví.");
        if (cardReader.isAttached()) {
            return mountError(409, "PHYSICAL_CARD", "Đầu đọc PC/SC đang có thẻ thật. Rút thẻ thật ra rồi mới chạm thẻ ảo.");
        }
        String info = DatabaseManager.findCardInfoByStudentId(sid);
        if (info.isEmpty()) return mountError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ của sinh viên " + sid + ".");
        Map.Entry<Integer, String> mounted = mountCard(info.split("\\|", -1)[0], info, "", false, false);
        if (mounted.getKey() != 200) return mounted;
        virtualCardSlot = slot;
        cardWaits.remove(slot);
        return Map.entry(200, simulatorStateJson());
    }

    /** Takes the virtual card off the phone. A PIN verified on it does not stay verified for the next tap. */
    private static synchronized String simulatorRemove() {
        if (isVirtualCardOnReader()) {
            virtualCard.processApdu(hexToBytes(SELECT_CAMPUS_HEX));
            virtualCardInserted = false;
        }
        walletSelectedOnTap = -1L;
        virtualCardSlot = "";
        return simulatorStateJson();
    }

    /**
     * The charge the counter set on the POS. The student types the wallet PIN on the POS itself (the POS zone of the
     * virtual card page), not on the counter's screen: the counter only sets the amount and sees the outcome.
     */
    static final class PosOrder {
        final long id;
        final String merchantCode;
        final int amount;
        final String note;
        final String requestId;
        final String studentId;
        final String staffUsername;
        final String staffRole;
        final long expiresAtMs;
        String status = "PENDING";
        String message = "";
        String resultJson = "";

        PosOrder(long id, String merchantCode, int amount, String note, String requestId, String studentId,
                 String staffUsername, String staffRole, long expiresAtMs) {
            this.id = id;
            this.merchantCode = merchantCode;
            this.amount = amount;
            this.note = note;
            this.requestId = requestId;
            this.studentId = studentId;
            this.staffUsername = staffUsername;
            this.staffRole = staffRole;
            this.expiresAtMs = expiresAtMs;
        }
    }

    static final long POS_ORDER_TTL_MS = 120_000L;
    private static PosOrder posOrder;
    private static long posOrderSeq;

    /**
     * Puts a charge on the POS and waits for a card. With a payment request the request's own terms are used and only
     * that student's card can pay it. A card already lying on the POS stays for the new charge when it may pay it.
     */
    static synchronized Map.Entry<Integer, String> startPosOrder(String merchantCode, int amount, String note, String requestId,
                                                               String staffUsername, String staffRole) {
        String rid = requestId == null ? "" : requestId.trim();
        String sid = "";
        long expiresAtMs = System.currentTimeMillis() + POS_ORDER_TTL_MS;
        if (!rid.isEmpty()) {
            DatabaseManager.PaymentRequest request = DatabaseManager.getPaymentRequest(rid, System.currentTimeMillis() / 1000L);
            Map.Entry<Integer, String> closed = closedRequestError(request, null);
            if (closed != null) return closed;
            merchantCode = request.merchantCode;
            amount = request.amount;
            note = request.note;
            sid = request.studentId;
            // A payment request stays on the POS as long as it can be paid
            expiresAtMs = request.expiresAt * 1000L;
        }
        Map.Entry<Integer, String> terms = paymentTermsError(merchantName(merchantCode), amount);
        if (terms != null) return terms;
        String cleanNote = note == null ? "" : note.trim();
        if (cleanNote.length() > 120) cleanNote = cleanNote.substring(0, 120);
        if (posOrder != null && "PENDING".equals(posOrder.status)) {
            posOrder.status = "CANCELLED";
            posOrder.message = "Quầy đã đặt khoản thu khác lên máy POS.";
        }
        posOrder = new PosOrder(++posOrderSeq, merchantCode.trim(), amount, cleanNote, rid, sid, staffUsername, staffRole,
                expiresAtMs);
        boolean cardFits = isVirtualCardOnReader() && SLOT_POS.equals(virtualCardSlot)
                && (sid.isEmpty() || sid.equalsIgnoreCase(readerStudentId()));
        if (cardFits) cardWaits.remove(SLOT_POS);
        else cardWait(SLOT_POS, "START", "Thanh toán " + DatabaseManager.formatVnd(amount));
        return Map.entry(200, "{\"ok\":true,\"order\":" + posOrderJson(posOrder) + "}");
    }

    /**
     * The charge on the POS, after closing it once its time is up or once its payment request was paid another way
     * (by QR on the phone); null when none was set.
     */
    static synchronized PosOrder currentPosOrder() {
        PosOrder o = posOrder;
        if (o == null || !"PENDING".equals(o.status)) return o;
        if (!o.requestId.isEmpty()) {
            DatabaseManager.PaymentRequest request =
                    DatabaseManager.getPaymentRequest(o.requestId, System.currentTimeMillis() / 1000L);
            if (request == null || !"PENDING".equals(request.status)) {
                o.status = "CLOSED";
                o.message = request != null && "PAID".equals(request.status)
                        ? "Đơn đã được trả bằng QR." : "Đơn thanh toán đã hết hạn.";
                cardWaits.remove(SLOT_POS);
                return o;
            }
        }
        if (System.currentTimeMillis() > o.expiresAtMs) {
            o.status = "EXPIRED";
            o.message = "Hết thời gian chờ thẻ và PIN Ví trên máy POS.";
            cardWaits.remove(SLOT_POS);
        }
        return o;
    }

    /** The counter takes the charge off the POS; a card lying there is handed back. */
    static synchronized Map.Entry<Integer, String> cancelPosOrder() {
        PosOrder o = currentPosOrder();
        if (o != null && "PENDING".equals(o.status)) {
            o.status = "CANCELLED";
            o.message = "Quầy đã huỷ khoản thu.";
            cardWait(SLOT_POS, "DONE", "");
        }
        return Map.entry(200, "{\"ok\":true,\"order\":" + (o == null ? "null" : posOrderJson(o)) + "}");
    }

    /**
     * The student types the wallet PIN on the POS for the charge orderId. A wrong PIN, or a card that is not the
     * right one, leaves the charge open so the student can try again; any other refusal closes it.
     */
    static synchronized Map.Entry<Integer, String> payPosOrder(long orderId, String walletPin) {
        PosOrder o = currentPosOrder();
        if (o == null || o.id != orderId || !"PENDING".equals(o.status)) {
            return chargeError(409, "POS_ORDER_GONE", "Máy POS không còn khoản nào chờ thanh toán.");
        }
        Map.Entry<Integer, String> r = chargeWalletCard(o.studentId.isEmpty() ? null : o.studentId, SLOT_POS,
                o.merchantCode, o.amount, o.note, walletPin, o.staffUsername, o.staffRole,
                o.requestId.isEmpty() ? null : o.requestId);
        String body = r.getValue();
        if (r.getKey() == 200) {
            o.status = "PAID";
            o.resultJson = body;
            cardWait(SLOT_POS, "DONE", "");
            return r;
        }
        String code = extractJsonString(body, "errorCode");
        if (!"WALLET_PIN_WRONG".equals(code) && !"WALLET_PIN_REQUIRED".equals(code)
                && !"CARD_NOT_ON_READER".equals(code) && !"CARD_MISMATCH".equals(code)) {
            o.status = "FAILED";
            o.message = extractJsonString(body, "message");
            cardWaits.remove(SLOT_POS);
        }
        return r;
    }

    private static String posOrderJson(PosOrder o) {
        String merchant = merchantName(o.merchantCode);
        return "{\"id\":" + o.id + ",\"status\":\"" + o.status + "\",\"amount\":" + o.amount
                + ",\"merchantCode\":\"" + escapeJson(o.merchantCode) + "\",\"merchantName\":\"" + escapeJson(merchant == null ? "" : merchant)
                + "\",\"note\":\"" + escapeJson(o.note) + "\",\"requestId\":\"" + escapeJson(o.requestId)
                + "\",\"studentId\":\"" + escapeJson(o.studentId) + "\",\"message\":\"" + escapeJson(o.message)
                + "\",\"result\":" + (o.resultJson.isEmpty() ? "null" : o.resultJson) + "}";
    }

    /** The charge waiting on the POS for the virtual card page, or null when there is none to pay. */
    private static String pendingPosOrderJson() {
        PosOrder o = currentPosOrder();
        return o != null && "PENDING".equals(o.status) ? posOrderJson(o) : "null";
    }

    /** The card on the POS now: whose it is and the balance the server holds for it. */
    private static synchronized String posStatusJson() {
        boolean onPos = cardReader.isAttached() || (isVirtualCardOnReader() && SLOT_POS.equals(virtualCardSlot));
        String sid = onPos ? readerStudentId() : "";
        String name = "";
        if (!sid.isEmpty()) {
            String[] f = DatabaseManager.findCardInfoByStudentId(sid).split("\\|", -1);
            name = f.length > 1 ? f[1] : "";
        }
        return "{\"cardSlot\":\"" + currentCardSlot() + "\",\"tapEventId\":" + tapEventId
                + ",\"cardOnPos\":" + (onPos && !sid.isEmpty()) + ",\"studentId\":\"" + escapeJson(sid)
                + "\",\"fullName\":\"" + escapeJson(name) + "\",\"balance\":"
                + (sid.isEmpty() ? 0 : DatabaseManager.getCardWalletBalance(sid))
                + ",\"order\":" + (currentPosOrder() == null ? "null" : posOrderJson(currentPosOrder())) + "}";
    }

    private static String merchantName(String code) {
        if (code == null) return null;
        for (String[] m : PAYMENT_MERCHANTS) {
            if (m[0].equals(code.trim())) return m[1];
        }
        return null;
    }

    private static Map.Entry<Integer, String> chargeError(int status, String code, String message) {
        return Map.entry(status, "{\"ok\":false,\"errorCode\":\"" + escapeJson(code)
                + "\",\"message\":\"" + escapeJson(message) + "\"}");
    }

    /**
     * Charges the wallet of the card on one side (the phone for a QR payment, the POS at the counter). The server
     * holds the balance; the chip checks the wallet PIN and signs [0x44] || amount || time || nonce || merchant,
     * where the nonce is fresh from this server. Money moves only after that signature checks out against the
     * wallet key registered for the student, and the nonce is stored with the debit so it is charged once.
     * expectedSid is the student who must own the card, or null for whoever's card is on the POS.
     */
    static synchronized Map.Entry<Integer, String> chargeWalletCard(String expectedSid, String slot, String merchantCode,
                                                                    int amount, String note, String walletPin,
                                                                    String staffUsername, String staffRole) {
        return chargeWalletCard(expectedSid, slot, merchantCode, amount, note, walletPin, staffUsername, staffRole, null);
    }

    /**
     * As above, for a payment request when requestId is given: the merchant, amount and note are the ones the counter
     * set, not the ones sent, the request must be open and belong to the student, and it is marked paid with the debit.
     */
    static synchronized Map.Entry<Integer, String> chargeWalletCard(String expectedSid, String slot, String merchantCode,
                                                                    int amount, String note, String walletPin,
                                                                    String staffUsername, String staffRole,
                                                                    String requestId) {
        DatabaseManager.PaymentRequest request = null;
        if (requestId != null && !requestId.trim().isEmpty()) {
            request = DatabaseManager.getPaymentRequest(requestId, System.currentTimeMillis() / 1000L);
            Map.Entry<Integer, String> closed = closedRequestError(request, expectedSid);
            if (closed != null) return closed;
            merchantCode = request.merchantCode;
            amount = request.amount;
            note = request.note;
        }
        String merchant = merchantName(merchantCode);
        Map.Entry<Integer, String> terms = paymentTermsError(merchant, amount);
        if (terms != null) return terms;
        String side = SLOT_POS.equals(slot) ? "máy POS" : "điện thoại";
        boolean onSide = cardReader.isAttached() || (isVirtualCardOnReader() && slot.equals(virtualCardSlot));
        String sid = onSide ? readerStudentId() : "";
        if (sid.isEmpty()) return chargeError(409, "CARD_NOT_ON_READER", "Hãy chạm thẻ sinh viên vào " + side + " rồi thử lại.");
        if (expectedSid != null && !expectedSid.trim().equalsIgnoreCase(sid)) {
            return chargeError(409, "CARD_MISMATCH", "Thẻ đang chạm không phải thẻ của bạn.");
        }
        if (request != null && !request.studentId.equalsIgnoreCase(sid)) {
            return chargeError(409, "CARD_MISMATCH", "Thẻ đang chạm không phải thẻ của sinh viên trong đơn thanh toán.");
        }
        String cardStatus = DatabaseManager.getCardStatus(sid);
        if (cardStatus == null) return chargeError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return chargeError(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn, ví không thanh toán được.");
        }
        if (DatabaseManager.getCardWalletBalance(sid) < amount) {
            return chargeError(409, "INSUFFICIENT_FUNDS", "Số dư ví không đủ để thanh toán "
                    + DatabaseManager.formatVnd(amount) + ".");
        }
        if (walletPin == null || !walletPin.matches(CARD_PIN_PATTERN)) {
            return chargeError(400, "WALLET_PIN_REQUIRED", "Hãy nhập PIN ví (6 chữ số).");
        }
        DatabaseManager.CardPublicKeyRecord virtualKey = getVirtualWalletPublicKey(sid);
        DatabaseManager.CardPublicKeyRecord dbKey = DatabaseManager.getWalletPublicKey(sid);
        if (virtualKey == null && dbKey == null) {
            return chargeError(409, "WALLET_KEY_MISSING", "Máy chủ chưa có khóa ví của thẻ này, hãy cấp lại thẻ.");
        }
        try {
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                return chargeError(502, "WALLET_NOT_AVAILABLE", "Không mở được ví trên thẻ.");
            }
            int pinSw = extractSw(transmitAndTraceInspect(
                    new CommandAPDU(0x80, 0x10, 0, 0, walletPin.getBytes(StandardCharsets.UTF_8)).getBytes()));
            if ((pinSw & 0xFFF0) == 0x63C0) {
                int left = pinSw & 0x0F;
                return chargeError(403, left == 0 ? "WALLET_LOCKED" : "WALLET_PIN_WRONG", left == 0
                        ? "Sai PIN ví quá 3 lần, ví đã bị khóa. Hãy mở khóa bằng PUK."
                        : "PIN ví không đúng, còn " + left + " lần thử.");
            }
            if (pinSw != 0x9000) {
                return chargeError(403, "WALLET_LOCKED", "Ví trên thẻ đang bị khóa. Hãy mở khóa bằng PUK.");
            }
            // The chip has just accepted this PIN: the server learns it for QR payments and gives back its tries
            DatabaseManager.setWalletPinHash(sid, walletPin);
            byte[] nonce = new byte[16];
            SECURE_RANDOM.nextBytes(nonce);
            byte[] code = merchantCode.trim().getBytes(StandardCharsets.US_ASCII);
            int ts = (int) (System.currentTimeMillis() / 1000L);
            byte[] data = ByteBuffer.allocate(24 + code.length).putInt(amount).putInt(ts).put(nonce).put(code).array();
            byte[] resp = transmitAndTraceInspect(new CommandAPDU(0x80, 0x44, 0, 0, data, 256).getBytes());
            int sw = extractSw(resp);
            if (sw != 0x9000) {
                return chargeError(502, "CHIP_REFUSED", "Thẻ không ký duyệt thanh toán, chưa trừ tiền. " + readerSwMessage(sw));
            }
            byte[] sig = stripSw(resp);
            byte[] message = new byte[1 + data.length];
            message[0] = 0x44;
            System.arraycopy(data, 0, message, 1, data.length);
            boolean valid = (virtualKey != null && verifyWithHexKey(virtualKey.modulusHex, virtualKey.exponentHex, message, sig))
                    || (dbKey != null && verifyWithHexKey(dbKey.modulusHex, dbKey.exponentHex, message, sig));
            if (!valid) {
                return chargeError(502, "BAD_SIGNATURE", "Chữ ký của thẻ không khớp khóa ví đã đăng ký, chưa trừ tiền.");
            }
            String cleanNote = note == null ? "" : note.replaceAll("[\\p{Cntrl}]", " ").trim();
            if (cleanNote.length() > 120) cleanNote = cleanNote.substring(0, 120).trim();
            String description = (SLOT_POS.equals(slot) ? "Thanh toán bằng thẻ tại máy POS" : "Thanh toán quét QR")
                    + (cleanNote.isEmpty() ? "" : ": " + cleanNote);
            DatabaseManager.TopUpResult r = DatabaseManager.debitSignedWalletPayment(sid, amount, merchant, description,
                    bytesToHex(nonce).toUpperCase(Locale.ROOT), bytesToHex(sig), staffUsername, staffRole,
                    request != null ? request.requestId : null);
            return paymentResult(r, amount, merchant, request);
        } finally {
            // Ends the wallet PIN session and goes back to the applet selected by default
            if (isCardOnReader()) transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
        }
    }

    private static Map.Entry<Integer, String> paymentResult(DatabaseManager.TopUpResult r, int amount, String merchant,
                                                            DatabaseManager.PaymentRequest request) {
        if (!r.ok) return chargeError(r.httpStatus, r.errorCode, r.message);
        return Map.entry(200, "{\"ok\":true,\"studentId\":\"" + escapeJson(r.studentId) + "\",\"amount\":" + amount
                + (request != null ? ",\"requestId\":\"" + escapeJson(request.requestId) + "\"" : "")
                + ",\"merchant\":\"" + escapeJson(merchant) + "\",\"balanceBefore\":" + r.balanceBefore
                + ",\"balanceAfter\":" + r.balanceAfter + ",\"txRef\":\"" + escapeJson(r.txRef)
                + "\",\"message\":\"Đã thanh toán " + escapeJson(DatabaseManager.formatVnd(amount)) + ".\"}");
    }

    /** Why a payment request cannot be paid (missing, someone else's, paid or expired), or null when it is open. */
    private static Map.Entry<Integer, String> closedRequestError(DatabaseManager.PaymentRequest request, String expectedSid) {
        if (request == null) return chargeError(404, "REQUEST_NOT_FOUND", "Không tìm thấy đơn thanh toán.");
        if (expectedSid != null && !expectedSid.trim().equalsIgnoreCase(request.studentId)) {
            return chargeError(403, "REQUEST_NOT_YOURS", "Đơn thanh toán này không phải của bạn.");
        }
        if ("PAID".equals(request.status)) return chargeError(409, "REQUEST_NOT_PENDING", "Đơn thanh toán này đã được trả.");
        if (!"PENDING".equals(request.status)) {
            return chargeError(410, "REQUEST_EXPIRED", "Đơn thanh toán đã hết hạn, hãy nhờ quầy tạo đơn mới.");
        }
        return null;
    }

    private static Map.Entry<Integer, String> paymentTermsError(String merchant, int amount) {
        if (merchant == null) return chargeError(400, "UNKNOWN_MERCHANT", "Đơn vị thu không có trong danh mục.");
        if (amount < 1_000 || amount > 10_000_000 || amount % 1_000 != 0) {
            return chargeError(400, "INVALID_AMOUNT", "Số tiền phải là bội số 1.000 đ, từ 1.000 đến 10.000.000 đ.");
        }
        return null;
    }

    /**
     * QR payment from the phone: no card is used. The student's session and the wallet PIN, checked against the salted
     * hash the server learnt when the chip last accepted that PIN, approve the debit, so it carries no chip signature.
     * Three wrong PINs lock QR payment until the PIN is used on the card at the POS, reset by email or unlocked by PUK.
     */
    static synchronized Map.Entry<Integer, String> payWalletByPin(String studentId, String merchantCode, int amount,
                                                                  String note, String walletPin, String requestId) {
        String sid = studentId == null ? "" : studentId.trim();
        if (sid.isEmpty()) return chargeError(403, "STUDENT_ONLY", "Chỉ sinh viên mới thanh toán bằng ví.");
        DatabaseManager.PaymentRequest request = null;
        if (requestId != null && !requestId.trim().isEmpty()) {
            request = DatabaseManager.getPaymentRequest(requestId, System.currentTimeMillis() / 1000L);
            Map.Entry<Integer, String> closed = closedRequestError(request, sid);
            if (closed != null) return closed;
            merchantCode = request.merchantCode;
            amount = request.amount;
            note = request.note;
        }
        String merchant = merchantName(merchantCode);
        Map.Entry<Integer, String> terms = paymentTermsError(merchant, amount);
        if (terms != null) return terms;
        String cardStatus = DatabaseManager.getCardStatus(sid);
        if (cardStatus == null) return chargeError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return chargeError(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn, ví không thanh toán được.");
        }
        if (DatabaseManager.isCardLocked(sid)) {
            return chargeError(403, "CARD_LOCKED", "Thẻ đang bị khóa, ví không thanh toán được. Hãy đến quầy Tài vụ.");
        }
        if (DatabaseManager.getCardWalletBalance(sid) < amount) {
            return chargeError(409, "INSUFFICIENT_FUNDS", "Số dư ví không đủ để thanh toán "
                    + DatabaseManager.formatVnd(amount) + ".");
        }
        if (walletPin == null || !walletPin.matches(CARD_PIN_PATTERN)) {
            return chargeError(400, "WALLET_PIN_REQUIRED", "Hãy nhập PIN ví (6 chữ số).");
        }
        DatabaseManager.WalletPinCheck pin = DatabaseManager.verifyWalletPinHash(sid, walletPin);
        switch (pin.status) {
            case "OK":
                break;
            case "NOT_SET":
                return chargeError(409, "WALLET_PIN_NOT_SET", "Máy chủ chưa có PIN Ví của bạn. Hãy đổi PIN Ví trong "
                        + "ứng dụng, hoặc thanh toán một lần bằng thẻ tại máy POS, để bật thanh toán QR.");
            case "WRONG":
                return chargeError(403, "WALLET_PIN_WRONG", "PIN ví không đúng, còn " + pin.triesLeft + " lần thử.");
            case "LOCKED":
                return chargeError(403, "WALLET_LOCKED", "Sai PIN ví quá 3 lần, thanh toán QR đã bị khóa. Hãy thanh toán "
                        + "bằng thẻ tại máy POS với PIN đúng, hoặc đặt lại PIN Ví.");
            default:
                return chargeError(500, "DB_ERROR", "Máy chủ chưa kiểm tra được PIN ví, chưa trừ tiền.");
        }
        byte[] nonce = new byte[16];
        SECURE_RANDOM.nextBytes(nonce);
        String cleanNote = note == null ? "" : note.replaceAll("[\\p{Cntrl}]", " ").trim();
        if (cleanNote.length() > 120) cleanNote = cleanNote.substring(0, 120).trim();
        String description = "Thanh toán quét QR" + (cleanNote.isEmpty() ? "" : ": " + cleanNote);
        DatabaseManager.TopUpResult r = DatabaseManager.debitSignedWalletPayment(sid, amount, merchant, description,
                bytesToHex(nonce).toUpperCase(Locale.ROOT), "", null, null, request != null ? request.requestId : null);
        return paymentResult(r, amount, merchant, request);
    }

    /**
     * The counter asks a student to pay: checks the card, the merchant and the amount, records the request and
     * returns it with the QR that carries its id (SSPAY|1|code|name|amount|note|requestId).
     */
    static Map.Entry<Integer, String> createPaymentRequest(String studentId, String merchantCode, int amount, String note,
                                                          String staffUsername, long nowSeconds) {
        String sid = studentId != null ? studentId.trim() : "";
        if (sid.isEmpty()) return chargeError(400, "STUDENT_ID_REQUIRED", "Hãy nhập mã sinh viên cần thanh toán.");
        String status = DatabaseManager.getCardStatus(sid);
        if (status == null) return chargeError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(status) || "EXPIRED".equals(status)) {
            return chargeError(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn, ví không thanh toán được.");
        }
        String code = merchantCode != null ? merchantCode.trim() : "";
        String payload = amount > 0 ? buildMerchantPaymentQr(code, amount, note) : null;
        if (payload == null) {
            return chargeError(400, "INVALID_PAYMENT_QR", "Đơn vị thu không có trong danh mục, hoặc số tiền không phải "
                    + "bội số 1.000 đ trong khoảng 1.000 - 10.000.000 đ.");
        }
        String[] parts = payload.split("\\|", -1);
        DatabaseManager.PaymentRequest req = DatabaseManager.createPaymentRequest(sid, code, parts[3], amount, parts[5],
                staffUsername, nowSeconds);
        if (req == null) return chargeError(500, "DB_ERROR", "Máy chủ chưa ghi được đơn thanh toán.");
        String qr = payload + "|" + req.requestId;
        return Map.entry(200, "{\"ok\":true,\"request\":" + paymentRequestJson(req) + ",\"payload\":\"" + escapeJson(qr)
                + "\",\"svg\":\"" + escapeJson(renderQrSvg(qr, 280)) + "\"}");
    }

    static String paymentRequestJson(DatabaseManager.PaymentRequest r) {
        return "{\"requestId\":\"" + escapeJson(r.requestId) + "\",\"studentId\":\"" + escapeJson(r.studentId)
                + "\",\"merchantCode\":\"" + escapeJson(r.merchantCode) + "\",\"merchantName\":\"" + escapeJson(r.merchantName)
                + "\",\"amount\":" + r.amount + ",\"note\":\"" + escapeJson(r.note) + "\",\"status\":\"" + escapeJson(r.status)
                + "\",\"createdAt\":" + r.createdAt + ",\"expiresAt\":" + r.expiresAt + ",\"paidAt\":" + r.paidAt
                + ",\"txRef\":\"" + escapeJson(r.txRef != null ? r.txRef : "") + "\"}";
    }

    /** Runs a .scr file on the card on the reader. Without a PC/SC card, that is the virtual card. */
    private static synchronized List<String> loadScrScript(String scriptContent) {
        if (!cardReader.isAttached()) virtualCardInserted = true;
        List<String> logs = executeScrScript(scriptContent);
        if (isVirtualCardOnReader()) {
            virtualCard.useKeyPairOfActiveCard();
            virtualCard.ephemeralIssuance = false;
            virtualCard.applyLockState(DatabaseManager.isCardLocked(virtualCard.activeCardId));
            syncActiveCardInfoToDatabase();
            virtualCard.reloadAvatarFromDatabase();
            virtualCard.reloadBorrowedBooksFromDatabase();
            virtualCard.reloadAcademicStatusFromDatabase();
        }
        tapEventId = System.currentTimeMillis();
        return logs;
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
            logs.add(String.format(">> %s  ==>  << %s (SW=%04X)", traceCommandHex(cmdBytes).replace(" ", ""), bytesToHex(data), sw));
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
                    checkReader();
                } catch (Exception ignored) {
                }
            }
        });
        monitor.setDaemon(true);
        monitor.start();
    }

    /** Notices a card that was taken out, and attaches the card that is put in. */
    private static synchronized void checkReader() {
        if (cardReader.isAttached() && !cardReader.isCardStillPresent()) dropPcscReader();
        if (!cardReader.isAttached() && cardReader.attachFirstCard()) onCardAttached();
    }

    private static void onCardAttached() {
        virtualCardInserted = false;
        // Clears a PIN that was verified on the virtual card before the reader was attached.
        virtualCard.processApdu(hexToBytes(SELECT_CAMPUS_HEX));
        storeChipLock();
        tapEventId = System.currentTimeMillis();
    }

    /**
     * A chip locks itself after too many wrong PINs, so the DB has to follow it. The other way round needs an
     * admin: a chip is not trusted to clear a lock in the DB.
     */
    private static void storeChipLock() {
        if (!cardReader.isCampusLocked()) return;
        String sid = readerStudentId();
        if ("ACTIVE".equals(DatabaseManager.getCardStatus(sid))) DatabaseManager.updateCardLockState(sid, true);
    }

    private static void dropPcscReader() {
        cardReader.detach();
    }

    /**
     * Sends a command to the card on the reader. When the PC/SC card does not answer, only a SELECT is sent
     * again: any other command may already have run on the chip, so it answers 6F00. It never moves on to the
     * virtual card.
     */
    private static synchronized byte[] transmitApdu(byte[] cmdBytes) {
        byte[] response = transmitApduRaw(cmdBytes);
        noteSelectedApplet(cmdBytes, response);
        return response;
    }

    /** Tap on which the wallet applet was selected last, or -1: tells a wallet VERIFY from a campus one. */
    private static long walletSelectedOnTap = -1L;

    private static synchronized void noteSelectedApplet(byte[] cmd, byte[] response) {
        if (cmd == null || cmd.length < 4 || cmd[0] != 0x00 || cmd[1] != (byte) 0xA4) return;
        boolean ok = response != null && response.length >= 2 && extractSw(response) == 0x9000;
        walletSelectedOnTap = ok && bytesToHex(cmd).toUpperCase(Locale.ROOT).contains(VirtualSmartCardEmulator.WALLET_AID_HEX) ? tapEventId : -1L;
    }

    /**
     * The phone changed or verified the wallet PIN on the card and the chip said yes: the server keeps a salted hash
     * of that PIN, so the student can pay a QR with it later without the card.
     */
    private static synchronized void learnWalletPinFromPhone(byte[] cmd, int sw) {
        if (sw != 0x9000 || walletSelectedOnTap != tapEventId || cmd == null || cmd.length < 6) return;
        if (cmd[0] != (byte) 0x80 || (cmd[1] != 0x10 && cmd[1] != 0x11)) return;
        int lc = cmd[4] & 0xFF;
        if (cmd.length < 5 + lc) return;
        byte[] data = Arrays.copyOfRange(cmd, 5, 5 + lc);
        String pin = null;
        if (cmd[1] == 0x10) {
            pin = new String(data, StandardCharsets.US_ASCII);
        } else if (data.length >= 2) {
            int oldLen = data[0] & 0xFF;
            if (1 + oldLen < data.length) {
                int newLen = data[1 + oldLen] & 0xFF;
                if (2 + oldLen + newLen == data.length) pin = new String(data, 2 + oldLen, newLen, StandardCharsets.US_ASCII);
            }
        }
        Arrays.fill(data, (byte) 0);
        String sid = readerStudentId();
        if (pin != null && pin.matches(CARD_PIN_PATTERN) && !sid.isEmpty()) DatabaseManager.setWalletPinHash(sid, pin);
    }

    private static synchronized byte[] transmitApduRaw(byte[] cmdBytes) {
        if (isVirtualCardOnReader()) return virtualCard.processApdu(cmdBytes);
        CommandAPDU command;
        try {
            command = new CommandAPDU(cmdBytes);
        } catch (IllegalArgumentException e) {
            return new byte[]{0x67, 0x00};
        }
        try {
            byte[] response = cardReader.transmit(command).getBytes();
            storeChipLock();
            return response;
        } catch (Exception e) {
            boolean isSelect = command.getCLA() == 0x00 && command.getINS() == 0xA4;
            String previousCard = cardReader.campusModulusHex();
            if (isSelect && cardReader.reattach()) {
                if (!previousCard.equals(cardReader.campusModulusHex())) tapEventId = System.currentTimeMillis();
                try {
                    byte[] response = cardReader.transmit(command).getBytes();
                    storeChipLock();
                    return response;
                } catch (Exception ignored) {
                    // Lost again: the card is gone.
                }
            }
            dropPcscReader();
            return new byte[]{0x6F, 0x00};
        }
    }

    /** Null when no card took the command. 6F00 from a card that was lost means the result is unknown. */
    private static synchronized byte[] transmitForPhone(byte[] cmdBytes) {
        if (!isCardOnReader()) return null;
        byte[] response = transmitApdu(cmdBytes);
        boolean isSelect = cmdBytes.length >= 2 && cmdBytes[0] == 0x00 && cmdBytes[1] == (byte) 0xA4;
        return isSelect && !isCardOnReader() ? null : response;
    }

    // ---- Online top-up through a payment gateway. This project ships a sandbox gateway only: no real money. ----

    private static final File PAYMENT_GATEWAY_FILE = new File("bridge-server/data/payment-gateway.properties");
    static final long GATEWAY_MAX_SKEW_SECONDS = 300L;
    static final String ONLINE_TOPUP_COUNTERPARTY = DatabaseManager.ONLINE_TOPUP_COUNTERPARTY;
    private static final String GATEWAY_WEBHOOK_PATTERN = "\\{\"orderId\":\"(" + DatabaseManager.TOPUP_ORDER_ID_PATTERN
            + ")\",\"amount\":([0-9]{1,9}),\"gatewayTxnId\":\"([A-Z0-9]{8,40})\",\"status\":\"([A-Z]{1,16})\",\"paidAt\":([0-9]{1,12})\\}";
    private static final Object GATEWAY_LOCK = new Object();
    private static byte[] gatewaySecret;
    private static boolean sandboxGatewayEnabled = true;

    /** HMAC key shared with the gateway: 32 random bytes made on first use and kept in bridge-server/data. */
    private static byte[] gatewaySecret() {
        synchronized (GATEWAY_LOCK) {
            if (gatewaySecret != null) return gatewaySecret;
            try {
                Properties props = new Properties();
                if (PAYMENT_GATEWAY_FILE.isFile()) {
                    props.load(new StringReader(new String(Files.readAllBytes(PAYMENT_GATEWAY_FILE.toPath()), StandardCharsets.UTF_8)));
                }
                byte[] secret = props.getProperty("secret", "").isEmpty() ? null
                        : Base64.getDecoder().decode(props.getProperty("secret"));
                if (secret == null || secret.length < 32) {
                    secret = new byte[32];
                    SECURE_RANDOM.nextBytes(secret);
                    props.setProperty("secret", Base64.getEncoder().encodeToString(secret));
                    if (props.getProperty("sandbox.enabled") == null) props.setProperty("sandbox.enabled", "true");
                    StringWriter out = new StringWriter();
                    props.store(out, "HMAC key of the payment gateway webhook. Keep this file secret. "
                            + "sandbox.enabled=false turns off the test payment page.");
                    File dir = PAYMENT_GATEWAY_FILE.getParentFile();
                    if (dir != null && !dir.exists() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
                    Files.write(PAYMENT_GATEWAY_FILE.toPath(), out.toString().getBytes(StandardCharsets.UTF_8));
                }
                sandboxGatewayEnabled = !"false".equalsIgnoreCase(props.getProperty("sandbox.enabled", "true").trim());
                gatewaySecret = secret;
                return secret;
            } catch (Exception e) {
                throw new IllegalStateException("Payment gateway key unavailable: " + e.getMessage(), e);
            }
        }
    }

    static boolean isSandboxGatewayEnabled() {
        gatewaySecret();
        synchronized (GATEWAY_LOCK) {
            return sandboxGatewayEnabled;
        }
    }

    /** Hex HMAC-SHA256 of "timestamp.body", the signature the gateway puts in X-Gateway-Signature. */
    static String signGatewayWebhook(long timestampSeconds, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(gatewaySecret(), "HmacSHA256"));
            byte[] tag = mac.doFinal((timestampSeconds + "." + body).getBytes(StandardCharsets.UTF_8));
            return bytesToHex(tag).toLowerCase(Locale.ROOT);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String gatewayWebhookBody(String orderId, int amount, String gatewayTxnId, long paidAt) {
        return "{\"orderId\":\"" + orderId + "\",\"amount\":" + amount + ",\"gatewayTxnId\":\"" + gatewayTxnId
                + "\",\"status\":\"SUCCESS\",\"paidAt\":" + paidAt + "}";
    }

    /**
     * Payment notice of the gateway. Accepted only with a valid HMAC over "timestamp.body", a timestamp at most
     * 5 minutes off and a body in the exact form the gateway sends. The same notice again changes nothing.
     */
    static Map.Entry<Integer, String> handleGatewayWebhook(String timestampHeader, String signatureHeader,
                                                           String body, long nowSeconds) {
        long ts;
        try {
            ts = Long.parseLong(timestampHeader == null ? "" : timestampHeader.trim());
        } catch (NumberFormatException e) {
            return Map.entry(401, "{\"ok\":false,\"errorCode\":\"BAD_TIMESTAMP\"}");
        }
        if (Math.abs(nowSeconds - ts) > GATEWAY_MAX_SKEW_SECONDS) {
            return Map.entry(401, "{\"ok\":false,\"errorCode\":\"STALE_TIMESTAMP\"}");
        }
        String given = signatureHeader == null ? "" : signatureHeader.trim().toLowerCase(Locale.ROOT);
        String expected = signGatewayWebhook(ts, body == null ? "" : body);
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII), given.getBytes(StandardCharsets.US_ASCII))) {
            return Map.entry(401, "{\"ok\":false,\"errorCode\":\"BAD_SIGNATURE\"}");
        }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(GATEWAY_WEBHOOK_PATTERN).matcher(body);
        if (!m.matches()) {
            return Map.entry(400, "{\"ok\":false,\"errorCode\":\"BAD_BODY\"}");
        }
        if (!"SUCCESS".equals(m.group(4))) {
            return Map.entry(200, "{\"ok\":true,\"accepted\":false}");
        }
        int amount;
        try {
            amount = Integer.parseInt(m.group(2));
        } catch (NumberFormatException e) {
            return Map.entry(400, "{\"ok\":false,\"errorCode\":\"BAD_BODY\"}");
        }
        DatabaseManager.TopUpOrderResult r = DatabaseManager.markTopUpOrderPaid(m.group(1), amount, m.group(3), nowSeconds);
        if (!r.ok) {
            return Map.entry(r.httpStatus, "{\"ok\":false,\"errorCode\":\"" + escapeJson(r.errorCode) + "\"}");
        }
        if (!r.duplicate) {
            DatabaseManager.insertAdminAuditLog("payment-gateway", "GATEWAY", "ONLINE_TOPUP_PAID", r.order.studentId,
                    "Cổng thanh toán thử nghiệm báo đã thu " + DatabaseManager.formatVnd(r.order.amount)
                            + " cho lệnh " + r.order.orderId + " (" + m.group(3) + ")");
        }
        return Map.entry(200, "{\"ok\":true,\"accepted\":true,\"duplicate\":" + r.duplicate + "}");
    }

    /** The sandbox bank pays the order: it makes a transaction id and sends the signed notice like a real gateway. */
    static Map.Entry<Integer, String> sandboxPayOrder(String orderId, long nowSeconds) {
        DatabaseManager.TopUpOrder order = DatabaseManager.getTopUpOrder(orderId);
        if (order == null) return Map.entry(404, "{\"ok\":false,\"errorCode\":\"ORDER_NOT_FOUND\"}");
        byte[] id = new byte[8];
        SECURE_RANDOM.nextBytes(id);
        String body = gatewayWebhookBody(order.orderId, order.amount, "SBX" + bytesToHex(id).toUpperCase(Locale.ROOT), nowSeconds);
        return handleGatewayWebhook(String.valueOf(nowSeconds), signGatewayWebhook(nowSeconds, body), body, nowSeconds);
    }

    static String topUpOrderJson(DatabaseManager.TopUpOrder o) {
        return "{\"orderId\":\"" + escapeJson(o.orderId) + "\",\"amount\":" + o.amount
                + ",\"status\":\"" + escapeJson(o.status) + "\",\"createdAt\":" + o.createdAt
                + ",\"expiresAt\":" + o.expiresAt + ",\"paidAt\":" + o.paidAt + ",\"appliedAt\":" + o.appliedAt
                + ",\"txRef\":\"" + escapeJson(o.txRef) + "\",\"transferContent\":\"NAP " + escapeJson(o.orderId)
                + "\",\"payUrl\":\"" + ("AWAITING_PAYMENT".equals(o.status) && isSandboxGatewayEnabled()
                ? "/sandbox-bank/pay?order=" + escapeJson(o.orderId) : "") + "\"}";
    }

    /** "pendingAmount" (paid, not yet in the wallet) and "unknownCount" fields for this student. */
    private static String topUpPendingFields(String sid) {
        long now = System.currentTimeMillis() / 1000L;
        long pending = 0;
        int unknown = 0;
        for (DatabaseManager.TopUpOrder o : DatabaseManager.listTopUpOrders(sid, null, 200, now)) {
            if ("PAID".equals(o.status) || "APPLYING".equals(o.status)) pending += o.amount;
            if ("UNKNOWN".equals(o.status)) unknown++;
        }
        return "\"pendingAmount\":" + pending + ",\"unknownCount\":" + unknown;
    }

    private static String htmlEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '&': sb.append("&amp;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&#39;"); break;
                default: sb.append(c);
            }
        }
        return sb.toString();
    }

    /** Page of the sandbox bank. It says on every page that no real money moves. */
    static String sandboxBankPage(DatabaseManager.TopUpOrder order, String notice) {
        StringBuilder sb = new StringBuilder("<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'><title>Cổng thanh toán thử nghiệm</title>"
                + "<style>body{font-family:system-ui,sans-serif;background:#f1f5f9;margin:0;color:#0f172a}"
                + ".warn{background:#b91c1c;color:#fff;padding:12px 16px;font-weight:700;text-align:center}"
                + ".box{max-width:420px;margin:24px auto;background:#fff;border-radius:12px;padding:20px;box-shadow:0 1px 4px #0002}"
                + "dt{color:#64748b;font-size:13px;margin-top:10px}dd{margin:2px 0 0;font-size:18px;font-weight:600}"
                + "button{width:100%;margin-top:20px;padding:14px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:16px;font-weight:700}"
                + ".note{margin-top:16px;padding:10px;border-radius:8px;background:#eff6ff}</style></head><body>"
                + "<div class='warn'>MÔI TRƯỜNG THỬ NGHIỆM – không chuyển tiền thật</div><div class='box'>"
                + "<h2>Cổng thanh toán thử nghiệm</h2>");
        if (order == null) {
            sb.append("<p>Không tìm thấy lệnh nạp.</p>");
        } else {
            sb.append("<dl><dt>Mã lệnh</dt><dd>").append(htmlEscape(order.orderId))
                    .append("</dd><dt>Nội dung chuyển khoản</dt><dd>NAP ").append(htmlEscape(order.orderId))
                    .append("</dd><dt>Số tiền</dt><dd>").append(htmlEscape(DatabaseManager.formatVnd(order.amount)))
                    .append("</dd><dt>Trạng thái</dt><dd>").append(htmlEscape(sandboxStatusLabel(order.status)))
                    .append("</dd></dl>");
            if ("AWAITING_PAYMENT".equals(order.status) && order.expiresAt > System.currentTimeMillis() / 1000L) {
                sb.append("<form method='post' action='/sandbox-bank/pay/confirm'><input type='hidden' name='order' value='")
                        .append(htmlEscape(order.orderId))
                        .append("'><button type='submit'>Xác nhận thanh toán (giả lập)</button></form>");
            }
        }
        if (notice != null && !notice.isEmpty()) sb.append("<div class='note'>").append(htmlEscape(notice)).append("</div>");
        return sb.append("</div></body></html>").toString();
    }

    private static String sandboxStatusLabel(String status) {
        switch (status) {
            case "AWAITING_PAYMENT": return "Chờ thanh toán";
            case "EXPIRED": return "Đã hết hạn";
            case "APPLIED": return "Đã nạp vào thẻ";
            default: return "Đã thanh toán";
        }
    }

    private static void sendSandboxHtml(HttpExchange exchange, int status, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        exchange.getResponseHeaders().set("Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    /** Request body, or null when it is longer than maxBytes. */
    private static String readBodyLimited(HttpExchange exchange, int maxBytes) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            byte[] data = is.readNBytes(maxBytes + 1);
            return data.length > maxBytes ? null : new String(data, StandardCharsets.UTF_8);
        }
    }

    /**
     * Re-issues an existing student onto the blank chip on the PC/SC reader: profile, photo, new keys and wallet
     * balance. The DB changes last, so after an error the same chip can be written again.
     */
    private static synchronized Map.Entry<Integer, String> writeBlankChip(String sid, String actor, String role) {
        if (!cardReader.isAttached()) return writeError(409, "Chưa có thẻ trắng trên đầu đọc. Hãy bấm Run trong JCIDE.");
        String info = DatabaseManager.findCardInfoByStudentId(sid);
        if (info.isEmpty()) return writeError(404, "Không tìm thấy hồ sơ sinh viên " + sid + ".");
        String owner = readerStudentId();
        if (!owner.isEmpty()) {
            return writeError(409, "Thẻ trên đầu đọc là của " + owner + ", không phải thẻ trắng. Hãy bấm Run trong JCIDE để có thẻ trắng.");
        }

        return writeOntoBlankCard(sid, info, actor, role);
    }

    /** Writes the student onto the blank card on the reader, PC/SC or virtual, then registers its new keys. */
    private static Map.Entry<Integer, String> writeOntoBlankCard(String sid, String info, String actor, String role) {
        Personalised chip = personaliseBlankCard(info, DatabaseManager.getCardAvatarBase64(sid));
        if (chip.error != null) return writeError(chip.status, chip.error);

        String serial = DatabaseManager.reissueCard(sid, DatabaseManager.generateCardSerial(sid),
                chip.campusKey.modulusHex, chip.campusKey.exponentHex,
                chip.walletKey.modulusHex, chip.walletKey.exponentHex, actor, role);
        if (serial == null) return writeError(500, "Đã ghi thẻ nhưng máy chủ chưa lưu được. Hãy bấm ghi lại.");
        // The new card has a new PUK; the virtual card takes the one in the DB
        String puk = chip.puk != null ? chip.puk : DatabaseManager.newPuk();
        if (!DatabaseManager.setCardPuk(sid, puk)) return writeError(500, "Đã ghi thẻ nhưng máy chủ chưa lưu được mã PUK. Hãy bấm ghi lại.");
        pendingChipPuk = null;
        DatabaseManager.setWalletPinHash(sid, DEFAULT_PIN);
        virtualCard.resetCardRuntimeStateForReissue(sid);
        tapEventId = System.currentTimeMillis();
        return Map.entry(200, "{\"written\":true,\"studentId\":\"" + escapeJson(sid)
                + "\",\"cardSerial\":\"" + escapeJson(serial) + "\"}");
    }

    private static Map.Entry<Integer, String> writeError(int httpStatus, String message) {
        return Map.entry(httpStatus, "{\"written\":false,\"message\":\"" + escapeJson(message) + "\"}");
    }

    /** New keys and profile ciphertext of a card that was just personalised, or the HTTP status and reason it was not. */
    private static final class Personalised {
        final int status;
        final String error;
        final DatabaseManager.CardPublicKeyRecord campusKey;
        final DatabaseManager.CardPublicKeyRecord walletKey;
        final String cipherHex;
        /** PUK written to both applets of a PC/SC chip; null for the virtual card, whose PUK is the one in the DB. */
        final String puk;

        Personalised(int status, String error, DatabaseManager.CardPublicKeyRecord campusKey,
                     DatabaseManager.CardPublicKeyRecord walletKey, String cipherHex, String puk) {
            this.status = status;
            this.error = error;
            this.campusKey = campusKey;
            this.walletKey = walletKey;
            this.cipherHex = cipherHex;
            this.puk = puk;
        }

        static Personalised failed(int status, String error) {
            return new Personalised(status, error, null, null, "", null);
        }
    }

    /**
     * Writes profile and photo to the blank card on the reader and gives both applets new key pairs, with the
     * default PINs. A PC/SC chip also gets its own random PUK in both applets, and the wallet gets the issuer key
     * that must sign every top-up. Ends on the campus applet, so no PIN session stays open.
     */
    private static Personalised personaliseBlankCard(String info, String avatarBase64) {
        boolean physical = cardReader.isAttached();
        try {
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX))) != 0x9000) {
                return Personalised.failed(502, "Không chọn được SmartCampusApplet trên thẻ.");
            }
            byte[] defaultPin = DEFAULT_PIN.getBytes(StandardCharsets.UTF_8);
            int sw = extractSw(cardCommand(0x10, 0x00, defaultPin));
            if (sw != 0x9000) {
                return Personalised.failed(409, (sw & 0xFFF0) == 0x63C0 || sw == 0x6983
                        ? "Thẻ này đã đổi PIN nên không phải thẻ trắng. Hãy bấm Run trong JCIDE để có thẻ trắng."
                        : "Không xác thực được PIN mặc định. " + readerSwMessage(sw));
            }
            if (physical && pendingChipPuk == null) pendingChipPuk = DatabaseManager.newPuk();
            String puk = physical ? pendingChipPuk : null;
            if (puk != null) {
                sw = writeChipPuk(puk, false);
                if (sw != 0x9000) {
                    return Personalised.failed(sw == 0x6985 ? 409 : 502, sw == 0x6985
                            ? "Thẻ này đã có mã PUK nên không phải thẻ trắng. Hãy bấm Run trong JCIDE để có thẻ trắng."
                            : "Chưa ghi được mã PUK lên thẻ. " + readerSwMessage(sw));
                }
            }
            sw = extractSw(cardCommand(0x20, 0x00, info.getBytes(StandardCharsets.UTF_8)));
            if (sw != 0x9000) return Personalised.failed(502, "Chưa ghi được hồ sơ lên thẻ. " + readerSwMessage(sw));
            byte[] cipher = cardCommand(0x21, 0x01, new byte[0]);
            String cipherHex = extractSw(cipher) == 0x9000 ? bytesToHex(stripSw(cipher)) : "";
            sw = writeChipAvatar(avatarBase64);
            if (sw != 0x9000) return Personalised.failed(502, "Chưa ghi được ảnh lên thẻ. " + readerSwMessage(sw));
            DatabaseManager.CardPublicKeyRecord campusKey = generateChipKey();
            if (campusKey == null) return Personalised.failed(502, "Không tạo được khóa bảo mật cho thẻ.");

            DatabaseManager.CardPublicKeyRecord walletKey = null;
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) == 0x9000
                    && extractSw(cardCommand(0x10, 0x00, defaultPin)) == 0x9000) {
                walletKey = generateChipKey();
            }
            if (walletKey == null) {
                return Personalised.failed(502, "Không tạo được khóa bảo mật cho ví. Hãy kiểm tra BankWalletApplet đã được cài trong JCIDE.");
            }
            if (puk != null) {
                sw = writeChipPuk(puk, true);
                if (sw != 0x9000) return Personalised.failed(502, "Chưa ghi được mã PUK lên ví. " + readerSwMessage(sw));
            }
            return new Personalised(200, null, campusKey, walletKey, cipherHex, puk);
        } finally {
            endCardSession(physical);
        }
    }

    /**
     * PUK drawn for the PC/SC chip being written, kept until the DB has it. When the write is cut off after the
     * chip took it, writing the same chip again finds it there instead of locking the chip out.
     */
    private static String pendingChipPuk;

    /**
     * Writes the PUK to the selected applet, whose PIN is verified. A chip that already holds a PUK (6985) is
     * accepted only when that PUK is this one, which the PUK check proves: an admin session on the campus applet,
     * an unblock to the default PIN, which a blank wallet already has, on the wallet. Returns 9000 or the status word.
     */
    private static int writeChipPuk(String puk, boolean wallet) {
        byte[] data = puk.getBytes(StandardCharsets.UTF_8);
        int sw = extractSw(cardCommand(0x16, 0x00, data));
        if (sw != 0x6985) return sw;
        if (extractSw(cardCommand(0x12, wallet ? 0x00 : 0x02, data)) != 0x9000) return 0x6985;
        return wallet ? extractSw(cardCommand(0x10, 0x00, DEFAULT_PIN.getBytes(StandardCharsets.UTF_8))) : 0x9000;
    }

    /** Selects the campus applet again, which ends any PIN or PUK session, unless the PC/SC card was lost meanwhile. */
    private static void endCardSession(boolean physical) {
        if (physical ? cardReader.isAttached() : isVirtualCardOnReader()) {
            transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
        }
    }

    // ===== Card administration of the web console (moved here from the admin screens of the app) =====

    private static final int MAX_AVATAR_BYTES = 8192;
    private static final long MAX_WALLET_BALANCE = 50_000_000L;

    /** Why this profile must not be written to a card, or null. */
    static String cardProfileError(String sid, String fullName, String dob, String className, String department) {
        if (!sid.matches("[a-zA-Z0-9_-]{4,20}")) return "Mã sinh viên gồm 4 đến 20 chữ cái, chữ số, dấu _ hoặc -.";
        if (fullName.length() < 2 || fullName.matches("(?s).*[0-9|\\p{Cntrl}].*")) {
            return "Họ tên không hợp lệ (tối thiểu 2 ký tự, không chứa số hoặc '|').";
        }
        if (!isValidStudentDob(dob)) return "Ngày sinh không hợp lệ (dd/MM/yyyy, độ tuổi 16-70).";
        if (className.isEmpty() || className.matches("(?s).*[|;\\p{Cntrl}].*")) return "Tên lớp không hợp lệ.";
        if (department.isEmpty() || department.matches("(?s).*[|\\p{Cntrl}].*")) return "Khoa / Viện không hợp lệ.";
        int size = String.join("|", sid, fullName, dob, className, department).getBytes(StandardCharsets.UTF_8).length;
        if (size > MAX_PROFILE_BYTES) {
            return "Hồ sơ dài " + size + " byte, vượt giới hạn " + MAX_PROFILE_BYTES + " byte của thẻ.";
        }
        return null;
    }

    private static boolean isValidStudentDob(String dob) {
        try {
            java.time.LocalDate birth = java.time.LocalDate.parse(dob, java.time.format.DateTimeFormatter
                    .ofPattern("dd/MM/uuuu").withResolverStyle(java.time.format.ResolverStyle.STRICT));
            int age = java.time.Period.between(birth, java.time.LocalDate.now()).getYears();
            return age >= 16 && age <= 70;
        } catch (java.time.format.DateTimeParseException e) {
            return false;
        }
    }

    /** The photo sent as base64: empty for none, null when it is not base64 or does not fit on the card. */
    private static byte[] decodeAvatar(String avatarBase64) {
        if (avatarBase64 == null || avatarBase64.trim().isEmpty()) return new byte[0];
        try {
            byte[] avatar = Base64.getDecoder().decode(avatarBase64.trim());
            return avatar.length <= MAX_AVATAR_BYTES ? avatar : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static Map.Entry<Integer, String> adminCardResult(int httpStatus, String message) {
        return Map.entry(httpStatus, "{\"ok\":" + (httpStatus == 200) + ",\"message\":\"" + escapeJson(message) + "\"}");
    }

    private static String pukFailureMessage(int sw) {
        if (sw == 0x6984) return "Mã PUK quản trị đã bị khóa vĩnh viễn do nhập sai 5 lần!";
        if ((sw & 0xFFF0) == 0x63C0) return "Sai mã PUK quản trị! Còn " + (sw & 0x0F) + " lần thử trước khi khóa PUK.";
        if (sw == 0x6300) return "Mã PUK quản trị không đúng.";
        if (sw == 0x6985) return "Thẻ đã bị thu hồi hoặc chưa được cá nhân hóa mã PUK, không thể thao tác bằng PUK.";
        return "Thao tác PUK thất bại. " + readerSwMessage(sw);
    }

    /** Puts the card of this student on the reader, or says why it cannot be used. A PC/SC card must be theirs. */
    private static String putStudentCardOnReader(String sid) {
        if (!cardReader.isAttached() && virtualCardInserted && !virtualCard.ephemeralIssuance
                && sid.equalsIgnoreCase(virtualCard.activeCardId)) {
            return null;
        }
        String info = DatabaseManager.findCardInfoByStudentId(sid);
        if (info.isEmpty()) return "Không tìm thấy hồ sơ sinh viên " + sid + ".";
        Map.Entry<Integer, String> mounted = mountCard(info.split("\\|", -1)[0], info, "", false, false);
        return mounted.getKey() == 200 ? null : extractJsonString(mounted.getValue(), "message");
    }

    /** Where a new card is written: a blank card on the PC/SC reader, or a new card in the virtual card wallet. */
    static final String ISSUE_TARGET_PCSC = "PCSC";
    static final String ISSUE_TARGET_VIRTUAL = "VIRTUAL";

    /**
     * Issues a new student card onto the target the admin chose, and the DB row. A target that is not there is
     * refused rather than replaced by the other one, so a card never lands where the admin did not mean.
     */
    static synchronized Map.Entry<Integer, String> issueCard(String sid, String fullName, String dob, String className,
                                                            String department, long initialBalance, String avatarBase64,
                                                            String target, String actor, String role) {
        String where = (target == null || target.trim().isEmpty())
                ? ISSUE_TARGET_VIRTUAL
                : target.trim().toUpperCase(Locale.ROOT);
        if (!ISSUE_TARGET_PCSC.equals(where) && !ISSUE_TARGET_VIRTUAL.equals(where)) {
            return adminCardResult(400, "Nơi ghi thẻ không hợp lệ (chỉ hỗ trợ VIRTUAL hoặc PCSC).");
        }
        if (ISSUE_TARGET_PCSC.equals(where) && !cardReader.isAttached()) {
            return adminCardResult(409, "Chưa có thẻ trắng trên đầu đọc PC/SC. Đặt thẻ trắng lên đầu đọc, hoặc chọn Tạo thẻ ảo mới.");
        }
        if (ISSUE_TARGET_VIRTUAL.equals(where) && cardReader.isAttached()) {
            return adminCardResult(409, "Đầu đọc PC/SC đang có thẻ thật. Rút thẻ thật ra để tạo thẻ ảo, hoặc chọn Thẻ trắng trên đầu đọc PC/SC.");
        }
        String error = cardProfileError(sid, fullName, dob, className, department);
        if (error != null) return adminCardResult(400, error);
        if (initialBalance < 0 || initialBalance > MAX_WALLET_BALANCE || initialBalance % 1000 != 0) {
            return adminCardResult(400, "Số dư ban đầu phải từ 0 đến 50.000.000 đ và là bội số của 1.000 đ.");
        }
        if (decodeAvatar(avatarBase64) == null) return adminCardResult(400, "Ảnh thẻ không hợp lệ hoặc lớn hơn 8 KB.");
        if (DatabaseManager.cardExists(sid)) {
            return adminCardResult(409, "Mã sinh viên " + sid + " đã tồn tại trong hệ thống.");
        }
        String info = String.join("|", sid, fullName, dob, className, department);
        Map.Entry<Integer, String> mounted = mountCard(sid, info, DEFAULT_PIN, true, false);
        if (mounted.getKey() != 200) {
            return adminCardResult(mounted.getKey(), extractJsonString(mounted.getValue(), "message"));
        }
        Personalised chip = personaliseBlankCard(info, avatarBase64);
        if (chip.error != null) return adminCardResult(chip.status, chip.error);

        int saved = DatabaseManager.upsertCardAtomic(sid, fullName, dob, className, department, DEFAULT_PIN,
                false, 85, 0, chip.campusKey.modulusHex, chip.campusKey.exponentHex, chip.cipherHex,
                true, (int) initialBalance);
        if (saved != 1) {
            return adminCardResult(saved == 0 ? 409 : 500, saved == 0
                    ? "Mã sinh viên " + sid + " đã tồn tại trong hệ thống."
                    : "Đã ghi thẻ nhưng máy chủ chưa lưu được hồ sơ.");
        }
        String puk = chip.puk != null ? chip.puk : DatabaseManager.newPuk();
        if (!DatabaseManager.setCardPuk(sid, puk)) {
            return adminCardResult(500, "Đã ghi thẻ nhưng máy chủ chưa lưu được mã PUK.");
        }
        pendingChipPuk = null;
        DatabaseManager.updateWalletPublicKey(sid, chip.walletKey.modulusHex, chip.walletKey.exponentHex);
        DatabaseManager.setWalletPinHash(sid, DEFAULT_PIN);
        if (avatarBase64 != null && !avatarBase64.trim().isEmpty()) {
            DatabaseManager.saveCardAvatarBase64(sid, avatarBase64.trim());
        }
        if (sid.equalsIgnoreCase(virtualCard.activeCardId)) {
            virtualCard.ephemeralIssuance = false;
            virtualCard.saveActiveKeyPairsToCache();
            virtualCard.persistAvatarIfNeeded();
            virtualCard.reloadAcademicStatusFromDatabase();
        }
        DatabaseManager.insertAdminAuditLog(actor, role, "ISSUE_CARD", sid,
                "Phát hành thẻ mới: " + sid + " (" + fullName + ")");
        tapEventId = System.currentTimeMillis();
        return adminCardResult(200, "Đã phát hành thẻ cho " + fullName + " (" + sid + ")"
                + (ISSUE_TARGET_VIRTUAL.equals(where) ? " lên thẻ ảo mới, thẻ đang được chạm vào điện thoại trong Ví thẻ ảo" : " lên thẻ trắng trên đầu đọc PC/SC")
                + ". PIN mặc định: " + DEFAULT_PIN + ", sinh viên phải đổi PIN ở lần đăng nhập đầu. Mã PUK riêng của thẻ do máy chủ giữ; khi thẻ bị khóa, mở khóa trong Quản lý thẻ bằng mật khẩu quản trị.");
    }

    /**
     * Why the PC station must not unblock the card on the reader with its PUK, or null. The card must be one the
     * server issued, whose PUK it holds, and the password must be the admin's own.
     */
    static Map.Entry<Integer, String> readerUnblockError(AdminSession staff, String password) {
        if (!isCardOnReader()) return adminCardResult(409, "Chưa có thẻ trên đầu đọc.");
        String sid = readerStudentId();
        if (sid.isEmpty()) return adminCardResult(409, "Không nhận ra thẻ này: thẻ chưa được đăng ký cho sinh viên nào.");
        Map.Entry<Integer, String> denied = adminPasswordError(staff, password, sid);
        if (denied != null) return denied;
        if (!issuerPukOf(sid).matches("[0-9]{8}")) {
            return adminCardResult(409, "Máy chủ không lưu mã PUK của thẻ này. Hãy dùng chức năng Cấp lại thẻ.");
        }
        return null;
    }

    /**
     * Answer of an old card endpoint that changed the DB without the chip or without the admin password. The web
     * console and the student app no longer call it; 410 tells an old client which function replaced it.
     */
    private static void sendGone(HttpExchange exchange, String hint) throws IOException {
        sendJson(exchange, 410, "{\"success\":false,\"message\":\"Chức năng này đã được thay thế. " + escapeJson(hint) + "\"}");
    }

    /** Error of an admin PUK action whose password is not the admin's own, logged for the card; null when it is. */
    static Map.Entry<Integer, String> adminPasswordError(AdminSession staff, String password, String sid) {
        if (DatabaseManager.verifyAdminPassword(staff.username, password)) return null;
        DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "ADMIN_REAUTH_FAILED", sid,
                "Xác nhận mật khẩu quản trị thất bại khi thao tác PUK trên thẻ " + sid);
        return adminCardResult(403, "Mật khẩu quản trị không đúng.");
    }

    /**
     * PUK the bridge gave this card at issuance. A virtual card from before per-card PUKs gets one now, as its chip
     * does on first use; a PC/SC chip without one keeps "" so the action fails instead of spending a PUK try.
     */
    static String issuerPukOf(String sid) {
        String puk = DatabaseManager.getCardPuk(sid);
        if (puk.matches("[0-9]{8}") || cardReader.isAttached()) return puk;
        return DatabaseManager.getOrCreateCardPuk(sid);
    }

    /** Edits the profile on the student's card with the admin PUK, then in the DB. An empty photo keeps the old one. */
    static synchronized Map.Entry<Integer, String> updateCardInfo(String sid, String fullName, String dob,
                                                                 String className, String department, int trainingScore,
                                                                 String avatarBase64, String puk, String actor, String role) {
        String error = cardProfileError(sid, fullName, dob, className, department);
        if (error != null) return adminCardResult(400, error);
        if (trainingScore < 0 || trainingScore > 100) return adminCardResult(400, "Điểm rèn luyện phải từ 0 đến 100.");
        if (puk == null || !puk.matches("[0-9]{8}")) return adminCardResult(400, "Mã PUK phải gồm đúng 8 chữ số.");
        if (decodeAvatar(avatarBase64) == null) return adminCardResult(400, "Ảnh thẻ không hợp lệ hoặc lớn hơn 8 KB.");
        String status = DatabaseManager.getCardStatus(sid);
        if (status == null) return adminCardResult(404, "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(status)) return adminCardResult(409, "Thẻ đã bị thu hồi, không thể sửa hồ sơ.");
        if (DatabaseManager.isCardLocked(sid)) {
            return adminCardResult(409, "Thẻ đang bị khóa. Hãy mở khóa bằng PUK trước khi sửa hồ sơ.");
        }
        String mountError = putStudentCardOnReader(sid);
        if (mountError != null) return adminCardResult(409, mountError);

        boolean physical = cardReader.isAttached();
        try {
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX))) != 0x9000) {
                return adminCardResult(502, "Không chọn được SmartCampusApplet trên thẻ.");
            }
            int sw = extractSw(cardCommand(0x12, 0x02, puk.getBytes(StandardCharsets.UTF_8)));
            if (sw != 0x9000) return adminCardResult(403, pukFailureMessage(sw));
            String info = String.join("|", sid, fullName, dob, className, department);
            sw = extractSw(cardCommand(0x20, 0x00, info.getBytes(StandardCharsets.UTF_8)));
            if (sw != 0x9000) return adminCardResult(502, "Chưa ghi được hồ sơ lên thẻ. " + readerSwMessage(sw));
            byte[] cipher = cardCommand(0x21, 0x01, new byte[0]);
            String cipherHex = extractSw(cipher) == 0x9000 ? bytesToHex(stripSw(cipher)) : "";

            int[] flags = DatabaseManager.getCardAcademicFlags(sid);
            int saved = DatabaseManager.upsertCardAtomic(sid, fullName, dob, className, department, "",
                    false, trainingScore, flags != null ? flags[1] : 0, "", "", cipherHex, false);
            if (saved != 1) return adminCardResult(500, "Đã ghi hồ sơ lên thẻ nhưng máy chủ chưa lưu được.");
            if (sid.equalsIgnoreCase(virtualCard.activeCardId)) virtualCard.reloadAcademicStatusFromDatabase();

            String photoNote = "";
            if (avatarBase64 != null && !avatarBase64.trim().isEmpty()) {
                sw = writeChipAvatar(avatarBase64);
                if (sw == 0x9000) {
                    DatabaseManager.saveCardAvatarBase64(sid, avatarBase64.trim());
                } else {
                    photoNote = " Chưa ghi được ảnh mới lên thẻ. " + readerSwMessage(sw);
                }
            }
            DatabaseManager.insertAdminAuditLog(actor, role, "UPDATE_CARD", sid,
                    "Cập nhật hồ sơ thẻ: " + sid + " (" + fullName + ")");
            tapEventId = System.currentTimeMillis();
            return adminCardResult(photoNote.isEmpty() ? 200 : 502, "Đã cập nhật hồ sơ thẻ " + sid + "." + photoNote);
        } catch (Exception e) {
            if (physical) dropPcscReader();
            return adminCardResult(502, "Mất kết nối với thẻ. Hãy kiểm tra lại hồ sơ trên thẻ.");
        } finally {
            endCardSession(physical);
        }
    }

    /**
     * PUK action of the admin on the student's card. LOCK and UNBLOCK act on both applets and then the DB;
     * UNLOCK_WALLET only resets the wallet PIN.
     */
    static synchronized Map.Entry<Integer, String> pukCardAction(String sid, String puk, String action,
                                                                String actor, String role) {
        boolean lock = "LOCK".equals(action);
        boolean walletOnly = "UNLOCK_WALLET".equals(action);
        if (!lock && !walletOnly && !"UNBLOCK".equals(action)) return adminCardResult(400, "Thao tác không hợp lệ.");
        if (puk == null || !puk.matches("[0-9]{8}")) return adminCardResult(400, "Mã PUK phải gồm đúng 8 chữ số.");
        String status = DatabaseManager.getCardStatus(sid);
        if (status == null) return adminCardResult(404, "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(status)) {
            return adminCardResult(409, "Thẻ đã bị thu hồi vĩnh viễn. Vui lòng dùng chức năng Cấp lại thẻ mới.");
        }
        if (walletOnly && "EXPIRED".equals(status)) return adminCardResult(409, "Thẻ đã hết hạn, không mở khóa ví.");
        String mountError = putStudentCardOnReader(sid);
        if (mountError != null) return adminCardResult(409, mountError);

        boolean physical = cardReader.isAttached();
        byte[] pukBytes = puk.getBytes(StandardCharsets.UTF_8);
        String done = (lock ? "Đã khóa" : "Đã mở") + " thẻ sinh viên";
        String walletHint = lock ? "" : " Vui lòng dùng 'Mở khóa riêng ví'.";
        try {
            if (walletOnly) {
                if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                    return adminCardResult(502, "Không đọc được ví trên thẻ.");
                }
                int sw = extractSw(cardCommand(0x12, 0x00, pukBytes));
                if (sw != 0x9000) return adminCardResult(403, pukFailureMessage(sw));
                DatabaseManager.resetWalletPinTries(sid);
                return adminCardResult(200, "Đã mở khóa Ví riêng cho " + sid + " (PIN Ví và PIN Thẻ SV giữ nguyên).");
            }
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX))) != 0x9000) {
                return adminCardResult(502, "Không chọn được SmartCampusApplet trên thẻ.");
            }
            int sw = extractSw(cardCommand(0x12, lock ? 0x01 : 0x00, pukBytes));
            if (sw != 0x9000) return adminCardResult(403, pukFailureMessage(sw));
            // From here the campus applet has changed, so the DB follows it whatever the wallet answers.
            String walletError = null;
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                walletError = done + " nhưng không đọc được ví." + walletHint;
            } else {
                int walletSw = extractSw(cardCommand(0x12, lock ? 0x01 : 0x00, pukBytes));
                if (walletSw != 0x9000) {
                    walletError = done + " nhưng chưa " + (lock ? "khóa" : "mở") + " được ví: "
                            + pukFailureMessage(walletSw) + walletHint;
                }
            }
            boolean stored = syncPukLockState(sid, lock, actor, role);
            if (walletError != null) return adminCardResult(502, walletError);
            if (!stored) return adminCardResult(500, done + " và ví nhưng chưa lưu được trạng thái vào máy chủ.");
            return adminCardResult(200, (lock ? "Đã khóa thẻ " : "Đã mở thẻ ") + sid + " bằng PUK quản trị."
                    + (lock ? "" : " Sinh viên tiếp tục dùng mã PIN hiện tại."));
        } catch (Exception e) {
            if (physical) dropPcscReader();
            return adminCardResult(502, "Mất kết nối với thẻ. Hãy đặt lại thẻ và kiểm tra trạng thái.");
        } finally {
            endCardSession(physical);
        }
    }

    private static boolean syncPukLockState(String sid, boolean lock, String actor, String role) {
        boolean ok;
        if (lock) {
            ok = DatabaseManager.lockCardByPuk(sid, actor, role);
        } else {
            ok = DatabaseManager.unblockCardByPuk(sid);
            if (ok) {
                DatabaseManager.insertAdminAuditLog(actor, role, "UNBLOCK_BY_PUK", sid, "Mở khóa thẻ bằng PUK: " + sid);
            }
        }
        if (ok) virtualCard.syncCardLockStateFromServer(sid, lock, false);
        return ok;
    }


    // ===== Forgotten PIN: the card on the reader + a one-time code sent to the student's email =====

    /** Sends one email; tests swap it for a list. */
    interface MailTransport {
        void send(String to, String subject, String body) throws IOException;
    }

    static final MailTransport DEFAULT_MAIL_TRANSPORT = MailSender::sendConfigured;
    static volatile MailTransport mailTransport = DEFAULT_MAIL_TRANSPORT;

    private static final long PIN_RESET_OTP_TTL_MS = 5L * 60L * 1000L;
    private static final int PIN_RESET_OTP_TRIES = 3;
    private static final int PIN_RESET_MAX_PER_DAY = 3;

    /** A code that was sent and not used yet. Only its salted hash is kept. */
    static final class PinReset {
        final String studentId;
        final boolean wallet;
        final byte[] salt;
        final byte[] otpHash;
        volatile long expiresAtMs;
        int triesLeft = PIN_RESET_OTP_TRIES;

        PinReset(String studentId, boolean wallet, byte[] salt, byte[] otpHash, long expiresAtMs) {
            this.studentId = studentId;
            this.wallet = wallet;
            this.salt = salt;
            this.otpHash = otpHash;
            this.expiresAtMs = expiresAtMs;
        }
    }

    static final Map<String, PinReset> pendingPinResets = new ConcurrentHashMap<>();

    private static Map.Entry<Integer, String> resetResult(int status, String errorCode, String message) {
        return Map.entry(status, "{\"ok\":false,\"errorCode\":\"" + errorCode + "\",\"message\":\""
                + escapeJson(message) + "\"}");
    }

    private static byte[] otpHash(byte[] salt, String otp) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            md.update(otp.getBytes(StandardCharsets.UTF_8));
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 0) return "***";
        return email.charAt(0) + "***" + email.substring(at);
    }

    /**
     * Null when the card on the reader is the registered card of sid: it signs a fresh challenge with the key on
     * file. Otherwise the refusal. A card the counter locked does not sign, so it is sent back to the counter.
     */
    private static Map.Entry<Integer, String> pinResetCardError(String sid) {
        return cardProofError(sid, WALLET_COUNTER_LOCK_MESSAGE);
    }

    /** As pinResetCardError, with the refusal to show for a card the counter locked. */
    private static Map.Entry<Integer, String> cardProofError(String sid, String counterLockMessage) {
        if (!isCardOnReader()) return resetResult(409, "NO_CARD", "Hãy đặt thẻ sinh viên của bạn lên đầu đọc rồi thử lại.");
        if (!sid.equalsIgnoreCase(readerStudentId())) {
            return resetResult(409, "CARD_MISMATCH", "Thẻ trên đầu đọc không phải thẻ của " + sid + ". Hãy đặt đúng thẻ của bạn.");
        }
        if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX))) != 0x9000) {
            return resetResult(502, "CARD_ERROR", "Không đọc được thẻ. Hãy đặt lại thẻ và thử lại.");
        }
        byte[] challenge = new byte[16];
        SECURE_RANDOM.nextBytes(challenge);
        byte[] resp = transmitAndTraceInspect(new CommandAPDU(0x80, 0x14, 0, 0, challenge, 256).getBytes());
        int sw = extractSw(resp);
        if (sw == 0x6983) {
            return resetResult(403, "CARD_ADMIN_LOCKED", counterLockMessage);
        }
        if (sw != 0x9000 || !verifyCardSignature(sid, challenge, Arrays.copyOf(resp, resp.length - 2))) {
            return resetResult(403, "CARD_PROOF_FAILED", "Thẻ trên đầu đọc không khớp với thẻ đã đăng ký.");
        }
        return null;
    }

    private static final String WALLET_COUNTER_LOCK_MESSAGE =
            "Thẻ đang bị khóa tại quầy nên không tự đặt lại PIN được. Hãy mang thẻ đến quầy Tài vụ để cán bộ mở khóa.";

    /** Checks the card and sends a 6-digit code to the student's email. scope is CARD or WALLET. */
    static synchronized Map.Entry<Integer, String> startPinReset(String sid, String scope) {
        if (sid.isEmpty()) return resetResult(400, "MISSING_STUDENT_ID", "Thiếu mã sinh viên.");
        if (!"CARD".equals(scope) && !"WALLET".equals(scope)) {
            return resetResult(400, "INVALID_SCOPE", "Chỉ đặt lại được PIN Thẻ SV hoặc PIN Ví.");
        }
        String status = DatabaseManager.getCardStatus(sid);
        if (status == null) return resetResult(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(status) || "EXPIRED".equals(status)) {
            return resetResult(403, "CARD_" + status, blockedCardMessage(status));
        }
        String canonical = DatabaseManager.resolveCanonicalStudentId(sid);
        if (canonical == null || canonical.isEmpty()) canonical = sid;
        String email = DatabaseManager.getCardEmail(canonical);
        if (email.isEmpty()) {
            return resetResult(409, "NO_EMAIL", "Thẻ chưa đăng ký email nhận mã. Hãy đến quầy Tài vụ để cập nhật email.");
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        if (DatabaseManager.countStudentAuditSince(canonical, "PIN_RESET_OTP_SENT", nowSec - 86400L) >= PIN_RESET_MAX_PER_DAY) {
            return resetResult(429, "TOO_MANY_RESETS", "Đã gửi " + PIN_RESET_MAX_PER_DAY
                    + " mã trong 24 giờ qua. Hãy thử lại sau hoặc đến quầy Tài vụ.");
        }
        boolean physical = cardReader.isAttached();
        try {
            Map.Entry<Integer, String> cardError = pinResetCardError(canonical);
            if (cardError != null) return cardError;
        } finally {
            endCardSession(physical);
        }

        String otp = String.format("%06d", SECURE_RANDOM.nextInt(1_000_000));
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        boolean wallet = "WALLET".equals(scope);
        String what = wallet ? "PIN Ví" : "PIN Thẻ SV";
        String info = DatabaseManager.findCardInfoByStudentId(canonical);
        String name = info.contains("|") ? info.split("\\|", -1)[1].trim() : "";
        String body = "Mã xác minh: " + otp + "\n\n"
                + "Xin chào " + (name.isEmpty() ? canonical : name) + ",\n\n"
                + "Bạn vừa yêu cầu đặt lại mã " + what + " của thẻ sinh viên " + canonical + ".\n"
                + "Mã có hiệu lực 5 phút, nhập sai 3 lần sẽ bị hủy.\n\n"
                + "Không đưa mã này cho bất kỳ ai, kể cả cán bộ nhà trường.\n"
                + "Nếu không phải bạn yêu cầu, hãy bỏ qua email này và báo ngay cho quầy Tài vụ.\n";
        try {
            mailTransport.send(email, "Mã xác minh đặt lại " + what + " - Smart Student ID", body);
        } catch (MailSender.NotConfiguredException e) {
            return resetResult(503, "MAIL_NOT_CONFIGURED", "Máy chủ chưa cấu hình gửi email. Hãy báo quầy Tài vụ.");
        } catch (Exception e) {
            System.err.println("[PIN reset] Mail to " + maskEmail(email) + " failed: " + e.getMessage());
            return resetResult(502, "MAIL_FAILED", "Chưa gửi được email. Hãy thử lại sau ít phút.");
        }
        byte[] idBytes = new byte[16];
        SECURE_RANDOM.nextBytes(idBytes);
        String resetId = bytesToHex(idBytes);
        long nowMs = System.currentTimeMillis();
        pendingPinResets.entrySet().removeIf(e -> nowMs > e.getValue().expiresAtMs
                || e.getValue().studentId.equalsIgnoreCase(sid));
        pendingPinResets.put(resetId, new PinReset(canonical, wallet, salt, otpHash(salt, otp), nowMs + PIN_RESET_OTP_TTL_MS));
        DatabaseManager.insertAdminAuditLog(canonical, "STUDENT", "PIN_RESET_OTP_SENT", canonical,
                "Gửi mã đặt lại " + what + " tới " + maskEmail(email));
        return Map.entry(200, "{\"ok\":true,\"resetId\":\"" + resetId + "\",\"maskedEmail\":\""
                + escapeJson(maskEmail(email)) + "\",\"expiresInSeconds\":" + (PIN_RESET_OTP_TTL_MS / 1000L)
                + ",\"message\":\"" + escapeJson("Đã gửi mã 6 số tới " + maskEmail(email) + ".") + "\"}");
    }

    /** Checks the code and sets the new PIN on the card with the card's PUK, which stays on the server. */
    static synchronized Map.Entry<Integer, String> confirmPinReset(String resetId, String otp, String newPin) {
        PinReset reset = resetId.isEmpty() ? null : pendingPinResets.get(resetId);
        if (reset == null || System.currentTimeMillis() > reset.expiresAtMs) {
            if (reset != null) pendingPinResets.remove(resetId);
            return resetResult(410, "RESET_EXPIRED", "Mã đã hết hạn hoặc đã dùng. Hãy yêu cầu mã mới.");
        }
        if (!newPin.matches(CARD_PIN_PATTERN)) return resetResult(400, "INVALID_PIN", "Mã PIN mới phải gồm đúng 6 chữ số.");
        if (DEFAULT_PIN.equals(newPin)) {
            return resetResult(400, "WEAK_PIN", "Không dùng lại mã PIN mặc định 123456. Hãy chọn mã PIN khác.");
        }
        if (!otp.matches("[0-9]{6}") || !MessageDigest.isEqual(reset.otpHash, otpHash(reset.salt, otp))) {
            reset.triesLeft--;
            if (reset.triesLeft <= 0) {
                pendingPinResets.remove(resetId);
                return resetResult(429, "OTP_LOCKED", "Nhập sai mã quá 3 lần. Hãy yêu cầu mã mới.");
            }
            return Map.entry(400, "{\"ok\":false,\"errorCode\":\"OTP_INVALID\",\"triesLeft\":" + reset.triesLeft
                    + ",\"message\":\"" + escapeJson("Mã xác minh không đúng, còn " + reset.triesLeft + " lần thử.") + "\"}");
        }
        String sid = reset.studentId;
        String status = DatabaseManager.getCardStatus(sid);
        if ("REVOKED".equals(status) || "EXPIRED".equals(status)) {
            pendingPinResets.remove(resetId);
            return resetResult(403, "CARD_" + status, blockedCardMessage(status));
        }
        String puk = issuerPukOf(sid);
        if (!puk.matches("[0-9]{8}")) {
            return resetResult(409, "NO_PUK", "Máy chủ không có mã PUK của thẻ này. Hãy đến quầy Tài vụ để cấp lại thẻ.");
        }
        boolean physical = cardReader.isAttached();
        int sw;
        try {
            Map.Entry<Integer, String> cardError = pinResetCardError(sid);
            if (cardError != null) return cardError;
            if (reset.wallet && extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                return resetResult(502, "CARD_ERROR", "Không đọc được ví trên thẻ. Hãy đặt lại thẻ và thử lại.");
            }
            byte[] data = (puk + newPin).getBytes(StandardCharsets.UTF_8);
            sw = extractSw(cardCommand(0x12, 0x03, data));
            Arrays.fill(data, (byte) 0);
        } finally {
            endCardSession(physical);
        }
        if (sw == 0x6985) {
            pendingPinResets.remove(resetId);
            return resetResult(403, "CARD_ADMIN_LOCKED", WALLET_COUNTER_LOCK_MESSAGE);
        }
        if (sw != 0x9000) {
            return resetResult(502, "CARD_REFUSED", "Thẻ chưa đặt được PIN mới (" + String.format("%04X", sw)
                    + "). Hãy đến quầy Tài vụ.");
        }
        // The code is used up only now, so a lost connection to the card can be tried again with it
        pendingPinResets.remove(resetId);
        if (reset.wallet) DatabaseManager.setWalletPinHash(sid, newPin);
        boolean stored = DatabaseManager.completePinReset(sid, reset.wallet);
        String what = reset.wallet ? "PIN Ví" : "PIN Thẻ SV";
        String email = DatabaseManager.getCardEmail(sid);
        try {
            mailTransport.send(email, "Mã " + what + " vừa được đặt lại - Smart Student ID",
                    "Mã " + what + " của thẻ sinh viên " + sid + " vừa được đặt lại lúc "
                            + new java.text.SimpleDateFormat("HH:mm dd/MM/yyyy").format(new java.util.Date()) + ".\n\n"
                            + "Nếu không phải bạn, hãy mang giấy tờ đến quầy Tài vụ ngay để khóa thẻ.\n");
        } catch (Exception e) {
            System.err.println("[PIN reset] Notice to " + maskEmail(email) + " failed: " + e.getMessage());
        }
        return Map.entry(200, "{\"ok\":true,\"dbUpdated\":" + stored
                + ",\"message\":\"" + escapeJson("Đã đặt " + what + " mới. Hãy dùng mã này từ lần sau.") + "\"}");
    }


    // ===== Email for the reset code: the logged-in student proves the card, the PIN and the new address =====

    private static final int EMAIL_CHANGE_MAX_PER_DAY = 3;

    /** A new address waiting for the code sent to it. Only the code's salted hash is kept. */
    static final class EmailChange {
        final String studentId;
        final String newEmail;
        final byte[] salt;
        final byte[] otpHash;
        volatile long expiresAtMs;
        int triesLeft = PIN_RESET_OTP_TRIES;

        EmailChange(String studentId, String newEmail, byte[] salt, byte[] otpHash, long expiresAtMs) {
            this.studentId = studentId;
            this.newEmail = newEmail;
            this.salt = salt;
            this.otpHash = otpHash;
            this.expiresAtMs = expiresAtMs;
        }
    }

    static final Map<String, EmailChange> pendingEmailChanges = new ConcurrentHashMap<>();

    /**
     * Checks the student's card and PIN on the reader, then sends a code to the new address. The email is the way
     * back into a forgotten PIN, so an unlocked phone alone is not enough to change it.
     */
    static synchronized Map.Entry<Integer, String> startEmailChange(String sid, String pin, String newEmail) {
        if (sid.isEmpty()) return resetResult(400, "MISSING_STUDENT_ID", "Thiếu mã sinh viên.");
        String clean = newEmail == null ? "" : newEmail.trim().toLowerCase(Locale.ROOT);
        if (clean.length() > 120 || !MailSender.isPlainAddress(clean)) {
            return resetResult(400, "INVALID_EMAIL", "Email không hợp lệ. Hãy nhập dạng ten@gmail.com.");
        }
        if (!pin.matches(CARD_PIN_PATTERN)) return resetResult(400, "INVALID_PIN", "Mã PIN Thẻ SV gồm đúng 6 chữ số.");
        String status = DatabaseManager.getCardStatus(sid);
        if (status == null) return resetResult(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên " + sid + ".");
        if ("REVOKED".equals(status) || "EXPIRED".equals(status)) {
            return resetResult(403, "CARD_" + status, blockedCardMessage(status));
        }
        if ("PIN_LOCKED".equals(status)) {
            return resetResult(403, "CARD_PIN_LOCKED", "Thẻ đang bị khóa PIN. Hãy dùng \"Quên mã PIN?\" để mở lại trước.");
        }
        String canonical = DatabaseManager.resolveCanonicalStudentId(sid);
        if (canonical == null || canonical.isEmpty()) canonical = sid;
        if (clean.equals(DatabaseManager.getCardEmail(canonical))) {
            return resetResult(400, "SAME_EMAIL", "Đây đã là email nhận mã của bạn.");
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        if (DatabaseManager.countStudentAuditSince(canonical, "EMAIL_CHANGE_OTP_SENT", nowSec - 86400L) >= EMAIL_CHANGE_MAX_PER_DAY) {
            return resetResult(429, "TOO_MANY_CHANGES", "Đã gửi " + EMAIL_CHANGE_MAX_PER_DAY
                    + " mã đổi email trong 24 giờ qua. Hãy thử lại sau.");
        }
        boolean physical = cardReader.isAttached();
        try {
            Map.Entry<Integer, String> cardError = cardProofError(canonical,
                    "Thẻ đang bị khóa tại quầy nên không đổi email được. Hãy đến quầy Tài vụ.");
            if (cardError != null) return cardError;
            byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
            int sw = extractSw(cardCommand(0x10, 0x00, pinBytes));
            Arrays.fill(pinBytes, (byte) 0);
            if ((sw & 0xFFF0) == 0x63C0) {
                return Map.entry(403, "{\"ok\":false,\"errorCode\":\"PIN_WRONG\",\"triesLeft\":" + (sw & 0x0F)
                        + ",\"message\":\"" + escapeJson("Mã PIN Thẻ SV không đúng, còn " + (sw & 0x0F) + " lần thử.") + "\"}");
            }
            if (sw == 0x6983) {
                if ("ACTIVE".equals(DatabaseManager.getCardStatus(canonical))) DatabaseManager.updateCardLockState(canonical, true);
                return resetResult(403, "CARD_PIN_LOCKED", "Thẻ đã bị khóa PIN. Hãy dùng \"Quên mã PIN?\" để mở lại.");
            }
            if (sw != 0x9000) return resetResult(502, "CARD_ERROR", "Không kiểm tra được mã PIN trên thẻ. Hãy thử lại.");
        } finally {
            endCardSession(physical);
        }

        String otp = String.format("%06d", SECURE_RANDOM.nextInt(1_000_000));
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        String info = DatabaseManager.findCardInfoByStudentId(canonical);
        String name = info.contains("|") ? info.split("\\|", -1)[1].trim() : "";
        String body = "Mã xác minh: " + otp + "\n\n"
                + "Xin chào " + (name.isEmpty() ? canonical : name) + ",\n\n"
                + "Bạn vừa yêu cầu dùng email này để nhận mã đặt lại PIN của thẻ sinh viên " + canonical + ".\n"
                + "Mã có hiệu lực 5 phút, nhập sai 3 lần sẽ bị hủy.\n\n"
                + "Không đưa mã này cho bất kỳ ai. Nếu không phải bạn yêu cầu, hãy bỏ qua email này.\n";
        try {
            mailTransport.send(clean, "Mã xác minh đổi email - Smart Student ID", body);
        } catch (MailSender.NotConfiguredException e) {
            return resetResult(503, "MAIL_NOT_CONFIGURED", "Máy chủ chưa cấu hình gửi email. Hãy báo quầy Tài vụ.");
        } catch (Exception e) {
            System.err.println("[Email change] Mail to " + maskEmail(clean) + " failed: " + e.getMessage());
            return resetResult(502, "MAIL_FAILED", "Chưa gửi được email tới địa chỉ này. Hãy kiểm tra lại email.");
        }
        byte[] idBytes = new byte[16];
        SECURE_RANDOM.nextBytes(idBytes);
        String changeId = bytesToHex(idBytes);
        long nowMs = System.currentTimeMillis();
        String owner = canonical;
        pendingEmailChanges.entrySet().removeIf(e -> nowMs > e.getValue().expiresAtMs
                || e.getValue().studentId.equalsIgnoreCase(owner));
        pendingEmailChanges.put(changeId, new EmailChange(canonical, clean, salt, otpHash(salt, otp), nowMs + PIN_RESET_OTP_TTL_MS));
        DatabaseManager.insertAdminAuditLog(canonical, "STUDENT", "EMAIL_CHANGE_OTP_SENT", canonical,
                "Gửi mã xác minh tới email mới " + maskEmail(clean));
        return Map.entry(200, "{\"ok\":true,\"changeId\":\"" + changeId + "\",\"maskedEmail\":\""
                + escapeJson(maskEmail(clean)) + "\",\"expiresInSeconds\":" + (PIN_RESET_OTP_TTL_MS / 1000L)
                + ",\"message\":\"" + escapeJson("Đã gửi mã 6 số tới " + maskEmail(clean) + ".") + "\"}");
    }

    /** Stores the new address once its code is right, and tells the old address. sessionSid is the token's student. */
    static synchronized Map.Entry<Integer, String> confirmEmailChange(String sessionSid, String changeId, String otp) {
        EmailChange change = changeId.isEmpty() ? null : pendingEmailChanges.get(changeId);
        if (change == null || System.currentTimeMillis() > change.expiresAtMs) {
            if (change != null) pendingEmailChanges.remove(changeId);
            return resetResult(410, "CHANGE_EXPIRED", "Mã đã hết hạn hoặc đã dùng. Hãy gửi mã mới.");
        }
        if (!change.studentId.equalsIgnoreCase(sessionSid)) {
            return resetResult(403, "FORBIDDEN", "Chỉ đổi được email của chính mình.");
        }
        if (!otp.matches("[0-9]{6}") || !MessageDigest.isEqual(change.otpHash, otpHash(change.salt, otp))) {
            change.triesLeft--;
            if (change.triesLeft <= 0) {
                pendingEmailChanges.remove(changeId);
                return resetResult(429, "OTP_LOCKED", "Nhập sai mã quá 3 lần. Hãy gửi mã mới.");
            }
            return Map.entry(400, "{\"ok\":false,\"errorCode\":\"OTP_INVALID\",\"triesLeft\":" + change.triesLeft
                    + ",\"message\":\"" + escapeJson("Mã xác minh không đúng, còn " + change.triesLeft + " lần thử.") + "\"}");
        }
        pendingEmailChanges.remove(changeId);
        String sid = change.studentId;
        String oldEmail = DatabaseManager.getCardEmail(sid);
        if (!DatabaseManager.setCardEmail(sid, change.newEmail)) {
            return resetResult(500, "DB_ERROR", "Chưa lưu được email. Hãy thử lại.");
        }
        DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "EMAIL_CHANGED", sid, "Sinh viên đổi email nhận mã "
                + (oldEmail.isEmpty() ? "(chưa có)" : maskEmail(oldEmail)) + " sang " + maskEmail(change.newEmail));
        if (!oldEmail.isEmpty()) {
            try {
                mailTransport.send(oldEmail, "Email nhận mã vừa được đổi - Smart Student ID",
                        "Email nhận mã đặt lại PIN của thẻ sinh viên " + sid + " vừa được đổi sang "
                                + maskEmail(change.newEmail) + " lúc "
                                + new java.text.SimpleDateFormat("HH:mm dd/MM/yyyy").format(new java.util.Date()) + ".\n\n"
                                + "Từ nay mã đặt lại PIN sẽ gửi tới email mới, không gửi về địa chỉ này nữa.\n"
                                + "Nếu không phải bạn đổi, hãy mang giấy tờ đến quầy Tài vụ ngay để khóa thẻ.\n");
            } catch (Exception e) {
                System.err.println("[Email change] Notice to " + maskEmail(oldEmail) + " failed: " + e.getMessage());
            }
        }
        return Map.entry(200, "{\"ok\":true,\"email\":\"" + escapeJson(change.newEmail) + "\",\"message\":\""
                + escapeJson("Đã đổi email nhận mã thành " + change.newEmail + ".") + "\"}");
    }

    /** Re-issues the student onto a blank card: the PC/SC one on the reader, or else a new virtual card. */
    static synchronized Map.Entry<Integer, String> reissueCardOnReader(String sid, String actor, String role) {
        if (cardReader.isAttached()) return writeBlankChip(sid, actor, role);
        String info = DatabaseManager.findCardInfoByStudentId(sid);
        if (info.isEmpty()) return writeError(404, "Không tìm thấy hồ sơ sinh viên " + sid + ".");
        String canonical = info.split("\\|", -1)[0];
        Map.Entry<Integer, String> mounted = mountCard(canonical, info, DEFAULT_PIN, false, true);
        if (mounted.getKey() != 200) return writeError(mounted.getKey(), extractJsonString(mounted.getValue(), "message"));
        return writeOntoBlankCard(canonical, info, actor, role);
    }

    /** New key pair in the selected applet, or null when the chip does not give one. Needs the PIN of the applet. */
    private static DatabaseManager.CardPublicKeyRecord generateChipKey() {
        byte[] modulus = cardCommand(0x13, 0x00, new byte[0]);
        byte[] exponent = cardCommand(0x13, 0x02, new byte[0]);
        if (extractSw(modulus) != 0x9000 || extractSw(exponent) != 0x9000) return null;
        return new DatabaseManager.CardPublicKeyRecord(bytesToHex(stripSw(modulus)), bytesToHex(stripSw(exponent)));
    }

    /** Status word of the first chunk the chip refused, or 9000. No photo is written as one empty chunk, which clears it. */
    private static int writeChipAvatar(String avatarBase64) {
        byte[] avatar;
        try {
            avatar = avatarBase64 == null ? new byte[0] : Base64.getDecoder().decode(avatarBase64.trim());
        } catch (IllegalArgumentException e) {
            avatar = new byte[0];
        }
        if (avatar.length == 0) return extractSw(cardCommand(0x22, 0x00, avatar));
        for (int offset = 0; offset < avatar.length; offset += 240) {
            byte[] chunk = Arrays.copyOfRange(avatar, offset, Math.min(offset + 240, avatar.length));
            int sw = extractSw(transmitApdu(new CommandAPDU(0x80, 0x22, offset >> 8, offset & 0xFF, chunk).getBytes()));
            if (sw != 0x9000) return sw;
        }
        return 0x9000;
    }

    /**
     * One action of the PC station on the campus applet of the card in the reader: STATUS, AUTH, READ, WRITE,
     * CHANGE_PIN or UNBLOCK. AUTH needs no PIN: the card signs a random challenge and the signature must match the
     * public key registered for its student, which a copy without the private key cannot do. The last SELECT ends the PIN session and gives the tries left shown on the page.
     */
    private static synchronized String operateReaderCard(String action, String pin, String newPin, String puk,
                                                         String[] profile, String actor, String role) {
        String inputError = readerInputError(action, pin, newPin, puk, profile);
        if (inputError != null) return readerCardJson(false, inputError, 0, null, "", null, false);

        if (!isCardOnReader()) {
            return readerCardJson(false, "Chưa có thẻ trên đầu đọc.", 0, null, "", null, false);
        }
        boolean physical = cardReader.isAttached();
        byte[] select = transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
        if (physical && !cardReader.isAttached()) {
            return readerCardJson(false, "Mất kết nối với thẻ trên đầu đọc.", 0, null, "", null, false);
        }
        if (extractSw(select) != 0x9000 || select.length < 4) {
            return readerCardJson(false, "Không chọn được SmartCampusApplet trên thẻ.", extractSw(select), null, "", null, false);
        }
        boolean hasProfile = select[1] != 0;

        int sw = 0x9000;
        boolean ok = false;
        boolean dbUpdated = false;
        String message = "";
        String sid = readerStudentId();
        String[] shown = null;
        byte[] challenge = null;
        byte[] signature = new byte[0];
        work:
        try {
            if ("STATUS".equals(action)) {
                ok = true;
                message = "Đã đọc trạng thái thẻ.";
                break work;
            }
            if ("AUTH".equals(action)) {
                if (sid.isEmpty()) {
                    message = "Không nhận ra thẻ này: khóa công khai của thẻ chưa được đăng ký cho sinh viên nào.";
                    break work;
                }
                challenge = new byte[16];
                SECURE_RANDOM.nextBytes(challenge);
                byte[] resp = transmitAndTraceInspect(new CommandAPDU(0x80, 0x14, 0, 0, challenge, 256).getBytes());
                sw = extractSw(resp);
                if (sw != 0x9000) {
                    message = "Thẻ chưa ký được chuỗi ngẫu nhiên. " + readerSwMessage(sw);
                    break work;
                }
                signature = Arrays.copyOf(resp, resp.length - 2);
                if (!verifyCardSignature(sid, challenge, signature)) {
                    message = "Chữ ký không khớp khóa công khai đã đăng ký của " + sid + ". Đây không phải thẻ đã cấp.";
                    DatabaseManager.recordApduTransaction(sid, "RSA_AUTH_FAILED", 0x0014,
                            "Xác thực thẻ tại trạm PC thất bại: thẻ không khớp với thẻ đã đăng ký", bytesToHex(signature));
                    break work;
                }
                String cardStatus = DatabaseManager.getCardStatus(sid);
                ok = !"REVOKED".equals(cardStatus) && !"EXPIRED".equals(cardStatus);
                message = ok ? "Thẻ thật: chữ ký khớp khóa công khai đã đăng ký của " + sid + "."
                        : "Chữ ký đúng nhưng không được dùng thẻ này. " + blockedCardMessage(cardStatus);
                break work;
            }
            if ("UNBLOCK".equals(action)) {
                sw = extractSw(cardCommand(0x12, 0x00, puk.getBytes(StandardCharsets.UTF_8)));
                if (sw != 0x9000) {
                    message = (sw & 0xFFF0) == 0x63C0 ? "Mã PUK không đúng, còn " + (sw & 0x0F) + " lần thử."
                            : sw == 0x6984 ? "Mã PUK đã bị khóa vì nhập sai quá số lần cho phép."
                            : sw == 0x6985 ? "Thẻ đã bị thu hồi hoặc chưa được cá nhân hóa mã PUK, không thể mở khóa." : readerSwMessage(sw);
                    break work;
                }
                ok = true;
                message = "Đã mở khóa thẻ. Sinh viên tiếp tục dùng mã PIN hiện tại.";
            }

            // Unblocking keeps the student's PIN, which the counter does not know, so the profile is not read
            int pinSw = "UNBLOCK".equals(action) ? 0x9000
                    : extractSw(cardCommand(0x10, 0x00, pin.getBytes(StandardCharsets.UTF_8)));
            if (pinSw != 0x9000) {
                sw = pinSw;
                ok = false;
                message = (sw & 0xFFF0) == 0x63C0 ? "Sai mã PIN, còn " + (sw & 0x0F) + " lần thử."
                        : sw == 0x6983 ? "Thẻ đang bị khóa PIN. Hãy mở khóa bằng PUK." : readerSwMessage(sw);
                break work;
            }
            if (hasProfile && !"UNBLOCK".equals(action)) {
                byte[] resp = cardCommand(0x21, 0x00, new byte[0]);
                if (extractSw(resp) != 0x9000) {
                    sw = extractSw(resp);
                    ok = false;
                    message = "Không đọc được hồ sơ trên thẻ. " + readerSwMessage(sw);
                    break work;
                }
                String info = new String(resp, 0, resp.length - 2, StandardCharsets.UTF_8);
                if (info.contains("|")) {
                    shown = Arrays.copyOf(info.split("\\|", -1), 5);
                    if (physical) sid = shown[0].trim();
                }
            }
            if ("READ".equals(action)) {
                ok = true;
                message = shown != null ? "PIN đúng. Đã đọc hồ sơ trên thẻ."
                        : hasProfile ? "PIN đúng. Dữ liệu trên thẻ không phải hồ sơ sinh viên."
                        : "PIN đúng. Thẻ chưa có hồ sơ.";
                break work;
            }

            boolean writing = "WRITE".equals(action);
            if (writing) {
                if (!sid.isEmpty() && !sid.equalsIgnoreCase(profile[0])) {
                    message = "Thẻ trên đầu đọc là của " + sid + ". Không thể đổi sang mã sinh viên khác, hãy đọc lại thẻ.";
                    break work;
                }
                if (sid.isEmpty()) sid = profile[0];
            }
            // A chip is trusted to change a student's DB row only when it holds the key registered for that student.
            boolean registered = !physical
                    || (!sid.isEmpty() && isSameKey(readChipPublicKey(), DatabaseManager.getCardPublicKey(sid)));
            String status = registered && !sid.isEmpty() ? DatabaseManager.getCardStatus(sid) : null;
            if (!"UNBLOCK".equals(action) && ("REVOKED".equals(status) || "EXPIRED".equals(status))) {
                message = blockedCardMessage(status);
                break work;
            }

            if ("UNBLOCK".equals(action)) {
                // The virtual card has already stored its own unblock.
                dbUpdated = registered && status != null && (!physical || DatabaseManager.unblockCardByPuk(sid));
                if (dbUpdated) {
                    DatabaseManager.insertAdminAuditLog(actor, role, "UNBLOCK_BY_PUK", sid, "Mở khóa thẻ bằng PUK: " + sid);
                }
            } else if (writing) {
                byte[] data = String.join("|", profile).getBytes(StandardCharsets.UTF_8);
                sw = extractSw(cardCommand(0x20, 0x00, data));
                if (sw != 0x9000) {
                    message = "Chưa ghi được hồ sơ lên thẻ. " + readerSwMessage(sw);
                    break work;
                }
                byte[] readBack = cardCommand(0x21, 0x00, new byte[0]);
                if (extractSw(readBack) != 0x9000
                        || !Arrays.equals(data, Arrays.copyOf(readBack, readBack.length - 2))) {
                    sw = extractSw(readBack);
                    message = "Đã ghi nhưng đọc lại không khớp. Hãy đọc lại thẻ để kiểm tra.";
                    break work;
                }
                ok = true;
                shown = profile;
                message = "Đã ghi hồ sơ lên thẻ và đọc lại đúng.";
                dbUpdated = registered && status != null
                        && (!physical || syncChipProfileToDb(sid, profile));
                if (dbUpdated) {
                    DatabaseManager.insertAdminAuditLog(actor, role, "UPDATE_CARD", sid,
                            "Ghi hồ sơ lên thẻ tại trạm PC: " + sid);
                }
            } else {
                sw = extractSw(cardCommand(0x11, 0x00, changePinData(pin, newPin)));
                if (sw != 0x9000) {
                    message = "Chưa đổi được PIN. " + readerSwMessage(sw);
                    break work;
                }
                ok = true;
                message = "Đã đổi PIN của thẻ.";
                // Changing the PIN re-encrypts the profile, so the stored ciphertext changes too.
                dbUpdated = registered && status != null && DatabaseManager.markPinChanged(sid)
                        && (!physical || syncChipProfileToDb(sid, new String[]{sid, "", "", "", ""}));
            }
            if (!dbUpdated) {
                message += registered && "REVOKED".equals(status)
                        ? " Thẻ này đã bị thu hồi, hệ thống vẫn giữ trạng thái thu hồi."
                        : registered && status != null ? " Cơ sở dữ liệu chưa cập nhật được, hãy đọc lại thẻ."
                        : " Cơ sở dữ liệu chưa cập nhật vì thẻ này chưa được đăng ký"
                                + (sid.isEmpty() ? "." : " cho " + sid + ".");
            }
        } catch (Exception e) {
            if (physical) dropPcscReader();
            ok = false;
            message = "Mất kết nối với thẻ. Hãy đọc lại thẻ để kiểm tra kết quả.";
        }
        byte[] end = null;
        if (!physical || cardReader.isAttached()) {
            end = transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
            if ((physical && !cardReader.isAttached()) || extractSw(end) != 0x9000 || end.length < 4) end = null;
        }
        String json = readerCardJson(ok, message, sw, end, sid, shown, dbUpdated);
        return challenge == null ? json : json.substring(0, json.length() - 1)
                + ",\"challengeHex\":\"" + bytesToHex(challenge)
                + "\",\"signatureHex\":\"" + bytesToHex(signature) + "\"}";
    }

    /** Why the request must not reach the card, or null. A badly typed PIN or PUK never uses up a try. */
    private static String readerInputError(String action, String pin, String newPin, String puk, String[] profile) {
        if ("STATUS".equals(action) || "AUTH".equals(action)) return null;
        if ("UNBLOCK".equals(action)) {
            return puk.matches("[0-9]{8}") ? null : "Mã PUK phải gồm đúng 8 chữ số.";
        }
        if (!"READ".equals(action) && !"WRITE".equals(action) && !"CHANGE_PIN".equals(action)) {
            return "Thao tác không hợp lệ.";
        }
        if (!pin.matches(CARD_PIN_PATTERN)) return "Mã PIN hiện tại phải gồm đúng 6 chữ số.";
        if ("CHANGE_PIN".equals(action)) {
            if (!newPin.matches(CARD_PIN_PATTERN)) return "Mã PIN mới phải gồm đúng 6 chữ số.";
            return newPin.equals(pin) ? "Mã PIN mới phải khác mã PIN hiện tại." : null;
        }
        if ("WRITE".equals(action)) {
            if (!profile[0].matches("[a-zA-Z0-9_-]{4,20}")) return "Mã sinh viên gồm 4 đến 20 chữ cái, chữ số, dấu _ hoặc -.";
            for (String value : profile) {
                if (value.isEmpty()) return "Hãy nhập đủ 5 thông tin của hồ sơ.";
                if (value.matches("(?s).*[|\\p{Cntrl}].*")) return "Thông tin hồ sơ không được chứa ký tự |.";
            }
            try {
                java.time.LocalDate.parse(profile[2], java.time.format.DateTimeFormatter.ofPattern("dd/MM/uuuu")
                        .withResolverStyle(java.time.format.ResolverStyle.STRICT));
            } catch (java.time.format.DateTimeParseException e) {
                return "Ngày sinh phải đúng dạng ngày/tháng/năm, ví dụ 15/08/2003.";
            }
            int size = String.join("|", profile).getBytes(StandardCharsets.UTF_8).length;
            if (size > MAX_PROFILE_BYTES) {
                return "Hồ sơ dài " + size + " byte, vượt giới hạn " + MAX_PROFILE_BYTES + " byte của thẻ.";
            }
        }
        return null;
    }

    private static byte[] cardCommand(int ins, int p1, byte[] data) {
        return transmitAndTraceInspect(data.length == 0
                ? new byte[]{(byte) 0x80, (byte) ins, (byte) p1, 0x00, 0x00}
                : new CommandAPDU(0x80, ins, p1, 0x00, data).getBytes());
    }

    private static byte[] changePinData(String oldPin, String newPin) {
        byte[] oldBytes = oldPin.getBytes(StandardCharsets.UTF_8);
        byte[] newBytes = newPin.getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(2 + oldBytes.length + newBytes.length)
                .put((byte) oldBytes.length).put(oldBytes).put((byte) newBytes.length).put(newBytes).array();
    }

    /** Stores the profile and ciphertext of the chip on PC/SC. Empty fields keep the value in the DB. */
    private static boolean syncChipProfileToDb(String sid, String[] profile) {
        byte[] raw = cardCommand(0x21, 0x01, new byte[0]);
        if (!cardReader.isAttached()) return false;
        String cipherHex = extractSw(raw) == 0x9000 ? bytesToHex(Arrays.copyOf(raw, raw.length - 2)) : "";
        return DatabaseManager.syncMountedCard(sid, profile[1], profile[2], profile[3], profile[4],
                false, 0, 0, cipherHex);
    }

    private static String readerSwMessage(int sw) {
        return sw == 0x6F00 ? "Mất kết nối với thẻ hoặc thẻ báo lỗi, hãy đọc lại thẻ để kiểm tra."
                : sw == 0x6700 ? "Thẻ báo sai độ dài dữ liệu."
                : sw == 0x6982 ? "Thẻ yêu cầu xác thực PIN." : "Thẻ từ chối lệnh.";
    }

    /** select is the answer to the last SELECT, or null when the state of the card is unknown (triesLeft -1). */
    private static String readerCardJson(boolean ok, String message, int sw, byte[] select, String sid,
                                         String[] profile, boolean dbUpdated) {
        StringBuilder json = new StringBuilder("{\"success\":").append(ok)
                .append(",\"message\":\"").append(escapeJson(message))
                .append("\",\"swHex\":\"").append(sw == 0 ? "" : String.format("%04X", sw))
                .append("\",\"reader\":\"").append(escapeJson(readerName()))
                .append("\",\"studentId\":\"").append(escapeJson(sid))
                .append("\",\"triesLeft\":").append(select != null ? select[0] & 0xFF : -1)
                .append(",\"hasProfile\":").append(select != null && select[1] != 0)
                .append(",\"dbUpdated\":").append(dbUpdated).append(",\"profile\":");
        if (profile == null) return json.append("null}").toString();
        String[] keys = {"studentId", "fullName", "dob", "className", "department"};
        for (int i = 0; i < keys.length; i++) {
            json.append(i == 0 ? "{" : ",").append("\"").append(keys[i]).append("\":\"")
                    .append(escapeJson(profile[i])).append("\"");
        }
        return json.append("}}").toString();
    }

    private static String blockedCardMessage(String status) {
        return "REVOKED".equals(status) ? "Thẻ đã bị thu hồi."
                : "EXPIRED".equals(status) ? "Thẻ đã hết hạn sử dụng."
                : "Thẻ đang bị khóa PIN.";
    }

    /** Public key of the applet selected on the PC/SC card, or null when it does not give one. */
    private static DatabaseManager.CardPublicKeyRecord readChipPublicKey() throws CardException {
        ResponseAPDU mod = cardReader.transmit(new CommandAPDU(hexToBytes("8013010000")));
        ResponseAPDU exp = cardReader.transmit(new CommandAPDU(hexToBytes("8013020000")));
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
        String headPart = "<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                + "<title>Smart Student ID — Trạm Đầu Đọc PC</title>"
                + "<style>"
                + ":root{--brand:#2563eb;--brand-d:#1d4ed8;--brand-50:#eff6ff;--ink:#0f172a;--ink-2:#475569;--ink-3:#64748b;--line:#e2e8f0;--line-2:#cbd5e1;--soft:#f8fafc;--bg:#f4f6fb;--ok:#047857;--ok-50:#ecfdf5;--bad:#b91c1c;--bad-50:#fef2f2;--mono:'Cascadia Mono',Consolas,monospace;}"
                + "*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:var(--line-2) transparent;}"
                + "body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.45;background:var(--bg);color:var(--ink);margin:0;}"
                + "button,input,select,textarea{font-family:inherit;font-size:inherit;color:inherit;}"
                + "button{cursor:pointer;}"
                + "button:disabled{opacity:0.45;cursor:not-allowed;}"
                + ":focus-visible{outline:2px solid var(--brand);outline-offset:2px;}"
                + ".ico{width:18px;height:18px;flex-shrink:0;}"
                + ".sprite{position:absolute;width:0;height:0;}"
                + ".vh{position:absolute;width:1px;height:1px;opacity:0;overflow:hidden;}"
                + adminShellCss()
                + ".upload-row{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:18px;}"
                + ".upload-row label{position:relative;cursor:pointer;}"
                + ".upload-row label:focus-within{outline:2px solid var(--brand);outline-offset:2px;}"
                + "#scrFileName{font-size:13px;color:var(--ink-3);overflow-wrap:anywhere;min-width:0;}"
                // Quầy thư viện
                + ".step-row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;}"
                + ".step-chip{font-size:12px;padding:2px 8px;border-radius:6px;background:var(--bg);color:var(--ink-2);white-space:nowrap;}"
                + ".kiosk-banner{display:none;padding:10px 13px;border-radius:10px;font-size:13px;font-weight:600;margin-bottom:12px;overflow-wrap:anywhere;}"
                + ".kiosk-banner.ok{display:block;background:var(--ok-50);color:#065f46;}"
                + ".kiosk-banner.err{display:block;background:var(--bad-50);color:#991b1b;}"
                // Điểm danh
                + ".empty{padding:44px 20px;background:var(--soft);border-radius:10px;color:var(--ink-2);text-align:center;}"
                + ".proj-grid{display:grid;grid-template-columns:310px minmax(0,1fr);gap:24px;align-items:start;}"
                + ".qr-card{text-align:center;}"
                + ".proj-title{font-weight:700;font-size:15px;}"
                + ".qr-img{width:100%;max-width:290px;aspect-ratio:1;display:block;margin:12px auto;border:1px solid var(--line);border-radius:12px;background:#fff;}"
                + ".bar-bg{height:6px;background:var(--line);border-radius:99px;overflow:hidden;margin:10px 0 7px;}"
                + ".bar-fill{height:100%;background:var(--brand);width:100%;transition:width 0.25s linear;}"
                + ".countdown{font-size:13px;color:var(--ink-2);font-variant-numeric:tabular-nums;}"
                + ".otp-box{background:var(--brand-50);border-radius:10px;padding:10px 14px;margin-top:14px;font-size:12.5px;color:var(--ink-2);}"
                + ".otp-val{font-size:30px;font-weight:700;line-height:1.3;letter-spacing:0.12em;color:var(--brand-d);font-family:var(--mono);}"
                + ".fs-modal{display:none;position:fixed;inset:0;background:#fff;z-index:9999;padding:24px;flex-direction:column;align-items:center;justify-content:center;text-align:center;overflow:auto;}"
                + ".fs-title{font-size:30px;font-weight:700;line-height:1.25;}"
                + ".fs-meta{font-size:17px;color:var(--ink-2);margin-top:4px;}"
                + ".fs-qr{width:min(54vh,86vw);height:min(54vh,86vw);margin-top:14px;}"
                + ".fs-bar{width:min(54vh,86vw);}"
                + ".fs-modal .countdown{font-size:16px;}"
                + ".fs-modal .otp-box{font-size:15px;padding:10px 32px;}"
                + ".fs-modal .otp-val{font-size:46px;}"
                + ".fs-count{font-size:21px;font-weight:700;color:var(--ok);margin:14px 0;}"
                // Cơ sở dữ liệu
                + ".db-explorer-grid{display:grid;grid-template-columns:220px minmax(0,1fr);gap:22px;align-items:start;}"
                + ".db-table-list{display:flex;flex-direction:column;gap:2px;max-height:560px;overflow-y:auto;}"
                + ".db-table-item{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;padding:7px 10px;border-radius:7px;border:none;background:transparent;color:#334155;font-size:13px;text-align:left;}"
                + ".db-table-item:hover{background:var(--bg);}"
                + ".db-table-item.active{background:var(--brand-50);color:var(--brand-d);font-weight:600;}"
                + ".db-table-cnt{font-size:12px;color:var(--ink-3);font-variant-numeric:tabular-nums;flex-shrink:0;}"
                + ".db-subtabs{display:flex;gap:10px;align-items:center;justify-content:space-between;margin-bottom:14px;border-bottom:1px solid var(--line);}"
                + ".db-subtab-group{display:flex;gap:20px;overflow-x:auto;}"
                + ".db-subtab{border:none;border-bottom:2px solid transparent;background:none;color:var(--ink-3);padding:6px 0 9px;font-size:13.5px;font-weight:600;white-space:nowrap;}"
                + ".db-subtab:hover{color:var(--ink);}"
                + ".db-subtab.active{color:var(--brand-d);border-color:var(--brand);}"
                + ".db-subtab:focus-visible{outline-offset:-2px;}"
                + ".db-toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:12px;}"
                + ".db-search{flex:1 1 220px;width:auto;}"
                + "#dbPageInfo{font-size:13px;color:var(--ink-2);margin:0 4px;font-variant-numeric:tabular-nums;}"
                + "#dbRawBody td,#dbSqlBody td{white-space:nowrap;}"
                + ".db-null{color:var(--ink-3);font-family:var(--mono);font-size:12px;}"
                + ".db-cell-btn{background:none;border:none;padding:0;font-family:var(--mono);font-size:12.5px;color:var(--brand-d);text-align:left;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block;vertical-align:middle;}"
                + ".db-cell-btn:hover{text-decoration:underline;}"
                + ".db-sql-box{display:block;width:100%;min-height:92px;padding:11px 13px;border-radius:10px;border:1px solid var(--line-2);background:#fff;font-family:var(--mono);font-size:13px;line-height:1.5;resize:vertical;}"
                + ".db-chip-row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;}"
                + ".db-chip{background:var(--bg);border:none;color:#334155;border-radius:6px;padding:4px 9px;font-size:12.5px;}"
                + ".db-chip:hover{background:#dbeafe;color:var(--brand-d);}"
                // Giám sát APDU
                + ".inspect-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;}"
                + ".inspect-res{display:none;background:var(--soft);border:1px solid var(--line);border-radius:10px;padding:12px 14px;font-family:var(--mono);font-size:12.5px;line-height:1.6;margin-bottom:16px;word-break:break-all;}"
                + ".apdu-toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;justify-content:space-between;margin-bottom:10px;}"
                + ".apdu-stream{border:1px solid var(--line);border-radius:10px;flex:1;min-height:260px;max-height:58vh;overflow-y:auto;font-size:13px;}"
                + ".apdu-stream>div:not(.apdu-row){padding:16px;}"
                + ".apdu-row{padding:11px 14px;border-bottom:1px solid var(--line);}"
                + ".apdu-row-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;}"
                + ".apdu-tag{font-size:12px;font-weight:600;padding:1px 8px;border-radius:99px;}"
                + ".apdu-src-phone{background:var(--brand-50);color:var(--brand-d);}"
                + ".apdu-src-pc{background:#f5f3ff;color:#6d28d9;}"
                + ".apdu-sw-ok{background:var(--ok-50);color:var(--ok);}"
                + ".apdu-sw-warn{background:#fffbeb;color:#92400e;}"
                + ".apdu-sw-err{background:var(--bad-50);color:var(--bad);}"
                + ".apdu-body-grid{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:10px;align-items:start;}"
                + "@media(max-width:780px){.apdu-body-grid{grid-template-columns:minmax(0,1fr);}}"
                + ".apdu-col-hex{background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px 10px;}"
                + ".apdu-col-meaning{background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:8px 10px;}"
                + ".apdu-col-lbl{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;color:var(--ink-3);margin-bottom:4px;}"
                + ".apdu-hex{font-family:var(--mono);color:#334155;word-break:break-word;font-size:12px;line-height:1.55;}"
                + ".apdu-meaning-line{font-size:12.5px;color:#0f172a;line-height:1.55;word-break:break-word;}"
                + ".apdu-modal-overlay{position:fixed;inset:0;z-index:10055;background:rgba(15,23,42,0.52);backdrop-filter:blur(2px);display:none;align-items:center;justify-content:center;padding:18px;}"
                + ".apdu-modal-overlay.open{display:flex;}"
                + ".apdu-modal-card{width:min(1140px,96vw);max-height:90vh;background:#fff;border-radius:16px;border:1px solid var(--line);box-shadow:0 24px 60px rgba(15,23,42,0.28);padding:20px;display:flex;flex-direction:column;overflow:hidden;}"
                + ".apdu-fab{position:fixed;right:20px;bottom:20px;z-index:10040;display:none;align-items:center;gap:8px;background:#0f172a;color:#fff;border:none;border-radius:999px;padding:10px 16px;font-size:13px;font-weight:600;box-shadow:0 10px 26px rgba(15,23,42,0.24);cursor:pointer;}"
                + ".apdu-fab:hover{background:#1e293b;}"
                + ".cell-modal-overlay{position:fixed;inset:0;z-index:10060;background:rgba(15,23,42,0.5);display:none;align-items:center;justify-content:center;padding:20px;}"
                + ".cell-modal-card{width:100%;max-width:740px;max-height:86vh;background:#fff;border-radius:14px;padding:20px;display:flex;flex-direction:column;}"
                + ".cell-preview{text-align:center;margin-bottom:12px;}"
                + ".kiosk-tap-card{max-width:440px;text-align:center;align-items:stretch;}"
                + ".kiosk-tap-ico{font-size:46px;line-height:1;margin:6px 0 10px;}"
                + ".kiosk-tap-ico.waiting{animation:kioskPulse 1.4s ease-in-out infinite;}"
                + "@keyframes kioskPulse{0%,100%{transform:scale(1);opacity:1;}50%{transform:scale(1.14);opacity:.7;}}"
                + ".kiosk-tap-err{color:var(--bad);font-size:13px;min-height:18px;margin-top:10px;}"
                + ".cell-preview img{max-width:160px;max-height:160px;border-radius:10px;border:1px solid var(--line);}"
                + adminResponsiveCss()
                + "@media(prefers-reduced-motion:reduce){*{transition:none!important;}}"
                + "#eepromContent{padding-bottom:56px;}"
                + ".eeprom-summary-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px;}"
                + ".eeprom-stat{background:var(--soft);border:1px solid var(--line);border-radius:12px;padding:12px 14px;display:flex;flex-direction:column;gap:4px;}"
                + ".eeprom-stat-lbl{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;color:var(--ink-3);}"
                + ".eeprom-stat-val{font-size:16px;font-weight:700;color:var(--ink);display:flex;align-items:center;gap:8px;flex-wrap:wrap;}"
                + ".eeprom-stat-sub{font-size:12px;color:var(--ink-3);}"
                + ".eeprom-zones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;}"
                + ".eeprom-zone{border-radius:11px;border:1px solid var(--line);border-left-width:4px;padding:12px 14px;background:#fff;}"
                + ".eeprom-zone.pub{border-left-color:#2563eb;background:#f8fbff;}"
                + ".eeprom-zone.pin{border-left-color:#059669;background:#f4fdf9;}"
                + ".eeprom-zone.pin.locked{border-left-color:#d97706;background:#fffbeb;}"
                + ".eeprom-zone.hard{border-left-color:#dc2626;background:#fef7f7;}"
                + ".eeprom-zone-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;}"
                + ".eeprom-zone-title{font-size:13px;font-weight:700;color:var(--ink);}"
                + ".eeprom-zone-list{margin:8px 0 0;padding-left:16px;font-size:12.5px;color:var(--ink-2);line-height:1.55;}"
                + ".eeprom-applets-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;align-items:start;margin-top:18px;}"
                + ".eeprom-applet-head{display:flex;align-items:center;gap:11px;min-width:0;}"
                + ".eeprom-applet-badge{width:34px;height:34px;border-radius:9px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:14px;flex-shrink:0;}"
                + ".eeprom-applet-badge.campus{background:var(--brand-50);color:var(--brand-d);}"
                + ".eeprom-applet-badge.wallet{background:var(--ok-50);color:var(--ok);}"
                + ".eeprom-block{background:var(--soft);border:1px solid var(--line);border-radius:11px;padding:13px 14px;margin-top:14px;}"
                + ".eeprom-block-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;}"
                + ".eeprom-block-title{font-size:13px;font-weight:700;color:var(--ink);display:flex;align-items:center;gap:7px;flex-wrap:wrap;}"
                + ".eeprom-locked-box{background:#fff;border:1px dashed var(--line-2);border-radius:9px;padding:14px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;}"
                + ".eeprom-locked-msg{font-size:13px;color:var(--ink-2);line-height:1.45;flex:1 1 200px;}"
                + ".eeprom-profile-wrap{display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap;}"
                + ".eeprom-avatar{width:96px;height:96px;object-fit:cover;border-radius:12px;border:1px solid var(--line);background:#fff;box-shadow:0 4px 12px rgba(15,23,42,0.06);flex-shrink:0;}"
                + ".eeprom-avatar-empty{width:96px;height:96px;border-radius:12px;border:1px dashed var(--line-2);background:#fff;display:flex;align-items:center;justify-content:center;text-align:center;font-size:11.5px;color:var(--ink-3);padding:8px;flex-shrink:0;}"
                + ".eeprom-kv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px;flex:1;min-width:220px;}"
                + ".eeprom-kv-item{background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px 10px;min-width:0;}"
                + ".eeprom-kv-lbl{font-size:11.5px;font-weight:600;color:var(--ink-3);}"
                + ".eeprom-kv-val{font-size:13.5px;font-weight:700;color:var(--ink);margin-top:2px;word-break:break-word;}"
                + ".eeprom-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-top:12px;}"
                + ".eeprom-metric{background:#fff;border:1px solid var(--line);border-radius:9px;padding:9px 11px;}"
                + ".eeprom-metric-lbl{font-size:11.5px;color:var(--ink-3);font-weight:600;}"
                + ".eeprom-metric-val{font-size:17px;font-weight:700;color:var(--ink);margin-top:2px;}"
                + ".eeprom-balance-hero{background:linear-gradient(135deg,#ecfdf5 0%,#eff6ff 100%);border:1px solid #bfdbfe;border-radius:10px;padding:16px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;}"
                + ".eeprom-balance-num{font-size:24px;font-weight:700;color:var(--brand-d);line-height:1.2;}"
                + ".eeprom-hex-meta{font-size:12px;color:var(--ink-3);margin-bottom:6px;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;}"
                + ".eeprom-hex-box{font-family:var(--mono);font-size:11.5px;line-height:1.55;background:#fff;border:1px solid var(--line);border-radius:8px;padding:10px 11px;word-break:break-all;color:#334155;max-height:116px;overflow-y:auto;}"
                + ".eeprom-copy-btn{border:1px solid var(--line-2);background:#fff;color:var(--ink-2);border-radius:6px;padding:3px 8px;font-size:11.5px;font-weight:600;white-space:nowrap;}"
                + ".eeprom-copy-btn:hover{background:var(--bg);color:var(--ink);}"
                + ".enc-flow{display:flex;align-items:stretch;gap:6px;flex-wrap:wrap;margin-bottom:10px;}"
                + ".enc-flow i{align-self:center;color:var(--ink-3);font-style:normal;font-weight:700;}"
                + ".enc-step{flex:1 1 130px;background:#fff;border:1px solid var(--line);border-radius:8px;padding:7px 10px;display:flex;flex-direction:column;gap:2px;font-size:12px;color:var(--ink-3);}"
                + ".enc-step b{font-size:12.5px;color:var(--ink);}"
                + ".enc-step.key{border-color:#fcd34d;background:#fffbeb;}"
                + ".enc-legend{display:flex;flex-wrap:wrap;gap:4px;}"
                + ".enc-pair{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;align-items:center;margin-top:4px;}"
                + ".enc-lbl{font-size:11px;font-weight:700;color:var(--ink-3);text-transform:uppercase;}"
                + ".sfc{background:#f1f5f9;color:#475569;}"
                + ".store-hex{font-family:var(--mono);font-size:12.5px;line-height:1.9;}"
                + ".store-hex span{padding:2px 3px;border-radius:3px;}"
                + ".sf0{background:#dbeafe;color:#1e40af;}"
                + ".sf1{background:#dcfce7;color:#166534;}"
                + ".sf2{background:#fef3c7;color:#92400e;}"
                + ".sf3{background:#ede9fe;color:#5b21b6;}"
                + ".sf4{background:#ffe4e6;color:#9f1239;}"
                + ".sfs{background:#334155;color:#fff;}"
                + ".sfp{background:#e2e8f0;color:#475569;}"
                + ".store-row{background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px 11px;margin-top:6px;}"
                + ".store-row-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:12.5px;}"
                + ".store-tag{font-size:11.5px;font-weight:600;border-radius:5px;padding:2px 7px;white-space:nowrap;}"
                + "@media(max-width:1100px){.eeprom-applets-grid{grid-template-columns:minmax(0,1fr);}}"
                + "@media(max-width:960px){.eeprom-summary-grid{grid-template-columns:repeat(2,minmax(0,1fr));}.eeprom-zones{grid-template-columns:minmax(0,1fr);}}"
                + "@media(max-width:560px){.eeprom-summary-grid,.eeprom-kv-grid,.eeprom-metrics{grid-template-columns:minmax(0,1fr);}}"
                + adminPortalCss() + adminLayoutCss() + "</style></head><body>";
        String bodyPart = ""
                + "<svg class='sprite' aria-hidden='true'>"
                + "<symbol id='i-card' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><rect x='2.5' y='5' width='19' height='14' rx='2.5'/><path d='M6 10h4v4H6zM14 10h4M14 14h2.5'/></symbol>"
                + "<symbol id='i-lock' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><rect x='4.5' y='10.5' width='15' height='10' rx='2.5'/><path d='M8 10.5V7.5a4 4 0 0 1 8 0v3M12 14.5v2'/></symbol>"
                + "<symbol id='i-book' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M12 6.5C10 5 7 4.5 3 4.5v13c4 0 7 .5 9 2 2-1.5 5-2 9-2v-13c-4 0-7 .5-9 2zM12 6.500v13'/></symbol>"
                + "<symbol id='i-wallet' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M19 7V5a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4h-4a2 2 0 0 0 0 4h4v2a1 1 0 0 1-1 1H5a2 2 0 0 1-2-2V6M17 15h.01'/></symbol>"
                + "<symbol id='i-qr' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2.500v2.500M20 14v6h-3M14 20h.01'/></symbol>"
                + "<symbol id='i-db' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><ellipse cx='12' cy='5.5' rx='8' ry='3'/><path d='M4 5.500v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'/></symbol>"
                + "<symbol id='i-pulse' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M3 12h4l3-8 4 16 3-8h4'/></symbol>"
                + "<symbol id='i-out' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M10 4H5v16h5M15 8l4 4-4 4M19 12H9'/></symbol>"
                + "<symbol id='i-chip' viewBox='0 0 34 26'><rect x='.5' y='.5' width='33' height='25' rx='5' fill='#fcd34d' stroke='currentColor' stroke-opacity='.45'/><path d='M0 9h11v8H0M34 9H23v8h11M11 0v26M23 0v26' fill='none' stroke='currentColor' stroke-opacity='.45'/></symbol>"
                + "<symbol id='i-eeprom' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><rect x='6' y='6' width='12' height='12' rx='2'/><rect x='9.5' y='9.5' width='5' height='5' rx='1'/><path d='M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4'/></symbol>"
                + "</svg>"
                // HỘP THOẠI ĐĂNG NHẬP
                + "<div id='staffLoginModal' class='auth-overlay'>"
                + "<div class='auth-shell'>"
                + "  <div class='auth-hero'>"
                + "    <div class='brand'><div class='brand-ico'><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg></div><div><div class='brand-title'>Smart Student ID</div><div class='brand-sub'>Trạm đầu đọc PC</div></div></div>"
                + "    <div><h2>Quản trị thẻ sinh viên thông minh</h2><p>Phát hành, quản lý và giám sát thẻ sinh viên Java Card cùng ví điện tử, thư viện và điểm danh trên một trạm duy nhất.</p>"
                + "    <ul class='auth-points'><li>Phát hành và cấp lại thẻ, khóa / mở khóa bằng PUK</li><li>Xác thực thẻ bằng chữ ký RSA, hồ sơ mã hóa trên chip</li><li>Giám sát APDU và cơ sở dữ liệu theo thời gian thực</li></ul></div>"
                + "    <div class='auth-foot'>Chỉ dành cho cán bộ quản trị được cấp tài khoản.</div>"
                + "  </div>"
                + "  <div class='auth-card'>"
                + "    <h1 class='auth-title'>Đăng nhập quản trị</h1>"
                + "    <p class='auth-lead'>Quản trị viên dùng tài khoản quản trị; kỹ thuật viên dùng tài khoản kỹ thuật để mở công cụ kỹ thuật.</p>"
                + "    <div id='webLoginErr' class='auth-err' role='alert'></div>"
                + "    <label class='field'>Tên đăng nhập<input id='webLoginUser' class='ctl' type='text' autocomplete='username' onkeydown=\"if(event.key==='Enter')document.getElementById('webLoginPass').focus()\"/></label>"
                + "    <label class='field'>Mật khẩu<input id='webLoginPass' class='ctl' type='password' autocomplete='current-password' onkeydown=\"if(event.key==='Enter')doStaffLogin()\"/></label>"
                + "    <button class='btn-primary' onclick='doStaffLogin()'>Đăng nhập</button>"
                + "  </div>"
                + "</div>"
                + "</div>"
                + "<div id='kioskTapModal' class='cell-modal-overlay' role='dialog' aria-modal='true' aria-labelledby='kioskTapTitle'>"
                + "  <div class='cell-modal-card kiosk-tap-card'>"
                + "    <div id='kioskTapIco' class='kiosk-tap-ico' aria-hidden='true'>💳</div>"
                + "    <h2 id='kioskTapTitle' class='panel-title'>Mời đặt thẻ lên đầu đọc</h2>"
                + "    <div id='kioskTapSub' class='panel-sub'></div>"
                + "    <div id='kioskTapErr' class='kiosk-tap-err' role='alert'></div>"
                + "    <div class='row' style='justify-content:center;gap:10px;margin-top:14px;'><button class='btn-soft' onclick='kioskTapClose()'>Huỷ</button></div>"
                + "  </div>"
                + "</div>"
                + "<div id='cellInspectorModal' class='cell-modal-overlay' onclick=\"if(event.target===this)closeCellModal()\">"
                + "  <div class='cell-modal-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 id='cellModalTitle' class='panel-title'>Chi tiết giá trị ô</h2><div id='cellModalMeta' class='panel-sub'></div></div>"
                + "      <div class='row'><button class='btn-soft' onclick='copyCellModalText()'>Sao chép</button><button class='btn-primary' onclick='closeCellModal()'>Đóng</button></div>"
                + "    </div>"
                + "    <div id='cellModalPreviewWrap' class='cell-preview' style='display:none;'><img id='cellModalImg' alt='Ảnh xem trước'/></div>"
                + "    <pre id='cellModalContent'></pre>"
                + "  </div>"
                + "</div>"
                + "<div class='app'>"
                + "<aside class='side'>"
                + "  <div class='brand'><div class='brand-ico'><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg></div><div><div class='brand-title'>Smart Student ID</div><div class='brand-sub'>Trạm đầu đọc PC</div></div></div>"
                + "  <nav class='tab-bar' aria-label='Chức năng'>"
                + "    <button id='tab-btn-home' class='tab-btn nav-home' onclick=\"switchTab('home')\"><svg class='ico' aria-hidden='true'><use href='#i-home'/></svg><span>Tổng quan</span></button>"
                + "    <button type='button' class='nav-top' data-group='Quản lý thẻ' onclick=\"switchTab('manage')\"><svg class='ico' aria-hidden='true'><use href='#i-list'/></svg><span>Quản lý thẻ</span></button>"
                + "    <button type='button' class='nav-top' data-group='Đầu đọc &amp; chip' onclick=\"switchTab('cards')\"><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg><span>Đầu đọc &amp; chip</span></button>"
                + "    <button type='button' class='nav-top' data-group='Dịch vụ' onclick=\"switchTab('kiosk')\"><svg class='ico' aria-hidden='true'><use href='#i-book'/></svg><span>Dịch vụ</span></button>"
                + "    <button type='button' class='nav-top' data-group='Hệ thống' onclick=\"switchTab('database')\"><svg class='ico' aria-hidden='true'><use href='#i-db'/></svg><span>Hệ thống</span></button>"
                + "    <button type='button' class='nav-top' data-group='Công cụ kỹ thuật' onclick=\"switchTab('eeprom')\"><svg class='ico' aria-hidden='true'><use href='#i-eeprom'/></svg><span>Công cụ kỹ thuật</span></button>"
                + "  </nav>"
                + "  <div class='staff-box'>"
                + "    <div id='staffAvatar' class='staff-avatar' aria-hidden='true'></div>"
                + "    <div id='staffInfoPill' class='role-pill' style='display:none;'></div>"
                + "    <button id='btnWebChangePw' class='icon-btn' style='display:none;' title='Đổi mật khẩu' aria-label='Đổi mật khẩu' onclick='admOpenChangePassword()'><svg class='ico' aria-hidden='true'><use href='#i-key'/></svg></button>"
                + "    <button id='btnWebLogout' class='icon-btn' style='display:none;' title='Đăng xuất' aria-label='Đăng xuất' onclick='doStaffLogout()'><svg class='ico' aria-hidden='true'><use href='#i-out'/></svg></button>"
                + "  </div>"
                + "</aside>"
                + "<div class='main'>"
                + "<div class='page-body'>"
                + "<aside class='subnav' aria-label='Mục con'>"
                + "    <div class='nav-group' data-label='Quản lý thẻ'><div class='nav-label'>Quản lý thẻ</div><div class='nav-menu'>"
                + "      <button id='tab-btn-manage' class='tab-btn' onclick=\"switchTab('manage')\"><svg class='ico' aria-hidden='true'><use href='#i-list'/></svg><span>Quản lý thẻ</span></button>"
                + "      <button id='tab-btn-issue' class='tab-btn' onclick=\"switchTab('issue')\"><svg class='ico' aria-hidden='true'><use href='#i-plus'/></svg><span>Phát hành thẻ</span></button>"
                + "      <button id='tab-btn-audit' class='tab-btn' onclick=\"switchTab('audit')\"><svg class='ico' aria-hidden='true'><use href='#i-book'/></svg><span>Nhật ký quản trị</span></button>"
                + "    </div></div>"
                + "    <div class='nav-group' data-label='Đầu đọc & chip'><div class='nav-label'>Đầu đọc & chip</div><div class='nav-menu'>"
                + "      <button id='tab-btn-cards' class='tab-btn active' onclick=\"switchTab('cards')\"><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg><span>Đầu đọc thẻ</span></button>"
                + "      <button id='tab-btn-chip' class='tab-btn' onclick=\"switchTab('chip')\"><svg class='ico' aria-hidden='true'><use href='#i-lock'/></svg><span>Thẻ trên đầu đọc</span></button>"
                + "    </div></div>"
                + "    <div class='nav-group' data-label='Dịch vụ'><div class='nav-label'>Dịch vụ</div><div class='nav-menu'>"
                + "      <button id='tab-btn-kiosk' class='tab-btn' onclick=\"switchTab('kiosk')\"><svg class='ico' aria-hidden='true'><use href='#i-book'/></svg><span>Quầy thư viện</span><span id='tabBadgeKiosk' class='tab-badge'>0/5</span></button>"
                + "      <button id='tab-btn-wallet' class='tab-btn' onclick=\"switchTab('wallet')\"><svg class='ico' aria-hidden='true'><use href='#i-wallet'/></svg><span>Ví & thanh toán</span></button>"
                + "      <button id='tab-btn-attendance' class='tab-btn' onclick=\"switchTab('attendance')\"><svg class='ico' aria-hidden='true'><use href='#i-qr'/></svg><span>Điểm danh QR</span><span id='tabBadgeAtt' class='tab-badge' style='display:none;'>Đang mở</span></button>"
                + "    </div></div>"
                + "    <div class='nav-group' data-label='Hệ thống'><div class='nav-label'>Hệ thống</div><div class='nav-menu'>"
                + "      <button id='tab-btn-database' class='tab-btn' onclick=\"switchTab('database')\"><svg class='ico' aria-hidden='true'><use href='#i-db'/></svg><span>Cơ sở dữ liệu</span><span id='tabBadgeDb' class='tab-badge'>0</span></button>"
                + "    </div></div>"
                + "    <div class='nav-group' data-label='Công cụ kỹ thuật'><div class='nav-label'>Công cụ kỹ thuật</div><div class='nav-menu'>"
                    + "      <button id='tab-btn-eeprom' class='tab-btn' onclick=\"switchTab('eeprom')\"><svg class='ico' aria-hidden='true'><use href='#i-eeprom'/></svg><span>Bộ nhớ chip</span></button>"
                    + "      <button id='tab-btn-jcide' class='tab-btn' onclick=\"switchTab('jcide')\"><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg><span>Kịch bản JCIDE</span></button>"
                    + "      <button id='tab-btn-sqlite' class='tab-btn' onclick=\"switchTab('sqlite')\"><svg class='ico' aria-hidden='true'><use href='#i-db'/></svg><span>Trình duyệt SQLite</span></button>"
                    + "      <button id='tab-btn-monitor' class='tab-btn' onclick=\"toggleApduPopup()\"><svg class='ico' aria-hidden='true'><use href='#i-pulse'/></svg><span>Giám sát APDU</span><span id='tabBadgeApdu' class='tab-badge'>0</span></button>"
                    + "    </div></div>"
                + "</aside>"
                + "<div class='page-main'>"
                + "<header class='topbar'>"
                + "  <div class='topbar-l'><div class='crumb'>Smart Student ID <i>/</i> <span id='pageCrumb'></span></div><h1 id='pageTitle' class='page-title'>Đầu đọc thẻ</h1></div>"
                + "  <div class='topbar-r'><div id='topActiveCardBadge' class='top-pill none'>Đang đọc thẻ...</div></div>"
                + "</header>"
                + "<main class='main-wrap'>" + adminPortalSections()
                // TAB: TỔNG QUAN
                + "<section id='tab-home' class='tab-panel'>"
                + "  <div class='home-hero'>"
                + "    <div class='home-hero-l'>"
                + "      <div class='eyebrow'>Bảng điều khiển quản trị</div>"
                + "      <h2 class='home-title'>Xin chào, <span id='homeHello'></span></h2>"
                + "      <p class='home-lead'>Phát hành và quản lý thẻ sinh viên thông minh, theo dõi đầu đọc và các dịch vụ trong trường từ một nơi.</p>"
                + "      <div class='row'><button class='btn-primary btn-lg' onclick=\"switchTab('issue')\">Phát hành thẻ mới</button><button class='btn-soft btn-lg' onclick=\"switchTab('cards')\">Chọn thẻ cho đầu đọc</button></div>"
                + "    </div>"
                + "    <div class='home-hero-r'><div class='eyebrow'>Thẻ trên đầu đọc</div><div id='homeReaderCard' class='home-reader'></div></div>"
                + "  </div>"
                + "  <div class='stats home-stats'>"
                + "    <div class='stat-card'><div class='stat-lbl'>Thẻ đã phát hành</div><div id='homeStCards' class='stat-val'>–</div></div>"
                + "    <div class='stat-card'><div class='stat-lbl'>Lượt điểm danh</div><div id='homeStAtt' class='stat-val'>–</div></div>"
                + "    <div class='stat-card'><div class='stat-lbl'>Sách đang mượn</div><div id='homeStBooks' class='stat-val'>–</div></div>"
                + "    <div class='stat-card'><div class='stat-lbl'>Bản ghi nhật ký</div><div id='homeStAudit' class='stat-val'>–</div></div>"
                + "  </div>"
                + "  <h3 class='home-sec-title'>Chức năng</h3>"
                + "  <div class='home-tiles'>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('manage')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-list'/></svg></span><span><b>Quản lý thẻ</b><span>Tra cứu, nạp tiền, khóa/mở khóa, cấp lại và thu hồi thẻ</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('issue')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-plus'/></svg></span><span><b>Phát hành thẻ</b><span>Tạo hồ sơ sinh viên và ghi lên thẻ mới</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('cards')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg></span><span><b>Đầu đọc thẻ</b><span>Chọn thẻ sinh viên để gắn lên đầu đọc</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('chip')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-lock'/></svg></span><span><b>Thẻ trên đầu đọc</b><span>Kiểm tra PIN, đọc hồ sơ và xác thực RSA</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('kiosk')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-book'/></svg></span><span><b>Quầy thư viện</b><span>Mượn và trả sách bằng thẻ sinh viên</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('wallet')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-wallet'/></svg></span><span><b>Ví & thanh toán</b><span>Thanh toán bằng thẻ tại máy POS và tạo QR thanh toán</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('attendance')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-qr'/></svg></span><span><b>Điểm danh QR</b><span>Mở phiên điểm danh và trình chiếu mã QR</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('audit')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-book'/></svg></span><span><b>Nhật ký quản trị</b><span>Lịch sử thao tác của quản trị viên</span></span></button>"
                + "    <button type='button' class='home-tile' onclick=\"switchTab('database')\"><span class='tile-ico'><svg class='ico' aria-hidden='true'><use href='#i-db'/></svg></span><span><b>Cơ sở dữ liệu</b><span>Thẻ, ví, mượn sách và nhật ký bảo mật</span></span></button>"
                + "  </div>"
                + "</section>"
                // TAB 1: ĐẦU ĐỌC & NẠP THẺ
                + "<section id='tab-cards' class='tab-panel active'>"
                + "  <div class='panel-card showcase'>"
                + "    <div id='cardsShowcase' class='showcase-stage'><div class='showcase-empty'>Đang tải danh sách thẻ...</div></div>"
                + "    <div class='rail'>"
                + "      <button type='button' class='rail-nav prev' onclick='showcaseStep(-1)' aria-label='Thẻ trước'><svg class='ico' aria-hidden='true'><use href='#i-chev'/></svg></button>"
                + "      <div id='cardsListContainer' class='rail-track'></div>"
                + "      <button type='button' class='rail-nav next' onclick='showcaseStep(1)' aria-label='Thẻ sau'><svg class='ico' aria-hidden='true'><use href='#i-chev'/></svg></button>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                + "<section id='tab-jcide' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "      <div class='panel-head'><div><h2 class='panel-title'>Nạp từ kịch bản JCIDE</h2><div class='panel-sub'>Chạy các lệnh APDU trong file .scr lên đầu đọc</div></div></div>"
                + "      <div class='upload-row'><label class='btn-soft'>Chọn file .scr<input type='file' id='scrFile' class='vh' accept='.scr,.txt' onchange='uploadCustomScr(this)'/></label><span id='scrFileName'>Chưa chọn file</span></div>"
                + "      <div class='lbl'>Nhật ký nạp thẻ</div>"
                + "      <pre id='logBox'>Sẵn sàng nạp thẻ...</pre>"
                + "  </div>"
                + "</section>"
                // TAB: PIN VÀ HỒ SƠ TRÊN THẺ
                + "<section id='tab-chip' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Thẻ trên đầu đọc</h2><div id='chipStatus' class='panel-sub'>Nhấn Kiểm tra thẻ để xem trạng thái</div></div>"
                + "      <button class='btn-soft chip-btn' onclick=\"chipAction('STATUS')\">Kiểm tra thẻ</button>"
                + "    </div>"
                + "    <div id='chipBanner' class='kiosk-banner' role='status'></div>"
                + "    <div class='toolbar' style='margin-bottom:0;'>"
                + "      <label class='field grow'>PIN hiện tại (6 số)<input id='chipPin' class='ctl' type='password' inputmode='numeric' maxlength='6' autocomplete='off' onkeydown=\"if(event.key==='Enter')chipAction('READ')\"/></label>"
                + "      <button class='btn-primary chip-btn' onclick=\"chipAction('READ')\">Kiểm tra PIN và đọc hồ sơ</button>"
                + "    </div>"
                + "  </div>"
                + "  <div class='panel-card' style='margin-top:18px;'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Xác thực thẻ bằng RSA</h2><div class='panel-sub'>Máy tính gửi một chuỗi ngẫu nhiên, thẻ ký bằng khóa bí mật, máy tính kiểm tra bằng khóa công khai đã đăng ký. Không cần PIN</div></div>"
                + "      <button class='btn-primary chip-btn' onclick=\"chipAction('AUTH')\">Xác thực thẻ</button>"
                + "    </div>"
                + "    <div id='chipAuthResult' class='inspect-res' style='margin-bottom:0;'></div>"
                + "  </div>"
                + "  <div class='split' style='margin-top:18px;'>"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'><div><h2 class='panel-title'>Hồ sơ lưu trên thẻ</h2><div class='panel-sub'>Cần nhập PIN hiện tại. Mã sinh viên chỉ nhập được khi thẻ chưa có hồ sơ</div></div></div>"
                + "      <div class='toolbar'>"
                + "        <label class='field grow'>Mã sinh viên<input id='chipSid' class='ctl' maxlength='20' autocomplete='off'/></label>"
                + "        <label class='field grow'>Họ và tên<input id='chipName' class='ctl' autocomplete='off'/></label>"
                + "        <label class='field grow'>Ngày sinh<input id='chipDob' class='ctl' maxlength='10' placeholder='15/08/2003' autocomplete='off'/></label>"
                + "        <label class='field grow'>Lớp<input id='chipClass' class='ctl' autocomplete='off'/></label>"
                + "        <label class='field grow'>Khoa<input id='chipDept' class='ctl' autocomplete='off'/></label>"
                + "      </div>"
                + "      <button class='btn-primary chip-btn' onclick=\"chipAction('WRITE')\">Ghi hồ sơ lên thẻ</button>"
                + "    </div>"
                + "    <div>"
                + "      <div class='panel-card'>"
                + "        <div class='panel-head'><div><h2 class='panel-title'>Đổi PIN</h2><div class='panel-sub'>Thẻ mới có PIN mặc định 123456</div></div></div>"
                + "        <div class='toolbar'>"
                + "          <label class='field grow'>PIN mới (6 số)<input id='chipNewPin' class='ctl' type='password' inputmode='numeric' maxlength='6' autocomplete='new-password'/></label>"
                + "          <label class='field grow'>Nhập lại PIN mới<input id='chipNewPin2' class='ctl' type='password' inputmode='numeric' maxlength='6' autocomplete='new-password'/></label>"
                + "        </div>"
                + "        <button class='btn-primary chip-btn' onclick=\"chipAction('CHANGE_PIN')\">Đổi PIN</button>"
                + "      </div>"
                + "      <div class='panel-card'>"
                + "        <div class='panel-head'><div><h2 class='panel-title'>Mở khóa thẻ</h2><div class='panel-sub'>Nhập sai PIN 3 lần thì thẻ bị khóa. Xác nhận bằng mật khẩu quản trị, máy chủ dùng mã PUK riêng của thẻ. Mã PIN của sinh viên giữ nguyên</div></div></div>"
                + "        <div class='toolbar'><label class='field grow'>Mật khẩu quản trị của bạn (xác nhận)<input id='chipAdminPass' class='ctl' type='password' autocomplete='current-password'/></label></div>"
                + "        <button class='btn-soft chip-btn' onclick=\"chipAction('UNBLOCK')\">Mở khóa thẻ</button>"
                + "      </div>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB: BỘ NHỚ CHIP (EEPROM)
                + "<section id='tab-eeprom' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Toàn bộ dữ liệu lưu trên Chip thẻ (EEPROM)</h2><div id='eepromMeta' class='panel-sub'>Đọc trực tiếp qua APDU từ SmartCampusApplet và BankWalletApplet</div></div>"
                + "      <div class='row'>"
                + "        <button class='btn-soft eeprom-btn' onclick='loadChipDump(false)'>Đọc công khai (không PIN)</button>"
                + "        <button class='btn-primary eeprom-btn' onclick='loadChipDump(true)'>Mở khóa &amp; Đọc toàn bộ chip</button>"
                + "      </div>"
                + "    </div>"
                + "    <div id='eepromBanner' class='kiosk-banner' role='status'></div>"
                + "    <div class='toolbar' style='margin-bottom:0;'>"
                + "      <label class='field' style='min-width:175px;'>PIN Thẻ SV (6 số)<input id='eepromCampusPin' class='ctl' type='password' inputmode='numeric' maxlength='6' placeholder='Mặc định 123456' autocomplete='off' onkeydown=\"if(event.key==='Enter')loadChipDump(true)\"/></label>"
                + "      <label class='field' style='min-width:195px;'>PIN Ví (6 số)<input id='eepromWalletPin' class='ctl' type='password' inputmode='numeric' maxlength='6' placeholder='Để trống = dùng PIN Thẻ SV' autocomplete='off' onkeydown=\"if(event.key==='Enter')loadChipDump(true)\"/></label>"
                + "    </div>"
                + "  </div>"
                + "  <div id='eepromContent' style='margin-top:18px;'></div>"
                + "</section>"
                // TAB 2: QUẦY THƯ VIỆN
                + "<section id='tab-kiosk' class='tab-panel'>"
                + "  <div class='panel-card' style='margin-bottom:18px;'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Yêu cầu mượn từ điện thoại</h2><div class='panel-sub'>Sinh viên chọn sách trên ứng dụng, sách được giữ tới cuối ngày. Bấm Duyệt, sinh viên đặt thẻ lên đầu đọc ở quầy: thẻ ký từng cuốn, không cần mã PIN.</div></div>"
                + "      <button class='btn-soft' onclick='refreshLibraryKiosk()'>Làm mới</button>"
                + "    </div>"
                + "    <div class='table-wrap'><table><thead><tr><th>Mã</th><th>Sinh viên</th><th>Sách</th><th>Trạng thái</th><th></th></tr></thead>"
                + "    <tbody id='kioskRequestsBody'><tr><td colspan='5' class='cell-sub'>Chưa có yêu cầu mượn nào.</td></tr></tbody></table></div>"
                + "  </div>"
                + "  <div class='split'>"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'>"
                + "        <div><h2 class='panel-title'>Mượn và trả sách</h2><div id='kioskCardStatus' class='panel-sub'>Đang đọc thẻ trên đầu đọc...</div><div id='kioskReaderMeta' class='panel-sub'></div></div>"
                + "        <button class='btn-soft' onclick='refreshLibraryKiosk()'>Làm mới</button>"
                + "      </div>"
                + "      <div class='toolbar'>"
                + "        <div class='panel-sub'>Bấm Mượn: sinh viên chỉ cần đặt thẻ lên đầu đọc ở quầy. Bấm Trả: đặt thẻ rồi nhập mã PIN thẻ.</div>"
                + "      </div>"
                + "      <div class='table-wrap'><table><thead><tr><th>Mã</th><th>Sách</th><th>Trạng thái</th><th>Chữ ký RSA</th><th>Đầu đọc</th></tr></thead>"
                + "      <tbody id='kioskBooksBody'></tbody></table></div>"
                + "    </div>"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'>"
                + "        <div><h2 class='panel-title'>Nhật ký giao dịch APDU</h2><div class='panel-sub'>Các bước chip xử lý lệnh và ký RSA-1024</div></div>"
                + "        <button class='btn-soft' onclick=\"document.getElementById('kioskApduLog').textContent='Đã xóa log. Sẵn sàng quẹt thẻ...';document.getElementById('kioskResultBanner').className='kiosk-banner';\">Xóa log</button>"
                + "      </div>"
                + "      <div class='step-row'>"
                + "        <span class='step-chip'>1. SELECT</span>"
                + "        <span class='step-chip'>2. VERIFY PIN</span>"
                + "        <span class='step-chip'>3. INS 0x31/32</span>"
                + "        <span class='step-chip'>4. RSA-1024</span>"
                + "        <span class='step-chip'>5. INS 0x30</span>"
                + "      </div>"
                + "      <div id='kioskResultBanner' class='kiosk-banner'></div>"
                + "      <pre id='kioskApduLog'>Sẵn sàng quẹt thẻ. Chọn một cuốn sách để thực hiện giao dịch.</pre>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB 2b: VÍ & THANH TOÁN
                + "<section id='tab-wallet' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Tạo đơn thanh toán</h2><div class='panel-sub'>Tạo một đơn; sinh viên tự chọn cách trả. Trả bằng QR: quét mã (hoặc mở đơn trên ứng dụng) và nhập PIN Ví. Trả bằng thẻ: đặt thẻ lên máy POS (Ví thẻ ảo: kéo thẻ vào ô Máy POS) và nhập PIN Ví ngay trên máy POS; chip ký duyệt, máy chủ kiểm chữ ký rồi trừ tiền. Nhập mã sinh viên để gửi đơn tới ứng dụng của người đó; để trống thì ai trả cũng được, và để trống cả số tiền để in mã QR dùng chung.</div></div></div>"
                + "    <div id='admPayForm'></div><div id='admPayResult'></div>"
                + "  </div>"
                + "</section>"
                // TAB 3: ĐIỂM DANH QR
                + "<section id='tab-attendance' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Điểm danh lớp học</h2><div class='panel-sub'>Mã QR đổi liên tục để chống gian lận, mỗi lượt điểm danh được ký RSA-1024 trên thẻ</div></div></div>"
                + "    <div class='toolbar'>"
                + "      <label class='field grow'>Môn học<select id='attCourseSelect' class='ctl'></select></label>"
                + "      <label class='field'>Thời lượng<select id='attDurationSelect' class='ctl'><option value='5'>5 phút</option><option value='10'>10 phút</option><option value='15' selected>15 phút</option><option value='30'>30 phút</option></select></label>"
                + "      <label class='field'>Đổi mã QR<select id='attRotationSelect' class='ctl'><option value='15'>Mỗi 15 giây</option><option value='20' selected>Mỗi 20 giây</option><option value='30'>Mỗi 30 giây</option></select></label>"
                + "      <button class='btn-primary' onclick='openAttSession()'>Mở phiên điểm danh</button>"
                + "      <button class='btn-soft' id='btnFullscreenProj' style='display:none;' onclick='openFullscreenProjector()'>Phóng to máy chiếu</button>"
                + "      <button class='btn-danger' id='btnCloseSession' style='display:none;' onclick='closeAttSession()'>Đóng phiên</button>"
                + "    </div>"
                + "    <div id='noSessionBanner' class='empty'>Chưa có phiên điểm danh nào đang mở.<br>Chọn môn học rồi nhấn <strong>Mở phiên điểm danh</strong> để chiếu mã QR cho cả lớp.</div>"
                + "    <div id='projectorBox' class='proj-grid' style='display:none;'>"
                + "      <div class='qr-card'>"
                + "        <div id='projCourseTitle' class='proj-title'></div>"
                + "        <div id='projCourseMeta' class='panel-sub' style='margin-bottom:8px;'></div>"
                + "        <div id='projSessionRemaining' class='pill-ok'></div>"
                + "        <img id='projectorQrImg' class='qr-img' alt='Mã QR điểm danh lớp học'/>"
                + "        <div class='bar-bg'><div id='projQrBar' class='bar-fill'></div></div>"
                + "        <div id='projQrCountdown' class='countdown'></div>"
                + "        <div class='otp-box'>Mã dự phòng khi không quét được QR<div id='projOtpCode' class='otp-val'>------</div></div>"
                + "      </div>"
                + "      <div style='min-width:0;'>"
                + "        <div class='panel-head' style='align-items:center;margin-bottom:10px;'><div id='projCountText' class='proj-title'>Đã điểm danh: 0 / 0 sinh viên</div><button class='btn-soft' onclick='refreshSessions()'>Làm mới</button></div>"
                + "        <div class='table-wrap'><table><thead><tr><th>MSSV</th><th>Họ tên</th><th>Lớp</th><th>Trạng thái</th><th>Phương thức</th><th>Thời gian</th><th>RSA-1024</th></tr></thead>"
                + "        <tbody id='projRosterBody' class='nw'></tbody></table></div>"
                + "      </div>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                // TAB 4: CƠ SỞ DỮ LIỆU
                + "<section id='tab-database' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'><div><h2 class='panel-title'>Tổng quan dữ liệu</h2><div class='panel-sub'>Trạng thái thẻ, ví điện tử, mượn sách và nhật ký kiểm toán</div></div><button class='btn-soft' onclick='refreshDb()'>Làm mới</button></div>"
                + "    <div class='stats'>"
                + "      <div class='stat-card'><div class='stat-lbl'>Tổng số thẻ</div><div class='stat-val' id='stCards'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Lượt điểm danh</div><div class='stat-val' id='stAtt'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Sách đang mượn</div><div class='stat-val' id='stBooks'>-</div></div>"
                + "      <div class='stat-card'><div class='stat-lbl'>Nhật ký bảo mật</div><div class='stat-val' id='stAudit'>-</div></div>"
                + "    </div>"
                + "    <div class='table-wrap'><table><thead><tr><th>MSSV / Serial</th><th>Họ và tên</th><th>Ngày sinh</th><th>Lớp</th><th>Khoa</th><th class='num'>Số dư ví</th><th class='num'>Điểm RL</th><th class='num'>Điểm danh</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>"
                + "    <tbody id='cardsTableBody'></tbody></table></div>"
                + "  </div>"
                + "</section>"
                + "<section id='tab-sqlite' class='tab-panel'>"
                + "  <div class='panel-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Trình duyệt SQLite</h2><div id='dbExplorerMeta' class='panel-sub'>Đang tải danh sách bảng...</div></div>"
                + "      <div class='row'><button class='btn-soft' onclick='refreshDbExplorer(true)'>Làm mới</button><button class='btn-soft' onclick='downloadSqliteDb()'>Tải smartcard.db</button></div>"
                + "    </div>"
                + "    <div class='db-explorer-grid'>"
                + "      <div style='min-width:0;'><div class='lbl'>Danh sách bảng</div><div id='dbTableList' class='db-table-list'>Đang tải...</div></div>"
                + "      <div style='min-width:0;'>"
                + "        <div class='db-subtabs'>"
                + "          <div class='db-subtab-group'>"
                + "            <button id='dbSubBtnData' class='db-subtab active' onclick=\"switchDbSubTab('data')\">Dữ liệu</button>"
                + "            <button id='dbSubBtnSchema' class='db-subtab' onclick=\"switchDbSubTab('schema')\">Cấu trúc</button>"
                + "            <button id='dbSubBtnSql' class='db-subtab' onclick=\"switchDbSubTab('sql')\">Truy vấn SQL</button>"
                + "          </div>"
                + "          <span id='dbActiveTableBadge' class='code-pill'>cards</span>"
                + "        </div>"
                + "        <div id='dbViewData'>"
                + "          <div class='db-toolbar'>"
                + "            <input id='dbSearchInput' class='ctl db-search' type='text' aria-label='Lọc dữ liệu bảng' placeholder='Lọc theo bất kỳ cột nào...' onkeydown=\"if(event.key==='Enter')applyDbSearch()\"/>"
                + "            <div class='row'>"
                + "              <button class='btn-primary' onclick='applyDbSearch()'>Tìm</button>"
                + "              <button class='btn-soft' onclick='clearDbSearch()'>Xóa lọc</button>"
                + "              <span id='dbPageInfo'>0 dòng</span>"
                + "              <button id='dbPrevBtn' class='btn-soft' onclick='pageDbTable(-1)'>Trước</button>"
                + "              <button id='dbNextBtn' class='btn-soft' onclick='pageDbTable(1)'>Sau</button>"
                + "            </div>"
                + "          </div>"
                + "          <div class='table-wrap tall'><table><thead id='dbRawHead'></thead><tbody id='dbRawBody'></tbody></table></div>"
                + "        </div>"
                + "        <div id='dbViewSchema' style='display:none;'>"
                + "          <div class='table-wrap' style='margin-bottom:16px;'><table><thead><tr><th>#</th><th>Tên cột</th><th>Kiểu dữ liệu</th><th>PK</th><th>NOT NULL</th><th>Mặc định</th><th>Khóa ngoại</th></tr></thead><tbody id='dbSchemaBody'></tbody></table></div>"
                + "          <div class='lbl'>Lệnh tạo bảng (DDL)</div>"
                + "          <pre id='dbDdlBox'></pre>"
                + "        </div>"
                + "        <div id='dbViewSql' style='display:none;'>"
                + "          <div class='db-chip-row' id='dbSqlPresetChips'></div>"
                + "          <textarea id='dbSqlInput' class='db-sql-box' aria-label='Câu lệnh SQL' spellcheck='false' placeholder='SELECT * FROM cards LIMIT 50;' onkeydown=\"if((event.ctrlKey||event.metaKey)&&event.key==='Enter')runReadOnlySql()\">SELECT * FROM cards ORDER BY created_at DESC LIMIT 50;</textarea>"
                + "          <div class='db-toolbar' style='margin-top:10px;flex-wrap:nowrap;'>"
                + "            <div id='dbSqlMeta' class='panel-sub'>Chỉ cho phép câu lệnh chỉ đọc: SELECT, WITH, PRAGMA, EXPLAIN (Ctrl+Enter để chạy)</div>"
                + "            <button class='btn-primary' onclick='runReadOnlySql()'>Chạy truy vấn</button>"
                + "          </div>"
                + "          <div class='table-wrap tall'><table><thead id='dbSqlHead'></thead><tbody id='dbSqlBody'></tbody></table></div>"
                + "        </div>"
                + "      </div>"
                + "    </div>"
                + "  </div>"
                + "</section>"
                + "</main>"
                + "</div></div>"
                + "</div>"
                + "</div>"
                + "<button id='apduFloatingFab' class='apdu-fab' onclick='toggleApduPopup()' title='Bật/tắt popup Giám sát APDU'>"
                + "  <svg class='ico' aria-hidden='true'><use href='#i-pulse'/></svg>"
                + "  <span>Giám sát APDU</span>"
                + "  <span id='fabBadgeApdu' class='tab-badge' style='background:rgba(255,255,255,0.2);color:#fff;'>0</span>"
                + "</button>"
                // POPUP: LIVE APDU MONITOR
                + "<div id='tab-monitor' class='apdu-modal-overlay' role='dialog' aria-modal='true' aria-label='Giám sát APDU trực tiếp' onclick=\"if(event.target===this)setApduPopupOpen(false)\">"
                + "  <div class='apdu-modal-card'>"
                + "    <div class='panel-head'>"
                + "      <div><h2 class='panel-title'>Giám sát APDU trực tiếp (Hex &amp; Bản rõ)</h2><div id='apduMonitorMeta' class='panel-sub'>Nhận mọi lệnh APDU từ điện thoại theo thời gian thực</div></div>"
                + "      <div class='row'><button id='btnToggleApduPause' class='btn-soft' onclick='toggleApduPause()'>Tạm dừng</button><button class='btn-danger' onclick='clearApduMonitor()'>Xóa log</button><button class='btn-primary' onclick='setApduPopupOpen(false)'>Đóng</button></div>"
                + "    </div>"
                + "    <div class='lbl'>Đọc trực tiếp từ chip</div>"
                + "    <div class='inspect-bar'>"
                + "      <button class='btn-soft' title='APDU 80 21 01' onclick=\"inspectChip('AES_RAW')\">Bản mã AES thô</button>"
                + "      <button class='btn-soft' title='APDU 80 13 01/02' onclick=\"inspectChip('RSA_CAMPUS')\">Khóa công khai RSA Campus</button>"
                + "      <button class='btn-soft' title='APDU 80 13 01/02' onclick=\"inspectChip('RSA_WALLET')\">Khóa công khai RSA Ví</button>"
                + "    </div>"
                + "    <div id='inspectResultBox' class='inspect-res'></div>"
                + "    <div class='apdu-toolbar'>"
                + "      <label class='field'>Nhóm lệnh<select id='apduFilterSelect' class='ctl' onchange='renderApduEntries()'>"
                + "        <option value='ALL'>Tất cả gói APDU</option>"
                + "        <option value='PIN'>PIN &amp; PUK (0x10-0x12)</option>"
                + "        <option value='DATA'>Hồ sơ AES &amp; Ảnh (0x20-0x23)</option>"
                + "        <option value='RSA'>RSA-1024 (0x13-0x15)</option>"
                + "        <option value='WALLET'>Ví điện tử (0x44)</option>"
                + "        <option value='CAMPUS'>Điểm danh &amp; Thư viện (0x30-0x33)</option>"
                + "        <option value='SELECT'>SELECT Applet (00 A4)</option>"
                + "      </select></label>"
                + "      <span id='apduCountInfo' class='countdown'>0 gói APDU</span>"
                + "    </div>"
                + "    <div id='apduStreamBox' class='apdu-stream'><div class='panel-sub'>Đang chờ lệnh APDU từ điện thoại...</div></div>"
                + "  </div>"
                + "</div>"
                // CHẾ ĐỘ MÁY CHIẾU
                + "<div id='fsProjectorModal' class='fs-modal'>"
                + "  <div id='fsCourseTitle' class='fs-title'></div>"
                + "  <div id='fsCourseMeta' class='fs-meta'></div>"
                + "  <img id='fsQrImg' class='fs-qr' alt='Mã QR điểm danh'/>"
                + "  <div class='fs-bar'><div class='bar-bg'><div id='fsQrBar' class='bar-fill'></div></div><div id='fsQrCountdown' class='countdown'></div></div>"
                + "  <div class='otp-box'>Mã dự phòng<div id='fsOtpCode' class='otp-val'>------</div></div>"
                + "  <div id='fsCountText' class='fs-count'></div>"
                + "  <button class='btn-soft' onclick='closeFullscreenProjector()'>Thu nhỏ</button>"
                + "</div>";
        String scriptPart = "<script>" + adminPortalScript() + adminLayoutScript()
                + "let activeSession=null; let lastRenderedSlot=-1; let lastRenderedSid=-1; let serverClockOffsetSec=0; let cachedCards=[]; let blankChip=false; let writingCard=false;"
                + "let staffToken=''; let staffProfile=null;"
                + "let apduEntries=[]; let lastApduSeq=0; let apduPaused=false; let lastAesCipherHex=''; let apduPopupOpen=false;"
                + "let dbExplorerTables=[]; let dbActiveTable=''; let dbTableOffset=0; const dbTableLimit=50; let dbTableTotalRows=0; let dbSubTab='data';"
                + "let dbRenderedCols=[]; let dbRenderedRows=[]; let dbSqlRenderedCols=[]; let dbSqlRenderedRows=[]; let cellModalRawText='';"
                + "try{staffToken=sessionStorage.getItem('smartid_staff_token')||'';}catch(e){}"
                + "function escHtml(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;');}"
                + "function clearStaffUiState(){"
                + "  admClearState(); closeFullscreenProjector(); closeCellModal(); activeSession=null; lastRenderedSlot=-1; lastRenderedSid=-1; cachedCards=[];"
                + "  dbExplorerTables=[]; dbActiveTable=''; dbTableOffset=0; dbTableTotalRows=0; dbRenderedCols=[]; dbRenderedRows=[]; dbSqlRenderedCols=[]; dbSqlRenderedRows=[];"
                + "  ['cardsListContainer','cardsTableBody','kioskBooksBody','projRosterBody','dbTableList','dbRawHead','dbRawBody','dbSchemaBody','dbSqlHead','dbSqlBody'].forEach(id=>{const el=document.getElementById(id);if(el)el.innerHTML='';});"
                + "  const ddl=document.getElementById('dbDdlBox'); if(ddl)ddl.textContent='';"
                + "  const dbm=document.getElementById('dbExplorerMeta'); if(dbm)dbm.textContent='';"
                + "  const pQr=document.getElementById('projectorQrImg'); if(pQr)pQr.removeAttribute('src');"
                + "  const fQr=document.getElementById('fsQrImg'); if(fQr)fQr.removeAttribute('src');"
                + "  const b=document.getElementById('topActiveCardBadge'); if(b){b.className='top-pill none';b.textContent='Chưa đăng nhập';}"
                + "  const l1=document.getElementById('logBox'); if(l1)l1.textContent='Sẵn sàng nạp thẻ...';"
                + "  const l2=document.getElementById('kioskApduLog'); if(l2)l2.textContent='Sẵn sàng quẹt thẻ tại Quầy Thư viện.';"
                + "  clearChipPins(); fillChipProfile(null); showChipAuth(null); document.getElementById('chipBanner').className='kiosk-banner'; document.getElementById('chipStatus').textContent='Nhấn Kiểm tra thẻ để xem trạng thái';"
                + "  ['eepromCampusPin','eepromWalletPin'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});"
                + "  const eb=document.getElementById('eepromBanner'); if(eb)eb.className='kiosk-banner';"
                + "  const ec=document.getElementById('eepromContent'); if(ec)ec.innerHTML='';"
                + "  apduEntries=[]; lastApduSeq=0; lastAesCipherHex=''; setApduPopupOpen(false);"
                + "  const fab=document.getElementById('apduFloatingFab'); if(fab)fab.style.display='none';"
                + "  const ab=document.getElementById('apduStreamBox'); if(ab)ab.innerHTML='<div style=\"color:#64748b;\">Đang chờ lệnh APDU từ điện thoại...</div>';"
                + "  const ir=document.getElementById('inspectResultBox'); if(ir){ir.style.display='none';ir.textContent='';}"
                + "  const tb=document.getElementById('tabBadgeApdu'); if(tb)tb.textContent='0';"
                + "  const fb=document.getElementById('fabBadgeApdu'); if(fb)fb.textContent='0';"
                + "}"
                + "function roleLabel(r){return r==='ADMIN'?'Quản trị viên':(r==='DEV'?'Kỹ thuật viên':(r||''));}"
                + "const CHIP_FIELDS={chipSid:'studentId',chipName:'fullName',chipDob:'dob',chipClass:'className',chipDept:'department'};"
                + "function clearChipPins(){['chipPin','chipNewPin','chipNewPin2','chipAdminPass'].forEach(id=>{document.getElementById(id).value='';});}"
                + "function showChipAuth(d){"
                + "  const box=document.getElementById('chipAuthResult'); box.style.display=d&&d.challengeHex?'block':'none';"
                + "  box.innerHTML=d&&d.challengeHex?'<b>1. Chuỗi ngẫu nhiên máy tính gửi</b><br>'+escHtml(d.challengeHex)+'<br><b>2. Chữ ký thẻ trả về</b><br>'+escHtml(d.signatureHex||'Thẻ không trả chữ ký')+'<br><b>3. Kết quả</b><br>'+escHtml((d.success?'✓ ':'✗ ')+d.message):'';"
                + "}"
                + "function fillChipProfile(p){"
                + "  Object.keys(CHIP_FIELDS).forEach(id=>{document.getElementById(id).value=p?(p[CHIP_FIELDS[id]]||''):'';});"
                + "  document.getElementById('chipSid').readOnly=!!(p&&p.studentId);"
                + "}"
                + "async function chipAction(action){"
                + "  const val=id=>document.getElementById(id).value;"
                + "  const banner=document.getElementById('chipBanner');"
                + "  const show=(ok,msg)=>{banner.className='kiosk-banner '+(ok?'ok':'err');banner.textContent=(ok?'✓ ':'✗ ')+msg;};"
                + "  if(action==='CHANGE_PIN'&&val('chipNewPin')!==val('chipNewPin2')){show(false,'Hai lần nhập PIN mới không giống nhau.');return;}"
                + "  const body={action,pin:val('chipPin'),newPin:val('chipNewPin')}; if(action==='UNBLOCK')body.adminPassword=val('chipAdminPass');"
                + "  Object.keys(CHIP_FIELDS).forEach(id=>{body[CHIP_FIELDS[id]]=val(id);});"
                + "  const btns=document.querySelectorAll('.chip-btn'); btns.forEach(b=>{b.disabled=true;}); showChipAuth(null);"
                + "  try{"
                + "    const r=await authFetch('/api/reader/card',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});"
                + "    const d=await r.json();"
                + "    show(d.success,(d.message||'Không thực hiện được.')+(d.swHex?' (SW='+d.swHex+')':''));"
                + "    showChipAuth(d);"
                + "    if(d.triesLeft>=0){"
                + "      const tries=d.triesLeft===0?'<span class=\"pill-warn\">Đang khóa PIN</span>':'<span class=\"pill-ok\">Còn '+d.triesLeft+' lần thử PIN</span>';"
                + "      document.getElementById('chipStatus').innerHTML=tries+' &nbsp;'+escHtml((d.studentId?'Thẻ '+d.studentId+' · ':'')+(d.hasProfile?'Đã có hồ sơ':'Chưa có hồ sơ')+' · Đầu đọc: '+d.reader);"
                + "    }else if(d.swHex){document.getElementById('chipStatus').textContent='Chưa rõ trạng thái thẻ, hãy nhấn Kiểm tra thẻ';}"
                + "    if(d.success){"
                + "      if(action==='READ'||action==='WRITE') fillChipProfile(d.profile);"
                + "      if(action==='CHANGE_PIN'||action==='UNBLOCK') clearChipPins();"
                + "      if(action!=='STATUS'&&action!=='AUTH') refreshDb();"
                + "    }else if(/^(63C|6983|6984)/.test(d.swHex||'')){clearChipPins();}"
                + "  }catch(e){show(false,'Không kết nối được máy chủ. Hãy kiểm tra lại thẻ trước khi thử lại.');}"
                + "  finally{btns.forEach(b=>{b.disabled=false;});}"
                + "}"
                + "function getAllowedTabs(role){"
                + "  if(role==='ADMIN') return ['cards','manage','issue','audit','chip','kiosk','wallet','attendance','database','home'];"
                + "  if(role==='DEV') return ['eeprom','jcide','sqlite','monitor'];"
                + "  return [];"
                + "}"
                + "function applyStaffUi(){"
                + "  const modal=document.getElementById('staffLoginModal');"
                + "  const pill=document.getElementById('staffInfoPill');"
                + "  const btnOut=document.getElementById('btnWebLogout');"
                + "  if(!staffToken||!staffProfile){"
                + "    clearStaffUiState();"
                + "    document.getElementById('staffAvatar').textContent='';"
                + "    modal.style.display='flex'; pill.style.display='none'; btnOut.style.display='none'; document.getElementById('btnWebChangePw').style.display='none';"
                + "    return;"
                + "  }"
                + "  modal.style.display='none';"
                + "  pill.style.display='block'; pill.innerHTML=`${escHtml(staffProfile.fullName)}<small>${escHtml(roleLabel(staffProfile.role))}</small>`;"
                + "  const words=String(staffProfile.fullName||staffProfile.username||'').trim().split(/\\s+/).filter(Boolean);"
                + "  document.getElementById('staffAvatar').textContent=words.length?(words.length>1?words[0][0]+words[words.length-1][0]:words[0].slice(0,2)).toUpperCase():'';"
                + "  btnOut.style.display='inline-block'; document.getElementById('btnWebChangePw').style.display='inline-block';"
                + "  document.getElementById('homeHello').textContent=staffProfile.fullName||staffProfile.username||'';"
                + "  const allowed=getAllowedTabs(staffProfile.role);"
                + "  ['home','cards','manage','issue','audit','chip','eeprom','jcide','sqlite','kiosk','wallet','attendance','database'].forEach(t=>{"
                + "    const b=document.getElementById('tab-btn-'+t);"
                + "    if(b) b.style.display=allowed.includes(t)?'flex':'none';"
                + "  });"
                + "  const mBtn=document.getElementById('tab-btn-monitor'); if(mBtn) mBtn.style.display=allowed.includes('monitor')?'flex':'none';"
                + "  document.querySelectorAll('.nav-top').forEach(b=>{const g=[...document.querySelectorAll('.subnav .nav-group')].find(x=>x.dataset.label===b.dataset.group); b.style.display=(g&&[...g.querySelectorAll('.tab-btn')].some(x=>x.style.display!=='none'))?'flex':'none';});"
                + "  const fab=document.getElementById('apduFloatingFab'); if(fab) fab.style.display=(allowed.includes('monitor')&&!apduPopupOpen)?'inline-flex':'none';"
                + "  let curTab=''; try{curTab=localStorage.getItem('smartid_pc_tab_v2')||'';}catch(e){}"
                + "  if(curTab==='monitor'||!allowed.includes(curTab)){"
                + "    curTab='home';"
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
                + "      staffToken=d.token; staffProfile=d.admin||{username:u,fullName:u,role:'ADMIN'};"
                + "      try{sessionStorage.setItem('smartid_staff_token',staffToken);}catch(e){}"
                + "      document.getElementById('webLoginPass').value='';"
                + "      staffSessionReady(!!d.mustChangePassword);"
                + "    }else{"
                + "      err.textContent=d.message||'Đăng nhập thất bại.'; err.style.display='block';"
                + "    }"
                + "  }catch(e){err.textContent='Không kết nối được BridgeServer.';err.style.display='block';}"
                + "}"
                + "function staffSessionReady(mustChange){"
                + "  applyStaffUi();"
                + "  if(mustChange){admOpenChangePassword(true);}else{loadInitialStaffData();}"
                + "}"
                + "async function doStaffLogout(){"
                + "  try{await authFetch('/api/auth/admin-logout',{method:'POST'});}catch(e){}"
                + "  staffToken=''; staffProfile=null;"
                + "  try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}"
                + "  applyStaffUi();"
                + "}"
                + "function switchTab(name){"
                + "  const valid=['home','cards','manage','issue','audit','chip','eeprom','jcide','sqlite','kiosk','wallet','attendance','database'];"
                + "  const allowed=staffProfile?getAllowedTabs(staffProfile.role):['cards'];"
                + "  const target=(valid.includes(name)&&allowed.includes(name))?name:(allowed.find(t=>valid.includes(t))||'cards');"
                + "  valid.forEach(t=>{"
                + "    const p=document.getElementById('tab-'+t); const b=document.getElementById('tab-btn-'+t);"
                + "    if(p) p.classList.toggle('active',t===target);"
                + "    if(b) b.classList.toggle('active',t===target);"
                + "  });"
                + "  const tbtn=document.getElementById('tab-btn-'+target); const grp=tbtn&&tbtn.closest('.nav-group');"
                + "  if(tbtn){document.getElementById('pageTitle').textContent=tbtn.querySelector('span').textContent; document.getElementById('pageCrumb').textContent=grp?grp.dataset.label:'';}"
                + "  const gl=grp?grp.dataset.label:''; document.querySelectorAll('.subnav .nav-group').forEach(g=>g.classList.toggle('cur',g===grp)); document.querySelectorAll('.nav-top').forEach(b=>b.classList.toggle('active',!!gl&&b.dataset.group===gl)); document.body.classList.toggle('has-subnav',!!grp);"
                + "  document.body.classList.toggle('on-home',target==='home'); const ae=document.activeElement; if(ae&&ae.closest&&ae.closest('.side')) ae.blur();"
                + "  try{localStorage.setItem('smartid_pc_tab_v2',target);}catch(e){}"
                + "  if(target==='sqlite'&&staffToken) refreshDbExplorer(true);"
                + "  if(target==='eeprom'&&staffToken) loadChipDump(false);"
                + "  if(target==='manage'&&staffToken) admLoadCards();"
                + "  if(target==='issue'&&staffToken) admInitIssueForm();"
                + "  if(target==='audit'&&staffToken) admLoadAudit();"
                + "  if(target==='wallet'&&staffToken) walInit();"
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
                + "function methodLabel(m){if(m==='QR_SCAN')return 'QR Camera';if(m==='OTP_CODE')return 'Mã 6 số';if(m==='CARD_READER')return 'Đầu đọc thẻ';if(m==='CARD_TAP')return 'Áp thẻ';return m||'-';}"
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
                + "      tr.innerHTML=`<td><b>${escHtml(item.studentId)}</b></td><td>${escHtml(item.fullName)}</td><td>${escHtml(item.className)}</td><td>${item.checkedIn?'<span class=\"pill-ok\">Có mặt</span>':'<span class=\"pill-wait\">Chờ điểm danh</span>'}</td><td>${item.checkedIn?methodLabel(item.checkinMethod):'-'}</td><td>${item.checkedIn?fmtTimeSec(item.timestampSeconds):'-'}</td><td>${item.checkedIn?(item.verifiedByServer?'<span class=\"pill-ok\">Hợp lệ</span>':'<span class=\"pill-warn\">Lỗi</span>'):'-'}</td>`;"
                + "      tb.appendChild(tr);"
                + "    });"
                + "    const cntTxt=`Đã điểm danh: ${checked} / ${(rows||[]).length} sinh viên`;"
                + "    document.getElementById('projCountText').textContent=cntTxt;"
                + "    document.getElementById('fsCountText').textContent=cntTxt;"
                + "  }catch(e){}"
                + "}"
                + "function openFullscreenProjector(){if(activeSession)document.getElementById('fsProjectorModal').style.display='flex';}"
                + "function closeFullscreenProjector(){document.getElementById('fsProjectorModal').style.display='none';}"
                + "function updateTopPill(studentId, fullName, locked, cardPresent){"
                + "  const pill=document.getElementById('topActiveCardBadge');"
                + "  if(!studentId){pill.className='top-pill none';pill.textContent=cardPresent?'Thẻ trên đầu đọc chưa được cấp':'Chưa có thẻ trên đầu đọc';return;}"
                + "  pill.className='top-pill'+(locked?' locked':'');"
                + "  pill.textContent='Trên đầu đọc: '+studentId+(fullName?(' • '+fullName):'')+(locked?' (đã khóa)':'');"
                + "}"
                + "function writeBlankCardByIndex(idx){"
                + "  const c=cachedCards[idx]; if(!c||!blankChip)return;"
                + "  writeBlankCard(c);"
                + "}"
                + "function deleteCardByIndex(idx){"
                + "  const c=cachedCards[idx]; if(!c)return;"
                + "  deleteCard(c.studentId);"
                + "}"
                + "function statusPillHtml(c){"
                + "  const st=(c.cardStatus||(c.cardLocked?'PIN_LOCKED':'ACTIVE')).toUpperCase();"
                + "  if(st==='REVOKED') return '<span class=\"pill-warn\">Đã thu hồi</span>';"
                + "  if(st==='EXPIRED') return '<span class=\"pill-wait\">Hết hạn</span>';"
                + "  if(st==='PIN_LOCKED'||c.cardLocked) return '<span class=\"pill-warn\">Khóa PIN</span>';"
                + "  return '<span class=\"pill-ok\">Hoạt động</span>';"
                + "}"
                + "async function refreshDb(){"
                + "  if(!staffToken||!staffProfile)return;"
                + "  if(staffProfile.role!=='ADMIN'){"
                + "    refreshDbExplorer(false);"
                + "    try{const s=await (await fetch('/api/status')).json(); updateTopPill(s.activeStudentId, String(s.activeStudentInfo||'').split('|')[1]||'', false, s.cardPresent);}catch(e){}"
                + "    return;"
                + "  }"
                + "  const r=await authFetch('/api/db-summary');"
                + "  if(!r.ok)return;"
                + "  const d=await r.json();"
                + "  cachedCards=d.cards||[];"
                + "  blankChip=d.physicalReader&&!d.activeStudentId&&staffProfile.role==='ADMIN';"
                + "  document.getElementById('stCards').textContent=d.totalCards+' thẻ';"
                + "  document.getElementById('stAtt').textContent=d.totalAttendance+' lượt';"
                + "  document.getElementById('stBooks').textContent=d.borrowedBooks+' cuốn';"
                + "  document.getElementById('stAudit').textContent=d.totalAuditLogs+' bản ghi';"
                + "  document.getElementById('tabBadgeDb').textContent=d.totalCards;"
                + "  const activeCard=cachedCards.find(c=>c.studentId===d.activeStudentId);"
                + "  updateTopPill(d.activeStudentId, activeCard?activeCard.fullName:'', activeCard?!!activeCard.cardLocked:false, d.cardPresent);"
                + "  renderCardsShowcase(d.activeStudentId); renderHome(d);"
                + "  const tb=document.getElementById('cardsTableBody'); tb.innerHTML='';"
                + "  const canMutate=!!staffProfile&&staffProfile.role==='ADMIN';"
                + "  cachedCards.forEach((c,idx)=>{"
                + "    const tr=document.createElement('tr');"
                + "    const isRevoked=(c.cardStatus==='REVOKED');"
                + "    const revBtn=(canMutate&&!isRevoked)?`<button class='btn-danger btn-sm' onclick='deleteCardByIndex(${idx})'>Thu hồi</button>`:'';"
                + "    tr.innerHTML=`<td class='nw'><b>${escHtml(c.studentId)}</b><div class='cell-sub'>${escHtml(c.cardSerial||'-')}</div></td><td class='nw'>${escHtml(c.fullName)}</td><td class='nw'>${escHtml(c.dob)}</td><td class='nw'>${escHtml(c.className)}</td><td class='dept'>${escHtml(c.department)}</td><td class='num'>${(c.walletBalance??0).toLocaleString('vi-VN')} đ</td><td class='num'>${c.trainingScore}</td><td class='num'>${c.attendanceCount}</td><td>${statusPillHtml(c)}</td><td class='nw'>${blankChip?`<button class='btn-soft btn-sm' onclick='writeBlankCardByIndex(${idx})'>Ghi thẻ</button> `:''}${revBtn}</td>`;"
                + "    tb.appendChild(tr);"
                + "  });"
                + "}"
                + "async function writeBlankCard(c){"
                + "  switchTab('manage'); await admOpenCard(c.studentId); if(admDetail&&admDetail.card&&admDetail.card.studentId===c.studentId)admShowReissue();"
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
                + "    const lockBadge=d.cardLocked?'<span class=\"pill-warn\">Thẻ đang khóa</span>':'<span class=\"pill-ok\">Sẵn sàng</span>';"
                + "    document.getElementById('kioskCardStatus').innerHTML=`Đang mượn <b>${myCount}/5 cuốn</b> &nbsp;${activeId?lockBadge:'<span class=\"pill-wait\">'+(d.cardPresent?'Thẻ chưa được cấp':'Chưa có thẻ')+'</span>'}`;"
                + "    document.getElementById('kioskReaderMeta').textContent=`Đầu đọc: ${d.reader||'-'}`;"
                + "    window.kioskBooks={}; books.forEach(b=>{window.kioskBooks[b.bookCode]=b;});"
                + "    const titles={};"
                + "    books.forEach(b=>{const k=b.bookTitle+'|'+b.author;const t=titles[k]||(titles[k]={total:0,free:0});t.total++;if(!b.borrowed&&!b.heldRequestId)t.free++;});"
                + "    refreshKioskRequests();"
                + "    const tb=document.getElementById('kioskBooksBody'); tb.innerHTML='';"
                + "    books.forEach(b=>{"
                + "      const hex='0x'+b.bookCode.toString(16).toUpperCase().padStart(4,'0');"
                + "      const isMine=b.borrowed&&b.studentId===activeId;"
                + "      let statusHtml='<span class=\"pill-ok\">Có sẵn</span>';"
                + "      let actionHtml=`<button class='btn-primary btn-sm' onclick=\"kioskTransact('BORROW',${b.bookCode})\">Mượn</button>`;"
                + "      if(!b.borrowed&&b.heldRequestId){"
                + "        statusHtml=`<span class=\"pill-wait\">Giữ cho yêu cầu #${b.heldRequestId}${b.heldBy?' ('+escHtml(b.heldBy)+')':''}</span>`;"
                + "        actionHtml='<span class=\"cell-sub\">Duyệt ở mục Yêu cầu mượn</span>';"
                + "      }else if(isMine){"
                + "        statusHtml='<span class=\"pill-info\">Đang mượn</span>';"
                + "        actionHtml=`<button class='btn-soft btn-sm' onclick=\"kioskTransact('RETURN',${b.bookCode})\">Trả</button>`;"
                + "      }else if(b.borrowed){"
                + "        statusHtml=`<span class=\"pill-wait\">${escHtml(b.studentId||'SV khác')} đang mượn</span>`;"
                + "        actionHtml=`<button class='btn-soft btn-sm' onclick=\"kioskTransact('RETURN',${b.bookCode})\">Trả</button>`;"
                + "      }"
                + "      const rsaCell=(b.borrowed&&b.rsaSignatureHex)?(b.verifiedByServer?'<span class=\"pill-ok\">Hợp lệ</span>':'<span class=\"pill-wait\">Đã ký chip</span>'):'-';"
                + "      const tr=document.createElement('tr');"
                + "      const t=titles[b.bookTitle+'|'+b.author]||{total:1,free:0};"
                + "      const copies=`Còn ${t.free}/${t.total} bản`;"
                + "      tr.innerHTML=`<td><span class='code-pill'>${hex}</span></td><td><b>${escHtml(b.bookTitle)}</b><div class='cell-sub'>${escHtml(b.author)} · ${copies} <button class='btn-soft btn-sm' title='Thêm một bản của sách này' onclick='kioskAddCopy(${b.bookCode})'>+1 bản</button></div></td><td>${statusHtml}</td><td>${rsaCell}</td><td style='white-space:nowrap;'>${actionHtml}</td>`;"
                + "      tb.appendChild(tr);"
                + "    });"
                + "  }catch(e){}"
                + "}"
                + "const LIB_REQ_STATUS={PENDING:['pill-wait','Chờ duyệt'],APPROVED:['pill-ok','Đã cho mượn'],REJECTED:['pill-warn','Đã từ chối'],CANCELLED:['pill-info','SV đã huỷ'],EXPIRED:['pill-info','Hết hạn giữ']};"
                + "const LIB_RET_STATUS={PENDING:['pill-wait','Chờ nhận trả'],APPROVED:['pill-ok','Đã nhận trả'],EXPIRED:['pill-info','Hết hạn']};"
                + "async function refreshKioskRequests(){"
                + "  const tb=document.getElementById('kioskRequestsBody'); if(!tb)return;"
                + "  try{"
                + "    const r=await authFetch('/api/library/requests'); if(!r.ok)return;"
                + "    const list=await r.json();"
                + "    window.kioskRequests={}; list.forEach(q=>{window.kioskRequests[q.requestId]=q;});"
                + "    if(!list.length){tb.innerHTML=\"<tr><td colspan='5' class='cell-sub'>Chưa có yêu cầu mượn nào.</td></tr>\";return;}"
                + "    tb.innerHTML=list.map(q=>{"
                + "      const ret=q.kind==='RETURN';"
                + "      const st=(ret&&LIB_RET_STATUS[q.status])||LIB_REQ_STATUS[q.status]||['pill-info',q.status];"
                + "      const kindPill=ret?\"<span class='pill-warn'>Trả sách</span>\":\"<span class='pill-info'>Mượn sách</span>\";"
                + "      const books=kindPill+(q.items||[]).map(i=>`<div>${escHtml(i.bookTitle)} <span class='cell-sub'>0x${i.bookCode.toString(16).toUpperCase().padStart(4,'0')}${i.status==='RELEASED'&&q.status==='APPROVED'?(ret?' · chưa trả':' · chưa mượn'):''}</span></div>`).join('');"
                + "      const until=q.status==='PENDING'?`<div class='cell-sub'>${ret?'Hiệu lực tới':'Giữ tới'} ${new Date(q.expiresAt*1000).toLocaleTimeString('vi-VN',{hour:'2-digit',minute:'2-digit'})}</div>`:(q.note?`<div class='cell-sub'>${escHtml(q.note)}</div>`:'');"
                + "      const act=q.status!=='PENDING'?'':(ret?`<button class='btn-primary btn-sm' onclick='kioskApprove(${q.requestId})'>Nhận sách trả</button> <button class='btn-danger btn-sm' onclick='kioskReject(${q.requestId})'>Từ chối</button>`:`<button class='btn-primary btn-sm' onclick='kioskApprove(${q.requestId})'>Duyệt</button> <button class='btn-danger btn-sm' onclick='kioskReject(${q.requestId})'>Từ chối</button>`);"
                + "      return `<tr><td><span class='code-pill'>#${q.requestId}</span></td><td><b>${escHtml(q.studentId)}</b><div class='cell-sub'>${escHtml(q.fullName||'')}</div></td><td>${books}</td><td><span class='${st[0]}'>${st[1]}</span>${until}</td><td style='white-space:nowrap;'>${act}</td></tr>`;"
                + "    }).join('');"
                + "  }catch(e){}"
                + "}"
                + "function kioskApprove(id){"
                + "  const q=(window.kioskRequests||{})[id]; if(!q)return;"
                + "  kioskTapError('');"
                + "  const isRet=q.kind==='RETURN';"
                + "  kioskStartTap({action:'APPROVE',isReturn:isRet,requestId:id,purpose:`${isRet?'Nhận sách trả':'Duyệt yêu cầu'} #${id} của ${q.studentId} (${(q.items||[]).length} cuốn)`});"
                + "}"
                + "async function kioskReject(id){"
                + "  const reason=prompt('Lý do từ chối yêu cầu #'+id+' (sinh viên sẽ thấy):','');"
                + "  if(reason===null)return;"
                + "  const r=await authFetch('/api/library/requests/reject',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:id,reason})});"
                + "  const d=await r.json().catch(()=>({}));"
                + "  if(!r.ok)alert(d.message||'Không từ chối được yêu cầu.');"
                + "  refreshLibraryKiosk();"
                + "}"
                + "async function kioskAddCopy(code){"
                + "  if(!confirm('Thêm một bản mới của sách này vào thư viện?'))return;"
                + "  const r=await authFetch('/api/library/copies',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bookCode:code})});"
                + "  const d=await r.json().catch(()=>({}));"
                + "  if(!r.ok)alert(d.message||'Không thêm được bản sách.');"
                + "  refreshLibraryKiosk(); refreshDb();"
                + "}"
                + "let kioskPending=null;"
                + "function kioskTapShow(title,sub){"
                + "  document.getElementById('kioskTapTitle').textContent=title;"
                + "  document.getElementById('kioskTapSub').textContent=sub;"
                + "  document.getElementById('kioskTapIco').classList.add('waiting');"
                + "  document.getElementById('kioskTapModal').style.display='flex';"
                + "}"
                + "function kioskTapError(text){document.getElementById('kioskTapErr').textContent=text||'';}"
                + "async function kioskTransact(action,bookCode){"
                + "  if(kioskPending)return;"
                + "  const b=(window.kioskBooks||{})[bookCode];"
                + "  const purpose=(action==='BORROW'?'Mượn sách: ':'Trả sách: ')+(b?b.bookTitle:('mã '+bookCode));"
                + "  kioskStartTap({action,bookCode,purpose});"
                + "}"
                + "async function kioskStartTap(p){"
                + "  if(kioskPending)return;"
                + "  const purpose=p.purpose;"
                + "  p.stage='WAIT'; p.since=0; p.timer=null; p.deadline=Date.now()+110000;"
                + "  kioskPending=p;"
                + "  kioskTapError('');"
                + "  kioskTapShow('Mời đặt thẻ lên đầu đọc',purpose+' · Đặt thẻ sinh viên lên đầu đọc ở quầy (Ví thẻ ảo: kéo thẻ vào ô Đầu đọc quầy thư viện).');"
                + "  try{"
                + "    const r=await authFetch('/api/card-wait',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:'COUNTER',action:'START',purpose})});"
                + "    const d=await r.json();"
                + "    if(!r.ok){kioskTapError(d.message||'Không bắt đầu chờ thẻ được.');p.stage='ERROR';return;}"
                + "    p.since=d.tapEventId||0;"
                + "  }catch(e){kioskTapError('Lỗi kết nối: '+e);p.stage='ERROR';return;}"
                + "  kioskPollTap(p);"
                + "}"
                + "async function kioskPollTap(p){"
                + "  if(p!==kioskPending||p.stage!=='WAIT')return;"
                + "  if(Date.now()>p.deadline){p.stage='TIMEOUT';kioskTapError('Hết thời gian chờ thẻ. Bấm Huỷ rồi thử lại.');return;}"
                + "  try{"
                + "    const r=await authFetch('/api/library/status');"
                + "    if(r.ok){"
                + "      const d=await r.json();"
                + "      const fresh=d.cardSlot==='COUNTER'&&d.tapEventId>p.since;"
                + "      const physical=d.cardSlot==='PHYSICAL'&&d.cardPresent;"
                + "      if((fresh||physical)&&p===kioskPending&&p.stage==='WAIT'){"
                + "        const sid=d.activeStudentId||'';"
                + "        p.stage='SUBMIT';"
                + "        kioskTapShow(sid?('Thẻ '+sid):'Đã nhận thẻ',p.purpose+' · Thẻ đang ký giao dịch '+((p.action==='RETURN'||p.isReturn)?'trả sách':'mượn sách')+'...');"
                + "        kioskTapSubmit();"
                + "        return;"
                + "      }"
                + "    }"
                + "  }catch(e){}"
                + "  p.timer=setTimeout(()=>kioskPollTap(p),700);"
                + "}"
                + "async function kioskTapSubmit(){"
                + "  const p=kioskPending; if(!p||p.stage!=='SUBMIT')return;"
                + "  p.stage='SENDING'; kioskTapError('');"
                + "  const banner=document.getElementById('kioskResultBanner');"
                + "  const logEl=document.getElementById('kioskApduLog');"
                + "  logEl.textContent='Đang gửi chuỗi lệnh APDU qua đầu đọc tới SmartCampusApplet...';"
                + "  try{"
                + "    const r=p.action==='APPROVE'"
                + "      ?await authFetch('/api/library/requests/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:p.requestId})})"
                + "      :await authFetch('/api/library/kiosk-transact',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:p.action,bookCode:p.bookCode})});"
                + "    const d=await r.json();"
                + "    const traceText=(d.apduTrace&&d.apduTrace.length)?d.apduTrace.join('\\n'):(d.message||'');"
                + "    logEl.textContent=traceText;"
                + "    banner.className='kiosk-banner '+(d.success?'ok':'err');"
                + "    if(d.success){"
                + "      const codes=(d.chipBorrowedCodes||[]).join(', ')||'Trống';"
                + "      banner.textContent=`✓ ${d.message} | SW=${d.swHex} | EEPROM thẻ: ${d.chipBorrowedCount}/5 cuốn (${codes})`;"
                + "    }else{"
                + "      banner.textContent=`✗ ${d.message||'Giao dịch thất bại'}`;"
                + "    }"
                + "    kioskTapClose();"
                + "    refreshLibraryKiosk();"
                + "    refreshDb();"
                + "  }catch(err){"
                + "    banner.className='kiosk-banner err';"
                + "    banner.textContent='✗ Lỗi kết nối đầu đọc: '+err;"
                + "    kioskTapClose();"
                + "  }"
                + "}"
                + "function kioskTapClose(){"
                + "  const p=kioskPending; kioskPending=null;"
                + "  if(p&&p.timer)clearTimeout(p.timer);"
                + "  document.getElementById('kioskTapModal').style.display='none';"
                + "  authFetch('/api/card-wait',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:'COUNTER',action:'DONE'})}).catch(()=>{});"
                + "}"
                + "async function deleteCard(id){"
                + "  switchTab('manage'); await admOpenCard(id); if(admDetail&&admDetail.card&&admDetail.card.studentId===id)admShowRevoke();"
                + "}"
                + "function uploadCustomScr(input){"
                + "  if(!input.files||!input.files[0])return;"
                + "  document.getElementById('scrFileName').textContent=input.files[0].name;"
                + "  const reader=new FileReader();"
                + "  reader.onload=async(e)=>{"
                + "    const text=e.target.result;"
                + "    const r=await authFetch('/api/load-scr',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scriptContent:text})});"
                + "    const d=await r.json();"
                + "    if(!r.ok){document.getElementById('logBox').textContent='✗ '+(d.message||'Không có quyền nạp .scr');return;}"
                + "    document.getElementById('logBox').textContent='✓ Đã nạp file .scr và cập nhật SQLite:\\nSinh viên: '+d.activeStudentInfo+'\\n\\n'+d.logs.join('\\n');"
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
                + "function setApduPopupOpen(open){"
                + "  apduPopupOpen=!!open;"
                + "  const modal=document.getElementById('tab-monitor');"
                + "  if(modal) modal.classList.toggle('open',apduPopupOpen);"
                + "  const btn=document.getElementById('tab-btn-monitor');"
                + "  if(btn) btn.classList.toggle('active',apduPopupOpen);"
                + "  const fab=document.getElementById('apduFloatingFab');"
                + "  if(fab){"
                + "    const canMonitor=!!(staffToken&&staffProfile&&getAllowedTabs(staffProfile.role).includes('monitor'));"
                + "    fab.style.display=(canMonitor&&!apduPopupOpen)?'inline-flex':'none';"
                + "  }"
                + "  if(apduPopupOpen) renderApduEntries();"
                + "}"
                + "function toggleApduPopup(){setApduPopupOpen(!apduPopupOpen);}"
                + "function renderApduEntries(){"
                + "  const box=document.getElementById('apduStreamBox'); if(!box)return;"
                + "  const filter=(document.getElementById('apduFilterSelect')?.value)||'ALL';"
                + "  const list=filter==='ALL'?apduEntries:apduEntries.filter(e=>e.category===filter);"
                + "  document.getElementById('apduCountInfo').textContent=`${list.length} / ${apduEntries.length} gói APDU`;"
                + "  const tb=document.getElementById('tabBadgeApdu'); if(tb) tb.textContent=String(apduEntries.length);"
                + "  const fb=document.getElementById('fabBadgeApdu'); if(fb) fb.textContent=String(apduEntries.length);"
                + "  if(!list.length){box.innerHTML='<div style=\"color:#64748b;\">Chưa có gói APDU nào khớp bộ lọc. Hãy thao tác trên điện thoại hoặc bấm Kiểm chứng nhanh...</div>';return;}"
                + "  const html=list.slice().reverse().map(e=>{"
                + "    const t=new Date(e.tsMs).toLocaleTimeString('vi-VN',{hour12:false});"
                + "    const srcCls=e.source==='PHONE'?'apdu-src-phone':'apdu-src-pc';"
                + "    const respShow=e.respDataHex?(e.respDataHex+' ('+e.respDataLen+'B)'):'<empty>';"
                + "    const cmdMean=e.cmdMeaning||e.label||'';"
                + "    const respMean=e.respMeaning||e.swMeaning||'';"
                + "    const swMean=e.swMeaning?(' • '+e.swMeaning):'';"
                + "    return `<div class='apdu-row'>"
                + "      <div class='apdu-row-head'>"
                + "        <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>"
                + "          <span style='color:#64748b;font-weight:700;'>#${e.seq}</span>"
                + "          <span style='color:#64748b;'>${escHtml(t)}</span>"
                + "          <span class='apdu-tag ${srcCls}'>${escHtml(e.source)}</span>"
                + "          <span style='font-weight:600;'>${escHtml(e.label)}</span>"
                + "        </div>"
                + "        <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>"
                + "          <span class='apdu-tag ${swBadgeClass(e.sw)}' title='${escHtml(e.swMeaning||'')}'>SW=${escHtml(e.sw)}${escHtml(swMean)}</span>"
                + "          <span style='color:#64748b;font-size:11px;'>${e.timeMs} ms</span>"
                + "        </div>"
                + "      </div>"
                + "      <div class='apdu-body-grid'>"
                + "        <div class='apdu-col-hex'>"
                + "          <div class='apdu-col-lbl'>Bản mã Hex</div>"
                + "          <div class='apdu-hex'><span style='color:#1d4ed8;font-weight:700;'>&gt;&gt;</span> ${escHtml(e.cmdHex)}</div>"
                + "          <div class='apdu-hex'><span style='color:#047857;font-weight:700;'>&lt;&lt;</span> ${escHtml(respShow)}</div>"
                + "        </div>"
                + "        <div class='apdu-col-meaning'>"
                + "          <div class='apdu-col-lbl'>Bản rõ &amp; Ý nghĩa</div>"
                + "          <div class='apdu-meaning-line'><b style='color:#1d4ed8;'>Gửi:</b> ${escHtml(cmdMean)}</div>"
                + "          <div class='apdu-meaning-line'><b style='color:#047857;'>Nhận:</b> ${escHtml(respMean)}</div>"
                + "        </div>"
                + "      </div>"
                + "    </div>`;"
                + "  }).join('');"
                + "  box.innerHTML=html;"
                + "}"
                + "async function pollApduMonitor(){"
                + "  if(!staffToken||!staffProfile||staffProfile.role!=='DEV'||apduPaused)return;"
                + "  try{"
                + "    const r=await authFetch('/api/apdu/logs?since='+lastApduSeq);"
                + "    if(!r.ok)return;"
                + "    const d=await r.json();"
                + "    const meta=document.getElementById('apduMonitorMeta');"
                + "    if(meta)meta.textContent=`Đầu đọc: ${d.reader||'-'} • Thẻ: ${d.activeStudentId||'-'}`;"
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
                + "  if(btn) btn.textContent=apduPaused?'Tiếp tục':'Tạm dừng';"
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
                + "        box.innerHTML=`<span style='color:#047857;font-weight:700;'>✓ Đọc bản mã AES-128 CBC từ EEPROM (80 21 01) thành công (SW=${escHtml(d.sw)} • ${d.cipherLen} byte)</span><br>Thẻ: <b>${escHtml(d.activeStudentId)}</b> • Đầu đọc: ${escHtml(d.reader)}<br>Ciphertext Hex: <span style='color:#334155;'>${escHtml(d.cipherHex)}</span>${diff?('<br><span style=\"color:#1d4ed8;font-weight:700;\">'+escHtml(diff.trim())+'</span>'):''}`;"
                + "      }else{"
                + "        box.innerHTML=d.sw==='6982'?`<span style='color:#b91c1c;font-weight:700;'>✗ Thẻ chỉ trả bản mã AES trong phiên PIN (SW=6982). Hãy dùng Dump chip kèm PIN.</span>`:`<span style='color:#b91c1c;font-weight:700;'>✗ Không đọc được bản mã AES (SW=${escHtml(d.sw)})</span>`;"
                + "      }"
                + "    }else if(action==='RSA_CAMPUS'||action==='RSA_WALLET'){"
                + "      const title=action==='RSA_WALLET'?'BankWalletApplet (...07 01)':'SmartCampusApplet (...06 01)';"
                + "      if(d.ok){"
                + "        box.innerHTML=`<span style='color:#047857;font-weight:700;'>✓ Public Key RSA-1024 — ${escHtml(title)} (SW=${escHtml(d.sw)})</span><br>Modulus N (${d.modulusLen}B): <span style='color:#334155;'>${escHtml(d.modulusHex)}</span><br>Exponent E: <span style='color:#1d4ed8;'>${escHtml(d.exponentHex)}</span>`;"
                + "      }else{"
                + "        box.innerHTML=`<span style='color:#b91c1c;font-weight:700;'>✗ Không đọc được Public Key RSA (${escHtml(title)}, SW=${escHtml(d.sw)})</span>`;"
                + "      }"
                + "    }"
                + "    pollApduMonitor();"
                + "  }catch(err){box.textContent='Lỗi kết nối BridgeServer: '+err;}"
                + "}";
        String scriptPart2 = ""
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
                + "  if(!staffToken||!staffProfile||staffProfile.role!=='DEV')return;"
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
                + "let lastChipDump=null;"
                + "async function loadChipDump(withPin){"
                + "  if(!staffToken)return;"
                + "  const banner=document.getElementById('eepromBanner');"
                + "  const show=(ok,msg)=>{if(banner){banner.className='kiosk-banner '+(ok?'ok':'err');banner.textContent=(ok?'✓ ':'✗ ')+msg;}};"
                + "  let campusPin=''; let walletPin='';"
                + "  if(withPin){"
                + "    campusPin=(document.getElementById('eepromCampusPin')?.value||'').trim();"
                + "    walletPin=(document.getElementById('eepromWalletPin')?.value||'').trim();"
                + "    if(!campusPin&&!walletPin) campusPin='123456';"
                + "    if(campusPin&&!walletPin) walletPin=campusPin;"
                + "  }"
                + "  const btns=document.querySelectorAll('.eeprom-btn'); btns.forEach(b=>{b.disabled=true;});"
                + "  try{"
                + "    const r=await authFetch('/api/chip/dump',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({campusPin,walletPin})});"
                + "    const d=await r.json();"
                + "    const meta=document.getElementById('eepromMeta');"
                + "    if(meta) meta.textContent=`Đầu đọc: ${d.reader||'-'} • Thẻ: ${d.activeStudentId||'Chưa định danh'}${d.physicalReader?' (Đầu đọc vật lý PC/SC)':''}`;"
                + "    if(!r.ok||!d.ok){lastChipDump=null;show(false,d.message||'Không đọc được chip.');document.getElementById('eepromContent').innerHTML='';return;}"
                + "    if(withPin){"
                + "      const okBoth=(!d.campus.pinAttempted||d.campus.pinVerified)&&(!d.wallet.pinAttempted||d.wallet.pinVerified);"
                + "      show(okBoth,`Campus: ${d.campus.pinMessage} • Ví: ${d.wallet.pinMessage}`);"
                + "    }else{if(banner)banner.className='kiosk-banner';}"
                + "    lastChipDump=d;"
                + "    renderChipDump(d);"
                + "  }catch(e){show(false,'Không kết nối được BridgeServer.');}"
                + "  finally{btns.forEach(b=>{b.disabled=false;});}"
                + "}"
                + "function focusChipPin(inputId){"
                + "  const el=document.getElementById(inputId);"
                + "  if(!el)return;"
                + "  el.scrollIntoView({behavior:'smooth',block:'center'});"
                + "  setTimeout(()=>{el.focus();el.select&&el.select();},180);"
                + "}"
                + "async function copyChipVal(btn,kind){"
                + "  if(!lastChipDump)return;"
                + "  let text='';"
                + "  if(kind==='aes'){text=lastChipDump.campus?.aesCipherHex||'';}"
                + "  else if(kind==='crsa'){const c=lastChipDump.campus||{};text=`N: ${c.modulusHex||''}\\nE: ${c.exponentHex||''} (${c.exponentDec||''})`;}"
                + "  else if(kind==='wrsa'){const w=lastChipDump.wallet||{};text=`N: ${w.modulusHex||''}\\nE: ${w.exponentHex||''} (${w.exponentDec||''})`;}"
                + "  if(!text)return;"
                + "  try{await navigator.clipboard.writeText(text);}catch(e){const ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();}"
                + "  const old=btn.textContent; btn.textContent='Đã chép ✓'; btn.disabled=true;"
                + "  setTimeout(()=>{btn.textContent=old;btn.disabled=false;},1300);"
                + "}"
                + "function renderChipLogsRows(logs){"
                + "  if(!logs||!logs.length) return '<tr><td colspan=\"4\" style=\"color:#64748b;text-align:center;\">Chưa có bản ghi nhật ký trên chip.</td></tr>';"
                + "  return logs.map((l,i)=>`<tr><td>${i+1}</td><td><b>${escHtml(l.typeLabel)}</b></td><td><span class='code-pill'>${escHtml(l.itemCodeHex)}</span></td><td>${escHtml(l.timeText||String(l.timestampSec))}</td></tr>`).join('');"
                + "}"
                + "const STORE_FIELDS=['MSSV','Họ và tên','Ngày sinh','Lớp','Khoa'];"
                + "function hexBytes(hex){return String(hex||'').match(/../g)||[];}"
                + "function numBytes(n,size){return hexBytes(Number(n||0).toString(16).toUpperCase().padStart(size*2,'0')).join(' ');}"
                + "function storedProfileBytes(profileHex){"
                + "  let f=0;"
                + "  const out=hexBytes(profileHex).map(b=>{if(b==='7C'&&f<4){f++;return {b,k:'s'};}return {b,k:f};});"
                + "  const pad=16-out.length%16;"
                + "  for(let i=0;i<pad;i++)out.push({b:numBytes(pad,1),k:'p'});"
                + "  return out;"
                + "}"
                + "function cipherByFieldHtml(c){"
                + "  const cipher=hexBytes(c.aesCipherHex);"
                + "  const open=!!(c.pinVerified&&c.profileHex);"
                + "  const plain=open?storedProfileBytes(c.profileHex):[];"
                + "  const paint=list=>list.map(x=>'<span class=\"sf'+x.k+'\">'+x.b+'</span>').join(' ');"
                + "  const step=(cls,t,s)=>`<div class='enc-step ${cls}'><b>${t}</b><span>${s}</span></div>`;"
                + "  const flow=`<div class='enc-flow'>${step('','1. Chữ gốc','5 thông tin nối bằng dấu |')}<i>→</i>${step('','2. Đổi thành byte','UTF-8, đệm cho đủ khối 16 byte')}<i>→</i>${step('key','3. Mã hóa AES-128 CBC','Khóa = SHA-1(muối + PIN), chỉ chip biết')}<i>→</i>${step('','4. Lưu vào EEPROM',cipher.length+' / 256 byte')}</div>`;"
                + "  if(!cipher.length)return flow+`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>Thẻ này chưa có hồ sơ sinh viên.</div></div>`;"
                + "  const values=[c.studentId,c.fullName,c.dob,c.className,c.department];"
                + "  const legend=STORE_FIELDS.map((n,i)=>`<span class='store-tag sf${i}'>${n}</span>`).join('')+`<span class='store-tag sfs'>Dấu |</span><span class='store-tag sfp'>Byte đệm</span>`;"
                + "  const text=values.map((v,i)=>'<span class=\"sf'+i+'\">'+escHtml(v||'')+'</span>').join('<span class=\"sfs\">|</span>');"
                + "  const head=open?`<div class='store-row'><div class='store-row-head'><b>Chữ gốc</b><span class='enc-legend'>${legend}</span></div><div class='store-hex'>${text}</div></div>`"
                + "    :`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Chưa nhập PIN: chỉ thấy bản mã bên dưới. Nhập PIN Thẻ SV để xem từng byte trước khi mã hóa.</div><button type='button' class='btn-soft btn-sm' onclick=\"focusChipPin('eepromCampusPin')\">Nhập PIN Thẻ SV</button></div>`;"
                + "  let rows='';"
                + "  for(let o=0;o<cipher.length;o+=16){"
                + "    const after=`<span class='enc-lbl'>Sau</span><div class='store-hex'>${paint(cipher.slice(o,o+16).map(b=>({b,k:'c'})))}</div>`;"
                + "    rows+=`<div class='store-row'><div class='store-row-head'><b>Khối ${o/16+1}</b><span class='cell-sub'>byte ${o} – ${o+15}</span></div><div class='enc-pair'>${open?`<span class='enc-lbl'>Trước</span><div class='store-hex'>${paint(plain.slice(o,o+16))}</div>`:''}${after}</div></div>`;"
                + "  }"
                + "  const photo=c.pinVerified?(c.avatarBytesLen||0)+' byte, mã hóa AES-128 CTR bằng khóa ngẫu nhiên riêng của ảnh':'Mã hóa AES-128 CTR. Thẻ không cho đọc bản mã ảnh; nhập PIN để xem ảnh đã giải mã.';"
                + "  rows+=`<div class='store-row'><div class='store-row-head'><b>Ảnh chân dung</b><span class='cell-sub'>${photo}</span></div></div>`;"
                + "  return flow+head+rows;"
                + "}"
                + "function renderChipDump(d){"
                + "  const box=document.getElementById('eepromContent'); if(!box)return;"
                + "  const c=d.campus||{}; const w=d.wallet||{};"
                + "  const cTries=c.triesLeft<0?'<span class=\"pill-wait\">?</span>':(c.triesLeft===0?'<span class=\"pill-warn\">Khóa PIN (0/3)</span>':`<span class='pill-ok'>Còn ${c.triesLeft}/3 lần</span>`);"
                + "  const wTries=w.triesLeft<0?'<span class=\"pill-wait\">?</span>':(w.triesLeft===0?'<span class=\"pill-warn\">Khóa PIN (0/3)</span>':`<span class='pill-ok'>Còn ${w.triesLeft}/3 lần</span>`);"
                + "  const unlockedCnt=(c.pinVerified?1:0)+(w.pinVerified?1:0);"
                + "  const pinZoneClass=unlockedCnt===2?'eeprom-zone pin':'eeprom-zone pin locked';"
                + "  const pinZonePill=unlockedCnt===2?'<span class=\"pill-ok\">Đã mở 2/2</span>':(unlockedCnt===1?'<span class=\"pill-info\">Đã mở 1/2</span>':'<span class=\"pill-wait\">Chưa mở khóa</span>');"
                + "  const veInfo=d.virtualEeprom?`${formatBytes(d.virtualEeprom.fileSizeBytes)} (${(d.virtualEeprom.entries||[]).length} khóa)`:(d.physicalReader?'Thẻ Java Card vật lý':'-');"
                + "  const avBlock=c.avatarBase64?"
                + "    `<div style='display:flex;flex-direction:column;align-items:center;gap:5px;'><img class='eeprom-avatar' src='data:image/webp;base64,${escHtml(c.avatarBase64)}' alt='Ảnh trên chip'/><span class='cell-sub'>${c.avatarBytesLen} B • ${c.avatarChunks} gói</span></div>`:"
                + "    `<div class='eeprom-avatar-empty'>Chưa có ảnh<br>(0 B)</div>`;"
                + "  const profContent=c.pinVerified?`"
                + "    <div class='eeprom-profile-wrap'>"
                + "      ${avBlock}"
                + "      <div class='eeprom-kv-grid'>"
                + "        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>MSSV</div><div class='eeprom-kv-val'>${escHtml(c.studentId||'-')}</div></div>"
                + "        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Họ và tên</div><div class='eeprom-kv-val'>${escHtml(c.fullName||'-')}</div></div>"
                + "        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Ngày sinh</div><div class='eeprom-kv-val'>${escHtml(c.dob||'-')}</div></div>"
                + "        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Lớp / Khoa</div><div class='eeprom-kv-val'>${escHtml(c.className||'-')} • ${escHtml(c.department||'-')}</div></div>"
                + "      </div>"
                + "    </div>"
                + "    <div class='eeprom-metrics'>"
                + "      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Điểm rèn luyện (80 30)</div><div class='eeprom-metric-val'>${c.trainingScore}</div></div>"
                + "      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Điểm danh</div><div class='eeprom-metric-val'>${c.attendanceCount} <span style='font-size:12px;font-weight:500;color:var(--ink-3);'>buổi</span></div></div>"
                + "      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Sách đang mượn</div><div class='eeprom-metric-val'>${c.borrowedCount} ${c.borrowedBooks&&c.borrowedBooks.length?('<div style=\"margin-top:4px;display:flex;gap:4px;flex-wrap:wrap;\">'+c.borrowedBooks.map(x=>'<span class=\"code-pill\">'+escHtml(x)+'</span>').join('')+'</div>'):''}</div></div>"
                + "    </div>`:"
                + "    `<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Hồ sơ sinh viên, ảnh chân dung (<span class='code-pill'>80 23</span>) và học vụ (<span class='code-pill'>80 30</span>) đang được mã hóa AES-128 trên chip.</div><button type='button' class='btn-soft btn-sm' onclick=\"focusChipPin('eepromCampusPin')\">Nhập PIN Thẻ SV</button></div>`;"
                + "  const wContent=w.pinVerified?`"
                + "    <div class='eeprom-balance-hero'>"
                + "      <div><div class='eeprom-kv-lbl'>Số dư tài khoản ví (máy chủ giữ)</div><div class='eeprom-balance-num'>${Number(w.balance||0).toLocaleString('vi-VN')} đ</div></div>"
                + "      <span class='pill-ok'>Đã giải mã qua PIN Ví</span>"
                + "    </div>`:"
                + "    `<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Nhật ký ký duyệt thanh toán của ví (<span class='code-pill'>80 33</span>) cần xác thực PIN Ví độc lập trước khi đọc.</div><button type='button' class='btn-soft btn-sm' onclick=\"focusChipPin('eepromWalletPin')\">Nhập PIN Ví</button></div>`;"
                + "  box.innerHTML=`"
                + "    <div class='panel-card'>"
                + "      <div class='panel-head'>"
                + "        <div><h2 class='panel-title'>Tổng quan Chip &amp; Phân vùng bảo mật 3 lớp</h2><div class='panel-sub'>Bức tranh toàn cảnh dữ liệu lưu trong EEPROM của thẻ đang đặt trên đầu đọc</div></div>"
                + "      </div>"
                + "      <div class='eeprom-summary-grid'>"
                + "        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>Thẻ trên đầu đọc</div><div class='eeprom-stat-val'><svg class='chip' aria-hidden='true'><use href='#i-chip'/></svg><span>${escHtml(d.activeStudentId||'Chưa định danh')}</span></div><div class='eeprom-stat-sub'>${escHtml(d.reader)}</div></div>"
                + "        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>PIN Thẻ SV (Campus)</div><div class='eeprom-stat-val'>${cTries}</div><div class='eeprom-stat-sub'>${c.pinVerified?'Đã mở khóa phiên đọc':'Chưa nhập PIN — đang khóa'}</div></div>"
                + "        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>PIN Ví (BankWallet)</div><div class='eeprom-stat-val'>${wTries}</div><div class='eeprom-stat-sub'>${w.pinVerified?'Đã mở khóa phiên đọc':'Chưa nhập PIN — đang khóa'}</div></div>"
                + "        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>Tài nguyên trên chip</div><div class='eeprom-stat-val'>${escHtml(veInfo)}</div><div class='eeprom-stat-sub'>AES ${c.aesCipherLen||0}B • RSA-1024 (${c.modulusLen||0}B)</div></div>"
                + "      </div>"
                + "      <div class='eeprom-zones'>"
                + "        <div class='eeprom-zone pub'>"
                + "          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>1. Vùng công khai</span><span class='pill-info'>Không cần PIN</span></div>"
                + "          <ul class='eeprom-zone-list'>"
                + "            <li>Bản mã <b>AES-128 CBC</b> thô (<span class='code-pill'>80 21 01</span>).</li>"
                + "            <li><b>Public Key RSA-1024</b> Campus &amp; Ví (<span class='code-pill'>80 13</span>).</li>"
                + "          </ul>"
                + "        </div>"
                + "        <div class='${pinZoneClass}'>"
                + "          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>2. Vùng bảo vệ bởi PIN</span>${pinZonePill}</div>"
                + "          <ul class='eeprom-zone-list'>"
                + "            <li>Hồ sơ chữ (<span class='code-pill'>80 21 00</span>), ảnh (<span class='code-pill'>80 23</span>), học vụ (<span class='code-pill'>80 30</span>).</li>"
                + "            <li>Ký duyệt thanh toán (<span class='code-pill'>80 44</span>) &amp; nhật ký vòng 10 mục (<span class='code-pill'>80 33</span>).</li>"
                + "          </ul>"
                + "        </div>"
                + "        <div class='eeprom-zone hard'>"
                + "          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>3. Vùng khóa cứng phần cứng</span><span class='pill-warn'>Bất khả xâm phạm</span></div>"
                + "          <ul class='eeprom-zone-list'>"
                + "            <li><b>Private Key RSA-1024</b>: chỉ ký nội bộ (<span class='code-pill'>80 14</span>, <span class='code-pill'>80 31</span>, <span class='code-pill'>80 40/41</span>).</li>"
                + "            <li><b>OwnerPIN, PUK 8 số, pinSalt 16B &amp; Khóa AES-128</b>: chip tự so khớp (<span class='code-pill'>80 10</span>), không có lệnh đọc ra.</li>"
                + "          </ul>"
                + "        </div>"
                + "      </div>"
                + "    </div>"
                + "    <div class='eeprom-applets-grid'>"
                + "      <div class='panel-card'>"
                + "        <div class='panel-head'>"
                + "          <div class='eeprom-applet-head'><div class='eeprom-applet-badge campus'>1</div><div><h2 class='panel-title'>SmartCampusApplet</h2><div class='panel-sub'><span class='code-pill'>${escHtml(c.aid||'')}</span> • ${c.hasProfile?'Đã nạp hồ sơ':'Chưa có hồ sơ'}</div></div></div>"
                + "          ${c.pinVerified?'<span class=\"pill-ok\">Đã mở khóa PIN</span>':'<span class=\"pill-wait\">Chưa mở khóa PIN</span>'}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Hồ sơ sinh viên, ảnh &amp; học vụ <span class='code-pill'>80 21 00</span> <span class='code-pill'>80 23</span> <span class='code-pill'>80 30</span></span></div>"
                + "          ${profContent}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Hồ sơ được mã hóa như thế nào <span class='code-pill'>80 21 01</span></span><button type='button' class='eeprom-copy-btn' onclick=\"copyChipVal(this,'aes')\">Chép hex</button></div>"
                + "          <div class='eeprom-hex-meta'><span>Độ dài bản mã: <b>${c.aesCipherLen||0} byte</b></span><span>Mỗi khối 16 byte; màu cho biết byte thuộc thông tin nào</span></div>"
                + "          ${cipherByFieldHtml(c)}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Public Key RSA-1024 Campus <span class='code-pill'>80 13 01/02</span></span><button type='button' class='eeprom-copy-btn' onclick=\"copyChipVal(this,'crsa')\">Chép khóa</button></div>"
                + "          <div class='eeprom-hex-meta'><span>Modulus N: <b>${c.modulusLen||0} byte</b></span><span>Exponent E: <b>${escHtml(c.exponentHex||'-')}</b> (${escHtml(c.exponentDec||'-')})</span></div>"
                + "          <div class='eeprom-hex-box'>${escHtml(c.modulusHex||'(Chưa có)')}</div>"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Nhật ký vòng trên chip <span class='code-pill'>80 33</span></span><span class='cell-sub'>Tối đa 10 mục gần nhất</span></div>"
                + "          ${c.pinVerified?`<div class='table-wrap' style='background:#fff;'><table><thead><tr><th>#</th><th>Loại</th><th>Mã</th><th>Thời gian</th></tr></thead><tbody>${renderChipLogsRows(c.logs)}</tbody></table></div>`:`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Cần xác thực PIN Thẻ SV để đọc nhật ký vòng lưu trên chip.</div></div>`}"
                + "        </div>"
                + "      </div>"
                + "      <div class='panel-card'>"
                + "        <div class='panel-head'>"
                + "          <div class='eeprom-applet-head'><div class='eeprom-applet-badge wallet'>2</div><div><h2 class='panel-title'>BankWalletApplet</h2><div class='panel-sub'><span class='code-pill'>${escHtml(w.aid||'')}</span> • ${w.ready?'Ví sẵn sàng':'Ví đang khóa'}</div></div></div>"
                + "          ${w.pinVerified?'<span class=\"pill-ok\">Đã mở khóa PIN Ví</span>':'<span class=\"pill-wait\">Chưa mở khóa PIN Ví</span>'}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Số dư ví <span class='cell-sub'>(chip chỉ ký, tiền do máy chủ giữ)</span></span></div>"
                + "          ${wContent}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Public Key RSA-1024 Ví <span class='code-pill'>80 13 01/02</span></span><button type='button' class='eeprom-copy-btn' onclick=\"copyChipVal(this,'wrsa')\">Chép khóa</button></div>"
                + "          <div class='eeprom-hex-meta'><span>Modulus N: <b>${w.modulusLen||0} byte</b></span><span>Exponent E: <b>${escHtml(w.exponentHex||'-')}</b> (${escHtml(w.exponentDec||'-')})</span></div>"
                + "          <div class='eeprom-hex-box'>${escHtml(w.modulusHex||'(Chưa có)')}</div>"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Nhật ký vòng Ví trên chip <span class='code-pill'>80 33</span></span><span class='cell-sub'>Tối đa 10 mục gần nhất</span></div>"
                + "          ${w.pinVerified?`<div class='table-wrap' style='background:#fff;'><table><thead><tr><th>#</th><th>Loại</th><th>Mã</th><th>Thời gian</th></tr></thead><tbody>${renderChipLogsRows(w.logs)}</tbody></table></div>`:`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Cần xác thực PIN Ví để đọc lịch sử giao dịch lưu trên chip.</div></div>`}"
                + "        </div>"
                + "        <div class='eeprom-block'>"
                + "          <div class='eeprom-block-head'><span class='eeprom-block-title'>Cơ chế tách biệt bảo mật Ví</span><span class='pill-ok'>Độc lập Campus</span></div>"
                + "          <div class='panel-sub' style='margin-top:0;line-height:1.55;color:var(--ink-2);'>BankWalletApplet quản lý <b>PIN Ví riêng (6 số)</b>, <b>PUK Ví riêng</b> và cặp khóa <b>RSA-1024 ký giao dịch</b> (<span class='code-pill'>80 40 / 80 41</span>) tách biệt hoàn toàn khỏi SmartCampusApplet.</div>"
                + "        </div>"
                + "      </div>"
                + "    </div>"
                + "  `;"
                + "}"
                + "document.addEventListener('keydown',e=>{if(e.key==='Escape'){const cm=document.getElementById('cellInspectorModal');if(cm&&cm.style.display==='flex'){closeCellModal();}else if(apduPopupOpen){setApduPopupOpen(false);}}});"
                + "async function initWebConsole(){"
                + "  if(staffToken){"
                + "    try{"
                + "      const r=await fetch('/api/auth/me',{headers:{'Authorization':'Bearer '+staffToken}});"
                + "      if(r.ok){staffProfile=await r.json();staffSessionReady(!!staffProfile.mustChangePassword);return;}"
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
        return headPart + bodyPart + scriptPart + scriptPart2;
    }


    // Card administration of the web console (moved here from the Android app).
    private static String adminPortalCss() {
        return """
            .adm-stats{grid-template-columns:repeat(5,1fr);}
            .adm-st{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap;}
            .adm-st-ok{background:var(--ok-50);color:var(--ok);}
            .adm-st-warn{background:#fef3c7;color:#b45309;}
            .adm-st-bad{background:var(--bad-50);color:var(--bad);}
            .adm-st-wait{background:var(--soft);color:var(--ink-3);}
            .adm-empty{text-align:center;color:var(--ink-3);padding:22px 10px;}
            .adm-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 16px;margin-bottom:12px;}
            .adm-grid .full{grid-column:1/-1;}
            .adm-kv{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 18px;margin:4px 0 16px;}
            .adm-kv .lbl{margin:0 0 3px;font-weight:500;color:var(--ink-3);}
            .adm-v{font-size:14px;font-weight:600;color:var(--ink);overflow-wrap:anywhere;}
            .adm-actions{display:flex;flex-wrap:wrap;gap:8px;padding:12px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);margin-bottom:14px;}
            .adm-action:empty{display:none;}
            .adm-action{border:1px solid var(--line);background:var(--bg);border-radius:12px;padding:16px;margin-bottom:16px;}
            .adm-action h4{margin:0 0 10px;font-size:15px;}
            .adm-act-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:12px;}
            .adm-presets{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 12px;}
            .adm-note{font-size:13px;padding:9px 12px;border-radius:8px;margin-top:10px;}
            .adm-note.ok{background:var(--ok-50);color:var(--ok);}
            .adm-note.bad{background:var(--bad-50);color:var(--bad);}
            .adm-note.info{background:var(--brand-50);color:var(--brand-d);}
            .adm-sec{font-size:14px;font-weight:700;margin:16px 0 8px;}
            .adm-modal{position:fixed;inset:0;background:rgba(15,23,42,.45);display:none;align-items:flex-start;justify-content:center;padding:40px 16px;z-index:1200;overflow:auto;}
            .adm-modal-card{background:#fff;border-radius:16px;width:100%;max-width:860px;padding:22px 24px;box-shadow:0 20px 50px rgba(15,23,42,.25);}
            .adm-modal-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:14px;}
            .adm-toast{position:fixed;right:20px;bottom:20px;max-width:420px;padding:12px 16px;border-radius:10px;font-size:13.5px;font-weight:600;box-shadow:0 10px 30px rgba(15,23,42,.2);opacity:0;transform:translateY(10px);transition:all .2s;pointer-events:none;z-index:1300;}
            .adm-toast.show{opacity:1;transform:none;}
            .adm-toast.ok{background:#065f46;color:#fff;}
            .adm-toast.bad{background:#991b1b;color:#fff;}
            .adm-issue{display:grid;grid-template-columns:minmax(0,1fr) 220px;gap:20px;align-items:start;}
            .adm-avatar{width:160px;height:160px;border-radius:14px;border:1px solid var(--line);background:var(--soft);object-fit:cover;display:block;margin-bottom:10px;}
            .adm-avatar-sm{width:72px;height:72px;border-radius:12px;}
            @media(max-width:900px){.adm-stats{grid-template-columns:repeat(2,1fr);}.adm-kv{grid-template-columns:repeat(2,minmax(0,1fr));}.adm-issue{grid-template-columns:minmax(0,1fr);}}
            @media(max-width:560px){.adm-grid,.adm-kv{grid-template-columns:minmax(0,1fr);}}
            """;
    }

    /** Layout, navigation and shared components of the web console. */
    private static String adminShellCss() {
        return """
            .app{display:grid;grid-template-columns:264px minmax(0,1fr);min-height:100vh;}
            .side{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:20px;padding:18px 14px 14px;background:#0f172a;color:#cbd5e1;overflow-y:auto;scrollbar-color:#334155 transparent;}
            .brand{display:flex;align-items:center;gap:12px;}
            .side .brand{padding:4px 8px 18px;border-bottom:1px solid rgba(148,163,184,.14);}
            .brand-ico{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#3b82f6,#1d4ed8);color:#fff;display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 6px 16px rgba(37,99,235,.35);}
            .brand-ico .ico{width:22px;height:22px;}
            .brand-title{font-size:15px;font-weight:700;line-height:1.25;letter-spacing:-.01em;}
            .brand-sub{font-size:12px;color:var(--ink-3);}
            .side .brand-title{color:#fff;}
            .side .brand-sub{color:#94a3b8;}
            .tab-bar{display:flex;flex-direction:column;gap:18px;}
            .nav-group{display:flex;flex-direction:column;gap:2px;}
            .nav-label{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#64748b;padding:0 12px 6px;}
            .tab-btn{border:none;background:transparent;color:#cbd5e1;padding:9px 12px;border-radius:10px;font-weight:500;display:flex;align-items:center;gap:11px;text-align:left;white-space:nowrap;transition:background .15s,color .15s;}
            .tab-btn .ico{color:#94a3b8;transition:color .15s;}
            .tab-btn:hover{background:rgba(148,163,184,.12);color:#fff;}
            .tab-btn:hover .ico{color:#e2e8f0;}
            .tab-btn.active{background:var(--brand);color:#fff;font-weight:600;box-shadow:0 6px 16px rgba(37,99,235,.35);}
            .tab-btn.active .ico{color:#fff;}
            .tab-badge{margin-left:auto;font-size:11px;font-weight:700;padding:1px 8px;border-radius:99px;background:rgba(148,163,184,.18);color:#e2e8f0;font-variant-numeric:tabular-nums;}
            .tab-btn.active .tab-badge{background:rgba(255,255,255,.22);color:#fff;}
            .tab-badge.green,.tab-btn.active .tab-badge.green{background:#10b981;color:#fff;}
            .staff-box{margin-top:auto;border-radius:12px;background:rgba(148,163,184,.1);padding:10px;display:flex;align-items:center;gap:10px;}
            .staff-avatar{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,#38bdf8,#6366f1);color:#fff;font-weight:700;font-size:13px;display:flex;align-items:center;justify-content:center;flex-shrink:0;}
            .staff-avatar:empty{display:none;}
            .role-pill{flex:1;min-width:0;font-size:13px;font-weight:600;line-height:1.3;color:#fff;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
            .role-pill small{display:block;font-size:11.5px;font-weight:400;color:#94a3b8;}
            .icon-btn{border:1px solid var(--line);background:#fff;color:var(--ink-2);border-radius:9px;width:34px;height:34px;padding:7px;flex-shrink:0;}
            .icon-btn:hover{background:var(--bg);color:var(--ink);}
            .side .icon-btn{background:transparent;border-color:transparent;color:#94a3b8;width:32px;height:32px;padding:6px;}
            .side .icon-btn:hover{background:rgba(148,163,184,.16);color:#fff;}
            .main{min-width:0;display:flex;flex-direction:column;}
            .topbar{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:72px;padding:12px 32px;background:rgba(255,255,255,.9);backdrop-filter:saturate(1.6) blur(10px);border-bottom:1px solid var(--line);}
            .topbar-l{min-width:0;}
            .crumb{font-size:12.5px;color:var(--ink-3);display:flex;gap:6px;align-items:center;white-space:nowrap;}
            .crumb span:empty,.crumb span:empty+i{display:none;}
            .crumb i{font-style:normal;color:var(--line-2);}
            .page-title{font-size:20px;font-weight:700;letter-spacing:-.015em;margin:2px 0 0;line-height:1.25;}
            .topbar-r{display:flex;align-items:center;gap:12px;min-width:0;}
            .top-pill{display:inline-flex;align-items:center;gap:8px;font-size:13px;font-weight:600;color:var(--ok);background:var(--ok-50);border:1px solid #a7f3d0;padding:6px 12px;border-radius:99px;white-space:nowrap;max-width:44vw;overflow:hidden;text-overflow:ellipsis;}
            .top-pill::before{content:'';width:8px;height:8px;border-radius:50%;background:#10b981;flex-shrink:0;box-shadow:0 0 0 3px rgba(16,185,129,.2);}
            .top-pill.locked{color:var(--bad);background:var(--bad-50);border-color:#fecaca;}
            .top-pill.locked::before{background:#dc2626;box-shadow:0 0 0 3px rgba(220,38,38,.18);}
            .top-pill.none{color:var(--ink-2);background:var(--soft);border-color:var(--line);}
            .top-pill.none::before{background:#94a3b8;box-shadow:none;}
            .main-wrap{width:100%;max-width:1680px;padding:24px 32px 48px;}
            .tab-panel{display:none;}
            .tab-panel.active{display:block;animation:tabIn .18s ease-out;}
            @keyframes tabIn{from{opacity:0;transform:translateY(4px);}to{opacity:1;transform:none;}}
            .panel-card{background:#fff;border:1px solid var(--line);border-radius:16px;padding:22px 24px;min-width:0;box-shadow:0 1px 2px rgba(15,23,42,.04),0 6px 20px rgba(15,23,42,.04);}
            .panel-card+.panel-card{margin-top:20px;}
            .split>.panel-card+.panel-card{margin-top:0;}
            .panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px 20px;margin-bottom:18px;}
            .panel-head>div:first-child{min-width:0;}
            .panel-title{font-size:16.5px;font-weight:700;letter-spacing:-.01em;line-height:1.35;margin:0;}
            .panel-sub{font-size:13px;color:var(--ink-3);margin-top:3px;overflow-wrap:anywhere;}
            .split{display:grid;grid-template-columns:minmax(0,1.75fr) minmax(340px,1fr);gap:20px;align-items:start;}
            .row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;}
            .btn-primary,.btn-soft,.btn-danger{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid transparent;border-radius:9px;padding:8px 14px;font-size:13.5px;font-weight:600;line-height:1.35;white-space:nowrap;transition:background .15s,border-color .15s,box-shadow .15s;}
            .btn-primary{background:var(--brand);color:#fff;box-shadow:0 1px 2px rgba(37,99,235,.3),inset 0 1px 0 rgba(255,255,255,.12);}
            .btn-primary:hover:not(:disabled){background:var(--brand-d);}
            .btn-soft{background:#fff;color:#334155;border-color:var(--line-2);box-shadow:0 1px 2px rgba(15,23,42,.04);}
            .btn-soft:hover:not(:disabled){background:var(--soft);border-color:#94a3b8;}
            .btn-danger{background:#fff;color:var(--bad);border-color:#fecaca;}
            .btn-danger:hover:not(:disabled){background:var(--bad-50);}
            .btn-sm{padding:5px 11px;font-size:12.5px;border-radius:8px;}
            .field{display:flex;flex-direction:column;gap:6px;font-size:12.5px;font-weight:600;color:var(--ink-2);min-width:0;}
            .field.grow{flex:1 1 240px;}
            .ctl{width:100%;height:40px;padding:0 12px;border-radius:10px;border:1px solid var(--line-2);font-size:14px;font-weight:400;background:#fff;color:var(--ink);transition:border-color .15s,box-shadow .15s;}
            .ctl:hover{border-color:#94a3b8;}
            .ctl:focus{outline:none;border-color:var(--brand);box-shadow:0 0 0 3px rgba(37,99,235,.15);}
            .ctl::placeholder{color:#94a3b8;}
            input[type=file]{font-size:13px;color:var(--ink-3);max-width:100%;}
            input[type=file]::file-selector-button{border:1px solid var(--line-2);background:#fff;color:#334155;border-radius:8px;padding:6px 12px;font:inherit;font-weight:600;margin-right:10px;cursor:pointer;}
            input[type=file]::file-selector-button:hover{background:var(--soft);}
            .toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;margin-bottom:16px;}
            .toolbar .btn-primary,.toolbar .btn-danger,.toolbar .btn-soft{height:40px;}
            .pill-ok,.pill-wait,.pill-warn,.pill-info{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:600;white-space:nowrap;}
            .pill-ok{background:var(--ok-50);color:var(--ok);}
            .pill-wait{background:var(--bg);color:var(--ink-2);}
            .pill-warn{background:var(--bad-50);color:var(--bad);}
            .pill-info{background:var(--brand-50);color:var(--brand-d);}
            .code-pill{font-family:var(--mono);font-size:12px;background:var(--bg);color:#334155;padding:2px 8px;border-radius:6px;white-space:nowrap;}
            pre{font-family:var(--mono);background:#0f172a;color:#cbd5e1;border:1px solid #1e293b;padding:14px 16px;border-radius:12px;font-size:12.5px;line-height:1.65;margin:0;overflow:auto;max-height:420px;white-space:pre-wrap;word-break:break-word;}
            .lbl{font-size:12.5px;font-weight:600;color:var(--ink-2);margin:0 0 8px;}
            .table-wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:#fff;}
            .table-wrap.tall{max-height:460px;}
            table{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px;}
            th,td{border-bottom:1px solid var(--line);padding:12px 14px;text-align:left;vertical-align:middle;}
            th{position:sticky;top:0;z-index:1;background:#f8fafc;font-weight:600;color:var(--ink-3);font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap;}
            tbody tr:last-child td{border-bottom:none;}
            tbody tr:hover td{background:#f8fafc;}
            .num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}
            .nw{white-space:nowrap;}
            .dept{min-width:150px;}
            .cell-sub{font-size:12.5px;color:var(--ink-3);margin-top:2px;}
            .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:20px;}
            .stat-card{position:relative;padding:16px 18px 16px 20px;border:1px solid var(--line);border-radius:14px;background:#fff;overflow:hidden;}
            .stat-card::before{content:'';position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--brand);}
            .stat-card:nth-child(2)::before{background:#10b981;}
            .stat-card:nth-child(3)::before{background:#f59e0b;}
            .stat-card:nth-child(4)::before{background:#ef4444;}
            .stat-card:nth-child(5)::before{background:#94a3b8;}
            .stat-lbl{font-size:12.5px;font-weight:600;color:var(--ink-3);}
            .stat-val{font-size:26px;font-weight:700;letter-spacing:-.02em;margin-top:4px;font-variant-numeric:tabular-nums;}
            .cards-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:16px;}
            .card-btn{position:relative;overflow:hidden;display:flex;flex-direction:column;min-height:188px;padding:18px 20px;border-radius:16px;color:#fff;background:linear-gradient(135deg,#1e3a8a 0%,#2563eb 60%,#38bdf8 140%);box-shadow:0 8px 22px rgba(30,58,138,.2);cursor:pointer;transition:transform .15s,box-shadow .15s;}
            .card-btn::after{content:'';position:absolute;right:-70px;top:-80px;width:220px;height:220px;border-radius:50%;background:rgba(255,255,255,.08);pointer-events:none;}
            .card-btn:hover{transform:translateY(-2px);box-shadow:0 14px 30px rgba(30,58,138,.28);}
            .card-btn>*{position:relative;z-index:1;}
            .card-top{display:flex;align-items:center;justify-content:space-between;gap:8px;min-height:24px;}
            .card-org{font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:rgba(255,255,255,.85);}
            .chip{width:38px;height:29px;color:#92400e;margin-top:12px;}
            .card-btn .name{font-size:18px;font-weight:700;margin-top:auto;padding-top:12px;line-height:1.3;}
            .card-btn .sid{font-family:var(--mono);font-size:14px;letter-spacing:.12em;color:rgba(255,255,255,.8);margin-top:2px;}
            .card-foot{display:flex;align-items:flex-end;justify-content:space-between;gap:10px;margin-top:12px;}
            .card-btn .sub{font-size:12.5px;color:rgba(255,255,255,.78);line-height:1.5;}
            .card-btn .btn-soft{background:rgba(255,255,255,.16);border-color:rgba(255,255,255,.32);color:#fff;box-shadow:none;}
            .card-btn .btn-soft:hover{background:rgba(255,255,255,.28);border-color:rgba(255,255,255,.5);}
            .card-btn.active-card{background:linear-gradient(135deg,#064e3b 0%,#059669 60%,#34d399 140%);box-shadow:0 0 0 3px #a7f3d0,0 10px 26px rgba(5,150,105,.3);}
            .card-now{font-size:12px;font-weight:700;white-space:nowrap;background:rgba(255,255,255,.2);padding:4px 10px;border-radius:99px;}
            .auth-overlay{position:fixed;inset:0;z-index:10050;background:radial-gradient(circle at 15% 10%,#dbeafe 0,transparent 40%),var(--bg);display:none;align-items:center;justify-content:center;padding:24px;overflow:auto;}
            .auth-shell{width:100%;max-width:980px;min-height:560px;display:grid;grid-template-columns:1.05fr 1fr;background:#fff;border-radius:24px;overflow:hidden;border:1px solid var(--line);box-shadow:0 30px 70px rgba(15,23,42,.14);}
            .auth-hero{position:relative;overflow:hidden;padding:40px;color:#fff;display:flex;flex-direction:column;justify-content:space-between;gap:32px;background:radial-gradient(circle at 15% 0%,rgba(59,130,246,.85) 0,transparent 55%),linear-gradient(160deg,#0f172a 0%,#1e3a8a 100%);}
            .auth-hero::after{content:'';position:absolute;right:-120px;bottom:-120px;width:340px;height:340px;border-radius:50%;border:56px solid rgba(255,255,255,.05);}
            .auth-hero .brand-title{color:#fff;}
            .auth-hero .brand-sub{color:#93c5fd;}
            .auth-hero h2{font-size:28px;line-height:1.25;margin:0 0 12px;letter-spacing:-.02em;}
            .auth-hero p{color:#cbd5e1;margin:0 0 22px;font-size:14px;line-height:1.6;}
            .auth-points{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:12px;font-size:13.5px;color:#e2e8f0;}
            .auth-points li{display:flex;gap:12px;align-items:center;}
            .auth-points li::before{content:'';width:8px;height:8px;border-radius:50%;background:#38bdf8;box-shadow:0 0 0 4px rgba(56,189,248,.2);flex-shrink:0;}
            .auth-foot{position:relative;z-index:1;font-size:12px;color:#94a3b8;}
            .auth-card{padding:48px 44px;display:flex;flex-direction:column;justify-content:center;}
            .auth-title{font-size:24px;font-weight:700;margin:0 0 6px;letter-spacing:-.02em;}
            .auth-lead{color:var(--ink-3);margin:0 0 26px;font-size:13.5px;}
            .auth-card .field{margin-bottom:16px;font-size:13px;}
            .auth-card .ctl{height:44px;}
            .auth-card .btn-primary{width:100%;height:44px;margin-top:8px;font-size:14.5px;}
            .auth-err{margin-bottom:16px;padding:10px 12px;border-radius:10px;background:var(--bad-50);color:var(--bad);font-size:13px;display:none;}
            .auth-hint{margin-top:16px;color:var(--ink-3);font-size:13px;text-align:center;}
            """;
    }


    /** Page of the virtual card wallet: picks the one card that is tapped on the phone, nothing else. */
    static String buildSimulatorHtml() {
        return """
            <!doctype html><html lang='vi'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
            <title>Ví thẻ ảo - giả lập chạm thẻ NFC</title>
            <style>
            body{margin:0;font-family:'Segoe UI',system-ui,sans-serif;background:radial-gradient(1100px 480px at 50% -140px,#dbeafe 0,transparent 70%) no-repeat,#f1f5f9;color:#0f172a;}
            main{max-width:1180px;margin:0 auto;padding:36px 24px 48px;}
            .eyebrow{font-size:12.5px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#2563eb;margin-bottom:6px;}
            h1{font-size:30px;margin:0 0 8px;letter-spacing:-.01em;}.sub{color:#475569;font-size:15px;margin:0 0 22px;line-height:1.6;max-width:820px;}
            .warn{display:none;background:#fef3c7;color:#92400e;border-radius:12px;padding:12px 16px;margin-bottom:16px;font-size:14px;}
            .msg{min-height:22px;font-size:14px;margin-bottom:12px;}.msg.err{color:#b91c1c;}.msg.ok{color:#047857;}
            .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:22px;}
            .idcard{position:relative;overflow:hidden;display:flex;flex-direction:column;aspect-ratio:1.586;padding:20px 22px;border-radius:18px;color:#fff;background:linear-gradient(135deg,#1e3a8a 0%,#2563eb 60%,#60a5fa 140%);box-shadow:0 10px 26px rgba(30,58,138,.22);transition:transform .15s,box-shadow .15s;}
            .idcard::after{content:'';position:absolute;right:-70px;top:-80px;width:220px;height:220px;border-radius:50%;background:rgba(255,255,255,.08);pointer-events:none;}
            .idcard:hover{transform:translateY(-3px);box-shadow:0 18px 36px rgba(30,58,138,.3);}
            .idcard>*{position:relative;z-index:1;}
            .idcard.on{background:linear-gradient(135deg,#064e3b 0%,#059669 60%,#34d399 140%);box-shadow:0 0 0 3px #a7f3d0,0 14px 30px rgba(5,150,105,.3);}
            .idcard.off{background:linear-gradient(135deg,#334155 0%,#64748b 70%,#94a3b8 140%);}
            .top{display:flex;align-items:center;justify-content:space-between;gap:8px;}
            .org{font-size:11px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:rgba(255,255,255,.85);}
            .chip{width:40px;height:30px;color:#92400e;margin-top:14px;}
            .name{font-size:20px;font-weight:700;margin-top:auto;line-height:1.3;}
            .sid{font-family:Consolas,monospace;font-size:15px;letter-spacing:.14em;color:rgba(255,255,255,.82);margin-top:2px;}
            .foot{display:flex;align-items:flex-end;justify-content:space-between;gap:10px;margin-top:12px;}
            .cls{font-size:12.5px;color:rgba(255,255,255,.78);line-height:1.5;}
            .pill{font-size:11.5px;font-weight:700;border-radius:999px;padding:3px 10px;background:rgba(255,255,255,.2);color:#fff;}
            .pill.bad{background:#fee2e2;color:#991b1b;}.pill.wait{background:#fef9c3;color:#854d0e;}
            button{font:inherit;font-weight:600;border:0;border-radius:10px;padding:9px 14px;cursor:pointer;background:#2563eb;color:#fff;white-space:nowrap;}
            .idcard button{background:#fff;color:#1e3a8a;box-shadow:0 4px 12px rgba(15,23,42,.18);}
            .idcard.on button{background:rgba(255,255,255,.18);color:#fff;border:1px solid rgba(255,255,255,.45);box-shadow:none;}
            button:disabled{opacity:.5;cursor:default;}
            .idcard button.dim{opacity:.55;}
            .idcard[draggable=true]{cursor:grab;}.idcard.drag{opacity:.45;}
            .empty{color:#64748b;}
            .zones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin-bottom:16px;}
            .zone{border:2px dashed #cbd5e1;border-radius:18px;background:#f8fafc;padding:16px 18px;min-height:150px;display:flex;flex-direction:column;gap:12px;transition:border-color .15s,background .15s,box-shadow .15s;}
            .zhead{display:flex;align-items:center;gap:12px;}.zico{font-size:28px;line-height:1;}
            .zhead b{font-size:16px;}.zst{font-size:13px;color:#64748b;margin-top:2px;}
            .zbody{flex:1;display:flex;align-items:center;justify-content:center;border-radius:12px;color:#94a3b8;font-size:13.5px;text-align:center;padding:10px;}
            .zone.wait{border-color:#2563eb;background:#eff6ff;animation:glow 1.6s ease-in-out infinite;}
            .zone.wait .zst{color:#1d4ed8;font-weight:600;}.zone.wait .zbody{color:#1d4ed8;}
            @keyframes glow{0%,100%{box-shadow:0 0 0 0 rgba(37,99,235,.35);}50%{box-shadow:0 0 0 8px rgba(37,99,235,.08);}}
            .zone.over{border-color:#059669;background:#ecfdf5;}
            .zone.has{border-style:solid;border-color:#059669;background:#fff;animation:none;}
            .zone.has .zst{color:#047857;font-weight:600;}
            .mini{width:100%;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;border-radius:12px;color:#fff;background:linear-gradient(135deg,#064e3b 0%,#059669 70%,#34d399 140%);}
            .mini b{display:block;font-size:15px;}.mini span{font-family:Consolas,monospace;font-size:13px;letter-spacing:.1em;color:rgba(255,255,255,.85);}
            .mini button{background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.45);}
            .zone.off{opacity:.55;}
            .pinm{position:fixed;inset:0;background:rgba(15,23,42,.5);display:none;align-items:center;justify-content:center;padding:16px;z-index:50;}
            .pinm.show{display:flex;}
            .pinc{position:relative;background:#fff;border:1px solid #f1f5f9;border-radius:28px;box-shadow:0 20px 50px rgba(15,23,42,.3);width:100%;max-width:340px;padding:22px 22px 20px;text-align:center;}
            .pinx{position:absolute;top:14px;right:14px;width:34px;height:34px;padding:0;border-radius:50%;background:transparent;color:#64748b;font-size:22px;line-height:1;}
            .pinico{width:42px;height:42px;margin:0 auto;border-radius:12px;background:#eff6ff;color:#2563eb;display:flex;align-items:center;justify-content:center;font-size:20px;}
            .pint{margin-top:12px;font-size:18px;font-weight:700;color:#0f172a;}
            .pins{margin-top:4px;font-size:13px;color:#64748b;line-height:1.5;}
            .pinamt{margin-top:8px;font-size:24px;font-weight:800;color:#b91c1c;}
            .pindots{display:flex;justify-content:center;gap:12px;margin-top:18px;}
            .pindot{width:14px;height:14px;border-radius:50%;border:2px solid #cbd5e1;background:#fff;}
            .pindot.on{background:#2563eb;border-color:#2563eb;}
            .pinerr{min-height:18px;margin-top:10px;font-size:12.5px;font-weight:700;color:#dc2626;}
            .keys{display:grid;grid-template-columns:repeat(3,64px);gap:12px;justify-content:center;margin-top:8px;}
            .key{width:64px;height:64px;padding:0;border-radius:50%;border:1px solid #e2e8f0;background:#f8fafc;color:#0f172a;font-size:22px;font-weight:600;}
            .key:hover{background:#eff6ff;}.key:active{background:#dbeafe;}
            .key.del{font-size:20px;color:#475569;}
            @media (max-width:720px){.zones{grid-template-columns:1fr;}}
            </style></head><body><main>
            <svg width='0' height='0' style='position:absolute'><symbol id='i-chip' viewBox='0 0 34 26'><rect x='.5' y='.5' width='33' height='25' rx='5' fill='#fcd34d' stroke='currentColor' stroke-opacity='.45'/><path d='M0 9h11v8H0M34 9H23v8h11M11 0v26M23 0v26' fill='none' stroke='currentColor' stroke-opacity='.45'/></symbol></svg>
            <div class='eyebrow'>Smart Student ID</div>
            <h1>Ví thẻ ảo</h1>
            <p class='sub'>Giả lập việc áp thẻ sinh viên. Khi ứng dụng điện thoại cần thẻ (đăng nhập, điểm danh, ví) hoặc thủ thư bấm Mượn/Trả ở quầy, ô tương ứng bên dưới sẽ sáng lên. Chạm thẻ bằng cách kéo một thẻ thả vào ô đó, hoặc bấm nút trên thẻ. Thẻ tự được rút ra khi bên kia làm xong. Mỗi lần chỉ có một thẻ được chạm.</p>
            <div id='warn' class='warn'>Đầu đọc PC/SC đang có thẻ thật nên hệ thống đang dùng thẻ đó. Rút thẻ thật ra để dùng thẻ ảo.</div>
            <div class='zones'>
              <div id='zone-PHONE' class='zone' data-slot='PHONE'><div class='zhead'><span class='zico' aria-hidden='true'>📱</span><div><b>Điện thoại</b><div class='zst'>Không chờ thẻ</div></div></div><div class='zbody'>Kéo thẻ vào đây để áp vào mặt sau điện thoại</div></div>
              <div id='zone-COUNTER' class='zone' data-slot='COUNTER'><div class='zhead'><span class='zico' aria-hidden='true'>🖥️</span><div><b>Đầu đọc quầy thư viện</b><div class='zst'>Không chờ thẻ</div></div></div><div class='zbody'>Kéo thẻ vào đây để đặt lên đầu đọc ở quầy</div></div>
              <div id='zone-POS' class='zone' data-slot='POS'><div class='zhead'><span class='zico' aria-hidden='true'>💳</span><div><b>Máy POS</b><div class='zst'>Không chờ thẻ</div></div></div><div class='zbody'>Kéo thẻ vào đây để thanh toán tại máy POS</div></div>
            </div>
            <div id='msg' class='msg' role='status'></div>
            <div id='cards' class='grid'></div>
            <div id='pinm' class='pinm'><div class='pinc' role='dialog' aria-modal='true' aria-labelledby='pint'>
              <button type='button' class='pinx' aria-label='Rút thẻ' title='Rút thẻ, không thanh toán' onclick='pinCancel()'>&times;</button>
              <div class='pinico' aria-hidden='true'>🔒</div>
              <div id='pint' class='pint'>Xác thực PIN Ví</div>
              <div id='pinmer' class='pins'></div>
              <div id='pinamt' class='pinamt'></div>
              <div id='pincard' class='pins'></div>
              <div id='pindots' class='pindots'></div>
              <div id='pinerr' class='pinerr'></div>
              <div class='keys'><button type='button' class='key' onclick="pinKey('1')">1</button><button type='button' class='key' onclick="pinKey('2')">2</button><button type='button' class='key' onclick="pinKey('3')">3</button><button type='button' class='key' onclick="pinKey('4')">4</button><button type='button' class='key' onclick="pinKey('5')">5</button><button type='button' class='key' onclick="pinKey('6')">6</button><button type='button' class='key' onclick="pinKey('7')">7</button><button type='button' class='key' onclick="pinKey('8')">8</button><button type='button' class='key' onclick="pinKey('9')">9</button><span></span><button type='button' class='key' onclick="pinKey('0')">0</button><button type='button' class='key del' aria-label='Xoá' onclick="pinKey('del')">⌫</button></div>
            </div></div>
            </main><script>
            let state=null;let busy=false;let dragging=false;
            const SLOTS={PHONE:{name:'điện thoại',btn:'Áp vào điện thoại'},COUNTER:{name:'quầy thư viện',btn:'Đặt lên đầu đọc quầy'},POS:{name:'máy POS',btn:'Đặt lên máy POS'}};
            const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            function status(c){const st=String(c.cardStatus||'ACTIVE').toUpperCase();
              if(st==='REVOKED')return {off:true,html:"<span class='pill bad'>Đã thu hồi</span>"};
              if(st==='EXPIRED')return {off:true,html:"<span class='pill wait'>Hết hạn</span>"};
              if(c.cardLocked)return {off:false,html:"<span class='pill bad'>Khóa PIN</span>"};
              return {off:false,html:"<span class='pill'>Hoạt động</span>"};}
            function show(text,ok){const m=document.getElementById('msg');m.className='msg '+(ok?'ok':'err');m.textContent=text||'';}
            function renderZones(cur,curCard){
              for(const slot of Object.keys(SLOTS)){
                const z=document.getElementById('zone-'+slot);const w=(state.waits||{})[slot];const has=!!cur&&state.slot===slot;
                z.classList.toggle('wait',!!w&&!has);z.classList.toggle('has',has);z.classList.toggle('off',!!state.physicalReader);
                z.querySelector('.zst').textContent=state.physicalReader?'Đang dùng thẻ thật trên đầu đọc PC/SC'
                  :has?'Đang có thẻ':w?('Đang chờ thẻ'+(w.purpose?' · '+w.purpose:'')):'Không chờ thẻ';
                z.querySelector('.zbody').innerHTML=has
                  ?"<div class='mini'><div><b>"+esc(curCard?curCard.fullName:cur)+"</b><span>"+esc(cur)+"</span></div><button onclick='removeCard()'"+(busy?' disabled':'')+">Rút thẻ</button></div>"
                  :esc(w?'Thả thẻ vào đây để chạm':({PHONE:'Kéo thẻ vào đây để áp vào mặt sau điện thoại',COUNTER:'Kéo thẻ vào đây để đặt lên đầu đọc ở quầy',POS:'Kéo thẻ vào đây để thanh toán tại máy POS'}[slot]))
                  +(slot==='POS'&&state.posOrder&&!has?"<div style='margin-top:6px;font-weight:700;color:#b91c1c;'>Cần trả "+esc(vnd(state.posOrder.amount))+"</div>":'');
              }
            }
            function render(){
              if(dragging)return;
              const cur=state.currentStudentId||'';const curCard=state.cards.find(c=>c.studentId===cur);
              document.getElementById('warn').style.display=state.physicalReader?'block':'none';
              renderZones(cur,curCard);
              const waiting=Object.keys(SLOTS).filter(s=>(state.waits||{})[s]);
              const box=document.getElementById('cards');
              if(!state.cards.length){box.innerHTML="<div class='empty'>Chưa có thẻ nào. Hãy phát hành thẻ trên trang quản trị.</div>";return;}
              const dis=busy||state.physicalReader?' disabled':'';
              box.innerHTML=state.cards.map(c=>{const on=c.studentId===cur;const s=status(c);
                let btn;
                if(on)btn="<button onclick='removeCard()'"+(busy?' disabled':'')+">Rút thẻ</button>";
                else if(waiting.length)btn=waiting.map(slot=>"<button data-sid='"+esc(c.studentId)+"' data-slot='"+slot+"' onclick='tap(this.dataset.sid,this.dataset.slot)'"+dis+">"+SLOTS[slot].btn+"</button>").join(' ');
                else btn="<button class='dim' title='Chưa có bên nào chờ thẻ' data-sid='"+esc(c.studentId)+"' data-slot='PHONE' onclick='tap(this.dataset.sid,this.dataset.slot)'"+dis+">"+SLOTS.PHONE.btn+"</button>";
                const tag=on?"<span class='pill'>Đang ở "+(SLOTS[state.slot]||{name:'đầu đọc'}).name+"</span>":s.html;
                return "<div class='idcard"+(on?' on':s.off?' off':'')+"'"+(on||state.physicalReader?'':" draggable='true' data-sid='"+esc(c.studentId)+"'")+"><div class='top'><span class='org'>Thẻ sinh viên</span>"+tag+"</div>"
                  +"<svg class='chip' aria-hidden='true'><use href='#i-chip'/></svg>"
                  +"<div class='name'>"+esc(c.fullName)+"</div><div class='sid'>"+esc(c.studentId)+"</div>"
                  +"<div class='foot'><div class='cls'>Lớp "+esc(c.className)+(c.department?'<br>'+esc(c.department):'')+"</div><div>"+btn+"</div></div></div>";}).join('');
            }
            async function load(){
              try{const r=await fetch('/api/simulator/cards');const d=await r.json();
                if(!r.ok){show(d.message||'Không tải được ví thẻ.',false);return;}state=d;if(document.getElementById('msg').classList.contains('err')&&!pinShown())show('',true);render();syncPin();}
              catch(e){show('Không kết nối được BridgeServer.',false);}
            }
            async function post(path,body,okText){
              busy=true;if(state)render();
              try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();
                if(r.ok&&d.cards){state=d;show(okText,true);}else show(d.message||'Không thực hiện được.',false);}
              catch(e){show('Không kết nối được BridgeServer.',false);}
              finally{busy=false;if(state){render();syncPin();}}
            }
            function tap(sid,slot){slot=slot||'PHONE';post('/api/simulator/tap',{studentId:sid,slot},'Đã chạm thẻ '+sid+' vào '+SLOTS[slot].name+'.');}
            function removeCard(){post('/api/simulator/remove',{},'Đã rút thẻ.');}
            const cardsBox=document.getElementById('cards');
            cardsBox.addEventListener('dragstart',e=>{const el=e.target.closest&&e.target.closest('.idcard[draggable=true]');if(!el){e.preventDefault();return;}
              dragging=true;el.classList.add('drag');e.dataTransfer.setData('text/plain',el.dataset.sid);e.dataTransfer.effectAllowed='move';});
            cardsBox.addEventListener('dragend',e=>{dragging=false;document.querySelectorAll('.idcard.drag').forEach(x=>x.classList.remove('drag'));
              document.querySelectorAll('.zone.over').forEach(x=>x.classList.remove('over'));if(state)render();});
            document.querySelectorAll('.zone').forEach(z=>{
              z.addEventListener('dragover',e=>{if(state&&state.physicalReader)return;e.preventDefault();e.dataTransfer.dropEffect='move';z.classList.add('over');});
              z.addEventListener('dragleave',()=>z.classList.remove('over'));
              z.addEventListener('drop',e=>{e.preventDefault();z.classList.remove('over');dragging=false;const sid=e.dataTransfer.getData('text/plain');if(sid)tap(sid,z.dataset.slot);});
            });
            /* Máy POS: quầy đã đặt khoản thu và thẻ đang ở máy POS thì hiện bàn phím PIN Ví ngay tại đây */
            const pin={order:0,card:'',digits:'',busy:false,skip:''};
            const vnd=n=>Number(n||0).toLocaleString('vi-VN')+' đ';
            function pinDots(){let h='';for(let i=0;i<6;i++)h+="<span class='pindot"+(i<pin.digits.length?' on':'')+"'></span>";document.getElementById('pindots').innerHTML=h;}
            function pinShown(){return document.getElementById('pinm').classList.contains('show');}
            function pinHide(){document.getElementById('pinm').classList.remove('show');pin.order=0;pin.card='';pin.digits='';pin.busy=false;}
            function syncPin(){
              const o=state&&state.posOrder;
              const card=state?(state.physicalReader?'PHYSICAL':(state.slot==='POS'?state.currentStudentId:'')):'';
              if(!o||!card){if(pinShown()&&!pin.busy)pinHide();return;}
              const key=o.id+'|'+card;
              if(pin.skip===key)return;
              if(pinShown()&&pin.order===o.id&&pin.card===card)return;
              const c=state.cards.find(x=>x.studentId===card);
              pin.order=o.id;pin.card=card;pin.digits='';pin.busy=false;
              document.getElementById('pint').textContent='Xác thực PIN Ví';
              document.getElementById('pinmer').textContent=(o.merchantName||o.merchantCode)+(o.note?' · '+o.note:'')+(o.requestId?' · Đơn '+o.requestId:'');
              document.getElementById('pinamt').textContent='-'+vnd(o.amount);
              document.getElementById('pincard').textContent=card==='PHYSICAL'?'Thẻ trên đầu đọc PC/SC':'Thẻ '+card+(c?' · '+c.fullName:'');
              document.getElementById('pinerr').textContent='';
              pinDots();
              document.getElementById('pinm').classList.add('show');
            }
            async function pinKey(k){
              if(!pinShown()||pin.busy)return;
              if(k==='del'){pin.digits=pin.digits.slice(0,-1);pinDots();return;}
              if(pin.digits.length>=6)return;
              pin.digits+=k;document.getElementById('pinerr').textContent='';pinDots();
              if(pin.digits.length<6)return;
              const walletPin=pin.digits;pin.digits='';pin.busy=true;
              document.getElementById('pinerr').textContent='';document.getElementById('pint').textContent='Đang xác thực PIN Ví...';
              let d={},ok=false;
              try{const r=await fetch('/api/simulator/pos-pay',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({orderId:pin.order,walletPin})});d=await r.json();ok=r.ok&&d.ok;}
              catch(e){d={message:'Không kết nối được BridgeServer.'};}
              document.getElementById('pint').textContent='Xác thực PIN Ví';
              pin.busy=false;
              if(ok){pinHide();show('Thanh toán thành công '+vnd(d.amount)+'. Số dư còn '+vnd(d.balanceAfter)+'.',true);load();return;}
              if(d.errorCode==='WALLET_PIN_WRONG'){pinDots();document.getElementById('pinerr').textContent=d.message||'Sai PIN Ví.';return;}
              pinHide();show(d.message||'Thanh toán không thành công.',false);load();
            }
            function pinCancel(){pin.skip=pin.order?pin.order+'|'+pin.card:'';pinHide();removeCard();}
            document.addEventListener('keydown',e=>{
              if(!pinShown())return;
              if(/^[0-9]$/.test(e.key)){pinKey(e.key);e.preventDefault();}
              else if(e.key==='Backspace'){pinKey('del');e.preventDefault();}
              else if(e.key==='Escape')pinCancel();
            });
            load();setInterval(()=>{if(!busy)load();},1000);
            </script></body></html>
            """;
    }

    /** Showcase and home rendering for the reader tab and the overview tab; reads cachedCards and blankChip from the main script. */
    private static String adminLayoutScript() {
        return """
            let showcaseSid='';let showcaseActiveSid='';
            function avatarHue(v){let h=0;for(const ch of String(v||''))h=(h*31+ch.charCodeAt(0))%360;return h;}
            function nameInitials(n){const w=String(n||'').trim().split(/\\s+/).filter(Boolean);return w.length?(w.length>1?w[w.length-2][0]+w[w.length-1][0]:w[0].slice(0,2)).toUpperCase():'?';}
            function bigCardHtml(c,isCur){
              return `<div class='card-btn card-hero${isCur?' active-card':''}'><div class='card-top'><span class='card-org'>Thẻ sinh viên</span>${statusPillHtml(c)}</div><svg class='chip' aria-hidden='true'><use href='#i-chip'/></svg><div class='name'>${escHtml(c.fullName)}</div><div class='sid'>${escHtml(c.studentId)}</div><div class='card-foot'><div class='sub'>Lớp ${escHtml(c.className)}<br>${escHtml(c.department)}</div>${isCur?"<span class='card-now'>Đang trên đầu đọc</span>":''}</div></div>`;
            }
            function renderCardsShowcase(activeSid){
              showcaseActiveSid=activeSid||'';
              const rail=document.getElementById('cardsListContainer');const stage=document.getElementById('cardsShowcase');if(!rail||!stage)return;
              if(!cachedCards.length){rail.innerHTML='';stage.innerHTML="<div class='showcase-empty'>Chưa có thẻ nào. Hãy phát hành thẻ ở mục Phát hành thẻ.</div>";return;}
              let i=cachedCards.findIndex(c=>c.studentId===showcaseSid);
              if(i<0){i=Math.max(0,cachedCards.findIndex(c=>c.studentId===showcaseActiveSid));showcaseSid=cachedCards[i].studentId;}
              const sl=rail.scrollLeft;
              rail.innerHTML=cachedCards.map((c,k)=>`<button type='button' class='rail-item${k===i?' sel':''}${c.studentId===showcaseActiveSid?' cur':''}' title='${escHtml(c.studentId)} - ${escHtml(c.fullName)}' onclick='showcaseSelect(${k})'><span class='rail-av' style='--h:${avatarHue(c.studentId)}'>${escHtml(nameInitials(c.fullName))}</span><span class='rail-name'>${escHtml(c.fullName)}</span></button>`).join('');
              rail.scrollLeft=sl;
              const c=cachedCards[i];const isCur=c.studentId===showcaseActiveSid;
              const kv=(k,v)=>`<div><dt>${k}</dt><dd>${v}</dd></div>`;
              const main=isCur?"<button class='btn-primary btn-lg' disabled>Đang trên đầu đọc</button>":blankChip?`<button class='btn-primary btn-lg' onclick='writeBlankCardByIndex(${i})'>Ghi lên thẻ trắng</button>`:'';
              stage.innerHTML=`<div class='showcase-info'><div class='eyebrow'>Thẻ sinh viên · ${i+1} / ${cachedCards.length}</div><h2 class='showcase-name'>${escHtml(c.fullName)}</h2><div class='row'><span class='code-pill'>${escHtml(c.studentId)}</span>${statusPillHtml(c)}</div><p class='showcase-lead'>Lớp ${escHtml(c.className)} · ${escHtml(c.department)}</p><dl class='showcase-kv'>${kv('Ngày sinh',escHtml(c.dob))}${kv('Số dư ví',(c.walletBalance??0).toLocaleString('vi-VN')+' đ')}${kv('Điểm rèn luyện',escHtml(c.trainingScore??'-'))}${kv('Buổi điểm danh',escHtml(c.attendanceCount??'-'))}${kv('Serial thẻ',escHtml(c.cardSerial||'-'))}</dl><div class='row'>${main}<button class='btn-soft btn-lg' data-sid='${escHtml(c.studentId)}' onclick='showcaseDetail(this.dataset.sid)'>Xem chi tiết</button></div></div><div class='showcase-visual'>${bigCardHtml(c,isCur)}</div>`;
            }
            function showcaseSelect(k){
              const c=cachedCards[k];if(!c)return;showcaseSid=c.studentId;renderCardsShowcase(showcaseActiveSid);
              const el=document.querySelector('#cardsListContainer .rail-item.sel');if(el)el.scrollIntoView({block:'nearest',inline:'center',behavior:'smooth'});
            }
            function showcaseStep(d){if(!cachedCards.length)return;const i=cachedCards.findIndex(c=>c.studentId===showcaseSid);showcaseSelect((i+d+cachedCards.length)%cachedCards.length);}
            function showcaseDetail(sid){switchTab('manage');admOpenCard(sid);}
            function renderHome(d){
              const set=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
              set('homeStCards',d.totalCards??0);set('homeStAtt',d.totalAttendance??0);set('homeStBooks',d.borrowedBooks??0);set('homeStAudit',d.totalAuditLogs??0);
              const box=document.getElementById('homeReaderCard');if(!box)return;
              const c=cachedCards.find(x=>x.studentId===d.activeStudentId);
              box.innerHTML=c?bigCardHtml(c,true):`<div class='reader-empty'><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg><b>Chưa có thẻ trên đầu đọc</b><span>${d.physicalReader?'Đặt thẻ lên đầu đọc PC/SC hoặc chọn thẻ để ghi.':'Đặt thẻ lên đầu đọc PC/SC. Thẻ ảo được chạm trong Ví thẻ ảo.'}</span><a class='btn-soft' href='/simulator' target='_blank' rel='noopener'>Mở Ví thẻ ảo</a></div>`;
            }
            """;
    }

    /** Top floating navigation, page header, overview and showcase layouts; it must stay the last stylesheet block. */
    private static String adminLayoutCss() {
        return """
            body{background:radial-gradient(1100px 480px at 50% -140px,#dbeafe 0,transparent 70%) no-repeat,var(--bg);}
            .app{display:block;min-height:100vh;}
            .side{position:sticky;top:14px;z-index:60;height:auto;width:calc(100% - 48px);max-width:1440px;margin:14px auto 0;flex-direction:row;align-items:center;gap:18px;padding:10px 12px 10px 16px;border-radius:18px;overflow:visible;background:rgba(15,23,42,.95);backdrop-filter:blur(10px);box-shadow:0 18px 40px rgba(15,23,42,.22);}
            .side .brand{padding:0;border:none;flex-shrink:0;}
            .tab-bar{flex:1;flex-direction:row;align-items:center;justify-content:center;gap:4px;min-width:0;}
            .tab-bar>.tab-btn,.nav-top{display:flex;align-items:center;gap:8px;padding:10px 16px;border:none;border-radius:11px;background:transparent;font-size:15px;font-weight:600;color:#cbd5e1;white-space:nowrap;box-shadow:none;transition:background .15s,color .15s;}
            .nav-top .ico{color:#94a3b8;}
            .nav-top:hover{background:rgba(148,163,184,.14);color:#fff;}
            .nav-top.active{background:var(--brand);color:#fff;box-shadow:0 6px 16px rgba(37,99,235,.35);}
            .nav-top.active .ico{color:#fff;}
            .page-body{display:grid;grid-template-columns:270px minmax(0,1fr);gap:32px;align-items:start;}
            body:not(.has-subnav) .page-body{grid-template-columns:minmax(0,1fr);}
            body:not(.has-subnav) .subnav{display:none;}
            .page-main{min-width:0;}
            .subnav{position:sticky;top:106px;margin-top:36px;padding:18px 14px;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 1px 2px rgba(15,23,42,.04),0 10px 30px rgba(15,23,42,.05);}
            .subnav .nav-group{display:none;flex-direction:column;}
            .subnav .nav-group.cur{display:flex;}
            .subnav .nav-label{padding:4px 12px 14px;margin-bottom:8px;border-bottom:1px solid var(--line);font-size:12.5px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--brand);}
            .subnav .nav-menu{display:flex;flex-direction:column;gap:4px;}
            .subnav .tab-btn{width:100%;gap:12px;padding:12px 14px;border-radius:12px;font-size:15px;font-weight:600;color:var(--ink-2);}
            .subnav .tab-btn .ico{width:20px;height:20px;color:var(--ink-3);}
            .subnav .tab-btn:hover{background:var(--soft);color:var(--ink);}
            .subnav .tab-btn.active{background:var(--brand-50);color:var(--brand-d);box-shadow:none;}
            .subnav .tab-btn.active .ico{color:var(--brand);}
            .subnav .tab-badge{background:var(--soft);color:var(--ink-2);}
            .subnav .tab-btn.active .tab-badge{background:#fff;color:var(--brand-d);}
            .staff-box{margin:0;padding:0 0 0 14px;background:transparent;border-left:1px solid rgba(148,163,184,.18);border-radius:0;flex-shrink:0;}
            .role-pill{max-width:170px;}
            .main{width:calc(100% - 48px);max-width:1440px;margin:0 auto;}
            .topbar{position:static;min-height:0;padding:36px 4px 20px;background:transparent;backdrop-filter:none;border:none;align-items:flex-end;}
            .crumb{font-size:11.5px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--brand);}
            .crumb i{color:#93c5fd;}
            .page-title{font-size:34px;font-weight:800;letter-spacing:-.03em;margin-top:6px;}
            .main-wrap{max-width:none;padding:0 0 56px;}
            body.on-home .topbar{display:none;}
            .eyebrow{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--brand);}
            .btn-lg{height:46px;padding:0 22px;font-size:14.5px;border-radius:12px;}
            .card-hero{cursor:default;min-height:240px;padding:24px 26px;}
            .card-hero:hover{transform:none;}
            .card-hero .name{font-size:24px;}
            .card-hero .sid{font-size:15px;}
            .home-hero{position:relative;overflow:hidden;display:grid;grid-template-columns:minmax(0,1.25fr) minmax(320px,.75fr);gap:48px;align-items:center;margin-top:30px;padding:52px 56px;border-radius:26px;color:#fff;background:radial-gradient(circle at 88% 12%,rgba(56,189,248,.38),transparent 45%),linear-gradient(135deg,#0f172a 0%,#1e3a8a 62%,#2563eb 125%);box-shadow:0 30px 60px rgba(30,58,138,.22);}
            .home-hero::after{content:'';position:absolute;left:-140px;bottom:-200px;width:420px;height:420px;border-radius:50%;border:70px solid rgba(255,255,255,.04);pointer-events:none;}
            .home-hero>*{position:relative;z-index:1;}
            .home-hero .eyebrow{color:#93c5fd;}
            .home-title{font-size:46px;line-height:1.1;font-weight:800;letter-spacing:-.03em;margin:14px 0 16px;}
            .home-lead{font-size:16px;line-height:1.65;color:#cbd5e1;max-width:560px;margin:0 0 30px;}
            .home-hero .btn-soft{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.3);color:#fff;box-shadow:none;}
            .home-hero .btn-soft:hover:not(:disabled){background:rgba(255,255,255,.2);border-color:rgba(255,255,255,.5);}
            .home-reader{margin-top:14px;}
            .reader-empty{min-height:240px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:24px;text-align:center;border:1.5px dashed rgba(255,255,255,.3);border-radius:18px;color:#cbd5e1;font-size:13.5px;}
            .reader-empty .ico{width:34px;height:34px;color:#93c5fd;}
            .reader-empty b{color:#fff;font-size:15px;}
            .reader-empty .btn-soft{margin-top:8px;}
            .home-stats{margin:24px 0 40px;}
            .home-stats .stat-card{padding:20px 22px 20px 24px;}
            .home-stats .stat-val{font-size:32px;}
            .home-sec-title{font-size:22px;font-weight:800;letter-spacing:-.02em;margin:0 0 16px;}
            .home-tiles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;}
            .home-tile{display:flex;gap:16px;align-items:flex-start;padding:20px 22px;text-align:left;border:1px solid var(--line);border-radius:16px;background:#fff;transition:transform .15s,box-shadow .15s,border-color .15s;}
            .home-tile:hover{transform:translateY(-3px);border-color:#bfdbfe;box-shadow:0 16px 30px rgba(15,23,42,.08);}
            .tile-ico{width:46px;height:46px;flex-shrink:0;display:flex;align-items:center;justify-content:center;border-radius:12px;background:var(--brand-50);color:var(--brand);}
            .tile-ico .ico{width:22px;height:22px;}
            .home-tile b{display:block;margin-bottom:4px;font-size:15px;color:var(--ink);}
            .home-tile b+span{display:block;font-size:13px;line-height:1.5;color:var(--ink-3);}
            .showcase{padding:44px 48px 28px;}
            .showcase-stage{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(320px,.9fr);gap:56px;align-items:center;min-height:360px;}
            .showcase-name{font-size:48px;line-height:1.08;font-weight:800;letter-spacing:-.03em;margin:12px 0 16px;}
            .showcase-lead{font-size:16px;color:var(--ink-2);margin:16px 0 24px;}
            .showcase-kv{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px 28px;margin:0 0 30px;padding:22px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);}
            .showcase-kv dt{margin-bottom:4px;font-size:12px;font-weight:600;color:var(--ink-3);}
            .showcase-kv dd{margin:0;font-size:15.5px;font-weight:700;font-variant-numeric:tabular-nums;overflow-wrap:anywhere;}
            .showcase-visual{display:flex;justify-content:center;padding:20px 0;}
            .showcase-visual .card-hero{width:100%;max-width:440px;min-height:270px;transform:rotate(-3deg);box-shadow:0 30px 60px rgba(30,58,138,.3);}
            .showcase-visual .card-hero.active-card{box-shadow:0 0 0 3px #a7f3d0,0 30px 60px rgba(5,150,105,.3);}
            .showcase-empty{grid-column:1/-1;text-align:center;color:var(--ink-3);}
            .rail{display:flex;align-items:center;gap:12px;margin-top:36px;padding:10px;border:1px solid var(--line);border-radius:999px;background:var(--soft);}
            .rail-nav{width:44px;height:44px;flex-shrink:0;display:flex;align-items:center;justify-content:center;padding:0;border:1px solid var(--line-2);border-radius:50%;background:#fff;color:var(--ink-2);transition:background .15s,color .15s,border-color .15s;}
            .rail-nav:hover{background:var(--brand);border-color:var(--brand);color:#fff;}
            .rail-nav.prev .ico{transform:rotate(90deg);}
            .rail-nav.next .ico{transform:rotate(-90deg);}
            .rail-track{flex:1;min-width:0;display:flex;gap:8px;overflow-x:auto;scrollbar-width:none;padding:6px 4px 2px;}
            .rail-track::-webkit-scrollbar{display:none;}
            .rail-track>:first-child{margin-left:auto;}
            .rail-track>:last-child{margin-right:auto;}
            .rail-item{width:84px;flex-shrink:0;display:flex;flex-direction:column;align-items:center;gap:7px;padding:2px;border:none;background:none;}
            .rail-av{position:relative;width:56px;height:56px;display:flex;align-items:center;justify-content:center;border-radius:50%;font-size:17px;font-weight:700;color:#fff;background:linear-gradient(135deg,hsl(var(--h) 70% 56%),hsl(calc(var(--h) + 40) 65% 40%));box-shadow:0 0 0 3px #fff,0 0 0 4px var(--line-2);transition:transform .15s,box-shadow .15s;}
            .rail-item:hover .rail-av{transform:translateY(-2px);}
            .rail-item.sel .rail-av{box-shadow:0 0 0 3px #fff,0 0 0 6px var(--brand);}
            .rail-item.cur .rail-av::after{content:'';position:absolute;right:-1px;bottom:1px;width:14px;height:14px;border-radius:50%;background:#10b981;border:2px solid #fff;}
            .rail-name{max-width:84px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--ink-3);}
            .rail-item.sel .rail-name{color:var(--ink);font-weight:700;}
            body{font-size:15px;}
            .panel-card{padding:26px 28px;}
            .panel-title{font-size:19px;}
            .panel-sub{font-size:14px;margin-top:4px;}
            .field,.lbl{font-size:13.5px;}
            .ctl{height:44px;font-size:15px;}
            .toolbar .btn-primary,.toolbar .btn-danger,.toolbar .btn-soft{height:44px;}
            .btn-primary,.btn-soft,.btn-danger{padding:9px 16px;font-size:14.5px;border-radius:10px;}
            .btn-sm{padding:6px 12px;font-size:13.5px;border-radius:9px;}
            table{font-size:14.5px;}
            th{font-size:12.5px;}
            th,td{padding:14px 16px;}
            .cell-sub{font-size:13.5px;}
            .code-pill{font-size:13px;}
            .pill-ok,.pill-wait,.pill-warn,.pill-info,.adm-st{font-size:13px;padding:3px 11px;}
            .adm-v{font-size:15px;}
            .crumb{font-size:12.5px;}
            .page-title{font-size:36px;}
            .stats{gap:16px;}
            .stats .stat-card{--acc:#2563eb;--acc-50:#eff6ff;padding:22px 24px;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 1px 2px rgba(15,23,42,.04);transition:transform .15s,box-shadow .15s;}
            .stats .stat-card:nth-child(2){--acc:#059669;--acc-50:#ecfdf5;}
            .stats .stat-card:nth-child(3){--acc:#d97706;--acc-50:#fef3c7;}
            .stats .stat-card:nth-child(4){--acc:#dc2626;--acc-50:#fee2e2;}
            .stats .stat-card:nth-child(5){--acc:#64748b;--acc-50:#f1f5f9;}
            .stats .stat-card::before{content:'';position:absolute;left:auto;bottom:auto;top:-34px;right:-34px;width:120px;height:120px;border-radius:50%;background:var(--acc-50);}
            .stats .stat-card::after{content:'';position:absolute;top:24px;right:24px;width:10px;height:10px;border-radius:50%;background:var(--acc);box-shadow:0 0 0 5px rgba(255,255,255,.7);}
            .stats .stat-card>*{position:relative;z-index:1;}
            .stats .stat-card:hover{transform:translateY(-2px);box-shadow:0 14px 28px rgba(15,23,42,.08);}
            .stats .stat-lbl{font-size:14px;font-weight:600;color:var(--ink-2);}
            .stats .stat-val{margin-top:12px;font-size:34px;font-weight:800;letter-spacing:-.03em;color:var(--ink);}
            .stats .stat-card:first-child{border-color:transparent;background:linear-gradient(135deg,#1e3a8a 0%,#2563eb 100%);box-shadow:0 14px 30px rgba(37,99,235,.25);}
            .stats .stat-card:first-child::before{background:rgba(255,255,255,.09);}
            .stats .stat-card:first-child::after{background:#fff;box-shadow:0 0 0 5px rgba(255,255,255,.2);}
            .stats .stat-card:first-child .stat-lbl{color:#bfdbfe;}
            .stats .stat-card:first-child .stat-val{color:#fff;}
            .home-stats .stat-card{padding:24px 26px;}
            .home-stats .stat-val{font-size:38px;}
            @media(max-width:1280px){.side .brand-sub{display:none;}.role-pill{display:none!important;}}
            @media(max-width:1180px){.home-hero,.showcase-stage{grid-template-columns:minmax(0,1fr);gap:32px;}.home-tiles{grid-template-columns:repeat(2,minmax(0,1fr));}.showcase-visual .card-hero{transform:none;}}
            @media(max-width:1180px){.page-body{grid-template-columns:230px minmax(0,1fr);gap:24px;}}
            @media(max-width:1060px){.tab-bar>.tab-btn,.nav-top{padding:9px 11px;font-size:14px;}.side .brand-title{display:none;}}
            @media(max-width:900px){
              .side{position:sticky;top:0;width:100%;margin:0;border-radius:0;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;padding:10px 16px;}
              .side .brand-title{display:block;}
              .staff-box{border-left:none;padding:0;}
              .tab-bar{grid-column:1/-1;grid-row:2;justify-content:flex-start;overflow-x:auto;scrollbar-width:none;}
              .page-body{grid-template-columns:minmax(0,1fr);gap:0;}
              .subnav{position:static;margin-top:16px;padding:8px;overflow-x:auto;scrollbar-width:none;}
              .subnav .nav-label{display:none;}
              .subnav .nav-menu{flex-direction:row;}
              .subnav .tab-btn{width:auto;white-space:nowrap;padding:10px 12px;}
              .main{width:calc(100% - 32px);}
              .topbar{padding:22px 2px 14px;}
              .page-title{font-size:26px;}
              .home-hero{margin-top:16px;padding:28px 24px;}
              .home-title,.showcase-name{font-size:32px;}
              .showcase{padding:24px 20px 18px;}
              .showcase-kv{grid-template-columns:repeat(2,minmax(0,1fr));}
            }
            @media(max-width:600px){.home-tiles{grid-template-columns:minmax(0,1fr);}.rail{border-radius:18px;}}
            """;
    }

    /** Narrow-screen rules; they come after every base rule they override. */
    private static String adminResponsiveCss() {
        return """
            @media(max-width:1180px){.split{grid-template-columns:minmax(0,1fr);}}
            @media(max-width:1100px){.stats{grid-template-columns:repeat(2,minmax(0,1fr));}}
            @media(max-width:900px){
              .app{display:block;}
              .side{position:static;height:auto;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;padding:12px 16px;}
              .side .brand{padding:0;border:none;}
              .staff-box{margin:0;padding:6px;}
              .tab-bar{grid-column:1/-1;grid-row:2;flex-direction:row;gap:4px;overflow-x:auto;scrollbar-width:none;}
              .nav-group{flex-direction:row;}
              .nav-label{display:none;}
              .topbar{position:static;padding:12px 16px;min-height:0;}
              .main-wrap{padding:16px 16px 32px;}
              .proj-grid,.db-explorer-grid{grid-template-columns:minmax(0,1fr);}
              .db-table-list{max-height:190px;}
              .auth-shell{grid-template-columns:minmax(0,1fr);max-width:440px;min-height:0;}
              .auth-hero{display:none;}
              .auth-card{padding:32px 28px;}
            }
            @media(max-width:600px){
              .role-pill{display:none!important;}
              .panel-card{padding:16px;}
              .panel-head{flex-wrap:wrap;}
              .topbar{flex-wrap:wrap;}
              .top-pill{max-width:100%;}
            }
            """;
    }

    private static String adminPortalSections() {
        return """
            <svg class='sprite' aria-hidden='true'>
            <symbol id='i-plus' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><rect x='3' y='3' width='18' height='18' rx='4'/><path d='M12 8v8M8 12h8'/></symbol>
            <symbol id='i-home' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M3 10.5 12 3l9 7.5'/><path d='M5 9.5V20h5v-6h4v6h5V9.5'/></symbol>
            <symbol id='i-chev' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><path d='m6 9 6 6 6-6'/></symbol>
            <symbol id='i-list' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><path d='M9 6h11M9 12h11M9 18h11'/><circle cx='4.5' cy='6' r='1'/><circle cx='4.5' cy='12' r='1'/><circle cx='4.5' cy='18' r='1'/></symbol>
            <symbol id='i-key' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'><circle cx='8' cy='15' r='4'/><path d='M11 12l9-9M17 6l3 3M15 8l2 2'/></symbol>
            </svg>
            <section id='tab-manage' class='tab-panel'>
              <div class='panel-card'>
                <div class='panel-head'>
                  <div><h2 class='panel-title'>Quản lý thẻ sinh viên</h2><div class='panel-sub'>Xem, nạp tiền, sửa thông tin, khóa/mở khóa bằng PUK, cấp lại và thu hồi thẻ</div></div>
                  <div class='row'><button class='btn-soft btn-sm' onclick='admOpenMerchantQr()'>QR thanh toán</button><button class='btn-primary btn-sm' onclick="switchTab('issue')">Phát hành thẻ mới</button></div>
                </div>
                <div class='stats adm-stats'>
                  <div class='stat-card'><div class='stat-lbl'>Tổng số thẻ</div><div class='stat-val' id='admCountALL'>-</div></div>
                  <div class='stat-card'><div class='stat-lbl'>Hoạt động</div><div class='stat-val' id='admCountACTIVE'>-</div></div>
                  <div class='stat-card'><div class='stat-lbl'>Khóa PIN</div><div class='stat-val' id='admCountPIN_LOCKED'>-</div></div>
                  <div class='stat-card'><div class='stat-lbl'>Thu hồi</div><div class='stat-val' id='admCountREVOKED'>-</div></div>
                  <div class='stat-card'><div class='stat-lbl'>Hết hạn</div><div class='stat-val' id='admCountEXPIRED'>-</div></div>
                </div>
                <div class='toolbar'>
                  <label class='field' style='flex:1 1 260px;'>Tìm kiếm<input id='admSearch' class='ctl' placeholder='MSSV, họ tên, lớp, khoa, serial' oninput='admRenderCards()'/></label>
                  <label class='field' style='width:180px;'>Trạng thái<select id='admFilter' class='ctl' onchange='admRenderCards()'><option value=''>Tất cả</option><option value='ACTIVE'>Hoạt động</option><option value='PIN_LOCKED'>Khóa PIN</option><option value='REVOKED'>Thu hồi</option><option value='EXPIRED'>Hết hạn</option></select></label>
                  <button class='btn-soft' onclick='admLoadCards()'>Làm mới</button>
                </div>
                <div class='table-wrap'><table><thead><tr><th>MSSV</th><th>Họ tên</th><th>Lớp / Khoa</th><th class='num'>Số dư ví</th><th>Trạng thái</th><th></th></tr></thead>
                <tbody id='admCardsBody'></tbody></table></div>
              </div>
            </section>
            <section id='tab-issue' class='tab-panel'>
              <div class='panel-card'>
                <div class='panel-head'><div><h2 class='panel-title'>Phát hành thẻ mới</h2><div class='panel-sub'>Chọn nơi ghi thẻ: thẻ trắng trên đầu đọc PC/SC, hoặc một thẻ ảo mới trong Ví thẻ ảo. PIN mặc định 123456.</div></div></div>
                <div class='adm-issue'>
                  <div>
                    <div class='adm-grid'>
                      <label class='field'>Mã sinh viên<input id='admIssueSid' class='ctl' maxlength='20' placeholder='VD: CT060101'/></label>
                      <label class='field'>Họ và tên<input id='admIssueName' class='ctl' maxlength='60' oninput='admIssuePlaceholder()'/></label>
                      <label class='field'>Ngày sinh<input id='admIssueDob' class='ctl' type='date'/></label>
                      <label class='field'>Lớp<input id='admIssueClass' class='ctl' maxlength='30' placeholder='CT6A'/></label>
                      <label class='field'>Email nhận mã đặt lại PIN<input id='admIssueEmail' class='ctl' type='email' maxlength='120' placeholder='ten@gmail.com'/></label>
                      <label class='field'>Khoa<select id='admIssueDept' class='ctl'></select></label>
                      <label class='field'>Số dư ban đầu (đ)<input id='admIssueBalance' class='ctl' type='number' min='0' max='50000000' step='1000' value='0'/></label>
                    </div>
                    <div class='adm-act-row'><button id='admIssueBtn' class='btn-primary' onclick='admDoIssue(this)'>Phát hành thẻ</button><button class='btn-soft' onclick='admResetIssue()'>Nhập lại</button></div>
                    <div id='admIssueResult'></div>
                  </div>
                  <div>
                    <div class='lbl'>Ảnh thẻ</div>
                    <img id='admIssueAvatar' class='adm-avatar' alt='Ảnh thẻ'/>
                    <input id='admIssueFile' type='file' accept='image/*' onchange='admPickIssueAvatar(this)'/>
                    <div id='admIssueAvatarHint' class='panel-sub'>Ảnh được thu nhỏ thành WebP tối đa 8 KB. Không chọn ảnh thì dùng ảnh chữ cái tên.</div>
                  </div>
                </div>
              </div>
            </section>
            <section id='tab-audit' class='tab-panel'>
              <div class='panel-card'>
                <div class='panel-head'><div><h2 class='panel-title'>Nhật ký quản trị</h2><div class='panel-sub'>Hoạt động của cán bộ và của thẻ sinh viên</div></div></div>
                <div class='toolbar'>
                  <label class='field' style='flex:1 1 220px;'>Mã sinh viên<input id='admAuditSid' class='ctl' placeholder='Để trống = tất cả'/></label>
                  <label class='field' style='width:140px;'>Số dòng<select id='admAuditLimit' class='ctl'><option>50</option><option>100</option><option>200</option></select></label>
                  <button class='btn-primary' onclick='admLoadAudit()'>Xem nhật ký</button>
                </div>
                <div class='table-wrap'><table><thead><tr><th>Thời gian</th><th>Người thực hiện</th><th>MSSV</th><th>Hoạt động</th><th>Chi tiết</th></tr></thead>
                <tbody id='admAuditBody'></tbody></table></div>
              </div>
            </section>
            <div id='admModal' class='adm-modal' onclick='if(event.target===this)admCloseModal()'>
              <div class='adm-modal-card' role='dialog' aria-modal='true' aria-labelledby='admModalTitle'>
                <div class='adm-modal-head'><h3 id='admModalTitle' class='panel-title'></h3><button class='btn-soft btn-sm' onclick='admCloseModal()'>Đóng</button></div>
                <div id='admModalBody'></div>
              </div>
            </div>
            <div id='admToast' class='adm-toast'></div>
            """;
    }

    private static String adminPortalScript() {
        return """
            const ADM_DEPTS=['An toàn thông tin','Công nghệ thông tin','Điện tử viễn thông','Kỹ thuật phần mềm','Khoa học máy tính'];
            const ADM_REASONS=['Mất thẻ','Hỏng chip vật lý','Thôi học / Tốt nghiệp','Nghi ngờ giả mạo / Khác'];
            const ADM_STATUS={ACTIVE:['Hoạt động','adm-st-ok'],PIN_LOCKED:['Khóa PIN','adm-st-warn'],REVOKED:['Thu hồi','adm-st-bad'],EXPIRED:['Hết hạn','adm-st-wait']};
            const ADM_ACTIONS={ADMIN_LOGIN:'Đăng nhập quản trị',ADMIN_LOGOUT:'Đăng xuất quản trị',CHANGE_ADMIN_PASSWORD:'Đổi mật khẩu quản trị',CREATE_ADMIN_ACCOUNT:'Tạo tài khoản cán bộ',ISSUE_CARD:'Phát hành thẻ',UPDATE_CARD:'Cập nhật thông tin thẻ',UPSERT_CARD:'Cập nhật thông tin thẻ',RSA_AUTH_FAILED:'Đăng nhập thẻ thất bại',REISSUE_CARD:'Cấp lại thẻ',REISSUE:'Cấp lại thẻ',REVOKE_CARD:'Thu hồi thẻ',LOCK_BY_PUK:'Khóa thẻ bằng PUK',ADMIN_REAUTH_FAILED:'Xác nhận mật khẩu quản trị thất bại',UNBLOCK_BY_PUK:'Mở khóa bằng PUK',STUDENT_PIN_CHANGED:'Sinh viên đổi PIN',VERIFY_IDENTITY_QR:'Xác thực QR định danh',ADMIN_TOPUP:'Nạp tiền tại quầy',WALLET_CREDIT:'Nạp tiền vào ví',WALLET_DEBIT:'Thanh toán bằng ví',BORROW_BOOK:'Mượn sách',RETURN_BOOK:'Trả sách',OPEN_ATT_SESSION:'Mở phiên điểm danh',CLOSE_ATT_SESSION:'Đóng phiên điểm danh',PIN_RESET_OTP_SENT:'Gửi mã OTP đặt lại PIN',PIN_RESET_BY_OTP:'Sinh viên đặt lại PIN Thẻ SV (OTP)',WALLET_PIN_RESET_BY_OTP:'Sinh viên đặt lại PIN Ví (OTP)',EMAIL_CHANGE_OTP_SENT:'Gửi mã xác minh email mới',EMAIL_CHANGED:'Sinh viên đổi email nhận mã'};
            const ADM_MAX_BALANCE=50000000;
            let admCards=[]; let admDetail=null; let admIssueAvatarB64=''; let admIssueHasPhoto=false; let admEditAvatarB64='';
            function admMoney(n){return Number(n||0).toLocaleString('vi-VN')+' đ';}
            function admTime(s){if(!s||s<=0)return '--';const d=new Date(s*1000);const p=n=>String(n).padStart(2,'0');return p(d.getDate())+'/'+p(d.getMonth()+1)+'/'+d.getFullYear()+' '+p(d.getHours())+':'+p(d.getMinutes());}
            function admStatus(st){const s=ADM_STATUS[st]||[st||'--','adm-st-wait'];return `<span class='adm-st ${s[1]}'>${escHtml(s[0])}</span>`;}
            function admActionLabel(a){if(!a)return 'Hoạt động khác';return ADM_ACTIONS[a]||(a.startsWith('ATTENDANCE_')?'Điểm danh':a);}
            function admActorRole(r){return r==='CARD'?'Thẻ sinh viên':roleLabel(r);}
            function admList(d,key){return Array.isArray(d)?d:((d&&Array.isArray(d[key]))?d[key]:[]);}
            async function admJson(url,opts){
              let r; try{r=await authFetch(url,opts);}catch(e){return {ok:false,status:0,data:{message:'Không kết nối được máy chủ.'}};}
              let d={}; try{d=await r.json();}catch(e){}
              return {ok:r.ok,status:r.status,data:d||{}};
            }
            function admPost(url,body){return admJson(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});}
            function admMsg(res,fallback){const d=res.data||{};return d.message||d.error||(res.ok?(fallback||'Xong.'):('Lỗi máy chủ (HTTP '+res.status+').'));}
            function admSucceeded(res){const d=res.data||{};return res.ok&&d.ok!==false&&d.created!==false&&d.changed!==false;}
            function admNote(text,kind){return `<div class='adm-note ${kind}'>${escHtml(text)}</div>`;}
            function admToast(text,ok){const t=document.getElementById('admToast');if(!t)return;t.textContent=text;t.className='adm-toast '+(ok?'ok':'bad')+' show';clearTimeout(admToast.timer);admToast.timer=setTimeout(()=>t.classList.remove('show'),5000);}
            async function admBusy(btn,fn){const old=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent='Đang xử lý...';}try{return await fn();}finally{if(btn){btn.disabled=false;btn.textContent=old;}}}
            function admVal(id){const el=document.getElementById(id);return el?String(el.value||'').trim():'';}
            function admOpenModal(title,html){document.getElementById('admModalTitle').textContent=title;document.getElementById('admModalBody').innerHTML=html;document.getElementById('admModal').style.display='flex';}
            function admCloseModal(){const m=document.getElementById('admModal');if(m)m.style.display='none';admDetail=null;}
            function admClearState(){admCards=[];admCloseModal();['admCardsBody','admAuditBody','admIssueResult'].forEach(id=>{const el=document.getElementById(id);if(el)el.innerHTML='';});}
            function admDeptOptions(selected){const list=ADM_DEPTS.slice();if(selected&&!list.includes(selected))list.push(selected);return list.map(d=>`<option ${d===selected?'selected':''}>${escHtml(d)}</option>`).join('');}
            function admIsoDate(d){return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');}
            function admAge(y,mo,d,t){let a=t.getFullYear()-y;if(t.getMonth()+1<mo||(t.getMonth()+1===mo&&t.getDate()<d))a--;return a;}
            /* The picker only offers ages 16-70, the range the server accepts. */
            function admDobBounds(){const t=new Date();return {min:admIsoDate(new Date(t.getFullYear()-71,t.getMonth(),t.getDate()+1)),max:admIsoDate(new Date(t.getFullYear()-16,t.getMonth(),t.getDate()))};}
            function admDobAttrs(){const b=admDobBounds();return "type='date' min='"+b.min+"' max='"+b.max+"'";}
            function admIsoToDob(iso){const p=iso.split('-');return p[2]+'/'+p[1]+'/'+p[0];}
            function admDobToIso(s){const m=/^([0-9]{2})[/]([0-9]{2})[/]([0-9]{4})$/.exec(s||'');return m?m[3]+'-'+m[2]+'-'+m[1]:'';}
            /* Why the yyyy-MM-dd value of a date input is not a valid birth date, or ''. */
            function admDobError(iso){
              if(!iso)return 'Vui lòng chọn ngày sinh.';
              const m=/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(iso);if(!m)return 'Ngày sinh không hợp lệ.';
              const y=+m[1],mo=+m[2],d=+m[3];const dt=new Date(y,mo-1,d);
              if(dt.getFullYear()!==y||dt.getMonth()!==mo-1||dt.getDate()!==d)return 'Ngày sinh không hợp lệ.';
              const t=new Date();if(iso>admIsoDate(t))return 'Ngày sinh không được ở tương lai.';
              const age=admAge(y,mo,d,t);
              if(age<16)return 'Sinh viên phải từ 16 tuổi trở lên (ngày sinh này mới '+age+' tuổi).';
              if(age>70)return 'Tuổi vượt quá 70, vui lòng kiểm tra lại năm sinh.';
              return '';
            }

            /* ---------- Danh sách thẻ ---------- */
            async function admLoadCards(){
              const res=await admJson('/api/cards');
              if(!res.ok){admToast(admMsg(res),false);return;}
              admCards=admList(res.data,'cards');admRenderCards();
            }
            function admRenderCards(){
              const body=document.getElementById('admCardsBody');if(!body)return;
              const q=admVal('admSearch').toLowerCase();const f=admVal('admFilter');
              const counts={ALL:admCards.length,ACTIVE:0,PIN_LOCKED:0,REVOKED:0,EXPIRED:0};
              admCards.forEach(c=>{if(counts[c.cardStatus]!==undefined)counts[c.cardStatus]++;});
              Object.keys(counts).forEach(k=>{const el=document.getElementById('admCount'+k);if(el)el.textContent=counts[k];});
              const rows=admCards.filter(c=>(!f||c.cardStatus===f)&&(!q||[c.studentId,c.fullName,c.className,c.department,c.cardSerial].some(v=>String(v||'').toLowerCase().includes(q))));
              if(!rows.length){body.innerHTML=`<tr><td colspan='6' class='adm-empty'>${admCards.length?'Không có thẻ nào khớp bộ lọc.':'Chưa có thẻ nào được phát hành.'}</td></tr>`;return;}
              body.innerHTML=rows.map(c=>`<tr><td class='nw'><span class='code-pill'>${escHtml(c.studentId)}</span></td><td>${escHtml(c.fullName)}<div class='cell-sub'>${escHtml(c.dob)}</div></td><td>${escHtml(c.className)}<div class='cell-sub'>${escHtml(c.department)}</div></td><td class='num nw'>${admMoney(c.walletBalance)}</td><td>${admStatus(c.cardStatus)}</td><td class='nw'><button class='btn-soft btn-sm' data-sid='${escHtml(c.studentId)}' onclick='admOpenCard(this.dataset.sid)'>Chi tiết</button></td></tr>`).join('');
            }

            /* ---------- Chi tiết thẻ ---------- */
            async function admOpenCard(sid){
              const res=await admJson('/api/cards/detail?studentId='+encodeURIComponent(sid));
              if(!res.ok||!res.data.card){admToast(admMsg(res,'Không tải được thông tin thẻ.'),false);return;}
              admDetail=res.data;admRenderDetail();
            }
            function admRenderDetail(){
              const c=admDetail.card;const st=c.cardStatus;const revoked=st==='REVOKED';const expired=st==='EXPIRED';
              const kv=(k,v)=>`<div><div class='lbl'>${k}</div><div class='adm-v'>${v}</div></div>`;
              const acts=[];
              if(!revoked)acts.push(`<button class='btn-soft btn-sm' onclick='admShowEdit()'>Sửa thông tin</button>`);
              if(!revoked)acts.push(`<button class='btn-soft btn-sm' onclick='admShowPuk()'>Khóa / mở khóa bằng PUK</button>`);
              acts.push(`<button class='btn-soft btn-sm' onclick='admShowReissue()'>Cấp lại thẻ</button>`);
              if(!revoked)acts.push(`<button class='btn-danger btn-sm' onclick='admShowRevoke()'>Thu hồi thẻ</button>`);
              const tx=admList(admDetail.walletTransactions).slice(0,10);
              const logs=admList(admDetail.auditLogs).slice(0,10);
              const txHtml=tx.length?tx.map(t=>`<tr><td class='nw'>${admTime(t.timestampSeconds)}</td><td>${escHtml(t.description||t.txType)}</td><td class='num nw'>${(t.balanceAfter>=t.balanceBefore?'+':'-')+admMoney(Math.abs(t.amount))}</td><td class='num nw'>${admMoney(t.balanceAfter)}</td></tr>`).join(''):`<tr><td colspan='4' class='adm-empty'>Chưa có giao dịch.</td></tr>`;
              const logHtml=logs.length?logs.map(l=>`<tr><td class='nw'>${admTime(l.timestampSeconds)}</td><td>${escHtml(admActionLabel(l.actionType))}<div class='cell-sub'>${escHtml(l.description)}</div></td><td>${escHtml(l.actor)}<div class='cell-sub'>${escHtml(admActorRole(l.actorRole))}</div></td></tr>`).join(''):`<tr><td colspan='3' class='adm-empty'>Chưa có hoạt động.</td></tr>`;
              const html=`<div class='adm-kv'>${kv('Mã sinh viên',escHtml(c.studentId))}${kv('Họ tên',escHtml(c.fullName))}${kv('Ngày sinh',escHtml(c.dob))}${kv('Lớp',escHtml(c.className))}${kv('Khoa',escHtml(c.department))}${kv('Trạng thái',admStatus(st))}${kv('Số dư ví',admMoney(c.walletBalance))}${kv('Điểm rèn luyện',c.trainingScore)}${kv('Số buổi điểm danh',c.attendanceCount)}${kv('Serial thẻ',escHtml(c.cardSerial||'--'))}${kv('Ngày phát hành',admTime(c.issuedAt))}${kv('Hết hạn',admTime(c.expiresAt))}</div>`
                +(revoked&&c.revokeReason?admNote('Lý do thu hồi: '+c.revokeReason,'bad'):'')
                +(c.mustChangePin?admNote('Sinh viên chưa đổi PIN mặc định.','info'):'')
                +`<div class='adm-actions'>${acts.join('')}</div><div id='admAction' class='adm-action'></div>`
                +`<div class='adm-sec'>Giao dịch ví gần đây</div><div class='table-wrap'><table><thead><tr><th>Thời gian</th><th>Nội dung</th><th class='num'>Số tiền</th><th class='num'>Số dư sau</th></tr></thead><tbody>${txHtml}</tbody></table></div>`
                +`<div class='adm-sec'>Nhật ký thẻ</div><div class='table-wrap'><table><thead><tr><th>Thời gian</th><th>Hoạt động</th><th>Người thực hiện</th></tr></thead><tbody>${logHtml}</tbody></table></div>`;
              admOpenModal('Thẻ '+c.studentId+' – '+c.fullName,html);
            }
            function admSetAction(html){const el=document.getElementById('admAction');if(el){el.innerHTML=html;el.scrollIntoView({block:'nearest'});}}
            function admActionMsg(text,ok){const el=document.getElementById('admActionMsg');if(el)el.innerHTML=admNote(text,ok?'ok':'bad');return false;}
            async function admAfter(res,okMsg){
              if(!admSucceeded(res)){admActionMsg(admMsg(res,'Thao tác thất bại.'),false);return false;}
              const sid=admDetail?admDetail.card.studentId:'';
              admToast((res.data&&res.data.message)||okMsg,true);
              await admLoadCards();if(sid)await admOpenCard(sid);return true;
            }
            function admShowEdit(){
              const c=admDetail.card;admEditAvatarB64='';
              admSetAction(`<h4>Sửa thông tin thẻ</h4><div class='panel-sub'>Thông tin được ghi lại lên chip bằng PUK riêng của thẻ do máy chủ giữ; bạn chỉ cần nhập lại mật khẩu quản trị. Thẻ phải đang ở trên đầu đọc (thẻ ảo được tự đặt lên).</div>
              <div class='adm-grid' style='margin-top:12px;'><label class='field'>Họ và tên<input id='admEditName' class='ctl' maxlength='60' value='${escHtml(c.fullName)}'/></label>
              <label class='field'>Ngày sinh<input id='admEditDob' class='ctl' ${admDobAttrs()} value='${admDobToIso(c.dob)}'/></label>
              <label class='field'>Lớp<input id='admEditClass' class='ctl' maxlength='30' value='${escHtml(c.className)}'/></label>
              <label class='field'>Email nhận mã đặt lại PIN<input id='admEditEmail' class='ctl' type='email' maxlength='120' value='${escHtml(c.email||'')}'/></label>
              <label class='field'>Khoa<select id='admEditDept' class='ctl'>${admDeptOptions(c.department)}</select></label>
              <label class='field'>Điểm rèn luyện (0-100)<input id='admEditScore' class='ctl' type='number' min='0' max='100' value='${Number(c.trainingScore||0)}'/></label>
              <label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admEditPass' class='ctl' type='password' autocomplete='current-password'/></label>
              <label class='field full'>Ảnh thẻ mới (không bắt buộc)<input type='file' accept='image/*' onchange='admPickEditAvatar(this)'/></label></div>
              <img id='admEditAvatar' class='adm-avatar adm-avatar-sm' alt='' style='display:none;'/>
              <div class='adm-act-row'><button class='btn-primary' onclick='admDoEdit(this)'>Lưu thay đổi</button></div><div id='admActionMsg'></div>`);
            }
            async function admPickEditAvatar(input){
              admEditAvatarB64='';const f=input.files&&input.files[0];if(!f)return;
              try{const r=await admEncodeAvatar(await admLoadImage(f));admEditAvatarB64=r.b64;const img=document.getElementById('admEditAvatar');img.src=r.dataUrl;img.style.display='block';}
              catch(e){admActionMsg('Không đọc được ảnh đã chọn.',false);}
            }
            async function admDoEdit(btn){
              const c=admDetail.card;const name=admVal('admEditName');const dobIso=admVal('admEditDob');const score=Number(admVal('admEditScore'));const pass=document.getElementById('admEditPass').value;
              if(name.length<2)return admActionMsg('Vui lòng nhập họ tên.',false);
              const dobErr=admDobError(dobIso);if(dobErr)return admActionMsg(dobErr,false);const dob=admIsoToDob(dobIso);
              if(!(Number.isInteger(score)&&score>=0&&score<=100))return admActionMsg('Điểm rèn luyện phải từ 0 đến 100.',false);
              if(!pass)return admActionMsg('Nhập mật khẩu quản trị để xác nhận.',false);
              const res=await admBusy(btn,()=>admPost('/api/admin/cards/update',{studentId:c.studentId,fullName:name,dob:dob,className:admVal('admEditClass'),department:admVal('admEditDept'),trainingScore:score,email:admVal('admEditEmail'),avatarBase64:admEditAvatarB64,adminPassword:pass}));
              await admAfter(res,'Đã cập nhật thông tin thẻ '+c.studentId+'.');
            }
            function admShowPuk(){
              const c=admDetail.card;const expired=c.cardStatus==='EXPIRED';
              admSetAction(`<h4>Khóa / mở khóa bằng PUK</h4><div class='panel-sub'>Mở khóa thẻ giữ nguyên PIN Thẻ SV và PIN Ví của sinh viên. "Mở khóa riêng ví" chỉ mở ví. Sinh viên quên PIN tự đặt lại trên app bằng thẻ + mã OTP gửi về email. Máy chủ tự dùng PUK riêng của thẻ; bạn chỉ cần nhập lại mật khẩu quản trị.</div>
              <div class='adm-grid' style='margin-top:12px;'><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admPukPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
              <div class='adm-act-row'><button class='btn-danger' onclick="admDoPuk(this,'LOCK')">Khóa thẻ</button><button class='btn-primary' onclick="admDoPuk(this,'UNBLOCK')">Mở khóa thẻ</button>${expired?'':`<button class='btn-soft' onclick="admDoPuk(this,'UNLOCK_WALLET')">Mở khóa riêng ví</button>`}</div><div id='admActionMsg'></div>`);
            }
            async function admDoPuk(btn,action){
              const c=admDetail.card;const pass=document.getElementById('admPukPass').value;
              if(!pass)return admActionMsg('Nhập mật khẩu quản trị để xác nhận.',false);
              if(action==='LOCK'&&!confirm('Khóa thẻ '+c.studentId+'? Sinh viên sẽ không dùng được thẻ cho đến khi mở khóa.'))return;
              const res=await admBusy(btn,()=>admPost('/api/admin/cards/puk',{studentId:c.studentId,adminPassword:pass,action:action}));
              await admAfter(res,'Đã thực hiện.');
            }
            function admShowReissue(){
              const c=admDetail.card;
              admSetAction(`<h4>Cấp lại thẻ</h4><div class='panel-sub'>Ghi hồ sơ của ${escHtml(c.studentId)} lên thẻ trắng đang ở trên đầu đọc PC/SC (hoặc thẻ ảo mới). Serial, khóa RSA và mã PUK được tạo mới; số dư và lịch sử được giữ nguyên. Thẻ cũ không còn dùng được nên cần xác nhận bằng mật khẩu quản trị.</div>
              <div class='adm-grid' style='margin-top:12px;'><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admActPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
              <div class='adm-act-row'><button class='btn-primary' onclick='admDoReissue(this)'>Cấp lại thẻ</button></div><div id='admActionMsg'></div>`);
            }
            async function admDoReissue(btn){
              const c=admDetail.card;
              if(!confirm('Cấp lại thẻ cho '+c.studentId+'? Thẻ cũ sẽ bị vô hiệu.'))return;
              const pass=document.getElementById('admActPass').value;
              if(!pass){admToast('Nhập mật khẩu quản trị để xác nhận.',false);return;}
              const res=await admBusy(btn,()=>admPost('/api/admin/cards/reissue',{studentId:c.studentId,adminPassword:pass}));
              await admAfter(res,'Đã cấp lại thẻ cho '+c.studentId+'.');
            }
            function admShowRevoke(){
              admSetAction(`<h4>Thu hồi thẻ</h4><div class='panel-sub'>Thẻ bị thu hồi không dùng được để đăng nhập, thanh toán hay điểm danh. Thao tác không hoàn tác được nên cần xác nhận bằng mật khẩu quản trị.</div>
              <div class='adm-grid' style='margin-top:12px;'><label class='field'>Lý do<select id='admRevokeReason' class='ctl'>${ADM_REASONS.map(r=>`<option>${escHtml(r)}</option>`).join('')}</select></label><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admActPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
              <div class='adm-act-row'><button class='btn-danger' onclick='admDoRevoke(this)'>Xác nhận thu hồi</button></div><div id='admActionMsg'></div>`);
            }
            async function admDoRevoke(btn){
              const c=admDetail.card;const reason=admVal('admRevokeReason');const pass=document.getElementById('admActPass').value;
              if(!pass){admToast('Nhập mật khẩu quản trị để xác nhận.',false);return;}
              if(!confirm('Thu hồi thẻ '+c.studentId+' với lý do "'+reason+'"?'))return;
              const res=await admBusy(btn,()=>admPost('/api/cards/revoke',{studentId:c.studentId,reason:reason,adminPassword:pass}));
              await admAfter(res,'Đã thu hồi thẻ '+c.studentId+'.');
            }

            /* ---------- Xác thực QR ---------- */
            /* ---------- QR thanh toán của đơn vị thu ---------- */
            function admOpenMerchantQr(){switchTab('wallet');}
            let walMerchants=null;
            async function walLoadMerchants(){
              if(walMerchants)return walMerchants;
              const res=await admJson('/api/wallet/merchant-qr');
              const list=admList(res.data,'merchants');
              if(res.ok&&list.length)walMerchants=list;
              return walMerchants;
            }
            async function admLoadMerchantForm(){
              const form=document.getElementById('admPayForm');if(!form||form.dataset.loaded==='1')return;
              form.innerHTML=admNote('Đang tải danh mục đơn vị thu...','ok');
              const list=await walLoadMerchants();
              if(!list){form.innerHTML=admNote('Không tải được danh mục đơn vị thu.','bad');return;}
              form.dataset.loaded='1';
              form.innerHTML=`<div class='adm-grid' style='margin-top:10px;'><label class='field'>Mã sinh viên (để trống: đơn cho bất kỳ ai)<input id='admPaySid' class='ctl' maxlength='20' autocomplete='off'/></label><label class='field'>Đơn vị thu<select id='admPayCode' class='ctl'>${list.map(m=>`<option value='${escHtml(m.code)}'>${escHtml(m.name)}</option>`).join('')}</select></label>
              <label class='field'>Số tiền (đ)<input id='admPayAmount' class='ctl' type='number' min='1000' max='10000000' step='1000'/></label>
              <label class='field full'>Nội dung<input id='admPayNote' class='ctl' maxlength='120'/></label></div>
              <div class='adm-act-row'><button id='admPayCreate' class='btn-primary' onclick='admDoMerchantQr(this)'>Tạo đơn thanh toán</button></div>`;
            }

            /* ---------- Ví & thanh toán: một đơn, sinh viên tự chọn trả bằng QR hay bằng thẻ ở máy POS ---------- */
            let walPos=null;let admPayReq=null;
            async function walInit(){admLoadMerchantForm();}
            function walPosValidAmount(n){return Number.isInteger(n)&&n>=1000&&n<=10000000&&n%1000===0;}
            function walPosLine(t,ok){const b=document.getElementById('walPosLine');if(b)b.innerHTML=t?admNote(t,ok?'ok':'info'):'';}
            /* Đặt đơn lên máy POS: sinh viên kéo thẻ vào Máy POS và nhập PIN Ví ngay trên máy POS (trang Ví thẻ ảo). */
            async function walPosStart(body){
              const p={orderId:0,requestId:body.requestId||'',timer:null};
              walPos=p;
              const res=await admPost('/api/wallet/pos-charge',Object.assign({action:'START'},body));
              const o=(res.data||{}).order;
              if(p!==walPos)return;
              if(!admSucceeded(res)||!o){walPos=null;walPosLine(admMsg(res,'Không đặt được đơn lên máy POS.'),false);return;}
              p.orderId=o.id;
              walPosPoll(p);
            }
            async function walPosPoll(p){
              if(p!==walPos)return;
              const res=await admJson('/api/wallet/pos-charge');
              if(p!==walPos)return;
              const d=res.data||{};const o=d.order;
              if(res.ok&&o&&o.id===p.orderId){
                if(o.status==='PAID'){
                  const r=o.result||{};walPos=null;
                  admPayDone('Đã thu bằng thẻ '+admMoney(r.amount)+' của '+escHtml(r.studentId)+': '+admMoney(r.balanceBefore)+' → '+admMoney(r.balanceAfter)+(r.txRef?' · Mã GD '+escHtml(r.txRef):''));
                  return;
                }
                if(o.status!=='PENDING'){walPos=null;walPosLine('Máy POS: '+(o.message||'không còn chờ thẻ.'),false);return;}
                walPosLine(d.cardOnPos
                  ?'Máy POS: thẻ '+escHtml(d.studentId)+(d.fullName?' · '+escHtml(d.fullName):'')+' đang ở máy POS, chờ sinh viên nhập PIN Ví trên máy POS...'
                  :'Máy POS: đang chờ thẻ. Muốn trả bằng thẻ thì đặt thẻ lên máy POS (Ví thẻ ảo: kéo thẻ vào ô Máy POS) và nhập PIN Ví trên máy POS.',true);
              }else if(res.ok){walPos=null;walPosLine('Máy POS không còn giữ đơn này.',false);return;}
              p.timer=setTimeout(()=>walPosPoll(p),800);
            }
            function walPosStop(){
              const p=walPos;walPos=null;
              if(p&&p.timer)clearTimeout(p.timer);
              if(p)admPost('/api/wallet/pos-charge',{action:'CANCEL'}).catch(()=>{});
            }
            /* Đơn đã trả (bằng QR hoặc bằng thẻ): dừng mọi bên đang chờ */
            function admPayDone(html){
              const box=document.getElementById('admPayReqStatus');if(box)box.innerHTML=admNote(html,'ok');
              walPosStop();walPosLine('',true);
              const p=admPayReq;admPayReq=null;if(p&&p.timer)clearTimeout(p.timer);
              const q=document.getElementById('admPayQr');if(q)q.style.display='none';
              const c=document.getElementById('admPayCancel');if(c)c.style.display='none';
              const a=document.getElementById('admPayAmount');if(a)a.value='';
            }
            function admPayCancel(){
              walPosStop();
              const p=admPayReq;admPayReq=null;if(p&&p.timer)clearTimeout(p.timer);
              document.getElementById('admPayResult').innerHTML=admNote('Đã huỷ chờ thanh toán trên trang này.','bad');
            }
            async function admDoMerchantQr(btn){
              const out=document.getElementById('admPayResult');const amountText=admVal('admPayAmount');const sid=(admVal('admPaySid')||'').trim();
              const code=admVal('admPayCode');const note=admVal('admPayNote')||'';
              if(admPayReq&&admPayReq.timer)clearTimeout(admPayReq.timer);admPayReq=null;
              walPosStop();
              const n=Number(amountText);
              if(sid&&!walPosValidAmount(n)){out.innerHTML=admNote('Đơn cho một sinh viên cần số tiền từ 1.000 đến 10.000.000 đ, bội số của 1.000.','bad');return;}
              if(amountText&&!walPosValidAmount(n)){out.innerHTML=admNote('Số tiền phải từ 1.000 đến 10.000.000 đ và là bội số của 1.000.','bad');return;}
              const shell=(head,svg,payload,withPos)=>`<div id='admPayReqStatus'>${admNote(head,'ok')}</div><div id='walPosLine'></div>`
                +(withPos?`<div class='adm-act-row'><button id='admPayCancel' class='btn-soft' onclick='admPayCancel()'>Huỷ chờ thanh toán</button></div>`:'')
                +`<div id='admPayQr'><div style='display:flex;justify-content:center;margin-top:12px;'>${svg}</div><div class='panel-sub' style='word-break:break-all;text-align:center;'>${escHtml(payload)}</div></div>`;
              if(sid){
                const res=await admBusy(btn,()=>admPost('/api/wallet/payment-requests',{studentId:sid,merchantCode:code,amount:n,note}));
                const d=res.data||{};
                if(!admSucceeded(res)||!d.request){out.innerHTML=admNote(admMsg(res,'Không tạo được đơn thanh toán.'),'bad');return;}
                const r=d.request;const exp=new Date(r.expiresAt*1000).toLocaleTimeString('vi-VN',{hour:'2-digit',minute:'2-digit'});
                out.innerHTML=shell('Đã tạo đơn '+escHtml(r.requestId)+' ('+admMoney(r.amount)+') cho '+escHtml(r.studentId)+', hết hạn lúc '+exp+'. Sinh viên tự chọn: quét QR / mở đơn trên ứng dụng và nhập PIN Ví, hoặc đặt thẻ lên máy POS và nhập PIN Ví trên máy POS.',d.svg,d.payload,true);
                const p={id:r.requestId,req:r,timer:null};admPayReq=p;admPollPayReq(p);
                walPosStart({requestId:r.requestId,merchantCode:r.merchantCode,amount:r.amount,note:r.note||''});
                return;
              }
              const q='code='+encodeURIComponent(code)+'&amount='+encodeURIComponent(amountText||'')+'&note='+encodeURIComponent(note);
              const res=await admBusy(btn,()=>admJson('/api/wallet/merchant-qr?'+q));
              const d=res.data||{};
              if(!res.ok||!d.svg){out.innerHTML=admNote(admMsg(res,'Không tạo được mã QR.'),'bad');return;}
              if(!amountText){out.innerHTML=shell('Mã QR dùng chung: sinh viên quét và tự nhập số tiền. Muốn thu bằng thẻ ở máy POS thì nhập số tiền.',d.svg,d.payload,false);return;}
              out.innerHTML=shell('Đơn '+admMoney(n)+' cho bất kỳ sinh viên nào: quét QR này và nhập PIN Ví, hoặc đặt thẻ lên máy POS và nhập PIN Ví trên máy POS.',d.svg,d.payload,true);
              walPosStart({requestId:'',merchantCode:code,amount:n,note});
            }
            async function admPollPayReq(p){
              if(p!==admPayReq)return;
              const res=await admJson('/api/wallet/payment-requests?id='+encodeURIComponent(p.id));
              if(p!==admPayReq)return;
              const r=(res.data||{}).request;
              if(r&&r.status==='PAID'){admPayDone('Đơn '+escHtml(r.requestId)+': '+escHtml(r.studentId)+' đã thanh toán '+admMoney(r.amount)+(r.txRef?' · Mã GD '+escHtml(r.txRef):''));return;}
              if(r&&r.status==='EXPIRED'){walPosStop();walPosLine('',true);admPayReq=null;const box=document.getElementById('admPayReqStatus');if(box)box.innerHTML=admNote('Đơn '+escHtml(r.requestId)+' đã hết hạn mà chưa được thanh toán.','bad');return;}
              p.timer=setTimeout(()=>admPollPayReq(p),2000);
            }

            /* ---------- Phát hành thẻ ---------- */
            function admInitials(name){const w=String(name||'').trim().split(' ').filter(Boolean);if(!w.length)return '?';return ((w.length>1?w[0][0]:'')+w[w.length-1][0]).toUpperCase();}
            function admPlaceholderCanvas(name){
              const cv=document.createElement('canvas');cv.width=160;cv.height=160;const g=cv.getContext('2d');
              g.fillStyle='#1d4ed8';g.fillRect(0,0,160,160);g.fillStyle='#fff';g.font='600 60px system-ui,sans-serif';g.textAlign='center';g.textBaseline='middle';g.fillText(admInitials(name),80,84);
              return cv;
            }
            function admLoadImage(file){return new Promise((ok,bad)=>{const u=URL.createObjectURL(file);const i=new Image();i.onload=()=>{URL.revokeObjectURL(u);ok(i);};i.onerror=()=>{URL.revokeObjectURL(u);bad(new Error('image'));};i.src=u;});}
            function admB64Bytes(b64){const pad=b64.endsWith('==')?2:(b64.endsWith('=')?1:0);return Math.floor(b64.length*3/4)-pad;}
            async function admEncodeAvatar(src){
              const sw=src.naturalWidth||src.width,sh=src.naturalHeight||src.height;const side=Math.min(sw,sh);
              for(const size of [192,160,128,96,72,56]){
                const cv=document.createElement('canvas');cv.width=size;cv.height=size;const g=cv.getContext('2d');
                g.fillStyle='#fff';g.fillRect(0,0,size,size);g.drawImage(src,(sw-side)/2,(sh-side)/2,side,side,0,0,size,size);
                for(const q of [0.85,0.7,0.55,0.4,0.3]){
                  let url=cv.toDataURL('image/webp',q);if(!url.startsWith('data:image/webp'))url=cv.toDataURL('image/jpeg',q);
                  const b64=url.split(',')[1]||'';
                  if(b64&&admB64Bytes(b64)<=8192)return {b64:b64,dataUrl:url};
                }
              }
              throw new Error('Ảnh quá lớn');
            }
            async function admIssuePlaceholder(){
              if(admIssueHasPhoto)return;
              const r=await admEncodeAvatar(admPlaceholderCanvas(admVal('admIssueName')));
              admIssueAvatarB64=r.b64;const img=document.getElementById('admIssueAvatar');if(img)img.src=r.dataUrl;
            }
            async function admPickIssueAvatar(input){
              const f=input.files&&input.files[0];const hint=document.getElementById('admIssueAvatarHint');
              if(!f){admIssueHasPhoto=false;admIssuePlaceholder();return;}
              try{const r=await admEncodeAvatar(await admLoadImage(f));admIssueHasPhoto=true;admIssueAvatarB64=r.b64;document.getElementById('admIssueAvatar').src=r.dataUrl;hint.textContent='Ảnh đã nén: '+admB64Bytes(r.b64).toLocaleString('vi-VN')+' byte.';}
              catch(e){admIssueHasPhoto=false;input.value='';hint.textContent='Không đọc được ảnh, đang dùng ảnh chữ cái tên.';admIssuePlaceholder();}
            }
            function admResetIssue(){
              ['admIssueSid','admIssueName','admIssueDob','admIssueClass','admIssueEmail'].forEach(id=>{document.getElementById(id).value='';});
              document.getElementById('admIssueBalance').value='0';document.getElementById('admIssueFile').value='';
              document.getElementById('admIssueResult').innerHTML='';admIssueHasPhoto=false;admIssuePlaceholder();
            }
            function admInitIssueForm(){const dobEl=document.getElementById('admIssueDob');if(dobEl){const b=admDobBounds();dobEl.min=b.min;dobEl.max=b.max;}const sel=document.getElementById('admIssueDept');if(sel&&!sel.options.length)sel.innerHTML=admDeptOptions('');if(!admIssueAvatarB64)admIssuePlaceholder();}
            async function admDoIssue(btn){
              const out=document.getElementById('admIssueResult');const bad=t=>{out.innerHTML=admNote(t,'bad');};
              const sid=admVal('admIssueSid');const name=admVal('admIssueName');const dobIso=admVal('admIssueDob');const cls=admVal('admIssueClass');const bal=Number(admVal('admIssueBalance')||'0');
              if(!/^[A-Za-z0-9_-]{4,20}$/.test(sid))return bad('Mã sinh viên dài 4-20 ký tự (chữ, số, _ hoặc -).');
              if(name.length<2)return bad('Vui lòng nhập họ tên.');
              const dobErr=admDobError(dobIso);if(dobErr)return bad(dobErr);const dob=admIsoToDob(dobIso);
              if(!cls)return bad('Vui lòng nhập lớp.');
              if(!(Number.isInteger(bal)&&bal>=0&&bal<=ADM_MAX_BALANCE&&bal%1000===0))return bad('Số dư ban đầu từ 0 đến 50.000.000 đ và là bội số của 1.000.');
              if(!admIssueAvatarB64)await admIssuePlaceholder();
              out.innerHTML=admNote('Đang tạo thẻ ảo mới...','info');
              const res=await admBusy(btn,()=>admPost('/api/admin/cards/issue',{studentId:sid,fullName:name,dob:dob,className:cls,department:admVal('admIssueDept'),initialBalance:bal,email:admVal('admIssueEmail'),avatarBase64:admIssueAvatarB64,target:'VIRTUAL'}));
              if(!admSucceeded(res))return bad(admMsg(res,'Phát hành thẻ thất bại.'));
              out.innerHTML=admNote(admMsg(res,'Đã phát hành thẻ '+sid+'. PIN mặc định 123456, sinh viên phải đổi PIN ở lần đăng nhập đầu.'),'ok');
              admToast('Đã phát hành thẻ '+sid+'.',true);admLoadCards();
            }

            /* ---------- Nhật ký ---------- */
            async function admLoadAudit(){
              const body=document.getElementById('admAuditBody');if(!body)return;
              const sid=admVal('admAuditSid');const limit=admVal('admAuditLimit')||'50';
              const res=await admJson('/api/audit-logs?limit='+encodeURIComponent(limit)+(sid?'&studentId='+encodeURIComponent(sid):''));
              if(!res.ok){body.innerHTML=`<tr><td colspan='5' class='adm-empty'>${escHtml(admMsg(res))}</td></tr>`;return;}
              const logs=admList(res.data,'logs');
              if(!logs.length){body.innerHTML=`<tr><td colspan='5' class='adm-empty'>Chưa có hoạt động nào.</td></tr>`;return;}
              body.innerHTML=logs.map(l=>`<tr><td class='nw'>${admTime(l.timestampSeconds)}</td><td>${escHtml(l.actor)}<div class='cell-sub'>${escHtml(admActorRole(l.actorRole))}</div></td><td class='nw'>${l.studentId?`<span class='code-pill'>${escHtml(l.studentId)}</span>`:'--'}</td><td>${escHtml(admActionLabel(l.actionType))}</td><td>${escHtml(l.description)}</td></tr>`).join('');
            }

            /* ---------- Đổi mật khẩu của chính mình ---------- */
            let admMustChangePassword=false;
            function admOpenChangePassword(forced){
              admMustChangePassword=!!forced;
              admOpenModal('Đổi mật khẩu',(forced?admNote('Tài khoản đang dùng mật khẩu mặc định. Hãy đổi mật khẩu trước khi dùng console.','bad'):'')+`<div class='adm-grid'><label class='field full'>Mật khẩu hiện tại<input id='admPwOld' class='ctl' type='password' autocomplete='current-password'/></label>
              <label class='field'>Mật khẩu mới (tối thiểu 6 ký tự)<input id='admPwNew' class='ctl' type='password' autocomplete='new-password'/></label>
              <label class='field'>Nhập lại mật khẩu mới<input id='admPwNew2' class='ctl' type='password' autocomplete='new-password'/></label></div>
              <div class='adm-act-row'><button class='btn-primary' onclick='admDoChangePassword(this)'>Đổi mật khẩu</button></div><div id='admPwResult'></div>`);
            }
            async function admDoChangePassword(btn){
              const out=document.getElementById('admPwResult');
              const oldPw=document.getElementById('admPwOld').value;const pw=document.getElementById('admPwNew').value;const pw2=document.getElementById('admPwNew2').value;
              if(pw.length<6){out.innerHTML=admNote('Mật khẩu mới phải có ít nhất 6 ký tự.','bad');return;}
              if(pw!==pw2){out.innerHTML=admNote('Hai lần nhập mật khẩu mới không khớp.','bad');return;}
              const res=await admBusy(btn,()=>admPost('/api/admin/change-password',{oldPassword:oldPw,newPassword:pw}));
              out.innerHTML=admNote(admMsg(res,'Đổi mật khẩu thành công.'),admSucceeded(res)?'ok':'bad');
              if(admSucceeded(res)&&admMustChangePassword){admMustChangePassword=false;loadInitialStaffData();}
            }
            """;
    }

    private static boolean handleCorsAndPreflight(HttpExchange exchange) throws IOException {
        // No Access-Control-Allow-* headers: the web console is served from this same origin and the app is not a
        // browser, so a page on another site gets no permission to read the API with a staff or student token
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

    /** Token for a student whose card just proved itself with the RSA challenge. */
    static String newStudentSession(String studentId) {
        byte[] raw = new byte[32];
        SECURE_RANDOM.nextBytes(raw);
        String token = bytesToHex(raw);
        studentSessions.put(token, Map.entry(studentId.trim().toUpperCase(Locale.ROOT),
                System.currentTimeMillis() + STUDENT_SESSION_TTL_MS));
        return token;
    }

    /**
     * Who may read student data: "" for an admin (everything), the student id for a student token, or null after
     * a 401 / 403 was sent. A student may only ask for their own records.
     */
    static final long BOOK_RECEIPT_MAX_AGE_SEC = 300L;

    /** Why a library receipt with this timestamp is refused, or null when it is fresh and newer than the stored one. */
    static String bookReceiptRejection(long receiptTs, long nowSec, long lastStoredTs) {
        if (receiptTs <= 0 || Math.abs(nowSec - receiptTs) > BOOK_RECEIPT_MAX_AGE_SEC) return "STALE_RECEIPT";
        if (receiptTs <= lastStoredTs) return "REPLAYED_RECEIPT";
        return null;
    }

    /** The script file name inside dir, or null when the name leads outside it. */
    static File scriptFileIn(File dir, String fileName) {
        try {
            File base = dir.getCanonicalFile();
            File f = new File(base, fileName).getCanonicalFile();
            return f.toPath().startsWith(base.toPath()) && !f.equals(base) ? f : null;
        } catch (IOException e) {
            return null;
        }
    }

    static String requireViewer(HttpExchange exchange, String requestedStudentId) throws IOException {
        if (hasValidAdminSession(exchange)) return "";
        long now = System.currentTimeMillis();
        studentSessions.entrySet().removeIf(e -> now > e.getValue().getValue());
        String token = extractBearerToken(exchange);
        Map.Entry<String, Long> session = token == null ? null : studentSessions.get(token);
        if (session == null) {
            sendJson(exchange, 401, "{\"status\":\"error\",\"errorCode\":\"UNAUTHORIZED\",\"message\":\"Cần đăng nhập bằng thẻ sinh viên.\"}");
            return null;
        }
        String requested = requestedStudentId == null ? "" : requestedStudentId.trim();
        if (!requested.isEmpty() && !requested.equalsIgnoreCase(session.getKey())) {
            sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"FORBIDDEN\",\"message\":\"Chỉ xem được dữ liệu của chính mình.\"}");
            return null;
        }
        return session.getKey();
    }

    /** Profile line for a caller without a session: id, name and department, enough for the login screen. */
    static String publicReaderStudentInfo(String info) {
        if (info == null || info.isEmpty()) return "";
        String[] f = info.split("\\|", -1);
        if (f.length < 5) return f[0];
        return String.join("|", f[0], f[1], "", "", f[4]);
    }

    /**
     * Phone APDUs that only the issuer may send: PUK unblock, personalisation and the wallet's payment approval
     * (INS 0x44). The server sends them itself after its own checks, so a phone cannot set a PUK or get a payment
     * signed outside a charge the server started with its own one-time nonce.
     */
    /**
     * Commands a phone may send before it has a student session: SELECT, reading the campus public key (INS 0x13
     * P1=01/02) and signing a 16-byte login challenge (INS 0x14). Nothing else reads or changes the card.
     */
    static boolean isPreLoginApdu(byte[] cmd) {
        if (cmd == null || cmd.length < 4) return false;
        int cla = cmd[0] & 0xFF;
        int ins = cmd[1] & 0xFF;
        if (cla == 0x00 && ins == 0xA4) return true;
        if (cla != 0x80) return false;
        if (ins == 0x13) return cmd[2] == 0x01 || cmd[2] == 0x02;
        if (ins == 0x14) return cmd.length >= 21 && (cmd[4] & 0xFF) == 16 && cmd.length <= 22;
        return false;
    }

    static boolean isIssuerOnlyApdu(byte[] cmd) {
        if (cmd == null || cmd.length < 2 || (cmd[0] & 0xFF) != 0x80) return false;
        int ins = cmd[1] & 0xFF;
        if (ins == 0x12 || ins == 0x16 || ins == 0x20 || ins == 0x22 || ins == 0x44) {
            return true;
        }
        return ins == 0x13 && cmd.length >= 3 && (cmd[2] & 0xFF) == 0x00;
    }

    private static boolean hasValidAdminSession(HttpExchange exchange) {
        long now = System.currentTimeMillis();
        activeAdminSessions.entrySet().removeIf(e -> now > e.getValue().expiresAtMs);
        String token = extractBearerToken(exchange);
        if (token == null || token.isEmpty()) return false;
        AdminSession session = activeAdminSessions.get(token);
        return session != null && now <= session.expiresAtMs && !session.mustChangePassword;
    }

    static final int ADMIN_LOGIN_MAX_FAILURES = 5;
    static final long ADMIN_LOGIN_LOCK_MS = 5 * 60_000L;
    /** username|remote address -> {failures in a row, locked until (ms)}. */
    private static final Map<String, long[]> adminLoginFailures = new java.util.concurrent.ConcurrentHashMap<>();

    static String adminLoginThrottleKey(HttpExchange exchange, String username) {
        String ip = "";
        try {
            ip = exchange.getRemoteAddress().getAddress().getHostAddress();
        } catch (Exception ignored) {
        }
        return (username == null ? "" : username.trim().toLowerCase(Locale.ROOT)) + "|" + ip;
    }

    /** How long this key must still wait before its next admin login, 0 when it may try now. */
    static long adminLoginRetryAfterMs(String key, long nowMs) {
        long[] f = adminLoginFailures.get(key);
        return (f == null || f[1] <= nowMs) ? 0 : f[1] - nowMs;
    }

    /** After ADMIN_LOGIN_MAX_FAILURES wrong passwords in a row the key waits ADMIN_LOGIN_LOCK_MS. */
    static void recordAdminLoginFailure(String key, long nowMs) {
        adminLoginFailures.compute(key, (k, f) -> {
            long[] next = (f == null || (f[1] != 0 && f[1] <= nowMs)) ? new long[2] : f;
            next[0]++;
            if (next[0] >= ADMIN_LOGIN_MAX_FAILURES) {
                next[0] = 0;
                next[1] = nowMs + ADMIN_LOGIN_LOCK_MS;
            }
            return next;
        });
    }

    static void clearAdminLoginFailures(String key) {
        adminLoginFailures.remove(key);
    }

    /** Card office endpoints are for the ADMIN account; the developer account only opens the technical tools. */
    private static AdminSession requireAdmin(HttpExchange exchange) throws IOException {
        return requireStaff(exchange, DatabaseManager.ADMIN_ROLE);
    }

    /** A logged-in staff session whose role is one of the given roles; students never log in here. */
    private static AdminSession requireStaff(HttpExchange exchange, String... roles) throws IOException {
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
        if (!Arrays.asList(roles).contains(session.role)) {
            sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"FORBIDDEN\",\"message\":\"Tài khoản (" + escapeJson(session.role) + ") không có quyền thực hiện thao tác này.\"}");
            return null;
        }
        String path = exchange.getRequestURI() != null ? exchange.getRequestURI().getPath() : "";
        if (session.mustChangePassword && !"/api/admin/change-password".equals(path) && !"/api/auth/me".equals(path)) {
            sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"PASSWORD_CHANGE_REQUIRED\",\"message\":\"Cần đổi mật khẩu mặc định trước khi dùng console.\"}");
            return null;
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
                label, traceCommandHex(cmd).replace(" ", ""), dataHex.isEmpty() ? "<empty>" : dataHex, sw);
    }

    /**
     * The command as the APDU Monitor may show it: the data of VERIFY PIN (0x10), CHANGE PIN (0x11), PUK (0x12) and
     * SET PUK (0x16 P1=00) becomes "**" per byte, so neither PIN nor PUK is kept in the trace or sent to a browser.
     */
    static boolean carriesSecret(byte[] cmd) {
        if (cmd == null || cmd.length <= 5 || (cmd[0] & 0xFF) != 0x80) return false;
        int ins = cmd[1] & 0xFF;
        return ins == 0x10 || ins == 0x11 || ins == 0x12 || (ins == 0x16 && cmd[2] == 0x00);
    }

    /** Spaced hex of a command for the trace, with secret data shown as "**". */
    static String traceCommandHex(byte[] cmd) {
        if (!carriesSecret(cmd)) return bytesToHexSpaced(cmd);
        String head = bytesToHexSpaced(Arrays.copyOf(cmd, 5));
        StringBuilder sb = new StringBuilder(head);
        for (int i = 5; i < cmd.length; i++) sb.append(" **");
        return sb.toString();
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

    static synchronized void recordApduTrace(String source, byte[] cmdBytes, byte[] dataBytes, int sw, long elapsedMs) {
        String[] meta = ApduTranslator.describeApdu(cmdBytes);
        long seq = apduTraceSeq.incrementAndGet();
        String dataHex = bytesToHexSpaced(dataBytes);
        String cmdMeaning = ApduTranslator.explainApduCommand(cmdBytes);
        String respMeaning = ApduTranslator.explainApduResponse(cmdBytes, dataBytes, sw);
        String swMeaning = ApduTranslator.explainSw(sw);
        ApduTraceEntry entry = new ApduTraceEntry(
                seq,
                System.currentTimeMillis(),
                source != null ? source : "BRIDGE",
                readerName(),
                meta[0],
                meta[1],
                traceCommandHex(cmdBytes),
                dataHex,
                dataBytes != null ? dataBytes.length : 0,
                String.format("%04X", sw & 0xFFFF),
                elapsedMs,
                cmdMeaning,
                respMeaning,
                swMeaning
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
                    .append("\"timeMs\":").append(e.timeMs).append(",")
                    .append("\"cmdMeaning\":\"").append(escapeJson(e.cmdMeaning)).append("\",")
                    .append("\"respMeaning\":\"").append(escapeJson(e.respMeaning)).append("\",")
                    .append("\"swMeaning\":\"").append(escapeJson(e.swMeaning)).append("\"")
                    .append("}");
        }
        entries.append("]");
        return "{"
                + "\"reader\":\"" + escapeJson(readerName()) + "\","
                + "\"activeStudentId\":\"" + escapeJson(readerStudentId()) + "\","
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
                    escapeJson(readerName()), escapeJson(readerStudentId()));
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
                    escapeJson(readerName()), escapeJson(readerStudentId()));
        }
        return "{\"ok\":false,\"error\":\"UNKNOWN_ACTION\",\"message\":\"Hành động inspect không hợp lệ.\"}";
    }

    private static byte[] stripSw(byte[] resp) {
        return (resp != null && resp.length >= 2) ? Arrays.copyOf(resp, resp.length - 2) : new byte[0];
    }

    private static String appendChipLogsJson(byte[] logData) {
        if (logData == null || logData.length == 0) return "[]";
        int count = logData[0] & 0xFF;
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (int i = 0; i < count && (1 + i * 7 + 6) < logData.length; i++) {
            int pos = 1 + i * 7;
            int typeCode = logData[pos] & 0xFF;
            int itemCode = ((logData[pos + 1] & 0xFF) << 8) | (logData[pos + 2] & 0xFF);
            long ts = ((long) (logData[pos + 3] & 0xFF) << 24)
                    | ((long) (logData[pos + 4] & 0xFF) << 16)
                    | ((long) (logData[pos + 5] & 0xFF) << 8)
                    | (logData[pos + 6] & 0xFF);
            String typeLabel;
            switch (typeCode) {
                case 1: typeLabel = "Điểm danh"; break;
                case 2: typeLabel = "Mượn sách"; break;
                case 3: typeLabel = "Trả sách"; break;
                case 4: typeLabel = "Phòng Lab"; break;
                default: typeLabel = "Loại #" + typeCode; break;
            }
            if (!first) sb.append(",");
            first = false;
            sb.append("{")
                    .append("\"typeCode\":").append(typeCode).append(",")
                    .append("\"typeLabel\":\"").append(escapeJson(typeLabel)).append("\",")
                    .append("\"itemCodeHex\":\"").append(String.format(Locale.US, "0x%04X", itemCode)).append("\",")
                    .append("\"timestampSec\":").append(ts).append(",")
                    .append("\"timeText\":\"").append(escapeJson(ApduTranslator.formatUnixTimestamp(ts))).append("\"")
                    .append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    /** Wallet log of INS 0x33: count, then entries of [type 1][amount 4][timestamp 4], newest first. */
    static String walletLogsJson(byte[] logData) {
        if (logData == null || logData.length == 0) return "[]";
        int count = logData[0] & 0xFF;
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < count && 1 + i * 9 + 9 <= logData.length; i++) {
            int pos = 1 + i * 9;
            int typeCode = logData[pos] & 0xFF;
            long amount = ByteBuffer.wrap(logData, pos + 1, 4).getInt() & 0xFFFFFFFFL;
            long ts = ByteBuffer.wrap(logData, pos + 5, 4).getInt() & 0xFFFFFFFFL;
            if (i > 0) sb.append(',');
            sb.append("{\"typeCode\":").append(typeCode)
                    .append(",\"typeLabel\":\"").append(typeCode == 7 ? "Ký duyệt thanh toán" : "Loại #" + typeCode)
                    .append("\",\"amount\":").append(amount)
                    .append(",\"itemCodeHex\":\"").append(escapeJson(DatabaseManager.formatVnd((int) Math.min(amount, Integer.MAX_VALUE))))
                    .append("\",\"timestampSec\":").append(ts)
                    .append(",\"timeText\":\"").append(escapeJson(ApduTranslator.formatUnixTimestamp(ts))).append("\"}");
        }
        return sb.append(']').toString();
    }

    private static synchronized String dumpActiveChipJson(String campusPin, String walletPin) {
        if (!isCardOnReader()) {
            return "{"
                    + "\"ok\":false,"
                    + "\"cardPresent\":false,"
                    + "\"physicalReader\":" + cardReader.isAttached() + ","
                    + "\"reader\":\"" + escapeJson(readerName()) + "\","
                    + "\"message\":\"Chưa có thẻ trên đầu đọc.\""
                    + "}";
        }

        // 1. SmartCampusApplet (...06 01)
        byte[] selCampusResp = transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
        int selCampusSw = extractSw(selCampusResp);
        byte[] selCampusData = stripSw(selCampusResp);
        int campusTriesLeft = (selCampusSw == 0x9000 && selCampusData.length >= 1) ? (selCampusData[0] & 0xFF) : -1;
        boolean campusHasProfile = (selCampusSw == 0x9000 && selCampusData.length >= 2) && (selCampusData[1] != 0);

        // The chip hands out its AES ciphertext only inside a PIN session, so it is read after the PIN below
        byte[] aesData = new byte[0];
        int aesSw = 0x6982;

        byte[] cModResp = transmitAndTraceInspect(hexToBytes("8013010000"));
        byte[] cExpResp = transmitAndTraceInspect(hexToBytes("8013020000"));
        byte[] cModData = (extractSw(cModResp) == 0x9000) ? stripSw(cModResp) : new byte[0];
        byte[] cExpData = (extractSw(cExpResp) == 0x9000) ? stripSw(cExpResp) : new byte[0];
        String cExpDec = cExpData.length > 0 ? new BigInteger(1, cExpData).toString() : "";

        boolean campusPinAttempted = campusPin != null && !campusPin.isEmpty();
        boolean campusPinVerified = false;
        String campusPinSwHex = "";
        String campusPinMessage = "Chưa nhập PIN Thẻ SV (chỉ đọc phần công khai)";
        String profileHex = "";
        String profileRaw = "";
        String pSid = "";
        String pName = "";
        String pDob = "";
        String pClass = "";
        String pDept = "";
        int trainingScore = 0;
        int attendanceCount = 0;
        int borrowedCount = 0;
        List<String> borrowedBooks = new ArrayList<>();
        String campusLogsJson = "[]";
        String avatarBase64 = "";
        int avatarBytesLen = 0;
        int avatarChunks = 0;

        if (campusPinAttempted) {
            byte[] pBytes = campusPin.getBytes(StandardCharsets.UTF_8);
            byte[] pCmd = new byte[5 + pBytes.length];
            pCmd[0] = (byte) 0x80;
            pCmd[1] = 0x10;
            pCmd[4] = (byte) pBytes.length;
            System.arraycopy(pBytes, 0, pCmd, 5, pBytes.length);
            byte[] pinResp = transmitAndTraceInspect(pCmd);
            int pinSw = extractSw(pinResp);
            campusPinSwHex = String.format(Locale.US, "%04X", pinSw & 0xFFFF);
            campusPinVerified = (pinSw == 0x9000);
            campusPinMessage = ApduTranslator.explainSw(pinSw);
            if ((pinSw & 0xFFF0) == 0x63C0) campusTriesLeft = pinSw & 0x0F;
            else if (pinSw == 0x6983) campusTriesLeft = 0;
            else if (campusPinVerified) campusTriesLeft = 3;

            if (campusPinVerified) {
                byte[] aesResp = transmitAndTraceInspect(hexToBytes("8021010000"));
                aesSw = extractSw(aesResp);
                if (aesSw == 0x9000) aesData = stripSw(aesResp);

                byte[] profResp = transmitAndTraceInspect(hexToBytes("8021000000"));
                if (extractSw(profResp) == 0x9000) {
                    profileHex = bytesToHex(stripSw(profResp));
                    profileRaw = new String(stripSw(profResp), StandardCharsets.UTF_8).replace("\0", "").trim();
                    String[] parts = profileRaw.split("\\|", -1);
                    if (parts.length > 0) pSid = parts[0];
                    if (parts.length > 1) pName = parts[1];
                    if (parts.length > 2) pDob = parts[2];
                    if (parts.length > 3) pClass = parts[3];
                    if (parts.length > 4) pDept = parts[4];
                }

                byte[] statResp = transmitAndTraceInspect(hexToBytes("8030000000"));
                if (extractSw(statResp) == 0x9000) {
                    byte[] statData = stripSw(statResp);
                    if (statData.length >= 6) {
                        trainingScore = ((statData[0] & 0xFF) << 8) | (statData[1] & 0xFF);
                        attendanceCount = ((statData[2] & 0xFF) << 8) | (statData[3] & 0xFF);
                        borrowedCount = statData[5] & 0xFF;
                        for (int i = 0; i < borrowedCount && (6 + i * 2 + 1) < statData.length; i++) {
                            int bc = ((statData[6 + i * 2] & 0xFF) << 8) | (statData[6 + i * 2 + 1] & 0xFF);
                            borrowedBooks.add(String.format(Locale.US, "0x%04X", bc));
                        }
                    }
                }

                byte[] logResp = transmitAndTraceInspect(hexToBytes("8033000000"));
                if (extractSw(logResp) == 0x9000) {
                    campusLogsJson = appendChipLogsJson(stripSw(logResp));
                }

                ByteArrayOutputStream avatarOut = new ByteArrayOutputStream();
                for (int offset = 0, guard = 0; offset < 8192 && guard < 35; guard++) {
                    byte[] avCmd = new byte[]{
                            (byte) 0x80, 0x23,
                            (byte) ((offset >> 8) & 0xFF),
                            (byte) (offset & 0xFF),
                            (byte) 0xF0
                    };
                    byte[] avResp = transmitAndTraceInspect(avCmd);
                    if (extractSw(avResp) != 0x9000) break;
                    byte[] chunk = stripSw(avResp);
                    if (chunk.length == 0) break;
                    avatarOut.write(chunk, 0, chunk.length);
                    avatarChunks++;
                    offset += chunk.length;
                    if (chunk.length < 240) break;
                }
                if (avatarOut.size() > 0) {
                    byte[] avBytes = avatarOut.toByteArray();
                    avatarBytesLen = avBytes.length;
                    avatarBase64 = Base64.getEncoder().encodeToString(avBytes);
                }
            }
        }

        // 2. BankWalletApplet (...07 01)
        byte[] selWalletResp = transmitAndTraceInspect(hexToBytes("00A404000AA00000006203010C070100"));
        int selWalletSw = extractSw(selWalletResp);
        byte[] selWalletData = stripSw(selWalletResp);
        int walletTriesLeft = (selWalletSw == 0x9000 && selWalletData.length >= 1) ? (selWalletData[0] & 0xFF) : -1;
        boolean walletReady = (selWalletSw == 0x9000 && selWalletData.length >= 2) && (selWalletData[1] != 0);

        byte[] wModResp = transmitAndTraceInspect(hexToBytes("8013010000"));
        byte[] wExpResp = transmitAndTraceInspect(hexToBytes("8013020000"));
        byte[] wModData = (extractSw(wModResp) == 0x9000) ? stripSw(wModResp) : new byte[0];
        byte[] wExpData = (extractSw(wExpResp) == 0x9000) ? stripSw(wExpResp) : new byte[0];
        String wExpDec = wExpData.length > 0 ? new BigInteger(1, wExpData).toString() : "";

        boolean walletPinAttempted = walletPin != null && !walletPin.isEmpty();
        boolean walletPinVerified = false;
        String walletPinSwHex = "";
        String walletPinMessage = "Chưa nhập PIN Ví (chỉ đọc phần công khai)";
        long walletBalance = 0L;
        String walletLogsJson = "[]";

        if (walletPinAttempted) {
            byte[] wpBytes = walletPin.getBytes(StandardCharsets.UTF_8);
            byte[] wpCmd = new byte[5 + wpBytes.length];
            wpCmd[0] = (byte) 0x80;
            wpCmd[1] = 0x10;
            wpCmd[4] = (byte) wpBytes.length;
            System.arraycopy(wpBytes, 0, wpCmd, 5, wpBytes.length);
            byte[] wPinResp = transmitAndTraceInspect(wpCmd);
            int wPinSw = extractSw(wPinResp);
            walletPinSwHex = String.format(Locale.US, "%04X", wPinSw & 0xFFFF);
            walletPinVerified = (wPinSw == 0x9000);
            walletPinMessage = ApduTranslator.explainSw(wPinSw);
            if ((wPinSw & 0xFFF0) == 0x63C0) walletTriesLeft = wPinSw & 0x0F;
            else if (wPinSw == 0x6983) walletTriesLeft = 0;
            else if (walletPinVerified) walletTriesLeft = 3;

            if (walletPinVerified) {
                // The chip keeps no balance: the account the server holds is shown next to the chip's payment log
                String owner = readerStudentId();
                walletBalance = owner.isEmpty() ? 0L : DatabaseManager.getCardWalletBalance(owner);
                byte[] wLogResp = transmitAndTraceInspect(hexToBytes("8033000000"));
                if (extractSw(wLogResp) == 0x9000) {
                    walletLogsJson = walletLogsJson(stripSw(wLogResp));
                }
            }
        }

        // Reselect SmartCampusApplet so applet PIN validation resets cleanly on deselect
        transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));

        StringBuilder booksArr = new StringBuilder("[");
        for (int i = 0; i < borrowedBooks.size(); i++) {
            if (i > 0) booksArr.append(",");
            booksArr.append("\"").append(escapeJson(borrowedBooks.get(i))).append("\"");
        }
        booksArr.append("]");

        String virtualEepromJson = "null";
        String sid = readerStudentId();
        if (isVirtualCardOnReader() && !sid.isEmpty()) {
            File ef = VirtualSmartCardEmulator.eepromFileFor(sid.trim().toUpperCase(Locale.ROOT));
            if (ef.isFile()) {
                try {
                    String content = new String(Files.readAllBytes(ef.toPath()), StandardCharsets.UTF_8);
                    Properties props = new Properties();
                    props.load(new StringReader(content));
                    java.util.TreeSet<String> keys = new java.util.TreeSet<>(props.stringPropertyNames());
                    StringBuilder entries = new StringBuilder("[");
                    boolean firstEntry = true;
                    for (String k : keys) {
                        String val = props.getProperty(k, "");
                        if ("campus.rsaPriv".equals(k) || "wallet.rsaPriv".equals(k)) {
                            val = "[Khóa bí mật RSA-1024 — ẩn bảo mật]";
                        } else if ("campus.aesKey".equals(k)) {
                            val = "[Khóa bí mật AES-128 — ẩn bảo mật]";
                        } else if (k.endsWith(".pukRecord") || k.endsWith(".pinHash") || k.endsWith(".pinSalt")) {
                            // PIN and PUK are short numbers: their salt and hash are enough to find them offline.
                            val = "[Bản băm PIN/PUK — ẩn bảo mật]";
                        }
                        if (!firstEntry) entries.append(",");
                        firstEntry = false;
                        entries.append("{\"key\":\"").append(escapeJson(k))
                                .append("\",\"value\":\"").append(escapeJson(val)).append("\"}");
                    }
                    entries.append("]");
                    virtualEepromJson = "{"
                            + "\"fileName\":\"" + escapeJson(ef.getName()) + "\","
                            + "\"fileSizeBytes\":" + ef.length() + ","
                            + "\"entries\":" + entries
                            + "}";
                } catch (Exception ignored) {
                }
            }
        }

        String campusJson = "{"
                + "\"aid\":\"" + VirtualSmartCardEmulator.CAMPUS_AID_HEX + "\","
                + "\"triesLeft\":" + campusTriesLeft + ","
                + "\"hasProfile\":" + campusHasProfile + ","
                + "\"aesSw\":\"" + String.format(Locale.US, "%04X", aesSw & 0xFFFF) + "\","
                + "\"aesCipherHex\":\"" + bytesToHex(aesData) + "\","
                + "\"aesCipherLen\":" + aesData.length + ","
                + "\"modulusHex\":\"" + bytesToHex(cModData) + "\","
                + "\"modulusLen\":" + cModData.length + ","
                + "\"exponentHex\":\"" + bytesToHex(cExpData) + "\","
                + "\"exponentDec\":\"" + escapeJson(cExpDec) + "\","
                + "\"pinAttempted\":" + campusPinAttempted + ","
                + "\"pinVerified\":" + campusPinVerified + ","
                + "\"pinSw\":\"" + escapeJson(campusPinSwHex) + "\","
                + "\"pinMessage\":\"" + escapeJson(campusPinMessage) + "\","
                + "\"profileHex\":\"" + profileHex + "\","
                + "\"profileRaw\":\"" + escapeJson(profileRaw) + "\","
                + "\"studentId\":\"" + escapeJson(pSid) + "\","
                + "\"fullName\":\"" + escapeJson(pName) + "\","
                + "\"dob\":\"" + escapeJson(pDob) + "\","
                + "\"className\":\"" + escapeJson(pClass) + "\","
                + "\"department\":\"" + escapeJson(pDept) + "\","
                + "\"trainingScore\":" + trainingScore + ","
                + "\"attendanceCount\":" + attendanceCount + ","
                + "\"borrowedCount\":" + borrowedCount + ","
                + "\"borrowedBooks\":" + booksArr + ","
                + "\"logs\":" + campusLogsJson + ","
                + "\"avatarBase64\":\"" + escapeJson(avatarBase64) + "\","
                + "\"avatarBytesLen\":" + avatarBytesLen + ","
                + "\"avatarChunks\":" + avatarChunks
                + "}";

        String walletJson = "{"
                + "\"aid\":\"" + VirtualSmartCardEmulator.WALLET_AID_HEX + "\","
                + "\"triesLeft\":" + walletTriesLeft + ","
                + "\"ready\":" + walletReady + ","
                + "\"modulusHex\":\"" + bytesToHex(wModData) + "\","
                + "\"modulusLen\":" + wModData.length + ","
                + "\"exponentHex\":\"" + bytesToHex(wExpData) + "\","
                + "\"exponentDec\":\"" + escapeJson(wExpDec) + "\","
                + "\"pinAttempted\":" + walletPinAttempted + ","
                + "\"pinVerified\":" + walletPinVerified + ","
                + "\"pinSw\":\"" + escapeJson(walletPinSwHex) + "\","
                + "\"pinMessage\":\"" + escapeJson(walletPinMessage) + "\","
                + "\"balance\":" + walletBalance + ","
                + "\"logs\":" + walletLogsJson
                + "}";

        return "{"
                + "\"ok\":true,"
                + "\"cardPresent\":true,"
                + "\"physicalReader\":" + cardReader.isAttached() + ","
                + "\"reader\":\"" + escapeJson(readerName()) + "\","
                + "\"activeStudentId\":\"" + escapeJson(sid) + "\","
                + "\"campus\":" + campusJson + ","
                + "\"wallet\":" + walletJson + ","
                + "\"virtualEeprom\":" + virtualEepromJson
                + "}";
    }

    /** What the card did for one borrow or return at the counter; error is null when it signed. */
    static final class ChipBookTx {
        long ts;
        byte[] payload;
        byte[] sig = new byte[0];
        int chipBorrowedCount;
        String chipCodesJson = "[]";
        String swHex = "9000";
        String error;

        ChipBookTx fail(String swHex, String error) {
            this.swHex = swHex;
            this.error = error;
            return this;
        }
    }

    /**
     * SELECT, VERIFY PIN, the signed borrow (INS 0x31 P1=02) or return (INS 0x32 P1=01) and the chip's book
     * list (INS 0x30), on the card of expectedStudentId; refused if another card is on the reader by then.
     */
    private static ChipBookTx runChipBookTx(boolean isBorrow, int bookCode, String pin, String expectedStudentId,
                                            List<String> apduTrace) {
        long ts = System.currentTimeMillis() / 1000L;
        byte[] payload = new byte[]{
                (byte) ((bookCode >> 8) & 0xFF),
                (byte) (bookCode & 0xFF),
                (byte) ((ts >> 24) & 0xFF),
                (byte) ((ts >> 16) & 0xFF),
                (byte) ((ts >> 8) & 0xFF),
                (byte) (ts & 0xFF)
        };
        ChipBookTx r = new ChipBookTx();
        r.ts = ts;
        r.payload = payload;
        StringBuilder chipCodesJson = new StringBuilder("[");

        synchronized (BridgeServer.class) {
            if (!expectedStudentId.equalsIgnoreCase(readerStudentId())) {
                return r.fail("CARD_CHANGED", "Thẻ trên đầu đọc vừa thay đổi. Hãy thử lại.");
            }
            // 1. SELECT SmartCampusApplet (AID ...06 01)
            byte[] selectCmd = hexToBytes("00A404000AA00000006203010C060100");
            byte[] selectResp = transmitApdu(selectCmd);
            int selectSw = extractSw(selectResp);
            apduTrace.add(formatApduTraceLine("SELECT SmartCampusApplet", selectCmd, selectResp));
            if (selectSw != 0x9000) {
                String swHex = String.format("%04X", selectSw);
                return r.fail(swHex,
                        "Đầu đọc không chọn được SmartCampusApplet (SW=" + swHex + ").");
            }

            // 2. VERIFY PIN (INS 0x10), skipped for library borrow/return: the card lends and returns without its PIN
            if (pin != null && !pin.isEmpty()) {
                byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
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
                    return r.fail(swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Thẻ đang bị khóa PIN/PUK.");
                }
                if ((verifySw & 0xFFF0) == 0x63C0) {
                    String swHex = String.format("%04X", verifySw);
                    int triesLeft = verifySw & 0x0F;
                    return r.fail(swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Sai mã PIN, còn " + triesLeft + " lần thử.");
                }
                if (verifySw != 0x9000) {
                    String swHex = String.format("%04X", verifySw);
                    return r.fail(swHex,
                            "CHIP TỪ CHỐI (SW=" + swHex + "): Xác thực PIN thất bại.");
                }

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
                return r.fail("6A84",
                        "CHIP TỪ CHỐI (SW=6A84): Thẻ đã đạt hạn mức tối đa 5/5 cuốn trong EEPROM!");
            }
            if (txSw == 0x6983) {
                return r.fail("6983", "CHIP TỪ CHỐI (SW=6983): Thẻ đang bị khóa PIN/PUK, không "
                        + (isBorrow ? "mượn" : "trả") + " được sách.");
            }
            if (txSw == 0x6982 && (pin == null || pin.isEmpty())) {
                return r.fail("6982", "CHIP TỪ CHỐI (SW=6982): Thẻ này còn chạy applet cũ, đòi mã PIN khi "
                        + (isBorrow ? "mượn" : "trả") + " sách. Hãy nạp lại SmartCampusApplet mới lên thẻ.");
            }
            if (txSw != 0x9000) {
                String swHex = String.format("%04X", txSw);
                return r.fail(swHex,
                        "CHIP TỪ CHỐI (SW=" + swHex + "): Không thể thực hiện giao dịch trên thẻ.");
            }

            r.sig = txResp.length >= 2 ? Arrays.copyOf(txResp, txResp.length - 2) : new byte[0];

            // 5. Read EEPROM status (INS 0x30) to confirm updated on-chip book list; it needs the PIN, so after a
            // loan without one the count comes from the loans stored for the student (chipBorrowedCount -1)
            if (pin == null || pin.isEmpty()) {
                r.chipBorrowedCount = -1;
                return r;
            }
            byte[] statusCmd = new byte[]{(byte) 0x80, 0x30, 0x00, 0x00, 0x00};
            byte[] statusResp = transmitApdu(statusCmd);
            int statusSw = extractSw(statusResp);
            apduTrace.add(formatApduTraceLine("READ EEPROM STATUS (INS 0x30)", statusCmd, statusResp));
            if (statusSw == 0x9000 && statusResp.length >= 8) {
                byte[] statusData = Arrays.copyOf(statusResp, statusResp.length - 2);
                int chipBorrowedCount = statusData[5] & 0xFF;
                r.chipBorrowedCount = chipBorrowedCount;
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
        r.chipCodesJson = chipCodesJson.toString();
        return r;
    }

    /** Copies asked for from the phone are held until the end of the day they were asked on, at least two hours. */
    static long libraryHoldUntil(long now) {
        java.time.ZoneId zone = java.time.ZoneId.systemDefault();
        long endOfDay = java.time.Instant.ofEpochSecond(now).atZone(zone).toLocalDate()
                .atTime(23, 59, 59).atZone(zone).toEpochSecond();
        return Math.max(endOfDay, now + 2L * 3600L);
    }

    private static void sendLibraryClose(HttpExchange exchange, DatabaseManager.LibraryResult r, String status) throws IOException {
        if (!r.ok()) {
            sendJson(exchange, r.httpStatus, "{\"errorCode\":\"" + r.errorCode + "\",\"message\":\"" + escapeJson(r.message) + "\"}");
            return;
        }
        libraryEventId = System.currentTimeMillis();
        sendJson(exchange, 200, "{\"requestId\":" + r.requestId + ",\"status\":\"" + status + "\"}");
    }

    /**
     * Completes a waiting borrow or return request with the student's card on the counter reader, without its PIN:
     * each copy is signed by the card and checked like a counter borrow/return. A refusal on the first copy (e.g. a
     * locked card) changes nothing and the request keeps waiting; one later on keeps the copies already completed.
     */
    private static String approveLibraryRequest(long requestId, String staffName, HttpExchange exchange) throws IOException {
        long now = System.currentTimeMillis() / 1000L;
        DatabaseManager.LibraryRequest req = DatabaseManager.getLibraryRequest(requestId, now);
        if (req == null) {
            sendJson(exchange, 404, "{\"success\":false,\"errorCode\":\"REQUEST_NOT_FOUND\",\"message\":\"Không tìm thấy yêu cầu.\"}");
            return null;
        }
        if (!"PENDING".equals(req.status)) {
            sendJson(exchange, 409, "{\"success\":false,\"errorCode\":\"REQUEST_NOT_PENDING\",\"status\":\"" + escapeJson(req.status)
                    + "\",\"message\":\"Yêu cầu không còn chờ duyệt.\"}");
            return null;
        }
        boolean isReturn = "RETURN".equals(req.kind);
        String activeStudentId = readerStudentId();
        if (activeStudentId.isEmpty()) {
            return "{\"success\":false,\"message\":\"" + (isCardOnReader()
                    ? "Thẻ trên đầu đọc chưa được cấp cho sinh viên nào." : "Chưa có thẻ trên đầu đọc.") + "\"}";
        }
        if (!activeStudentId.equalsIgnoreCase(req.studentId)) {
            return "{\"success\":false,\"errorCode\":\"WRONG_CARD\",\"message\":\"Thẻ trên đầu đọc (" + escapeJson(activeStudentId)
                    + ") không phải thẻ của sinh viên gửi yêu cầu (" + escapeJson(req.studentId) + ").\"}";
        }
        String cardStatus = DatabaseManager.getCardStatus(activeStudentId);
        if (!isReturn && ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus))) {
            return "{\"success\":false,\"message\":\"Thẻ (" + escapeJson(activeStudentId) + ") đã "
                    + ("REVOKED".equals(cardStatus) ? "bị thu hồi" : "hết hạn") + ", không thể mượn sách.\"}";
        }
        List<String> trace = new ArrayList<>();
        List<Integer> done = new ArrayList<>();
        List<String> doneTitles = new ArrayList<>();
        String failure = null;
        String failSw = "";
        ChipBookTx last = null;
        for (DatabaseManager.LibraryRequestItem item : req.items) {
            if (isReturn) {
                if (!"RETURNING".equals(item.status)) continue;
                DatabaseManager.BookRecord book = DatabaseManager.getBookByCode(item.bookCode);
                if (book == null || !book.borrowed || !activeStudentId.equalsIgnoreCase(book.studentId)) continue;
            } else {
                if (!"HELD".equals(item.status)) continue;
            }
            ChipBookTx tx = runChipBookTx(!isReturn, item.bookCode, "", activeStudentId, trace);
            if (tx.error != null) {
                failure = tx.error;
                failSw = tx.swHex;
                break;
            }
            String sigHex = bytesToHex(tx.sig);
            if (!verifyAttendanceSignatureOnServer(activeStudentId, isReturn ? 0x32 : 0x31,
                    isReturn ? 0x01 : 0x02, tx.payload, sigHex)) {
                failure = "Chữ ký RSA-1024 từ thẻ không hợp lệ cho cuốn \"" + item.bookTitle + "\".";
                failSw = "RSA_INVALID";
                break;
            }
            DatabaseManager.updateBookLoan(item.bookCode, activeStudentId, item.bookTitle, item.author,
                    !isReturn, tx.ts, isReturn ? 0L : (tx.ts + 14L * 86400L), sigHex, true);
            done.add(item.bookCode);
            doneTitles.add(item.bookTitle);
            last = tx;
        }
        StringBuilder traceJson = new StringBuilder("[");
        for (int i = 0; i < trace.size(); i++) {
            if (i > 0) traceJson.append(",");
            traceJson.append("\"").append(escapeJson(trace.get(i))).append("\"");
        }
        traceJson.append("]");
        if (done.isEmpty() && (failure != null || !isReturn)) {
            return "{\"success\":false,\"requestId\":" + requestId + ",\"swHex\":\"" + escapeJson(failSw)
                    + "\",\"apduTrace\":" + traceJson + ",\"message\":\"" + escapeJson(failure != null ? failure
                    : "Yêu cầu không còn cuốn nào đang giữ.") + "\"}";
        }
        String note = failure == null ? "" : ((isReturn ? "Chưa nhận được phần còn lại: " : "Chưa mượn được phần còn lại: ") + failure);
        DatabaseManager.completeLibraryRequest(requestId, staffName, done, note, now, isReturn ? "RETURNED" : "BORROWED");
        libraryEventId = System.currentTimeMillis();
        List<Integer> onCard = DatabaseManager.getBorrowedBookCodes(activeStudentId);
        int chipCount = last != null && last.chipBorrowedCount >= 0 ? last.chipBorrowedCount : onCard.size();
        String chipCodes = last != null && last.chipBorrowedCount >= 0 ? last.chipCodesJson : bookCodesHexJson(onCard);
        StringBuilder codes = new StringBuilder("[");
        for (int i = 0; i < done.size(); i++) {
            if (i > 0) codes.append(",");
            codes.append(done.get(i));
        }
        codes.append("]");
        String msg;
        if (isReturn) {
            msg = done.isEmpty()
                    ? "Các cuốn của yêu cầu trả #" + requestId + " đã được trả trước đó."
                    : "Đã nhận lại " + done.size() + "/" + req.items.size() + " cuốn của yêu cầu trả #" + requestId + ": "
                    + String.join(", ", doneTitles) + (failure == null ? "" : ". " + note);
        } else {
            msg = "Đã cho mượn " + done.size() + "/" + req.items.size() + " cuốn của yêu cầu #" + requestId + ": "
                    + String.join(", ", doneTitles) + (failure == null ? "" : ". " + note);
        }
        return "{\"success\":true,\"requestId\":" + requestId + ",\"studentId\":\"" + escapeJson(activeStudentId)
                + "\",\"" + (isReturn ? "returned" : "borrowed") + "\":" + codes
                + ",\"swHex\":\"" + (failure == null ? "9000" : escapeJson(failSw))
                + "\",\"chipBorrowedCount\":" + chipCount + ",\"chipBorrowedCodes\":" + chipCodes
                + ",\"libraryEventId\":" + libraryEventId + ",\"apduTrace\":" + traceJson
                + ",\"message\":\"" + escapeJson(msg) + "\"}";
    }

    /** ["0x0B01","0x0B02"] for the book list shown with a loan. */
    private static String bookCodesHexJson(List<Integer> codes) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < codes.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(String.format("0x%04X", codes.get(i))).append("\"");
        }
        return sb.append("]").toString();
    }

    /** The integers of a JSON array field such as "bookCodes":[1,2]; empty when it is missing. */
    static List<Integer> extractJsonIntArray(String json, String key) {
        List<Integer> out = new ArrayList<>();
        if (json == null) return out;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(json);
        if (!m.find()) return out;
        for (String part : m.group(1).split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            try {
                out.add(Integer.parseInt(p));
            } catch (NumberFormatException ignored) {
                // a value that is not a number is left out
            }
        }
        return out;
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
                + "\"reader\":\"" + escapeJson(readerName()) + "\","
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
            if (!forceOverwrite && cardReader.isAttached()) {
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
            if (!forceOverwrite && cardReader.isAttached()) {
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
        if (cardReader.isAttached() || studentId == null) return null;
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
        if (cardReader.isAttached() || studentId == null) return null;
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

    private static boolean verifyCardSignature(String studentId, byte[] payload, byte[] sigBytes) {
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
        // No fallback to the key the card on the reader reports: any chip can report its own key, so only the
        // key registered at issuance (or the mounted virtual card's own key) proves who the student is
        return false;
    }

    /** The bytes a campus card signs for a receipt of INS 0x31/0x32: INS || P1 || payload, so one action cannot pass as another. */
    static byte[] receiptMessage(int ins, int p1, byte[] payload) {
        byte[] message = new byte[payload.length + 2];
        message[0] = (byte) ins;
        message[1] = (byte) p1;
        System.arraycopy(payload, 0, message, 2, payload.length);
        return message;
    }

    private static boolean verifyAttendanceSignatureOnServer(String studentId, int ins, int p1, byte[] payload, String sigHex) {
        if (sigHex == null || payload == null) return false;
        byte[] canonicalPayload = receiptMessage(ins, p1, payload);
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

    /** Campus merchants that take wallet payments by QR: code, name shown to the payer. Top-ups are not among them. */
    static final String[][] PAYMENT_MERCHANTS = {
            {"CANTEEN_A", "Căng-tin Học viện Khu A"},
            {"PARKING", "Trạm Gửi xe Học viện KMA"},
            {"LIBRARY_PRINT", "Trung tâm Thư viện - In ấn"},
            {"FINANCE_FEES", "Phòng Tài chính - Kế toán KMA"},
    };

    /**
     * SSPAY|1|code|name|amount|note, read by the app's MerchantPaymentQr. Amount 0 lets the payer type it. Null for a
     * merchant outside the list or an amount the wallet would refuse.
     */
    static String buildMerchantPaymentQr(String code, int amount, String note) {
        String name = null;
        for (String[] m : PAYMENT_MERCHANTS) {
            if (m[0].equals(code)) name = m[1];
        }
        if (name == null) return null;
        if (amount != 0 && (amount < 1_000 || amount > 10_000_000 || amount % 1_000 != 0)) return null;
        String cleanNote = note == null ? "" : note.replaceAll("[|\\r\\n]", " ").trim();
        if (cleanNote.length() > 120) cleanNote = cleanNote.substring(0, 120).trim();
        return "SSPAY|1|" + code + "|" + name + "|" + (amount == 0 ? "" : String.valueOf(amount)) + "|" + cleanNote;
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
            String studentId, int sessionId, String method, String qrPayload, String otpCode,
            long nowSec, boolean allowCardReaderMethod) {
        String normMethod = method != null ? method.trim().toUpperCase(Locale.ROOT) : "";
        if (!"QR_SCAN".equals(normMethod) && !"OTP_CODE".equals(normMethod) && !"CARD_TAP".equals(normMethod)
                && !"CARD_READER".equals(normMethod)) {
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
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus) || "PIN_LOCKED".equals(cardStatus)) {
            return AttendancePrecheckResult.fail(403, "CARD_REVOKED",
                    "Thẻ sinh viên đã bị khóa, thu hồi hoặc hết hạn, không thể điểm danh.");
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
        } else if ("CARD_TAP".equals(normMethod)) {
            // The student's own card on the phone; the check-in is only saved with that card's signature
            resolvedSlot = 0L;
        } else {
            if (!allowCardReaderMethod) {
                return AttendancePrecheckResult.fail(403, "CARD_READER_ADMIN_ONLY",
                        "Điểm danh bằng đầu đọc chỉ được thực hiện tại máy giảng viên/quản trị. Sinh viên vui lòng quét QR hoặc nhập mã 6 số.");
            }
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
        /** Data key (DEK) of the profile. It is random per card and never derived from the PIN, like on the chip. */
        byte[] activeAesKey = newDataKey();
        final Map<String, Integer> perCardPinTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Boolean> perCardAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardPukTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardWalletPinSalts = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardWalletPinHashes = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardWalletPinTries = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Boolean> perCardWalletAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardWalletPukTries = new java.util.concurrent.ConcurrentHashMap<>();
        /** PUK of each applet as salt(16) || SHA-256(salt || scope || PUK); absent until it is personalised. */
        final Map<String, byte[]> perCardCampusPuk = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardWalletPuk = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, byte[]> perCardActivityLogs = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardLogHead = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, Integer> perCardLogCount = new java.util.concurrent.ConcurrentHashMap<>();

        // Applet 2: BankWalletApplet state (isolated by Applet Firewall)
        byte[] activeWalletPinSalt = new byte[16];
        byte[] activeWalletPinHash = new byte[32];
        int walletPinTries = 3;
        int walletPukTries = 5;
        boolean walletPinValidated = false;
        /** Set by a correct wallet VERIFY and used up by one payment approval (INS 0x44), like on the applet. */
        boolean walletTransactionAuthorized = false;
        boolean walletAdminSessionValidated = false;
        boolean walletAdminLocked = false;
        /** 10 entries of [type 1][amount 4][timestamp 4], like the applet. The balance lives on the server. */
        final byte[] walletLogs = new byte[90];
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
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
            String cardId = activeCardId;
            String storedInfo = readProfileFromEeprom(cardId);
            activeCardId = ""; // nothing is mounted yet, so the stored PIN and PUK tries are loaded too
            loadSnapshot(cardId, storedInfo != null ? storedInfo : activeInfoUtf8, "");
        }
        /**
         * Keeps the IV and ciphertext already held in memory or in the EEPROM file when they decrypt to this
         * profile under the card's data key, so mounting the same card again does not change its raw bytes.
         */
        private boolean keepStoredProfile(String cardId, String infoUtf8, byte[] storedInEeprom) {
            if (cardId == null || infoUtf8 == null) return false;
            String info = infoUtf8.trim();
            if (!info.startsWith(cardId.trim() + "|")) return false;
            byte[] plain = info.getBytes(StandardCharsets.UTF_8);
            if (plainInfoLen == plain.length && adoptStoredProfile(encryptedInfo, info, plain)) return true;
            return adoptStoredProfile(storedInEeprom, info, plain);
        }

        /** IV and ciphertext of the profile in this card's EEPROM file, or null for none or the old zero-IV format. */
        private byte[] storedProfileInEeprom(String cardId) {
            if (!persistEeprom || cardId == null) return null;
            File f = eepromFileFor(cardId);
            if (!f.isFile()) return null;
            try {
                Properties props = new Properties();
                props.load(new StringReader(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)));
                if (!"1".equals(props.getProperty("campus.infoIv"))) return null;
                return Base64.getDecoder().decode(props.getProperty("campus.encryptedInfo", ""));
            } catch (Exception e) {
                return null;
            }
        }

        private boolean adoptStoredProfile(byte[] candidate, String info, byte[] plain) {
            if (candidate == null || candidate.length < 32 || candidate.length % 16 != 0
                    || candidate.length - 16 < plain.length) return false;
            try {
                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                        new javax.crypto.spec.IvParameterSpec(Arrays.copyOf(candidate, 16)));
                byte[] out = cipher.doFinal(candidate, 16, candidate.length - 16);
                if (!Arrays.equals(Arrays.copyOf(out, plain.length), plain)) return false;
                this.activeInfoUtf8 = info;
                this.encryptedInfo = candidate.clone();
                this.plainInfoLen = plain.length;
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        /** Profile saved in the EEPROM file of this card, or null when there is none that belongs to it. */
        private String readProfileFromEeprom(String cardId) {
            File f = eepromFileFor(cardId);
            if (!persistEeprom || !f.isFile()) return null;
            try {
                Properties props = new Properties();
                props.load(new StringReader(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)));
                byte[] key = decodeB64Fixed(props.getProperty("campus.aesKey"), 16);
                byte[] stored = Base64.getDecoder().decode(props.getProperty("campus.encryptedInfo", ""));
                int length = parseIntSafe(props.getProperty("campus.plainInfoLen"), 0);
                if (key == null || stored.length == 0 || length <= 0 || length > stored.length) return null;
                // Files written before the random IV hold the ciphertext alone, under a zero IV
                boolean withIv = "1".equals(props.getProperty("campus.infoIv"));
                if (withIv && stored.length < 32) return null;
                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                        new javax.crypto.spec.IvParameterSpec(withIv ? Arrays.copyOf(stored, 16) : new byte[16]));
                byte[] body = withIv ? Arrays.copyOfRange(stored, 16, stored.length) : stored;
                if (length > body.length) return null;
                String info = new String(cipher.doFinal(body), 0, length, StandardCharsets.UTF_8);
                return info.startsWith(cardId + "|") ? info : null;
            } catch (Exception e) {
                System.err.println("[Virtual card] Cannot read the profile in " + f + ": " + e.getMessage());
                return null;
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

        private static byte[] newDataKey() {
            byte[] key = new byte[16];
            SECURE_RANDOM.nextBytes(key);
            return key;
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

        static File eepromFileFor(String cardKey) {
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
                if (cSalt != null && cAes != null && isPinHash(cHash)) {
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
                if (wSalt != null && isPinHash(wHash)) {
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
                byte[] cPuk = decodeB64Fixed(props.getProperty("campus.pukRecord"), 48);
                if (cPuk != null) perCardCampusPuk.put(key, cPuk);
                byte[] wPuk = decodeB64Fixed(props.getProperty("wallet.pukRecord"), 48);
                if (wPuk != null) perCardWalletPuk.put(key, wPuk);
                byte[] cLogs = decodeB64Fixed(props.getProperty("campus.activityLogs"), 70);
                if (cLogs != null) {
                    perCardActivityLogs.put(key, cLogs);
                    perCardLogHead.put(key, Math.max(0, Math.min(9, parseIntSafe(props.getProperty("campus.logHead"), 0))));
                    perCardLogCount.put(key, Math.max(0, Math.min(10, parseIntSafe(props.getProperty("campus.logCount"), 0))));
                }
            } catch (Exception ignored) {
            }
        }

        /** Earlier versions could save an all-zero hash, which no PIN matches; such a card gets its issued PIN. */
        private static boolean isPinHash(byte[] hash) {
            return hash != null && !Arrays.equals(hash, new byte[hash.length]);
        }

        private static byte[] decodeB64(String b64) {
            if (b64 == null || b64.isEmpty()) return null;
            try {
                return Base64.getDecoder().decode(b64);
            } catch (Exception e) {
                return null;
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
                putB64(props, "campus.pukRecord", perCardCampusPuk.get(key));
                putB64(props, "wallet.pukRecord", perCardWalletPuk.get(key));
                byte[] cLogs = perCardActivityLogs.get(key);
                if (cLogs != null) {
                    putB64(props, "campus.activityLogs", cLogs);
                    props.setProperty("campus.logHead", String.valueOf(perCardLogHead.getOrDefault(key, 0)));
                    props.setProperty("campus.logCount", String.valueOf(perCardLogCount.getOrDefault(key, 0)));
                }

                if (key.equalsIgnoreCase(activeCardId) && encryptedInfo != null && encryptedInfo.length > 0) {
                    props.setProperty("campus.encryptedInfo", Base64.getEncoder().encodeToString(encryptedInfo));
                    props.setProperty("campus.plainInfoLen", String.valueOf(plainInfoLen));
                    props.setProperty("campus.infoIv", "1");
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

        private static void putB64(Properties props, String name, byte[] value) {
            if (value != null) props.setProperty(name, Base64.getEncoder().encodeToString(value));
        }

        /**
         * The PUKs belong to the chip, not to the profile on it: a blank chip that is given its student
         * id keeps the ones it was personalised with before.
         */
        private void moveChipSecretsTo(String oldKey, String newKey) {
            if (oldKey.equals(newKey)) return;
            for (Map<String, byte[]> m : Arrays.asList(perCardCampusPuk, perCardWalletPuk)) {
                byte[] v = m.remove(oldKey);
                if (v != null && !m.containsKey(newKey)) m.put(newKey, v);
            }
        }

        private String activeKey() {
            return activeCardId != null ? activeCardId.trim().toUpperCase(Locale.ROOT) : "";
        }

        private static byte[] newPukRecord(String scope, String puk) {
            byte[] salt = new byte[16];
            SECURE_RANDOM.nextBytes(salt);
            byte[] rec = Arrays.copyOf(salt, 48);
            System.arraycopy(hashScopedPin(salt, scope, puk), 0, rec, 16, 32);
            return rec;
        }

        private static boolean pukMatches(byte[] rec, String scope, String puk) {
            return rec != null && rec.length == 48 && MessageDigest.isEqual(Arrays.copyOfRange(rec, 16, 48),
                    hashScopedPin(Arrays.copyOfRange(rec, 0, 16), scope, puk));
        }

        /**
         * PUK record of the mounted card, or null before the card has one. A card the server keeps for a student
         * was personalised at issuance with the PUK the DB holds for that student.
         */
        private byte[] pukRecordOfActiveCard(Map<String, byte[]> records, String scope) {
            String key = activeKey();
            byte[] rec = records.get(key);
            if (rec == null && persistEeprom && dbInitialized && !key.isEmpty()) {
                String puk = DatabaseManager.getOrCreateCardPuk(key);
                if (puk.length() == 8) {
                    rec = newPukRecord(scope, puk);
                    records.put(key, rec);
                    if (!ephemeralIssuance) persistCardEepromToDisk(key);
                }
            }
            return rec;
        }

        void resetCardRuntimeStateForReissue(String studentId) {
            if (studentId == null || studentId.trim().isEmpty()) return;
            String key = studentId.trim().toUpperCase(Locale.ROOT);
            // A reissued card is a new card: it gets the new PUK again
            perCardCampusPuk.remove(key);
            perCardWalletPuk.remove(key);
            perCardActivityLogs.remove(key);
            perCardLogHead.remove(key);
            perCardLogCount.remove(key);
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
                Arrays.fill(this.activityLogs, (byte) 0);
                this.logHead = 0;
                this.logCount = 0;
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

        /**
         * The database has one lock flag for a PIN blocked by wrong tries and for a counter lock. The card's own
         * state tells them apart; a card it knows nothing about counts as counter-locked, the safe side.
         */
        private boolean counterLocked(String key, boolean lockedInDb) {
            return lockedInDb && perCardAdminLocked.getOrDefault(key, true);
        }

        void syncCardLockStateFromServer(String studentId, boolean locked, boolean includeWallet) {
            if (studentId == null || studentId.trim().isEmpty()) return;
            String key = studentId.trim().toUpperCase(Locale.ROOT);
            loadCardEepromFromDiskIfPresent(key);
            perCardAdminLocked.put(key, locked);
            perCardPinTries.put(key, locked ? 0 : 3);
            // Unlocking keeps the student's own PINs, like the applet
            if (includeWallet) {
                perCardWalletAdminLocked.put(key, locked);
                perCardWalletPinTries.put(key, locked ? 0 : 3);
            }
            if (studentId.equalsIgnoreCase(activeCardId)) {
                this.adminLocked = locked;
                this.pinValidated = false;
                this.adminSessionValidated = false;
                this.pinTriesRemaining = locked ? 0 : 3;
                if (includeWallet) {
                    this.walletAdminLocked = locked;
                    this.walletPinValidated = false;
                    this.walletAdminSessionValidated = false;
                    this.walletPinTries = locked ? 0 : 3;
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
            perCardActivityLogs.put(key, Arrays.copyOf(activityLogs, activityLogs.length));
            perCardLogHead.put(key, logHead & 0xFF);
            perCardLogCount.put(key, logCount & 0xFF);
            persistCardEepromToDisk(key);
        }

        private void reloadActivityLogsForKey(String key) {
            byte[] saved = key != null ? perCardActivityLogs.get(key) : null;
            if (saved != null && saved.length == activityLogs.length) {
                System.arraycopy(saved, 0, activityLogs, 0, activityLogs.length);
                logHead = (byte) Math.max(0, Math.min(9, perCardLogHead.getOrDefault(key, 0)));
                logCount = (byte) Math.max(0, Math.min(10, perCardLogCount.getOrDefault(key, 0)));
            } else {
                Arrays.fill(activityLogs, (byte) 0);
                logHead = 0;
                logCount = 0;
            }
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
            reloadActivityLogsForKey(key);
            this.activeInfoUtf8 = infoUtf8;
            // Read before the runtime state of this card is saved again below, which rewrites its EEPROM file
            byte[] storedProfile = storedProfileInEeprom(cardId);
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
                    this.adminLocked = counterLocked(key, true);
                    this.pinTriesRemaining = 0;
                }
            } else {
                String fallbackPin = explicitPin ? pin.trim()
                        : (dbInitialized ? DatabaseManager.getCardDefaultPin(cardId) : "123456");
                // The profile below is encrypted again with this card's own data key, or a new one
                this.activeAesKey = perCardAesKeys.containsKey(key) ? perCardAesKeys.get(key) : newDataKey();
                if (explicitPin) {
                    setActiveCampusPin(fallbackPin);
                    setActiveWalletPin(fallbackPin);
                } else if (perCardPinHashes.containsKey(key) && perCardAesKeys.containsKey(key)) {
                    this.activePinHash = perCardPinHashes.get(key);
                    this.activeAesKey = perCardAesKeys.get(key);
                } else {
                    setActiveCampusPin(fallbackPin);
                }
                if (!explicitPin && perCardWalletPinHashes.containsKey(key)) {
                    this.activeWalletPinHash = perCardWalletPinHashes.get(key);
                } else if (!explicitPin) {
                    setActiveWalletPin(fallbackPin);
                }
                this.pukTriesRemaining = perCardPukTries.getOrDefault(key, 5);
                this.adminLocked = dbInitialized ? counterLocked(key, lockedInDb) : perCardAdminLocked.getOrDefault(key, false);
                this.pinTriesRemaining = (this.adminLocked || lockedInDb) ? 0 : perCardPinTries.getOrDefault(key, 3);
                this.walletPukTries = perCardWalletPukTries.getOrDefault(key, 5);
                this.walletAdminLocked = counterLocked(key, lockedInDb) || perCardWalletAdminLocked.getOrDefault(key, false);
                this.walletPinTries = this.walletAdminLocked ? 0 : perCardWalletPinTries.getOrDefault(key, 3);
                saveCurrentCardRuntimeState();
            }
            // A real card keeps its stored ciphertext across power cycles; only a changed profile gets a new IV
            if (!keepStoredProfile(cardId, infoUtf8, storedProfile)) {
                encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
            }
            if (!sameCard || this.avatarLength == 0) {
                reloadAvatarFromDatabase();
            }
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
            if (flags != null && flags.length >= 2) {
                this.trainingScore = (short) Math.max(0, Math.min(100, flags[0]));
                this.attendanceCount = (short) Math.max(0, flags[1]);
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
            this.activeAesKey = newDataKey();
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
                reloadBorrowedBooksFromDatabase();
                reloadActivityLogsForKey(cardId != null ? cardId.trim().toUpperCase(Locale.ROOT) : "");
            } else {
                this.avatarLength = 0;
                Arrays.fill(this.borrowedBooks, (short) 0);
                this.borrowedCount = 0;
                Arrays.fill(this.activityLogs, (byte) 0);
                this.logHead = 0;
                this.logCount = 0;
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
            if (!dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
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
            this.adminLocked = counterLocked(activeCardId == null ? "" : activeCardId.trim().toUpperCase(Locale.ROOT), locked);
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
                        String oldKey = activeKey();
                        this.activeCardId = parts[0];
                        moveChipSecretsTo(oldKey, activeKey());
                    }
                }
                plainInfoLen = plain.length;
                int paddedLen = ((plain.length + 16) / 16) * 16;
                byte padVal = (byte) (paddedLen - plain.length);
                byte[] padded = Arrays.copyOf(plain, paddedLen);
                Arrays.fill(padded, plain.length, paddedLen, padVal);

                // Like the applet: IV[16] || AES-CBC(profile || padding), with a new random IV each time
                byte[] iv = new byte[16];
                SECURE_RANDOM.nextBytes(iv);
                Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, activeAesKeySpec(), new javax.crypto.spec.IvParameterSpec(iv));
                byte[] body = cipher.doFinal(padded);
                byte[] stored = Arrays.copyOf(iv, 16 + body.length);
                System.arraycopy(body, 0, stored, 16, body.length);
                encryptedInfo = stored;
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
                walletTransactionAuthorized = false;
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
                    if (cdata.length != CARD_PIN_LENGTH) return swOnly(0x6700);
                    String inputPin = new String(cdata, StandardCharsets.UTF_8);
                    if (verifyWalletPin(inputPin)) {
                        walletPinTries = 3;
                        walletPinValidated = true;
                        walletTransactionAuthorized = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    } else {
                        walletPinTries--;
                        walletPinValidated = false;
                        // Like the applet: wrong PINs block the wallet PIN only; the counter lock stays off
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
                    if (2 + oldLen + newLen != cdata.length || newLen != CARD_PIN_LENGTH) return swOnly(0x6700);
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
                    if (p1 != 0x00 && p1 != 0x01 && p1 != 0x03) {
                        return swOnly(0x6A86);
                    }
                    if (walletPukTries <= 0) {
                        walletAdminSessionValidated = false;
                        return swOnly(0x6984);
                    }
                    byte[] walletPukRecord = pukRecordOfActiveCard(perCardWalletPuk, "WALLET_PUK:");
                    if (walletPukRecord == null) return swOnly(0x6985);
                    // Like the applet: a wallet the counter locked cannot be reset by the student
                    if (p1 == 0x03 && walletAdminLocked) return swOnly(0x6985);
                    int walletPukLen = p1 == 0x03 ? 14 : 8;
                    String puk = new String(cdata, 0, Math.min(8, cdata.length), StandardCharsets.UTF_8);
                    if (cdata.length != walletPukLen || !pukMatches(walletPukRecord, "WALLET_PUK:", puk)) {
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
                        if (p1 == 0x03) {
                            setActiveWalletPin(new String(cdata, 8, 6, StandardCharsets.UTF_8));
                        } else {
                            // Unblock keeps the student's own wallet PIN
                            walletAdminLocked = false;
                        }
                        walletPinTries = 3;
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
                case 0x16: {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    String key = activeKey();
                    if (p1 == 0x00) {
                        if (cdata.length != 8) return swOnly(0x6700);
                        if (pukRecordOfActiveCard(perCardWalletPuk, "WALLET_PUK:") != null) return swOnly(0x6985);
                        perCardWalletPuk.put(key, newPukRecord("WALLET_PUK:", new String(cdata, StandardCharsets.UTF_8)));
                    } else {
                        return swOnly(0x6A86);
                    }
                    if (!ephemeralIssuance) persistCardEepromToDisk(key);
                    return swOnly(0x9000);
                }
                case 0x33: {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    bos.write(walletLogCount);
                    for (int i = 0; i < walletLogCount; i++) {
                        int idx = (walletLogHead - 1 - i + 10) % 10;
                        bos.write(walletLogs, idx * WALLET_LOG_ENTRY, WALLET_LOG_ENTRY);
                    }
                    return withSw(bos.toByteArray(), 0x9000);
                }
                case 0x44:
                    return authorizeWalletPayment(cdata);
                default:
                    return swOnly(0x6D00);
            }
        }

        private byte[] processCampusAppletApdu(int ins, int p1, int p2, byte[] cdata) throws Exception {
            switch (ins) {
                    case 0x10: {
                        if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                        if (cdata.length != CARD_PIN_LENGTH) return swOnly(0x6700);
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
                                // Like the applet: wrong PINs block the PIN only; the counter lock stays off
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
                                || newLen != CARD_PIN_LENGTH) return swOnly(0x6700);
                        String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                        if (!verifyCampusPin(oldPin)) {
                            pinValidated = false;
                            pinTriesRemaining = Math.max(0, pinTriesRemaining - 1);
                            if (pinTriesRemaining == 0) {
                                DatabaseManager.updateCardLockState(activeCardId, true);
                            }
                            saveCurrentCardRuntimeState();
                            return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                        }
                        // Only the PIN changes; the profile stays encrypted under the same data key, as on the chip
                        setActiveCampusPin(new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8));
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    }
                    case 0x12: {
                        if (p1 != 0x00 && p1 != 0x01 && p1 != 0x02 && p1 != 0x03) {
                            return swOnly(0x6A86);
                        }
                        if (pukTriesRemaining <= 0) {
                            adminSessionValidated = false;
                            return swOnly(0x6984);
                        }
                        byte[] campusPukRecord = pukRecordOfActiveCard(perCardCampusPuk, "CAMPUS_PUK:");
                        if (campusPukRecord == null) return swOnly(0x6985);
                        // Like the applet: a card the counter locked cannot be reset by the student
                        if (p1 == 0x03 && adminLocked) return swOnly(0x6985);
                        int campusPukLen = p1 == 0x03 ? 14 : 8;
                        String puk = new String(cdata, 0, Math.min(8, cdata.length), StandardCharsets.UTF_8);
                        if (cdata.length != campusPukLen || !pukMatches(campusPukRecord, "CAMPUS_PUK:", puk)) {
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
                            pinTriesRemaining = 3;
                            pinValidated = false;
                            if (p1 == 0x03) {
                                setActiveCampusPin(new String(cdata, 8, 6, StandardCharsets.UTF_8));
                            } else {
                                // Unblock keeps the student's own PIN
                                adminLocked = false;
                                DatabaseManager.updateCardUnblockFromApdu(activeCardId);
                            }
                        }
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    }
                    case 0x16: {
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        if (cdata.length != 8) return swOnly(0x6700);
                        if (pukRecordOfActiveCard(perCardCampusPuk, "CAMPUS_PUK:") != null) return swOnly(0x6985);
                        perCardCampusPuk.put(activeKey(), newPukRecord("CAMPUS_PUK:", new String(cdata, StandardCharsets.UTF_8)));
                        if (!ephemeralIssuance) persistCardEepromToDisk(activeKey());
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
                        // Like the applet: a card the counter locked does not sign. A card locked by wrong PINs still
                        // proves itself for the forgotten-PIN flow; the server refuses its login by its status.
                        if (adminLocked) return swOnly(0x6983);
                        if (cdata.length < 16) return swOnly(0x6700);
                        if (cdata.length > 16 && !pinValidated) return swOnly(0x6982);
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
                        if (cdata.length == 0 || cdata.length > MAX_PROFILE_BYTES) return swOnly(0x6700);
                        String mountedId = activeCardId;
                        encryptAndStoreInfo(cdata);
                        if (activeCardId.equalsIgnoreCase(mountedId)) {
                            saveCurrentCardRuntimeState();
                        }
                        syncActiveCardInfoToDatabase();
                        tapEventId = System.currentTimeMillis();
                        return swOnly(0x9000);
                    }
                    case 0x21: {
                        if (p1 == 0x01) {
                            // Only inside a PIN or PUK session, like the applet
                            if (!pinValidated && !adminSessionValidated) return swOnly(0x6982);
                            return withSw(encryptedInfo, 0x9000);
                        }
                        if (!pinValidated || adminLocked) return swOnly(0x6982);
                        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                                new javax.crypto.spec.IvParameterSpec(Arrays.copyOf(encryptedInfo, 16)));
                        byte[] dec = cipher.doFinal(encryptedInfo, 16, encryptedInfo.length - 16);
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
                        bos.write(0); // reserved
                        bos.write(borrowedCount);
                        for (int i = 0; i < borrowedCount; i++) {
                            bos.write((borrowedBooks[i] >> 8) & 0xFF);
                            bos.write(borrowedBooks[i] & 0xFF);
                        }
                        return withSw(bos.toByteArray(), 0x9000);
                    }
                    case 0x31:
                    case 0x32: {
                        // A book loan or return needs only a usable card; attendance needs the PIN
                        if ((ins == 0x31 && p1 == 0x02) || ins == 0x32) {
                            if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                        } else if (!pinValidated || adminLocked) {
                            return swOnly(0x6982);
                        }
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
                        sig.update(receiptMessage(ins, p1, cdata));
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

        private static final int MAX_PAYMENT_AMOUNT = 50_000_000;
        static final int WALLET_LOG_ENTRY = 9;

        /**
         * INS 0x44 like the applet: after a fresh VERIFY the wallet signs [0x44] || amount(4) || timestamp(4) ||
         * nonce(16) || merchant code(1..16). It holds no balance; the server debits the account after checking.
         */
        private byte[] authorizeWalletPayment(byte[] cdata) throws Exception {
            if (!walletPinValidated || !walletTransactionAuthorized || walletAdminLocked) return swOnly(0x6982);
            int merchantLen = cdata.length - 24;
            if (merchantLen < 1 || merchantLen > 16) return swOnly(0x6700);
            long amount = ((long) (cdata[0] & 0xFF) << 24) | ((cdata[1] & 0xFF) << 16)
                    | ((cdata[2] & 0xFF) << 8) | (cdata[3] & 0xFF);
            if (amount <= 0 || amount > MAX_PAYMENT_AMOUNT) return swOnly(0x6A80);
            walletTransactionAuthorized = false;
            byte[] message = new byte[1 + cdata.length];
            message[0] = 0x44;
            System.arraycopy(cdata, 0, message, 1, cdata.length);
            Signature sig = Signature.getInstance("SHA1withRSA");
            sig.initSign(walletRsaKeyPair.getPrivate());
            sig.update(message);
            int pos = walletLogHead * WALLET_LOG_ENTRY;
            walletLogs[pos] = 0x07;
            System.arraycopy(cdata, 0, walletLogs, pos + 1, 8);
            walletLogHead = (byte) ((walletLogHead + 1) % 10);
            if (walletLogCount < 10) walletLogCount++;
            return withSw(sig.sign(), 0x9000);
        }

        private void addLog(byte type, byte[] cdata) {
            int pos = logHead * 7;
            activityLogs[pos] = type;
            int copyLen = Math.min(6, cdata.length);
            System.arraycopy(cdata, 0, activityLogs, pos + 1, copyLen);
            logHead = (byte) ((logHead + 1) % 10);
            if (logCount < 10) logCount++;
            saveCurrentCardRuntimeState();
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
