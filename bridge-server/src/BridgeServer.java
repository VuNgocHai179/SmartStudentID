import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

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
 * Web UI: http://localhost:8080, on this PC only | Phone: HTTPS on port 8443 (USB: 127.0.0.1:8443)
 * ============================================================================
 * - Connects to JCIDE Simulator via PC/SC (javax.smartcardio) or built-in emulator.
 * - Manages relational data in SQLite (`bridge-server/data/smartcard.db`) via JDBC
 *   with 4 tables: `cards`, `attendance_logs`, `book_loans`, `card_audit_logs`.
 * - Supports loading .scr APDU script files directly from PC/JCIDE and
 *   automatically triggering the PIN popup on the connected Android phone!
 */
public class BridgeServer {

    private static final int PORT = 8080;
    /** HTTPS for the phone, and for a web console on another PC. */
    private static final int TLS_PORT = 8443;
    private static final File SCRIPTS_DIR = new File("javacard-applet/scripts");

    private static final CardReader cardReader = new CardReader();
    /**
     * True while the virtual card takes the place of a card on the reader. A PC/SC card replaces it, and it
     * comes back only when staff mount a card, so it never answers for a card that was just taken out.
     */
    private static volatile boolean virtualCardInserted = false;
    /** Where the virtual card was tapped: the phone, the library counter, or nowhere. The card itself is shared. */
    static final String SLOT_PHONE = "PHONE";
    static final String SLOT_COUNTER = "COUNTER";
    /** The POS at the service counter: staff put a charge on it and the student types the wallet PIN on it. */
    static final String SLOT_POS = "POS";
    private static volatile String virtualCardSlot = "";
    /** Who waits for a card on each side, so the wallet page can show it: slot -> {purpose, since ms}. */
    private static final Map<String, String[]> cardWaits = new java.util.concurrent.ConcurrentHashMap<>();
    private static final long CARD_WAIT_TTL_MS = 120_000L;

    // Increments whenever a card file (.scr) is loaded or tapped from PC / JCIDE
    static volatile long tapEventId = 0L;
    private static volatile long libraryEventId = 0L;
    private static volatile String lastObservedJcideInfo = "";
    static volatile boolean dbInitialized = false;

    private static final long ADMIN_SESSION_TTL_MS = 8L * 3600L * 1000L;
    private static final ConcurrentHashMap<String, AdminSession> activeAdminSessions = new ConcurrentHashMap<>();
    /** Bearer token of a student whose card passed the RSA challenge of /api/auth/verify-challenge -> student id and expiry. */
    private static final long STUDENT_SESSION_TTL_MS = 2L * 3600L * 1000L;
    private static final ConcurrentHashMap<String, Map.Entry<String, Long>> studentSessions = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AuthChallenge> pendingAuthChallenges = new ConcurrentHashMap<>();
    static final SecureRandom SECURE_RANDOM = new SecureRandom();
    static final int CARD_PIN_LENGTH = 6;
    private static final String CARD_PIN_PATTERN = "[0-9]{" + CARD_PIN_LENGTH + "}";
    /** Largest profile INS 0x20 stores: a 16-byte IV and the padded profile must fit 256 bytes, so 239. */
    static final int MAX_PROFILE_BYTES = 239;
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
        // Without bridge-server/web on the classpath, stop here rather than fail in the browser later
        WebPages.console();
        WebPages.cardWallet();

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

        checkReader();
        startJcideMonitorThread();
        MailSender.writeTemplateIfMissing();
        BankGateway.startPolling();

        for (HttpServer server : createServers(PORT, TLS_PORT, BridgeTls.KEYSTORE_FILE)) server.start();
        System.out.println("==================================================================");
        System.out.println(" SMART STUDENT ID - PC BRIDGE & SQLITE DB SERVER");
        System.out.println(" Web Loader & SQLite UI : http://localhost:" + PORT + " (this PC only)");
        System.out.println(" Phone app              : HTTPS on port " + TLS_PORT);
        System.out.println(" SQLite Database File   : bridge-server/data/smartcard.db");
        System.out.println(" Active Card Reader     : " + readerName());
        System.out.println("==================================================================");
        Thread.currentThread().join();
    }

    /** Plain HTTP answers only this PC. PINs, sessions and transfer details cross the network over HTTPS alone. */
    static List<HttpServer> createServers(int port, int tlsPort, File keystoreFile) throws Exception {
        HttpServer local = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 0);
        HttpsServer network = HttpsServer.create(new InetSocketAddress("0.0.0.0", tlsPort), 0);
        network.setHttpsConfigurator(new HttpsConfigurator(BridgeTls.serverContext(keystoreFile)));
        java.util.concurrent.Executor threads = java.util.concurrent.Executors.newFixedThreadPool(8);
        for (HttpServer server : List.of(local, network)) {
            registerEndpoints(server);
            server.setExecutor(threads);
        }
        return List.of(local, network);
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
            if ("/api/simulator/pos-pay".equals(path)) {
                // The student types the wallet PIN on the POS for the charge it shows; the PIN never reaches staff pages
                Map.Entry<Integer, String> paid = posPay(extractJsonString(body, "chargeId"), extractJsonString(body, "pin"));
                sendJson(exchange, paid.getKey(), paid.getValue());
                return;
            }
            Map.Entry<Integer, String> result = "/api/simulator/tap".equals(path)
                    ? simulatorTap(extractJsonString(body, "studentId"), extractJsonString(body, "slot"))
                    : Map.entry(200, simulatorRemove());
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // The app (phone side) or the library counter (staff only) waits for a card to be tapped on its side
        server.createContext("/api/card-wait", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String slot = normalizeSlot(extractJsonString(body, "slot"));
            if (SLOT_COUNTER.equals(slot) && requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE) == null) return;
            // Only the charge on the POS opens a wait there, so nobody makes the POS look like it asks for a card
            if (SLOT_POS.equals(slot)) {
                sendJson(exchange, 403, "{\"errorCode\":\"POS_WAIT_BY_CHARGE\",\"message\":\"Máy POS chỉ chờ thẻ khi có khoản cần thu.\"}");
                return;
            }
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
                    escapeJson(hasStaffSession(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.DEV_ROLE) ? readerStudentInfo() : publicReaderStudentInfo(readerStudentInfo())),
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
            if (!isWellFormedApdu(cmdBytes)) {
                // Trailing bytes the card might ignore would slip past the checks below
                sendJson(exchange, 400, "{\"errorCode\":\"BAD_APDU\",\"message\":\"Lệnh gửi tới thẻ không hợp lệ.\"}");
                return;
            }
            if (isIssuerOnlyApdu(cmdBytes)) {
                sendJson(exchange, 403, "{\"errorCode\":\"ISSUER_ONLY\",\"message\":\"Lệnh này chỉ máy chủ phát hành thẻ được gửi.\"}");
                return;
            }
            if (setsDefaultPin(cmdBytes)) {
                sendJson(exchange, 400, "{\"errorCode\":\"WEAK_PIN\",\"message\":\"" + DEFAULT_PIN_REFUSED + "\"}");
                return;
            }
            boolean staff = hasStaffSession(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.DEV_ROLE);
            boolean signs = (cmdBytes[0] & 0xFF) == 0x80 && cmdBytes[1] == 0x14;
            if (signs && !staff) {
                // The card signs whatever it is given, so a phone may only have it sign a 16-byte login challenge,
                // and only inside the PIN session that phone opened: neither holding the card nor being on the
                // network while its student is logging in is enough to log in as that student.
                if (!isPreLoginApdu(cmdBytes)) {
                    sendJson(exchange, 403, "{\"errorCode\":\"SIGN_REFUSED\",\"message\":\"Thẻ chỉ ký thử thách đăng nhập.\"}");
                    return;
                }
            }
            // Before login only the card challenge and the campus PIN may be run; every other command needs the
            // session of the student whose card is on the reader (or an admin session)
            boolean campusPinVerify = (cmdBytes[0] & 0xFF) == 0x80 && cmdBytes[1] == 0x10 && campusSelectedOnReader();
            if (!isPreLoginApdu(cmdBytes) && !staff) {
                String owner = readerStudentId();
                // A blank or unregistered card has no owner to match, so only the admin console may write to it
                if (owner.isEmpty()) {
                    sendJson(exchange, 403, "{\"errorCode\":\"CARD_NOT_ISSUED\",\"message\":\"Thẻ trên đầu đọc chưa được phát hành cho sinh viên nào.\"}");
                    return;
                }
                // The campus PIN is the first step of the login itself, so it runs before there is a session
                if (!campusPinVerify && requireViewer(exchange, owner) == null) return;
            }

            boolean changesPin = (cmdBytes[0] & 0xFF) == 0x80 && cmdBytes[1] == 0x11;
            boolean changedCampusPin = changesPin && campusSelectedOnReader();
            long startNs = System.nanoTime();
            byte[] fullResp = null;
            String openedPinSession = "";
            boolean mayRun;
            // One lock over the check and the command, so no other phone's SELECT or PIN comes in between
            synchronized (BridgeServer.class) {
                mayRun = !signs || staff || ownsCampusPinSession(exchange.getRequestHeaders().getFirst(PIN_SESSION_HEADER));
                if (mayRun) fullResp = transmitForPhone(cmdBytes);
                // Only the caller whose own VERIFY PIN the card just accepted learns the code
                if (campusPinVerify && campusPinSession != null && extractSw(fullResp) == 0x9000) {
                    openedPinSession = ",\"pinSession\":\"" + campusPinSession + "\"";
                }
            }
            if (!mayRun) {
                sendJson(exchange, 403, "{\"errorCode\":\"PIN_REQUIRED\",\"message\":\"Hãy nhập đúng PIN thẻ trước khi xác thực thẻ.\"}");
                return;
            }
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
            if (sw == 0x9000 && changedCampusPin) {
                // The bridge saw the chip accept a new PIN that is not the default one, so the student changed it
                String owner = readerStudentId();
                if (!owner.isEmpty()) DatabaseManager.markPinChanged(owner);
            } else if (sw == 0x9000 && changesPin) {
                // The old wallet PIN must not go on paying from the account
                StudentAccount.forgetPin(readerStudentId());
            }
            String respJson = String.format(
                    "{\"command\":\"%s\",\"data\":\"%s\",\"sw\":\"%04X\",\"timeMs\":%d,\"reader\":\"%s\"%s}",
                    traceCommandHex(cmdBytes).replace(" ", ""), bytesToHex(dataBytes), sw, elapsedMs, escapeJson(readerName()),
                    openedPinSession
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
            endStudentSessions(studentId);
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
                            avatar,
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

        // 5e-2. Refunds of paid top-ups whose card is gone. The bank link is read-only, so staff send the money back at
        // the bank and this only holds the order meanwhile and records the reference of that transfer
        server.createContext("/api/admin/refunds", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/admin/refunds".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.FINANCE_ROLE);
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, "{\"refunds\":" + DatabaseManager.getRefundsJson() + "}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            Map.Entry<Integer, String> result = refundAction(staff, readBody(exchange), System.currentTimeMillis() / 1000L);
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 5e-3. Bank screen: every order, and transfers that paid no order. Staff settle those at the bank and close them here
        server.createContext("/api/admin/bank-transactions", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/admin/bank-transactions".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.FINANCE_ROLE);
            if (staff == null) return;
            long now = System.currentTimeMillis() / 1000L;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String query = exchange.getRequestURI().getRawQuery();
                String status = getQueryParam(query, "status");
                if (!status.isEmpty() && !DatabaseManager.ORDER_STATUSES.contains(status)) {
                    sendJson(exchange, 400, "{\"errorCode\":\"INVALID_STATUS\",\"message\":\"Trạng thái lệnh không hợp lệ.\"}");
                    return;
                }
                String json = DatabaseManager.getBankTransactionsJson(status, getQueryParam(query, "q"), now);
                sendJson(exchange, json == null ? 500 : 200, json != null ? json
                        : "{\"errorCode\":\"DB_ERROR\",\"message\":\"Máy chủ chưa đọc được danh sách giao dịch.\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            Map.Entry<Integer, String> result = handleBankTransferAction(staff, readBody(exchange), now);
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
            boolean atCounter = isActiveReaderCard && json.contains("\"cardStatus\":\"PIN_LOCKED\"")
                    && readerCardLockedAtCounter(studentId.trim());
            sendJson(exchange, 200, json.substring(0, json.length() - 1) + ",\"lockedAtCounter\":" + atCounter + "}");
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
            String requested = extractJsonString(body, "studentId").trim();
            if (requested.isEmpty()) {
                sendJson(exchange, 400, "{\"updated\":false,\"errorCode\":\"MISSING_STUDENT_ID\",\"message\":\"Thiếu mã sinh viên.\"}");
                return;
            }
            String viewer = requireViewer(exchange, requested);
            if (viewer == null) return;
            String studentId = viewer.isEmpty() ? requested : viewer;
            // The bridge marks the PIN changed itself when it relays the chip's answer to a new PIN (see /api/apdu).
            // A signature from the card proves nothing here: the card signs any data once its PIN is entered.
            String pinStatus = DatabaseManager.getCardPinStatusJson(studentId);
            if (pinStatus == null || pinStatus.isEmpty()) {
                sendJson(exchange, 404, "{\"updated\":false,\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            if (pinStatus.contains("\"mustChangePin\":true")) {
                sendJson(exchange, 409, "{\"updated\":false,\"errorCode\":\"PIN_CHANGE_NOT_SEEN\",\"message\":\"Máy chủ chưa thấy thẻ nhận mã PIN mới. Hãy đổi PIN lại.\"}");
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
                boolean lecturer = hasStaffSession(exchange, DatabaseManager.LECTURER_ROLE);
                AdminSession session = lecturer ? activeAdminSessions.get(extractBearerToken(exchange)) : null;
                sendJson(exchange, 200, session != null ? DatabaseManager.getCoursesJson(session.username, false)
                        : DatabaseManager.getCoursesJson(null, hasValidAdminSession(exchange)));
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LECTURER_ROLE);
            if (staff == null) return;
            long nowSec = System.currentTimeMillis() / 1000L;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                List<DatabaseManager.AttendanceSession> sessions = DatabaseManager.getAllAttendanceSessions(
                        DatabaseManager.LECTURER_ROLE.equals(staff.role) ? staff.username : null);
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
                if (refuseOtherCourse(exchange, staff, courseCode)) return;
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LECTURER_ROLE);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            int sessionId = extractJsonInt(body, "sessionId", 0);
            if (refuseOtherCourse(exchange, staff, courseOfSession(sessionId))) return;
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LECTURER_ROLE);
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String sidParam = getQueryParam(exchange.getRequestURI().getQuery(), "sessionId");
            int sessionId = parseIntSafe(sidParam, 0);
            if (refuseOtherCourse(exchange, staff, courseOfSession(sessionId))) return;
            sendJson(exchange, 200, DatabaseManager.getSessionRosterJson(sessionId));
        });

        // 6e. Endpoint: Render rotating HMAC-SHA256 QR as crisp inline SVG (offline, zero CDN, staff-authenticated)
        server.createContext("/api/attendance/session-qr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/attendance/session-qr".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LECTURER_ROLE);
            if (staff == null) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String sidParam = getQueryParam(exchange.getRequestURI().getQuery(), "sessionId");
            int sessionId = parseIntSafe(sidParam, 0);
            if (refuseOtherCourse(exchange, staff, courseOfSession(sessionId))) return;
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
        // merchants; with one it returns the SSPAY payload and its SVG. The student's phone reads it and pays with INS 41.
        server.createContext("/api/wallet/merchant-qr", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/merchant-qr".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.FINANCE_ROLE);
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

        // 6e5. POS at the service counter (finance staff). GET: the charge on the POS. POST START puts one charge on it,
        // CANCEL takes it off. The student pays it on the POS with the wallet PIN (/api/simulator/pos-pay).
        server.createContext("/api/wallet/pos-charge", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/pos-charge".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.FINANCE_ROLE);
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, posStatusJson());
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action").trim().toUpperCase(Locale.ROOT);
            Map.Entry<Integer, String> result = "START".equals(action)
                    ? startPosCharge(staff.username, staff.role, extractJsonString(body, "merchantCode").trim(),
                            extractJsonInt(body, "amount", 0), extractJsonString(body, "note"))
                    : "CANCEL".equals(action)
                    ? cancelPosCharge(staff.username, staff.role, extractJsonString(body, "chargeId").trim())
                    : Map.entry(400, "{\"ok\":false,\"errorCode\":\"BAD_ACTION\",\"message\":\"Hành động phải là START hoặc CANCEL.\"}");
            sendJson(exchange, result.getKey(), result.getValue());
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

            if (!classNetworkOnly(exchange)) return;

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
            if (!classNetworkOnly(exchange)) return;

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

                long dueTs = borrowed ? (ts + 14L * 86400L) : 0L;
                String staleReason;
                String[] loanError = null;
                boolean ok = false;
                // DatabaseManager locks on its class: held here so no other loan lands between the check and the write
                synchronized (DatabaseManager.class) {
                    // A receipt is accepted only while fresh and only if it is newer than the last one stored for the
                    // book, so an old return receipt cannot be sent again to clear a later loan
                    staleReason = bookReceiptRejection(ts, System.currentTimeMillis() / 1000L,
                            DatabaseManager.getBookLoanTimestamp(bookCode));
                    if (staleReason == null) {
                        DatabaseManager.BookRecord book = DatabaseManager.getBookByCode(bookCode);
                        loanError = bookLoanRejection(book, targetSid, borrowed);
                        if (loanError == null) {
                            ok = DatabaseManager.updateBookLoan(bookCode, targetSid, book.bookTitle, book.author,
                                    borrowed, ts, dueTs, sigHex, true);
                        }
                    }
                }
                if (staleReason != null) {
                    sendJson(exchange, 409, "{\"saved\":false,\"errorCode\":\"" + staleReason
                            + "\",\"message\":\"Biên nhận thư viện đã cũ hoặc đã dùng rồi.\"}");
                    return;
                }
                if (loanError != null) {
                    sendJson(exchange, "BOOK_NOT_FOUND".equals(loanError[0]) ? 404 : 409, "{\"saved\":false,\"errorCode\":\""
                            + loanError[0] + "\",\"message\":\"" + escapeJson(loanError[1]) + "\"}");
                    return;
                }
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE);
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE);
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
                String viewer = requireViewer(exchange, "", DatabaseManager.LIBRARIAN_ROLE);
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE);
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE);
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.LIBRARIAN_ROLE);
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

        // 7b. Endpoint for E-Wallet Transactions in SQLite (`wallet_transactions` & `cards.wallet_balance`)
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
                String body = readBody(exchange);
                String studentId = extractJsonString(body, "studentId");
                String txType = extractJsonString(body, "txType");
                int amount = extractJsonInt(body, "amount", 0);
                int balanceBefore = extractJsonInt(body, "balanceBefore", 0);
                int balanceAfter = extractJsonInt(body, "balanceAfter",
                        isVirtualCardOnReader() ? virtualCard.walletBalance : 0);
                String counterparty = extractJsonString(body, "counterparty");
                String description = extractJsonString(body, "description");
                long ts = extractJsonLong(body, "timestampSeconds", System.currentTimeMillis() / 1000L);
                String sigHex = extractJsonString(body, "rsaSignatureHex");

                String resolvedStudentId = studentId.isEmpty() ? readerStudentId() : studentId;
                String viewer = requireViewer(exchange, resolvedStudentId);
                if (viewer == null) return;
                if (resolvedStudentId.isEmpty()) resolvedStudentId = viewer;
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
                    sendJson(exchange, 403, "{\"saved\":false,\"errorCode\":\"COUNTER_ADMIN_ONLY\",\"message\":\"Không còn nạp tiền tại quầy. Hãy tạo lệnh nạp và chuyển khoản ngân hàng trong mục Ví.\"}");
                    return;
                }
                boolean isCredit = !"DEBIT".equalsIgnoreCase(txType);
                boolean rsaVerified = verifyWalletReceiptOnServer(resolvedStudentId, isCredit, amount, balanceAfter, ts, sigHex);
                if (!rsaVerified) {
                    sendJson(exchange, 403, "{\"saved\":false,\"verifiedByServer\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Không xác nhận được giao dịch từ thẻ.\"}");
                    return;
                }

                // The card signs the amount, balance and time, not the names. The payment has already left the card, so
                // it is recorded either way, but under a payee from the server's list and the server's own reference
                String party = isCredit ? "" : isPaymentMerchantName(counterparty) ? counterparty.trim() : UNLISTED_PAYEE;
                boolean ok = DatabaseManager.recordWalletTransaction(
                        resolvedStudentId,
                        txType, amount, balanceAfter, isCredit ? "" : description, ts, sigHex, true,
                        "", balanceBefore, party);
                if (!ok) {
                    sendJson(exchange, 400, "{\"saved\":false,\"errorCode\":\"INVALID_TX\",\"message\":\"Tham số giao dịch ví không hợp lệ.\"}");
                    return;
                }
                sendJson(exchange, 200, "{\"saved\":true,\"verifiedByServer\":true,\"db\":\"smartcard.db\"}");
            } else {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
            }
        });

        // 7a. Wallet state for the app to poll: a payment the card made elsewhere (the POS) shows on the phone at once
        server.createContext("/api/wallet/state", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String query = exchange.getRequestURI().getQuery();
            String requested = query != null && query.startsWith("studentId=") ? query.substring("studentId=".length()) : "";
            String viewer = requireViewer(exchange, requested);
            if (viewer == null) return;
            String sid = viewer.isEmpty() ? requested : viewer;
            String state = DatabaseManager.getWalletStateJson(sid);
            if (state == null) {
                sendJson(exchange, 404, "{\"errorCode\":\"CARD_NOT_FOUND\",\"message\":\"Không tìm thấy thẻ sinh viên.\"}");
                return;
            }
            sendJson(exchange, 200, state);
        });

        // 7b. Online top-up: orders of the student, the real bank transfer page, the signed gateway notice and the
        // sandbox bank pages.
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
            if (!claim && "GET".equalsIgnoreCase(method)) {
                StringBuilder sb = new StringBuilder("{\"orders\":[");
                List<DatabaseManager.TopUpOrder> orders = DatabaseManager.listTopUpOrders(sid, null, 20,
                        System.currentTimeMillis() / 1000L);
                orders.removeIf(o -> StudentAccount.isToCard(o.gatewayTxnId)); // moves to the card, not money from a bank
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
            if (claim) {
                Map.Entry<Integer, String> r = claimTopUpOrders(sid, extractJsonString(body, "walletPin"));
                sendJson(exchange, r.getKey(), r.getValue());
                return;
            }
            if (BankGateway.config() == null && !isSandboxGatewayEnabled()) {
                sendJson(exchange, 503, BANK_NOT_CONFIGURED);
                return;
            }
            sendNewOrder(exchange, DatabaseManager.createTopUpOrder(sid,
                    extractJsonInt(body, "amount", 0), System.currentTimeMillis() / 1000L));
        });

        // A merchant QR paid by transfer from the student's own bank instead of from the wallet on the card.
        server.createContext("/api/wallet/bank-payments", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/wallet/bank-payments".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            String sid = requireViewer(exchange, "");
            if (sid == null) return;
            if (sid.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên mới thanh toán ở đây.\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBodyLimited(exchange, 2048);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            if (BankGateway.config() == null) {
                sendJson(exchange, 503, BANK_NOT_CONFIGURED);
                return;
            }
            String note = extractJsonString(body, "note").replaceAll("\\p{Cntrl}", " ").trim();
            sendNewOrder(exchange, DatabaseManager.createBankPayment(sid, extractJsonInt(body, "amount", 0),
                    merchantName(extractJsonString(body, "merchantCode")),
                    note.length() > 120 ? note.substring(0, 120) : note, System.currentTimeMillis() / 1000L));
        });

        // The balance the server keeps: GET shows it, pay takes a merchant QR from it with the wallet PIN and no card,
        // pin and to-card need the card on the phone.
        server.createContext("/api/wallet/account", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            String action = exchange.getRequestURI().getPath().substring("/api/wallet/account".length());
            if (!List.of("", "/pay", "/pin", "/to-card").contains(action)) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            String sid = requireViewer(exchange, "");
            if (sid == null) return;
            if (sid.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên mới dùng số dư tài khoản.\"}");
                return;
            }
            if (!(action.isEmpty() ? "GET" : "POST").equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            if (action.isEmpty()) {
                String json = StudentAccount.json(sid);
                sendJson(exchange, json == null ? 500 : 200, json != null ? json
                        : "{\"errorCode\":\"DB_ERROR\",\"message\":\"Máy chủ chưa đọc được số dư tài khoản.\"}");
                return;
            }
            String body = readBodyLimited(exchange, 2048);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            String pin = extractJsonString(body, "walletPin");
            int amount = extractJsonInt(body, "amount", 0);
            Map.Entry<Integer, String> r;
            if ("/pin".equals(action)) {
                r = activateAccountPin(sid, pin);
            } else if ("/to-card".equals(action)) {
                r = moveAccountToCard(sid, amount, pin);
            } else {
                String note = extractJsonString(body, "note").replaceAll("\\p{Cntrl}", " ").trim();
                r = StudentAccount.payMerchant(sid, merchantName(extractJsonString(body, "merchantCode")), amount,
                        note.length() > 120 ? note.substring(0, 120) : note, pin, extractJsonString(body, "requestId"),
                        System.currentTimeMillis() / 1000L);
            }
            sendJson(exchange, r.getKey(), r.getValue());
        });

        // Fees staff ask one student to pay: GET lists the student's own, bank opens a transfer order, account pays now.
        server.createContext("/api/student/invoices", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            String path = exchange.getRequestURI().getPath();
            boolean bank = "/api/student/invoices/bank".equals(path);
            boolean account = "/api/student/invoices/account".equals(path);
            if (!bank && !account && !"/api/student/invoices".equals(path)) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            String sid = requireViewer(exchange, "");
            if (sid == null) return;
            if (sid.isEmpty()) {
                sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"STUDENT_ONLY\",\"message\":\"Chỉ sinh viên mới nộp tiền ở đây.\"}");
                return;
            }
            if (!(bank || account ? "POST" : "GET").equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            if (!bank && !account) {
                String json = FeeInvoices.listForStudent(sid, java.time.LocalDate.now());
                sendJson(exchange, json == null ? 500 : 200, json != null ? json
                        : "{\"errorCode\":\"DB_ERROR\",\"message\":\"Máy chủ chưa đọc được khoản cần nộp.\"}");
                return;
            }
            String body = readBodyLimited(exchange, 1024);
            if (body == null) {
                sendJson(exchange, 413, "{\"ok\":false,\"errorCode\":\"BODY_TOO_LARGE\"}");
                return;
            }
            long id = extractJsonLong(body, "invoiceId", 0L);
            if (account) {
                Map.Entry<Integer, String> r = StudentAccount.payInvoice(sid, id, merchantName(FEE_MERCHANT),
                        extractJsonString(body, "walletPin"), extractJsonString(body, "requestId"),
                        System.currentTimeMillis() / 1000L);
                sendJson(exchange, r.getKey(), r.getValue());
                return;
            }
            FeeInvoices.Invoice invoice = FeeInvoices.find(id, sid);
            Map.Entry<Integer, String> refused = FeeInvoices.notPayable(invoice);
            if (refused != null) {
                sendJson(exchange, refused.getKey(), refused.getValue());
                return;
            }
            if (BankGateway.config() == null && !isSandboxGatewayEnabled()) {
                sendJson(exchange, 503, BANK_NOT_CONFIGURED);
                return;
            }
            sendNewOrder(exchange, DatabaseManager.createInvoiceOrder(invoice, merchantName(FEE_MERCHANT),
                    System.currentTimeMillis() / 1000L));
        });

        server.createContext("/api/admin/invoices", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/admin/invoices".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireStaff(exchange, DatabaseManager.ADMIN_ROLE, DatabaseManager.FINANCE_ROLE);
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                String query = exchange.getRequestURI().getRawQuery();
                String json = FeeInvoices.listForStaff(getQueryParam(query, "status"), getQueryParam(query, "q"),
                        java.time.LocalDate.now());
                sendJson(exchange, json == null ? 500 : 200, json != null ? json
                        : "{\"errorCode\":\"DB_ERROR\",\"message\":\"Máy chủ chưa đọc được danh sách đơn thu.\"}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            String action = extractJsonString(body, "action");
            boolean preview = "PREVIEW".equals(action);
            Map.Entry<Integer, String> r = preview || "CREATE".equals(action)
                    ? FeeInvoices.create(staff.username, staff.role, extractJsonString(body, "title"),
                            extractJsonString(body, "dueDate"), extractJsonString(body, "lines"), preview, java.time.LocalDate.now())
                    : "CANCEL".equals(action)
                    ? FeeInvoices.cancel(staff.username, staff.role, extractJsonLong(body, "invoiceId", 0L))
                    : FeeInvoices.error(400, "INVALID_ACTION", "Thao tác không hợp lệ.");
            sendJson(exchange, r.getKey(), r.getValue());
        });

        server.createContext("/bank/pay", exchange -> {
            BankGateway.Config bank = BankGateway.config();
            boolean known = bank != null && "/bank/pay".equals(exchange.getRequestURI().getPath());
            if (known && !"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendPaymentHtml(exchange, 405, bankPayPage(bank, null));
                return;
            }
            DatabaseManager.TopUpOrder order = known ? DatabaseManager.getTopUpOrder(
                    getQueryParam(exchange.getRequestURI().getQuery(), "order")) : null;
            sendPaymentHtml(exchange, order == null ? 404 : 200, bankPayPage(bank, order));
        });

        server.createContext("/api/payment-gateway/webhook", exchange -> {
            // Only the sandbox sends these notices; real money is read from the bank statement
            if (!isSandboxGatewayEnabled() || !"/api/payment-gateway/webhook".equals(exchange.getRequestURI().getPath())) {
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
                sendPaymentHtml(exchange, 404, sandboxBankPage(null, "Cổng thử nghiệm không bật."));
                return;
            }
            if ("/sandbox-bank/pay".equals(path)) {
                if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                    sendPaymentHtml(exchange, 405, sandboxBankPage(null, ""));
                    return;
                }
                DatabaseManager.TopUpOrder order = DatabaseManager.getTopUpOrder(
                        getQueryParam(exchange.getRequestURI().getQuery(), "order"));
                sendPaymentHtml(exchange, order == null ? 404 : 200, sandboxBankPage(order, ""));
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendPaymentHtml(exchange, 405, sandboxBankPage(null, ""));
                return;
            }
            String body = readBodyLimited(exchange, 256);
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("order=(" + DatabaseManager.TOPUP_ORDER_ID_PATTERN + ")").matcher(body == null ? "" : body.trim());
            if (!m.matches()) {
                sendPaymentHtml(exchange, 400, sandboxBankPage(null, "Yêu cầu không hợp lệ."));
                return;
            }
            Map.Entry<Integer, String> r = sandboxPayOrder(m.group(1), System.currentTimeMillis() / 1000L);
            String code = extractJsonString(r.getValue(), "errorCode");
            String notice = r.getKey() == 200 ? "Đã thanh toán (giả lập). Tiền đã vào số dư tài khoản, hãy quay lại ứng dụng."
                    : "ORDER_EXPIRED".equals(code) ? "Lệnh nạp đã hết hạn, hãy tạo lệnh mới."
                    : "ALREADY_PAID".equals(code) ? "Lệnh nạp này đã được thanh toán."
                    : "Không thanh toán được lệnh nạp này.";
            sendPaymentHtml(exchange, r.getKey(), sandboxBankPage(DatabaseManager.getTopUpOrder(m.group(1)), notice));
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

        // 8e. SQLite Explorer: download a masked copy of smartcard.db, not a backup (admin only)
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
                exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"smartcard-da-che.db\"");
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                exchange.sendResponseHeaders(200, bytes.length);
                try (java.io.OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            } catch (Exception e) {
                sendJson(exchange, 500, "{\"error\":\"Không thể tạo bản đã che của smartcard.db: " + escapeJson(e.getMessage()) + "\"}");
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
                String token = java.util.UUID.randomUUID().toString();
                long expiresAt = System.currentTimeMillis() + ADMIN_SESSION_TTL_MS;
                DatabaseManager.AdminUser admin;
                // Held with staffAccountAction, so a login under way cannot open a session with a role just taken away
                synchronized (activeAdminSessions) {
                    admin = DatabaseManager.authenticateAdmin(username.trim(), password);
                    if (admin != null) {
                        AdminSession session = new AdminSession(token, admin.username, admin.fullName, admin.role, expiresAt);
                        session.mustChangePassword = admin.mustChangePassword;
                        activeAdminSessions.put(token, session);
                    }
                }
                if (admin != null) {
                    clearAdminLoginFailures(throttleKey);
                    String resp = String.format(
                            "{\"status\":\"success\",\"message\":\"Đăng nhập thành công\","
                                    + "\"token\":\"%s\",\"expiresAt\":%d,\"mustChangePassword\":%b,\"admin\":{\"id\":%d,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"lastLogin\":\"%s\"}}",
                            token, expiresAt, admin.mustChangePassword, admin.id, escapeJson(admin.username), escapeJson(admin.fullName), escapeJson(admin.role), escapeJson(admin.lastLogin)
                    );
                    sendJson(exchange, 200, resp);
                } else {
                    recordAdminLoginFailure(throttleKey, System.currentTimeMillis());
                    sendJson(exchange, 401, "{\"status\":\"error\",\"message\":\"Sai tên đăng nhập hoặc mật khẩu, hoặc tài khoản đã bị khóa.\"}");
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
            AdminSession staff = requireStaff(exchange, DatabaseManager.STAFF_ROLES.toArray(new String[0]));
            if (staff == null) return;
            String resp = String.format(
                    "{\"authenticated\":true,\"username\":\"%s\",\"fullName\":\"%s\",\"role\":\"%s\",\"expiresAt\":%d,\"mustChangePassword\":%b}",
                    escapeJson(staff.username), escapeJson(staff.fullName), escapeJson(staff.role), staff.expiresAtMs,
                    staff.mustChangePassword
            );
            sendJson(exchange, 200, resp);
        });

        // 11a. Staff accounts: list, create, lock, change role, reset password. Accounts are locked, never deleted, so
        // the audit log keeps naming a real person
        server.createContext("/api/admin/accounts", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            if (!"/api/admin/accounts".equals(exchange.getRequestURI().getPath())) {
                sendJson(exchange, 404, "{\"error\":\"Endpoint not found\"}");
                return;
            }
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if ("GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 200, "{\"accounts\":" + DatabaseManager.getAllAdminAccountsJson() + "}");
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            Map.Entry<Integer, String> result = staffAccountAction(staff, readBody(exchange));
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 11a-2. Which lecturer account runs the attendance of a course; an empty username takes it back
        server.createContext("/api/admin/courses/lecturer", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireAdmin(exchange);
            if (staff == null) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            String body = readBody(exchange);
            DatabaseManager.StaffResult r = DatabaseManager.assignCourseLecturer(
                    extractJsonString(body, "courseCode").trim(), extractJsonString(body, "username"));
            if (r.ok) DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "ASSIGN_COURSE", "", r.message);
            Map.Entry<Integer, String> result = adminCardResult(r.status, r.message);
            sendJson(exchange, result.getKey(), result.getValue());
        });

        // 11b. Endpoint: Change authenticated staff member's own password
        server.createContext("/api/admin/change-password", exchange -> {
            if (handleCorsAndPreflight(exchange)) return;
            AdminSession staff = requireStaff(exchange, DatabaseManager.STAFF_ROLES.toArray(new String[0]));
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
            long retryAfterMs = challengeRetryAfterMs(clientIp(exchange), System.currentTimeMillis());
            if (retryAfterMs > 0) {
                long retrySec = (retryAfterMs + 999) / 1000;
                exchange.getResponseHeaders().set("Retry-After", String.valueOf(retrySec));
                sendJson(exchange, 429, "{\"ok\":false,\"errorCode\":\"TOO_MANY_REQUESTS\",\"message\":\"Đăng nhập quá nhiều lần. Thử lại sau "
                        + retrySec + " giây.\"}");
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
            // The same answer for every id: whether it has a card, and in which state, is told only to whoever
            // signs this challenge with that card (see verify-challenge)
            long nowMs = System.currentTimeMillis();
            pendingAuthChallenges.entrySet().removeIf(e -> nowMs > e.getValue().expiresAtMs);
            if (pendingAuthChallenges.size() >= MAX_PENDING_CHALLENGES) {
                sendJson(exchange, 503, "{\"ok\":false,\"errorCode\":\"SERVER_BUSY\",\"message\":\"Máy chủ đang bận. Vui lòng thử lại sau một phút.\"}");
                return;
            }

            byte[] idBytes = new byte[16];
            byte[] challengeBytes = new byte[16];
            SECURE_RANDOM.nextBytes(idBytes);
            SECURE_RANDOM.nextBytes(challengeBytes);
            String challengeId = bytesToHex(idBytes);
            pendingAuthChallenges.put(challengeId, new AuthChallenge(studentId, challengeBytes, nowMs + 60_000L));

            sendJson(exchange, 200, String.format(
                    "{\"ok\":true,\"challengeId\":\"%s\",\"studentId\":\"%s\",\"challengeHex\":\"%s\",\"expiresInSeconds\":60}",
                    escapeJson(challengeId), escapeJson(studentId), bytesToHex(challengeBytes)));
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
            byte[] sigBytes = hexToBytes(sigHex);
            boolean sigValid = verifyCardSignature(ch.studentId, ch.challengeBytes, sigBytes);
            String cardStatus = DatabaseManager.getCardStatus(ch.studentId);
            if (!sigValid) {
                if (cardStatus != null) {
                    DatabaseManager.recordApduTransaction(ch.studentId, "RSA_AUTH_FAILED", 0x0014,
                            "Đăng nhập bằng thẻ thất bại: thẻ không khớp với thẻ đã đăng ký", sigHex);
                }
                sendJson(exchange, 403, "{\"verified\":false,\"errorCode\":\"INVALID_RSA_SIGNATURE\",\"message\":\"Thẻ trên đầu đọc không khớp với thẻ đã đăng ký.\"}");
                return;
            }

            if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus) || "PIN_LOCKED".equals(cardStatus)) {
                sendJson(exchange, 403, "{\"verified\":false,\"errorCode\":\"CARD_" + cardStatus
                        + "\",\"message\":\"" + blockedCardMessage(cardStatus) + "\"}");
                return;
            }
            String canonicalId = DatabaseManager.resolveCanonicalStudentId(ch.studentId);
            if (canonicalId == null || canonicalId.isEmpty()) canonicalId = ch.studentId;
            DatabaseManager.CardPublicKeyRecord dbKey = getReaderCardPublicKey(canonicalId);
            String modHex = dbKey != null && dbKey.modulusHex != null ? dbKey.modulusHex : "";

            sendJson(exchange, 200, String.format(
                    "{\"verified\":true,\"authMode\":\"SERVER_ID_DB\",\"studentId\":\"%s\","
                            + "\"publicKeyModulusHex\":\"%s\",\"studentToken\":\"%s\","
                            + "\"message\":\"Xác thực thẻ thành công!\"}",
                    escapeJson(canonicalId), escapeJson(modHex), newStudentSession(canonicalId)));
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
                + ",\"pos\":" + posTerminalJson()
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
        virtualCardSlot = "";
        return simulatorStateJson();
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
            virtualCard.reloadWalletBalanceFromDatabase();
            virtualCard.reloadBorrowedBooksFromDatabase();
            virtualCard.reloadAcademicStatusFromDatabase();
        }
        tapEventId = System.currentTimeMillis();
        return logs;
    }

    static void syncActiveCardInfoToDatabase() {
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
        byte[] response = transmitToCard(cmdBytes);
        trackCardSession(cmdBytes, response);
        return response;
    }

    // What the bridge saw of the card's session. Every command to the card, from the phone, the console or the
    // bridge itself, goes through transmitApdu, so this follows the card: a SELECT ends the PIN session on the chip.
    private static boolean campusSelected;
    /**
     * Random code of the PIN session now open on the campus applet, or null. Only the phone whose VERIFY PIN opened it
     * is told the code, so another phone on the network cannot use the session.
     */
    private static String campusPinSession;
    private static long campusPinSessionTap = -1L;
    static final String PIN_SESSION_HEADER = "X-Pin-Session";

    private static void trackCardSession(byte[] cmd, byte[] response) {
        if (cmd == null || cmd.length < 2) return;
        boolean ok = extractSw(response) == 0x9000;
        if (cmd[0] == 0x00 && cmd[1] == (byte) 0xA4) {
            // The header, Lc and AID name the applet. The last byte is Le, which the app's SELECT leaves out
            byte[] campus = hexToBytes(SELECT_CAMPUS_HEX);
            int named = campus.length - 1;
            campusSelected = ok && cmd.length >= named
                    && Arrays.equals(Arrays.copyOf(cmd, named), Arrays.copyOf(campus, named));
            campusPinSession = null;
            return;
        }
        if (campusSelected && cmd[0] == (byte) 0x80 && cmd[1] == 0x10) {
            campusPinSession = ok ? newPinSessionCode() : null;
            campusPinSessionTap = tapEventId;
        }
    }

    static synchronized boolean campusSelectedOnReader() {
        return campusSelected;
    }

    /** True for a command javax.smartcardio reads as one whole APDU, with no bytes left over. */
    static boolean isWellFormedApdu(byte[] cmd) {
        if (cmd == null || cmd.length < 4) return false;
        try {
            new CommandAPDU(cmd);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String newPinSessionCode() {
        byte[] code = new byte[32];
        SECURE_RANDOM.nextBytes(code);
        return bytesToHex(code);
    }

    /** True for the code of the PIN session open, since its last SELECT, on the card now on the reader. */
    static synchronized boolean ownsCampusPinSession(String code) {
        return code != null && campusSelected && campusPinSession != null && campusPinSessionTap == tapEventId
                && MessageDigest.isEqual(campusPinSession.getBytes(StandardCharsets.US_ASCII),
                        code.trim().getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] transmitToCard(byte[] cmdBytes) {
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

    // ---- Online top-up. Real money arrives by bank transfer (BankGateway); the sandbox gateway below moves no real
    // money, is off unless switched on by hand, and never runs beside a configured bank account. ----

    private static final String BANK_NOT_CONFIGURED = "{\"ok\":false,\"errorCode\":\"BANK_NOT_CONFIGURED\",\"message\":"
            + "\"Máy chủ chưa được cấu hình tài khoản ngân hàng nhận tiền. Hãy liên hệ Quầy Tài vụ.\"}";

    private static final File PAYMENT_GATEWAY_FILE = new File("bridge-server/data/payment-gateway.properties");
    static final long GATEWAY_MAX_SKEW_SECONDS = 300L;
    static final String ONLINE_TOPUP_COUNTERPARTY = "Nạp online (cổng thử nghiệm)";
    private static final String GATEWAY_WEBHOOK_PATTERN = "\\{\"orderId\":\"(" + DatabaseManager.TOPUP_ORDER_ID_PATTERN
            + ")\",\"amount\":([0-9]{1,9}),\"gatewayTxnId\":\"([A-Z0-9]{8,40})\",\"status\":\"([A-Z]{1,16})\",\"paidAt\":([0-9]{1,12})\\}";
    private static final Object GATEWAY_LOCK = new Object();
    private static byte[] gatewaySecret;
    private static boolean sandboxGatewayEnabled;
    private static long lastCreditTs = -1L;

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
                    if (props.getProperty("sandbox.enabled") == null) props.setProperty("sandbox.enabled", "false");
                    StringWriter out = new StringWriter();
                    props.store(out, "HMAC key of the payment gateway webhook. Keep this file secret. "
                            + "sandbox.enabled=true turns on the test payment page, which moves no real money.");
                    File dir = PAYMENT_GATEWAY_FILE.getParentFile();
                    if (dir != null && !dir.exists() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
                    Files.write(PAYMENT_GATEWAY_FILE.toPath(), out.toString().getBytes(StandardCharsets.UTF_8));
                }
                sandboxGatewayEnabled = "true".equalsIgnoreCase(props.getProperty("sandbox.enabled", "false").trim());
                gatewaySecret = secret;
                return secret;
            } catch (Exception e) {
                throw new IllegalStateException("Payment gateway key unavailable: " + e.getMessage(), e);
            }
        }
    }

    static boolean isSandboxGatewayEnabled() {
        if (BankGateway.config() != null) return false;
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
            DatabaseManager.insertAdminAuditLog("payment-gateway", "GATEWAY",
                    r.order.payee.isEmpty() ? "ONLINE_TOPUP_PAID" : "BANK_PAYMENT_PAID", r.order.studentId,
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

    /** Chip time of a credit: never the same twice, so a credit can be found again in the chip log. */
    static synchronized long nextCreditTs() {
        if (lastCreditTs < 0) lastCreditTs = DatabaseManager.maxTopUpChipTs();
        lastCreditTs = Math.max(System.currentTimeMillis() / 1000L, lastCreditTs + 1);
        return lastCreditTs;
    }

    private static void sendNewOrder(HttpExchange exchange, DatabaseManager.TopUpOrderResult r) throws IOException {
        if (!r.ok) {
            sendJson(exchange, r.httpStatus, "{\"ok\":false,\"errorCode\":\"" + escapeJson(r.errorCode)
                    + "\",\"message\":\"" + escapeJson(r.message) + "\"}");
            return;
        }
        sendJson(exchange, 200, "{\"ok\":true,\"order\":" + topUpOrderJson(r.order) + "}");
    }

    /** What the payer writes in the transfer. The bridge finds the order by the id in it. */
    private static String transferContent(DatabaseManager.TopUpOrder o) {
        return (o.payee.isEmpty() ? "NAP " : "TT ") + o.orderId;
    }

    private static String topUpDescription(DatabaseManager.TopUpOrder o) {
        return (StudentAccount.isToCard(o.gatewayTxnId) ? "Chuyển từ tài khoản, lệnh " : "Nạp online, lệnh ") + o.orderId;
    }

    private static String topUpCounterparty(DatabaseManager.TopUpOrder o) {
        return StudentAccount.isToCard(o.gatewayTxnId) ? "Số dư tài khoản" : o.gatewayTxnId.startsWith("BANK-") ? "Nạp từ tài khoản ngân hàng" : ONLINE_TOPUP_COUNTERPARTY;
    }

    static String topUpOrderJson(DatabaseManager.TopUpOrder o) {
        String payPage = !"AWAITING_PAYMENT".equals(o.status) ? "" : BankGateway.config() != null ? "/bank/pay?order="
                : isSandboxGatewayEnabled() ? "/sandbox-bank/pay?order=" : "";
        return "{\"orderId\":\"" + escapeJson(o.orderId) + "\",\"amount\":" + o.amount
                + ",\"status\":\"" + escapeJson(o.status) + "\",\"createdAt\":" + o.createdAt
                + ",\"expiresAt\":" + o.expiresAt + ",\"paidAt\":" + o.paidAt + ",\"appliedAt\":" + o.appliedAt
                + ",\"txRef\":\"" + escapeJson(o.txRef) + "\",\"transferContent\":\"" + escapeJson(transferContent(o))
                + "\",\"payUrl\":\"" + (payPage.isEmpty() ? "" : payPage + escapeJson(o.orderId)) + "\"}";
    }

    /** "pendingAmount" (the account balance: paid, not on the card and not spent) and "unknownCount" fields for this student. */
    private static String topUpPendingFields(String sid) {
        long now = System.currentTimeMillis() / 1000L;
        long pending = Math.max(0, StudentAccount.balance(sid));
        int unknown = 0;
        for (DatabaseManager.TopUpOrder o : DatabaseManager.listTopUpOrders(sid, null, 200, now)) {
            if ("UNKNOWN".equals(o.status)) unknown++;
        }
        return "\"pendingAmount\":" + pending + ",\"unknownCount\":" + unknown;
    }

    private static Map.Entry<Integer, String> claimResult(int status, String errorCode, String message,
                                                          List<String> applied, int balance, String sid) {
        return Map.entry(status, "{\"ok\":" + errorCode.isEmpty() + ",\"errorCode\":\"" + escapeJson(errorCode)
                + "\",\"message\":\"" + escapeJson(message) + "\",\"applied\":[" + String.join(",", applied)
                + "],\"balanceAfter\":" + balance + "," + topUpPendingFields(sid) + "}");
    }

    // ---- POS at the service counter. Staff put one charge on it; the student puts the card on the POS and types the
    // wallet PIN there. The chip takes the money off and signs a receipt that only the registered key may verify. ----

    /** One charge on the POS. Its amount and payee never change; a new amount is a new charge. */
    static final class PosCharge {
        final String id;
        final String merchantName;
        final int amount;
        final String note;
        final String staff;
        final String staffRole;
        volatile long expiresMs;
        /** WAITING, PAID, CANCELLED, EXPIRED, REJECTED (too many wrong PINs or a forged receipt), UNKNOWN */
        volatile String status = "WAITING";
        volatile String message = "";
        volatile String studentId = "";
        volatile int balanceAfter = -1;
        volatile String txRef = "";
        volatile int wrongPins = 0;

        PosCharge(String id, String merchantName, int amount, String note, String staff, String staffRole, long expiresMs) {
            this.id = id;
            this.merchantName = merchantName;
            this.amount = amount;
            this.note = note;
            this.staff = staff;
            this.staffRole = staffRole;
            this.expiresMs = expiresMs;
        }
    }

    static final long POS_CHARGE_TTL_MS = 120_000L;
    static final int POS_MAX_WRONG_PINS = 3;
    private static PosCharge posCharge = null;

    private static Map.Entry<Integer, String> posError(int status, String code, String message) {
        return Map.entry(status, "{\"ok\":false,\"errorCode\":\"" + code + "\",\"message\":\"" + escapeJson(message) + "\"}");
    }

    /** A waiting charge past its time is over: the POS stops asking for a card. */
    private static void expirePosChargeIfDue() {
        PosCharge c = posCharge;
        if (c != null && "WAITING".equals(c.status) && System.currentTimeMillis() > c.expiresMs) {
            c.status = "EXPIRED";
            c.message = "Hết thời gian chờ thẻ, khoản thu đã hủy. Chưa trừ tiền.";
            cardWaits.remove(SLOT_POS);
        }
    }

    private static String posChargeJson(PosCharge c, boolean forStaff) {
        long left = Math.max(0L, (c.expiresMs - System.currentTimeMillis() + 999L) / 1000L);
        StringBuilder sb = new StringBuilder("{\"id\":\"").append(c.id)
                .append("\",\"merchantName\":\"").append(escapeJson(c.merchantName))
                .append("\",\"amount\":").append(c.amount)
                .append(",\"note\":\"").append(escapeJson(c.note))
                .append("\",\"status\":\"").append(c.status)
                .append("\",\"message\":\"").append(escapeJson(c.message))
                .append("\",\"expiresInSeconds\":").append("WAITING".equals(c.status) ? left : 0);
        if (forStaff) {
            sb.append(",\"createdBy\":\"").append(escapeJson(c.staff))
                    .append("\",\"studentId\":\"").append(escapeJson(c.studentId))
                    .append("\",\"balanceAfter\":").append(c.balanceAfter)
                    .append(",\"txRef\":\"").append(escapeJson(c.txRef)).append('"');
        }
        return sb.append('}').toString();
    }

    /** What staff see: the charge with its result, and which side the card is on. No PIN is ever part of it. */
    static synchronized String posStatusJson() {
        expirePosChargeIfDue();
        PosCharge c = posCharge;
        return "{\"ok\":true,\"charge\":" + (c == null ? "null" : posChargeJson(c, true))
                + ",\"cardSlot\":\"" + currentCardSlot() + "\"}";
    }

    /** What the POS shows the student: the charge, without the balance or the staff names. */
    private static synchronized String posTerminalJson() {
        expirePosChargeIfDue();
        PosCharge c = posCharge;
        return c == null ? "null" : posChargeJson(c, false);
    }

    static synchronized Map.Entry<Integer, String> startPosCharge(String staff, String staffRole, String merchantCode,
                                                                 int amount, String noteText) {
        expirePosChargeIfDue();
        if (posCharge != null && "WAITING".equals(posCharge.status)) {
            return posError(409, "POS_BUSY", "Máy POS đang chờ thu khoản " + DatabaseManager.formatVnd(posCharge.amount)
                    + ". Hủy khoản đó trước khi đặt khoản mới.");
        }
        String name = merchantName(merchantCode);
        if (name == null) return posError(400, "INVALID_MERCHANT", "Đơn vị thu không có trong danh mục.");
        if (amount < 1_000 || amount > 10_000_000 || amount % 1_000 != 0) {
            return posError(400, "INVALID_AMOUNT", "Số tiền phải là bội số 1.000 đ trong khoảng 1.000 - 10.000.000 đ.");
        }
        String note = (noteText == null ? "" : noteText).replaceAll("[\\p{Cntrl}<>\"'&\\\\]", " ").trim();
        if (note.length() > 120) note = note.substring(0, 120).trim();
        byte[] idBytes = new byte[6];
        SECURE_RANDOM.nextBytes(idBytes);
        PosCharge c = new PosCharge(bytesToHex(idBytes).toUpperCase(Locale.ROOT), name, amount, note, staff, staffRole,
                System.currentTimeMillis() + POS_CHARGE_TTL_MS);
        posCharge = c;
        // A card left on the POS by the last payment is not charged again: only a new tap pays the new charge
        takeVirtualCardFrom(SLOT_POS);
        cardWaits.put(SLOT_POS, new String[]{"Thu " + DatabaseManager.formatVnd(amount), String.valueOf(System.currentTimeMillis())});
        DatabaseManager.insertAdminAuditLog(staff, staffRole, "POS_CHARGE_STARTED", "",
                "Đặt khoản thu " + DatabaseManager.formatVnd(amount) + " lên máy POS (" + name + ", mã " + c.id + ")");
        return Map.entry(200, "{\"ok\":true,\"charge\":" + posChargeJson(c, true) + "}");
    }

    static synchronized Map.Entry<Integer, String> cancelPosCharge(String staff, String staffRole, String chargeId) {
        expirePosChargeIfDue();
        PosCharge c = posCharge;
        if (c == null || !c.id.equals(chargeId)) return posError(404, "NO_POS_CHARGE", "Không có khoản thu này trên máy POS.");
        if (!"WAITING".equals(c.status)) return posError(409, "POS_CHARGE_CLOSED", "Khoản thu đã kết thúc, không hủy được.");
        c.status = "CANCELLED";
        c.message = "Nhân viên đã hủy khoản thu. Chưa trừ tiền.";
        cardWaits.remove(SLOT_POS);
        takeVirtualCardFrom(SLOT_POS);
        DatabaseManager.insertAdminAuditLog(staff, staffRole, "POS_CHARGE_CANCELLED", "",
                "Hủy khoản thu " + DatabaseManager.formatVnd(c.amount) + " trên máy POS (mã " + c.id + ")");
        return Map.entry(200, "{\"ok\":true,\"charge\":" + posChargeJson(c, true) + "}");
    }

    /** Records a paid charge, takes it off the POS and gives back the answer for the POS. */
    private static Map.Entry<Integer, String> posPaid(PosCharge c, String sid, int before, int after, long chipTs,
                                                      String sigHex) {
        String txRef = DatabaseManager.generateBankTxRef(sid, false, chipTs, c.amount);
        String description = "Thanh toán tại máy POS" + (c.note.isEmpty() ? "" : ": " + c.note);
        DatabaseManager.recordWalletTransaction(sid, "DEBIT", c.amount, after, description, chipTs, sigHex, true,
                txRef, before, c.merchantName);
        DatabaseManager.updateCardWalletBalance(sid, after);
        c.status = "PAID";
        c.studentId = sid;
        c.balanceAfter = after;
        c.txRef = txRef;
        c.message = "Đã thu " + DatabaseManager.formatVnd(c.amount) + " từ thẻ " + sid + ".";
        cardWaits.remove(SLOT_POS);
        DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "POS_CHARGE_PAID", sid,
                "Trả " + DatabaseManager.formatVnd(c.amount) + " cho " + c.merchantName + " tại máy POS (mã " + c.id
                        + ", " + txRef + ", nhân viên " + c.staff + ")");
        return Map.entry(200, "{\"ok\":true,\"message\":\"" + escapeJson("Thanh toán thành công " + DatabaseManager.formatVnd(c.amount)
                + ". Số dư còn " + DatabaseManager.formatVnd(after) + ".") + "\",\"charge\":" + posChargeJson(c, false) + "}");
    }

    /**
     * The student pays the charge on the POS with the wallet PIN. chargeId is the charge the POS showed, so a charge
     * swapped while the PIN is typed is not paid. The chip takes the money off; the payment counts only with a
     * receipt that the registered wallet key of that student verifies.
     */
    static synchronized Map.Entry<Integer, String> posPay(String chargeId, String pinText) {
        expirePosChargeIfDue();
        PosCharge c = posCharge;
        if (c == null || !"WAITING".equals(c.status)) return posError(409, "NO_POS_CHARGE", "Máy POS chưa có khoản nào cần thu.");
        if (chargeId == null || !c.id.equals(chargeId.trim())) {
            return posError(409, "CHARGE_CHANGED", "Khoản cần thu vừa thay đổi. Hãy xem lại số tiền rồi nhập PIN.");
        }
        String slot = currentCardSlot();
        if (!"PHYSICAL".equals(slot) && !SLOT_POS.equals(slot)) {
            return posError(409, "CARD_NOT_ON_POS", "Hãy đặt thẻ sinh viên lên máy POS rồi nhập PIN Ví.");
        }
        String sid = readerStudentId();
        if (sid.isEmpty()) return posError(403, "CARD_NOT_ISSUED", "Thẻ trên máy POS chưa được phát hành cho sinh viên nào.");
        String cardStatus = DatabaseManager.getCardStatus(sid);
        if (cardStatus == null) return posError(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên.");
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return posError(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn, không thanh toán được.");
        }
        if (pinText == null || !pinText.matches(CARD_PIN_PATTERN)) {
            return posError(400, "WALLET_PIN_REQUIRED", "Nhập PIN Ví gồm 6 chữ số.");
        }
        byte[] pin = pinText.getBytes(StandardCharsets.UTF_8);
        long chipTs = -1L;
        int balance = -1;
        boolean paid = false;
        try {
            if (extractSw(transmitApdu(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                return posError(502, "WALLET_NOT_AVAILABLE", "Không đọc được ví trên thẻ.");
            }
            int pinSw = verifyWalletPinOnCard(pin);
            if (pinSw != 0x9000 && (pinSw & 0xFFF0) != 0x63C0 || pinSw == 0x63C0) {
                // The wallet is locked (or just got locked): no later PIN can pay this charge
                c.status = "REJECTED";
                c.message = "Ví trên thẻ đã bị khóa do nhập sai PIN, khoản thu đã hủy. Chưa trừ tiền.";
                cardWaits.remove(SLOT_POS);
                DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "POS_CHARGE_REJECTED", sid,
                        "Ví trên thẻ bị khóa khi trả tại máy POS, hủy khoản thu mã " + c.id);
                return posError(403, "WALLET_LOCKED", c.message);
            }
            if ((pinSw & 0xFFF0) == 0x63C0) {
                c.wrongPins++;
                if (c.wrongPins >= POS_MAX_WRONG_PINS) {
                    c.status = "REJECTED";
                    c.message = "Sai PIN Ví " + c.wrongPins + " lần, khoản thu đã hủy. Chưa trừ tiền.";
                    cardWaits.remove(SLOT_POS);
                    DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "POS_CHARGE_REJECTED", sid,
                            "Sai PIN Ví " + c.wrongPins + " lần tại máy POS, hủy khoản thu mã " + c.id);
                    return posError(403, "POS_CHARGE_REJECTED", c.message);
                }
                return posError(403, "WALLET_PIN_WRONG", "PIN Ví không đúng, thẻ còn " + (pinSw & 0x0F) + " lần thử.");
            }
            byte[] bal = transmitApdu(hexToBytes("8042000000"));
            if (extractSw(bal) != 0x9000 || bal.length < 6) {
                return posError(502, "WALLET_NOT_AVAILABLE", "Không đọc được số dư trên thẻ.");
            }
            balance = ByteBuffer.wrap(bal).getInt();
            if (balance < c.amount) {
                return posError(409, "INSUFFICIENT_FUNDS", "Số dư ví trên thẻ không đủ để trả "
                        + DatabaseManager.formatVnd(c.amount) + ".");
            }
            long ts = nextCreditTs();
            byte[] data = ByteBuffer.allocate(8).putInt(c.amount).putInt((int) ts).array();
            chipTs = ts;
            byte[] resp = transmitApdu(new CommandAPDU(0x80, 0x41, 0, 0, data, 256).getBytes());
            int sw = extractSw(resp);
            if (sw == 0x6F00) throw new IllegalStateException("answer lost");
            if (sw == 0x6985) {
                return posError(409, "INSUFFICIENT_FUNDS", "Thẻ từ chối trừ tiền: số dư không đủ. Chưa trừ tiền.");
            }
            if (sw != 0x9000) return posError(502, "CHIP_REFUSED", "Thẻ từ chối trừ tiền, số dư không đổi. " + readerSwMessage(sw));
            String sigHex = bytesToHex(stripSw(resp));
            int after = balance - c.amount;
            if (!verifyWalletReceiptOnServer(sid, false, c.amount, after, ts, sigHex)) {
                // Not a receipt of the registered card of this student: the payment is not counted
                c.status = "REJECTED";
                c.message = "Thẻ không trả biên lai hợp lệ, thanh toán không được ghi nhận.";
                cardWaits.remove(SLOT_POS);
                DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "POS_RECEIPT_INVALID", sid,
                        "Biên lai trừ tiền " + DatabaseManager.formatVnd(c.amount) + " không khớp khóa ví đã đăng ký (mã " + c.id + ")");
                return posError(403, "INVALID_RSA_SIGNATURE", c.message);
            }
            paid = true;
            return posPaid(c, sid, balance, after, ts, sigHex);
        } catch (Exception e) {
            if (chipTs < 0) return posError(502, "WALLET_NOT_AVAILABLE", "Lỗi khi đọc thẻ, chưa trừ tiền.");
            // The debit was sent and no signed answer came back. The wallet log carries no signature, so a card
            // could fake it: the payment is never counted from it. Finance checks it from the audit log.
            c.status = "UNKNOWN";
            c.message = "Mất kết nối thẻ khi đang trừ tiền, chưa biết kết quả. Chưa ghi nhận thanh toán; kiểm tra lịch sử ví của sinh viên trước khi thu lại.";
            cardWaits.remove(SLOT_POS);
            DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "POS_CHARGE_UNKNOWN", sid,
                    "Mất kết nối khi trừ " + DatabaseManager.formatVnd(c.amount) + " tại máy POS (mã " + c.id + ", giờ chip " + chipTs + ")");
            return posError(502, "RESULT_UNKNOWN", c.message);
        } finally {
            Arrays.fill(pin, (byte) 0);
            if (isCardOnReader()) transmitApdu(hexToBytes(SELECT_CAMPUS_HEX));
            // The card leaves the POS once it has paid, so it cannot pay the next charge without a new tap
            if (paid) takeVirtualCardFrom(SLOT_POS);
        }
    }

    /** The unit of the merchant list that collects the fees of FeeInvoices. */
    private static final String FEE_MERCHANT = "FINANCE_FEES";

    static String newAccountSalt() {
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        return bytesToHex(salt);
    }

    /** The student's card on the phone confirms its wallet PIN once; from then on the account is paid with that PIN alone. */
    static synchronized Map.Entry<Integer, String> activateAccountPin(String sid, String pinText) {
        if (DatabaseManager.isCardGone(sid)) {
            return posError(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn.");
        }
        if (!isCardOnReader() || !sid.equalsIgnoreCase(readerStudentId())) {
            return posError(409, "CARD_NOT_ON_READER", "Hãy áp thẻ sinh viên của bạn vào điện thoại rồi thử lại.");
        }
        if (pinText == null || !pinText.matches(CARD_PIN_PATTERN)) {
            return posError(400, "WALLET_PIN_REQUIRED", "Nhập PIN Ví gồm 6 chữ số.");
        }
        byte[] pin = pinText.getBytes(StandardCharsets.UTF_8);
        try {
            if (extractSw(transmitApdu(hexToBytes(SELECT_WALLET_HEX))) != 0x9000) {
                return posError(502, "WALLET_NOT_AVAILABLE", "Không đọc được ví trên thẻ.");
            }
            int sw = verifyWalletPinOnCard(pin);
            if ((sw & 0xFFF0) == 0x63C0 && sw != 0x63C0) {
                return posError(403, "WALLET_PIN_WRONG", "PIN Ví không đúng, thẻ còn " + (sw & 0x0F) + " lần thử.");
            }
            if (sw != 0x9000) return posError(403, "WALLET_LOCKED", "Ví trên thẻ đang bị khóa.");
            if (!StudentAccount.rememberPin(sid, pinText)) {
                return posError(500, "DB_ERROR", "Máy chủ chưa lưu được. Hãy thử lại.");
            }
            DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "ACCOUNT_PIN_SET", sid, "Dùng PIN Ví cho số dư tài khoản");
            return Map.entry(200, "{\"ok\":true,\"message\":\"Từ nay thanh toán bằng số dư tài khoản chỉ cần PIN Ví.\"}");
        } finally {
            Arrays.fill(pin, (byte) 0);
            if (isCardOnReader()) transmitApdu(hexToBytes(SELECT_CAMPUS_HEX));
        }
    }

    /**
     * Moves money from the account to the card on the phone. What does not reach the card stays in the account. Amount 0
     * only finds out, from the card's log, what became of earlier transfers whose answer was lost.
     */
    static synchronized Map.Entry<Integer, String> moveAccountToCard(String sid, int amount, String walletPin) {
        Map.Entry<Integer, String> opened = amount == 0 ? Map.entry(200, "")
                : StudentAccount.openTransfer(sid, amount, System.currentTimeMillis() / 1000L);
        if (opened.getKey() != 200) return opened;
        try {
            Map.Entry<Integer, String> r = claimTopUpOrders(sid, walletPin, opened.getValue());
            // The money moved, so the card has just accepted this PIN
            if (r.getKey() == 200 && r.getValue().contains("\"applied\":[{")) StudentAccount.rememberPin(sid, walletPin);
            return r;
        } finally {
            StudentAccount.dropFailedTransfers(sid);
        }
    }

    private static int verifyWalletPinOnCard(byte[] pin) {
        return extractSw(transmitApdu(new CommandAPDU(0x80, 0x10, 0, 0, pin).getBytes()));
    }

    /**
     * Puts the paid online top-ups of the student on their own card on the reader. Each order is credited with
     * a fresh issuer approval and becomes APPLIED only with a valid chip receipt. When the answer of a credit is
     * lost the order becomes UNKNOWN; the next claim looks for its chip time in the wallet log before trying again.
     */
    static synchronized Map.Entry<Integer, String> claimTopUpOrders(String studentId, String walletPin) {
        return claimTopUpOrders(studentId, walletPin, null);
    }

    private static List<DatabaseManager.TopUpOrder> paidOrders(String sid, String onlyOrderId, long now) {
        if (onlyOrderId == null) return DatabaseManager.listTopUpOrders(sid, "PAID", 50, now);
        DatabaseManager.TopUpOrder o = DatabaseManager.getTopUpOrder(onlyOrderId);
        return o != null && "PAID".equals(o.status) ? List.of(o) : List.of();
    }

    /** onlyOrderId: put just this paid order on the card, "" none (only settle unknown ones); null puts all of them. */
    private static synchronized Map.Entry<Integer, String> claimTopUpOrders(String studentId, String walletPin,
                                                                            String onlyOrderId) {
        String sid = studentId == null ? "" : studentId.trim();
        long now = System.currentTimeMillis() / 1000L;
        List<String> applied = new ArrayList<>();
        String cardStatus = DatabaseManager.getCardStatus(sid);
        if (cardStatus == null) return claimResult(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên.", applied, -1, sid);
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return claimResult(403, "CARD_NOT_ACTIVE", "Thẻ đã bị thu hồi hoặc hết hạn. Khoản đã thanh toán vẫn được giữ "
                    + "trên máy chủ, hãy liên hệ Quầy Tài vụ để cấp lại thẻ hoặc nhận hoàn tiền.", applied, -1, sid);
        }
        List<DatabaseManager.TopUpOrder> unknown = DatabaseManager.listTopUpOrders(sid, "UNKNOWN", 50, now);
        List<DatabaseManager.TopUpOrder> paid = paidOrders(sid, onlyOrderId, now);
        if (unknown.isEmpty() && paid.isEmpty()) {
            return claimResult(200, "", "Không có khoản nào chờ nạp vào thẻ.", applied, -1, sid);
        }
        if (!isCardOnReader() || !sid.equalsIgnoreCase(readerStudentId())) {
            return claimResult(409, "CARD_NOT_ON_READER", "Hãy đặt thẻ sinh viên của bạn lên đầu đọc rồi thử lại.", applied, -1, sid);
        }
        if (walletPin == null || !walletPin.matches(CARD_PIN_PATTERN)) {
            return claimResult(400, "WALLET_PIN_REQUIRED", "Cần PIN ví (6 chữ số) để nạp tiền vào thẻ.", applied, -1, sid);
        }
        byte[] pin = walletPin.getBytes(StandardCharsets.UTF_8);
        String applying = null;
        int balance = -1;
        String errorCode = "";
        String message = "";
        int status = 200;
        try {
            if (extractSw(transmitApdu(hexToBytes("00A404000AA00000006203010C070100"))) != 0x9000) {
                return claimResult(502, "WALLET_NOT_AVAILABLE", "Không đọc được ví trên thẻ.", applied, -1, sid);
            }
            byte[] mod = transmitApdu(hexToBytes("8013010000"));
            byte[] exp = transmitApdu(hexToBytes("8013020000"));
            DatabaseManager.CardPublicKeyRecord chipKey = extractSw(mod) == 0x9000 && extractSw(exp) == 0x9000
                    ? new DatabaseManager.CardPublicKeyRecord(bytesToHex(stripSw(mod)), bytesToHex(stripSw(exp))) : null;
            int pinSw = verifyWalletPinOnCard(pin);
            if ((pinSw & 0xFFF0) == 0x63C0) {
                return claimResult(403, "WALLET_PIN_WRONG", "PIN ví không đúng, còn " + (pinSw & 0x0F) + " lần thử.", applied, -1, sid);
            }
            if (pinSw != 0x9000) {
                return claimResult(403, "WALLET_LOCKED", "Ví trên thẻ đang bị khóa.", applied, -1, sid);
            }

            boolean reconciled = false;
            if (!unknown.isEmpty()) {
                byte[] log = transmitApdu(hexToBytes("8033000000"));
                byte[] data = extractSw(log) == 0x9000 ? stripSw(log) : new byte[0];
                int count = data.length > 0 ? Math.min(data[0] & 0xFF, (data.length - 1) / 7) : -1;
                long oldestTs = Long.MAX_VALUE;
                for (int i = 0; i < count; i++) {
                    oldestTs = ByteBuffer.wrap(data, 1 + i * 7 + 3, 4).getInt() & 0xFFFFFFFFL;
                }
                for (DatabaseManager.TopUpOrder o : unknown) {
                    if (count < 0) break;
                    boolean found = false;
                    for (int i = 0; i < count && !found; i++) {
                        int at = 1 + i * 7;
                        long ts = ByteBuffer.wrap(data, at + 3, 4).getInt() & 0xFFFFFFFFL;
                        found = data[at] == 0x05 && data[at + 2] == 0x40 && ts == o.chipTs;
                    }
                    if (found) {
                        String txRef = DatabaseManager.generateBankTxRef(sid, true, o.chipTs, o.amount);
                        DatabaseManager.recordReconciledTopUp(sid, o.amount, o.chipTs, txRef, topUpCounterparty(o),
                                topUpDescription(o) + " (đối soát nhật ký thẻ)");
                        if (DatabaseManager.transitionTopUpOrder(o.orderId, "UNKNOWN", "APPLIED", 0, txRef, now)) {
                            reconciled = true;
                            applied.add("{\"orderId\":\"" + o.orderId + "\",\"amount\":" + o.amount
                                    + ",\"txRef\":\"" + txRef + "\",\"reconciled\":true}");
                            DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "ONLINE_TOPUP_RECONCILED", sid,
                                    "Lệnh " + o.orderId + " đã có trên nhật ký thẻ: " + DatabaseManager.formatVnd(o.amount));
                        }
                    } else if (count < 10 || oldestTs < o.chipTs) {
                        // The log still covers that time and has no such credit: the chip never added it.
                        DatabaseManager.transitionTopUpOrder(o.orderId, "UNKNOWN", "PAID", 0, "", now);
                    }
                }
                paid = paidOrders(sid, onlyOrderId, now);
            }

            byte[] bal = transmitApdu(hexToBytes("8042000000"));
            if (extractSw(bal) != 0x9000 || bal.length < 6) {
                return claimResult(502, "WALLET_NOT_AVAILABLE", "Không đọc được số dư trên thẻ.", applied, -1, sid);
            }
            balance = ByteBuffer.wrap(bal).getInt();
            if (reconciled) DatabaseManager.updateCardWalletBalance(sid, balance);

            for (DatabaseManager.TopUpOrder o : paid) {
                if ((long) balance + o.amount > 50_000_000L) {
                    errorCode = "OVER_LIMIT";
                    message = "Số dư trên thẻ sẽ vượt hạn mức 50.000.000 đ. Khoản " + DatabaseManager.formatVnd(o.amount)
                            + " vẫn được giữ, hãy chi tiêu bớt rồi nạp tiếp.";
                    break;
                }
                long chipTs = nextCreditTs();
                if (!DatabaseManager.transitionTopUpOrder(o.orderId, "PAID", "APPLYING", chipTs, "", now)) continue;
                applying = o.orderId;
                if (verifyWalletPinOnCard(pin) != 0x9000) {
                    DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "PAID", 0, "", now);
                    applying = null;
                    errorCode = "WALLET_LOCKED";
                    message = "Ví trên thẻ không nhận PIN, chưa nạp thêm.";
                    break;
                }
                CreditApproval approval = approveCredit(BridgeServer::transmitApdu, o.amount, (int) chipTs);
                if (approval.data == null) {
                    // No credit command was sent: the money cannot have reached the chip.
                    DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "PAID", 0, "", now);
                    applying = null;
                    errorCode = "CHIP_REFUSED";
                    message = "Ví trên thẻ không nhận khóa phát hành của máy chủ, số dư không đổi. " + readerSwMessage(approval.sw);
                    break;
                }
                byte[] resp = transmitApdu(new CommandAPDU(0x80, 0x40, 0, 0, approval.data, 256).getBytes());
                int sw = extractSw(resp);
                if (sw == 0x6F00) {
                    DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "UNKNOWN", 0, "", now);
                    applying = null;
                    errorCode = "RESULT_UNKNOWN";
                    message = "Mất kết nối thẻ khi đang nạp. Hãy đặt lại thẻ và bấm Nạp vào thẻ: máy chủ sẽ đối soát, không nạp trùng.";
                    break;
                }
                if (sw != 0x9000) {
                    DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "PAID", 0, "", now);
                    applying = null;
                    errorCode = "CHIP_REFUSED";
                    message = "Thẻ từ chối nạp tiền, số dư không đổi.";
                    break;
                }
                byte[] sig = stripSw(resp);
                int after = balance + o.amount;
                byte[] receipt = buildCanonicalWalletReceipt((byte) 0x40, o.amount, after, (int) chipTs);
                boolean valid = (chipKey != null && verifyWithHexKey(chipKey.modulusHex, chipKey.exponentHex, receipt, sig))
                        || verifyWalletReceiptOnServer(sid, true, o.amount, after, chipTs, bytesToHex(sig));
                if (!valid) {
                    DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "UNKNOWN", 0, "", now);
                    applying = null;
                    errorCode = "RESULT_UNKNOWN";
                    message = "Thẻ không trả biên lai hợp lệ, chưa biết kết quả. Lần sau máy chủ sẽ đối soát với nhật ký thẻ.";
                    break;
                }
                String txRef = DatabaseManager.generateBankTxRef(sid, true, chipTs, o.amount);
                DatabaseManager.recordWalletTransaction(sid, "CREDIT", o.amount, after, topUpDescription(o),
                        chipTs, bytesToHex(sig), true, txRef, balance, topUpCounterparty(o));
                DatabaseManager.updateCardWalletBalance(sid, after);
                DatabaseManager.transitionTopUpOrder(o.orderId, "APPLYING", "APPLIED", 0, txRef, now);
                applying = null;
                DatabaseManager.insertAdminAuditLog(sid, "STUDENT", "ONLINE_TOPUP_APPLIED", sid,
                        "Nạp online " + DatabaseManager.formatVnd(o.amount) + " vào thẻ (lệnh " + o.orderId + ", " + txRef + ")");
                applied.add("{\"orderId\":\"" + o.orderId + "\",\"amount\":" + o.amount + ",\"txRef\":\"" + txRef
                        + "\",\"reconciled\":false}");
                balance = after;
            }
            if (errorCode.isEmpty()) {
                message = applied.isEmpty() ? "Không có khoản nào nạp được lúc này."
                        : "Đã nạp " + applied.size() + " khoản vào thẻ.";
            } else if (applied.isEmpty()) {
                status = "OVER_LIMIT".equals(errorCode) ? 409 : 502;
            }
            return claimResult(status, errorCode, message, applied, balance, sid);
        } catch (Exception e) {
            if (applying != null) DatabaseManager.transitionTopUpOrder(applying, "APPLYING", "UNKNOWN", 0, "", now);
            return claimResult(502, "RESULT_UNKNOWN", "Lỗi khi nạp vào thẻ, chưa biết kết quả của khoản đang nạp. "
                    + "Lần sau máy chủ sẽ đối soát, không nạp trùng.", applied, balance, sid);
        } finally {
            Arrays.fill(pin, (byte) 0);
            if (isCardOnReader()) transmitApdu(hexToBytes("00A404000AA00000006203010C060100"));
        }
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

    /** Transfer details of an order for the payer's banking app. It reloads itself until the money is found. */
    static String bankPayPage(BankGateway.Config bank, DatabaseManager.TopUpOrder order) {
        boolean waiting = order != null && "AWAITING_PAYMENT".equals(order.status)
                && order.expiresAt > System.currentTimeMillis() / 1000L;
        StringBuilder sb = new StringBuilder("<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'><title>Chuyển khoản ngân hàng</title>"
                + (waiting ? "<meta http-equiv='refresh' content='10'>" : "")
                + "<style>body{font-family:system-ui,sans-serif;background:#f1f5f9;margin:0;color:#0f172a}"
                + ".box{max-width:420px;margin:16px auto;background:#fff;border-radius:12px;padding:20px}"
                + "img{display:block;width:100%;max-width:300px;margin:0 auto;image-rendering:pixelated}"
                + "dt{color:#64748b;font-size:13px;margin-top:10px}dd{margin:2px 0 0;font-size:18px;font-weight:600;"
                + "overflow-wrap:anywhere;user-select:all}"
                + ".note{margin-top:16px;padding:10px;border-radius:8px;background:#eff6ff}</style></head><body><div class='box'>"
                + "<h2>Chuyển khoản ngân hàng</h2>");
        if (order == null) return sb.append("<p>Không tìm thấy lệnh thanh toán.</p></div></body></html>").toString();
        String amount = htmlEscape(DatabaseManager.formatVnd(order.amount));
        if (!waiting) {
            boolean expired = "AWAITING_PAYMENT".equals(order.status) || "EXPIRED".equals(order.status);
            sb.append("<div class='note'>").append(expired
                    ? "Lệnh đã hết hạn, đừng chuyển tiền cho lệnh này nữa. Nếu bạn đã chuyển, tiền vẫn được ghi nhận khi ngân hàng báo có."
                    : "Đã nhận " + amount + ". " + (order.payee.isEmpty()
                            ? "Tiền đã vào số dư tài khoản, hãy quay lại ứng dụng." : "Thanh toán cho " + htmlEscape(order.payee) + " thành công."))
                    .append("</div>");
            return sb.append("</div></body></html>").toString();
        }
        String content = transferContent(order);
        sb.append("<img alt='Mã VietQR' src='data:image/png;base64,")
                .append(qrPngBase64(BankGateway.vietQr(bank, order.amount, content))).append("'><dl>");
        String[][] rows = {{"Ngân hàng", bank.bankName}, {"Số tài khoản", bank.payToNumber},
                {"Chủ tài khoản", bank.accountName}, {"Số tiền", DatabaseManager.formatVnd(order.amount)},
                {"Nội dung chuyển khoản", content}, {"Thanh toán cho", order.payee}};
        for (String[] row : rows) {
            if (row[1].isEmpty()) continue;
            sb.append("<dt>").append(row[0]).append("</dt><dd>").append(htmlEscape(row[1])).append("</dd>");
        }
        return sb.append("</dl></div></body></html>").toString();
    }

    private static String qrPngBase64(String content) {
        try {
            Map<EncodeHintType, Object> hints = new LinkedHashMap<>();
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
            hints.put(EncodeHintType.MARGIN, 4);
            BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 600, 600, hints);
            java.awt.image.BufferedImage image = new java.awt.image.BufferedImage(matrix.getWidth(), matrix.getHeight(),
                    java.awt.image.BufferedImage.TYPE_BYTE_BINARY);
            for (int y = 0; y < matrix.getHeight(); y++) {
                for (int x = 0; x < matrix.getWidth(); x++) image.setRGB(x, y, matrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            javax.imageio.ImageIO.write(image, "png", out);
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (Exception e) {
            return ""; // the account details below the picture are enough to pay
        }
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
                    .append("</dd><dt>Nội dung chuyển khoản</dt><dd>").append(htmlEscape(transferContent(order)))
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

    private static void sendPaymentHtml(HttpExchange exchange, int status, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        exchange.getResponseHeaders().set("Content-Security-Policy",
                "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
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
        String balanceError = setBalanceOfNewChip(chip.campusKey.modulusHex, DatabaseManager.getCardWalletBalance(sid));
        if (balanceError != null) return writeError(502, balanceError);

        String serial = DatabaseManager.reissueCard(sid, DatabaseManager.generateCardSerial(sid),
                chip.campusKey.modulusHex, chip.campusKey.exponentHex,
                chip.walletKey.modulusHex, chip.walletKey.exponentHex, actor, role);
        if (serial == null) return writeError(500, "Đã ghi thẻ nhưng máy chủ chưa lưu được. Hãy bấm ghi lại.");
        // The new card has a new PUK; the virtual card takes the one in the DB
        String puk = chip.puk != null ? chip.puk : DatabaseManager.newPuk();
        if (!DatabaseManager.setCardPuk(sid, puk)) return writeError(500, "Đã ghi thẻ nhưng máy chủ chưa lưu được mã PUK. Hãy bấm ghi lại.");
        pendingChipPuk = null;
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
            try {
                sw = installIssuerKey(BridgeServer::transmitAndTraceInspect);
            } catch (CardException e) {
                sw = 0x6F00;
            }
            if (sw != 0x9000) return Personalised.failed(502, "Chưa ghi được khóa phát hành lên ví. " + readerSwMessage(sw));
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
                                                            String department, String avatarBase64,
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
        // The applet starts with money in it; only a bank top-up may put money in a wallet
        String balanceError = setBalanceOfNewChip(chip.campusKey.modulusHex, 0);
        if (balanceError != null) return adminCardResult(502, balanceError);

        int saved = DatabaseManager.upsertCardAtomic(sid, fullName, dob, className, department, DEFAULT_PIN,
                false, 85, 0, chip.campusKey.modulusHex, chip.campusKey.exponentHex, chip.cipherHex,
                true);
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
        if (avatarBase64 != null && !avatarBase64.trim().isEmpty()) {
            DatabaseManager.saveCardAvatarBase64(sid, avatarBase64.trim());
        }
        if (sid.equalsIgnoreCase(virtualCard.activeCardId)) {
            virtualCard.ephemeralIssuance = false;
            virtualCard.saveActiveKeyPairsToCache();
            virtualCard.persistAvatarIfNeeded();
            virtualCard.reloadWalletBalanceFromDatabase();
            virtualCard.reloadAcademicStatusFromDatabase();
        }
        DatabaseManager.insertAdminAuditLog(actor, role, "ISSUE_CARD", sid,
                "Phát hành thẻ mới: " + sid + " (" + fullName + ")");
        if (ISSUE_TARGET_VIRTUAL.equals(where)) {
            // The student logs in with it next. Before the new tap id, so the phone never takes it for a counter tap
            virtualCardSlot = SLOT_PHONE;
            cardWaits.remove(SLOT_PHONE);
        }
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

    /** START holds a paid order for a refund, COMPLETE records the transfer staff made, CANCEL gives the order back. */
    private static Map.Entry<Integer, String> refundAction(AdminSession staff, String body, long nowSeconds) {
        String orderId = extractJsonString(body, "orderId").trim();
        String action = extractJsonString(body, "action").trim();
        DatabaseManager.TopUpOrder order = DatabaseManager.getTopUpOrder(orderId);
        String sid = order != null ? order.studentId : "";
        Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), sid);
        if (denied != null) return denied;
        DatabaseManager.TopUpOrderResult r;
        String audit;
        switch (action) {
            case "START":
                r = DatabaseManager.startRefund(orderId, nowSeconds);
                audit = "TOPUP_REFUND_STARTED";
                break;
            case "COMPLETE":
                r = DatabaseManager.completeRefund(orderId, extractJsonString(body, "bankRef"), staff.username, nowSeconds);
                audit = "TOPUP_REFUNDED";
                break;
            case "CANCEL":
                r = DatabaseManager.cancelRefund(orderId, nowSeconds);
                audit = "TOPUP_REFUND_CANCELLED";
                break;
            default:
                return adminCardResult(400, "Thao tác không hợp lệ.");
        }
        if (!r.ok) return orderError(r);
        String ref = "COMPLETE".equals(action)
                ? ", mã chuyển trả " + extractJsonString(body, "bankRef").trim().toUpperCase(Locale.ROOT) : "";
        DatabaseManager.insertAdminAuditLog(staff.username, staff.role, audit, sid,
                r.message + " Lệnh " + orderId + ", " + DatabaseManager.formatVnd(r.order.amount) + ref);
        return adminCardResult(200, r.message);
    }

    private static Map.Entry<Integer, String> orderError(DatabaseManager.TopUpOrderResult r) {
        return Map.entry(r.httpStatus, "{\"ok\":false,\"errorCode\":\"" + escapeJson(r.errorCode)
                + "\",\"message\":\"" + escapeJson(r.message) + "\"}");
    }

    /** Closes a transfer that paid no order: RETURNED with the reference of the transfer back, OTHER with a note. */
    private static Map.Entry<Integer, String> handleBankTransferAction(AdminSession staff, String body, long nowSeconds) {
        String txnId = extractJsonString(body, "txnId").trim();
        String way = extractJsonString(body, "way").trim();
        String ref = extractJsonString(body, "bankRef").trim();
        String note = extractJsonString(body, "note").trim();
        if (!"RETURNED".equals(way) && !"OTHER".equals(way)) return adminCardResult(400, "Thao tác không hợp lệ.");
        Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), "");
        if (denied != null) return denied;
        DatabaseManager.TopUpOrderResult r = DatabaseManager.handleBankTransfer(txnId, "RETURNED".equals(way), ref, note,
                staff.username, nowSeconds);
        if (!r.ok) return orderError(r);
        DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "BANK_TRANSFER_HANDLED",
                r.order != null ? r.order.studentId : "", r.message + " Mã SePay " + txnId
                        + ("RETURNED".equals(way) ? ", mã chuyển trả " + ref.toUpperCase(Locale.ROOT) : "")
                        + (note.isEmpty() ? "" : ": " + note));
        return adminCardResult(200, r.message);
    }

    /** One action of the staff accounts screen. A new temporary password is in this answer only, never stored as text. */
    private static Map.Entry<Integer, String> staffAccountAction(AdminSession staff, String body) {
        String action = extractJsonString(body, "action").trim();
        String username = extractJsonString(body, "username").trim();
        String role = extractJsonString(body, "role").trim();
        Map.Entry<Integer, String> denied = adminPasswordError(staff, extractJsonString(body, "adminPassword"), "");
        if (denied != null) return denied;
        boolean create = "CREATE".equals(action);
        if (!create && username.equalsIgnoreCase(staff.username)) {
            return adminCardResult(409, "Không thể tự khóa, đổi vai trò hay đặt lại mật khẩu của chính mình ở đây. Để đổi mật khẩu, dùng nút Đổi mật khẩu.");
        }
        String temp = create || "RESET_PASSWORD".equals(action) ? temporaryPassword() : "";
        DatabaseManager.StaffResult r;
        synchronized (activeAdminSessions) {
            r = create ? DatabaseManager.createStaffAccount(username, extractJsonString(body, "fullName"), role, temp)
                    : DatabaseManager.updateStaffAccount(username, action, role, temp);
            if (r.ok) activeAdminSessions.values().removeIf(s -> s.username.equalsIgnoreCase(username));
        }
        if (!r.ok) return adminCardResult(r.status, r.message);
        DatabaseManager.insertAdminAuditLog(staff.username, staff.role, create ? "CREATE_ADMIN_ACCOUNT" : "STAFF_" + action, "",
                r.message + (create ? " Vai trò " + role + "." : ""));
        return Map.entry(200, "{\"ok\":true,\"message\":\"" + escapeJson(r.message) + "\""
                + (temp.isEmpty() ? "" : ",\"tempPassword\":\"" + temp + "\"") + "}");
    }

    /** 10 random characters without look-alikes (0/O, 1/l/I), because staff copy it by hand. */
    private static String temporaryPassword() {
        String chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        java.security.SecureRandom random = new java.security.SecureRandom();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 10; i++) sb.append(chars.charAt(random.nextInt(chars.length())));
        return sb.toString();
    }

    /** Error of a sensitive action whose password is not the staff member's own, logged for the card; null when it is. */
    static Map.Entry<Integer, String> adminPasswordError(AdminSession staff, String password, String sid) {
        if (DatabaseManager.verifyAdminPassword(staff.username, password)) return null;
        DatabaseManager.insertAdminAuditLog(staff.username, staff.role, "ADMIN_REAUTH_FAILED", sid,
                "Xác nhận mật khẩu thất bại" + (sid.isEmpty() ? "" : " khi thao tác trên thẻ " + sid));
        return adminCardResult(403, DatabaseManager.ADMIN_ROLE.equals(staff.role) ? "Mật khẩu quản trị không đúng."
                : "Mật khẩu xác nhận không đúng.");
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

    /**
     * True when the counter locked the card on the reader, so the student cannot reset its PIN. The DB has one flag for
     * this and for a PIN blocked by wrong tries; the card itself knows which it is.
     */
    private static boolean readerCardLockedAtCounter(String sid) {
        Map.Entry<Integer, String> refusal = pinResetCardError(sid);
        return refusal != null && "CARD_ADMIN_LOCKED".equals(extractJsonString(refusal.getValue(), "errorCode"));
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

    // ===== Issuer key: the wallet adds money only for a top-up the issuer signed =====

    private static final File ISSUER_KEY_FILE = new File("bridge-server/data/issuer-rsa.properties");
    private static KeyPair issuerKeyPair;

    /** Sends one APDU and returns the response with its status word. */
    interface ApduSender {
        byte[] send(byte[] command) throws CardException;
    }

    /** Data of a top-up the issuer approved (amount, time, signature), or the status word of the step that failed. */
    static final class CreditApproval {
        final int sw;
        final byte[] data;

        CreditApproval(int sw, byte[] data) {
            this.sw = sw;
            this.data = data;
        }
    }

    /** RSA-1024 key of the issuer, made on first use and kept in bridge-server/data so cards issued earlier still accept it. */
    static synchronized KeyPair issuerKey() {
        if (issuerKeyPair != null) return issuerKeyPair;
        try {
            if (ISSUER_KEY_FILE.isFile()) {
                Properties props = new Properties();
                props.load(new StringReader(new String(Files.readAllBytes(ISSUER_KEY_FILE.toPath()), StandardCharsets.UTF_8)));
                KeyFactory kf = KeyFactory.getInstance("RSA");
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(
                        Base64.getDecoder().decode(props.getProperty("private", ""))));
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(
                        Base64.getDecoder().decode(props.getProperty("public", ""))));
                issuerKeyPair = new KeyPair(pub, priv);
                return issuerKeyPair;
            }
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(1024);
            KeyPair kp = kpg.generateKeyPair();
            Properties props = new Properties();
            props.setProperty("public", Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
            props.setProperty("private", Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
            StringWriter out = new StringWriter();
            props.store(out, "Issuer RSA key that signs wallet top-ups. Keep this file secret.");
            File dir = ISSUER_KEY_FILE.getParentFile();
            if (dir != null && !dir.exists() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
            Files.write(ISSUER_KEY_FILE.toPath(), out.toString().getBytes(StandardCharsets.UTF_8));
            issuerKeyPair = kp;
            return kp;
        } catch (Exception e) {
            throw new IllegalStateException("Issuer key unavailable: " + e.getMessage(), e);
        }
    }

    /**
     * Gives the wallet applet, selected and with its PIN verified, the issuer public key once (INS 16 P1=01/02).
     * A wallet that already has one answers 6985 and keeps it. Returns 9000 or the status word that failed.
     */
    private static int installIssuerKey(ApduSender tx) throws CardException {
        RSAPublicKey pub = (RSAPublicKey) issuerKey().getPublic();
        byte[] mod = tx.send(new CommandAPDU(0x80, 0x16, 0x01, 0x00, extractRsaModulusBytes(pub)).getBytes());
        int sw = extractSw(mod);
        if (sw != 0x9000 && sw != 0x6985) return sw;
        byte[] exp = tx.send(new CommandAPDU(0x80, 0x16, 0x02, 0x00, pub.getPublicExponent().toByteArray()).getBytes());
        sw = extractSw(exp);
        return sw == 0x9000 || sw == 0x6985 ? 0x9000 : sw;
    }

    /**
     * Gets a fresh challenge from the wallet (INS 43) and signs challenge || amount || time with the issuer key.
     * The wallet must be selected with its PIN verified. A wallet issued without the issuer key gets it first.
     */
    static CreditApproval approveCredit(ApduSender tx, int amount, int ts) throws CardException {
        byte[] challengeCmd = new CommandAPDU(0x80, 0x43, 0x00, 0x00, 8).getBytes();
        byte[] challenge = tx.send(challengeCmd);
        if (extractSw(challenge) == 0x6985) {
            int sw = installIssuerKey(tx);
            if (sw != 0x9000) return new CreditApproval(sw, null);
            challenge = tx.send(challengeCmd);
        }
        int sw = extractSw(challenge);
        if (sw != 0x9000 || challenge.length != 8 + 2) return new CreditApproval(sw != 0x9000 ? sw : 0x6700, null);
        byte[] amountAndTime = ByteBuffer.allocate(8).putInt(amount).putInt(ts).array();
        try {
            Signature signer = Signature.getInstance("SHA1withRSA");
            signer.initSign(issuerKey().getPrivate());
            signer.update(challenge, 0, 8);
            signer.update(amountAndTime);
            byte[] signature = signer.sign();
            return new CreditApproval(0x9000, ByteBuffer.allocate(8 + signature.length)
                    .put(amountAndTime).put(signature).array());
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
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
     * Gives the chip that was just personalised the balance of its student. The wallet applet always starts with
     * 500,000, so the difference is credited or debited with the default wallet PIN. Does nothing when the key is
     * not the one of the chip on the PC/SC reader. Null when done, else the message for the admin.
     */
    private static synchronized String setBalanceOfNewChip(String campusModulusHex, int balance) {
        if (!cardReader.isAttached() || !isSameKey(
                new DatabaseManager.CardPublicKeyRecord(cardReader.campusModulusHex(), ""),
                new DatabaseManager.CardPublicKeyRecord(campusModulusHex, ""))) return null;
        try {
            if (extractSw(transmitAndTraceInspect(hexToBytes(SELECT_WALLET_HEX))) != 0x9000
                    || extractSw(cardCommand(0x10, 0x00, DEFAULT_PIN.getBytes(StandardCharsets.UTF_8))) != 0x9000) {
                return "Chưa đặt được số dư trên thẻ: không mở được ví bằng PIN mặc định.";
            }
            byte[] current = cardCommand(0x42, 0x00, new byte[0]);
            if (extractSw(current) != 0x9000 || current.length != 6) return "Chưa đọc được số dư trên thẻ.";
            int difference = balance - ByteBuffer.wrap(current).getInt();
            if (difference == 0) return null;
            int ts = (int) (System.currentTimeMillis() / 1000L);
            byte[] data = ByteBuffer.allocate(8).putInt(Math.abs(difference)).putInt(ts).array();
            if (difference > 0) {
                // Only a top-up signed by the issuer adds money to the wallet
                CreditApproval approval;
                try {
                    approval = approveCredit(BridgeServer::transmitAndTraceInspect, difference, ts);
                } catch (CardException e) {
                    approval = new CreditApproval(0x6F00, null);
                }
                if (approval.data == null) {
                    return "Chưa đặt được số dư trên thẻ: ví không nhận khóa phát hành. " + readerSwMessage(approval.sw);
                }
                data = approval.data;
            }
            int sw = extractSw(transmitAndTraceInspect(
                    new CommandAPDU(0x80, difference > 0 ? 0x40 : 0x41, 0, 0, data, 256).getBytes()));
            return sw == 0x9000 ? null : "Chưa đặt được số dư trên thẻ. " + readerSwMessage(sw);
        } finally {
            // Ends the wallet PIN session and goes back to the applet that is selected by default.
            if (cardReader.isAttached()) transmitAndTraceInspect(hexToBytes(SELECT_CAMPUS_HEX));
        }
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
    static String readerInputError(String action, String pin, String newPin, String puk, String[] profile) {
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
            if (newPin.equals(DEFAULT_PIN)) return DEFAULT_PIN_REFUSED;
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
        return WebPages.console();
    }

    static String buildSimulatorHtml() {
        return WebPages.cardWallet();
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

    /** Signs the student out everywhere, for a card that was revoked. */
    private static void endStudentSessions(String studentId) {
        String sid = studentId.trim().toUpperCase(Locale.ROOT);
        studentSessions.values().removeIf(session -> session.getKey().equals(sid));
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

    /**
     * Why the library refuses this loan or return, as {errorCode, message}, or null when it may be recorded. The same
     * rules as the counter: a listed book, free and not held to borrow it, and lent to this student to return it.
     */
    static String[] bookLoanRejection(DatabaseManager.BookRecord book, String studentId, boolean borrow) {
        if (book == null) return new String[]{"BOOK_NOT_FOUND", "Không tìm thấy sách trong thư viện."};
        boolean mine = book.borrowed && studentId.trim().equalsIgnoreCase(book.studentId);
        if (!borrow) {
            return mine ? null : new String[]{"NOT_BORROWER", "Bạn không đứng tên mượn cuốn sách này."};
        }
        if (mine) return new String[]{"ALREADY_BORROWED", "Bạn đang mượn cuốn sách này rồi."};
        if (book.borrowed) return new String[]{"BOOK_ON_LOAN", "Sách đang có người khác mượn."};
        if (DatabaseManager.libraryRequestHolding(book.bookCode, System.currentTimeMillis() / 1000L) != 0) {
            return new String[]{"BOOK_HELD", "Cuốn này đang được giữ cho một yêu cầu mượn."};
        }
        return null;
    }

    /** The script file name inside dir, or null when the name leads outside it. */
    static File scriptFileIn(File dir, String fileName) {
        try {
            File base = dir.getCanonicalFile();
            File f = new File(base, fileName).getCanonicalFile();
            return f.toPath().startsWith(base.toPath()) && !f.equals(base) ? f : null;
        } catch (IOException | java.nio.file.InvalidPathException e) {
            // A drive path joined onto the folder ("scripts\C:\...") is no name inside it
            return null;
        }
    }

    /**
     * Whose data the caller may see: "" for the admin (everyone), the student's own ID for a card session, or null
     * after the refusal is sent. staffRoles are the other staff roles whose job needs this endpoint.
     */
    static String requireViewer(HttpExchange exchange, String requestedStudentId, String... staffRoles) throws IOException {
        String staffToken = extractBearerToken(exchange);
        if (staffToken != null && activeAdminSessions.containsKey(staffToken)) {
            String[] allowed = Arrays.copyOf(staffRoles, staffRoles.length + 1);
            allowed[staffRoles.length] = DatabaseManager.ADMIN_ROLE;
            return requireStaff(exchange, allowed) == null ? null : "";
        }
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
     * Phone APDUs that only the issuer may send: PUK unblock, personalisation and wallet top-up. The admin
     * console sends them itself after its own checks, so a phone cannot set a PUK or approve money.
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

    private static final String DEFAULT_PIN_REFUSED = "Không dùng lại mã PIN mặc định 123456. Hãy chọn mã PIN khác.";

    /** True for a CHANGE PIN (INS 11, both applets) whose new PIN is the one every card is issued with. */
    static boolean setsDefaultPin(byte[] cmd) {
        if (cmd == null || cmd.length < 2 || (cmd[1] & 0xFF) != 0x11) return false;
        byte[] data;
        try {
            data = new CommandAPDU(cmd).getData();
        } catch (IllegalArgumentException e) {
            return false;
        }
        int at = data.length > 0 ? 1 + (data[0] & 0xFF) : 0;
        if (at == 0 || at >= data.length) return false;
        int end = Math.min(data.length, at + 1 + (data[at] & 0xFF));
        return DEFAULT_PIN.equals(new String(data, at + 1, end - at - 1, StandardCharsets.US_ASCII));
    }

    static boolean isIssuerOnlyApdu(byte[] cmd) {
        if (cmd == null || cmd.length < 2 || (cmd[0] & 0xFF) != 0x80) return false;
        int ins = cmd[1] & 0xFF;
        if (ins == 0x12 || ins == 0x16 || ins == 0x20 || ins == 0x22 || ins == 0x40 || ins == 0x43) {
            return true;
        }
        return ins == 0x13 && cmd.length >= 3 && (cmd[2] & 0xFF) == 0x00;
    }

    private static boolean hasValidAdminSession(HttpExchange exchange) {
        return hasStaffSession(exchange, DatabaseManager.ADMIN_ROLE);
    }

    /** Like requireStaff, for endpoints that also answer callers without a staff session: nothing is sent. */
    private static boolean hasStaffSession(HttpExchange exchange, String... roles) {
        long now = System.currentTimeMillis();
        activeAdminSessions.entrySet().removeIf(e -> now > e.getValue().expiresAtMs);
        String token = extractBearerToken(exchange);
        if (token == null || token.isEmpty()) return false;
        AdminSession session = activeAdminSessions.get(token);
        return session != null && now <= session.expiresAtMs && !session.mustChangePassword
                && Arrays.asList(roles).contains(session.role);
    }

    static final int ADMIN_LOGIN_MAX_FAILURES = 5;
    static final long ADMIN_LOGIN_LOCK_MS = 5 * 60_000L;
    /** username|remote address -> {failures in a row, locked until (ms)}. */
    private static final Map<String, long[]> adminLoginFailures = new java.util.concurrent.ConcurrentHashMap<>();

    static String adminLoginThrottleKey(HttpExchange exchange, String username) {
        return (username == null ? "" : username.trim().toLowerCase(Locale.ROOT)) + "|" + clientIp(exchange);
    }

    private static String clientIp(HttpExchange exchange) {
        try {
            return exchange.getRemoteAddress().getAddress().getHostAddress();
        } catch (Exception e) {
            return "";
        }
    }

    private static final int CHALLENGES_PER_MINUTE = 30;
    private static final int MAX_PENDING_CHALLENGES = 2000;
    /** Login challenges asked by each address: {start of its minute, requests in it}. */
    private static final ConcurrentHashMap<String, long[]> challengeRequests = new ConcurrentHashMap<>();

    /** Counts a login challenge request of this address; how long it must wait when over the limit, otherwise 0. */
    static long challengeRetryAfterMs(String ip, long nowMs) {
        challengeRequests.values().removeIf(w -> nowMs - w[0] >= 60_000L);
        long[] window = challengeRequests.compute(ip, (k, w) ->
                w == null ? new long[]{nowMs, 1} : new long[]{w[0], w[1] + 1});
        return window[1] <= CHALLENGES_PER_MINUTE ? 0 : window[0] + 60_000L - nowMs;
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

    /** Sends 403 and returns true when a lecturer reaches for a course not assigned to them. Read from the DB each time. */
    private static boolean refuseOtherCourse(HttpExchange exchange, AdminSession staff, String courseCode) throws IOException {
        if (!DatabaseManager.LECTURER_ROLE.equals(staff.role) || DatabaseManager.isCourseLecturer(courseCode, staff.username)) return false;
        sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"NOT_YOUR_COURSE\",\"message\":\"Bạn không được phân công học phần này.\"}");
        return true;
    }

    private static String courseOfSession(int sessionId) {
        DatabaseManager.AttendanceSession session = DatabaseManager.getAttendanceSessionById(sessionId);
        return session == null ? null : session.courseCode;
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
            sendJson(exchange, 403, "{\"status\":\"error\",\"errorCode\":\"PASSWORD_CHANGE_REQUIRED\",\"message\":\"Cần đổi mật khẩu tạm trước khi dùng console.\"}");
            return null;
        }
        return session;
    }

    /** Largest request body an endpoint reads. The biggest real one is a card form with its 8 KB photo. */
    static final int MAX_BODY_BYTES = 64 * 1024;

    /** Thrown after a 413 answer, so the handler stops without reading a body of any size into memory. */
    static final class BodyTooLargeException extends IOException {
        BodyTooLargeException() {
            super("request body too large");
        }
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        return readBody(exchange, MAX_BODY_BYTES);
    }

    private static String readBody(HttpExchange exchange, int maxBytes) throws IOException {
        String body = readBodyLimited(exchange, maxBytes);
        if (body == null) {
            sendJson(exchange, 413, "{\"errorCode\":\"BODY_TOO_LARGE\",\"message\":\"Dữ liệu gửi lên quá lớn.\"}");
            throw new BodyTooLargeException();
        }
        return body;
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    static String escapeJson(String s) {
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

    static byte[] buildCanonicalWalletReceipt(byte insCode, int amount, int newBalance, int tsInt) {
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

    static int parseIntSafe(String raw, int fallback) {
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
                case 5: typeLabel = "Nạp tiền ví"; break;
                case 6: typeLabel = "Thanh toán ví"; break;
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
                byte[] balResp = transmitAndTraceInspect(hexToBytes("8042000004"));
                if (extractSw(balResp) == 0x9000) {
                    byte[] balData = stripSw(balResp);
                    if (balData.length >= 4) {
                        walletBalance = ((long) (balData[0] & 0xFF) << 24)
                                | ((long) (balData[1] & 0xFF) << 16)
                                | ((long) (balData[2] & 0xFF) << 8)
                                | (balData[3] & 0xFF);
                    }
                }
                byte[] wLogResp = transmitAndTraceInspect(hexToBytes("8033000000"));
                if (extractSw(wLogResp) == 0x9000) {
                    walletLogsJson = appendChipLogsJson(stripSw(wLogResp));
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

    static byte[] extractRsaModulusBytes(RSAPublicKey pub) {
        byte[] mod = pub.getModulus().toByteArray();
        if (mod.length == 129 && mod[0] == 0) {
            mod = Arrays.copyOfRange(mod, 1, 129);
        }
        return mod;
    }

    static void syncVirtualCardPublicKeyToDb(boolean forceOverwrite) {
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

    static void syncVirtualWalletPublicKeyToDb(boolean forceOverwrite) {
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

    /** Name of a merchant in the list, or null. */
    static String merchantName(String code) {
        for (String[] m : PAYMENT_MERCHANTS) {
            if (m[0].equals(code)) return m[1];
        }
        return null;
    }

    static final String UNLISTED_PAYEE = "Đơn vị không có trong danh mục";

    static boolean isPaymentMerchantName(String name) {
        for (String[] m : PAYMENT_MERCHANTS) {
            if (name != null && m[1].equals(name.trim())) return true;
        }
        return false;
    }

    /**
     * SSPAY|1|code|name|amount|note, read by the app's MerchantPaymentQr. Amount 0 lets the payer type it. Null for a
     * merchant outside the list or an amount the wallet would refuse.
     */
    static String buildMerchantPaymentQr(String code, int amount, String note) {
        String name = merchantName(code);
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

    /**
     * A check-in counts only from the network of the PC in the classroom. The QR and the 6-digit code can be sent to
     * someone at home within seconds, and the app also reaches this PC from other networks over a VPN.
     */
    private static boolean classNetworkOnly(HttpExchange exchange) throws IOException {
        if (isOnClassNetwork(exchange)) return true;
        sendJson(exchange, 403, "{\"ok\":false,\"errorCode\":\"NOT_ON_CLASS_NETWORK\",\"message\":"
                + "\"Chỉ điểm danh được khi điện thoại dùng chung mạng Wi-Fi của lớp học. Hãy kết nối Wi-Fi của lớp rồi thử lại.\"}");
        return false;
    }

    private static boolean isOnClassNetwork(HttpExchange exchange) {
        try {
            InetAddress remote = exchange.getRemoteAddress().getAddress();
            if (remote.isLoopbackAddress()) return true; // USB cable (adb reverse) or the emulator on this PC
            InetAddress own = exchange.getLocalAddress().getAddress();
            java.net.NetworkInterface nic = java.net.NetworkInterface.getByInetAddress(own);
            if (nic == null || nic.isPointToPoint()) return false;
            for (java.net.InterfaceAddress address : nic.getInterfaceAddresses()) {
                if (own.equals(address.getAddress())) return sameLan(remote, own, address.getNetworkPrefixLength());
            }
        } catch (Exception e) {
            System.err.println("[Attendance] Cannot tell the client's network: " + e.getMessage());
        }
        return false;
    }

    /** Both are private IPv4 addresses in one subnet. A Tailscale address (100.64.0.0/10) is not a private one here. */
    static boolean sameLan(InetAddress remote, InetAddress own, int prefixLength) {
        if (!(remote instanceof java.net.Inet4Address) || !(own instanceof java.net.Inet4Address)
                || !remote.isSiteLocalAddress() || !own.isSiteLocalAddress()
                || prefixLength < 1 || prefixLength > 32) return false;
        int mask = -1 << (32 - prefixLength);
        return (java.nio.ByteBuffer.wrap(remote.getAddress()).getInt() & mask)
                == (java.nio.ByteBuffer.wrap(own.getAddress()).getInt() & mask);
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

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }
}
