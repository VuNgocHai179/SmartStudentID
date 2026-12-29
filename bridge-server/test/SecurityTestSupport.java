import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Locale;

/**
 * Shared helpers of the security acceptance suite. Each case drives the bridge the way an attacker or a user
 * would: HTTP requests to the real endpoints and APDUs to the virtual card behind them.
 */
final class SecurityTestSupport {
    static final String SID = "TEST01";
    static final String OTHER = "TEST02";
    static final String INFO = "TEST01|Test Student|01/01/2003|CT7C|CNTT";
    static final String OTHER_INFO = "TEST02|Other Student|02/02/2003|CT7C|CNTT";
    static final String SELECT_CAMPUS = "00A404000AA00000006203010C060100";
    static final String SELECT_WALLET = "00A404000AA00000006203010C070100";
    static final String VERIFY_123456 = "8010000006313233343536";
    static final String STAFF_PASSWORD = "Staff-Pass-1";

    static VirtualSmartCardEmulator card;
    private static com.sun.net.httpserver.HttpServer httpServer;

    private SecurityTestSupport() {
    }

    // ---- bridge internals -------------------------------------------------------------------------------------

    static Field field(String name) throws Exception {
        Field f = BridgeServer.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    static Object call(String name) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod(name);
        m.setAccessible(true);
        return m.invoke(null);
    }

    /** Starts the bridge on a fresh database in the working directory, as run-security-tests.bat sets it up. */
    static void startBridge() throws Exception {
        if (new File("bridge-server/data/smartcard.db").exists()) {
            throw new IllegalStateException("Refusing to run against an existing smartcard.db");
        }
        new File("bridge-server/data").mkdirs();
        // The top-up cases pay through the sandbox gateway, which is off unless switched on
        java.nio.file.Files.write(java.nio.file.Paths.get("bridge-server/data/payment-gateway.properties"),
                "sandbox.enabled=true\n".getBytes(StandardCharsets.UTF_8));
        DatabaseManager.initDatabase();
        field("dbInitialized").set(null, true);
        card = (VirtualSmartCardEmulator) field("virtualCard").get(null);
    }

    /** What every case starts from: no PC/SC reader, the virtual card on the reader. */
    static void resetReader() throws Exception {
        ((CardReader) field("cardReader").get(null)).detach();
        field("virtualCardInserted").set(null, true);
    }

    /** A fresh card row for sid in the DB with this default PIN, and the virtual card forgets what it held. */
    static void newCard(String sid, String pin) throws Exception {
        card.clearPersistedEeprom(sid);
        exec("DELETE FROM enrollments WHERE student_id = '" + sid + "'");
        exec("DELETE FROM cards WHERE student_id = '" + sid + "'");
        for (Field f : card.getClass().getDeclaredFields()) {
            if (f.getName().startsWith("perCard")) {
                f.setAccessible(true);
                ((java.util.Map<?, ?>) f.get(card)).remove(sid);
            }
        }
        int res = DatabaseManager.upsertCardAtomic(sid, sid.equals(SID) ? "Test Student" : "Other Student",
                "01/01/2003", "CT7C", "CNTT", pin, false, 77, 3, "", "", "", true);
        if (res != 1) throw new AssertionError("could not create card " + sid);
    }

    /** Puts the card of sid on the reader. */
    static void mount(String sid, String info) throws Exception {
        card.loadSnapshot(sid, info, "");
        card.applyLockState(DatabaseManager.isCardLocked(sid)
                || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(sid)));
        Method m = BridgeServer.class.getDeclaredMethod("syncActiveCardInfoToDatabase");
        m.setAccessible(true);
        m.invoke(null);
    }

    /** The usual start of a case: SID has a fresh card with PIN 123456 and it is on the reader. */
    static void freshStudentCard() throws Exception {
        resetReader();
        newCard(SID, "123456");
        mount(SID, INFO);
    }

    // ---- HTTP -----------------------------------------------------------------------------------------------------

    static int port() throws Exception {
        if (httpServer == null) {
            httpServer = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            BridgeServer.registerEndpoints(httpServer);
            httpServer.start();
        }
        return httpServer.getAddress().getPort();
    }

    /** "status|body" of a JSON request to the bridge. */
    static String http(String method, String path, String body, String authorization) throws Exception {
        return request(method, path, body, authorization, "application/json", null);
    }

    /** "status|body" of a request with any content type and extra headers (name, value, name, value...). */
    static String request(String method, String path, String body, String authorization, String contentType,
                          String[] headers) throws Exception {
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + port() + path).openConnection();
        c.setRequestMethod(method);
        if (authorization != null) c.setRequestProperty("Authorization", authorization);
        if (headers != null) {
            for (int i = 0; i + 1 < headers.length; i += 2) c.setRequestProperty(headers[i], headers[i + 1]);
        }
        if (body != null) {
            c.setDoOutput(true);
            if (contentType != null) c.setRequestProperty("Content-Type", contentType);
            try (java.io.OutputStream os = c.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
        }
        // The request is noted before its answer, so a connection the server drops still shows what was sent
        note("HTTP " + method + " " + path + (authorization == null ? "" : "  [" + authorization.split(" ")[0] + " ...]")
                + (body == null ? "" : "\n  > " + cut(body, 300)));
        int code;
        try {
            code = c.getResponseCode();
        } catch (java.io.IOException e) {
            note("  < (không có trả lời: " + e + ")");
            throw e;
        }
        java.io.InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        String text = in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        note("  < " + code + " " + cut(text, 400));
        return code + "|" + text;
    }

    /** A response header of a GET, or "" when it is absent. */
    static String header(String path, String name) throws Exception {
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + port() + path).openConnection();
        c.getResponseCode();
        String v = c.getHeaderField(name);
        return v == null ? "" : v;
    }

    /** A student session for sid, as /api/auth/verify-challenge hands it out after a card login. */
    static String studentAuth(String sid) {
        return "Bearer " + BridgeServer.newStudentSession(sid);
    }

    /** A staff account with this role and password STAFF_PASSWORD, logged in. */
    static String staffAuth(String role) throws Exception {
        String user = "sec_" + role.toLowerCase(Locale.ROOT);
        exec("DELETE FROM admin_accounts WHERE username = '" + user + "'");
        String salt = DatabaseManager.generateSalt();
        exec("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('" + user + "', '"
                + DatabaseManager.hashPassword(STAFF_PASSWORD, salt) + "', '" + salt + "', 'Cán bộ thử', '" + role + "')");
        String login = http("POST", "/api/auth/admin-login",
                "{\"username\":\"" + user + "\",\"password\":\"" + STAFF_PASSWORD + "\"}", null);
        if (!login.startsWith("200|")) throw new AssertionError("staff login failed: " + login);
        return "Bearer " + between(login, "\"token\":\"", "\"");
    }

    /** "403 PIN_REQUIRED" style summary of a "status|body" answer. */
    static String brief(String response) {
        int bar = response.indexOf('|');
        String status = bar < 0 ? response : response.substring(0, bar);
        String body = bar < 0 ? "" : response.substring(bar + 1);
        String code = jsonString(body, "errorCode");
        if (code.isEmpty()) code = jsonString(body, "error");
        if (code.isEmpty() && body.contains("\"sw\":\"")) code = "SW " + jsonString(body, "sw");
        return code.isEmpty() ? status : status + " " + code;
    }

    static String jsonString(String json, String key) {
        String k = "\"" + key + "\":\"";
        int i = json.indexOf(k);
        if (i < 0) return "";
        int s = i + k.length();
        int e = json.indexOf('"', s);
        return e < 0 ? "" : json.substring(s, e);
    }

    // ---- card -----------------------------------------------------------------------------------------------------

    /** Hex answer of the virtual card to a command sent straight to it, past the bridge's checks. */
    static String apdu(String hexCommand) {
        String answer = hex(card.processApdu(bytes(hexCommand)));
        note("CHIP > " + cut(hexCommand, 120) + "\n  < " + cut(answer, 120));
        return answer;
    }

    /** The status word of a hex card answer. */
    static String sw(String response) {
        return response.length() < 4 ? response : response.substring(response.length() - 4);
    }

    /** POST /api/apdu as the phone sends it. */
    static String phoneApdu(String hexCommand, String authorization) throws Exception {
        return http("POST", "/api/apdu", "{\"apdu\":\"" + hexCommand + "\"}", authorization);
    }

    /** POST /api/apdu from the phone holding this PIN session, the one its VERIFY PIN was answered with. */
    static String phoneApduInPinSession(String hexCommand, String pinSession) throws Exception {
        return request("POST", "/api/apdu", "{\"apdu\":\"" + hexCommand + "\"}", null, "application/json",
                new String[]{"X-Pin-Session", pinSession});
    }

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b & 0xFF));
        return sb.toString();
    }

    static byte[] bytes(String hexText) {
        byte[] out = new byte[hexText.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hexText.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    static String hexUtf8(String s) {
        return hex(s.getBytes(StandardCharsets.UTF_8));
    }

    // ---- database ------------------------------------------------------------------------------------------------

    static void exec(String sql) throws Exception {
        try (Connection c = DatabaseManager.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.executeUpdate();
        }
    }

    /** First column of the first row, or null. */
    static String query(String sql) throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    static String between(String text, String start, String end) {
        int i = text.indexOf(start);
        if (i < 0) throw new AssertionError("missing " + start + " in " + text);
        i += start.length();
        return text.substring(i, text.indexOf(end, i));
    }

    // ---- assertions ---------------------------------------------------------------------------------------------

    static void expect(String text, String... parts) {
        for (String part : parts) {
            if (!text.contains(part)) throw new AssertionError("mong đợi \"" + part + "\" trong " + cut(text));
        }
    }

    static void expectNot(String text, String part) {
        if (text.contains(part)) throw new AssertionError("không được có \"" + part + "\" trong " + cut(text));
    }

    static void expectEquals(String expected, String actual) {
        if (!String.valueOf(expected).equals(String.valueOf(actual))) {
            throw new AssertionError("mong đợi " + expected + " nhưng là " + actual);
        }
    }

    static void expectTrue(String what, boolean ok) {
        if (!ok) throw new AssertionError("mong đợi: " + what);
    }

    /** What a case sent and got back, shown with its result as evidence. */
    static final StringBuilder EVIDENCE = new StringBuilder();

    static void note(String line) {
        if (EVIDENCE.length() < 20000) EVIDENCE.append(line).append('\n');
    }

    static String cut(String s, int max) {
        if (s == null) return "null";
        String one = s.replace("\r", " ").replace("\n", " ");
        return one.length() > max ? one.substring(0, max) + "… (" + s.length() + " ký tự)" : one;
    }

    static String cut(String s) {
        return s == null ? "null" : s.length() > 300 ? s.substring(0, 300) + "…" : s;
    }
}
