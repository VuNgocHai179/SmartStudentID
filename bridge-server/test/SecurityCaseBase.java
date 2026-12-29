/**
 * Base of the case groups, so their cases read as tc(...), expect(...), http(...) without class prefixes.
 * Java has no static import from the default package, so the groups extend this class instead.
 */
abstract class SecurityCaseBase {
    static final String VALID = SecurityAcceptanceTest.VALID;
    static final String ATTACK = SecurityAcceptanceTest.ATTACK;
    static final String SID = SecurityTestSupport.SID;
    static final String OTHER = SecurityTestSupport.OTHER;
    static final String INFO = SecurityTestSupport.INFO;
    static final String OTHER_INFO = SecurityTestSupport.OTHER_INFO;
    static final String SELECT_CAMPUS = SecurityTestSupport.SELECT_CAMPUS;
    static final String SELECT_WALLET = SecurityTestSupport.SELECT_WALLET;
    static final String VERIFY_123456 = SecurityTestSupport.VERIFY_123456;
    static final String STAFF_PASSWORD = SecurityTestSupport.STAFF_PASSWORD;

    static void tc(String id, String mechanism, String where, String kind, String scenario, String expected,
                   SecurityAcceptanceTest.Case body) {
        SecurityAcceptanceTest.tc(id, mechanism, where, kind, scenario, expected, body);
    }

    static SecurityAcceptanceTest.Seen seen(String actual, String data) {
        return SecurityAcceptanceTest.seen(actual, data);
    }

    static VirtualSmartCardEmulator card() {
        return SecurityTestSupport.card;
    }

    static void freshStudentCard() throws Exception { SecurityTestSupport.freshStudentCard(); }
    static void newCard(String sid, String pin) throws Exception { SecurityTestSupport.newCard(sid, pin); }
    static void mount(String sid, String info) throws Exception { SecurityTestSupport.mount(sid, info); }
    static String http(String method, String path, String body, String auth) throws Exception {
        return SecurityTestSupport.http(method, path, body, auth);
    }
    static String request(String method, String path, String body, String auth, String contentType, String[] headers)
            throws Exception {
        return SecurityTestSupport.request(method, path, body, auth, contentType, headers);
    }
    static String header(String path, String name) throws Exception { return SecurityTestSupport.header(path, name); }
    static String studentAuth(String sid) { return SecurityTestSupport.studentAuth(sid); }
    static String staffAuth(String role) throws Exception { return SecurityTestSupport.staffAuth(role); }
    static String brief(String response) { return SecurityTestSupport.brief(response); }
    static String jsonString(String json, String key) { return SecurityTestSupport.jsonString(json, key); }
    static String apdu(String hexCommand) { return SecurityTestSupport.apdu(hexCommand); }
    static String sw(String response) { return SecurityTestSupport.sw(response); }
    static String phoneApdu(String hexCommand, String auth) throws Exception { return SecurityTestSupport.phoneApdu(hexCommand, auth); }
    static String phoneApduInPinSession(String hexCommand, String pinSession) throws Exception { return SecurityTestSupport.phoneApduInPinSession(hexCommand, pinSession); }
    static String hex(byte[] b) { return SecurityTestSupport.hex(b); }
    static byte[] bytes(String h) { return SecurityTestSupport.bytes(h); }
    static String hexUtf8(String s) { return SecurityTestSupport.hexUtf8(s); }
    static void exec(String sql) throws Exception { SecurityTestSupport.exec(sql); }
    static String query(String sql) throws Exception { return SecurityTestSupport.query(sql); }
    static String between(String t, String a, String b) { return SecurityTestSupport.between(t, a, b); }
    static java.lang.reflect.Field field(String name) throws Exception { return SecurityTestSupport.field(name); }
    static Object call(String name) throws Exception { return SecurityTestSupport.call(name); }
    static void expect(String text, String... parts) { SecurityTestSupport.expect(text, parts); }
    static void expectNot(String text, String part) { SecurityTestSupport.expectNot(text, part); }
    static void expectEquals(String e, String a) { SecurityTestSupport.expectEquals(e, a); }
    static void expectTrue(String what, boolean ok) { SecurityTestSupport.expectTrue(what, ok); }
}
