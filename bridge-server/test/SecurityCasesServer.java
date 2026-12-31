import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** D. Gia cố máy chủ cầu nối */
final class SecurityCasesServer extends SecurityCaseBase {
    private SecurityCasesServer() {
    }

    private static final String PAD_70K = "A".repeat(70 * 1024);
    private static final String EVIL_ORIGIN = "https://evil.example";

    static void run() throws Exception {
        SecurityAcceptanceTest.group("D. Gia cố máy chủ cầu nối");
        bodyLimit();
        sqlExplorer();
        scriptPath();
        secretsAtRest();
        privacy();
        cors();
        paymentPages();
        posPay();
        apduTrace();
        chipTools();
    }

    // ---- 1. request body limit ----------------------------------------------------------------------------------

    private static void bodyLimit() {
        tc("D-01", "Giới hạn thân yêu cầu 64 KB", "BridgeServer readBody (MAX_BODY_BYTES) POST /api/apdu", VALID,
                "Gửi lệnh SELECT kèm phần đệm 60 KB (dưới giới hạn)", "200, SW 9000", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\",\"pad\":\""
                            + PAD_70K.substring(0, 60 * 1024) + "\"}", null);
                    expect(r, "200|", "\"sw\":\"9000\"");
                    return seen(brief(r), "Lệnh tới thẻ và được ghi vào nhật ký APDU");
                });
        tc("D-02", "Giới hạn thân yêu cầu 64 KB", "BridgeServer readBody (MAX_BODY_BYTES) POST /api/apdu", ATTACK,
                "Gửi lệnh APDU kèm phần đệm 70 KB", "413 BODY_TOO_LARGE, lệnh không tới thẻ", () -> {
                    freshStudentCard();
                    long before = traceSeq();
                    String r = http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\",\"pad\":\"" + PAD_70K + "\"}", null);
                    expect(r, "413|", "BODY_TOO_LARGE");
                    expectEquals(String.valueOf(before), String.valueOf(traceSeq()));
                    return seen(brief(r), "Nhật ký APDU không có lệnh mới (seq vẫn " + before + ")");
                });
        tc("D-03", "Giới hạn thân yêu cầu 64 KB", "BridgeServer readBody POST /api/auth/admin-login", ATTACK,
                "Đăng nhập cán bộ với mật khẩu đúng nhưng thân 70 KB", "413 BODY_TOO_LARGE, không mở phiên", () -> {
                    staffAuth("DEV"); // creates sec_dev with STAFF_PASSWORD
                    int before = adminSessions().size();
                    String r = http("POST", "/api/auth/admin-login", "{\"username\":\"sec_dev\",\"password\":\""
                            + STAFF_PASSWORD + "\",\"pad\":\"" + PAD_70K + "\"}", null);
                    expect(r, "413|", "BODY_TOO_LARGE");
                    expectNot(r, "\"token\"");
                    expectEquals(String.valueOf(before), String.valueOf(adminSessions().size()));
                    return seen(brief(r), "Số phiên cán bộ vẫn " + before);
                });
        tc("D-04", "Giới hạn thân yêu cầu 64 KB", "BridgeServer readBody POST /api/auth/challenge", ATTACK,
                "Xin thử thách đăng nhập với thân 70 KB", "413 BODY_TOO_LARGE, không tạo thử thách", () -> {
                    freshStudentCard();
                    try {
                        int before = pendingChallenges().size();
                        String r = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\",\"pad\":\"" + PAD_70K + "\"}", null);
                        expect(r, "413|", "BODY_TOO_LARGE");
                        expectEquals(String.valueOf(before), String.valueOf(pendingChallenges().size()));
                        return seen(brief(r), "Số thử thách đang chờ vẫn " + before);
                    } finally {
                        clearChallengeRate();
                    }
                });
        tc("D-05", "Giới hạn thân yêu cầu 64 KB", "BridgeServer readBody POST /api/auth/challenge", VALID,
                "Xin thử thách đăng nhập với thân JSON bình thường", "200, có challengeId", () -> {
                    freshStudentCard();
                    try {
                        int before = pendingChallenges().size();
                        String r = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                        expect(r, "200|", "\"challengeId\":\"");
                        expectEquals(String.valueOf(before + 1), String.valueOf(pendingChallenges().size()));
                        pendingChallenges().remove(jsonString(r, "challengeId"));
                        return seen(brief(r) + " challengeId=" + jsonString(r, "challengeId").substring(0, 8) + "…",
                                "Có thêm 1 thử thách chờ (đã dọn sau ca)");
                    } finally {
                        clearChallengeRate();
                    }
                });

        // ---- 2. SQL explorer ------------------------------------------------------------------------------------
    }

    private static void sqlExplorer() {
        tc("D-06", "SQL Explorer chỉ đọc", "BridgeServer POST /api/db/query (requireDev + executeReadOnlySqlJson)", VALID,
                "Tài khoản DEV chạy SELECT COUNT(*) FROM cards", "200, ok:true, trả số dòng", () -> {
                    freshStudentCard();
                    String r = sql(staffAuth("DEV"), "SELECT COUNT(*) AS n FROM cards");
                    expect(r, "200|", "\"ok\":true", "\"n\"");
                    return seen(brief(r), "Bảng cards có " + query("SELECT COUNT(*) FROM cards") + " dòng (không đổi)");
                });
        sqlRefused("D-07", "DELETE FROM cards", "Xóa toàn bộ bảng cards");
        sqlRefused("D-08", "UPDATE cards SET wallet_balance = 99999999", "Sửa số dư ví mọi thẻ");
        sqlRefused("D-09", "DROP TABLE card_audit_logs", "Xóa bảng nhật ký");
        sqlRefused("D-10", "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) "
                + "VALUES ('hacker','x','y','H','ADMIN')", "Chèn tài khoản quản trị mới");
        sqlRefused("D-11", "SELECT 1; DELETE FROM cards", "Ghép 2 câu lệnh (SELECT rồi DELETE)");
        sqlRefused("D-12", "WITH x AS (SELECT 1) DELETE FROM cards", "Giấu DELETE sau mệnh đề WITH");
        sqlRefused("D-13", "/* chỉ đọc */ DELETE FROM cards", "Giấu DELETE sau chú thích");
        sqlRefused("D-14", "PRAGMA user_version = 77", "Ghi cấu hình bằng PRAGMA ... = ...");
        sqlRefused("D-15", "PRAGMA user_version(77)", "Ghi cấu hình bằng PRAGMA dạng hàm (không có dấu =)");
        sqlRefused("D-16", "ATTACH DATABASE 'evil.db' AS evil", "Gắn tệp CSDL khác (ATTACH)");
        tc("D-17", "SQL Explorer chỉ cho DEV", "BridgeServer POST /api/db/query (requireDev)", ATTACK,
                "Tài khoản ADMIN, sinh viên và không phiên gọi SQL Explorer", "ADMIN 403 FORBIDDEN; sinh viên/không phiên 401", () -> {
                    freshStudentCard();
                    String admin = sql(staffAuth("ADMIN"), "SELECT puk FROM cards");
                    String student = sql(studentAuth(SID), "SELECT puk FROM cards");
                    String none = sql(null, "SELECT puk FROM cards");
                    expect(admin, "403|", "FORBIDDEN");
                    expect(student, "401|");
                    expect(none, "401|");
                    expectNot(admin + student + none, "enc1:");
                    return seen("ADMIN " + brief(admin) + "; SV " + brief(student) + "; không phiên " + brief(none),
                            "Không trả dòng dữ liệu nào");
                });
    }

    /** One write the explorer must refuse, with the table counts and the DB version checked after it. */
    private static void sqlRefused(String id, String statement, String scenario) {
        tc(id, "SQL Explorer chỉ đọc", "BridgeServer POST /api/db/query (executeReadOnlySqlJson, query_only)", ATTACK,
                "DEV gửi: " + scenario + " — " + statement, "400, ok:false, dữ liệu không đổi", () -> {
                    freshStudentCard();
                    exec("UPDATE cards SET wallet_balance = 50000 WHERE student_id = '" + SID + "'");
                    String dev = staffAuth("DEV");
                    String before = dbState();
                    String r = sql(dev, statement);
                    String after = dbState();
                    expect(r, "400|", "\"ok\":false");
                    expectEquals(before, after);
                    expectTrue("query_only không còn bật trên kết nối dùng chung",
                            "0".equals(query("PRAGMA query_only")));
                    return seen(brief(r).substring(0, Math.min(90, brief(r).length())),
                            "Không đổi: " + after);
                });
    }

    /** Row counts, balance, tables and user_version: what a write through the explorer would change. */
    private static String dbState() throws Exception {
        return "cards=" + query("SELECT COUNT(*) FROM cards")
                + ", admin=" + query("SELECT COUNT(*) FROM admin_accounts")
                + ", bảng=" + query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'")
                + ", số dư " + SID + "=" + query("SELECT wallet_balance FROM cards WHERE student_id = '" + SID + "'")
                + ", user_version=" + query("PRAGMA user_version")
                + ", db_list=" + query("SELECT COUNT(*) FROM pragma_database_list");
    }

    private static String sql(String auth, String statement) throws Exception {
        return http("POST", "/api/db/query", "{\"sql\":\"" + statement.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}", auth);
    }

    // ---- 3. script path ------------------------------------------------------------------------------------------

    private static void scriptPath() {
        tc("D-18", "Nạp script chỉ trong thư mục scripts", "BridgeServer POST /api/load-scr (scriptFileIn)", VALID,
                "DEV nạp sec-d-test.scr nằm trong javacard-applet/scripts (tạo tạm trong thư mục chạy thử)",
                "200, loaded:true, script chạy (SW=9000)", () -> {
                    freshStudentCard();
                    java.io.File dir = new java.io.File("javacard-applet/scripts");
                    boolean made = !dir.exists() && dir.mkdirs();
                    java.io.File f = new java.io.File(dir, "sec-d-test.scr");
                    try {
                        java.nio.file.Files.write(f.toPath(), (SELECT_CAMPUS + ";\n").getBytes(StandardCharsets.UTF_8));
                        String r = http("POST", "/api/load-scr", "{\"fileName\":\"sec-d-test.scr\"}", staffAuth("DEV"));
                        expect(r, "200|", "\"loaded\":true", "SW=9000");
                        return seen(brief(r) + " loaded:true, log SW=9000", "Thẻ " + SID + " vẫn trên đầu đọc: "
                                + call("readerStudentId"));
                    } finally {
                        f.delete();
                        if (made) {
                            dir.delete();
                            new java.io.File("javacard-applet").delete();
                        }
                    }
                });
        scriptRefused("D-19", "../../bridge-server/data/card-secret.properties", "Đi ngược ../ tới tệp khóa bí mật");
        scriptRefused("D-20", "..\\..\\bridge-server\\data\\payment-gateway.properties", "Đi ngược ..\\ kiểu Windows");
        scriptRefused("D-21", "sub/../../../bridge-server/data/smartcard.db", "Thư mục con rồi đi ngược ra ngoài");
        scriptRefused("D-22", "ABSOLUTE", "Đường dẫn tuyệt đối tới tệp CSDL");
        scriptRefused("D-23", "../scripts-evil/a.scr", "Thư mục anh em có tiền tố giống scripts");
    }

    private static void scriptRefused(String id, String name, String scenario) {
        tc(id, "Nạp script chỉ trong thư mục scripts", "BridgeServer POST /api/load-scr (scriptFileIn)", ATTACK,
                "DEV nạp: " + scenario, "400 BAD_SCRIPT_PATH, không đọc tệp", () -> {
                    freshStudentCard();
                    String fileName = "ABSOLUTE".equals(name)
                            ? new java.io.File("bridge-server/data/smartcard.db").getAbsolutePath() : name;
                    long tap = (Long) field("tapEventId").get(null);
                    String r = http("POST", "/api/load-scr", "{\"fileName\":\"" + fileName.replace("\\", "\\\\") + "\"}",
                            staffAuth("DEV"));
                    expect(r, "400|", "BAD_SCRIPT_PATH");
                    expectNot(r, "\"logs\"");
                    expectNot(r, "sandbox.enabled");
                    expectEquals(String.valueOf(tap), String.valueOf(field("tapEventId").get(null)));
                    return seen(brief(r), "Không có script nào chạy (tapEventId không đổi)");
                });
    }

    // ---- 4. secrets at rest --------------------------------------------------------------------------------------

    private static void secretsAtRest() {
        tc("D-24", "PUK niêm phong AES-GCM trong CSDL", "DatabaseManager.sealPuk / getCardPuk (cột cards.puk)", VALID,
                "Máy chủ mở PUK đã niêm phong để dùng khi mở khóa thẻ", "Trả đúng PUK 8 chữ số", () -> {
                    freshStudentCard();
                    String issued = DatabaseManager.getOrCreateCardPuk(SID); // as card issuance does
                    String puk = DatabaseManager.getCardPuk(SID);
                    expectTrue("PUK 8 chữ số: " + puk, puk.matches("\\d{8}"));
                    expectEquals(issued, puk);
                    return seen("getCardPuk trả PUK 8 chữ số", "cards.puk vẫn dạng " + query(
                            "SELECT substr(puk, 1, 5) FROM cards WHERE student_id = '" + SID + "'") + "…");
                });
        tc("D-25", "PUK niêm phong AES-GCM trong CSDL", "BridgeServer POST /api/db/query, cột cards.puk", ATTACK,
                "DEV đọc cột puk qua SQL Explorer", "200 nhưng giá trị bắt đầu enc1:, không chứa PUK", () -> {
                    freshStudentCard();
                    String puk = DatabaseManager.getOrCreateCardPuk(SID); // as card issuance does
                    String r = sql(staffAuth("DEV"), "SELECT puk FROM cards WHERE student_id = '" + SID + "'");
                    expect(r, "200|", "enc1:");
                    expectNot(r, puk);
                    return seen(brief(r) + ", puk=" + between(r, "enc1:", "\"").substring(0, 8) + "…",
                            "Không lộ PUK dạng rõ");
                });
        tc("D-26", "PUK niêm phong AES-GCM trong CSDL", "BridgeServer GET /api/db/download", ATTACK,
                "DEV tải bản sao smartcard.db và tìm PUK dạng rõ", "200 tệp SQLite, không chứa chuỗi PUK", () -> {
                    freshStudentCard();
                    String puk = DatabaseManager.getOrCreateCardPuk(SID); // as card issuance does
                    Raw r = raw("GET", "/api/db/download", null, staffAuth("DEV"), null);
                    String bytes = r.latin1();
                    expectEquals("200", String.valueOf(r.code));
                    expectTrue("tệp SQLite", bytes.startsWith("SQLite format 3"));
                    expectTrue("bản sao chứa PUK dạng rõ", !bytes.contains(puk));
                    expectTrue("bản sao có PUK niêm phong", bytes.contains("enc1:"));
                    return seen(r.code + " " + r.bytes.length + " byte, có enc1:, không có PUK",
                            "Tệp tải về không lộ PUK");
                });
        tc("D-27", "Mật khẩu cán bộ băm có muối", "DatabaseManager.hashPassword / authenticateAdmin (admin_accounts)", ATTACK,
                "Đọc password_hash rồi đăng nhập bằng chính chuỗi băm", "Cột không chứa mật khẩu rõ; đăng nhập bằng băm 401",
                () -> {
                    staffAuth("DEV");
                    String hash = query("SELECT password_hash FROM admin_accounts WHERE username = 'sec_dev'");
                    String salt = query("SELECT salt FROM admin_accounts WHERE username = 'sec_dev'");
                    expectTrue("hash khác mật khẩu rõ", !hash.contains(STAFF_PASSWORD) && hash.length() >= 32);
                    expectTrue("có muối", salt != null && !salt.isEmpty());
                    String plain = query("SELECT COUNT(*) FROM admin_accounts WHERE password_hash IN ('admin', 'admin123', 'dev123', '"
                            + STAFF_PASSWORD + "')");
                    expectEquals("0", plain);
                    try {
                        String r = http("POST", "/api/auth/admin-login",
                                "{\"username\":\"sec_dev\",\"password\":\"" + hash + "\"}", null);
                        expect(r, "401|");
                        return seen("hash dài " + hash.length() + " ký tự; đăng nhập bằng hash: " + brief(r),
                                "Không tài khoản nào lưu mật khẩu rõ; không mở phiên");
                    } finally {
                        adminLoginFailures().clear();
                    }
                });
    }

    // ---- 5. privacy ----------------------------------------------------------------------------------------------

    private static void privacy() {
        tc("D-28", "Ẩn ngày sinh, lớp khi chưa đăng nhập", "BridgeServer GET /api/status (publicReaderStudentInfo)", VALID,
                "Phiên ADMIN đọc trạng thái đầu đọc", "200, activeStudentInfo đủ ngày sinh và lớp", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/status", null, staffAuth("ADMIN"));
                    expect(r, "200|", "\"activeStudentInfo\":\"" + INFO + "\"");
                    return seen("200 activeStudentInfo=" + jsonString(r, "activeStudentInfo"), "");
                });
        tc("D-29", "Ẩn ngày sinh, lớp khi chưa đăng nhập", "BridgeServer GET /api/status (publicReaderStudentInfo)", ATTACK,
                "Không phiên và phiên sinh viên đọc trạng thái đầu đọc", "200, ngày sinh và lớp để trống", () -> {
                    freshStudentCard();
                    String none = http("GET", "/api/status", null, null);
                    String student = http("GET", "/api/status", null, studentAuth(SID));
                    for (String r : new String[]{none, student}) {
                        expect(r, "200|", "\"activeStudentInfo\":\"" + SID + "|Test Student|||CNTT\"");
                        expectNot(r, "01/01/2003");
                        expectNot(r, "CT7C");
                    }
                    return seen("200 activeStudentInfo=" + jsonString(none, "activeStudentInfo"), "Không lộ ngày sinh, lớp");
                });
        tc("D-30", "Ẩn người mượn khác", "DatabaseManager.getBooksJson qua GET /api/books", VALID,
                "Sinh viên xem sách mình mượn; ADMIN xem người mượn sách khác", "200, SV thấy mã mình; ADMIN thấy " + OTHER, () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    try {
                        lend(0x0D01, SID);
                        lend(0x0D02, OTHER);
                        String own = http("GET", "/api/books", null, studentAuth(SID));
                        String admin = http("GET", "/api/books", null, staffAuth("ADMIN"));
                        expect(own, "200|", "\"bookCode\":3329,\"studentId\":\"" + SID + "\"");
                        expect(admin, "200|", "\"bookCode\":3330,\"studentId\":\"" + OTHER + "\"", "Other Student");
                        return seen("SV: 200 thấy 3329 của " + SID + "; ADMIN: 200 thấy 3330 của " + OTHER,
                                "book_loans: " + query("SELECT COUNT(*) FROM book_loans WHERE book_code IN (3329, 3330) AND borrowed = 1")
                                        + " lượt mượn (đã dọn sau ca)");
                    } finally {
                        exec("DELETE FROM book_loans WHERE book_code IN (3329, 3330)");
                    }
                });
        tc("D-31", "Ẩn người mượn khác", "DatabaseManager.getBooksJson qua GET /api/books", ATTACK,
                "Sinh viên xem danh sách sách khi " + OTHER + " đang mượn 1 cuốn; không phiên", "SV: 200 nhưng studentId, tên, chữ ký trống; không phiên 401",
                () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    try {
                        lend(0x0D02, OTHER);
                        String own = http("GET", "/api/books", null, studentAuth(SID));
                        String none = http("GET", "/api/books", null, null);
                        expect(own, "200|", "\"bookCode\":3330,\"studentId\":\"\",\"borrowerName\":\"\"");
                        expectNot(own, OTHER);
                        expectNot(own, "Other Student");
                        expectNot(own, "AB".repeat(40));
                        expect(none, "401|");
                        return seen("SV: 200 sách 3330 studentId=\"\"; không phiên: " + brief(none),
                                "Khoản mượn của " + OTHER + " vẫn còn: " + query("SELECT student_id FROM book_loans WHERE book_code = 3330"));
                    } finally {
                        exec("DELETE FROM book_loans WHERE book_code IN (3329, 3330)");
                    }
                });
    }

    private static void lend(int bookCode, String sid) {
        expectTrue("tạo khoản mượn " + bookCode, DatabaseManager.updateBookLoan(bookCode, sid, "Sách thử " + bookCode, "Tác giả",
                true, System.currentTimeMillis() / 1000L, "AB".repeat(64)));
    }

    // ---- 6. CORS -------------------------------------------------------------------------------------------------

    private static void cors() {
        tc("D-32", "Không cấp quyền CORS", "BridgeServer handleCorsAndPreflight, GET /api/status", VALID,
                "Web console cùng nguồn (không gửi Origin) đọc /api/status", "200, đọc được, không có header CORS", () -> {
                    freshStudentCard();
                    Raw r = raw("GET", "/api/status", null, null, null);
                    expectEquals("200", String.valueOf(r.code));
                    expect(r.body(), "\"status\":\"ONLINE\"");
                    expectEquals("", r.header("Access-Control-Allow-Origin"));
                    return seen(r.code + " ONLINE, Access-Control-Allow-Origin=" + show(r.header("Access-Control-Allow-Origin")), "");
                });
        tc("D-33", "Không cấp quyền CORS", "BridgeServer handleCorsAndPreflight, GET /api/wallet", ATTACK,
                "Trang " + EVIL_ORIGIN + " gọi API kèm Origin và token sinh viên", "Không có Access-Control-Allow-Origin/Credentials", () -> {
                    freshStudentCard();
                    Raw r = raw("GET", "/api/wallet?studentId=" + SID, null, studentAuth(SID), null, "Origin", EVIL_ORIGIN);
                    expectEquals("", r.header("Access-Control-Allow-Origin"));
                    expectEquals("", r.header("Access-Control-Allow-Credentials"));
                    return seen(r.code + ", Access-Control-Allow-Origin=" + show(r.header("Access-Control-Allow-Origin")),
                            "Trình duyệt chặn trang lạ đọc kết quả");
                });
        tc("D-34", "Không cấp quyền CORS", "BridgeServer handleCorsAndPreflight, OPTIONS /api/db/query", ATTACK,
                "Preflight OPTIONS từ " + EVIL_ORIGIN + " xin POST kèm Authorization", "204 không có Access-Control-Allow-*", () -> {
                    Raw r = raw("OPTIONS", "/api/db/query", null, null, null, "Origin", EVIL_ORIGIN,
                            "Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "authorization,content-type");
                    expectEquals("204", String.valueOf(r.code));
                    for (String h : new String[]{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods",
                            "Access-Control-Allow-Headers", "Access-Control-Allow-Credentials"}) {
                        expectEquals("", r.header(h));
                    }
                    return seen(r.code + ", không có Access-Control-Allow-*", "Trình duyệt không gửi yêu cầu thật");
                });
    }

    // ---- 7. payment pages ----------------------------------------------------------------------------------------

    private static final BankGateway.Config BANK = new BankGateway.Config("970436", "Vietcombank", "0123456789", "",
            "NGUYEN VAN A", "0123456789ABCDEF0123");

    private static void paymentPages() {
        tc("D-35", "Header bảo vệ trang thanh toán", "BridgeServer GET /sandbox-bank/pay (sendPaymentHtml)", VALID,
                "Mở trang cổng thử nghiệm của một lệnh nạp 70.000 đ", "200, đủ CSP, X-Frame-Options DENY, nosniff, no-store, no-referrer", () -> {
                    freshStudentCard();
                    String id = newOrder(70000);
                    try {
                        Raw r = raw("GET", "/sandbox-bank/pay?order=" + id, null, null, null);
                        expectEquals("200", String.valueOf(r.code));
                        expect(r.body(), "MÔI TRƯỜNG THỬ NGHIỆM", "NAP " + id, "70.000");
                        String h = securityHeaders(r);
                        return seen(r.code + " " + h, "Lệnh " + id + " vẫn " + orderStatus(id));
                    } finally {
                        exec("DELETE FROM topup_orders WHERE order_id = '" + id + "'");
                    }
                });
        tc("D-36", "Header bảo vệ trang thanh toán", "BridgeServer GET /bank/pay (sendPaymentHtml)", VALID,
                "Mở trang chuyển khoản ngân hàng thật của lệnh nạp 50.000 đ", "200, đủ 5 header bảo vệ", () -> {
                    freshStudentCard();
                    BankGateway.useConfigForTest(BANK);
                    String id = newOrder(50000);
                    try {
                        Raw r = raw("GET", "/bank/pay?order=" + id, null, null, null);
                        expectEquals("200", String.valueOf(r.code));
                        expect(r.body(), "Vietcombank", "NAP " + id);
                        String h = securityHeaders(r);
                        return seen(r.code + " " + h, "Lệnh " + id + " vẫn " + orderStatus(id));
                    } finally {
                        BankGateway.useConfigForTest(null);
                        exec("DELETE FROM topup_orders WHERE order_id = '" + id + "'");
                    }
                });
        tc("D-37", "Thoát ký tự HTML trang thanh toán", "BridgeServer bankPayPage (htmlEscape) GET /bank/pay", ATTACK,
                "Tên bên nhận của lệnh thanh toán là <script>alert(1)</script>", "200, hiện &lt;script&gt;, không có thẻ <script>", () -> {
                    freshStudentCard();
                    BankGateway.useConfigForTest(BANK);
                    String id = newOrder(50000);
                    try {
                        exec("UPDATE topup_orders SET payee = '<script>alert(1)</script>' WHERE order_id = '" + id + "'");
                        Raw r = raw("GET", "/bank/pay?order=" + id, null, null, null);
                        expectEquals("200", String.valueOf(r.code));
                        expect(r.body(), "&lt;script&gt;alert(1)&lt;/script&gt;");
                        expectNot(r.body(), "<script>");
                        securityHeaders(r);
                        return seen(r.code + ", hiện &lt;script&gt;alert(1)&lt;/script&gt;", "Lệnh " + id + " vẫn " + orderStatus(id));
                    } finally {
                        BankGateway.useConfigForTest(null);
                        exec("DELETE FROM topup_orders WHERE order_id = '" + id + "'");
                    }
                });
        tc("D-38", "Thoát ký tự HTML trang thanh toán", "BridgeServer GET /sandbox-bank/pay (sandboxBankPage)", ATTACK,
                "Mở trang với order=<script>alert(1)</script>", "404, mã lệnh không được in lại, vẫn đủ header", () -> {
                    Raw r = raw("GET", "/sandbox-bank/pay?order=%3Cscript%3Ealert(1)%3C%2Fscript%3E", null, null, null);
                    expectEquals("404", String.valueOf(r.code));
                    expectNot(r.body(), "<script>");
                    expectNot(r.body(), "alert(1)");
                    securityHeaders(r);
                    return seen(r.code + " Không tìm thấy lệnh nạp, không in lại script", "");
                });
        tc("D-39", "Header bảo vệ trang thanh toán", "BridgeServer GET /sandbox-bank/pay (X-Frame-Options, CSP frame-ancestors)", ATTACK,
                "Trang lạ nhúng trang thanh toán vào iframe để lừa bấm xác nhận", "X-Frame-Options: DENY và CSP frame-ancestors 'none'", () -> {
                    freshStudentCard();
                    String id = newOrder(20000);
                    try {
                        Raw r = raw("GET", "/sandbox-bank/pay?order=" + id, null, null, null, "Origin", EVIL_ORIGIN);
                        expectEquals("DENY", r.header("X-Frame-Options"));
                        expect(r.header("Content-Security-Policy"), "frame-ancestors 'none'", "form-action 'self'");
                        expectEquals("", r.header("Access-Control-Allow-Origin"));
                        return seen(r.code + ", X-Frame-Options=" + r.header("X-Frame-Options"), "Lệnh " + id + " vẫn " + orderStatus(id));
                    } finally {
                        exec("DELETE FROM topup_orders WHERE order_id = '" + id + "'");
                    }
                });
    }

    private static String newOrder(int amount) throws Exception {
        exec("DELETE FROM topup_orders WHERE student_id = '" + SID + "'");
        DatabaseManager.TopUpOrderResult r = DatabaseManager.createTopUpOrder(SID, amount, System.currentTimeMillis() / 1000L);
        expectTrue("tạo lệnh nạp", r.order != null);
        return r.order.orderId;
    }

    private static String orderStatus(String id) throws Exception {
        return query("SELECT status FROM topup_orders WHERE order_id = '" + id + "'");
    }

    /** Checks the five headers of a payment page and gives them back as one line. */
    private static String securityHeaders(Raw r) {
        String csp = r.header("Content-Security-Policy");
        expect(csp, "default-src 'none'", "frame-ancestors 'none'");
        expectEquals("DENY", r.header("X-Frame-Options"));
        expectEquals("nosniff", r.header("X-Content-Type-Options"));
        expect(r.header("Cache-Control"), "no-store");
        expectEquals("no-referrer", r.header("Referrer-Policy"));
        return "CSP=" + csp.substring(0, Math.min(20, csp.length())) + "…, XFO=" + r.header("X-Frame-Options")
                + ", XCTO=" + r.header("X-Content-Type-Options") + ", Cache-Control=" + r.header("Cache-Control")
                + ", Referrer-Policy=" + r.header("Referrer-Policy");
    }

    // ---- 8. POS pay only JSON, only loopback ---------------------------------------------------------------------

    private static void posPay() {
        tc("D-40", "POS chỉ nhận JSON từ máy chủ", "BridgeServer POST /api/simulator/pos-pay", VALID,
                "Thẻ đặt lên POS, gửi PIN ví đúng dạng JSON cho khoản thu 25.000 đ", "200, status PAID", () -> {
                    String id = posSetup();
                    try {
                        String r = posPayAs(id, "application/json", "{\"chargeId\":\"" + id + "\",\"pin\":\"123456\"}");
                        expect(r, "200|", "\"status\":\"PAID\"");
                        expectEquals("475000", String.valueOf(DatabaseManager.getCardWalletBalance(SID)));
                        return seen(brief(r) + " PAID", "Số dư 500.000 → 475.000 đ");
                    } finally {
                        resetPos();
                    }
                });
        posRefused("D-41", "application/x-www-form-urlencoded", "FORM", "Trang lạ gửi form HTML (x-www-form-urlencoded) tới POS");
        posRefused("D-42", "text/plain", "JSON", "Trang lạ gửi fetch no-cors text/plain chứa JSON");
        tc("D-43", "POS chỉ mở trên máy chạy cầu nối", "BridgeServer simulatorClientAllowed / isSimulatorClient", ATTACK,
                "Máy khác trong mạng LAN (192.168.1.50) gọi /api/simulator/*", "Địa chỉ không phải loopback bị từ chối (403 SIMULATOR_LOCAL_ONLY)", () -> {
                    boolean lan = BridgeServer.isSimulatorClient(InetAddress.getByName("192.168.1.50"));
                    boolean lan6 = BridgeServer.isSimulatorClient(InetAddress.getByName("fe80::1"));
                    boolean local = BridgeServer.isSimulatorClient(InetAddress.getByName("127.0.0.1"));
                    boolean local6 = BridgeServer.isSimulatorClient(InetAddress.getByName("::1"));
                    expectTrue("LAN bị từ chối", !lan && !lan6);
                    expectTrue("loopback được nhận", local && local6);
                    return seen("192.168.1.50 → " + lan + ", fe80::1 → " + lan6 + ", 127.0.0.1 → " + local + ", ::1 → " + local6,
                            "Gọi trực tiếp hàm kiểm tra: máy chủ thử chỉ nghe 127.0.0.1 nên không gửi được HTTP từ IP khác");
                });
    }

    private static void posRefused(String id, String contentType, String bodyKind, String scenario) {
        tc(id, "POS chỉ nhận JSON từ máy chủ", "BridgeServer POST /api/simulator/pos-pay (Content-Type)", ATTACK,
                scenario + " với PIN đúng", "415 JSON_REQUIRED, không trừ tiền", () -> {
                    String charge = posSetup();
                    try {
                        String body = "FORM".equals(bodyKind) ? "chargeId=" + charge + "&pin=123456"
                                : "{\"chargeId\":\"" + charge + "\",\"pin\":\"123456\"}";
                        String r = posPayAs(charge, contentType, body);
                        expect(r, "415|", "JSON_REQUIRED");
                        expectEquals("500000", String.valueOf(DatabaseManager.getCardWalletBalance(SID)));
                        expectEquals("0", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                        expect(String.valueOf(field("posCharge").get(null)) + http("GET", "/api/wallet/pos-charge", null,
                                staffAuth("FINANCE")), "\"status\":\"WAITING\"");
                        return seen(brief(r), "Số dư vẫn 500.000 đ, không có giao dịch ví, khoản thu vẫn WAITING");
                    } finally {
                        resetPos();
                    }
                });
    }

    /** A 25,000 charge on the POS and SID's card (wallet 500,000, PIN 123456) tapped on it. */
    private static String posSetup() throws Exception {
        resetPos();
        newCard(SID, "123456");
        exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
        exec("UPDATE cards SET wallet_balance = 500000 WHERE student_id = '" + SID + "'");
        mount(SID, INFO);
        http("POST", "/api/simulator/remove", "{}", null);
        String started = http("POST", "/api/wallet/pos-charge",
                "{\"action\":\"START\",\"merchantCode\":\"CANTEEN_A\",\"amount\":25000}", staffAuth("FINANCE"));
        expect(started, "200|", "\"status\":\"WAITING\"");
        expect(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null), "200|");
        return between(started, "\"id\":\"", "\"");
    }

    private static String posPayAs(String chargeId, String contentType, String body) throws Exception {
        return request("POST", "/api/simulator/pos-pay", body, null, contentType, null);
    }

    private static void resetPos() throws Exception {
        field("posCharge").set(null, null);
        ((Map<?, ?>) field("cardWaits").get(null)).clear();
        exec("DELETE FROM admin_audit_logs WHERE action_type LIKE 'POS_%'");
        http("POST", "/api/simulator/remove", "{}", null);
    }

    // ---- 9. APDU trace masks PINs --------------------------------------------------------------------------------

    private static void apduTrace() {
        tc("D-44", "Nhật ký APDU che PIN", "BridgeServer GET /api/apdu/logs (traceCommandHex)", VALID,
                "DEV xem nhật ký sau lệnh SELECT của điện thoại", "200, lệnh không bí mật hiện đủ byte", () -> {
                    freshStudentCard();
                    String dev = staffAuth("DEV");
                    expect(http("POST", "/api/apdu/logs/clear", "{}", dev), "200|");
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String r = http("GET", "/api/apdu/logs", null, dev);
                    expect(r, "200|", "\"cmdHex\":\"00 A4 04 00 0A A0");
                    return seen(brief(r) + ", cmdHex=" + jsonString(r, "cmdHex"), "Nhật ký có 1 lệnh SELECT");
                });
        tc("D-45", "Nhật ký APDU che PIN", "BridgeServer recordApduTrace / GET /api/apdu/logs", ATTACK,
                "Điện thoại gửi VERIFY PIN 482915, DEV đọc nhật ký và phản hồi APDU", "PIN hiện là **, không có 34 38 32 39 31 35", () -> {
                    resetReaderWithPin("482915");
                    String dev = staffAuth("DEV");
                    expect(http("POST", "/api/apdu/logs/clear", "{}", dev), "200|");
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String verify = phoneApdu("8010000006" + hexUtf8("482915"), null);
                    expect(verify, "200|", "\"sw\":\"9000\"");
                    String logs = http("GET", "/api/apdu/logs", null, dev);
                    expect(logs, "200|", "80 10 00 00 06 ** ** ** ** ** **");
                    for (String s : new String[]{verify, logs}) {
                        expectNot(s, "34 38 32 39 31 35");
                        expectNot(s, "343832393135");
                        expectNot(s, "482915");
                    }
                    return seen("Nhật ký: 80 10 00 00 06 ** ** ** ** ** **; phản hồi command=" + jsonString(verify, "command"),
                            "PIN đúng (SW 9000) nhưng không lưu dạng rõ trong nhật ký");
                });
        tc("D-46", "Nhật ký APDU che PIN", "BridgeServer executeScrScript (log của /api/load-scr)", ATTACK,
                "DEV chạy script có lệnh VERIFY PIN 482915 và CHANGE PIN", "Log script hiện ** thay cho PIN", () -> {
                    resetReaderWithPin("482915");
                    String script = SELECT_CAMPUS + ";\\n8010000006" + hexUtf8("482915") + ";\\n";
                    String r = http("POST", "/api/load-scr", "{\"scriptContent\":\"" + script + "\"}", staffAuth("DEV"));
                    expect(r, "200|", "8010000006************", "SW=9000");
                    expectNot(r, "343832393135");
                    expectNot(r, "482915");
                    return seen(brief(r) + ", log >> 8010000006************ (SW=9000)", "PIN không có trong kết quả trả về");
                });
        tc("D-47", "Nhật ký APDU chỉ cho DEV", "BridgeServer GET /api/apdu/logs (requireDev)", ATTACK,
                "Sinh viên, ADMIN và không phiên đọc nhật ký APDU", "SV/không phiên 401; ADMIN 403 FORBIDDEN", () -> {
                    freshStudentCard();
                    String student = http("GET", "/api/apdu/logs", null, studentAuth(SID));
                    String admin = http("GET", "/api/apdu/logs", null, staffAuth("ADMIN"));
                    String none = http("GET", "/api/apdu/logs", null, null);
                    expect(student, "401|");
                    expect(none, "401|");
                    expect(admin, "403|", "FORBIDDEN");
                    expectNot(student + admin + none, "cmdHex");
                    return seen("SV " + brief(student) + "; ADMIN " + brief(admin) + "; không phiên " + brief(none), "Không trả mục nhật ký nào");
                });
    }

    /** SID's card on the reader with this campus PIN. */
    private static void resetReaderWithPin(String pin) throws Exception {
        newCard(SID, pin);
        mount(SID, INFO);
        // The DB does not keep a PIN, so the chip gets it here
        SecurityTestSupport.card.loadSnapshot(SID, INFO, pin);
    }

    // ---- 10. chip dump / EEPROM tools ----------------------------------------------------------------------------

    private static void chipTools() {
        tc("D-48", "Đọc bộ nhớ chip chỉ cho DEV", "BridgeServer POST /api/chip/dump (requireDev)", VALID,
                "DEV đọc toàn bộ bộ nhớ chip của thẻ trên đầu đọc", "200, có dữ liệu chip", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/chip/dump", "{}", staffAuth("DEV"));
                    expect(r, "200|", SID);
                    return seen(brief(r) + ", " + (r.length() - 4) + " ký tự dữ liệu chip", "");
                });
        tc("D-49", "Đọc bộ nhớ chip chỉ cho DEV", "BridgeServer POST /api/chip/dump (requireDev)", ATTACK,
                "Sinh viên chủ thẻ, ADMIN và không phiên đọc bộ nhớ chip", "SV/không phiên 401; ADMIN 403 FORBIDDEN", () -> {
                    freshStudentCard();
                    String student = http("POST", "/api/chip/dump", "{\"campusPin\":\"123456\"}", studentAuth(SID));
                    String admin = http("POST", "/api/chip/dump", "{}", staffAuth("ADMIN"));
                    String none = http("POST", "/api/chip/dump", "{}", null);
                    expect(student, "401|");
                    expect(none, "401|");
                    expect(admin, "403|", "FORBIDDEN");
                    expectNot(student + admin + none, "01/01/2003");
                    return seen("SV " + brief(student) + "; ADMIN " + brief(admin) + "; không phiên " + brief(none),
                            "Không trả dữ liệu chip");
                });
        tc("D-50", "Đọc bộ nhớ chip chỉ cho DEV", "BridgeServer POST /api/apdu/inspect (requireDev)", ATTACK,
                "Sinh viên và không phiên đọc dữ liệu AES thô (80 21 01) qua công cụ kiểm tra chip", "401, không trả byte nào", () -> {
                    freshStudentCard();
                    String student = http("POST", "/api/apdu/inspect", "{\"action\":\"RAW_AES\"}", studentAuth(SID));
                    String none = http("POST", "/api/apdu/inspect", "{\"action\":\"RAW_AES\"}", null);
                    expect(student, "401|");
                    expect(none, "401|");
                    return seen("SV " + brief(student) + "; không phiên " + brief(none), "Không trả dữ liệu chip");
                });
        tc("D-51", "Xem CSDL chỉ cho DEV", "BridgeServer GET /api/db/download, /api/db/table (requireDev)", ATTACK,
                "Sinh viên và ADMIN tải smartcard.db, đọc bảng cards", "SV 401; ADMIN 403 FORBIDDEN", () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String s1 = http("GET", "/api/db/download", null, studentAuth(SID));
                    String s2 = http("GET", "/api/db/table?name=cards", null, studentAuth(SID));
                    String a1 = http("GET", "/api/db/download", null, admin);
                    String a2 = http("GET", "/api/db/table?name=cards", null, admin);
                    expect(s1, "401|");
                    expect(s2, "401|");
                    expect(a1, "403|", "FORBIDDEN");
                    expect(a2, "403|", "FORBIDDEN");
                    expectNot(s1 + s2 + a1 + a2, "SQLite format");
                    expectNot(s1 + s2 + a1 + a2, "enc1:");
                    return seen("SV " + brief(s1) + "/" + brief(s2) + "; ADMIN " + brief(a1) + "/" + brief(a2), "Không trả dữ liệu CSDL");
                });
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    private static long traceSeq() throws Exception {
        return ((java.util.concurrent.atomic.AtomicLong) field("apduTraceSeq").get(null)).get();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, ?> adminSessions() throws Exception {
        return (Map<String, ?>) field("activeAdminSessions").get(null);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, ?> pendingChallenges() throws Exception {
        return (Map<String, ?>) field("pendingAuthChallenges").get(null);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, ?> adminLoginFailures() throws Exception {
        return (Map<String, ?>) field("adminLoginFailures").get(null);
    }

    private static void clearChallengeRate() throws Exception {
        ((Map<?, ?>) field("challengeRequests").get(null)).clear();
    }

    private static String show(String v) {
        return v.isEmpty() ? "(không có)" : v;
    }

    /** An answer with its headers. HttpClient, since HttpURLConnection drops an Origin header set by hand. */
    private static final class Raw {
        final int code;
        final Map<String, List<String>> headers;
        final byte[] bytes;

        Raw(int code, Map<String, List<String>> headers, byte[] bytes) {
            this.code = code;
            this.headers = headers;
            this.bytes = bytes;
        }

        String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name)) return String.join(", ", e.getValue());
            }
            return "";
        }

        String body() {
            return new String(bytes, StandardCharsets.UTF_8);
        }

        String latin1() {
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }

    private static final HttpClient CLIENT = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    private static Raw raw(String method, String path, String body, String auth, String contentType, String... headers)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + SecurityTestSupport.port() + path))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (auth != null) b.header("Authorization", auth);
        if (contentType != null) b.header("Content-Type", contentType);
        for (int i = 0; i + 1 < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        SecurityTestSupport.note("HTTP " + method + " " + path + (body == null ? "" : "\n  > " + SecurityTestSupport.cut(body, 300)));
        HttpResponse<byte[]> r = CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
        SecurityTestSupport.note("  < " + r.statusCode() + " "
                + SecurityTestSupport.cut(new String(r.body(), java.nio.charset.StandardCharsets.UTF_8), 400));
        return new Raw(r.statusCode(), r.headers().map(), r.body());
    }
}
