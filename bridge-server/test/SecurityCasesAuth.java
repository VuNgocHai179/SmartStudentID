import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Xác thực, phiên đăng nhập và phân quyền. */
final class SecurityCasesAuth extends SecurityCaseBase {
    private static final String SIGN_16 = "8014000010" + "00112233445566778899AABBCCDDEEFF";

    private SecurityCasesAuth() {
    }

    static void run() throws Exception {
        SecurityAcceptanceTest.group("A. Xác thực, phiên và phân quyền");

        tc("A-01", "Đăng nhập bằng thẻ phải có PIN thẻ", "BridgeServer /api/apdu (trackCardSession)", VALID,
                "SELECT, nhập đúng PIN campus rồi cho thẻ ký thử thách 16 byte", "Thẻ ký được (200, SW 9000)", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String verified = phoneApdu(VERIFY_123456, null);
                    expect(verified, "\"sw\":\"9000\"");
                    String r = phoneApduInPinSession(SIGN_16, jsonString(verified, "pinSession"));
                    expect(r, "200|", "\"sw\":\"9000\"");
                    return seen(brief(r), "Thẻ trả chữ ký RSA của thử thách");
                });
        tc("A-02", "Đăng nhập bằng thẻ phải có PIN thẻ", "BridgeServer /api/apdu (trackCardSession)", ATTACK,
                "Client tự viết bỏ bước PIN, gửi thẳng lệnh ký thử thách", "403 PIN_REQUIRED, thẻ không ký", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String r = phoneApdu("8014000010" + "00112233445566778899AABBCCDDEEFF", null);
                    expect(r, "403|", "PIN_REQUIRED");
                    return seen(brief(r), "Không có chữ ký nào được trả ra");
                });
        tc("A-03", "Đăng nhập bằng thẻ phải có PIN thẻ", "BridgeServer /api/apdu (trackCardSession)", ATTACK,
                "Nhập đúng PIN, SELECT lại applet rồi xin ký thử thách", "403 PIN_REQUIRED: SELECT kết thúc phiên PIN", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    expect(phoneApdu(VERIFY_123456, null), "\"sw\":\"9000\"");
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|", "9000");
                    String r = phoneApdu(SIGN_16, null);
                    expect(r, "403|", "PIN_REQUIRED");
                    expectNot(r, "\"sw\":\"9000\"");
                    return seen(brief(r), "Không có chữ ký nào được trả ra");
                });
        tc("A-04", "Đăng nhập bằng thẻ phải có PIN thẻ", "BridgeServer /api/apdu (trackCardSession)", ATTACK,
                "Trong phiên PIN, xin thẻ ký 17 byte dữ liệu tùy chọn (không phải thử thách 16 byte)",
                "403 SIGN_REFUSED, thẻ không ký", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    expect(phoneApdu(VERIFY_123456, null), "\"sw\":\"9000\"");
                    String r = phoneApdu("8014000011" + "001122334455667788990011AABBCCDDEEFF", null);
                    expect(r, "403|", "SIGN_REFUSED");
                    return seen(brief(r), "Không có chữ ký nào được trả ra");
                });

        // ---- card login: challenge + RSA signature ----
        tc("A-05", "Đăng nhập thẻ bằng thử thách RSA", "BridgeServer POST /api/auth/verify-challenge", VALID,
                "Xin thử thách, thẻ của chính sinh viên ký, gửi chữ ký", "200 verified, cấp studentToken dùng được", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    String r = cardLogin(SID, SID);
                    expect(r, "200|", "\"verified\":true", "\"studentId\":\"" + SID + "\"", "studentToken");
                    String token = "Bearer " + jsonString(r, "studentToken");
                    String wallet = http("GET", "/api/wallet?studentId=" + SID, null, token);
                    expect(wallet, "200|");
                    return seen(brief(r) + " verified", "Phiên sinh viên " + SID + " mới mở, GET /api/wallet bằng token: " + brief(wallet));
                });
        tc("A-06", "Đăng nhập thẻ bằng thử thách RSA", "BridgeServer verifyCardSignature (khóa đã đăng ký)", ATTACK,
                "Xin thử thách cho " + SID + " nhưng ký bằng thẻ của " + OTHER + " (khóa không đăng ký cho " + SID + ")",
                "403 INVALID_RSA_SIGNATURE, không cấp token", () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    clearChallengeLimit();
                    int before = sessionsOf(SID);
                    String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    expect(challenge, "200|");
                    mount(OTHER, OTHER_INFO);
                    expectEquals("9000", sw(apdu(SELECT_CAMPUS)));
                    String signed = apdu("8014000010" + between(challenge, "\"challengeHex\":\"", "\""));
                    expectEquals("9000", sw(signed));
                    String r = answer(challenge, SID, signed.substring(0, signed.length() - 4));
                    expect(r, "403|", "INVALID_RSA_SIGNATURE");
                    expectNot(r, "studentToken");
                    expectEquals(String.valueOf(before), String.valueOf(sessionsOf(SID)));
                    String failed = query("SELECT COUNT(*) FROM card_audit_logs WHERE student_id = '" + SID
                            + "' AND action_type = 'RSA_AUTH_FAILED'");
                    expectTrue("có nhật ký RSA_AUTH_FAILED", Integer.parseInt(failed) >= 1);
                    return seen(brief(r), "Không có phiên mới cho " + SID + "; nhật ký RSA_AUTH_FAILED: " + failed + " dòng");
                });
        tc("A-07", "Đăng nhập thẻ bằng thử thách RSA", "BridgeServer verifyCardSignature", ATTACK,
                "Gửi chữ ký 128 byte giả (toàn số 0) cho thử thách hợp lệ", "403 INVALID_RSA_SIGNATURE, không cấp token", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    int before = sessionsOf(SID);
                    String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    String r = answer(challenge, SID, "0".repeat(256));
                    expect(r, "403|", "INVALID_RSA_SIGNATURE");
                    expectEquals(String.valueOf(before), String.valueOf(sessionsOf(SID)));
                    return seen(brief(r), "Số phiên của " + SID + " vẫn " + before);
                });
        tc("A-08", "Thử thách đăng nhập dùng một lần", "BridgeServer POST /api/auth/verify-challenge (pendingAuthChallenges)", ATTACK,
                "Gửi lại đúng challengeId và chữ ký đã đăng nhập thành công (replay)", "401 CHALLENGE_EXPIRED, không cấp token thứ hai", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    expect(challenge, "200|");
                    expectEquals("9000", sw(apdu(SELECT_CAMPUS)));
                    String signed = apdu("8014000010" + between(challenge, "\"challengeHex\":\"", "\""));
                    String sig = signed.substring(0, signed.length() - 4);
                    expect(answer(challenge, SID, sig), "200|", "studentToken");
                    int after1 = sessionsOf(SID);
                    String r = answer(challenge, SID, sig);
                    expect(r, "401|", "CHALLENGE_EXPIRED");
                    expectNot(r, "studentToken");
                    expectEquals(String.valueOf(after1), String.valueOf(sessionsOf(SID)));
                    return seen(brief(r), "Chỉ 1 phiên được cấp cho lần đăng nhập đầu, lần gửi lại không thêm phiên");
                });
        tc("A-09", "Thẻ bị khóa không đăng nhập được", "BridgeServer POST /api/auth/verify-challenge (trạng thái thẻ)", ATTACK,
                "Nhập sai PIN 3 lần (thẻ PIN_LOCKED) rồi đăng nhập bằng chữ ký thẻ", "403 CARD_PIN_LOCKED, không cấp token", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    expectEquals("9000", sw(apdu(SELECT_CAMPUS)));
                    for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
                    expectEquals("6983", sw(apdu(VERIFY_123456)));
                    String r = cardLogin(SID, SID);
                    expect(r, "403|", "CARD_PIN_LOCKED");
                    expectNot(r, "studentToken");
                    String status = query("SELECT card_status FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("PIN_LOCKED", status);
                    return seen(brief(r), "cards.card_status = " + status + ", không có token");
                });
        tc("A-10", "Thẻ bị khóa không đăng nhập được", "BridgeServer POST /api/auth/verify-challenge (trạng thái thẻ)", ATTACK,
                "Thẻ đã bị thu hồi (REVOKED) vẫn ký đúng thử thách", "403 CARD_REVOKED, không cấp token", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    try {
                        String r = cardLogin(SID, SID);
                        expect(r, "403|", "CARD_REVOKED");
                        expectNot(r, "studentToken");
                        return seen(brief(r), "cards.card_status = " + query("SELECT card_status FROM cards WHERE student_id = '" + SID + "'"));
                    } finally {
                        exec("UPDATE cards SET card_status = 'ACTIVE' WHERE student_id = '" + SID + "'");
                    }
                });
        tc("A-11", "Thẻ bị khóa không đăng nhập được", "Chip (thẻ mô phỏng) INS 0x14", ATTACK,
                "Quản trị khóa thẻ bằng PUK, sau đó xin thẻ ký thử thách đăng nhập", "Thẻ trả SW 6983, không ký", () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String lock = http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                            + "\",\"action\":\"LOCK\",\"adminPassword\":\"" + STAFF_PASSWORD + "\"}", admin);
                    expect(lock, "200|");
                    expectEquals("9000", sw(apdu(SELECT_CAMPUS)));
                    String r = apdu(SIGN_16);
                    expectEquals("6983", sw(r));
                    String locked = query("SELECT card_locked FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", locked);
                    return seen("SW " + sw(r), "cards.card_locked = " + locked);
                });

        // ---- /api/auth/challenge ----
        tc("A-12", "Thử thách không lộ mã sinh viên", "BridgeServer POST /api/auth/challenge", ATTACK,
                "Dò mã sinh viên: xin thử thách cho mã có thẻ và mã không tồn tại", "Cả hai 200 với cùng dạng trả lời", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    String known = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    String unknown = http("POST", "/api/auth/challenge", "{\"studentId\":\"ZZ999999\"}", null);
                    expect(known, "200|");
                    expectEquals(shape(known, SID), shape(unknown, "ZZ999999"));
                    String rows = query("SELECT COUNT(*) FROM cards WHERE student_id = 'ZZ999999'");
                    expectEquals("0", rows);
                    return seen(brief(known) + " / " + brief(unknown) + ", cùng dạng", "Không tạo dòng thẻ nào cho ZZ999999");
                });
        tc("A-13", "Giới hạn 30 thử thách/phút mỗi IP", "BridgeServer POST /api/auth/challenge (challengeRetryAfterMs)", VALID,
                "Một IP xin 30 thử thách trong một phút", "Cả 30 lần 200", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    try {
                        String last = "";
                        for (int i = 0; i < 30; i++) {
                            last = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                            expect(last, "200|");
                        }
                        return seen("30 lần " + brief(last), "Bộ đếm IP 127.0.0.1: " + challengeCount() + " lần");
                    } finally {
                        clearChallengeLimit();
                    }
                });
        tc("A-14", "Giới hạn 30 thử thách/phút mỗi IP", "BridgeServer POST /api/auth/challenge (challengeRetryAfterMs)", ATTACK,
                "Một IP xin thử thách lần thứ 31 trong cùng phút", "429 TOO_MANY_REQUESTS, không tạo thử thách", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    try {
                        for (int i = 0; i < 30; i++) {
                            expect(http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null), "200|");
                        }
                        int pending = pendingChallenges();
                        String r = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                        expect(r, "429|", "TOO_MANY_REQUESTS");
                        expectEquals(String.valueOf(pending), String.valueOf(pendingChallenges()));
                        return seen(brief(r), "Số thử thách đang chờ vẫn " + pending);
                    } finally {
                        clearChallengeLimit();
                    }
                });

        // ---- student session ----
        tc("A-15", "Phiên sinh viên (studentToken)", "BridgeServer GET /api/wallet (requireViewer)", VALID,
                "Sinh viên xem sao kê ví của mình bằng token của mình", "200", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/wallet?studentId=" + SID, null, studentAuth(SID));
                    expect(r, "200|");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-16", "Phiên sinh viên (studentToken)", "BridgeServer GET /api/wallet (requireViewer)", ATTACK,
                "Sinh viên " + OTHER + " dùng token của mình đọc sao kê ví của " + SID, "403 FORBIDDEN", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/wallet?studentId=" + SID, null, studentAuth(OTHER));
                    expect(r, "403|", "FORBIDDEN");
                    expectNot(r, "\"studentId\":\"" + SID + "\"");
                    return seen(brief(r), "Không có dữ liệu ví của " + SID + " trong phản hồi");
                });
        tc("A-17", "Phiên sinh viên (studentToken)", "BridgeServer GET /api/wallet (requireViewer)", ATTACK,
                "Gọi sao kê ví không kèm token", "401 UNAUTHORIZED", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/wallet?studentId=" + SID, null, null);
                    expect(r, "401|", "UNAUTHORIZED");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-18", "Đăng xuất hủy phiên sinh viên", "BridgeServer POST /api/auth/student-logout", ATTACK,
                "Đăng xuất rồi dùng lại token cũ đọc sao kê ví", "Đăng xuất 200, token cũ bị từ chối 401", () -> {
                    freshStudentCard();
                    String token = studentAuth(SID);
                    expect(http("GET", "/api/wallet?studentId=" + SID, null, token), "200|");
                    expect(http("POST", "/api/auth/student-logout", "{}", token), "200|", "loggedOut");
                    String r = http("GET", "/api/wallet?studentId=" + SID, null, token);
                    expect(r, "401|");
                    boolean still = studentSessions().containsKey(token.substring("Bearer ".length()));
                    expectTrue("token đã bị xóa", !still);
                    return seen(brief(r), "Token không còn trong studentSessions");
                });

        // ---- admin login ----
        tc("A-19", "Đăng nhập cán bộ", "BridgeServer POST /api/auth/admin-login", VALID,
                "Cán bộ đăng nhập đúng mật khẩu", "200, token dùng được cho /api/auth/me", () -> {
                    String user = uniqueUser("sec_login");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        String r = login(user, STAFF_PASSWORD);
                        expect(r, "200|", "\"token\":\"");
                        String me = http("GET", "/api/auth/me", null, "Bearer " + between(r, "\"token\":\"", "\""));
                        expect(me, "200|", "\"username\":\"" + user + "\"");
                        return seen(brief(r), "Phiên mới của " + user + ", /api/auth/me " + brief(me));
                    } finally {
                        dropStaff(user);
                    }
                });
        tc("A-20", "Đăng nhập cán bộ", "BridgeServer POST /api/auth/admin-login", ATTACK,
                "Đăng nhập sai mật khẩu", "401, không mở phiên", () -> {
                    String user = uniqueUser("sec_wrong");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        String r = login(user, "Sai-Mat-Khau-9");
                        expect(r, "401|");
                        expectNot(r, "\"token\"");
                        expectEquals("0", String.valueOf(adminSessionsOf(user)));
                        return seen(brief(r), "Không có phiên nào của " + user);
                    } finally {
                        dropStaff(user);
                    }
                });
        tc("A-21", "Khóa đăng nhập sau 5 lần sai", "BridgeServer POST /api/auth/admin-login (adminLoginFailures)", ATTACK,
                "Sai mật khẩu 5 lần liên tiếp cùng tên và IP, lần 6 nhập đúng mật khẩu",
                "5 lần 401, lần 6 bị 429 TOO_MANY_ATTEMPTS dù đúng mật khẩu", () -> {
                    String user = uniqueUser("sec_lock");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        for (int i = 0; i < BridgeServer.ADMIN_LOGIN_MAX_FAILURES; i++) expect(login(user, "Sai-Mat-Khau-9"), "401|");
                        String r = login(user, STAFF_PASSWORD);
                        expect(r, "429|", "TOO_MANY_ATTEMPTS");
                        expectEquals("0", String.valueOf(adminSessionsOf(user)));
                        return seen(brief(r), "Không mở phiên nào cho " + user + " trong 5 phút khóa");
                    } finally {
                        loginFailures().keySet().removeIf(k -> k.startsWith(user + "|"));
                        dropStaff(user);
                    }
                });
        tc("A-22", "Mật khẩu cán bộ băm PBKDF2", "DatabaseManager.changeAdminPassword / hashPassword", VALID,
                "Cán bộ đổi mật khẩu qua /api/admin/change-password rồi đọc dòng admin_accounts",
                "200; password_hash dạng pbkdf2$120000$..., khác mật khẩu rõ và SHA-256", () -> {
                    String user = uniqueUser("sec_hash");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        String token = "Bearer " + between(login(user, STAFF_PASSWORD), "\"token\":\"", "\"");
                        String next = "Mat-Khau-Moi-2026";
                        String r = http("POST", "/api/admin/change-password",
                                "{\"oldPassword\":\"" + STAFF_PASSWORD + "\",\"newPassword\":\"" + next + "\"}", token);
                        expect(r, "200|", "\"changed\":true");
                        String hash = query("SELECT password_hash FROM admin_accounts WHERE username = '" + user + "'");
                        String salt = query("SELECT salt FROM admin_accounts WHERE username = '" + user + "'");
                        expectTrue("hash PBKDF2: " + hash, hash.startsWith("pbkdf2$120000$"));
                        expectTrue("không lưu mật khẩu rõ", !hash.contains(next));
                        expectTrue("không phải SHA-256 có muối", !hash.equalsIgnoreCase(DatabaseManager.legacySha256Hash(next, salt)));
                        expectTrue("không phải SHA-256 trơn", !hash.equalsIgnoreCase(sha256Hex(next)));
                        expect(login(user, next), "200|");
                        return seen(brief(r), "password_hash = " + hash.substring(0, 20) + "… (salt " + salt.length() + " ký tự)");
                    } finally {
                        dropStaff(user);
                    }
                });
        tc("A-23", "Không đổi về mật khẩu mặc định/cũ", "DatabaseManager.changeAdminPassword", ATTACK,
                "Đổi mật khẩu thành admin123", "400 changed=false, hash không đổi", () -> {
                    String user = uniqueUser("sec_dflt");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        String token = "Bearer " + between(login(user, STAFF_PASSWORD), "\"token\":\"", "\"");
                        String before = query("SELECT password_hash FROM admin_accounts WHERE username = '" + user + "'");
                        String r = http("POST", "/api/admin/change-password",
                                "{\"oldPassword\":\"" + STAFF_PASSWORD + "\",\"newPassword\":\"admin123\"}", token);
                        expect(r, "400|", "\"changed\":false");
                        expectEquals(before, query("SELECT password_hash FROM admin_accounts WHERE username = '" + user + "'"));
                        expect(login(user, "admin123"), "401|");
                        return seen(brief(r), "password_hash không đổi; đăng nhập bằng admin123 bị 401");
                    } finally {
                        loginFailures().keySet().removeIf(k -> k.startsWith(user + "|"));
                        dropStaff(user);
                    }
                });
        tc("A-24", "Không đổi về mật khẩu mặc định/cũ", "DatabaseManager.changeAdminPassword", ATTACK,
                "Đổi mật khẩu trùng mật khẩu hiện tại", "400 changed=false, hash không đổi", () -> {
                    String user = uniqueUser("sec_same");
                    createStaff(user, "FINANCE", STAFF_PASSWORD);
                    try {
                        String token = "Bearer " + between(login(user, STAFF_PASSWORD), "\"token\":\"", "\"");
                        String before = query("SELECT password_hash FROM admin_accounts WHERE username = '" + user + "'");
                        String r = http("POST", "/api/admin/change-password",
                                "{\"oldPassword\":\"" + STAFF_PASSWORD + "\",\"newPassword\":\"" + STAFF_PASSWORD + "\"}", token);
                        expect(r, "400|", "\"changed\":false");
                        expectEquals(before, query("SELECT password_hash FROM admin_accounts WHERE username = '" + user + "'"));
                        return seen(brief(r), "password_hash không đổi");
                    } finally {
                        dropStaff(user);
                    }
                });

        // ---- staff roles ----
        tc("A-25", "Phân quyền vai trò cán bộ", "BridgeServer requireAdmin (POST /api/admin/cards/puk)", VALID,
                "Quản trị viên khóa thẻ bằng PUK, nhập lại mật khẩu của mình", "200, thẻ bị khóa", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                            + "\",\"action\":\"LOCK\",\"adminPassword\":\"" + STAFF_PASSWORD + "\"}", staffAuth("ADMIN"));
                    expect(r, "200|");
                    String locked = query("SELECT card_locked FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", locked);
                    return seen(brief(r), "cards.card_locked = " + locked);
                });
        tc("A-26", "Phân quyền vai trò cán bộ", "BridgeServer requireAdmin (POST /api/admin/cards/puk)", ATTACK,
                "Cán bộ Tài vụ (FINANCE) gọi khóa thẻ với đúng mật khẩu của mình", "403 FORBIDDEN, thẻ không bị khóa", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                            + "\",\"action\":\"LOCK\",\"adminPassword\":\"" + STAFF_PASSWORD + "\"}", staffAuth("FINANCE"));
                    expect(r, "403|", "FORBIDDEN");
                    String locked = query("SELECT card_locked FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("0", locked);
                    return seen(brief(r), "cards.card_locked vẫn " + locked);
                });
        tc("A-27", "Phân quyền vai trò cán bộ", "BridgeServer requireAdmin (POST /api/cards/revoke)", ATTACK,
                "Thủ thư (LIBRARIAN) gọi thu hồi thẻ", "403 FORBIDDEN, thẻ vẫn ACTIVE", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/cards/revoke", "{\"studentId\":\"" + SID
                            + "\",\"reason\":\"thu\",\"adminPassword\":\"" + STAFF_PASSWORD + "\"}", staffAuth("LIBRARIAN"));
                    expect(r, "403|", "FORBIDDEN");
                    String status = query("SELECT card_status FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("ACTIVE", status);
                    return seen(brief(r), "cards.card_status vẫn " + status);
                });
        tc("A-28", "Phân quyền vai trò cán bộ", "BridgeServer GET /api/admin/bank-transactions", VALID,
                "Cán bộ Tài vụ (FINANCE) xem giao dịch ngân hàng", "200", () -> {
                    String r = http("GET", "/api/admin/bank-transactions", null, staffAuth("FINANCE"));
                    expect(r, "200|");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-29", "Phân quyền vai trò cán bộ", "BridgeServer GET /api/admin/bank-transactions", ATTACK,
                "Thủ thư (LIBRARIAN) xem giao dịch ngân hàng", "403 FORBIDDEN", () -> {
                    String r = http("GET", "/api/admin/bank-transactions", null, staffAuth("LIBRARIAN"));
                    expect(r, "403|", "FORBIDDEN");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-30", "Phân quyền vai trò cán bộ", "BridgeServer GET /api/library/status", VALID,
                "Thủ thư (LIBRARIAN) xem quầy thư viện", "200", () -> {
                    String r = http("GET", "/api/library/status", null, staffAuth("LIBRARIAN"));
                    expect(r, "200|");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-31", "Phân quyền vai trò cán bộ", "BridgeServer GET /api/library/status", ATTACK,
                "Cán bộ Tài vụ (FINANCE) xem quầy thư viện", "403 FORBIDDEN", () -> {
                    String r = http("GET", "/api/library/status", null, staffAuth("FINANCE"));
                    expect(r, "403|", "FORBIDDEN");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-32", "Phân quyền vai trò cán bộ", "BridgeServer POST /api/attendance/sessions", ATTACK,
                "Thủ thư (LIBRARIAN) mở phiên điểm danh", "403 FORBIDDEN, không có phiên mới", () -> {
                    ensureCourses();
                    String before = query("SELECT COUNT(*) FROM attendance_sessions WHERE course_code = 'SECA01'");
                    String r = http("POST", "/api/attendance/sessions", "{\"courseCode\":\"SECA01\"}", staffAuth("LIBRARIAN"));
                    expect(r, "403|", "FORBIDDEN");
                    expectEquals(before, query("SELECT COUNT(*) FROM attendance_sessions WHERE course_code = 'SECA01'"));
                    return seen(brief(r), "Số phiên SECA01 vẫn " + before);
                });
        tc("A-33", "Phân quyền vai trò cán bộ", "BridgeServer requireDev (POST /api/db/query)", VALID,
                "Kỹ thuật (DEV) chạy SELECT trong SQL Explorer", "200 ok=true", () -> {
                    String r = http("POST", "/api/db/query", "{\"sql\":\"SELECT COUNT(*) AS n FROM cards\"}", staffAuth("DEV"));
                    expect(r, "200|", "\"ok\":true");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-34", "Phân quyền vai trò cán bộ", "BridgeServer requireDev (POST /api/db/query)", ATTACK,
                "Giảng viên (LECTURER) chạy SQL Explorer", "403 FORBIDDEN", () -> {
                    String r = http("POST", "/api/db/query", "{\"sql\":\"SELECT default_pin FROM cards\"}", staffAuth("LECTURER"));
                    expect(r, "403|", "FORBIDDEN");
                    expectNot(r, "default_pin");
                    return seen(brief(r), "Thao tác chỉ đọc, không có dữ liệu nào đổi");
                });
        tc("A-35", "Phân quyền vai trò cán bộ", "BridgeServer requireDev (POST /api/db/query, GET /api/apdu/logs)", ATTACK,
                "Quản trị (ADMIN) dùng SQL Explorer và nhật ký APDU", "403 FORBIDDEN cho cả hai", () -> {
                    String admin = staffAuth("ADMIN");
                    String q = http("POST", "/api/db/query", "{\"sql\":\"SELECT default_pin FROM cards\"}", admin);
                    String logs = http("GET", "/api/apdu/logs", null, admin);
                    expect(q, "403|", "FORBIDDEN");
                    expect(logs, "403|", "FORBIDDEN");
                    return seen(brief(q) + " / " + brief(logs), "");
                });
        tc("A-36", "Phân quyền vai trò cán bộ", "BridgeServer requireAdmin (POST /api/admin/cards/issue)", ATTACK,
                "Kỹ thuật (DEV) phát hành thẻ mới", "403 FORBIDDEN, không có dòng thẻ mới", () -> {
                    exec("DELETE FROM cards WHERE student_id = 'SECDEV1'");
                    String r = http("POST", "/api/admin/cards/issue", "{\"studentId\":\"SECDEV1\",\"fullName\":\"Dev Card\","
                            + "\"dob\":\"01/01/2003\",\"className\":\"CT7C\",\"department\":\"CNTT\"}", staffAuth("DEV"));
                    expect(r, "403|", "FORBIDDEN");
                    String rows = query("SELECT COUNT(*) FROM cards WHERE student_id = 'SECDEV1'");
                    expectEquals("0", rows);
                    return seen(brief(r), "Không có dòng cards cho SECDEV1");
                });
        tc("A-37", "Phân quyền vai trò cán bộ", "BridgeServer requireStaff (GET /api/admin/accounts)", ATTACK,
                "Sinh viên dùng studentToken gọi API cán bộ", "401 SESSION_EXPIRED (không phải phiên cán bộ), không trả danh sách tài khoản", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/admin/accounts", null, studentAuth(SID));
                    expect(r, "401|");
                    expectNot(r, "\"accounts\"");
                    return seen(brief(r), "Không có danh sách tài khoản trong phản hồi");
                });

        // ---- lecturer and assigned courses ----
        tc("A-38", "Giảng viên chỉ quản lý học phần được giao", "BridgeServer POST /api/attendance/sessions/close (refuseOtherCourse)", VALID,
                "Giảng viên được giao SECA01 xem danh sách lớp và đóng phiên của SECA01", "200 roster, 200 closed=true", () -> {
                    String lecturer = assignedLecturer();
                    int mine = DatabaseManager.openAttendanceSession("SECA01", 10, 20).id;
                    try {
                        String roster = http("GET", "/api/attendance/sessions/roster?sessionId=" + mine, null, lecturer);
                        expect(roster, "200|");
                        String r = http("POST", "/api/attendance/sessions/close", "{\"sessionId\":" + mine + "}", lecturer);
                        expect(r, "200|", "\"closed\":true");
                        String status = query("SELECT status FROM attendance_sessions WHERE id = " + mine);
                        expectEquals("CLOSED", status);
                        return seen(brief(roster) + " / " + brief(r), "Phiên " + mine + " chuyển " + status);
                    } finally {
                        cleanCourses();
                    }
                });
        tc("A-39", "Giảng viên chỉ quản lý học phần được giao", "BridgeServer GET /api/attendance/sessions/roster, POST .../close", ATTACK,
                "Giảng viên xem danh sách lớp và đóng phiên của học phần SECA02 không được giao",
                "403 NOT_YOUR_COURSE cho cả hai, phiên vẫn OPEN", () -> {
                    String lecturer = assignedLecturer();
                    int other = DatabaseManager.openAttendanceSession("SECA02", 10, 20).id;
                    try {
                        String roster = http("GET", "/api/attendance/sessions/roster?sessionId=" + other, null, lecturer);
                        expect(roster, "403|", "NOT_YOUR_COURSE");
                        String r = http("POST", "/api/attendance/sessions/close", "{\"sessionId\":" + other + "}", lecturer);
                        expect(r, "403|", "NOT_YOUR_COURSE");
                        String status = query("SELECT status FROM attendance_sessions WHERE id = " + other);
                        expectEquals("OPEN", status);
                        return seen(brief(roster) + " / " + brief(r), "Phiên " + other + " vẫn " + status);
                    } finally {
                        cleanCourses();
                    }
                });
        tc("A-40", "Giảng viên chỉ quản lý học phần được giao", "BridgeServer POST /api/attendance/sessions (refuseOtherCourse)", ATTACK,
                "Giảng viên mở phiên điểm danh cho học phần SECA02 không được giao", "403 NOT_YOUR_COURSE, không có phiên mới", () -> {
                    String lecturer = assignedLecturer();
                    try {
                        String r = http("POST", "/api/attendance/sessions", "{\"courseCode\":\"SECA02\"}", lecturer);
                        expect(r, "403|", "NOT_YOUR_COURSE");
                        String n = query("SELECT COUNT(*) FROM attendance_sessions WHERE course_code = 'SECA02'");
                        expectEquals("0", n);
                        return seen(brief(r), "Không có phiên điểm danh SECA02");
                    } finally {
                        cleanCourses();
                    }
                });
        tc("A-41", "Bỏ phân công có hiệu lực ngay", "BridgeServer POST /api/attendance/sessions (đọc phân công từ CSDL)", ATTACK,
                "Quản trị bỏ phân công SECA01; giảng viên vẫn đang đăng nhập mở phiên SECA01",
                "403 NOT_YOUR_COURSE, không có phiên mới", () -> {
                    String lecturer = assignedLecturer();
                    try {
                        expect(http("POST", "/api/attendance/sessions", "{\"courseCode\":\"SECA01\"}", lecturer), "200|", "\"opened\":true");
                        exec("UPDATE attendance_sessions SET status = 'CLOSED' WHERE course_code = 'SECA01'");
                        expect(http("POST", "/api/admin/courses/lecturer", "{\"courseCode\":\"SECA01\",\"username\":\"\"}",
                                staffAuth("ADMIN")), "200|");
                        String before = query("SELECT COUNT(*) FROM attendance_sessions WHERE course_code = 'SECA01'");
                        String r = http("POST", "/api/attendance/sessions", "{\"courseCode\":\"SECA01\"}", lecturer);
                        expect(r, "403|", "NOT_YOUR_COURSE");
                        expectEquals(before, query("SELECT COUNT(*) FROM attendance_sessions WHERE course_code = 'SECA01'"));
                        return seen(brief(r), "Số phiên SECA01 vẫn " + before + " (chỉ phiên mở trước khi bỏ phân công)");
                    } finally {
                        cleanCourses();
                    }
                });

        // ---- staff account management ----
        tc("A-42", "Quản lý tài khoản cán bộ", "BridgeServer POST /api/admin/accounts (staffAccountAction)", VALID,
                "Quản trị nhập đúng mật khẩu của mình, khóa tài khoản thủ thư đang đăng nhập",
                "200; disabled = 1, phiên đang mở của thủ thư bị 401 ngay", () -> {
                    String admin = staffAuth("ADMIN");
                    String librarian = staffAuth("LIBRARIAN");
                    expect(http("GET", "/api/auth/me", null, librarian), "200|");
                    try {
                        String r = accountAction(admin, "LOCK", "sec_librarian", STAFF_PASSWORD);
                        expect(r, "200|", "\"ok\":true");
                        String me = http("GET", "/api/auth/me", null, librarian);
                        expect(me, "401|");
                        String disabled = query("SELECT disabled FROM admin_accounts WHERE username = 'sec_librarian'");
                        expectEquals("1", disabled);
                        expect(login("sec_librarian", STAFF_PASSWORD), "401|");
                        return seen(brief(r), "admin_accounts.disabled = " + disabled + "; phiên cũ của thủ thư: " + brief(me));
                    } finally {
                        exec("UPDATE admin_accounts SET disabled = 0 WHERE username = 'sec_librarian'");
                        loginFailures().keySet().removeIf(k -> k.startsWith("sec_librarian|"));
                    }
                });
        tc("A-43", "Quản lý tài khoản cán bộ phải nhập lại mật khẩu", "BridgeServer adminPasswordError", ATTACK,
                "Quản trị (phiên bị chiếm) khóa tài khoản thủ thư với mật khẩu sai",
                "403 (mật khẩu quản trị không đúng), tài khoản không bị khóa, ghi ADMIN_REAUTH_FAILED", () -> {
                    String admin = staffAuth("ADMIN");
                    String librarian = staffAuth("LIBRARIAN");
                    String audits = query("SELECT COUNT(*) FROM admin_audit_logs WHERE admin_username = 'sec_admin' AND action_type = 'ADMIN_REAUTH_FAILED'");
                    String r = accountAction(admin, "LOCK", "sec_librarian", "Sai-Mat-Khau-9");
                    expect(r, "403|");
                    String disabled = query("SELECT disabled FROM admin_accounts WHERE username = 'sec_librarian'");
                    expectEquals("0", disabled);
                    expect(http("GET", "/api/auth/me", null, librarian), "200|");
                    String after = query("SELECT COUNT(*) FROM admin_audit_logs WHERE admin_username = 'sec_admin' AND action_type = 'ADMIN_REAUTH_FAILED'");
                    expectEquals(String.valueOf(Integer.parseInt(audits) + 1), after);
                    return seen(brief(r), "disabled vẫn 0, phiên thủ thư còn dùng được, +1 dòng ADMIN_REAUTH_FAILED");
                });
        tc("A-44", "Không thao tác trên tài khoản của chính mình", "BridgeServer staffAccountAction", ATTACK,
                "Quản trị tự khóa tài khoản của chính mình (ghi hoa SEC_ADMIN)", "409, tài khoản không bị khóa", () -> {
                    String admin = staffAuth("ADMIN");
                    String r = accountAction(admin, "LOCK", "SEC_ADMIN", STAFF_PASSWORD);
                    expect(r, "409|");
                    String disabled = query("SELECT disabled FROM admin_accounts WHERE username = 'sec_admin'");
                    expectEquals("0", disabled);
                    expect(http("GET", "/api/auth/me", null, admin), "200|");
                    return seen(brief(r), "sec_admin.disabled vẫn " + disabled + ", phiên vẫn hợp lệ");
                });
        tc("A-45", "Không khóa/hạ quản trị viên cuối cùng", "DatabaseManager.updateStaffAccount (gọi từ POST /api/admin/accounts)", ATTACK,
                "Khi chỉ còn một quản trị viên hoạt động, khóa hoặc đổi vai trò người đó", "Cả hai bị từ chối 409, vai trò vẫn ADMIN", () -> {
                    staffAuth("ADMIN");
                    java.util.List<String> others = new java.util.ArrayList<>();
                    try (java.sql.Connection c = DatabaseManager.getConnection();
                         java.sql.PreparedStatement ps = c.prepareStatement(
                                 "SELECT username FROM admin_accounts WHERE role = 'ADMIN' AND disabled = 0 AND username != 'sec_admin'");
                         java.sql.ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) others.add(rs.getString(1));
                    }
                    for (String u : others) exec("UPDATE admin_accounts SET disabled = 1 WHERE username = '" + u.replace("'", "''") + "'");
                    try {
                        DatabaseManager.StaffResult lock = DatabaseManager.updateStaffAccount("sec_admin", "LOCK", null, null);
                        DatabaseManager.StaffResult demote = DatabaseManager.updateStaffAccount("sec_admin", "SET_ROLE", "DEV", null);
                        expectTrue("khóa bị từ chối", !lock.ok && lock.status == 409);
                        expectTrue("hạ vai trò bị từ chối", !demote.ok && demote.status == 409);
                        String role = query("SELECT role || '|' || disabled FROM admin_accounts WHERE username = 'sec_admin'");
                        expectEquals("ADMIN|0", role);
                        return seen(lock.status + " / " + demote.status + " " + lock.message, "sec_admin vẫn ADMIN, disabled = 0");
                    } finally {
                        for (String u : others) exec("UPDATE admin_accounts SET disabled = 0 WHERE username = '" + u.replace("'", "''") + "'");
                    }
                });
        tc("A-46", "Quản lý tài khoản cán bộ", "BridgeServer requireAdmin (POST /api/admin/accounts)", ATTACK,
                "Cán bộ Tài vụ (FINANCE) khóa tài khoản thủ thư với đúng mật khẩu của mình", "403 FORBIDDEN, tài khoản không bị khóa", () -> {
                    String librarian = staffAuth("LIBRARIAN");
                    String r = accountAction(staffAuth("FINANCE"), "LOCK", "sec_librarian", STAFF_PASSWORD);
                    expect(r, "403|", "FORBIDDEN");
                    String disabled = query("SELECT disabled FROM admin_accounts WHERE username = 'sec_librarian'");
                    expectEquals("0", disabled);
                    expect(http("GET", "/api/auth/me", null, librarian), "200|");
                    return seen(brief(r), "sec_librarian.disabled vẫn " + disabled);
                });

        // ---- forced card PIN change ----
        tc("A-47", "Bắt đổi PIN mặc định khi đăng nhập", "BridgeServer GET /api/cards/pin-status", VALID,
                "Thẻ mới PIN mặc định trên đầu đọc, ứng dụng hỏi trạng thái PIN", "200 mustChangePin=true", () -> {
                    freshStudentCard();
                    String r = http("GET", "/api/cards/pin-status?studentId=" + SID, null, null);
                    expect(r, "200|", "\"mustChangePin\":true");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", flag);
                    return seen(brief(r) + " mustChangePin=true", "cards.must_change_pin = " + flag);
                });
        tc("A-48", "Bắt đổi PIN mặc định khi đăng nhập", "BridgeServer GET /api/cards/pin-status", ATTACK,
                "Không có phiên quản trị, hỏi trạng thái PIN của " + OTHER + " (thẻ không nằm trên đầu đọc)", "403 FORBIDDEN", () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    mount(SID, INFO);
                    String r = http("GET", "/api/cards/pin-status?studentId=" + OTHER, null, null);
                    expect(r, "403|", "FORBIDDEN");
                    expectNot(r, "mustChangePin");
                    return seen(brief(r), "Không lộ trạng thái PIN/thẻ của " + OTHER);
                });
        tc("A-49", "Cờ đổi PIN chỉ xóa khi thẻ nhận PIN mới", "BridgeServer /api/apdu (INS 0x11) + POST /api/cards/pin-changed", VALID,
                "Sinh viên đổi PIN qua /api/apdu (thẻ trả 9000) rồi báo pin-changed", "200 updated=true, cờ mustChangePin xóa", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    expect(phoneApdu(SELECT_CAMPUS, own), "200|");
                    expect(phoneApdu(VERIFY_123456, own), "\"sw\":\"9000\"");
                    expect(phoneApdu("801100000E0631323334353606363534333231", own), "200|", "\"sw\":\"9000\"");
                    String r = http("POST", "/api/cards/pin-changed", "{\"studentId\":\"" + SID + "\"}", own);
                    expect(r, "200|", "\"updated\":true");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("0", flag);
                    return seen(brief(r) + " updated=true", "cards.must_change_pin = " + flag);
                });
        tc("A-50", "Cờ đổi PIN chỉ xóa khi thẻ nhận PIN mới", "BridgeServer POST /api/cards/pin-changed (requireViewer)", ATTACK,
                "Sinh viên " + OTHER + " báo pin-changed cho thẻ của " + SID, "403 FORBIDDEN, cờ mustChangePin vẫn bật", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/cards/pin-changed", "{\"studentId\":\"" + SID + "\"}", studentAuth(OTHER));
                    expect(r, "403|");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", flag);
                    return seen(brief(r), "cards.must_change_pin vẫn " + flag);
                });
        tc("A-51", "Cờ đổi PIN chỉ xóa khi thẻ nhận PIN mới", "BridgeServer POST /api/cards/pin-changed", ATTACK,
                "Sinh viên chưa đổi PIN nhưng tự báo pin-changed bằng token của mình", "409 PIN_CHANGE_NOT_SEEN, cờ vẫn bật", () -> {
                    freshStudentCard();
                    String r = http("POST", "/api/cards/pin-changed", "{\"studentId\":\"" + SID + "\"}", studentAuth(SID));
                    expect(r, "409|", "PIN_CHANGE_NOT_SEEN");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", flag);
                    return seen(brief(r), "cards.must_change_pin vẫn " + flag);
                });

        // ---- the PIN session belongs to the phone that typed the PIN ----
        tc("A-52", "Phiên PIN thuộc về thiết bị đã nhập PIN", "BridgeServer /api/apdu (pinSession)", ATTACK,
                "Sinh viên vừa nhập đúng PIN; máy khác trong mạng xin thử thách cho sinh viên đó rồi nhờ thẻ ký, không có hoặc đoán mã phiên PIN",
                "403 PIN_REQUIRED cả hai lần, không có chữ ký, không cấp token", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    int before = sessionsOf(SID);
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    expect(phoneApdu(VERIFY_123456, null), "\"sw\":\"9000\"");
                    String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    String sign = "8014000010" + between(challenge, "\"challengeHex\":\"", "\"");
                    String r = phoneApdu(sign, null);
                    expect(r, "403|", "PIN_REQUIRED");
                    expect(phoneApduInPinSession(sign, "0".repeat(64)), "403|", "PIN_REQUIRED");
                    expectEquals(String.valueOf(before), String.valueOf(sessionsOf(SID)));
                    return seen(brief(r), "Số phiên của " + SID + " vẫn " + before);
                });
        tc("A-53", "Phiên PIN thuộc về thiết bị đã nhập PIN", "BridgeServer /api/apdu (pinSession)", ATTACK,
                "Dùng lại mã phiên PIN cũ sau khi thẻ được SELECT và nhập PIN lại từ máy khác",
                "403 PIN_REQUIRED với mã cũ, mã mới vẫn dùng được", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String old = between(phoneApdu(VERIFY_123456, null), "\"pinSession\":\"", "\"");
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String current = between(phoneApdu(VERIFY_123456, null), "\"pinSession\":\"", "\"");
                    expectTrue("mỗi lần nhập PIN một mã khác nhau", !old.equals(current));
                    String r = phoneApduInPinSession(SIGN_16, old);
                    expect(r, "403|", "PIN_REQUIRED");
                    expect(phoneApduInPinSession(SIGN_16, current), "200|", "\"sw\":\"9000\"");
                    return seen(brief(r), "Mã phiên cũ không ký được");
                });
        tc("A-54", "Phiên PIN thuộc về thiết bị đã nhập PIN", "BridgeServer /api/apdu + /api/auth/verify-challenge", VALID,
                "Điện thoại đã nhập PIN đăng nhập trọn vẹn: VERIFY PIN, thử thách, thẻ ký kèm mã phiên PIN, xác minh",
                "200 verified, cấp studentToken", () -> {
                    freshStudentCard();
                    clearChallengeLimit();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String pinSession = between(phoneApdu(VERIFY_123456, null), "\"pinSession\":\"", "\"");
                    String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null);
                    String signed = phoneApduInPinSession("8014000010" + between(challenge, "\"challengeHex\":\"", "\""), pinSession);
                    expect(signed, "200|", "\"sw\":\"9000\"");
                    String r = answer(challenge, SID, jsonString(signed, "data"));
                    expect(r, "200|", "\"verified\":true", "studentToken");
                    return seen(brief(r) + " verified", "Phiên sinh viên " + SID + " mới mở");
                });
        tc("A-55", "Phiên PIN thuộc về thiết bị đã nhập PIN", "BridgeServer /api/apdu (pinSession)", ATTACK,
                "Xin mã phiên PIN bằng PIN sai, hoặc bằng PIN ví thay cho PIN thẻ",
                "Thẻ trả 63C2 và không có pinSession; PIN ví đúng cũng không có pinSession", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String wrong = phoneApdu("8010000006303030303030", null);
                    expect(wrong, "\"sw\":\"63C2\"");
                    expectNot(wrong, "pinSession");
                    String own = studentAuth(SID);
                    expect(phoneApdu(SELECT_WALLET, own), "200|");
                    String wallet = phoneApdu(VERIFY_123456, own);
                    expect(wallet, "\"sw\":\"9000\"");
                    expectNot(wallet, "pinSession");
                    return seen(brief(wrong), "Không trả lời nào có pinSession");
                });
    }

    // ---- helpers -----------------------------------------------------------------------------------------------

    /** The phone's card login for asked: challenge, signature of the card on the reader, verification. */
    private static String cardLogin(String asked, String answeredAs) throws Exception {
        String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + asked + "\"}", null);
        expect(challenge, "200|");
        expectEquals("9000", sw(apdu(SELECT_CAMPUS)));
        String signed = apdu("8014000010" + between(challenge, "\"challengeHex\":\"", "\""));
        expectEquals("9000", sw(signed));
        return answer(challenge, answeredAs, signed.substring(0, signed.length() - 4));
    }

    private static String answer(String challenge, String sid, String signatureHex) throws Exception {
        return http("POST", "/api/auth/verify-challenge", "{\"challengeId\":\"" + between(challenge, "\"challengeId\":\"", "\"")
                + "\",\"studentId\":\"" + sid + "\",\"signatureHex\":\"" + signatureHex + "\"}", null);
    }

    /** A challenge answer without its random parts and the id asked for. */
    private static String shape(String answer, String asked) {
        return answer.replaceAll("[0-9A-F]{32}", "#").replace("\"" + asked + "\"", "ID");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, long[]> challengeRequests() throws Exception {
        return (Map<String, long[]>) field("challengeRequests").get(null);
    }

    private static void clearChallengeLimit() throws Exception {
        challengeRequests().clear();
    }

    private static String challengeCount() throws Exception {
        long[] w = challengeRequests().get("127.0.0.1");
        return w == null ? "0" : String.valueOf(w.length > 1 ? w[1] : w[0]);
    }

    private static int pendingChallenges() throws Exception {
        return ((Map<?, ?>) field("pendingAuthChallenges").get(null)).size();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map.Entry<String, Long>> studentSessions() throws Exception {
        return (Map<String, Map.Entry<String, Long>>) field("studentSessions").get(null);
    }

    private static int sessionsOf(String sid) throws Exception {
        int n = 0;
        for (Map.Entry<String, Long> e : studentSessions().values()) if (sid.equalsIgnoreCase(e.getKey())) n++;
        return n;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, long[]> loginFailures() throws Exception {
        return (Map<String, long[]>) field("adminLoginFailures").get(null);
    }

    private static int adminSessionsOf(String user) throws Exception {
        int n = 0;
        for (Object s : ((Map<?, ?>) field("activeAdminSessions").get(null)).values()) {
            java.lang.reflect.Field f = s.getClass().getDeclaredField("username");
            f.setAccessible(true);
            if (user.equalsIgnoreCase(String.valueOf(f.get(s)))) n++;
        }
        return n;
    }

    private static String uniqueUser(String prefix) {
        return prefix + "_" + Long.toString(System.nanoTime() % 1_000_000_000L, 36);
    }

    private static void createStaff(String user, String role, String password) throws Exception {
        dropStaff(user);
        String salt = DatabaseManager.generateSalt();
        exec("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('" + user + "', '"
                + DatabaseManager.hashPassword(password, salt) + "', '" + salt + "', 'Cán bộ thử', '" + role + "')");
    }

    private static void dropStaff(String user) throws Exception {
        exec("DELETE FROM admin_accounts WHERE username = '" + user + "'");
    }

    private static String login(String user, String password) throws Exception {
        return http("POST", "/api/auth/admin-login", "{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}", null);
    }

    private static String accountAction(String token, String action, String username, String password) throws Exception {
        return http("POST", "/api/admin/accounts", "{\"action\":\"" + action + "\",\"username\":\"" + username
                + "\",\"adminPassword\":\"" + password + "\"}", token);
    }

    private static void ensureCourses() throws Exception {
        exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES "
                + "('SECA01', 'Mon duoc giao', 'GV', 'P1'), ('SECA02', 'Mon nguoi khac', 'GV', 'P2')");
    }

    /** A logged-in lecturer sec_lecturer to whom the admin assigned SECA01 (not SECA02), with no session open yet. */
    private static String assignedLecturer() throws Exception {
        cleanCourses();
        ensureCourses();
        String lecturer = staffAuth("LECTURER");
        expect(http("POST", "/api/admin/courses/lecturer", "{\"courseCode\":\"SECA01\",\"username\":\"sec_lecturer\"}",
                staffAuth("ADMIN")), "200|");
        return lecturer;
    }

    private static void cleanCourses() throws Exception {
        exec("DELETE FROM attendance_sessions WHERE course_code IN ('SECA01', 'SECA02')");
        exec("DELETE FROM courses WHERE course_code IN ('SECA01', 'SECA02')");
    }

    private static String sha256Hex(String s) throws Exception {
        return hex(java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
    }
}
