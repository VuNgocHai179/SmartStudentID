import java.lang.reflect.Method;

/** C. Nghiệp vụ: thư viện, điểm danh, ví, nạp tiền, POS */
final class SecurityCasesBusiness extends SecurityCaseBase {
    private SecurityCasesBusiness() {
    }

    // Book codes of this group only, so other groups' library rows are never touched
    private static final int BOOK_A = 0x0C01;
    private static final int BOOK_B = 0x0C02;
    private static final int BOOK_MISSING = 0x0C0F;
    private static final String COURSE = "SECC01";
    private static final String FIN_PASSWORD = STAFF_PASSWORD;
    private static final BankGateway.Config BANK = new BankGateway.Config("970436", "Vietcombank", "0123456789", "",
            "NGUYEN VAN A", "0123456789ABCDEF0123");

    static void run() throws Exception {
        SecurityAcceptanceTest.group("C. Nghiệp vụ: thư viện, điểm danh, ví, nạp tiền, POS");
        library();
        attendance();
        wallet();
        topUp();
        refunds();
        pos();
    }

    // ---- library -------------------------------------------------------------------------------------------------

    private static void library() {
        String where = "BridgeServer POST /api/books";
        tc("C-01", "Biên nhận mượn sách ký bởi thẻ", where, VALID,
                "Sinh viên mượn sách còn trống bằng biên nhận mới do thẻ ký (INS 0x31 P1=02)",
                "200 saved:true, bảng book_loans ghi đúng mã sinh viên", () -> {
                    freshStudentCard();
                    freeCopy(BOOK_A);
                    long now = nowSec();
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now, bookReceipt(0x31, 0x02, BOOK_A, now), true),
                            studentAuth(SID));
                    expect(r, "200|", "\"saved\":true");
                    String loan = loanRow(BOOK_A);
                    expectEquals("1|" + SID + "|" + now, loan);
                    return seen(brief(r), "book_loans: borrowed=1, student_id=" + SID);
                });
        tc("C-02", "Chống phát lại biên nhận thư viện", where, ATTACK,
                "Mượn rồi trả sách, sau đó gửi lại biên nhận mượn cũ để mượn lại",
                "409 REPLAYED_RECEIPT, sách vẫn ở trạng thái đã trả", () -> {
                    freshStudentCard();
                    freeCopy(BOOK_A);
                    String own = studentAuth(SID);
                    long now = nowSec();
                    String borrow = bookReceipt(0x31, 0x02, BOOK_A, now - 20);
                    expect(http("POST", "/api/books", bookBody(BOOK_A, now - 20, borrow, true), own), "200|");
                    expect(http("POST", "/api/books", bookBody(BOOK_A, now - 10, bookReceipt(0x32, 0x01, BOOK_A, now - 10), false), own), "200|");
                    String before = loanRow(BOOK_A);
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now - 20, borrow, true), own);
                    expect(r, "409|", "REPLAYED_RECEIPT");
                    expectEquals(before, loanRow(BOOK_A));
                    expect(before, "0|");
                    return seen(brief(r), "book_loans không đổi: borrowed=0");
                });
        tc("C-03", "Biên nhận thư viện quá hạn 300 giây", where, ATTACK,
                "Gửi biên nhận mượn hợp lệ nhưng ký cách đây 1000 giây",
                "409 STALE_RECEIPT, sách vẫn trống", () -> {
                    freshStudentCard();
                    freeCopy(BOOK_A);
                    long old = nowSec() - 1000;
                    String r = http("POST", "/api/books", bookBody(BOOK_A, old, bookReceipt(0x31, 0x02, BOOK_A, old), true),
                            studentAuth(SID));
                    expect(r, "409|", "STALE_RECEIPT");
                    expectEquals("0||0", loanRow(BOOK_A));
                    return seen(brief(r), "book_loans không đổi: borrowed=0, chưa ai mượn");
                });
        tc("C-04", "Không mượn sách người khác đang mượn", where, ATTACK,
                "Sinh viên gửi biên nhận mượn hợp lệ cho cuốn TEST02 đang mượn",
                "409 BOOK_ON_LOAN, khoản mượn của TEST02 giữ nguyên", () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    long now = nowSec();
                    lentTo(BOOK_A, OTHER, now - 100);
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now - 5, bookReceipt(0x31, 0x02, BOOK_A, now - 5), true),
                            studentAuth(SID));
                    expect(r, "409|", "BOOK_ON_LOAN");
                    expectEquals("1|" + OTHER + "|" + (now - 100), loanRow(BOOK_A));
                    return seen(brief(r), "book_loans: vẫn do " + OTHER + " mượn");
                });
        tc("C-05", "Chỉ người mượn mới trả được sách", where, ATTACK,
                "Sinh viên gửi biên nhận trả (INS 0x32) cho cuốn TEST02 đang mượn",
                "409 NOT_BORROWER, khoản mượn của TEST02 giữ nguyên", () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    long now = nowSec();
                    // The card signs a return only for a book it holds, so the borrow is made on the card but never posted
                    freeCopy(BOOK_A);
                    bookReceipt(0x31, 0x02, BOOK_A, now - 6);
                    lentTo(BOOK_A, OTHER, now - 100);
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now - 4, bookReceipt(0x32, 0x01, BOOK_A, now - 4), false),
                            studentAuth(SID));
                    expect(r, "409|", "NOT_BORROWER");
                    expectEquals("1|" + OTHER + "|" + (now - 100), loanRow(BOOK_A));
                    return seen(brief(r), "book_loans: vẫn do " + OTHER + " mượn");
                });
        tc("C-06", "Không thêm sách ngoài danh mục qua biên nhận", where, ATTACK,
                "Gửi biên nhận mượn hợp lệ cho mã sách không có trong thư viện",
                "404 BOOK_NOT_FOUND, không có dòng sách mới", () -> {
                    freshStudentCard();
                    exec("DELETE FROM book_loans WHERE book_code = " + BOOK_MISSING);
                    long now = nowSec();
                    String r = http("POST", "/api/books", bookBody(BOOK_MISSING, now, bookReceipt(0x31, 0x02, BOOK_MISSING, now), true),
                            studentAuth(SID));
                    expect(r, "404|", "BOOK_NOT_FOUND");
                    expectEquals("0", query("SELECT COUNT(*) FROM book_loans WHERE book_code = " + BOOK_MISSING));
                    return seen(brief(r), "book_loans: không có dòng mã " + BOOK_MISSING);
                });
        tc("C-07", "Trả sách bằng biên nhận trả của chính người mượn", where, VALID,
                "Sinh viên đang mượn sách gửi biên nhận trả mới (INS 0x32 P1=01)",
                "200 saved:true, sách về trạng thái trống", () -> {
                    freshStudentCard();
                    freeCopy(BOOK_A);
                    String own = studentAuth(SID);
                    long now = nowSec();
                    expect(http("POST", "/api/books", bookBody(BOOK_A, now - 10, bookReceipt(0x31, 0x02, BOOK_A, now - 10), true), own), "200|");
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now, bookReceipt(0x32, 0x01, BOOK_A, now), false), own);
                    expect(r, "200|", "\"saved\":true");
                    expect(loanRow(BOOK_A), "0|");
                    return seen(brief(r), "book_loans: borrowed=0");
                });
        tc("C-08", "POST /api/books cần phiên sinh viên", where, ATTACK,
                "Gửi biên nhận mượn hợp lệ nhưng không có token sinh viên",
                "401 UNAUTHORIZED, sách vẫn trống", () -> {
                    freshStudentCard();
                    freeCopy(BOOK_A);
                    long now = nowSec();
                    String r = http("POST", "/api/books", bookBody(BOOK_A, now, bookReceipt(0x31, 0x02, BOOK_A, now), true), null);
                    expect(r, "401|");
                    expectEquals("0||0", loanRow(BOOK_A));
                    return seen(brief(r), "book_loans không đổi: borrowed=0");
                });
        tc("C-09", "Sinh viên xem được khoản mượn của mình", "BridgeServer GET /api/books (getBooksJson)", VALID,
                "Sinh viên đang mượn sách gọi GET /api/books bằng token của mình",
                "200, dòng sách của mình có studentId=TEST01", () -> {
                    freshStudentCard();
                    lentTo(BOOK_A, SID, nowSec() - 50);
                    String r = http("GET", "/api/books", null, studentAuth(SID));
                    expect(r, "200|", "\"bookCode\":" + BOOK_A + ",\"studentId\":\"" + SID + "\"");
                    return seen(brief(r) + " studentId=" + SID, "Không thay đổi dữ liệu");
                });
        tc("C-10", "Ẩn người mượn khác với sinh viên", "BridgeServer GET /api/books (getBooksJson)", ATTACK,
                "Sinh viên TEST01 gọi GET /api/books khi TEST02 đang mượn một cuốn",
                "200, dòng sách của TEST02 có studentId, borrowerName, chữ ký rỗng", () -> {
                    freshStudentCard();
                    newCard(OTHER, "123456");
                    lentTo(BOOK_B, OTHER, nowSec() - 50);
                    String r = http("GET", "/api/books", null, studentAuth(SID));
                    expect(r, "200|", "\"bookCode\":" + BOOK_B + ",\"studentId\":\"\",\"borrowerName\":\"\"");
                    expectNot(r, OTHER);
                    expectNot(r, "Other Student");
                    return seen(brief(r) + " studentId=\"\" cho sách " + BOOK_B, "Không lộ mã/tên " + OTHER);
                });
    }

    // ---- attendance ----------------------------------------------------------------------------------------------

    private static void attendance() {
        String where = "BridgeServer POST /api/attendance/checkin";
        tc("C-11", "Điểm danh bằng mã 6 số với phiên sinh viên", where, VALID,
                "Sinh viên đã đăng ký học phần gửi OTP đúng của phiên đang mở bằng token của mình",
                "200 method=OTP_CODE, đúng 1 dòng attendance_logs", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String r = http("POST", "/api/attendance/checkin", otpBody(s, otp(s)), studentAuth(SID));
                    expect(r, "200|", "\"method\":\"OTP_CODE\"");
                    expectEquals("1", attendanceRows(s));
                    return seen(brief(r), "attendance_logs: 1 dòng cho phiên " + s);
                });
        tc("C-12", "Điểm danh bằng QR động đúng khung thời gian", where, VALID,
                "Sinh viên quét QR hiện tại (HMAC đúng, đúng khung 20 giây) bằng token của mình",
                "200 method=QR_SCAN, đúng 1 dòng attendance_logs", () -> {
                    freshStudentCard();
                    int s = openSession();
                    long slot = nowSec() / 20;
                    String r = http("POST", "/api/attendance/checkin", qrBody(s, qr(s, slot), slot), studentAuth(SID));
                    expect(r, "200|", "\"method\":\"QR_SCAN\"");
                    expectEquals("1", attendanceRows(s));
                    return seen(brief(r), "attendance_logs: 1 dòng cho phiên " + s);
                });
        tc("C-13", "Điểm danh cần phiên sinh viên", where, ATTACK,
                "Gửi OTP đúng nhưng không có token", "401 UNAUTHORIZED, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String r = http("POST", "/api/attendance/checkin", otpBody(s, otp(s)), null);
                    expect(r, "401|");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
        tc("C-14", "Không điểm danh hộ bằng token người khác", where, ATTACK,
                "TEST02 dùng token của mình gửi điểm danh cho TEST01", "403 FORBIDDEN, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String r = http("POST", "/api/attendance/checkin", otpBody(s, otp(s)), studentAuth(OTHER));
                    expect(r, "403|", "FORBIDDEN");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
        tc("C-15", "CARD_READER chỉ dành cho quản trị", where, ATTACK,
                "Sinh viên tự gửi method=CARD_READER bằng token của mình",
                "403 CARD_READER_ADMIN_ONLY, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String body = "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s + ",\"method\":\"CARD_READER\",\"timestampSeconds\":"
                            + nowSec() + ",\"rsaSignatureHex\":\"00\"}";
                    String r = http("POST", "/api/attendance/checkin", body, studentAuth(SID));
                    expect(r, "403|", "CARD_READER_ADMIN_ONLY");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
        tc("C-16", "Mỗi sinh viên điểm danh một lần mỗi phiên", where, ATTACK,
                "Điểm danh OTP thành công rồi gửi lại lần hai", "409 ALREADY_CHECKED_IN, vẫn 1 dòng", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String own = studentAuth(SID);
                    expect(http("POST", "/api/attendance/checkin", otpBody(s, otp(s)), own), "200|");
                    String count = query("SELECT attendance_count FROM cards WHERE student_id = '" + SID + "'");
                    String r = http("POST", "/api/attendance/checkin", otpBody(s, otp(s)), own);
                    expect(r, "409|", "ALREADY_CHECKED_IN");
                    expectEquals("1", attendanceRows(s));
                    expectEquals(count, query("SELECT attendance_count FROM cards WHERE student_id = '" + SID + "'"));
                    return seen(brief(r), "attendance_logs vẫn 1 dòng, attendance_count không tăng (" + count + ")");
                });
        tc("C-17", "QR động hết hạn (chống chụp ảnh gửi hộ)", where, ATTACK,
                "Gửi QR có HMAC đúng nhưng của khung thời gian cách đây 100 giây", "400 QR_EXPIRED, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    long slot = nowSec() / 20 - 5;
                    String r = http("POST", "/api/attendance/checkin", qrBody(s, qr(s, slot), slot), studentAuth(SID));
                    expect(r, "400|", "QR_EXPIRED");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
        tc("C-18", "QR phải có HMAC đúng của phiên", where, ATTACK,
                "Sửa phần mã HMAC trên QR hiện tại", "400 QR_INVALID, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    long slot = nowSec() / 20;
                    String good = qr(s, slot);
                    String forged = good.substring(0, good.lastIndexOf('|') + 1) + "00000000000000000000000000000000";
                    String r = http("POST", "/api/attendance/checkin", qrBody(s, forged, slot), studentAuth(SID));
                    expect(r, "400|", "QR_INVALID");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
        tc("C-19", "Mã 6 số phải đúng của phiên", where, ATTACK,
                "Gửi mã 6 số đoán bừa", "400 OTP_INVALID, không có dòng điểm danh", () -> {
                    freshStudentCard();
                    int s = openSession();
                    String good = otp(s);
                    String guess = good.equals("000000") ? "111111" : "000000";
                    String r = http("POST", "/api/attendance/checkin", otpBody(s, guess), studentAuth(SID));
                    expect(r, "400|", "OTP_INVALID");
                    expectEquals("0", attendanceRows(s));
                    return seen(brief(r), "Không có dòng điểm danh mới");
                });
    }

    // ---- wallet receipts -----------------------------------------------------------------------------------------

    private static void wallet() {
        String where = "BridgeServer POST /api/wallet";
        String merchant = "Căng-tin Học viện Khu A";
        tc("C-20", "Ghi giao dịch ví có biên nhận RSA của thẻ", where, VALID,
                "Thẻ trừ 10.000 đ, điện thoại gửi biên nhận ký bởi ví bằng token của chính sinh viên",
                "200 saved:true, dòng giao dịch đúng đơn vị và số tiền", () -> {
                    walletCard(500000);
                    long ts = nowSec();
                    String r = http("POST", "/api/wallet", walletReceipt(ts, 500000, "Cơm trưa", merchant, "FT-FAKE"), studentAuth(SID));
                    expect(r, "200|", "\"saved\":true");
                    String row = query("SELECT tx_type || '|' || amount || '|' || counterparty FROM wallet_transactions WHERE student_id = '"
                            + SID + "' AND timestamp_seconds = " + ts);
                    expectEquals("DEBIT|10000|" + merchant, row);
                    return seen(brief(r), "wallet_transactions: " + row);
                });
        tc("C-21", "Ghi giao dịch ví cần đúng phiên sinh viên", where, ATTACK,
                "Gửi biên nhận ví hợp lệ của TEST01 không có token, rồi bằng token TEST02",
                "401 UNAUTHORIZED và 403 FORBIDDEN, giao dịch không được gắn tên đơn vị", () -> {
                    walletCard(500000);
                    long ts = nowSec();
                    String body = walletReceipt(ts, 500000, "Cơm trưa", merchant, "");
                    String none = http("POST", "/api/wallet", body, null);
                    String other = http("POST", "/api/wallet", body, studentAuth(OTHER));
                    expect(none, "401|");
                    expect(other, "403|", "FORBIDDEN");
                    String named = query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID
                            + "' AND (counterparty <> '' OR description <> '')");
                    expectEquals("0", named);
                    return seen(brief(none) + " / " + brief(other), "Không có giao dịch nào được ghi tên đơn vị/nội dung");
                });
        tc("C-22", "Biên nhận ví phải có chữ ký RSA đúng", where, ATTACK,
                "Gửi giao dịch trừ 10.000 đ với chữ ký giả (không do thẻ ký)",
                "403 INVALID_RSA_SIGNATURE, số dư và lịch sử ví không đổi", () -> {
                    walletCard(500000);
                    long ts = nowSec();
                    String body = "{\"studentId\":\"" + SID + "\",\"txType\":\"DEBIT\",\"amount\":10000,\"balanceBefore\":500000,"
                            + "\"balanceAfter\":490000,\"counterparty\":\"" + merchant + "\",\"description\":\"x\",\"timestampSeconds\":"
                            + ts + ",\"rsaSignatureHex\":\"" + "AB".repeat(128) + "\"}";
                    String r = http("POST", "/api/wallet", body, studentAuth(SID));
                    expect(r, "403|", "INVALID_RSA_SIGNATURE");
                    expectEquals("500000", dbBalance());
                    expectEquals("0", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                    return seen(brief(r), "Số dư vẫn 500.000 đ, không có giao dịch mới");
                });
        tc("C-23", "Tên đơn vị lạ bị thay bằng nhãn chung", where, ATTACK,
                "Biên nhận ví hợp lệ nhưng client tự đặt tên đơn vị \"Ngân hàng giả\"",
                "200, giao dịch ghi đơn vị \"Đơn vị không có trong danh mục\"", () -> {
                    walletCard(500000);
                    long ts = nowSec();
                    String r = http("POST", "/api/wallet", walletReceipt(ts, 500000, "x", "Ngân hàng giả", ""), studentAuth(SID));
                    expect(r, "200|");
                    String party = query("SELECT counterparty FROM wallet_transactions WHERE student_id = '" + SID
                            + "' AND timestamp_seconds = " + ts);
                    expectEquals(BridgeServer.UNLISTED_PAYEE, party);
                    return seen(brief(r), "counterparty = " + party);
                });
        tc("C-24", "Mã giao dịch do máy chủ sinh", where, ATTACK,
                "Biên nhận ví hợp lệ kèm txRef \"FT-FAKE\" do client tự đặt",
                "200, tx_ref là mã máy chủ tạo, không phải FT-FAKE", () -> {
                    walletCard(500000);
                    long ts = nowSec();
                    String r = http("POST", "/api/wallet", walletReceipt(ts, 500000, "x", merchant, "FT-FAKE"), studentAuth(SID));
                    expect(r, "200|");
                    String ref = query("SELECT tx_ref FROM wallet_transactions WHERE student_id = '" + SID + "' AND timestamp_seconds = " + ts);
                    expectEquals(DatabaseManager.generateBankTxRef(SID, false, ts, 10000), ref);
                    expectNot(ref, "FAKE");
                    return seen(brief(r), "tx_ref = " + ref);
                });
    }

    // ---- online top-up -------------------------------------------------------------------------------------------

    private static void topUp() {
        String where = "BridgeServer POST /api/wallet/topup-orders";
        tc("C-25", "Tạo lệnh nạp online bằng phiên sinh viên", where, VALID,
                "Sinh viên tạo lệnh 10.000 đ và 5.000.000 đ (hai biên) bằng token của mình",
                "200 AWAITING_PAYMENT cho cả hai, 2 lệnh trong topup_orders", () -> {
                    topUpCard();
                    String own = studentAuth(SID);
                    String low = http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own);
                    String high = http("POST", "/api/wallet/topup-orders", "{\"amount\":5000000}", own);
                    expect(low, "200|", "AWAITING_PAYMENT");
                    expect(high, "200|", "AWAITING_PAYMENT");
                    expectEquals("2", openOrders());
                    return seen(brief(low) + " / " + brief(high), "topup_orders: 2 lệnh AWAITING_PAYMENT");
                });
        tc("C-26", "Lệnh nạp chỉ cho sinh viên đăng nhập bằng thẻ", where, ATTACK,
                "Tạo lệnh nạp không token, rồi bằng token quản trị", "401 UNAUTHORIZED và 403 STUDENT_ONLY, không có lệnh", () -> {
                    topUpCard();
                    String none = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", null);
                    String admin = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", staffAuth("ADMIN"));
                    expect(none, "401|");
                    expect(admin, "403|", "STUDENT_ONLY");
                    expectEquals("0", query("SELECT COUNT(*) FROM topup_orders"
                            + " WHERE student_id = '" + SID + "'"));
                    return seen(brief(none) + " / " + brief(admin), "topup_orders: 0 lệnh");
                });
        tc("C-27", "Số tiền nạp 10.000–5.000.000 đ, bước 1.000 đ", where, ATTACK,
                "Tạo lệnh 9.000 đ, 50.500 đ, 5.001.000 đ và -10.000 đ", "400 INVALID_AMOUNT cho cả bốn, không có lệnh", () -> {
                    topUpCard();
                    String own = studentAuth(SID);
                    StringBuilder seenCodes = new StringBuilder();
                    for (String amount : new String[]{"9000", "50500", "5001000", "-10000"}) {
                        String r = http("POST", "/api/wallet/topup-orders", "{\"amount\":" + amount + "}", own);
                        expect(r, "400|", "INVALID_AMOUNT");
                        seenCodes.append(seenCodes.length() == 0 ? "" : ", ").append(amount).append(": ").append(brief(r));
                    }
                    expectEquals("0", query("SELECT COUNT(*) FROM topup_orders WHERE student_id = '" + SID + "'"));
                    return seen(seenCodes.toString(), "topup_orders: 0 lệnh");
                });
        tc("C-28", "Tối đa 3 lệnh nạp đang chờ", where, ATTACK,
                "Tạo liên tiếp 4 lệnh 10.000 đ", "3 lệnh đầu 200, lệnh thứ tư 429 TOO_MANY_OPEN_ORDERS", () -> {
                    topUpCard();
                    String own = studentAuth(SID);
                    for (int i = 0; i < 3; i++) expect(http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own), "200|");
                    String r = http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own);
                    expect(r, "429|", "TOO_MANY_OPEN_ORDERS");
                    expectEquals("3", openOrders());
                    return seen(brief(r), "topup_orders: vẫn 3 lệnh chờ");
                });
        tc("C-29", "Thẻ thu hồi hoặc bị khóa không tạo lệnh nạp", where, ATTACK,
                "Tạo lệnh khi thẻ REVOKED, rồi khi thẻ bị quản trị khóa", "403 CARD_NOT_ACTIVE cả hai lần, không có lệnh", () -> {
                    topUpCard();
                    String own = studentAuth(SID);
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    String revoked = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", own);
                    exec("UPDATE cards SET card_status = 'ACTIVE' WHERE student_id = '" + SID + "'");
                    DatabaseManager.updateCardLockState(SID, true);
                    String locked = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", own);
                    DatabaseManager.updateCardLockState(SID, false);
                    expect(revoked, "403|", "CARD_NOT_ACTIVE");
                    expect(locked, "403|", "CARD_NOT_ACTIVE");
                    expectEquals("0", query("SELECT COUNT(*) FROM topup_orders WHERE student_id = '" + SID + "'"));
                    return seen(brief(revoked) + " / " + brief(locked), "topup_orders: 0 lệnh");
                });

        String hook = "BridgeServer POST /api/payment-gateway/webhook (handleGatewayWebhook)";
        tc("C-30", "Thông báo thanh toán có HMAC đúng", hook, VALID,
                "Cổng thử nghiệm gửi thông báo ký HMAC-SHA256 đúng, giờ hiện tại, đúng số tiền",
                "200 accepted:true duplicate:false, lệnh PAID", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    String body = BridgeServer.gatewayWebhookBody(id, 50000, txn(), now);
                    String r = webhook(now, BridgeServer.signGatewayWebhook(now, body), body);
                    expect(r, "200|", "\"accepted\":true", "\"duplicate\":false");
                    expectEquals("PAID", orderStatus(id));
                    return seen(brief(r) + " accepted", "Lệnh " + id + ": PAID");
                });
        tc("C-31", "Thông báo thanh toán phải có HMAC đúng", hook, ATTACK,
                "Gửi thông báo với chữ ký HMAC của thân khác, rồi không có chữ ký",
                "401 BAD_SIGNATURE cả hai lần, lệnh vẫn AWAITING_PAYMENT", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    String body = BridgeServer.gatewayWebhookBody(id, 50000, txn(), now);
                    String forged = webhook(now, BridgeServer.signGatewayWebhook(now, body.replace("50000", "50001")), body);
                    String empty = webhook(now, "", body);
                    expect(forged, "401|", "BAD_SIGNATURE");
                    expect(empty, "401|", "BAD_SIGNATURE");
                    expectEquals("AWAITING_PAYMENT", orderStatus(id));
                    return seen(brief(forged) + " / " + brief(empty), "Lệnh vẫn AWAITING_PAYMENT");
                });
        tc("C-32", "Thông báo thanh toán lệch giờ tối đa 300 giây", hook, ATTACK,
                "Gửi thông báo ký đúng nhưng timestamp lệch 301 giây", "401 STALE_TIMESTAMP, lệnh vẫn AWAITING_PAYMENT", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    long stale = now - BridgeServer.GATEWAY_MAX_SKEW_SECONDS - 1;
                    String body = BridgeServer.gatewayWebhookBody(id, 50000, txn(), stale);
                    String r = webhook(stale, BridgeServer.signGatewayWebhook(stale, body), body);
                    expect(r, "401|", "STALE_TIMESTAMP");
                    expectEquals("AWAITING_PAYMENT", orderStatus(id));
                    return seen(brief(r), "Lệnh vẫn AWAITING_PAYMENT");
                });
        tc("C-33", "Thông báo phải đúng số tiền của lệnh", hook, ATTACK,
                "Gửi thông báo ký đúng báo đã trả 10.000 đ cho lệnh 50.000 đ", "400 AMOUNT_MISMATCH, lệnh vẫn AWAITING_PAYMENT", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    String body = BridgeServer.gatewayWebhookBody(id, 10000, txn(), now);
                    String r = webhook(now, BridgeServer.signGatewayWebhook(now, body), body);
                    expect(r, "400|", "AMOUNT_MISMATCH");
                    expectEquals("AWAITING_PAYMENT", orderStatus(id));
                    return seen(brief(r), "Lệnh vẫn AWAITING_PAYMENT");
                });
        tc("C-34", "Phát lại thông báo không trả tiền hai lần", hook, ATTACK,
                "Gửi lại y hệt thông báo đã được chấp nhận", "200 duplicate:true, lệnh PAID một lần, 1 nhật ký ONLINE_TOPUP_PAID", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    String body = BridgeServer.gatewayWebhookBody(id, 50000, txn(), now);
                    String sig = BridgeServer.signGatewayWebhook(now, body);
                    expect(webhook(now, sig, body), "200|", "\"duplicate\":false");
                    String paidAt = query("SELECT paid_at FROM topup_orders WHERE order_id = '" + id + "'");
                    String r = webhook(now, sig, body);
                    expect(r, "200|", "\"duplicate\":true");
                    expectEquals("PAID", orderStatus(id));
                    expectEquals(paidAt, query("SELECT paid_at FROM topup_orders WHERE order_id = '" + id + "'"));
                    expectEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'ONLINE_TOPUP_PAID' AND description LIKE '%" + id + "%'"));
                    return seen(brief(r) + " duplicate:true", "Lệnh PAID, 1 dòng ONLINE_TOPUP_PAID");
                });
        tc("C-35", "Mã giao dịch cổng chỉ trả cho một lệnh", hook, ATTACK,
                "Dùng lại gatewayTxnId của lệnh đã trả cho một lệnh khác cùng số tiền", "409 TXN_ALREADY_USED, lệnh thứ hai vẫn AWAITING_PAYMENT", () -> {
                    topUpCard();
                    long now = nowSec();
                    String first = newOrder(50000, now);
                    String second = newOrder(50000, now);
                    String t = txn();
                    String b1 = BridgeServer.gatewayWebhookBody(first, 50000, t, now);
                    expect(webhook(now, BridgeServer.signGatewayWebhook(now, b1), b1), "200|");
                    String b2 = BridgeServer.gatewayWebhookBody(second, 50000, t, now);
                    String r = webhook(now, BridgeServer.signGatewayWebhook(now, b2), b2);
                    expect(r, "409|", "TXN_ALREADY_USED");
                    expectEquals("AWAITING_PAYMENT", orderStatus(second));
                    return seen(brief(r), "Lệnh thứ hai vẫn AWAITING_PAYMENT");
                });
        tc("C-36", "Lệnh đã thanh toán không trả lại lần nữa", hook, ATTACK,
                "Gửi thông báo ký đúng với gatewayTxnId mới cho lệnh đã PAID", "409 ALREADY_PAID, mã giao dịch cổng của lệnh không đổi", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    String t = txn();
                    String b1 = BridgeServer.gatewayWebhookBody(id, 50000, t, now);
                    expect(webhook(now, BridgeServer.signGatewayWebhook(now, b1), b1), "200|");
                    String b2 = BridgeServer.gatewayWebhookBody(id, 50000, txn(), now);
                    String r = webhook(now, BridgeServer.signGatewayWebhook(now, b2), b2);
                    expect(r, "409|", "ALREADY_PAID");
                    expectEquals("PAID|" + t, query("SELECT status || '|' || gateway_txn_id FROM topup_orders WHERE order_id = '" + id + "'"));
                    return seen(brief(r), "Lệnh PAID với mã " + t);
                });
        tc("C-37", "Lệnh hết hạn không thanh toán được", hook, ATTACK,
                "Gửi thông báo ký đúng cho lệnh đã quá hạn 15 phút", "410 ORDER_EXPIRED, lệnh chuyển EXPIRED", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(20000, now);
                    exec("UPDATE topup_orders SET expires_at = " + now + " WHERE order_id = '" + id + "'");
                    String body = BridgeServer.gatewayWebhookBody(id, 20000, txn(), now);
                    String r = webhook(now, BridgeServer.signGatewayWebhook(now, body), body);
                    expect(r, "410|", "ORDER_EXPIRED");
                    expectEquals("EXPIRED", orderStatus(id));
                    return seen(brief(r), "Lệnh: EXPIRED");
                });

        String claim = "BridgeServer POST /api/wallet/topup-orders/claim (claimTopUpOrders)";
        tc("C-38", "Nạp khoản đã thanh toán vào thẻ chính chủ", claim, VALID,
                "Thẻ TEST01 trên đầu đọc, sinh viên nhập đúng PIN ví để nạp lệnh 50.000 đ đã PAID",
                "200 balanceAfter=150000, lệnh APPLIED, số dư thẻ tăng đúng một lần", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    expectEquals("200", String.valueOf(BridgeServer.sandboxPayOrder(id, now).getKey()));
                    String own = studentAuth(SID);
                    String r = http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own);
                    expect(r, "200|", id, "\"balanceAfter\":150000");
                    expectEquals("APPLIED", orderStatus(id));
                    expectEquals("150000", String.valueOf(card().walletBalance));
                    expectEquals("150000", dbBalance());
                    String again = http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own);
                    expect(again, "200|", "Không có khoản");
                    expectEquals("150000", String.valueOf(card().walletBalance));
                    return seen(brief(r) + " balanceAfter=150000", "Lệnh APPLIED, số dư 150.000 đ (gọi lại không cộng thêm)");
                });
        tc("C-39", "Chỉ nạp khi thẻ chính chủ trên đầu đọc", claim, ATTACK,
                "Lệnh của TEST01 đã PAID nhưng trên đầu đọc là thẻ TEST02", "409 CARD_NOT_ON_READER, lệnh vẫn PAID, số dư không đổi", () -> {
                    topUpCard();
                    long now = nowSec();
                    String id = newOrder(50000, now);
                    BridgeServer.sandboxPayOrder(id, now);
                    newCard(OTHER, "123456");
                    mount(OTHER, OTHER_INFO);
                    String r = http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", studentAuth(SID));
                    expect(r, "409|", "CARD_NOT_ON_READER");
                    expectEquals("PAID", orderStatus(id));
                    expectEquals("100000", dbBalance());
                    return seen(brief(r), "Lệnh vẫn PAID, số dư TEST01 vẫn 100.000 đ");
                });
    }

    // ---- refunds and bank transactions ---------------------------------------------------------------------------

    private static void refunds() {
        String where = "BridgeServer POST /api/admin/refunds (refundAction)";
        tc("C-40", "Hoàn tiền nạp cho thẻ đã thu hồi", where, VALID,
                "Cán bộ Tài vụ nhập đúng mật khẩu của mình: giữ khoản (START) rồi ghi mã chuyển trả (COMPLETE)",
                "200 cả hai bước, lệnh REFUNDED với refund_ref và refunded_by", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String id = paidTopUp(20000, now);
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    String fin = staffAuth("FINANCE");
                    String ref = bankRef();
                    String start = refund("START", id, "", FIN_PASSWORD, fin);
                    String done = refund("COMPLETE", id, ref, FIN_PASSWORD, fin);
                    expect(start, "200|");
                    expect(done, "200|");
                    String row = query("SELECT status || '|' || refund_ref || '|' || refunded_by FROM topup_orders WHERE order_id = '" + id + "'");
                    expectEquals("REFUNDED|" + ref + "|sec_finance", row);
                    return seen(brief(start) + " / " + brief(done), "topup_orders: " + row);
                }));
        tc("C-41", "Hoàn tiền chỉ ADMIN/FINANCE", "BridgeServer /api/admin/refunds (requireStaff)", ATTACK,
                "Gọi GET/POST hoàn tiền không token, bằng token sinh viên và token Thủ thư",
                "401, 401, 403 FORBIDDEN; lệnh vẫn PAID", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String id = paidTopUp(20000, now);
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    String none = refund("START", id, "", FIN_PASSWORD, null);
                    String student = refund("START", id, "", FIN_PASSWORD, studentAuth(SID));
                    String lib = staffAuth("LIBRARIAN");
                    String libList = http("GET", "/api/admin/refunds", null, lib);
                    String libPost = refund("START", id, "", FIN_PASSWORD, lib);
                    expect(none, "401|");
                    expect(student, "401|");
                    expect(libList, "403|", "FORBIDDEN");
                    expect(libPost, "403|", "FORBIDDEN");
                    expectEquals("PAID", orderStatus(id));
                    return seen(brief(none) + " / " + brief(student) + " / " + brief(libPost), "Lệnh vẫn PAID");
                }));
        tc("C-42", "Hoàn tiền cần mật khẩu của chính cán bộ", where, ATTACK,
                "Cán bộ Tài vụ giữ khoản hoàn với mật khẩu sai", "403, lệnh vẫn PAID, ghi ADMIN_REAUTH_FAILED", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String id = paidTopUp(20000, now);
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    exec("DELETE FROM admin_audit_logs WHERE action_type = 'ADMIN_REAUTH_FAILED' AND admin_username = 'sec_finance'");
                    String r = refund("START", id, "", "wrong-pass", staffAuth("FINANCE"));
                    expect(r, "403|");
                    expectEquals("PAID", orderStatus(id));
                    expectEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'ADMIN_REAUTH_FAILED' AND admin_username = 'sec_finance'"));
                    return seen(brief(r), "Lệnh vẫn PAID, 1 dòng ADMIN_REAUTH_FAILED");
                }));
        tc("C-43", "Một mã chuyển trả chỉ dùng cho một lệnh", where, ATTACK,
                "Hoàn xong lệnh 1 với mã FT…, rồi ghi cùng mã đó cho lệnh 2", "409 BANK_REF_USED, lệnh 2 vẫn REFUNDING", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String first = paidTopUp(20000, now);
                    String second = paidTopUp(30000, now);
                    exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
                    String fin = staffAuth("FINANCE");
                    String ref = bankRef();
                    expect(refund("START", first, "", FIN_PASSWORD, fin), "200|");
                    expect(refund("COMPLETE", first, ref, FIN_PASSWORD, fin), "200|");
                    expect(refund("START", second, "", FIN_PASSWORD, fin), "200|");
                    String r = refund("COMPLETE", second, ref, FIN_PASSWORD, fin);
                    expect(r, "409|", "BANK_REF_USED");
                    expectEquals("REFUNDING", orderStatus(second));
                    return seen(brief(r), "Lệnh 2 vẫn REFUNDING, mã " + ref + " chỉ ở lệnh 1");
                }));

        String bank = "BridgeServer /api/admin/bank-transactions (handleBankTransferAction)";
        tc("C-44", "Cán bộ Tài vụ đóng khoản chuyển thừa", bank, VALID,
                "Sinh viên chuyển lần hai cho lệnh đã trả; Tài vụ xem danh sách rồi đóng khoản đó (OTHER) với mật khẩu của mình",
                "GET 200 có khoản; POST 200, bank_transfers ghi handled_by", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String id = paidTopUp(20000, now);
                    String extra = "btx" + rnd();
                    BankGateway.poll(BANK, statement(transfer(extra, 20000, "NAP " + id)), now);
                    String fin = staffAuth("FINANCE");
                    String list = http("GET", "/api/admin/bank-transactions", null, fin);
                    expect(list, "200|", "\"txnId\":\"" + extra + "\"");
                    String r = handleTransfer(extra, "OTHER", "", "Da goi sinh vien", FIN_PASSWORD, fin);
                    expect(r, "200|", "\"ok\":true");
                    String by = query("SELECT handled_by FROM bank_transfers WHERE txn_id = '" + extra + "' AND handled_at > 0");
                    expectEquals("sec_finance", by);
                    return seen(brief(list) + " / " + brief(r), "bank_transfers: đã đóng bởi " + by);
                }));
        tc("C-45", "Giao dịch ngân hàng chỉ ADMIN/FINANCE với mật khẩu đúng", bank, ATTACK,
                "Đóng khoản chuyển thừa: không token, token Thủ thư, rồi Tài vụ với mật khẩu sai",
                "401, 403 FORBIDDEN, 403; khoản vẫn mở (handled_at=0)", () -> withBank(() -> {
                    topUpCard();
                    long now = nowSec();
                    String id = paidTopUp(20000, now);
                    String extra = "btx" + rnd();
                    BankGateway.poll(BANK, statement(transfer(extra, 20000, "NAP " + id)), now);
                    String none = handleTransfer(extra, "OTHER", "", "Da goi sinh vien", FIN_PASSWORD, null);
                    String lib = handleTransfer(extra, "OTHER", "", "Da goi sinh vien", FIN_PASSWORD, staffAuth("LIBRARIAN"));
                    String wrong = handleTransfer(extra, "OTHER", "", "Da goi sinh vien", "wrong-pass", staffAuth("FINANCE"));
                    expect(none, "401|");
                    expect(lib, "403|", "FORBIDDEN");
                    expect(wrong, "403|");
                    expectEquals("0", query("SELECT COALESCE(handled_at, 0) FROM bank_transfers WHERE txn_id = '" + extra + "'"));
                    return seen(brief(none) + " / " + brief(lib) + " / " + brief(wrong), "bank_transfers: khoản vẫn mở");
                }));
    }

    // ---- POS -----------------------------------------------------------------------------------------------------

    private static void pos() {
        String start = "BridgeServer POST /api/wallet/pos-charge (requireStaff, startPosCharge)";
        String pay = "BridgeServer POST /api/simulator/pos-pay (posPay)";
        tc("C-46", "Cán bộ Tài vụ đặt khoản thu lên POS", start, VALID,
                "Tài vụ đặt khoản 25.000 đ cho CANTEEN_A", "200 status=WAITING, 1 nhật ký POS_CHARGE_STARTED", () -> {
                    resetPos();
                    walletCard(500000);
                    String r = http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 25000), staffAuth("FINANCE"));
                    expect(r, "200|", "\"status\":\"WAITING\"", "\"amount\":25000");
                    expectEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_CHARGE_STARTED'"));
                    return seen(brief(r) + " WAITING", "Máy POS có 1 khoản chờ, 1 dòng POS_CHARGE_STARTED");
                });
        tc("C-47", "Chỉ ADMIN/FINANCE đặt khoản thu POS", start, ATTACK,
                "Đặt khoản thu không token, bằng token sinh viên, Thủ thư, Giảng viên, DEV",
                "401 (không token, sinh viên), 403 FORBIDDEN (Thủ thư, Giảng viên, DEV); POS vẫn trống", () -> {
                    resetPos();
                    walletCard(500000);
                    String body = posStartBody("CANTEEN_A", 25000);
                    StringBuilder out = new StringBuilder();
                    String none = http("POST", "/api/wallet/pos-charge", body, null);
                    String student = http("POST", "/api/wallet/pos-charge", body, studentAuth(SID));
                    expect(none, "401|");
                    expect(student, "401|");
                    out.append("none ").append(brief(none)).append(", SV ").append(brief(student));
                    for (String role : new String[]{"LIBRARIAN", "LECTURER", "DEV"}) {
                        String r = http("POST", "/api/wallet/pos-charge", body, staffAuth(role));
                        expect(r, "403|", "FORBIDDEN");
                        out.append(", ").append(role).append(' ').append(brief(r));
                    }
                    expectTrue("POS vẫn trống", field("posCharge").get(null) == null);
                    return seen(out.toString(), "Không có khoản thu nào trên POS");
                });
        tc("C-48", "Đơn vị và số tiền POS theo danh mục máy chủ", start, ATTACK,
                "Đặt khoản cho đơn vị MY_SHOP, số tiền 0, -5.000, 25.500, 10.001.000",
                "400 INVALID_MERCHANT / 400 INVALID_AMOUNT; POS vẫn trống", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String m = http("POST", "/api/wallet/pos-charge", posStartBody("MY_SHOP", 25000), fin);
                    expect(m, "400|", "INVALID_MERCHANT");
                    for (int amount : new int[]{0, -5000, 25500, 10_001_000}) {
                        expect(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", amount), fin), "400|", "INVALID_AMOUNT");
                    }
                    expectTrue("POS vẫn trống", field("posCharge").get(null) == null);
                    return seen(brief(m) + "; 4 số tiền sai: 400 INVALID_AMOUNT", "Không có khoản thu nào trên POS");
                });
        tc("C-49", "Mỗi lúc một khoản thu trên POS", start, ATTACK,
                "Có khoản 25.000 đ đang chờ, Quản trị đặt thêm khoản 5.000 đ", "409 POS_BUSY, khoản đang chờ vẫn là 25.000 đ", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 25000);
                    String r = http("POST", "/api/wallet/pos-charge", posStartBody("PARKING", 5000), staffAuth("ADMIN"));
                    expect(r, "409|", "POS_BUSY");
                    expect(http("GET", "/api/wallet/pos-charge", null, fin), "\"id\":\"" + id + "\"", "\"amount\":25000", "\"status\":\"WAITING\"");
                    return seen(brief(r), "POS vẫn khoản " + id + " 25.000 đ WAITING");
                });
        tc("C-50", "Điện thoại không mở lượt chờ thẻ ở POS", "BridgeServer POST /api/card-wait", ATTACK,
                "Gửi card-wait slot=POS action=START như ứng dụng điện thoại", "403 POS_WAIT_BY_CHARGE, không có lượt chờ POS", () -> {
                    resetPos();
                    String r = http("POST", "/api/card-wait", "{\"slot\":\"POS\",\"action\":\"START\",\"purpose\":\"Thu\"}", studentAuth(SID));
                    expect(r, "403|", "POS_WAIT_BY_CHARGE");
                    expectTrue("không có lượt chờ POS", !((java.util.Map<?, ?>) field("cardWaits").get(null)).containsKey("POS"));
                    return seen(brief(r), "cardWaits không có POS");
                });
        tc("C-51", "pos-pay chỉ nhận thân JSON", pay, ATTACK,
                "Trang khác gửi PIN dạng form (text/plain) tới pos-pay", "415 JSON_REQUIRED, số dư không đổi, khoản vẫn WAITING", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 25000);
                    tapPos();
                    String r = request("POST", "/api/simulator/pos-pay", "{\"chargeId\":\"" + id + "\",\"pin\":\"123456\"}", null,
                            "text/plain", null);
                    expect(r, "415|", "JSON_REQUIRED");
                    expectEquals("500000", String.valueOf(card().walletBalance));
                    expect(http("GET", "/api/wallet/pos-charge", null, fin), "\"status\":\"WAITING\"");
                    return seen(brief(r), "Số dư vẫn 500.000 đ, khoản WAITING");
                });
        tc("C-52", "Sai PIN ví không trừ tiền, 3 lần thì hủy khoản", pay, ATTACK,
                "Nhập PIN ví sai 3 lần trên POS cho khoản 5.000 đ",
                "403 WALLET_PIN_WRONG ×2, lần 3 403 (hủy khoản); khoản REJECTED, số dư không đổi", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 5000);
                    tapPos();
                    String w1 = posPayHttp(id, "000000");
                    String w2 = posPayHttp(id, "000000");
                    String w3 = posPayHttp(id, "000000");
                    expect(w1, "403|", "WALLET_PIN_WRONG");
                    expect(w2, "403|", "WALLET_PIN_WRONG");
                    expect(w3, "403|");
                    expect(http("GET", "/api/wallet/pos-charge", null, fin), "\"status\":\"REJECTED\"");
                    expectEquals("500000", String.valueOf(card().walletBalance));
                    expectEquals("500000", dbBalance());
                    expectEquals("0", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                    return seen(brief(w1) + ", " + brief(w2) + ", " + brief(w3), "Khoản REJECTED, số dư vẫn 500.000 đ, không có giao dịch");
                });
        tc("C-53", "Thanh toán POS bằng PIN ví đúng", pay, VALID,
                "Thẻ trên POS, nhập đúng PIN ví cho khoản 25.000 đ", "200 status=PAID, số dư 500.000 → 475.000 đ, 1 giao dịch", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 25000);
                    tapPos();
                    String r = posPayHttp(id, "123456");
                    expect(r, "200|", "\"status\":\"PAID\"");
                    expectEquals("475000", String.valueOf(card().walletBalance));
                    expectEquals("475000", dbBalance());
                    expectEquals("1", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                    return seen(brief(r) + " PAID", "Số dư 475.000 đ, 1 giao dịch DEBIT 25.000 đ");
                });
        tc("C-54", "Không thanh toán lại một khoản POS", pay, ATTACK,
                "Sau khi trả xong, gửi lại đúng chargeId và PIN (kể cả đặt lại thẻ lên POS)", "409 NO_POS_CHARGE, số dư chỉ trừ một lần", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 25000);
                    tapPos();
                    expect(posPayHttp(id, "123456"), "200|");
                    tapPos();
                    String r = posPayHttp(id, "123456");
                    expect(r, "409|", "NO_POS_CHARGE");
                    expectEquals("475000", String.valueOf(card().walletBalance));
                    expectEquals("475000", dbBalance());
                    expectEquals("1", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                    return seen(brief(r), "Số dư vẫn 475.000 đ, 1 giao dịch");
                });
        tc("C-55", "Thẻ phải nằm trên máy POS", pay, ATTACK,
                "Khoản đang chờ, thẻ không đặt lên POS (rời đầu đọc, rồi đặt ở ô điện thoại)", "409 CARD_NOT_ON_POS cả hai lần, số dư không đổi", () -> {
                    resetPos();
                    walletCard(500000);
                    String id = posStart(staffAuth("FINANCE"), "CANTEEN_A", 25000);
                    http("POST", "/api/simulator/remove", "{}", null);
                    String off = posPayHttp(id, "123456");
                    expect(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"PHONE\"}", null), "200|");
                    String phone = posPayHttp(id, "123456");
                    expect(off, "409|", "CARD_NOT_ON_POS");
                    expect(phone, "409|", "CARD_NOT_ON_POS");
                    expectEquals("500000", String.valueOf(card().walletBalance));
                    return seen(brief(off) + " / " + brief(phone), "Số dư vẫn 500.000 đ");
                });
        tc("C-56", "Không đủ số dư thì không trừ", pay, ATTACK,
                "Ví còn 20.000 đ, khoản thu 25.000 đ, nhập đúng PIN", "409 INSUFFICIENT_FUNDS, số dư vẫn 20.000 đ, khoản vẫn WAITING", () -> {
                    resetPos();
                    walletCard(20000);
                    String fin = staffAuth("FINANCE");
                    String id = posStart(fin, "CANTEEN_A", 25000);
                    tapPos();
                    String r = posPayHttp(id, "123456");
                    expect(r, "409|", "INSUFFICIENT_FUNDS");
                    expectEquals("20000", String.valueOf(card().walletBalance));
                    expectEquals("20000", dbBalance());
                    expect(http("GET", "/api/wallet/pos-charge", null, fin), "\"status\":\"WAITING\"");
                    return seen(brief(r), "Số dư vẫn 20.000 đ, khoản WAITING");
                });
        tc("C-57", "PIN đi kèm đúng khoản đang hiện trên POS", pay, ATTACK,
                "Gửi PIN đúng kèm chargeId khác khoản đang chờ", "409 CHARGE_CHANGED, số dư không đổi", () -> {
                    resetPos();
                    walletCard(500000);
                    String fin = staffAuth("FINANCE");
                    posStart(fin, "CANTEEN_A", 25000);
                    tapPos();
                    String r = posPayHttp("000000000000", "123456");
                    expect(r, "409|", "CHARGE_CHANGED");
                    expectEquals("500000", String.valueOf(card().walletBalance));
                    expect(http("GET", "/api/wallet/pos-charge", null, fin), "\"status\":\"WAITING\"");
                    return seen(brief(r), "Số dư vẫn 500.000 đ, khoản WAITING");
                });
        try {
            resetPos();
        } catch (Exception ignored) {
            // leave the POS idle for whatever runs next
        }
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    private static long nowSec() {
        return System.currentTimeMillis() / 1000L;
    }

    private static String rnd() {
        return Long.toHexString(new java.security.SecureRandom().nextLong() & Long.MAX_VALUE).toUpperCase(java.util.Locale.ROOT);
    }

    /** A fresh gateway transaction id in the form the webhook accepts. */
    private static String txn() {
        return "SBXC" + rnd();
    }

    private static String bankRef() {
        return "FT" + rnd();
    }

    // library

    private static void freeCopy(int bookCode) throws Exception {
        exec("DELETE FROM book_loans WHERE book_code = " + bookCode);
        exec("INSERT INTO book_loans (book_code, book_title, author, borrowed, timestamp_seconds) VALUES ("
                + bookCode + ", 'Sách thử bảo mật', 'Tác giả', 0, 0)");
    }

    private static void lentTo(int bookCode, String sid, long ts) throws Exception {
        freeCopy(bookCode);
        exec("UPDATE book_loans SET borrowed = 1, student_id = '" + sid + "', timestamp_seconds = " + ts
                + " WHERE book_code = " + bookCode);
    }

    /** "borrowed|student_id|timestamp_seconds" of a book. */
    private static String loanRow(int bookCode) throws Exception {
        return query("SELECT borrowed || '|' || COALESCE(student_id, '') || '|' || timestamp_seconds FROM book_loans WHERE book_code = " + bookCode);
    }

    /** A borrow (31 02) or return (32 01) receipt signed by the card on the reader after its PIN. */
    private static String bookReceipt(int ins, int p1, int bookCode, long ts) {
        expect(sw(apdu(SELECT_CAMPUS)), "9000");
        expect(sw(apdu(VERIFY_123456)), "9000");
        String r = apdu(String.format("80%02X%02X0006%04X%08X", ins, p1, bookCode, ts));
        expectEquals("9000", sw(r));
        return r.substring(0, r.length() - 4);
    }

    private static String bookBody(int bookCode, long ts, String sig, boolean borrowed) {
        return "{\"studentId\":\"" + SID + "\",\"bookCode\":" + bookCode + ",\"bookTitle\":\"T\",\"author\":\"A\","
                + "\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\"" + sig + "\",\"borrowed\":" + borrowed + "}";
    }

    // attendance

    /** An open session of COURSE that SID is enrolled in; returns its id. */
    private static int openSession() throws Exception {
        long now = nowSec();
        exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('" + COURSE
                + "', 'Kiểm thử bảo mật', 'GV', 'B101')");
        exec("INSERT OR IGNORE INTO enrollments (student_id, course_code) VALUES ('" + SID + "', '" + COURSE + "')");
        exec("INSERT INTO attendance_sessions (course_code, course_name, opened_at, expires_at, rotation_seconds, session_secret, status) "
                + "VALUES ('" + COURSE + "', 'Kiểm thử bảo mật', " + (now - 10) + ", " + (now + 600)
                + ", 20, '00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF', 'OPEN')");
        return Integer.parseInt(query("SELECT MAX(id) FROM attendance_sessions WHERE course_code = '" + COURSE + "'"));
    }

    private static DatabaseManager.AttendanceSession session(int id) {
        return DatabaseManager.getAttendanceSessionById(id);
    }

    private static String otp(int sessionId) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("computeSessionOtp6Digits", DatabaseManager.AttendanceSession.class, long.class);
        m.setAccessible(true);
        return (String) m.invoke(null, session(sessionId), nowSec() / 20);
    }

    private static String qr(int sessionId, long slot) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("buildSessionQrPayload", DatabaseManager.AttendanceSession.class, long.class);
        m.setAccessible(true);
        return (String) m.invoke(null, session(sessionId), slot);
    }

    private static String otpBody(int sessionId, String code) {
        return "{\"studentId\":\"" + SID + "\",\"sessionId\":" + sessionId + ",\"method\":\"OTP_CODE\",\"otpCode\":\"" + code
                + "\",\"timestampSeconds\":" + nowSec() + "}";
    }

    private static String qrBody(int sessionId, String payload, long slot) {
        return "{\"studentId\":\"" + SID + "\",\"sessionId\":" + sessionId + ",\"method\":\"QR_SCAN\",\"qrPayload\":\"" + payload
                + "\",\"timeSlot\":" + slot + ",\"timestampSeconds\":" + nowSec() + "}";
    }

    private static String attendanceRows(int sessionId) throws Exception {
        return query("SELECT COUNT(*) FROM attendance_logs WHERE session_id = " + sessionId);
    }

    // wallet

    /** SID with a fresh card holding this balance, no wallet history, on the reader. */
    private static void walletCard(int balance) throws Exception {
        resetReader();
        newCard(SID, "123456");
        exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
        exec("UPDATE cards SET wallet_balance = " + balance + " WHERE student_id = '" + SID + "'");
        mount(SID, INFO);
        card().walletBalance = balance;
    }

    private static void resetReader() throws Exception {
        SecurityTestSupport.resetReader();
    }

    private static String dbBalance() {
        return String.valueOf(DatabaseManager.getCardWalletBalance(SID));
    }

    /** A 10.000 đ debit made and signed by the wallet on the reader, as the phone posts it. */
    private static String walletReceipt(long ts, int before, String note, String payee, String txRef) {
        expectEquals("9000", sw(apdu(SELECT_WALLET)));
        expectEquals("9000", sw(apdu(VERIFY_123456)));
        String r = apdu(String.format("804100000800002710%08X", ts));
        expectEquals("9000", sw(r));
        return "{\"studentId\":\"" + SID + "\",\"txType\":\"DEBIT\",\"amount\":10000,\"balanceBefore\":" + before
                + ",\"balanceAfter\":" + (before - 10000) + ",\"txRef\":\"" + txRef + "\",\"counterparty\":\"" + payee
                + "\",\"description\":\"" + note + "\",\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\""
                + r.substring(0, r.length() - 4) + "\"}";
    }

    // top-up

    /** SID with 100.000 đ on a fresh card on the reader and no top-up orders. */
    private static void topUpCard() throws Exception {
        walletCard(100000);
        exec("DELETE FROM topup_orders WHERE student_id = '" + SID + "'");
    }

    private static String newOrder(int amount, long now) {
        DatabaseManager.TopUpOrderResult r = DatabaseManager.createTopUpOrder(SID, amount, now);
        expectTrue("order created: " + r.errorCode, r.ok);
        return r.order.orderId;
    }

    private static String orderStatus(String orderId) {
        DatabaseManager.TopUpOrder o = DatabaseManager.getTopUpOrder(orderId);
        return o == null ? "MISSING" : o.status;
    }

    private static String openOrders() throws Exception {
        return query("SELECT COUNT(*) FROM topup_orders WHERE student_id = '" + SID + "' AND status = 'AWAITING_PAYMENT'");
    }

    private static String webhook(long timestamp, String signature, String body) throws Exception {
        return request("POST", "/api/payment-gateway/webhook", body, null, "application/json",
                new String[]{"X-Gateway-Timestamp", String.valueOf(timestamp), "X-Gateway-Signature", signature});
    }

    // refunds and bank

    private interface Body {
        SecurityAcceptanceTest.Seen run() throws Exception;
    }

    /** Runs body with the real-bank link configured (sandbox off), and always restores it. */
    private static SecurityAcceptanceTest.Seen withBank(Body body) throws Exception {
        BankGateway.useConfigForTest(BANK);
        try {
            return body.run();
        } finally {
            BankGateway.useConfigForTest(null);
        }
    }

    private static String transfer(String id, long amount, String content) {
        return "{\"id\":\"" + id + "\",\"transaction_date\":\"2026-01-01 08:00:00\",\"account_number\":\"0123456789\","
                + "\"va\":null,\"amount_in\":" + amount + ",\"amount_out\":0,\"accumulated\":1000000,"
                + "\"transaction_content\":\"" + content + "\",\"reference_number\":\"FT26001\",\"code\":null,"
                + "\"transfer_type\":\"in\"}";
    }

    private static BankGateway.StatementSource statement(String... transfers) {
        return (config, from, page) -> "{\"status\":\"success\",\"data\":[" + String.join(",", transfers)
                + "],\"meta\":{\"pagination\":{\"total\":1,\"per_page\":100,\"current_page\":" + page
                + ",\"last_page\":1,\"has_more\":false}}}";
    }

    /** A top-up of SID paid by a real bank transfer, so it can be refunded. */
    private static String paidTopUp(int amount, long now) throws Exception {
        String id = newOrder(amount, now);
        BankGateway.poll(BANK, statement(transfer("bt" + rnd(), amount, "NAP " + id)), now);
        expectEquals("PAID", orderStatus(id));
        return id;
    }

    private static String refund(String action, String orderId, String ref, String password, String token) throws Exception {
        return http("POST", "/api/admin/refunds", "{\"action\":\"" + action + "\",\"orderId\":\"" + orderId
                + "\",\"bankRef\":\"" + ref + "\",\"adminPassword\":\"" + password + "\"}", token);
    }

    private static String handleTransfer(String txnId, String way, String ref, String note, String password, String token)
            throws Exception {
        return http("POST", "/api/admin/bank-transactions", "{\"txnId\":\"" + txnId + "\",\"way\":\"" + way
                + "\",\"bankRef\":\"" + ref + "\",\"note\":\"" + note + "\",\"adminPassword\":\"" + password + "\"}", token);
    }

    // POS

    /** An idle POS: no charge, no card waits, no POS audit rows. */
    private static void resetPos() throws Exception {
        field("posCharge").set(null, null);
        ((java.util.Map<?, ?>) field("cardWaits").get(null)).clear();
        exec("DELETE FROM admin_audit_logs WHERE action_type LIKE 'POS_%'");
    }

    private static String posStartBody(String merchant, int amount) {
        return "{\"action\":\"START\",\"merchantCode\":\"" + merchant + "\",\"amount\":" + amount + "}";
    }

    private static String posStart(String token, String merchant, int amount) throws Exception {
        String r = http("POST", "/api/wallet/pos-charge", posStartBody(merchant, amount), token);
        expect(r, "200|", "\"status\":\"WAITING\"");
        return between(r, "\"id\":\"", "\"");
    }

    private static void tapPos() throws Exception {
        expect(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null), "200|");
    }

    private static String posPayHttp(String chargeId, String pin) throws Exception {
        return http("POST", "/api/simulator/pos-pay", "{\"chargeId\":\"" + chargeId + "\",\"pin\":\"" + pin + "\"}", null);
    }
}
