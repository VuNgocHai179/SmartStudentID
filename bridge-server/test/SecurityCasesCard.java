import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

/** B. Cổng APDU và chip thẻ */
final class SecurityCasesCard extends SecurityCaseBase {
    private static final String VERIFY_654321 = "8010000006363534333231";
    private static final String VERIFY_WRONG = "8010000006303030303030";
    /** CHANGE PIN 123456 -> 654321 */
    private static final String CHANGE_TO_STRONG = "801100000E0631323334353606363534333231";
    /** CHANGE PIN 654321 -> 123456 (the default, weak) */
    private static final String CHANGE_TO_DEFAULT = "801100000E0636353433323106313233343536";
    private static final String ISSUER_ONLY = "ISSUER_ONLY";

    private SecurityCasesCard() {
    }

    static void run() throws Exception {
        SecurityAcceptanceTest.group("B. Cổng APDU và chip thẻ");
        issuerOnly();
        malformed();
        sessionOfOwner();
        masking();
        weakPin();
        pinCounter();
        profileConfidentiality();
        walletIsolation();
        receiptDomains();
        puk();
        adminCardActions();
    }

    // ---- 1. issuer-only commands ------------------------------------------------------------------------------

    private static void issuerOnly() {
        String where = "BridgeServer POST /api/apdu (isIssuerOnlyApdu)";
        String mech = "Lệnh chỉ dành cho máy phát hành";
        tc("B-01", mech, where, VALID,
                "Sinh viên (phiên của chính mình) đọc khóa công khai RSA INS 0x13 P1=01",
                "200, SW 9000, trả về modulus", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    expect(phoneApdu(SELECT_CAMPUS, own), "200|");
                    String r = phoneApdu("8013010000", own);
                    expect(r, "200|", "\"sw\":\"9000\"");
                    expectTrue("có dữ liệu khóa", jsonString(r, "data").length() >= 128);
                    return seen(brief(r) + ", " + jsonString(r, "data").length() / 2 + " byte khóa", "Khóa không đổi (chỉ đọc)");
                });
        tc("B-02", mech, where, ATTACK,
                "Sinh viên gửi UNBLOCK bằng PUK (0x12) và đặt PUK (0x16) qua /api/apdu với token của chính mình",
                "403 ISSUER_ONLY cho cả hai, lệnh không tới chip", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    int before = card().pukTriesRemaining;
                    String a = phoneApdu("8012000008" + hexUtf8("12345678"), own);
                    String b = phoneApdu("8016000008" + hexUtf8("99999999"), own);
                    expect(a, "403|", ISSUER_ONLY);
                    expect(b, "403|", ISSUER_ONLY);
                    expectEquals(String.valueOf(before), String.valueOf(card().pukTriesRemaining));
                    return seen("0x12: " + brief(a) + "; 0x16: " + brief(b),
                            "Số lần thử PUK trên chip vẫn " + card().pukTriesRemaining);
                });
        tc("B-03", mech, where, ATTACK,
                "Sinh viên tự nạp tiền: gửi 0x43 (lấy thử thách) và 0x40 (nạp) qua /api/apdu",
                "403 ISSUER_ONLY, số dư không đổi", () -> {
                    freshStudentCard();
                    exec("UPDATE cards SET wallet_balance = 50000 WHERE student_id = '" + SID + "'");
                    card().walletBalance = 50000;
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_WALLET, own);
                    String a = phoneApdu("8043000000", own);
                    String b = phoneApdu("8040000088" + "00".repeat(136), own);
                    expect(a, "403|", ISSUER_ONLY);
                    expect(b, "403|", ISSUER_ONLY);
                    expectEquals("50000", String.valueOf(card().walletBalance));
                    expectEquals("50000", query("SELECT wallet_balance FROM cards WHERE student_id = '" + SID + "'"));
                    return seen("0x43: " + brief(a) + "; 0x40: " + brief(b), "Số dư trên chip và CSDL vẫn 50.000 đ");
                });
        tc("B-04", mech, where, ATTACK,
                "Sinh viên ghi đè hồ sơ (0x20) và ảnh (0x22) qua /api/apdu",
                "403 ISSUER_ONLY, hồ sơ trên chip và CSDL không đổi", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    phoneApdu(VERIFY_123456, own);
                    byte[] spoof = (SID + "|Fake Name|01/01/2003|CT7C|CNTT").getBytes(StandardCharsets.UTF_8);
                    String a = phoneApdu(String.format("80200000%02X%s", spoof.length, hex(spoof)), own);
                    String b = phoneApdu("802200000400000000", own);
                    expect(a, "403|", ISSUER_ONLY);
                    expect(b, "403|", ISSUER_ONLY);
                    expectEquals(INFO, chipProfile());
                    expectEquals("Test Student", query("SELECT full_name FROM cards WHERE student_id = '" + SID + "'"));
                    return seen("0x20: " + brief(a) + "; 0x22: " + brief(b), "Hồ sơ trên chip vẫn \"" + INFO + "\", CSDL vẫn Test Student");
                });
        tc("B-05", mech, where, ATTACK,
                "Sinh viên yêu cầu sinh lại cặp khóa RSA (0x13 P1=00) qua /api/apdu",
                "403 ISSUER_ONLY, khóa công khai không đổi", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String keyBefore = apdu("8013010000");
                    String r = phoneApdu("8013000000", own);
                    expect(r, "403|", ISSUER_ONLY);
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expectEquals(keyBefore, apdu("8013010000"));
                    return seen(brief(r), "Modulus RSA trên chip giữ nguyên");
                });
    }

    // ---- 2. malformed APDU --------------------------------------------------------------------------------------

    private static void malformed() {
        String where = "BridgeServer POST /api/apdu (isWellFormedApdu)";
        String mech = "Chặn APDU sai định dạng";
        tc("B-06", mech, where, VALID, "Gửi VERIFY PIN đúng định dạng (Lc khớp dữ liệu)",
                "200, SW 9000", () -> {
                    freshStudentCard();
                    expect(phoneApdu(SELECT_CAMPUS, null), "200|");
                    String r = phoneApdu(VERIFY_123456, null);
                    expect(r, "200|", "\"sw\":\"9000\"");
                    return seen(brief(r), "PIN được chip kiểm tra");
                });
        tc("B-07", mech, where, ATTACK,
                "Đổi PIN kèm 2 byte thừa sau dữ liệu (lách bộ lọc PIN yếu)",
                "400 BAD_APDU, PIN và cờ bắt đổi PIN không đổi", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    phoneApdu(VERIFY_123456, own);
                    String r = phoneApdu(CHANGE_TO_STRONG + "0000", own);
                    expect(r, "400|", "BAD_APDU");
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    expectEquals("1", query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'"));
                    return seen(brief(r), "PIN vẫn 123456, must_change_pin vẫn 1");
                });
    }

    // ---- 3. session of the card's own student -------------------------------------------------------------------

    private static void sessionOfOwner() {
        String where = "BridgeServer POST /api/apdu (requireViewer)";
        String mech = "Lệnh sau đăng nhập cần phiên của chủ thẻ";
        tc("B-08", mech, where, VALID, "Chủ thẻ (token của mình) nhập PIN rồi đọc hồ sơ 0x21",
                "200, SW 9000, dữ liệu là hồ sơ của chính mình", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    phoneApdu(VERIFY_123456, own);
                    String r = phoneApdu("8021000000", own);
                    expect(r, "200|", "\"sw\":\"9000\"");
                    expectEquals(INFO, utf8(jsonString(r, "data")));
                    return seen(brief(r), "Nhận đúng hồ sơ " + utf8(jsonString(r, "data")));
                });
        tc("B-09", mech, where, ATTACK, "Gửi đọc hồ sơ 0x21 không kèm token",
                "401, không trả dữ liệu", () -> {
                    freshStudentCard();
                    phoneApdu(SELECT_CAMPUS, null);
                    phoneApdu(VERIFY_123456, null);
                    String r = phoneApdu("8021000000", null);
                    expect(r, "401|");
                    expectNot(r, hexUtf8(INFO));
                    return seen(brief(r), "Không có dữ liệu hồ sơ trong phản hồi");
                });
        tc("B-10", mech, where, ATTACK, "Sinh viên " + OTHER + " dùng token của mình đọc hồ sơ thẻ " + SID,
                "403, không trả dữ liệu", () -> {
                    freshStudentCard();
                    phoneApdu(SELECT_CAMPUS, null);
                    phoneApdu(VERIFY_123456, null);
                    String r = phoneApdu("8021000000", studentAuth(OTHER));
                    expect(r, "403|");
                    expectNot(r, hexUtf8(INFO));
                    return seen(brief(r), "Không có dữ liệu hồ sơ trong phản hồi");
                });
        tc("B-11", mech, "BridgeServer POST /api/apdu (thẻ chưa phát hành)", ATTACK,
                "Thẻ trắng trên đầu đọc PC/SC, sinh viên có token gửi VERIFY và đọc hồ sơ",
                "403 CARD_NOT_ISSUED cho cả hai lệnh", () -> {
                    newCard(SID, "123456");
                    FakeReader blank = new FakeReader();
                    ((CardReader) field("cardReader").get(null)).attach(blank, "Test reader");
                    call("onCardAttached");
                    String student = studentAuth(SID);
                    String a = phoneApdu(VERIFY_123456, student);
                    String b = phoneApdu("8021000000", student);
                    expect(a, "403|", "CARD_NOT_ISSUED");
                    expect(b, "403|", "CARD_NOT_ISSUED");
                    expectEquals("3", String.valueOf(blank.chip.pinTriesRemaining));
                    return seen("VERIFY: " + brief(a) + "; 0x21: " + brief(b),
                            "Thẻ trắng không nhận lệnh nào (số lần thử PIN vẫn 3)");
                });
    }

    // ---- 4. masking PIN / PUK -------------------------------------------------------------------------------------

    private static void masking() {
        String mech = "Che PIN/PUK trong phản hồi và nhật ký APDU";
        tc("B-12", mech, "BridgeServer POST /api/apdu (traceCommandHex)", VALID,
                "Lệnh không chứa bí mật (0x13 P1=01) được trả lại nguyên văn trong trường command",
                "200, command = 8013010000", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    String r = phoneApdu("8013010000", own);
                    expect(r, "200|", "\"command\":\"8013010000\"");
                    return seen(brief(r) + ", command=" + jsonString(r, "command"), "");
                });
        tc("B-13", mech, "BridgeServer POST /api/apdu, GET /api/apdu/logs", ATTACK,
                "Xem phản hồi và màn hình theo dõi APDU sau khi nhập PIN và đổi PIN qua điện thoại để lấy PIN",
                "command hiện 8010000006************; nhật ký hiện ** thay cho PIN cũ/mới", () -> {
                    freshStudentCard();
                    String dev = staffAuth("DEV");
                    expect(http("POST", "/api/apdu/logs/clear", "{}", dev), "200|");
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    String r = phoneApdu(VERIFY_123456, own);
                    expect(r, "200|", "\"command\":\"8010000006************\"");
                    expectNot(r, "313233343536");
                    expect(phoneApdu(CHANGE_TO_STRONG, own), "\"sw\":\"9000\"");
                    String logs = http("GET", "/api/apdu/logs?since=0", null, dev);
                    expect(logs, "200|", "80 10 00 00 06 ** ** ** ** ** **", "80 11 00 00 0E" + " **".repeat(14));
                    for (String secret : new String[]{"31 32 33 34 35 36", "36 35 34 33 32 31", "313233343536", "363534333231"}) {
                        expectNot(logs, secret);
                    }
                    return seen(brief(r) + ", command=" + jsonString(r, "command"),
                            "Nhật ký APDU chỉ có \"80 10 00 00 06 ** ** …\" và \"80 11 00 00 0E ** …\"");
                });
        tc("B-14", mech, "BridgeServer GET /api/apdu/logs (lệnh 0x12 của trang quản trị)", ATTACK,
                "Admin khóa thẻ bằng PUK, kỹ thuật viên xem nhật ký APDU để đọc PUK",
                "Nhật ký hiện 80 12 01 00 08 ** ** ** ** ** ** ** **, không có PUK", () -> {
                    freshStudentCard();
                    String puk = DatabaseManager.getOrCreateCardPuk(SID);
                    String dev = staffAuth("DEV");
                    String admin = staffAuth("ADMIN");
                    expect(http("POST", "/api/apdu/logs/clear", "{}", dev), "200|");
                    String lock = http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                            + "\",\"action\":\"LOCK\",\"adminPassword\":\"" + STAFF_PASSWORD + "\"}", admin);
                    expect(lock, "200|");
                    String logs = http("GET", "/api/apdu/logs?since=0", null, dev);
                    expect(logs, "200|", "80 12 01 00 08" + " **".repeat(8));
                    expectNot(logs, spaced(hexUtf8(puk)));
                    expectNot(logs, hexUtf8(puk));
                    return seen("Nhật ký: \"80 12 01 00 08 ** …\"", "Thẻ đã khóa (" + brief(lock) + "), PUK không xuất hiện trong nhật ký");
                });
    }

    // ---- 5. weak PIN and forced PIN change ----------------------------------------------------------------------

    private static void weakPin() {
        String where = "BridgeServer POST /api/apdu (setsDefaultPin, markPinChanged)";
        String mech = "Chặn PIN yếu, cờ bắt đổi PIN chỉ xóa khi chip nhận PIN mới";
        tc("B-15", mech, where, VALID, "Sinh viên đổi PIN 123456 sang 654321 qua /api/apdu",
                "200, SW 9000; must_change_pin = 0", () -> {
                    freshStudentCard();
                    expectEquals("1", query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'"));
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    phoneApdu(VERIFY_123456, own);
                    String r = phoneApdu(CHANGE_TO_STRONG, own);
                    expect(r, "200|", "\"sw\":\"9000\"");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("0", flag);
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_654321), "9000");
                    return seen(brief(r), "must_change_pin = " + flag + ", PIN 654321 mở được thẻ");
                });
        tc("B-16", mech, where, ATTACK, "Đổi PIN 654321 về PIN mặc định 123456 qua /api/apdu",
                "400 WEAK_PIN, PIN trên chip vẫn 654321", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    expect(apdu(CHANGE_TO_STRONG), "9000");
                    String own = studentAuth(SID);
                    phoneApdu(SELECT_CAMPUS, own);
                    phoneApdu(VERIFY_654321, own);
                    String r = phoneApdu(CHANGE_TO_DEFAULT, own);
                    expect(r, "400|", "WEAK_PIN");
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_654321), "9000");
                    return seen(brief(r), "PIN 654321 vẫn mở được thẻ (lệnh không tới chip)");
                });
        tc("B-17", mech, "BridgeServer POST /api/cards/pin-changed", ATTACK,
                "Gọi /api/cards/pin-changed báo đã đổi PIN khi chip chưa nhận PIN mới",
                "409 PIN_CHANGE_NOT_SEEN, must_change_pin vẫn 1", () -> {
                    freshStudentCard();
                    String own = studentAuth(SID);
                    String r = http("POST", "/api/cards/pin-changed", "{\"studentId\":\"" + SID + "\"}", own);
                    expect(r, "409|", "PIN_CHANGE_NOT_SEEN");
                    String flag = query("SELECT must_change_pin FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("1", flag);
                    return seen(brief(r), "must_change_pin vẫn " + flag);
                });
    }

    // ---- 6. PIN try counter on the chip ---------------------------------------------------------------------------

    private static void pinCounter() {
        String where = "Chip (thẻ mô phỏng) INS 0x10";
        String mech = "Giới hạn 3 lần thử PIN trên chip";
        tc("B-18", mech, where, VALID, "Nhập sai 1 lần rồi nhập đúng, sau đó sai lại",
                "63C2, rồi 9000, rồi lại 63C2 (bộ đếm được đặt lại)", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String a = sw(apdu(VERIFY_WRONG));
                    String b = sw(apdu(VERIFY_123456));
                    String c = sw(apdu(VERIFY_WRONG));
                    expectEquals("63C2", a);
                    expectEquals("9000", b);
                    expectEquals("63C2", c);
                    return seen(a + " → " + b + " → " + c, "Còn " + card().pinTriesRemaining + " lần thử");
                });
        tc("B-19", mech, where, ATTACK, "Dò PIN: nhập sai 3 lần, rồi thử PIN đúng",
                "63C2, 63C1, 6983; PIN đúng sau đó vẫn 6983", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String a = sw(apdu(VERIFY_WRONG));
                    String b = sw(apdu(VERIFY_WRONG));
                    String c = sw(apdu(VERIFY_WRONG));
                    String d = sw(apdu(VERIFY_123456));
                    expectEquals("63C2", a);
                    expectEquals("63C1", b);
                    expectEquals("6983", c);
                    expectEquals("6983", d);
                    expectEquals("0", String.valueOf(card().pinTriesRemaining));
                    String status = query("SELECT card_status FROM cards WHERE student_id = '" + SID + "'");
                    return seen(a + ", " + b + ", " + c + "; PIN đúng: " + d,
                            "Chip còn 0 lần thử, card_status = " + status);
                });
    }

    // ---- 7. profile confidentiality -------------------------------------------------------------------------------

    private static void profileConfidentiality() {
        String where = "Chip (thẻ mô phỏng) INS 0x21";
        String mech = "Hồ sơ mã hóa AES, chỉ đọc sau PIN";
        tc("B-20", mech, where, VALID, "Nhập PIN rồi đọc hồ sơ rõ (P1=00) và bản mã thô (P1=01)",
                "9000; P1=00 là hồ sơ rõ, P1=01 là bản mã khác hồ sơ rõ", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    String plain = apdu("8021000000");
                    String raw = apdu("8021010000");
                    expectEquals(hexUtf8(INFO) + "9000", plain);
                    expectEquals("9000", sw(raw));
                    expectNot(raw, hexUtf8(INFO));
                    return seen("P1=00: " + sw(plain) + " \"" + utf8(plain.substring(0, plain.length() - 4)) + "\"; P1=01: "
                            + sw(raw) + ", " + (raw.length() - 4) / 2 + " byte bản mã", "Bản mã không chứa hồ sơ rõ");
                });
        tc("B-21", mech, where, ATTACK, "Đọc hồ sơ (P1=00) và bản mã (P1=01) khi chưa nhập PIN",
                "6982 cho cả hai, không trả dữ liệu", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String plain = apdu("8021000000");
                    String raw = apdu("8021010000");
                    expectEquals("6982", plain);
                    expectEquals("6982", raw);
                    return seen("P1=00: " + plain + "; P1=01: " + raw, "Không có byte dữ liệu nào trả ra");
                });
        tc("B-22", mech, "Chip (thẻ mô phỏng) INS 0x20 (IV ngẫu nhiên)", ATTACK,
                "Ghi lại đúng hồ sơ cũ rồi so bản mã để đoán nội dung không đổi",
                "Bản mã và IV khác nhau giữa hai lần ghi; giải mã vẫn ra hồ sơ cũ", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    String info = hexUtf8(INFO);
                    String write = String.format("80200000%02X%s", info.length() / 2, info);
                    expect(apdu(write), "9000");
                    String a = apdu("8021010000");
                    expect(apdu(write), "9000");
                    String b = apdu("8021010000");
                    expectTrue("bản mã khác nhau", !a.equals(b));
                    expectTrue("16 byte đầu (IV) khác nhau", !a.substring(0, 32).equals(b.substring(0, 32)));
                    expectEquals(info + "9000", apdu("8021000000"));
                    return seen("IV lần 1 " + a.substring(0, 16) + "…, lần 2 " + b.substring(0, 16) + "…",
                            "Hồ sơ giải mã vẫn \"" + INFO + "\"");
                });
    }

    // ---- 8. wallet applet isolation -------------------------------------------------------------------------------

    private static void walletIsolation() {
        String where = "Chip (thẻ mô phỏng) applet ví INS 0x41";
        String mech = "Ví tách biệt: trừ tiền cần PIN ví, mỗi giao dịch một lần";
        tc("B-23", mech, where, VALID, "Chọn ví, nhập PIN ví, trừ 10.000 đ",
                "9000, số dư 50.000 → 40.000 đ", () -> {
                    walletOf50k();
                    expect(apdu(SELECT_WALLET), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    String r = apdu(debit10k());
                    expectEquals("9000", sw(r));
                    expectEquals("40000", String.valueOf(card().walletBalance));
                    return seen("SW " + sw(r), "Số dư trên chip còn 40.000 đ");
                });
        tc("B-24", mech, where, ATTACK, "Nhập PIN campus rồi chọn ví và trừ tiền ngay (không nhập PIN ví)",
                "6982, số dư không đổi", () -> {
                    walletOf50k();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    expect(apdu(SELECT_WALLET), "9000");
                    String r = apdu(debit10k());
                    expectEquals("6982", r);
                    expectEquals("50000", String.valueOf(card().walletBalance));
                    return seen("SW " + r, "Số dư vẫn 50.000 đ");
                });
        tc("B-25", mech, where, ATTACK, "Sau một lần trừ tiền hợp lệ, gửi lệnh trừ thứ hai không VERIFY lại",
                "Lần 2: 6982, số dư chỉ giảm 1 lần (40.000 đ)", () -> {
                    walletOf50k();
                    expect(apdu(SELECT_WALLET), "9000");
                    expect(apdu(VERIFY_123456), "9000");
                    expectEquals("9000", sw(apdu(debit10k())));
                    String r = apdu(debit10k());
                    expectEquals("6982", r);
                    expectEquals("40000", String.valueOf(card().walletBalance));
                    return seen("Lần 2: SW " + r, "Số dư 40.000 đ (chỉ trừ một lần)");
                });
    }

    // ---- 9. receipt domain separation -----------------------------------------------------------------------------

    private static void receiptDomains() {
        String where = "BridgeServer verifyAttendanceSignatureOnServer, POST /api/books";
        String mech = "Tách miền chữ ký biên nhận (mượn / trả / điểm danh)";
        tc("B-26", mech, where, VALID, "Chữ ký mượn sách 0x31 P1=02 dùng để ghi nhận mượn",
                "Chữ ký hợp lệ cho mượn; POST /api/books 200", () -> {
                    freshStudentCard();
                    freeCopy(2561);
                    long ts = System.currentTimeMillis() / 1000L;
                    String payloadHex = "0A01" + String.format("%08X", ts);
                    String sig = borrowSig(payloadHex);
                    expectTrue("chữ ký mượn hợp lệ", receiptVerifies(SID, 0x31, 0x02, bytes(payloadHex), sig));
                    String r = http("POST", "/api/books", bookBody(2561, ts, sig, true), studentAuth(SID));
                    expect(r, "200|");
                    String borrowed = query("SELECT borrowed FROM book_loans WHERE book_code = 2561");
                    expectEquals("1", borrowed);
                    return seen("verify(0x31/02)=true, " + brief(r), "book_loans 2561 borrowed = " + borrowed);
                });
        tc("B-27", mech, where, ATTACK, "Dùng lại chữ ký mượn sách làm biên nhận trả sách và điểm danh",
                "Chữ ký bị từ chối cho 0x32 và 0x31 P1=01; POST /api/books (trả) 403 INVALID_RSA_SIGNATURE", () -> {
                    freshStudentCard();
                    freeCopy(2561);
                    long ts = System.currentTimeMillis() / 1000L;
                    String payloadHex = "0A01" + String.format("%08X", ts);
                    String sig = borrowSig(payloadHex);
                    boolean asReturn = receiptVerifies(SID, 0x32, 0x01, bytes(payloadHex), sig);
                    boolean asAttendance = receiptVerifies(SID, 0x31, 0x01, bytes(payloadHex), sig);
                    expectTrue("không hợp lệ cho trả sách", !asReturn);
                    expectTrue("không hợp lệ cho điểm danh", !asAttendance);
                    String r = http("POST", "/api/books", bookBody(2561, ts, sig, false), studentAuth(SID));
                    expect(r, "403|", "INVALID_RSA_SIGNATURE");
                    String borrowed = query("SELECT borrowed FROM book_loans WHERE book_code = 2561");
                    expectEquals("0", borrowed);
                    return seen("verify trả=" + asReturn + ", điểm danh=" + asAttendance + ", " + brief(r),
                            "book_loans 2561 không đổi (borrowed = " + borrowed + ")");
                });
    }

    // ---- 10. PUK on the chip ---------------------------------------------------------------------------------------

    private static void puk() {
        String where = "Chip (thẻ mô phỏng) INS 0x12";
        String mech = "PUK riêng của thẻ, đếm số lần thử";
        tc("B-28", mech, where, ATTACK, "Gửi UNBLOCK 0x12 tới chip chưa cá nhân hóa PUK (cả campus và ví)",
                "6985 cho cả hai applet", () -> {
                    VirtualSmartCardEmulator chip = new FakeReader().chip;
                    chip.activeCardId = "";
                    String puk = hexUtf8("13572468");
                    StringBuilder out = new StringBuilder();
                    for (String select : new String[]{SELECT_CAMPUS, SELECT_WALLET}) {
                        expect(hex(chip.processApdu(bytes(select))), "9000");
                        String r = hex(chip.processApdu(bytes("8012000008" + puk)));
                        expectEquals("6985", r);
                        out.append(out.length() == 0 ? "campus " : ", ví ").append(r);
                    }
                    return seen(out.toString(), "Số lần thử PUK vẫn " + chip.pukTriesRemaining + "/" + chip.walletPukTries);
                });
        tc("B-29", mech, where, VALID, "Thẻ " + SID + " đã phát hành: nhập sai PUK 1 lần rồi nhập đúng PUK",
                "63C4 rồi 9000, số lần thử PUK về 5", () -> {
                    freshStudentCard();
                    String puk = DatabaseManager.getOrCreateCardPuk(SID);
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String a = sw(apdu("8012000008" + hexUtf8("00000000")));
                    String b = sw(apdu("8012000008" + hexUtf8(puk)));
                    expectEquals("63C4", a);
                    expectEquals("9000", b);
                    expectEquals("5", String.valueOf(card().pukTriesRemaining));
                    return seen(a + " → " + b, "Số lần thử PUK = " + card().pukTriesRemaining);
                });
        tc("B-30", mech, where, ATTACK, "Dò PUK: gửi 2 PUK sai liên tiếp",
                "63C4 rồi 63C3, còn 3 lần thử", () -> {
                    freshStudentCard();
                    expect(apdu(SELECT_CAMPUS), "9000");
                    String a = sw(apdu("8012000008" + hexUtf8("00000000")));
                    String b = sw(apdu("8012000008" + hexUtf8("11111111")));
                    expectEquals("63C4", a);
                    expectEquals("63C3", b);
                    expectEquals("3", String.valueOf(card().pukTriesRemaining));
                    return seen(a + ", " + b, "Chip còn " + card().pukTriesRemaining + " lần thử PUK");
                });
    }

    // ---- 11. admin card actions --------------------------------------------------------------------------------------

    private static void adminCardActions() {
        String where = "BridgeServer POST /api/admin/cards/* (adminPasswordError)";
        String mech = "Thao tác thẻ của admin cần mật khẩu của chính admin";
        tc("B-31", mech, where, VALID, "Admin khóa rồi mở thẻ " + SID + " với mật khẩu đúng",
                "200 cả hai; card_locked 1 rồi 0", () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String lock = pukAction(admin, "LOCK", STAFF_PASSWORD);
                    expect(lock, "200|");
                    String locked = cardState();
                    expectEquals("1|PIN_LOCKED", locked);
                    String unlock = pukAction(admin, "UNBLOCK", STAFF_PASSWORD);
                    expect(unlock, "200|");
                    String after = cardState();
                    expectEquals("0|ACTIVE", after);
                    return seen("LOCK " + brief(lock) + ", UNBLOCK " + brief(unlock),
                            "Sau khóa: " + locked + "; sau mở: " + after);
                });
        tc("B-32", mech, where, ATTACK, "Admin (phiên bị chiếm) khóa/mở thẻ với mật khẩu sai 6 lần",
                "403 \"Mật khẩu quản trị không đúng\", không chạm chip, ghi ADMIN_REAUTH_FAILED", () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String countSql = "SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'ADMIN_REAUTH_FAILED' "
                            + "AND target_student_id = '" + SID + "' AND admin_username = 'sec_admin'";
                    int auditBefore = Integer.parseInt(query(countSql));
                    int triesBefore = card().pukTriesRemaining;
                    String r = pukAction(admin, "LOCK", "sai-mat-khau");
                    expect(r, "403|", "Mật khẩu quản trị");
                    for (int i = 0; i < 5; i++) expect(pukAction(admin, "UNBLOCK", "sai"), "403|");
                    expectEquals("0|ACTIVE", cardState());
                    expectEquals(String.valueOf(triesBefore), String.valueOf(card().pukTriesRemaining));
                    int audit = Integer.parseInt(query(countSql)) - auditBefore;
                    expectEquals("6", String.valueOf(audit));
                    return seen(brief(r) + " " + jsonString(r.substring(4), "message"),
                            "Thẻ vẫn 0|ACTIVE, PUK còn " + card().pukTriesRemaining + " lần thử, +" + audit + " dòng ADMIN_REAUTH_FAILED");
                });
        tc("B-33", mech, "BridgeServer POST /api/admin/cards/update", ATTACK,
                "Admin sửa hồ sơ thẻ với mật khẩu sai",
                "403, hồ sơ trên chip và CSDL không đổi", () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String r = http("POST", "/api/admin/cards/update", "{\"studentId\":\"" + SID
                            + "\",\"fullName\":\"Ten Gia\",\"dob\":\"01/01/2003\",\"className\":\"CT7D\",\"department\":\"CNTT\","
                            + "\"trainingScore\":80,\"adminPassword\":\"sai-mat-khau\"}", admin);
                    expect(r, "403|");
                    String name = query("SELECT full_name FROM cards WHERE student_id = '" + SID + "'");
                    expectEquals("Test Student", name);
                    expectEquals(INFO, chipProfile());
                    return seen(brief(r), "CSDL full_name vẫn " + name + ", hồ sơ trên chip không đổi");
                });
        String mech2 = "PUK không lộ ra API, lưu niêm phong trong CSDL";
        tc("B-34", mech2, "BridgeServer GET /api/cards, /api/cards/detail", VALID,
                "Admin xem danh sách và chi tiết thẻ", "200, có thẻ " + SID, () -> {
                    freshStudentCard();
                    String admin = staffAuth("ADMIN");
                    String list = http("GET", "/api/cards", null, admin);
                    String detail = http("GET", "/api/cards/detail?studentId=" + SID, null, admin);
                    expect(list, "200|", SID);
                    expect(detail, "200|", SID);
                    return seen("list " + brief(list) + ", detail " + brief(detail), "");
                });
        tc("B-35", mech2, "BridgeServer GET /api/cards, /api/cards/detail; DatabaseManager cards.puk", ATTACK,
                "Tìm PUK trong JSON danh sách/chi tiết thẻ và trong cột cards.puk",
                "Không có PUK trong JSON; cột puk bắt đầu bằng enc1: và không chứa PUK", () -> {
                    freshStudentCard();
                    String puk = DatabaseManager.getOrCreateCardPuk(SID);
                    String admin = staffAuth("ADMIN");
                    String list = http("GET", "/api/cards", null, admin);
                    String detail = http("GET", "/api/cards/detail?studentId=" + SID, null, admin);
                    expect(list, "200|");
                    expect(detail, "200|");
                    expectNot(list, puk);
                    expectNot(detail, puk);
                    expectNot(list, "\"puk\"");
                    expectNot(detail, "\"puk\"");
                    String stored = query("SELECT puk FROM cards WHERE student_id = '" + SID + "'");
                    expectTrue("cột puk niêm phong: " + stored, stored != null && stored.startsWith("enc1:") && !stored.contains(puk));
                    return seen("list/detail không có PUK", "cards.puk = " + stored.substring(0, Math.min(14, stored.length())) + "…");
                });
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------

    private static String utf8(String hexText) {
        return new String(bytes(hexText), StandardCharsets.UTF_8);
    }

    private static String spaced(String hexText) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hexText.length(); i += 2) {
            if (i > 0) sb.append(' ');
            sb.append(hexText, i, i + 2);
        }
        return sb.toString();
    }

    /** Plain profile on the mounted card, read straight from the chip with the default PIN. */
    private static String chipProfile() {
        expect(apdu(SELECT_CAMPUS), "9000");
        expect(apdu(VERIFY_123456), "9000");
        String r = apdu("8021000000");
        expectEquals("9000", sw(r));
        return utf8(r.substring(0, r.length() - 4));
    }

    private static void walletOf50k() throws Exception {
        freshStudentCard();
        exec("UPDATE cards SET wallet_balance = 50000 WHERE student_id = '" + SID + "'");
        card().walletBalance = 50000;
    }

    private static String debit10k() {
        return String.format("804100000800002710%08X", System.currentTimeMillis() / 1000L);
    }

    private static String borrowSig(String payloadHex) {
        expect(apdu(SELECT_CAMPUS), "9000");
        expect(apdu(VERIFY_123456), "9000");
        String r = apdu("8031020006" + payloadHex);
        expectEquals("9000", sw(r));
        return r.substring(0, r.length() - 4);
    }

    private static boolean receiptVerifies(String sid, int ins, int p1, byte[] payload, String sigHex) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("verifyAttendanceSignatureOnServer",
                String.class, int.class, int.class, byte[].class, String.class);
        m.setAccessible(true);
        return (Boolean) m.invoke(null, sid, ins, p1, payload, sigHex);
    }

    private static void freeCopy(int bookCode) throws Exception {
        exec("DELETE FROM book_loans WHERE book_code = " + bookCode);
        exec("INSERT INTO book_loans (book_code, book_title, author, borrowed, timestamp_seconds) VALUES ("
                + bookCode + ", 'T', 'A', 0, 0)");
    }

    private static String bookBody(int bookCode, long ts, String sig, boolean borrowed) {
        return "{\"studentId\":\"" + SID + "\",\"bookCode\":" + bookCode + ",\"bookTitle\":\"T\",\"author\":\"A\","
                + "\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\"" + sig + "\",\"borrowed\":" + borrowed + "}";
    }

    private static String pukAction(String admin, String action, String password) throws Exception {
        return http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID + "\",\"action\":\"" + action
                + "\",\"adminPassword\":\"" + password + "\"}", admin);
    }

    private static String cardState() throws Exception {
        return query("SELECT card_locked || '|' || card_status FROM cards WHERE student_id = '" + SID + "'");
    }

    /** PC/SC channel to a separate card emulator, as a blank chip on a real reader. */
    private static final class FakeReader extends CardChannel {
        final VirtualSmartCardEmulator chip = new VirtualSmartCardEmulator();

        @Override
        public ResponseAPDU transmit(CommandAPDU command) throws CardException {
            return new ResponseAPDU(chip.processApdu(command.getBytes()));
        }

        @Override
        public Card getCard() {
            return null;
        }

        @Override
        public int getChannelNumber() {
            return 0;
        }

        @Override
        public int transmit(ByteBuffer command, ByteBuffer response) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void close() {
        }
    }
}
