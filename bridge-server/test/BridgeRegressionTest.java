import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Arrays;
import javax.smartcardio.ATR;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

/**
 * Dependency-free regression tests for the virtual card reader. They write to
 * bridge-server/data/smartcard.db under the working directory, so run them through
 * bridge-server/run-tests.bat, which uses a throw-away directory.
 */
public class BridgeRegressionTest {

    private interface Check {
        void run() throws Exception;
    }

    private static final String SID = "TEST01";
    private static final String INFO = "TEST01|Test Student|01/01/2003|CT7C|CNTT";
    private static final String SELECT_CAMPUS = "00A404000AA00000006203010C060100";
    private static final String SELECT_WALLET = "00A404000AA00000006203010C070100";
    private static final byte[] CHALLENGE = "login-challenge".getBytes(StandardCharsets.UTF_8);

    private static int passed;
    private static int failed;
    private static BridgeServer.VirtualSmartCardEmulator card;

    public static void main(String[] args) throws Exception {
        if (new File("bridge-server/data/smartcard.db").exists()) {
            throw new IllegalStateException("Refusing to run against an existing smartcard.db");
        }
        DatabaseManager.initDatabase();
        field("dbInitialized").set(null, true);
        card = (BridgeServer.VirtualSmartCardEmulator) field("virtualCard").get(null);
        // Read before check() puts the virtual card on the reader for the checks below.
        boolean cardOnReaderAtStart = (Boolean) call("isCardOnReader");
        String studentOnReaderAtStart = (String) call("readerStudentInfo");

        check("a freshly started bridge has no card on the reader until one is put there", () -> {
            assertEquals("false", String.valueOf(cardOnReaderAtStart));
            assertEquals("", studentOnReaderAtStart);
        });

        check("the card mounted at first start accepts the default PINs and holds its profile", () -> {
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String profile = apdu("8021000000");
            assertSw("9000", profile);
            assertEquals("CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin", text(profile));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
        });
        check("a restart keeps the edited profile, the used PIN try and the used PUK try", () -> {
            String edited = "CT070318|Vũ Ngọc Hải|15/08/2003|CT7D|Công nghệ thông tin";
            byte[] info = edited.getBytes(StandardCharsets.UTF_8);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(String.format("80200000%02X", info.length) + hex(info)));
            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertEquals(edited, text(hex(restarted.processApdu(bytes("8021000000")))));

            assertSw("63C4", hex(restarted.processApdu(bytes("80120000083939393939393939"))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006303030303030"))));
            restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            assertSw("63C3", hex(restarted.processApdu(bytes("80120000083939393939393939"))));
            assertSw("63C1", hex(restarted.processApdu(bytes("8010000006303030303030"))));
        });
        check("the JCIDE viewer pairs each command with its response and hides the PIN", () -> {
            java.util.List<DebugShellLog.Exchange> log = DebugShellLog.parse(String.join("\r\n",
                    "Launch successfully",
                    "<<00 A4 00 00 02 3F 00",
                    "VReader:00 A4 04 00 09 A0 00 00 03 97 42 54 46 59",
                    "JCVM:6A82",
                    ">>6A 86",
                    "<<00 A4 04 00 0A A0 00 00 00 62 03 01 0C 06 01 00",
                    ">>03 01 90 00",
                    "<<80 10 00 00 06 39 38 37 36 35 34",
                    "VReader:80 10 00 00 06 39 38 37 36 35 34",
                    ">>63 C2",
                    "<<80 10 00 00 06 39 38 37 36 35 34",
                    ">>69 83",
                    "<<00 A4 04 00 0A A0 00 00 00 62 03 01 0C 07 01 00",
                    ">>03 01 90 00",
                    "<<80 10 00 00 06 31 32 33 34 35 36",
                    ">>90 00",
                    "<<" + PAY44_SPACED,
                    ">>" + SIG_SPACED + " 90 00", ""));
            assertEquals("7", String.valueOf(log.size()));
            assertEquals(DebugShellLog.SYSTEM, log.get(0).applet);
            assertEquals("00 A4 → 6A 86", log.get(0).code());
            assertEquals("<< 00 A4 00 00 02 3F 00\n>> 6A 86", log.get(0).hex());
            assertEquals("<< 80 10 00 00 06 •• •• •• •• •• ••\n>> 63 C2", log.get(2).hex());
            assertHas(log.get(6).hex(), "<< 80 44 00 00 21 00 07 A1 20", "(38 byte)", "90 00 (130 byte)");
            assertHas(log.get(1).result(), "thành công", "Còn 3 lần thử PIN", "Đã có hồ sơ");
            assertEquals(DebugShellLog.CAMPUS, log.get(2).applet);
            assertHas(log.get(2).result(), "còn 2 lần thử");
            assertHas(log.get(3).result(), "Thẻ bị khóa");
            assertEquals(DebugShellLog.WALLET, log.get(5).applet);
            assertHas(log.get(5).result(), "Thành công", "PIN hợp lệ");
            assertHas(log.get(6).request(), "Chip ký duyệt khoản thanh toán 500.000");
            assertHas(log.get(6).result(), "Thành công", "Chữ ký RSA-1024 duyệt thanh toán (128 byte)");
            for (DebugShellLog.Exchange e : log) {
                String shown = e.code() + e.hex() + e.request() + e.result();
                assertTrue("no PIN in " + shown, !shown.contains("987654") && !shown.contains("39 38")
                        && !shown.contains("123456") && !shown.contains("31 32"));
            }
        });
        check("the JCIDE viewer waits for a response that is missing or half written", () -> {
            for (String tail : new String[]{"", ">>", ">>90 0", ">>90"}) {
                java.util.List<DebugShellLog.Exchange> log = DebugShellLog.parse("<<80 42 00 00 00\r\n" + tail);
                assertEquals("-1", String.valueOf(log.get(0).sw));
                assertHas(log.get(0).result(), "Đang chờ");
            }
            assertEquals("0", String.valueOf(DebugShellLog.parse("").size()));
        });
        check("the JCIDE viewer shortens hex only above 24 bytes and keeps the status word", () -> {
            String full = DebugShellLog.parse("<<80 13 01 00 00\n>>" + "AB ".repeat(22) + "90 00").get(0).hex();
            assertTrue("24 bytes stay whole: " + full, !full.contains("…") && full.endsWith("AB 90 00"));
            String cut = DebugShellLog.parse("<<80 13 01 00 00\n>>" + "AB ".repeat(128) + "90 00").get(0).hex();
            assertTrue("130 bytes are cut: " + cut, cut.endsWith("AB … 90 00 (130 byte)"));
        });
        check("selecting an applet that is not on the card says so", () -> {
            for (int sw : new int[]{0x6A82, 0x6D00, 0x6E00}) {
                assertHas(ApduTranslator.explainApduResponse(bytes(SELECT_WALLET), new byte[0], sw), "chưa được cài");
            }
            assertHas(ApduTranslator.explainApduResponse(bytes("8042000000"), new byte[0], 0x6E00), "CLA");
        });
        check("an EEPROM file with all-zero PIN data falls back to the issued PIN", () -> {
            newCard("654321", false);
            mount(SID, INFO);
            File eeprom = new File("bridge-server/data/virtual-eeprom/" + SID + ".eeprom.properties");
            java.util.Properties props = new java.util.Properties();
            try (java.io.InputStream in = new java.io.FileInputStream(eeprom)) {
                props.load(in);
            }
            java.util.Base64.Encoder b64 = java.util.Base64.getEncoder();
            for (String applet : new String[]{"campus", "wallet"}) {
                props.setProperty(applet + ".pinSalt", b64.encodeToString(new byte[16]));
                props.setProperty(applet + ".pinHash", b64.encodeToString(new byte[32]));
            }
            props.setProperty("campus.aesKey", b64.encodeToString(new byte[16]));
            try (java.io.OutputStream out = new java.io.FileOutputStream(eeprom)) {
                props.store(out, null);
            }
            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006303030303030"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006363534333231"))));
            assertEquals(INFO, text(hex(restarted.processApdu(bytes("8021000000")))));
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_WALLET))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006363534333231"))));
        });
        check("the virtual card keeps its activity log per card and across a restart", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("80310200060B030000000100"));
            assertSw("9000", apdu("80320100060B030000000200"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals("02030B0300000002020B03000000019000", apdu("8033000000"));
            // Switching to another card must not leak SID's activity logs
            mount("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String otherLog = apdu("8033000000");
            assertSw("9000", otherLog);
            assertTrue("other card must not show SID's entries", !otherLog.contains("0B0300000002") && !otherLog.contains("0B0300000001"));
            // Restarting the bridge restores SID's persisted activity logs from disk
            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertEquals("02030B0300000002020B03000000019000", hex(restarted.processApdu(bytes("8033000000"))));
        });
        check("virtual card login works when the DB holds a key from an earlier run", () -> {
            newCard("123456", false);
            storeForeignKey(SID);
            mount(SID, INFO);
            assertTrue("signature accepted", verify(SID, sign(card.rsaKeyPair)));
        });
        check("mounting a virtual card keeps the key registered in the DB", () -> {
            newCard("123456", false);
            String registered = storeForeignKey(SID);
            mount(SID, INFO);
            verify(SID, sign(card.rsaKeyPair));
            assertEquals(registered, DatabaseManager.getCardPublicKey(SID).modulusHex);
        });
        check("a key that belongs to neither the card nor the DB is rejected", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertTrue("signature rejected", !verify(SID, sign(newKey())));
        });
        check("renaming the mounted card with INS 20 does not give it another student's identity", () -> {
            newCard("123456", false);
            DatabaseManager.upsertCardAtomic("VICTIM", "Victim", "01/01/2003", "C", "D", "", false, 80, 0,
                    "", "", "", true);
            storeForeignKey("VICTIM");
            mount(SID, INFO);
            assertSw("9000", apdu("8010000006313233343536"));
            byte[] info = "VICTIM|Victim|01/01/2003|C|D".getBytes(StandardCharsets.UTF_8);
            assertSw("9000", apdu(String.format("80200000%02X", info.length) + hex(info)));
            assertTrue("signature rejected", !verify("VICTIM", sign(card.rsaKeyPair)));
        });
        check("mounting keeps PIN, score and attendance", () -> {
            newCard("654321", false);
            mount(SID, INFO);
            assertEquals("654321|77|3|0|ACTIVE", row());
        });
        check("editing a card without a PIN keeps the stored PIN", () -> {
            newCard("654321", false);
            DatabaseManager.upsertCardAtomic(SID, "Renamed", "", "", "", "", false, 77, 3, "", "", "", false);
            assertEquals("654321|77|3|0|ACTIVE", row());
        });
        check("a new card without a PIN gets the default PIN", () -> {
            newCard("", false);
            assertEquals("123456|77|3|0|ACTIVE", row());
        });
        check("syncing a card while another unlocked card state is loaded keeps its lock", () -> {
            newCard("123456", true);
            card.activeCardId = SID;
            card.activeInfoUtf8 = INFO;
            card.adminLocked = false;
            card.pinTriesRemaining = 3;
            sync();
            assertEquals("123456|77|3|1|PIN_LOCKED", row());
        });
        check("mounting an expired card keeps it EXPIRED", () -> {
            newCard("123456", false);
            exec("UPDATE cards SET expires_at = 1 WHERE student_id = '" + SID + "'");
            mount(SID, INFO);
            assertEquals("EXPIRED", DatabaseManager.getCardStatus(SID));
        });
        check("three wrong PINs still lock the card in the DB", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            sync();
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
        });

        check("a signed payment nonce is charged only once and a short balance is refused", () -> {
            walletCard(100000);
            String nonce = "00112233445566778899AABBCCDDEEFF";
            DatabaseManager.TopUpResult first = DatabaseManager.debitSignedWalletPayment(SID, 30000, "Căng-tin", "x",
                    nonce, "AB", null, null);
            assertTrue("first charge", first.ok);
            assertEquals("70000", String.valueOf(first.balanceAfter));
            DatabaseManager.TopUpResult again = DatabaseManager.debitSignedWalletPayment(SID, 30000, "Căng-tin", "x",
                    nonce, "AB", null, null);
            assertTrue("replay refused", !again.ok && again.httpStatus == 409);
            assertEquals("NONCE_REUSED", again.errorCode);
            DatabaseManager.TopUpResult big = DatabaseManager.debitSignedWalletPayment(SID, 80000, "Căng-tin", "x",
                    "00112233445566778899AABBCCDDEE00", "AB", null, null);
            assertTrue("short balance refused", !big.ok && big.httpStatus == 409);
            assertEquals("INSUFFICIENT_FUNDS", big.errorCode);
            // Edge: a nonce the server did not make (wrong size or characters) is refused
            assertEquals("INVALID_NONCE", DatabaseManager.debitSignedWalletPayment(SID, 1000, "Căng-tin", "x",
                    "XYZ", "AB", null, null).errorCode);
            assertEquals("70000", balance());
            assertEquals("1", count("wallet_transactions"));
            assertEquals("1", count("wallet_payment_nonces"));
        });
        check("INS 14 without a PIN signs only a 16-byte login challenge", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8014000010" + zeros(16)));
            assertSw("6700", apdu("801400000A" + zeros(10)));
            assertSw("6982", apdu("8014000011" + zeros(17)));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("6700", apdu("801400000F" + zeros(15)));
            assertSw("9000", apdu("8014000011" + zeros(17)));
        });
        check("INS 13 replaces a key only after the PIN of that applet", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            for (String select : new String[]{SELECT_CAMPUS, SELECT_WALLET}) {
                assertSw("9000", apdu(select));
                String key = apdu("8013010000");
                assertSw("6982", apdu("8013000000"));
                assertEquals(key, apdu("8013010000"));
                assertSw("9000", apdu("8010000006313233343536"));
                assertSw("9000", apdu("8013000000"));
                assertTrue("new key", !key.equals(apdu("8013010000")));
            }
        });
        check("a card payment at the POS debits the server balance once the chip on the reader signs it", () -> {
            FakeReader reader = insertChip();
            assertEquals("200|450000", posPay(50000, "123456"));
            assertEquals("450000", balance());
            assertEquals("1", count("wallet_transactions"));
            assertEquals("1", count("wallet_payment_nonces"));
            assertEquals("Căng-tin Học viện Khu A", query(
                    "SELECT counterparty FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            // The chip notes what it approved: type 07 and the amount, no balance
            assertSw("9000", hex(reader.chip.processApdu(bytes(SELECT_WALLET))));
            assertSw("9000", hex(reader.chip.processApdu(bytes("8010000006313233343536"))));
            String log = hex(reader.chip.processApdu(bytes("8033000000")));
            assertTrue("chip log: " + log, log.contains("070000C350"));
        });
        check("a card payment with a missing or wrong wallet PIN, or too little money, changes nothing", () -> {
            FakeReader reader = insertChip();
            assertEquals("400|WALLET_PIN_REQUIRED", posPay(50000, ""));
            assertEquals("400|WALLET_PIN_REQUIRED", posPay(50000, "12345"));
            assertEquals("400|WALLET_PIN_REQUIRED", posPay(50000, "1234567"));
            assertEquals("3", String.valueOf(reader.chip.walletPinTries));
            assertEquals("403|WALLET_PIN_WRONG", posPay(50000, "000000"));
            assertEquals("2", String.valueOf(reader.chip.walletPinTries));
            // Refused before the card is asked, so no PIN try is used
            assertEquals("409|INSUFFICIENT_FUNDS", posPay(600000, "000000"));
            assertEquals("2", String.valueOf(reader.chip.walletPinTries));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
        });
        check("a QR payment refuses a card that is not the student's own", () -> {
            insertChip();
            assertEquals("409|CARD_MISMATCH", charge("VICTIM", "PHONE", "CANTEEN_A", 10000, "123456"));
            storeForeignKey(SID);
            assertEquals("409|CARD_NOT_ON_READER", posPay(10000, "123456"));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
        });
        check("a payment request is paid once from the phone with the wallet PIN alone, for the amount the counter set", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            long now = System.currentTimeMillis() / 1000L;
            String created = String.valueOf(BridgeServer.createPaymentRequest(SID, "LIBRARY_PRINT", 25000, "In tai lieu",
                    "admin", now).getValue());
            assertHas(created, "\"ok\":true", "\"status\":\"PENDING\"", "\"amount\":25000");
            String id = between(created, "\"requestId\":\"", "\"");
            String payload = between(created, "\"payload\":\"", "\"");
            assertEquals("SSPAY|1|LIBRARY_PRINT|Trung tâm Thư viện - In ấn|25000|In tai lieu|" + id, payload);
            assertEquals("1", String.valueOf(DatabaseManager.listOpenPaymentRequests(SID, now).size()));
            assertEquals("0", String.valueOf(DatabaseManager.listOpenPaymentRequests("VICTIM", now).size()));
            // Before any chip has confirmed the PIN the server has nothing to check it against
            assertEquals("409|WALLET_PIN_NOT_SET", payPin(SID, id, "123456"));
            DatabaseManager.setWalletPinHash(SID, "123456");
            // The card is not needed: the QR is paid by the session and the PIN, even with no card on the reader
            pcsc().detach();
            // Another student cannot pay it, and a wrong PIN leaves it open
            assertEquals("403|REQUEST_NOT_YOURS", payPin("VICTIM", id, "123456"));
            assertEquals("403|WALLET_PIN_WRONG", payPin(SID, id, "000000"));
            assertEquals("PENDING", DatabaseManager.getPaymentRequest(id, now).status);
            // The phone sent 1.000 đ for the canteen; the request's 25.000 đ for the library is what is charged
            assertEquals("200|475000", payPin(SID, id, "123456"));
            assertEquals("Trung tâm Thư viện - In ấn", query(
                    "SELECT counterparty FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            DatabaseManager.PaymentRequest paid = DatabaseManager.getPaymentRequest(id, now);
            assertEquals("PAID", paid.status);
            assertEquals(query("SELECT tx_ref FROM wallet_transactions WHERE student_id = '" + SID + "'"), paid.txRef);
            assertEquals("0", String.valueOf(DatabaseManager.listOpenPaymentRequests(SID, now).size()));
            assertEquals("409|REQUEST_NOT_PENDING", payPin(SID, id, "123456"));
            assertEquals("404|REQUEST_NOT_FOUND", payPin(SID, "PRNOSUCHID", "123456"));
            assertEquals("475000", balance());
            assertEquals("1", count("wallet_transactions"));
        });
        check("three wrong wallet PINs lock QR payment until the PIN is used on the card at the POS", () -> {
            insertChip();
            DatabaseManager.setWalletPinHash(SID, "123456");
            assertEquals("403|WALLET_PIN_WRONG", qrPay(SID, "000000"));
            assertEquals("403|WALLET_PIN_WRONG", qrPay(SID, "111111"));
            assertEquals("403|WALLET_LOCKED", qrPay(SID, "222222"));
            // Edge: once locked even the right PIN is refused, and nothing is charged
            assertEquals("403|WALLET_LOCKED", qrPay(SID, "123456"));
            assertEquals("500000", balance());
            // The chip accepts the PIN at the POS, which gives the QR payment its tries back
            assertEquals("200|490000", posPay(10000, "123456"));
            assertEquals("200|489000", qrPay(SID, "123456"));
            String stored = query("SELECT pin_hash FROM wallet_pin_credentials WHERE student_id = LOWER('" + SID + "')");
            assertTrue("only a salted hash is kept: " + stored, stored.startsWith("pbkdf2$") && !stored.contains("123456"));
        });
        check("the server learns the wallet PIN only when the chip accepts it on the wallet applet", () -> {
            insertChip();
            String session = "Bearer " + BridgeServer.newStudentSession(SID);
            // A PIN the chip refuses at the POS is not learnt
            assertEquals("403|WALLET_PIN_WRONG", posPay(10000, "000000"));
            assertEquals("409|WALLET_PIN_NOT_SET", qrPay(SID, "000000"));
            // Edge: a campus PIN verified on the phone is not taken for the wallet PIN
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", session), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", session), "200|", "9000");
            assertEquals("409|WALLET_PIN_NOT_SET", qrPay(SID, "123456"));
            // The phone changes the wallet PIN on the card: the new one is what pays a QR
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"00A404000AA00000006203010C070100\"}", session), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", session), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"801100000E" + "06313233343536" + "06323436383133\"}", session), "200|", "9000");
            assertEquals("200|499000", qrPay(SID, "246813"));
            assertEquals("403|WALLET_PIN_WRONG", qrPay(SID, "123456"));
        });
        check("an expired payment request, or one paid at the POS with another student's card, is not charged", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            long now = System.currentTimeMillis() / 1000L;
            DatabaseManager.setWalletPinHash(SID, "123456");
            String id = between(String.valueOf(BridgeServer.createPaymentRequest(SID, "PARKING", 5000, "", "admin", now)
                    .getValue()), "\"requestId\":\"", "\"");
            exec("UPDATE wallet_payment_requests SET expires_at = " + (now - 1) + " WHERE request_id = '" + id + "'");
            assertEquals("EXPIRED", DatabaseManager.getPaymentRequest(id, now).status);
            assertEquals("0", String.valueOf(DatabaseManager.listOpenPaymentRequests(SID, now).size()));
            assertEquals("410|REQUEST_EXPIRED", payPin(SID, id, "123456"));
            assertEquals("410|REQUEST_EXPIRED", payRequest(null, "POS", id, "123456"));
            DatabaseManager.upsertCardAtomic("VICTIM", "Nạn Nhân", "01/01/2003", "CT7C", "CNTT", "123456",
                    false, 77, 0, "", "", "", true);
            String other = between(String.valueOf(BridgeServer.createPaymentRequest("VICTIM", "PARKING", 5000, "", "admin", now)
                    .getValue()), "\"requestId\":\"", "\"");
            assertTrue("request for VICTIM: " + other, other.startsWith("PR"));
            // At the POS no student is logged in: the card on the reader (SID) must be the request's student
            assertEquals("409|CARD_MISMATCH", payRequest(null, "POS", other, "123456"));
            assertEquals("400|STUDENT_ID_REQUIRED", status(BridgeServer.createPaymentRequest(" ", "PARKING", 5000, "", "admin", now)));
            assertEquals("404|CARD_NOT_FOUND", status(BridgeServer.createPaymentRequest("NOSUCH01", "PARKING", 5000, "", "admin", now)));
            assertEquals("400|INVALID_PAYMENT_QR", status(BridgeServer.createPaymentRequest(SID, "PARKING", 0, "", "admin", now)));
            assertEquals("400|INVALID_PAYMENT_QR", status(BridgeServer.createPaymentRequest(SID, "QUAY_TAI_VU", 5000, "", "admin", now)));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
        });
        check("a payment request is paid with the card at the POS: the chip signs the request's amount", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            long now = System.currentTimeMillis() / 1000L;
            String id = between(String.valueOf(BridgeServer.createPaymentRequest(SID, "PARKING", 5000, "Gui xe", "admin", now)
                    .getValue()), "\"requestId\":\"", "\"");
            assertEquals("403|WALLET_PIN_WRONG", payRequest(null, "POS", id, "000000"));
            assertEquals("PENDING", DatabaseManager.getPaymentRequest(id, now).status);
            assertEquals("200|495000", payRequest(null, "POS", id, "123456"));
            assertEquals("PAID", DatabaseManager.getPaymentRequest(id, now).status);
            assertEquals("1", count("wallet_payment_nonces"));
            assertEquals("409|REQUEST_NOT_PENDING", payRequest(null, "POS", id, "123456"));
            assertEquals("495000", balance());
        });
        check("the counter puts a charge on the POS and the student types the wallet PIN on the POS itself", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            assertEquals("200", String.valueOf(BridgeServer.startPosOrder("CANTEEN_A", 10000, "Com trua", "", "admin", "ADMIN").getKey()));
            Method sim = BridgeServer.class.getDeclaredMethod("simulatorStateJson");
            sim.setAccessible(true);
            String state = (String) sim.invoke(null);
            long id = Long.parseLong(between(state, "\"posOrder\":{\"id\":", ","));
            assertHas(state, "\"amount\":10000", "\"status\":\"PENDING\"");
            // A wrong PIN keeps the charge open for another try; the right one pays it once
            assertEquals("403|WALLET_PIN_WRONG", posOrderPay(id, "000000"));
            assertEquals("PENDING", BridgeServer.currentPosOrder().status);
            assertEquals("200|490000", posOrderPay(id, "123456"));
            assertEquals("PAID", BridgeServer.currentPosOrder().status);
            assertTrue("the paid charge leaves the POS page", ((String) sim.invoke(null)).contains("\"posOrder\":null"));
            assertEquals("409|POS_ORDER_GONE", posOrderPay(id, "123456"));
            assertEquals("490000", balance());
            // A charge the counter took off cannot be paid
            long other = Long.parseLong(between(BridgeServer.startPosOrder("CANTEEN_A", 5000, "", "", "admin", "ADMIN").getValue(),
                    "\"id\":", ","));
            BridgeServer.cancelPosOrder();
            assertEquals("409|POS_ORDER_GONE", posOrderPay(other, "123456"));
            assertEquals("490000", balance());
        });
        check("a payment request put on the POS is paid with its own amount, once, and a paid request cannot go back on", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            long now = System.currentTimeMillis() / 1000L;
            String rid = between(String.valueOf(BridgeServer.createPaymentRequest(SID, "PARKING", 5000, "Gui xe", "admin", now)
                    .getValue()), "\"requestId\":\"", "\"");
            // The amount sent by the page is ignored: the request's own terms are charged
            String started = BridgeServer.startPosOrder("CANTEEN_A", 90000, "", rid, "admin", "ADMIN").getValue();
            assertHas(started, "\"amount\":5000", "\"studentId\":\"" + SID + "\"");
            long id = Long.parseLong(between(started, "\"id\":", ","));
            assertEquals("200|495000", posOrderPay(id, "123456"));
            assertEquals("PAID", DatabaseManager.getPaymentRequest(rid, now).status);
            java.util.Map.Entry<Integer, String> again = BridgeServer.startPosOrder("", 0, "", rid, "admin", "ADMIN");
            assertEquals("409", String.valueOf(again.getKey()));
            assertHas(again.getValue(), "REQUEST_NOT_PENDING");
        });
        check("an order on the POS closes once the student pays it by QR instead, so the card cannot pay it twice", () -> {
            insertChip();
            exec("DELETE FROM wallet_payment_requests");
            long now = System.currentTimeMillis() / 1000L;
            String rid = between(String.valueOf(BridgeServer.createPaymentRequest(SID, "PARKING", 5000, "Gui xe", "admin", now)
                    .getValue()), "\"requestId\":\"", "\"");
            long id = Long.parseLong(between(BridgeServer.startPosOrder("", 0, "", rid, "admin", "ADMIN").getValue(), "\"id\":", ","));
            // The order waits on the POS for as long as the request can be paid, not just two minutes
            assertTrue("kept until the request expires",
                    BridgeServer.currentPosOrder().expiresAtMs > System.currentTimeMillis() + BridgeServer.POS_ORDER_TTL_MS);
            DatabaseManager.setWalletPinHash(SID, "123456");
            assertTrue("paid by QR", payPin(SID, rid, "123456").startsWith("200|"));
            assertEquals("CLOSED", BridgeServer.currentPosOrder().status);
            Method sim = BridgeServer.class.getDeclaredMethod("simulatorStateJson");
            sim.setAccessible(true);
            assertTrue("the POS shows nothing to pay", ((String) sim.invoke(null)).contains("\"posOrder\":null"));
            assertEquals("409|POS_ORDER_GONE", posOrderPay(id, "123456"));
            assertEquals("1", count("wallet_transactions"));
        });
        check("a card payment is not charged when the chip does not sign or signs with another key", () -> {
            FakeReader reader = insertChip();
            reader.failAtIns = 0x44;
            assertEquals("502|CHIP_REFUSED", posPay(50000, "123456"));
            assertEquals("500000", balance());
            insertChip();
            DatabaseManager.updateWalletPublicKey(SID, ((RSAPublicKey) newKey().getPublic()).getModulus().toString(16), "010001");
            assertEquals("502|BAD_SIGNATURE", posPay(50000, "123456"));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertEquals("0", count("wallet_payment_nonces"));
        });
        check("a command lost by the reader is not run on the virtual card instead", () -> {
            FakeReader reader = insertChip();
            card.walletAppletSelected = true;
            card.walletPinValidated = true;
            card.walletTransactionAuthorized = true;
            reader.failAtIns = 0x44;
            Method m = BridgeServer.class.getDeclaredMethod("transmitApdu", byte[].class);
            m.setAccessible(true);
            String cmd = pay44(payData(10000, 100, zeros(16), "CANTEEN_A"));
            assertEquals("6F00", hex((byte[]) m.invoke(null, (Object) bytes(cmd))));
            assertTrue("the virtual card did not approve it", card.walletTransactionAuthorized);
        });
        check("INS 23 requires PIN before downloading avatar chunks", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("6982", apdu("8023000000"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("802200000452494646"));
            assertSw("9000", apdu("8023000004"));
        });
        check("INS 11 rejects trailing bytes with 6700", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            // 06 31..36 06 32..37 + 00 trailing byte
            assertSw("6700", apdu("801100000F0631323334353606323334353637" + "00"));
            assertSw("9000", apdu("8010000006313233343536"));
        });
        check("both virtual applets accept only 6-digit PIN lengths, without using up a try", () -> {
            for (String select : new String[]{SELECT_CAMPUS, SELECT_WALLET}) {
                newCard("123456", false);
                mount(SID, INFO);
                assertSw("9000", apdu(select));
                assertSw("6700", apdu("801000000431323334"));
                assertSw("6700", apdu("80100000083132333435363738"));
                // One try is used by this wrong PIN; the two commands above used none.
                assertSw("63C2", apdu("8010000006303030303030"));
                assertSw("9000", apdu("8010000006313233343536"));
                assertSw("6700", apdu("801100000D06313233343536053132333435"));
                assertSw("6700", apdu("801100000F063132333435360731323334353637"));
                assertSw("9000", apdu("801100000E0631323334353606323334353637"));
                assertSw("9000", apdu("8010000006323334353637"));
                for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
                assertSw("6983", apdu("801000000431323334"));
            }
        });
        check("virtual INS 20 accepts 1 to 239 bytes like the applet", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("6700", apdu("8020000000"));
            assertSw("6700", apdu("80200000F1" + zeros(241)));
            // The 16-byte IV and the padded profile must fit 256 bytes, so 240 bytes no longer fit
            assertSw("6700", apdu("80200000F0" + zeros(240)));
            assertEquals(hex(INFO.getBytes(StandardCharsets.UTF_8)) + "9000", apdu("8021000000"));
            assertSw("9000", apdu("80200000EF" + zeros(239)));
        });
        check("PC station checks the PIN, reads the profile and counts the tries", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String read = reader("READ", "123456", "", "");
            assertHas(read, "\"success\":true", "\"studentId\":\"TEST01\"", "\"fullName\":\"Test Student\"",
                    "\"triesLeft\":3");
            assertHas(reader("READ", "000000", "", ""), "\"success\":false", "\"swHex\":\"63C2\"", "\"triesLeft\":2");
            assertHas(reader("READ", "1234", "", ""), "\"success\":false", "\"triesLeft\":-1");
            assertHas(reader("STATUS", "", "", ""), "\"success\":true", "\"triesLeft\":2");
            assertSw("6982", apdu("8021000000"));
            reader("READ", "000000", "", "");
            assertHas(reader("READ", "000000", "", ""), "\"swHex\":\"6983\"", "\"triesLeft\":0");
            assertHas(reader("READ", "123456", "", ""), "\"success\":false", "\"swHex\":\"6983\"");
            assertHas(reader("UNBLOCK", "", "", "00000000"), "\"success\":false", "\"swHex\":\"63C4\"");
            assertHas(reader("UNBLOCK", "", "", cardPuk()), "\"success\":true", "\"triesLeft\":3");
            assertHas(reader("READ", "123456", "", ""), "\"success\":true", "\"fullName\":\"Test Student\"");
        });
        check("a newly issued card with the default PIN must change it, and a profile edit keeps that", () -> {
            newCard("123456", false);
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":true");
            DatabaseManager.upsertCardAtomic(SID, "Renamed", "", "", "", "", false, 77, 3, "", "", "", false);
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":true");
            // Edge: a card issued with its own non-default PIN is not asked to change it
            newCard("246810", false);
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
        });
        check("PC station changes the PIN and keeps the profile", () -> {
            newCard("123456", false);
            exec("UPDATE cards SET must_change_pin = 1 WHERE student_id = '" + SID + "'");
            mount(SID, INFO);
            for (String bad : new String[]{"1234", "12345678", "abcdef", "123456"}) {
                assertHas(reader("CHANGE_PIN", "123456", bad, ""), "\"success\":false", "\"swHex\":\"\"");
            }
            assertHas(reader("CHANGE_PIN", "123456", "246810", ""), "\"success\":true", "\"triesLeft\":3");
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
            assertHas(reader("READ", "123456", "", ""), "\"success\":false", "\"swHex\":\"63C2\"");
            assertHas(reader("READ", "246810", "", ""), "\"success\":true", "\"fullName\":\"Test Student\"");
        });
        check("PC station writes the profile to the card and the DB", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String ok = reader("WRITE", "123456", "", "", SID, "Nguyễn Văn Á", "29/02/2004", "CT7D", "An toàn thông tin");
            assertHas(ok, "\"success\":true", "\"fullName\":\"Nguyễn Văn Á\"");
            assertHas(reader("READ", "123456", "", ""), "\"fullName\":\"Nguyễn Văn Á\"", "\"className\":\"CT7D\"");
            assertEquals("Nguyễn Văn Á|29/02/2004|CT7D|An toàn thông tin", profileRow());
            String[][] bad = {
                    {"VICTIM", "Other", "01/01/2003", "CT7C", "CNTT"},
                    {SID, "A|B", "01/01/2003", "CT7C", "CNTT"},
                    {SID, "", "01/01/2003", "CT7C", "CNTT"},
                    {SID, "Other", "29/02/2003", "CT7C", "CNTT"},
                    {SID, "Ữ".repeat(80), "01/01/2003", "CT7C", "CNTT"}};
            for (String[] p : bad) {
                assertHas(reader("WRITE", "123456", "", "", p), "\"success\":false");
            }
            assertEquals("Nguyễn Văn Á|29/02/2004|CT7D|An toàn thông tin", profileRow());
            assertHas(reader("READ", "123456", "", ""), "\"fullName\":\"Nguyễn Văn Á\"");
        });
        check("PC station updates the DB only for the registered chip on PC/SC", () -> {
            FakeReader r = insertChip();
            putProfile(r, INFO);
            assertHas(reader("WRITE", "123456", "", "", SID, "Chip Name", "01/01/2003", "CT7C", "CNTT"),
                    "\"success\":true", "\"dbUpdated\":true");
            assertEquals("Chip Name|01/01/2003|CT7C|CNTT", profileRow());
            exec("UPDATE cards SET must_change_pin = 1 WHERE student_id = '" + SID + "'");
            assertHas(reader("CHANGE_PIN", "123456", "246810", ""), "\"success\":true", "\"dbUpdated\":true");
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
            assertEquals("Chip Name|01/01/2003|CT7C|CNTT", profileRow());

            storeForeignKey(SID);
            assertHas(reader("WRITE", "246810", "", "", SID, "Fake Name", "01/01/2003", "CT7C", "CNTT"),
                    "\"success\":true", "\"dbUpdated\":false");
            assertEquals("Chip Name|01/01/2003|CT7C|CNTT", profileRow());
        });
        check("a chip that locks itself on the PC/SC reader is shown as locked in the DB", () -> {
            // Without a student ID the fake chip cannot write the DB by itself: only the server can.
            insertChip();
            assertSw("9000", phone(SELECT_CAMPUS));
            assertSw("63C2", phone("8010000006393939393939"));
            assertSw("63C1", phone("8010000006393939393939"));
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertSw("6983", phone("8010000006393939393939"));
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
            assertTrue("card_locked", DatabaseManager.isCardLocked(SID));
        });
        check("a chip that is already locked when it is put on the reader is shown as locked until its PUK unlock", () -> {
            FakeReader r = insertChip();
            putProfile(r, INFO);
            r.chip.pinTriesRemaining = 0;
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            insert(r);
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));

            assertHas(reader("UNBLOCK", "", "", CHIP_PUK), "\"success\":true", "\"dbUpdated\":true");
            assertSw("9000", phone(SELECT_CAMPUS));
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
        });
        check("a locked wallet, an unknown chip or a revoked card does not become PIN locked", () -> {
            FakeReader r = insertChip();
            assertSw("9000", phone(SELECT_WALLET));
            for (int i = 0; i < 3; i++) phone("8010000006393939393939");
            assertSw("6983", phone("8010000006393939393939"));
            assertSw("9000", phone(SELECT_CAMPUS));
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));

            storeForeignKey(SID);
            r.chip.pinTriesRemaining = 0;
            insert(r);
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));

            r = insertChip();
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            r.chip.pinTriesRemaining = 0;
            insert(r);
            assertEquals("REVOKED", DatabaseManager.getCardStatus(SID));
        });
        check("PC station stops when the PC/SC card is removed instead of using the virtual card", () -> {
            FakeReader r = insertChip();
            putProfile(r, INFO);
            mount(SID, INFO);
            r.failAtIns = 0x20;
            assertHas(reader("WRITE", "123456", "", "", SID, "Lost Name", "01/01/2003", "CT7C", "CNTT"),
                    "\"success\":false");
            assertEquals("Test Student|01/01/2003|CT7C|CNTT", profileRow());
            insert(r);
            r.failAtIns = 0xA4;
            assertHas(reader("READ", "123456", "", ""), "\"success\":false", "\"triesLeft\":-1");
        });
        check("PC station refuses to change a revoked chip", () -> {
            FakeReader r = insertChip();
            putProfile(r, INFO);
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertHas(reader("CHANGE_PIN", "123456", "246810", ""), "\"success\":false", "thu hồi");
            assertHas(reader("READ", "123456", "", ""), "\"success\":true");
        });
        check("the server names the student whose chip is on the reader, not the virtual card", () -> {
            FakeReader r = insertChip();
            mount("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT");
            assertEquals(SID, (String) call("readerStudentId"));
            assertEquals(INFO, (String) call("readerStudentInfo"));
            // A new key belongs to nobody until it is registered.
            assertSw("9000", phone(SELECT_CAMPUS));
            assertSw("9000", phone("8010000006313233343536"));
            assertSw("9000", phone("8013000000"));
            assertEquals("", (String) call("readerStudentId"));
            assertEquals("", (String) call("readerStudentInfo"));
            String key = phone("8013010000");
            DatabaseManager.updateCardPublicKey(SID, key.substring(0, key.length() - 4), "010001");
            assertEquals(SID, (String) call("readerStudentId"));
        });
        check("a key registered for two students names neither of them", () -> {
            insertChip();
            exec("DELETE FROM cards WHERE student_id = 'TEST02'");
            DatabaseManager.upsertCardAtomic("TEST02", "B", "01/01/2003", "CT7C", "CNTT", "123456", false, 77, 3,
                    "", "", "", true);
            DatabaseManager.updateCardPublicKey("TEST02", DatabaseManager.getCardPublicKey(SID).modulusHex, "010001");
            assertEquals("", (String) call("readerStudentId"));
            exec("DELETE FROM cards WHERE student_id = 'TEST02'");
            assertEquals(SID, (String) call("readerStudentId"));
        });
        check("after the chip is taken out the reader is empty until staff mount a card", () -> {
            FakeReader r = insertChip();
            mount(SID, INFO);
            r.failAtIns = 0xA4;
            assertEquals("NO_CARD", phone(SELECT_CAMPUS));
            assertEquals("", (String) call("readerStudentId"));
            assertEquals("NO_CARD", phone("8010000006303030303030"));
            assertEquals("3", String.valueOf(card.pinTriesRemaining));
            assertHas(reader("READ", "123456", "", ""), "\"success\":false", "Chưa có thẻ");
            assertHas(activate(SID, "mount"), "200|", "\"activated\":true");
            assertEquals(SID, (String) call("readerStudentId"));
            assertSw("9000", phone(SELECT_CAMPUS));
        });
        check("a reset chip answers the next SELECT, but a lost command is not sent twice", () -> {
            FakeReader r = insertChip();
            FakeTerminal terminal = new FakeTerminal(r);
            assertTrue("attached", pcsc().attach(terminal));
            r.failAtIns = 0xA4;
            assertSw("9000", phone(SELECT_CAMPUS));
            assertEquals(SID, (String) call("readerStudentId"));
            r.failAtIns = 0x10;
            assertEquals("6F00", phone("8010000006303030303030"));
            assertEquals("3", String.valueOf(r.chip.pinTriesRemaining));
            assertTrue("attached again", pcsc().attach(terminal));
            assertTrue("card in reader", pcsc().isCardStillPresent());
            terminal.present = false;
            assertTrue("card taken out", !pcsc().isCardStillPresent());
        });
        check("a malformed command does not disconnect the chip", () -> {
            insertChip();
            assertEquals("6700", phone("8010"));
            assertEquals(SID, (String) call("readerStudentId"));
        });
        check("mounting, issuing and reissuing need the right chip and leave the virtual card alone", () -> {
            FakeReader r = insertChip();
            card.loadSnapshot("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT", "");
            assertHas(activate(SID, "mount"), "200|");
            assertHas(activate(SID, "reissue"), "200|");
            assertHas(activate("CT070318", "mount"), "409|", "CARD_MISMATCH", SID);
            assertHas(activate("NEW001", "new"), "409|", "CARD_MISMATCH", "thẻ trắng");
            storeForeignKey(SID);
            assertHas(activate(SID, "mount"), "409|", "CARD_MISMATCH");
            assertHas(activate(SID, "reissue"), "200|");
            assertHas(activate("NEW001", "new"), "200|");
            assertHas(activate(SID, "new"), "409|", "CARD_ALREADY_EXISTS");
            assertEquals("CT070318", card.activeCardId);
            assertTrue("no blank virtual card", !card.ephemeralIssuance);
        });
        check("writing a student onto a blank chip gives it their profile, photo and new keys, the balance stays on the server", () -> {
            for (int dbBalance : new int[]{120000, 500000, 700000, 0}) {
                FakeReader r = insertBlankChip(dbBalance);
                byte[] photo = new byte[500];
                Arrays.fill(photo, (byte) 7);
                DatabaseManager.saveCardAvatarBase64(SID, java.util.Base64.getEncoder().encodeToString(photo));
                String oldKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
                assertHas(writeBlank(SID), "200|", "\"written\":true");
                assertEquals(String.valueOf(dbBalance), balance());
                assertEquals(SID + "|Test Student|01/01/2003|CT7C|CNTT", r.chip.activeInfoUtf8);
                assertEquals(hex(photo), hex(Arrays.copyOf(r.chip.avatarBuffer, r.chip.avatarLength)));
                assertTrue("new key", !oldKey.equals(DatabaseManager.getCardPublicKey(SID).modulusHex));
                assertEquals(SID, (String) call("readerStudentId"));
                assertHas(writeBlank(SID), "409|", SID);
            }
        });
        check("only a blank chip and an existing student can be written", () -> {
            FakeReader r = insertBlankChip(120000);
            String oldKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
            assertHas(writeBlank("NOBODY"), "404|");
            assertHas(writeBlank(""), "404|");
            changeChipPin(r, SELECT_CAMPUS);
            assertHas(writeBlank(SID), "409|", "đổi PIN");
            pcsc().detach();
            assertHas(writeBlank(SID), "409|", "Chưa có thẻ");
            assertEquals("120000", balance());
            assertEquals(oldKey, DatabaseManager.getCardPublicKey(SID).modulusHex);
        });
        check("a chip lost while it is written keeps the old card valid and can be written again", () -> {
            for (int ins : new int[]{0x20, 0x22, 0x13, 0x16}) {
                FakeReader r = insertBlankChip(120000);
                String oldKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
                r.failAtIns = ins;
                assertHas(writeBlank(SID), "502|", "\"written\":false");
                assertEquals(oldKey, DatabaseManager.getCardPublicKey(SID).modulusHex);
                r.failAtIns = -1;
                insert(r);
                assertHas(writeBlank(SID), "200|");
                assertEquals("120000", balance());
            }
        });
        check("a script run on the chip does not change the virtual card", () -> {
            FakeReader r = insertChip();
            card.loadBlankForIssuance("NEW001", "NEW001|A|15/08/2003|CT7C|CNTT", "123456", false);
            Method m = BridgeServer.class.getDeclaredMethod("loadScrScript", String.class);
            m.setAccessible(true);
            assertHas(String.valueOf(m.invoke(null, "00 A4 04 00 0A A0 00 00 00 62 03 01 0C 06 01 00;")), "SW=9000");
            assertTrue("still being issued", card.ephemeralIssuance);
            assertTrue("no DB row", DatabaseManager.getCardStatus("NEW001") == null);
        });
        check("PC station proves a card genuine with a fresh RSA challenge and no PIN", () -> {
            FakeReader r = insertChip();
            String first = reader("AUTH", "", "", "");
            assertHas(first, "\"success\":true", "Thẻ thật", "\"studentId\":\"" + SID + "\"", "\"triesLeft\":3");
            Signature check = Signature.getInstance("SHA1withRSA");
            check.initVerify(r.chip.rsaKeyPair.getPublic());
            check.update(bytes(jsonText(first, "challengeHex")));
            assertTrue("the shown signature is of the shown challenge", check.verify(bytes(jsonText(first, "signatureHex"))));
            assertTrue("new challenge each time", !jsonText(first, "challengeHex")
                    .equals(jsonText(reader("AUTH", "", "", ""), "challengeHex")));
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertHas(reader("AUTH", "", "", ""), "\"success\":false", "thu hồi");
        });
        check("PC station rejects a copy that has the public key but not the private one", () -> {
            FakeReader r = insertChip();
            r.chip.rsaKeyPair = new KeyPair(r.chip.rsaKeyPair.getPublic(), newKey().getPrivate());
            assertHas(reader("AUTH", "", "", ""), "\"success\":false", "không phải thẻ đã cấp");
            r.chip.rsaKeyPair = newKey();
            insert(r);
            String unknown = reader("AUTH", "", "", "");
            assertHas(unknown, "\"success\":false", "chưa được đăng ký");
            assertTrue("nothing to sign for an unknown card", !unknown.contains("challengeHex"));
        });
        check("PC station authenticates the virtual card and reports a card taken out", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertHas(reader("AUTH", "", "", ""), "\"success\":true", "Thẻ thật");
            FakeReader r = insertChip();
            r.failAtIns = 0x14;
            assertHas(reader("AUTH", "", "", ""), "\"success\":false", "\"triesLeft\":-1", "\"signatureHex\":\"\"");
            assertHas(reader("AUTH", "", "", ""), "\"success\":false", "Chưa có thẻ");
        });
        check("PC web console has the PIN and profile screen", () -> {
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            assertHas((String) m.invoke(null), "id='tab-chip'", "/api/reader/card", "chipAction('CHANGE_PIN')",
                    "chipAction('WRITE')", "chipAction('UNBLOCK')", "chipAction('AUTH')");
        });
        check("PC web console carries every admin function that left the app", () -> {
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            assertHas(html, "id='tab-manage'", "id='tab-issue'", "id='tab-audit'",
                    "id='tab-btn-manage'", "id='btnWebChangePw'",
                    "/api/admin/cards/issue", "/api/admin/cards/update", "/api/admin/cards/puk",
                    "/api/admin/cards/reissue", "/api/wallet/pos-charge", "/api/cards/revoke",
                    "/api/cards/detail", "/api/audit-logs",
                    "/api/admin/change-password", "UNLOCK_WALLET");
            assertHas(html, "if(role==='ADMIN') return ['cards','manage','issue','audit','chip'");
            for (String gone : new String[]{"SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN", "admStaffRole",
                    "tab-staff", "tab-btn-staff", "admLoadStaff", "admCreateStaff", "/api/admin/accounts", "'staff'"}) {
                assertTrue("web console still knows " + gone, !html.contains(gone));
            }
        });
        check("the virtual card wallet taps one card at a time on the phone and takes it off again", () -> {
            newCard("123456", false);
            mount("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT");
            mount(SID, INFO);
            String list = http("GET", "/api/simulator/cards", null, null);
            assertHas(list, "200|", "\"studentId\":\"" + SID + "\"", "\"studentId\":\"CT070318\"",
                    "\"physicalReader\":false", "\"currentStudentId\":\"" + SID + "\"", "\"department\":\"CNTT\"");
            assertTrue("the wallet list carries no keys or balances", !list.contains("publicKey") && !list.contains("walletBalance"));
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"CT070318\"}", null),
                    "200|", "\"currentStudentId\":\"CT070318\"");
            assertEquals("CT070318", (String) call("readerStudentId"));
            assertSw("9000", phone(SELECT_CAMPUS));
            assertHas(http("POST", "/api/simulator/remove", "{}", null), "200|", "\"currentStudentId\":\"\"");
            assertEquals("NO_CARD", phone(SELECT_CAMPUS));
            assertEquals("", (String) call("readerStudentId"));
            // Edge: taking off an empty phone changes nothing, and the next tap works again
            assertHas(http("POST", "/api/simulator/remove", "{}", null), "200|", "\"currentStudentId\":\"\"");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\"}", null),
                    "200|", "\"currentStudentId\":\"" + SID + "\"");
            assertSw("9000", phone(SELECT_CAMPUS));
            assertHas(http("GET", "/simulator", null, null), "200|", "Ví thẻ ảo", "/api/simulator/tap", "Chạm thẻ", "Rút thẻ",
                    "class='idcard", "<use href='#i-chip'/>", "c.department", "quầy thư viện",
                    "id='zone-PHONE'", "id='zone-COUNTER'", "draggable='true'", "Áp vào điện thoại", "Đặt lên đầu đọc quầy", "Đang chờ thẻ");
        });
        check("cards are tapped into the phone or the library counter, and each side waits for its own card", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            http("POST", "/api/simulator/remove", "{}", null);
            String admin = pukAdminToken();
            // The app asks for a card: the wallet shows who waits, and a card tapped there fills the wait
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"START\",\"purpose\":\"Điểm danh <b>INT1</b>\"}", null),
                    "200|", "\"waiting\":true");
            String state = http("GET", "/api/simulator/cards", null, null);
            assertHas(state, "\"slot\":\"\"", "\"waits\":{\"PHONE\":{\"purpose\":\"Điểm danh bINT1/b\"");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"PHONE\"}", null),
                    "200|", "\"slot\":\"PHONE\"", "\"waits\":{}");
            assertHas(http("GET", "/api/status", null, null), "\"cardSlot\":\"PHONE\"");
            assertSw("9000", phone(SELECT_CAMPUS));
            // Keeping a wait alive never takes a card off, and a card already there needs no wait
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"REFRESH\",\"purpose\":\"Đăng nhập\"}", null), "200|", "\"waiting\":false");
            assertSw("9000", phone(SELECT_CAMPUS));
            // A new wait on the phone takes away the card left there by the last action
            http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"START\",\"purpose\":\"Ví\"}", null);
            assertEquals("NO_CARD", phone(SELECT_CAMPUS));
            // The counter waits only for staff; its card is not the phone's card
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"COUNTER\",\"action\":\"START\",\"purpose\":\"Mượn sách\"}", null), "401|");
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"COUNTER\",\"action\":\"START\",\"purpose\":\"Mượn sách\"}", admin), "200|");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"COUNTER\"}", null),
                    "200|", "\"slot\":\"COUNTER\"", "\"waits\":{\"PHONE\":{\"purpose\":\"Ví\"");
            assertHas(http("GET", "/api/status", null, null), "\"cardSlot\":\"COUNTER\"");
            assertHas(http("GET", "/api/library/status", null, admin), "200|", "\"cardSlot\":\"COUNTER\"", "\"tapEventId\":");
            // Edge: the phone finishing its action leaves the counter's card alone
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"DONE\"}", null), "200|");
            assertEquals(SID, (String) call("readerStudentId"));
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"COUNTER\",\"action\":\"DONE\"}", admin), "200|");
            assertEquals("", (String) call("readerStudentId"));
            assertHas(http("GET", "/api/simulator/cards", null, null), "\"currentStudentId\":\"\"", "\"slot\":\"\"", "\"waits\":{}");
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"REFRESH\",\"purpose\":\"Đăng nhập\"}", null), "200|", "\"waiting\":true");
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"CANCEL\"}", null), "200|", "\"waiting\":false");
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"DESK\",\"action\":\"START\"}", null), "400|", "BAD_SLOT");
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"PHONE\",\"action\":\"JUMP\"}", null), "400|", "BAD_ACTION");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"DESK\"}", null), "400|", "BAD_SLOT");
            // Both borrow and return at the counter work without a PIN
            assertHas(http("POST", "/api/library/kiosk-transact", "{\"action\":\"RETURN\",\"bookCode\":4097,\"pin\":\"\"}", admin),
                    "200|", "Chưa có thẻ");
            // A PC/SC card answers both sides
            insertChip();
            assertHas(http("GET", "/api/status", null, null), "\"cardSlot\":\"PHYSICAL\"");
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            String html = (String) page.invoke(null);
            assertHas(html, "id='kioskTapModal'", "/api/card-wait", "slot:'COUNTER',action:'START'", "slot:'COUNTER',action:'DONE'",
                    "d.cardSlot==='COUNTER'&&d.tapEventId>p.since", "Mời đặt thẻ lên đầu đọc");
            assertTrue("the counter still offers a default PIN", !html.contains("Để trống = PIN mặc định"));
        });
        check("the virtual card wallet answers only this PC and refuses unknown cards, form posts and a PC/SC card", () -> {
            Method local = BridgeServer.class.getDeclaredMethod("isSimulatorClient", java.net.InetAddress.class);
            local.setAccessible(true);
            assertTrue("127.0.0.1", (Boolean) local.invoke(null, java.net.InetAddress.getByName("127.0.0.1")));
            assertTrue("::1", (Boolean) local.invoke(null, java.net.InetAddress.getByName("::1")));
            assertTrue("a phone on the LAN", !(Boolean) local.invoke(null, java.net.InetAddress.getByName("192.168.1.20")));
            assertTrue("no address", !(Boolean) local.invoke(null, (Object) null));
            newCard("123456", false);
            mount(SID, INFO);
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"NOPE999\"}", null), "404|", "CARD_NOT_FOUND");
            assertHas(http("POST", "/api/simulator/tap", "{}", null), "400|", "STUDENT_ID_REQUIRED");
            assertHas(http("GET", "/api/simulator/tap", null, null), "405|");
            assertHas(http("GET", "/api/simulator/other", null, null), "404|");
            http("GET", "/api/simulator/cards", null, null); // starts the local server for the raw request below
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                    "http://127.0.0.1:" + httpServer.getAddress().getPort() + "/api/simulator/tap").openConnection();
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "text/plain");
            try (java.io.OutputStream os = c.getOutputStream()) {
                os.write(("{\"studentId\":\"" + SID + "\"}").getBytes(StandardCharsets.UTF_8));
            }
            assertEquals("415", String.valueOf(c.getResponseCode()));
            insertChip();
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\"}", null), "409|", "PHYSICAL_CARD");
            assertHas(http("GET", "/api/simulator/cards", null, null), "\"physicalReader\":true", "\"currentStudentId\":\"\"");
        });
        check("the admin console no longer puts virtual cards on the reader", () -> {
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            for (String gone : new String[]{"/api/admin/cards/mount", "/api/activate-card", "admMountCard", "onQuickCardSwitch",
                    "onEepromCardSwitch", "kioskCardQuickSelect", "eepromCardSelect", "Đặt thẻ lên đầu đọc ảo", "Nạp thẻ lên đầu đọc"}) {
                assertTrue("web console still mounts with " + gone, !html.contains(gone));
            }
            assertHas(html, "writeBlankCardByIndex", "href='/simulator'");
            String token = pukAdminToken();
            assertHas(http("POST", "/api/admin/cards/mount", "{\"studentId\":\"" + SID + "\"}", token), "404|");
            assertHas(http("POST", "/api/activate-card", "{\"studentId\":\"" + SID + "\"}", token), "404|");
        });
        check("the identity QR is gone: no verify endpoint and no button in the admin console", () -> {
            // Identity is proved by the card itself (challenge signed on the reader), not by a QR shown on the phone
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            for (String gone : new String[]{"/api/identity/verify-qr", "admOpenQrVerify", "admDoVerifyQr"}) {
                assertTrue("web console still offers " + gone, !html.contains(gone));
            }
            String res = http("POST", "/api/identity/verify-qr", "{\"qrPayload\":\"SSID2|CT1|1|ab|cd\"}", pukAdminToken());
            assertTrue("verify-qr still answers: " + res, res.startsWith("404|"));
            // Edge: the merchant payment QR stays, and old audit rows still get their label
            assertHas(html, "admOpenMerchantQr()", "VERIFY_IDENTITY_QR:'Xác thực QR định danh'");
        });
        check("old staff roles become ADMIN or are removed, leaving only the admin and developer roles", () -> {
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.Statement st = c.createStatement()) {
                st.executeUpdate("DELETE FROM admin_accounts WHERE username IN ('old_sa','old_ca','old_lec','old_lib')");
                for (String[] acc : new String[][]{{"old_sa", "SUPER_ADMIN"}, {"old_ca", "CARD_ADMIN"},
                        {"old_lec", "LECTURER"}, {"old_lib", "LIBRARIAN"}}) {
                    st.executeUpdate("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('"
                            + acc[0] + "', 'x', 'y', 'Old " + acc[1] + "', '" + acc[1] + "')");
                }
                Method seed = DatabaseManager.class.getDeclaredMethod("ensureStaffAccountsSeeded", java.sql.Connection.class);
                seed.setAccessible(true);
                seed.invoke(null, c);
            }
            assertEquals("ADMIN", staffRole("old_sa"));
            assertEquals("ADMIN", staffRole("old_ca"));
            assertEquals("ADMIN", staffRole("admin"));
            assertEquals("DEV", staffRole("dev"));
            assertEquals("", staffRole("old_lec"));
            assertEquals("", staffRole("old_lib"));
            String accounts = DatabaseManager.getAllAdminAccountsJson();
            assertTrue("only admin and developer accounts listed", !accounts.matches("(?s).*\"role\":\"(?!ADMIN\"|DEV\").*"));
        });
        check("staff accounts can no longer be created from the web console or the API", () -> {
            for (Method m : DatabaseManager.class.getDeclaredMethods()) {
                assertTrue("DatabaseManager still creates staff accounts", !m.getName().equals("createAdminAccount"));
            }
            // The route string lives in BridgeServer's constant pool when the endpoint is registered.
            try (java.io.InputStream in = BridgeServer.class.getResourceAsStream("BridgeServer.class")) {
                String pool = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
                assertTrue("bridge still serves /api/admin/accounts", !pool.contains("/api/admin/accounts"));
                assertTrue("sanity: other routes are still visible", pool.contains("/api/admin/change-password"));
            }
        });
        check("an admin row logs in and a non-admin row cannot", () -> {
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.Statement st = c.createStatement()) {
                st.executeUpdate("DELETE FROM admin_accounts WHERE username = 'new_adm'");
            }
            java.lang.reflect.Method salt = DatabaseManager.class.getDeclaredMethod("generateSalt");
            java.lang.reflect.Method hash = DatabaseManager.class.getDeclaredMethod("hashPassword", String.class, String.class);
            salt.setAccessible(true);
            hash.setAccessible(true);
            String s = (String) salt.invoke(null);
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.PreparedStatement ps = c.prepareStatement(
                         "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('new_adm', ?, ?, 'Người Mới', 'ADMIN')")) {
                ps.setString(1, (String) hash.invoke(null, "secret1", s));
                ps.setString(2, s);
                ps.executeUpdate();
            }
            assertTrue("admin logs in", DatabaseManager.authenticateAdmin("new_adm", "secret1") != null);
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.Statement st = c.createStatement()) {
                st.executeUpdate("UPDATE admin_accounts SET role = 'LECTURER' WHERE username = 'new_adm'");
            }
            assertTrue("a leftover non-admin role is refused", DatabaseManager.authenticateAdmin("new_adm", "secret1") == null);
        });
        check("two virtual cards with the same PIN and profile have different AES ciphertexts (salted)", () -> {
            newCard("123456", false);
            mount(SID, "SAME|Same Name|01/01/2003|CT7C|CNTT");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("6982", apdu("8021010000"));
            assertSw("9000", apdu("8010000006313233343536"));
            String cipherA = apdu("8021010000");
            assertSw("9000", cipherA);
            String sid2 = "TEST02";
            exec("DELETE FROM cards WHERE student_id = '" + sid2 + "'");
            DatabaseManager.upsertCardAtomic(sid2, "Same Name", "01/01/2003", "CT7C", "CNTT",
                    "123456", false, 77, 3, "", "", "", true);
            mount(sid2, "SAME|Same Name|01/01/2003|CT7C|CNTT");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String cipherB = apdu("8021010000");
            assertSw("9000", cipherB);
            assertTrue("distinct salted ciphertexts", !cipherA.equals(cipherB));
        });
        check("server verification rejects another chip on PC/SC without overwriting DB keys", () -> {
            newCard("123456", false);
            String registeredCampus = storeForeignKey(SID);
            String registeredWallet = ((RSAPublicKey) newKey().getPublic()).getModulus().toString(16).toUpperCase();
            DatabaseManager.updateWalletPublicKey(SID, registeredWallet, "010001");
            FakeReader reader = new FakeReader();
            insert(reader);

            byte[] bookPayload = bytes("010267210010");
            Signature foreign = Signature.getInstance("SHA1withRSA");
            foreign.initSign(reader.chip.rsaKeyPair.getPrivate());
            foreign.update(BridgeServer.receiptMessage(0x31, 0x02, bookPayload));
            byte[] attSig = foreign.sign();
            assertTrue("attendance sig rejected", !receiptVerifies(SID, 0x31, 0x02, bookPayload, hex(attSig)));
            assertEquals(registeredCampus, DatabaseManager.getCardPublicKey(SID).modulusHex);

            // A chip whose keys are not registered names no student, so it cannot pay for one
            assertEquals("409|CARD_NOT_ON_READER", posPay(1000, "123456"));
            assertEquals(registeredWallet, DatabaseManager.getWalletPublicKey(SID).modulusHex);
        });
        check("updateBookLoan does not auto-create an unknown student card", () -> {
            exec("DELETE FROM cards WHERE student_id = 'UNKNOWN_BOOK_SID'");
            assertTrue("rejected unknown student",
                    !DatabaseManager.updateBookLoan(0x0102, "UNKNOWN_BOOK_SID", "Book", "Author", true, 1000L, "00"));
            assertTrue("no card created", DatabaseManager.getCardStatus("UNKNOWN_BOOK_SID") == null);
        });
        check("the wallet signs one payment for each PIN entry and checks what it signs", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String data = payData(10000, 0xBB8, "0102030405060708090A0B0C0D0E0F10", "CANTEEN_A");
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("6982", apdu(pay44(data)));
            assertSw("9000", apdu("8010000006313233343536"));
            // Refused before anything is signed, so the PIN entry is still good
            assertSw("6700", apdu(pay44(data.substring(0, 48))));
            assertSw("6700", apdu(pay44(data + hex("12345678".getBytes(StandardCharsets.US_ASCII)))));
            assertSw("6A80", apdu(pay44(payData(0, 0xBB8, zeros(16), "CANTEEN_A"))));
            assertSw("6A80", apdu(pay44(payData(50_000_001, 0xBB8, zeros(16), "CANTEEN_A"))));
            String resp = apdu(pay44(data));
            assertSw("9000", resp);
            assertEquals("260", String.valueOf(resp.length()));
            assertTrue("signs [44] || data with the wallet key", walletSigned(card, data, resp));
            assertSw("6982", apdu(pay44(data)));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("6982", apdu(pay44(data)));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("63C2", apdu("8010000006303030303030"));
            assertSw("6982", apdu(pay44(data)));
            // The chip keeps no balance: the old credit, debit and balance commands are gone
            for (String c : new String[]{"8040000008", "8041000008", "8042000000", "8043000000"}) {
                assertTrue(c, !apdu(c).endsWith("9000"));
            }
        });
        check("duplicate book borrow returns 6985 and returning unborrowed book returns 6A83", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("8031020006090167210010"));
            assertSw("6985", apdu("8031020006090167210011"));
            assertSw("6A83", apdu("8032010006090267210012"));
        });
        check("the removed lab door action is refused and leaves the card unchanged", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("8031020006090167210010"));
            String log = apdu("8033000000");
            assertSw("6A86", apdu("8032020006030167210030"));
            assertEquals(log, apdu("8033000000"));
            // Byte 5 was the lab permission; it stays in the format as a reserved 00.
            assertEquals("004D0003000109019000", apdu("8030000000"));
            assertSw("9000", apdu("8032010006090167210031"));
            assertEquals("004D000300009000", apdu("8030000000"));
        });
        check("card data and the APDU monitor no longer mention lab access", () -> {
            newCard("123456", false);
            assertTrue("card list", !DatabaseManager.getAllCardsJson().contains("labAccess"));
            assertTrue("card detail", !DatabaseManager.getCardByIdJson(SID).contains("labAccess"));
            BridgeServer.clearApduTrace();
            BridgeServer.recordApduTrace("PHONE", bytes("8030000000"), bytes("004D00030000"), 0x9000, 1L);
            BridgeServer.recordApduTrace("PHONE", bytes("8032020006030167210030"), new byte[0], 0x6A86, 1L);
            String json = BridgeServer.getApduTraceJsonSince(0L);
            assertTrue("two entries", json.contains("8030000000") || json.contains("80 30 00 00 00"));
            assertTrue("no lab text: " + json, !json.contains("Lab") && !json.contains("LAB"));
        });
        check("a database made before the lab column was removed still saves and reads cards", () -> {
            boolean hasColumn = false;
            try (Connection c = DatabaseManager.getConnection();
                 ResultSet rs = c.getMetaData().getColumns(null, null, "cards", "lab_access_granted")) {
                hasColumn = rs.next();
            }
            if (!hasColumn) exec("ALTER TABLE cards ADD COLUMN lab_access_granted INTEGER DEFAULT 1");
            newCard("123456", false);
            mount(SID, INFO);
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertTrue("card readable", DatabaseManager.getCardByIdJson(SID).contains(SID));
        });
        check("PC web roster escapes studentId, fullName and className against XSS", () -> {
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            assertTrue("escapes fullName", html.contains("${escHtml(item.fullName)}"));
            assertTrue("escapes studentId", html.contains("${escHtml(item.studentId)}"));
            assertTrue("escapes className", html.contains("${escHtml(item.className)}"));
        });
        check("reissuing an already-mounted virtual card keeps the new RSA key pair", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String oldMod = apdu("8013010000");
            card.loadBlankForIssuance(SID, INFO, "123456", true);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String newMod = apdu("8013000000");
            assertTrue("reissue generated a new key", !oldMod.equals(newMod));
            card.resetCardRuntimeStateForReissue(SID);
            mount(SID, INFO);
            assertEquals(newMod, apdu("8013010000"));
        });
        check("live APDU monitor records, filters by sinceSeq, inspects AES/RSA, and clears logs", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            BridgeServer.clearApduTrace();
            BridgeServer.recordApduTrace("PHONE", bytes("8010000006313233343536"), new byte[0], 0x9000, 3L);
            String allJson = BridgeServer.getApduTraceJsonSince(0L);
            // The sequence goes on from the entries of earlier tests.
            long phoneSeq = Long.parseLong(allJson.replaceAll("(?s).*?\"seq\":(\\d+).*", "$1"));
            assertTrue("has VERIFY_PIN label", allJson.contains("VERIFY_PIN (0x10)"));
            assertTrue("has PHONE source", allJson.contains("\"source\":\"PHONE\""));

            Method mInspect = BridgeServer.class.getDeclaredMethod("inspectCardForMonitor", String.class);
            mInspect.setAccessible(true);
            String aesJson = (String) mInspect.invoke(null, "AES_RAW");
            assertHas(aesJson, "\"ok\":false", "\"action\":\"AES_RAW\"", "\"sw\":\"6982\"", "\"cipherLen\":0");
            String rsaJson = (String) mInspect.invoke(null, "RSA_CAMPUS");
            assertTrue("RSA campus inspect succeeded", rsaJson.contains("\"ok\":true") && rsaJson.contains("\"modulusLen\":128"));
            String walletRsaJson = (String) mInspect.invoke(null, "RSA_WALLET");
            assertTrue("RSA wallet inspect succeeded", walletRsaJson.contains("\"ok\":true") && walletRsaJson.contains("\"modulusLen\":128"));

            String delta = BridgeServer.getApduTraceJsonSince(phoneSeq);
            assertTrue("sinceSeq excludes first PHONE entry", !delta.contains("VERIFY_PIN (0x10)"));
            assertTrue("sinceSeq includes GET_RAW_AES_CIPHERTEXT", delta.contains("GET_RAW_AES_CIPHERTEXT (0x21 P1=01)"));
            BridgeServer.clearApduTrace();
            assertTrue("clear removes entries", BridgeServer.getApduTraceJsonSince(0L).contains("\"total\":0"));
        });
        check("PC web console renders Live APDU Monitor tab and escapes dynamic fields", () -> {
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            assertTrue("has tab-monitor", html.contains("id='tab-monitor'"));
            assertTrue("has AES_RAW button", html.contains("inspectChip('AES_RAW')"));
            assertTrue("has RSA_CAMPUS button", html.contains("inspectChip('RSA_CAMPUS')"));
            assertTrue("has RSA_WALLET button", html.contains("inspectChip('RSA_WALLET')"));
            assertTrue("escapes APDU command", html.contains("escHtml(e.cmdHex)"));
            assertTrue("escapes APDU label", html.contains("escHtml(e.label)"));
            assertTrue("has popup toggle", html.contains("toggleApduPopup"));
            assertTrue("has floating fab", html.contains("apduFloatingFab"));
            assertTrue("escapes cmdMeaning", html.contains("escHtml(cmdMean)"));
            assertTrue("escapes respMeaning", html.contains("escHtml(respMean)"));
        });
        check("APDU monitor decodes plaintext meaning for profile, avatar chunk, wallet payment and PIN errors", () -> {
            BridgeServer.clearApduTrace();
            byte[] profile = "CT070318|Vũ Ngọc Hải|17/09/2004|CT7C|CNTT".getBytes(StandardCharsets.UTF_8);
            BridgeServer.recordApduTrace("PHONE", bytes("8021000000"), profile, 0x9000, 2L);
            BridgeServer.recordApduTrace("PHONE", bytes("8023087001F0"), new byte[188], 0x9000, 1L);
            BridgeServer.recordApduTrace("POS", bytes(pay44(payData(500000, 0, zeros(16), "CANTEEN_A"))), new byte[128], 0x9000, 1L);
            BridgeServer.recordApduTrace("PHONE", bytes("8010000006303030303030"), new byte[0], 0x63C2, 1L);

            String json = BridgeServer.getApduTraceJsonSince(0L);
            assertTrue("has profile plaintext", json.contains("Vũ Ngọc Hải") && json.contains("CT070318"));
            assertTrue("has avatar offset and byte count", json.contains("2160") && json.contains("188 byte"));
            assertTrue("has formatted wallet payment", json.contains("Chip ký duyệt khoản thanh toán 500.000"));
            assertTrue("has PIN tries meaning", json.contains("còn 2 lần"));
            assertTrue("hides PIN digits in cmdMeaning", json.contains("\"cmdMeaning\":\"Xác thực mã PIN (6 ký tự, đã ẩn giá trị)\""));
        });
        check("chip memory dump returns RSA keys without PIN, and AES ciphertext, profile and wallet only with PIN", () -> {
            walletCard(500000);
            mount(SID, INFO);
            Method mDump = BridgeServer.class.getDeclaredMethod("dumpActiveChipJson", String.class, String.class);
            mDump.setAccessible(true);

            String pubDump = (String) mDump.invoke(null, "", "");
            assertTrue("public dump ok", pubDump.contains("\"ok\":true") && pubDump.contains("\"cardPresent\":true"));
            assertTrue("no AES ciphertext without the PIN", pubDump.contains("\"aesCipherLen\":0"));
            assertTrue("has campus & wallet RSA keys", pubDump.contains("\"modulusLen\":128"));
            assertTrue("did not unlock without PIN", pubDump.contains("\"pinVerified\":false"));
            assertTrue("no PIN try consumed", pubDump.contains("\"triesLeft\":3"));

            String fullDump = (String) mDump.invoke(null, "123456", "123456");
            assertTrue("full dump unlocked", fullDump.contains("\"pinVerified\":true"));
            assertTrue("AES ciphertext with the PIN", !fullDump.contains("\"aesCipherLen\":0"));
            assertTrue("has decrypted profile", fullDump.contains("Test Student") && fullDump.contains("\"trainingScore\":77") && fullDump.contains("\"attendanceCount\":3"));
            assertTrue("has wallet balance", fullDump.contains("\"balance\":500000"));
            assertTrue("masks RSA private key in virtual EEPROM", !fullDump.contains("123456") && fullDump.contains("ẩn bảo mật"));

            Method mHtml = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            mHtml.setAccessible(true);
            String html = (String) mHtml.invoke(null);
            assertTrue("has tab-eeprom", html.contains("id='tab-eeprom'") && html.contains("id='tab-btn-eeprom'") && html.contains("/api/chip/dump"));
            assertHas(html, "class='enc-flow'", "Mã hóa AES-128 CBC", "function cipherByFieldHtml(c)");
            for (String gone : new String[]{"memoryMapHtml", "storedProfileHtml", "eepromVirtualHost", "Bản đồ bộ nhớ"}) {
                assertTrue("chip tab still has the old split view " + gone, !html.contains(gone));
            }
        });

        check("chip memory view gets the exact profile bytes the card encrypted, only with the PIN", () -> {
            Method mDump = BridgeServer.class.getDeclaredMethod("dumpActiveChipJson", String.class, String.class);
            mDump.setAccessible(true);
            // Accented letters take several bytes; a 48-byte profile gets one more full block of padding.
            // The raw bytes start with the 16-byte IV.
            String fullBlocks = SID + "|" + "A".repeat(20) + "|01/01/2003|CT7C|CNTT";
            assertEquals("48", String.valueOf(fullBlocks.length()));
            for (String info : new String[]{INFO, SID + "|Vũ Ngọc Hải|01/01/2003|CT7C|CNTT", fullBlocks}) {
                walletCard(500000);
                mount(SID, info);
                byte[] plain = info.getBytes(StandardCharsets.UTF_8);
                String open = (String) mDump.invoke(null, "123456", "123456");
                assertHas(open, "\"profileHex\":\"" + hex(plain) + "\"",
                        "\"aesCipherLen\":" + (16 + (plain.length / 16 + 1) * 16) + ",", "[Khóa bí mật AES-128");
                assertHas((String) mDump.invoke(null, "", ""), "\"profileHex\":\"\"");
            }
        });

        check("saving, mounting and signing on a virtual card add no technical audit rows", () -> {
            newCard("123456", false);
            clearAudit();
            DatabaseManager.upsertCardAtomic(SID, "Renamed", "", "", "", "", false, 77, 3, "", "", "", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("8031010006010167210010"));
            assertSw("9000", apdu("8031020006090367210010"));
            assertSw("9000", apdu("8032010006090367210011"));
            assertEquals("0", count("card_audit_logs"));
        });
        check("audit list hides stored technical rows without losing real events to the limit", () -> {
            newCard("123456", false);
            clearAudit();
            DatabaseManager.recordApduTransaction(SID, "RSA_AUTH_FAILED", 0x0014, "failed login", "");
            for (String code : new String[]{"RSA_AUTH_SUCCESS", "ISSUE_OR_SYNC_CARD", "APDU_ATTENDANCE",
                    "APDU_BORROW_BOOK", "APDU_RETURN_BOOK"}) {
                DatabaseManager.recordApduTransaction(SID, code, 0, "technical", "");
            }
            DatabaseManager.insertAdminAuditLog("admin", "ADMIN", "ACTIVATE_CARD", SID, "technical");
            DatabaseManager.insertAdminAuditLog("admin", "ADMIN", "LOAD_SCR", SID, "technical");
            String logs = DatabaseManager.getAuditLogsJson(SID, 1);
            assertTrue("failed login listed in " + logs, logs.contains("RSA_AUTH_FAILED"));
            assertTrue("no technical rows", !DatabaseManager.getAuditLogsJson(SID, 50).contains("technical"));
            assertTrue("no technical rows without a filter",
                    !DatabaseManager.getAuditLogsJson("", 200).contains("technical"));
        });
        check("one admin action on a card gives one audit row", () -> {
            walletCard(500000);
            clearAudit();
            assertTrue("locked", DatabaseManager.lockCardByPuk(SID, "admin", "ADMIN"));
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertTrue("reissued", DatabaseManager.reissueCard(SID, "", "", "", "", "", "admin", "ADMIN") != null);
            String logs = DatabaseManager.getAuditLogsJson(SID, 50);
            assertEquals("3", String.valueOf(logs.split("\"actionType\"", -1).length - 1));
        });
        check("SQLite explorer lists all tables and browses schema and rows", () -> {
            walletCard(500000);
            String tablesJson = DatabaseManager.getExplorerTablesJson();
            for (String tbl : new String[]{"\"cards\"", "\"wallet_transactions\"", "\"attendance_logs\"", "\"book_loans\"", "\"admin_accounts\""}) {
                assertTrue("missing table " + tbl, tablesJson.contains(tbl));
            }
            String tableData = DatabaseManager.getExplorerTableDataJson("cards", 50, 0, SID);
            assertTrue("has schema", tableData.contains("\"schema\":["));
            assertTrue("has matching student", tableData.contains("\"" + SID + "\""));
            String missing = DatabaseManager.getExplorerTableDataJson("no_such_table", 50, 0, "");
            assertTrue("rejects unknown table", missing.contains("\"error\""));
        });
        check("SQLite explorer read-only SQL allows SELECT and blocks writes", () -> {
            walletCard(500000);
            String okRes = DatabaseManager.executeReadOnlySqlJson("SELECT student_id FROM cards WHERE student_id = '" + SID + "'", 50);
            assertTrue("select succeeds: " + okRes, okRes.contains("\"ok\":true") && okRes.contains(SID));
            for (String blocked : new String[]{
                    "DELETE FROM cards",
                    "UPDATE cards SET wallet_balance = 0",
                    "DROP TABLE cards",
                    "PRAGMA journal_mode = DELETE",
                    "SELECT 1; DROP TABLE cards"
            }) {
                String res = DatabaseManager.executeReadOnlySqlJson(blocked, 50);
                assertTrue("blocked write " + blocked + ": " + res, res.contains("\"ok\":false"));
            }
        });
        check("SQLite snapshot export creates valid SQLite header", () -> {
            byte[] snap = DatabaseManager.createConsistentDbSnapshotBytes();
            assertTrue("snapshot size > 4096", snap.length > 4096);
            String hdr = new String(snap, 0, 16, StandardCharsets.US_ASCII);
            assertEquals("SQLite format 3\0", hdr);
        });
        check("virtual EEPROM persists changed Campus PIN, Wallet PIN, and RSA keys across restart", () -> {
            newCard("123456", false);
            mount(SID, INFO);

            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606383839393030"));
            String campusCipher = apdu("8021010000");
            String campusMod = apdu("8013010000");

            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606323436383130"));
            String walletMod = apdu("8013010000");

            File eepromFile = new File("bridge-server/data/virtual-eeprom/" + SID + ".eeprom.properties");
            assertTrue("eeprom file exists", eepromFile.isFile());
            String eepromText = new String(java.nio.file.Files.readAllBytes(eepromFile.toPath()), StandardCharsets.UTF_8);
            assertTrue("no plaintext campus PIN in eeprom", !eepromText.contains("889900"));
            assertTrue("no plaintext wallet PIN in eeprom", !eepromText.contains("246810"));
            assertEquals("123456", DatabaseManager.getCardDefaultPin(SID));

            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006383839393030"))));
            String decryptedHex = hex(restarted.processApdu(bytes("8021000000")));
            assertSw("9000", decryptedHex);
            assertEquals(INFO, new String(bytes(decryptedHex.substring(0, decryptedHex.length() - 4)), StandardCharsets.UTF_8));
            assertEquals(campusCipher, hex(restarted.processApdu(bytes("8021010000"))));
            assertEquals(campusMod, hex(restarted.processApdu(bytes("8013010000"))));

            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_WALLET))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006323436383130"))));
            assertEquals(walletMod, hex(restarted.processApdu(bytes("8013010000"))));
        });
        check("PUK unblock keeps the student's own PIN in the persisted virtual EEPROM across restart", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606383839393030"));
            assertSw("9000", apdu("8012000008" + hex(cardPuk().getBytes(StandardCharsets.UTF_8))));

            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006383839393030"))));
            String decryptedHex = hex(restarted.processApdu(bytes("8021000000")));
            assertSw("9000", decryptedHex);
            assertEquals(INFO, new String(bytes(decryptedHex.substring(0, decryptedHex.length() - 4)), StandardCharsets.UTF_8));
        });

        check("the web console issues a new card onto the virtual reader with its photo and opening balance", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            clearAudit();
            byte[] photo = new byte[700];
            Arrays.fill(photo, (byte) 5);
            String b64 = java.util.Base64.getEncoder().encodeToString(photo);
            String info = SID + "|Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin";
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 120000, b64), "200|", "\"ok\":true");
            assertEquals("Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin", profileRow());
            assertEquals("123456|85|0|0|ACTIVE", row());
            assertEquals("120000", balance());
            assertEquals(b64, DatabaseManager.getCardAvatarBase64(SID));
            assertEquals(SID, card.activeCardId);
            assertTrue("issued card is not a blank any more", !card.ephemeralIssuance);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSameKey(DatabaseManager.getCardPublicKey(SID).modulusHex, apdu("8013010000"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(info, text(apdu("8021000000")));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals("1", String.valueOf(DatabaseManager.getAuditLogsJson(SID, 50).split("ISSUE_CARD", -1).length - 1));
        });
        check("issuance gives every card its own PUK and the old shared 88888888 no longer unblocks it", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String issued = issue("Nguyễn Văn An", "15/08/2003", 0, "");
            assertHas(issued, "200|");
            String own = DatabaseManager.getCardPuk(SID);
            assertTrue("8-digit PUK " + own, own != null && own.matches("[0-9]{8}"));
            assertTrue("not the shared PUK", !"88888888".equals(own));
            assertTrue("the issue message never shows the PUK", !issued.contains(own));
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("63C4", apdu("80120000083838383838383838"));
            assertSw("9000", apdu("8012000008" + hex(own.getBytes(StandardCharsets.UTF_8))));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("63C4", apdu("80120000083838383838383838"));
            assertSw("9000", apdu("8012000008" + hex(own.getBytes(StandardCharsets.UTF_8))));
        });
        check("a chip without a PUK refuses unblock, and its PUK can be set only once", () -> {
            BridgeServer.VirtualSmartCardEmulator chip = new FakeReader().chip;
            chip.activeCardId = "";
            String puk = hex("13572468".getBytes(StandardCharsets.UTF_8));
            for (String select : new String[]{SELECT_CAMPUS, SELECT_WALLET}) {
                assertSw("9000", hex(chip.processApdu(bytes(select))));
                assertSw("6985", hex(chip.processApdu(bytes("8012000008" + puk))));
                assertSw("6982", hex(chip.processApdu(bytes("8016000008" + puk))));
                assertSw("9000", hex(chip.processApdu(bytes("8010000006313233343536"))));
                assertSw("9000", hex(chip.processApdu(bytes("8016000008" + puk))));
                assertSw("6985", hex(chip.processApdu(bytes("8016000008" + hex("99999999".getBytes(StandardCharsets.UTF_8))))));
                assertSw("63C4", hex(chip.processApdu(bytes("80120000083939393939393939"))));
                assertSw("9000", hex(chip.processApdu(bytes("8012000008" + puk))));
            }
        });
        check("phones may not send PUK, personalisation, profile writes, keygen or payment approvals to a card", () -> {
            for (String c : new String[]{"8012000008", "8016000008", "8020000003", "8022000004", "8013000000", "8044000021"}) {
                assertTrue(c, BridgeServer.isIssuerOnlyApdu(bytes(c)));
            }
            for (String c : new String[]{"8010000006", "8013010000", "8013020000", "8033000000", "8021000000", SELECT_CAMPUS, "0012000000"}) {
                assertTrue(c, !BridgeServer.isIssuerOnlyApdu(bytes(c)));
            }
            assertTrue("short", !BridgeServer.isIssuerOnlyApdu(new byte[]{(byte) 0x80}));
        });
        check("student data needs a card session and shows only the student's own records", () -> {
            newCard("123456", false);
            FakeExchange none = new FakeExchange(null);
            assertEquals("null", String.valueOf(BridgeServer.requireViewer(none, SID)));
            assertEquals("401", String.valueOf(none.code));
            FakeExchange forged = new FakeExchange("Bearer deadbeef");
            assertEquals("null", String.valueOf(BridgeServer.requireViewer(forged, "")));
            assertEquals("401", String.valueOf(forged.code));

            String token = BridgeServer.newStudentSession(SID.toLowerCase(java.util.Locale.ROOT));
            assertEquals(SID, BridgeServer.requireViewer(new FakeExchange("Bearer " + token), SID));
            assertEquals(SID, BridgeServer.requireViewer(new FakeExchange("Bearer " + token), ""));
            FakeExchange other = new FakeExchange("Bearer " + token);
            assertEquals("null", String.valueOf(BridgeServer.requireViewer(other, "VICTIM")));
            assertEquals("403", String.valueOf(other.code));

            assertEquals("CT1|An|||CNTT", BridgeServer.publicReaderStudentInfo("CT1|An|15/08/2003|CT7C|CNTT"));
            assertEquals("", BridgeServer.publicReaderStudentInfo(null));
            assertEquals("CT1", BridgeServer.publicReaderStudentInfo("CT1|An"));

            exec("DELETE FROM book_loans WHERE book_code IN (4097, 4098)");
            DatabaseManager.upsertCardAtomic("VICTIM", "Nạn Nhân", "01/01/2003", "CT7C", "CNTT", "123456",
                    false, 77, 0, "", "", "", true);
            assertTrue("own loan", DatabaseManager.updateBookLoan(4097, SID, "Sách A", "Tác giả", true, 1000L, "AA"));
            assertTrue("other loan", DatabaseManager.updateBookLoan(4098, "VICTIM", "Sách B", "Tác giả", true, 1000L, "BB"));
            String mine = DatabaseManager.getBooksJson(SID);
            assertHas(mine, "\"studentId\":\"" + SID + "\"", "Sách B");
            assertTrue("other borrower hidden", !mine.contains("VICTIM") && !mine.contains("Nạn Nhân"));
            assertHas(DatabaseManager.getBooksJson(null), "VICTIM", "Nạn Nhân");
            exec("DELETE FROM book_loans WHERE book_code IN (4097, 4098)");
        });
        check("an admin password hashed by an older version still logs in and moves to PBKDF2", () -> {
            exec("DELETE FROM admin_accounts WHERE username = 'legacy_adm'");
            String salt = DatabaseManager.generateSalt();
            try (Connection c = DatabaseManager.getConnection(); PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('legacy_adm', ?, ?, 'Cũ', 'ADMIN')")) {
                ps.setString(1, DatabaseManager.legacySha256Hash("Old#Pass1", salt));
                ps.setString(2, salt);
                ps.executeUpdate();
            }
            assertTrue("wrong password", DatabaseManager.authenticateAdmin("legacy_adm", "Old#Pass2") == null);
            assertTrue("legacy login", DatabaseManager.authenticateAdmin("legacy_adm", "Old#Pass1") != null);
            String stored;
            try (Connection c = DatabaseManager.getConnection(); PreparedStatement ps = c.prepareStatement(
                    "SELECT password_hash FROM admin_accounts WHERE username = 'legacy_adm'"); ResultSet rs = ps.executeQuery()) {
                rs.next();
                stored = rs.getString(1);
            }
            assertTrue("moved to PBKDF2: " + stored, stored.startsWith("pbkdf2$"));
            assertTrue("login after move", DatabaseManager.authenticateAdmin("legacy_adm", "Old#Pass1") != null);
            assertTrue("wrong after move", DatabaseManager.authenticateAdmin("legacy_adm", "Old#Pass2") == null);
            exec("DELETE FROM admin_accounts WHERE username = 'legacy_adm'");
        });
        check("the technical tools open only for the developer account, and the card office only for the admin", () -> {
            String admin = pukAdminToken();
            String dev = devToken();
            String[][] tools = {{"GET", "/api/apdu/logs"}, {"POST", "/api/apdu/logs/clear"}, {"POST", "/api/apdu/inspect"},
                    {"POST", "/api/chip/dump"}, {"POST", "/api/load-scr"}, {"GET", "/api/db/tables"},
                    {"GET", "/api/db/table?name=cards"}, {"POST", "/api/db/query"}, {"GET", "/api/db/download"}};
            for (String[] t : tools) {
                String body = "POST".equals(t[0]) ? "{}" : null;
                assertHas(http(t[0], t[1], body, admin), "403|", "FORBIDDEN");
                String asDev = http(t[0], t[1], body, dev);
                assertTrue(t[1] + " opens for the developer: " + asDev.substring(0, Math.min(120, asDev.length())),
                        !asDev.startsWith("401|") && !asDev.startsWith("403|") && !asDev.startsWith("404|"));
                assertHas(http(t[0], t[1], body, null), "401|");
            }
            assertHas(http("GET", "/api/db/tables", null, dev), "200|");
            assertHas(http("GET", "/api/apdu/logs", null, dev), "200|");
            // the developer cannot manage cards
            assertHas(http("GET", "/api/db-summary", null, dev), "403|", "FORBIDDEN");
            assertHas(http("POST", "/api/admin/cards/issue", "{}", dev), "403|", "FORBIDDEN");
            assertHas(http("GET", "/api/db-summary", null, admin), "200|");
            assertHas(http("GET", "/api/auth/me", null, dev), "200|", "\"role\":\"DEV\"");
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            String html = (String) page.invoke(null);
            assertHas(html, "data-label='Công cụ kỹ thuật'", "id='tab-btn-jcide'", "id='tab-btn-sqlite'", "id='tab-jcide'",
                    "id='tab-sqlite'", "id='tab-btn-monitor'", "role==='DEV'");
            assertTrue("no dev mode switch left", !html.contains("DEV_TOOLS"));
            // Edge: the developer password does not unlock admin-only steps that ask for the admin password again
            assertTrue("dev password is not an admin password", !DatabaseManager.verifyAdminPassword("dev", "dev123"));
            // Edge: a restart keeps developer accounts and their passwords
            String salt = DatabaseManager.generateSalt();
            exec("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('dev_tmp', '"
                    + DatabaseManager.hashPassword("Dev#Pass1", salt) + "', '" + salt + "', 'Dev Tmp', 'DEV')");
            try (Connection c = DatabaseManager.getConnection()) {
                Method seed = DatabaseManager.class.getDeclaredMethod("ensureStaffAccountsSeeded", Connection.class);
                seed.setAccessible(true);
                seed.invoke(null, c);
            }
            DatabaseManager.AdminUser kept = DatabaseManager.authenticateAdmin("dev_tmp", "Dev#Pass1");
            assertTrue("dev account kept after restart", kept != null && "DEV".equals(kept.role));
            exec("DELETE FROM admin_accounts WHERE username = 'dev_tmp'");
        });

        check("issuing defaults to a new virtual card and still respects an explicit target", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String mounted = card.activeCardId;
            assertHas(issueTo("NFC", "Nguyễn Văn An", "15/08/2003", 0, ""), "400|", "Nơi ghi thẻ không hợp lệ");
            // Omitted or empty target defaults to a new virtual card
            assertHas(issueTo("", "Nguyễn Văn An", "15/08/2003", 0, ""), "200|", "thẻ ảo mới");
            assertEquals(SID, card.activeCardId);
            assertTrue("issued card is not a blank any more", !card.ephemeralIssuance);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String noTarget = http("POST", "/api/admin/cards/issue", "{\"studentId\":\"" + SID
                    + "\",\"fullName\":\"Nguyễn Văn An\",\"dob\":\"15/08/2003\",\"className\":\"CT7C\",\"department\":\"CNTT\"}",
                    pukAdminToken());
            assertHas(noTarget, "200|", "thẻ ảo mới");
            // PC/SC chosen with no PC/SC reader: no virtual card is made in its place
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            mounted = card.activeCardId;
            assertHas(issueTo("PCSC", "Nguyễn Văn An", "15/08/2003", 0, ""), "409|", "Chưa có thẻ trắng trên đầu đọc PC/SC");
            assertTrue("no DB row", !DatabaseManager.cardExists(SID));
            assertEquals(mounted, card.activeCardId);
            assertTrue("no blank virtual card", !card.ephemeralIssuance);
            // a virtual card chosen while a PC/SC card is in: the chip is left alone
            FakeReader r = insertChip();
            mounted = card.activeCardId;
            String chipKey = r.chip.rsaKeyPair.getPublic().toString();
            assertHas(issueTo("VIRTUAL", "Nguyễn Văn An", "15/08/2003", 0, ""), "409|", "Rút thẻ thật ra");
            assertEquals(chipKey, r.chip.rsaKeyPair.getPublic().toString());
            assertEquals(mounted, card.activeCardId);
            // Edge: lower case still names a target, and a virtual card is made with no PC/SC reader
            pcsc().detach();
            field("virtualCardInserted").set(null, true);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(issueTo("virtual", "Nguyễn Văn An", "15/08/2003", 10000, ""), "200|", "thẻ ảo mới");
            assertEquals(SID, card.activeCardId);
            assertTrue("issued card is not a blank any more", !card.ephemeralIssuance);
            // A newly issued card can pay by QR with the default wallet PIN right away
            assertEquals("200|9000", qrPay(SID, "123456"));
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            assertTrue("target radio removed", !html.contains("name='admIssueTarget'") && !html.contains("Ghi thẻ lên"));
            assertHas(html, "target:'VIRTUAL'");
        });
        check("the web console refuses a bad or duplicate new card before it touches the reader", () -> {
            newCard("123456", false);
            String mounted = card.activeCardId;
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 0, ""), "409|", "đã tồn tại");
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(issue("Nguyễn Văn An", "01/01/2020", 0, ""), "400|", "Ngày sinh");
            assertHas(issue("Nguyễn Văn An", "31/02/2003", 0, ""), "400|", "Ngày sinh");
            assertHas(issue("An 2", "15/08/2003", 0, ""), "400|", "Họ tên");
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 1500, ""), "400|", "bội số");
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 50_001_000, ""), "400|", "50.000.000");
            String bigPhoto = java.util.Base64.getEncoder().encodeToString(new byte[8193]);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 0, bigPhoto), "400|", "8 KB");
            assertEquals("missing", row());
            assertEquals(mounted, card.activeCardId);
        });
        check("the web console issues onto a blank PC/SC chip and gives its account the opening balance", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String mounted = card.activeCardId;
            FakeReader r = new FakeReader();
            r.chip.activeCardId = "";
            insert(r);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 70000, ""), "200|");
            assertEquals("70000", balance());
            assertEquals(SID + "|Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin", r.chip.activeInfoUtf8);
            assertEquals(SID, (String) call("readerStudentId"));
            assertEquals(mounted, card.activeCardId);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 0, ""), "409|");
        });
        check("the web console edits a card profile only with the right admin PUK", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            clearAudit();
            assertHas(update("Trần Thị Bình", "CT7D", 90, "11111111"), "403|", "Còn 4 lần");
            assertEquals("Test Student|01/01/2003|CT7C|CNTT", profileRow());
            assertHas(update("Trần Thị Bình", "CT7D", 90, "1234"), "400|", "8 chữ số");
            assertHas(update("Trần Thị Bình", "CT7D", 101, cardPuk()), "400|", "rèn luyện");
            assertHas(update("Trần Thị Bình", "CT7D", 90, cardPuk()), "200|");
            assertEquals("Trần Thị Bình|01/01/2003|CT7D|CNTT", profileRow());
            assertEquals("123456|90|3|0|ACTIVE", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(SID + "|Trần Thị Bình|01/01/2003|CT7D|CNTT", text(apdu("8021000000")));
            assertEquals("1", String.valueOf(DatabaseManager.getAuditLogsJson(SID, 50).split("UPDATE_CARD", -1).length - 1));
            assertTrue("locked", DatabaseManager.lockCardByPuk(SID, "admin", "ADMIN"));
            assertHas(update("Lê Văn C", "CT7D", 90, cardPuk()), "409|", "khóa");
            assertEquals("Trần Thị Bình|01/01/2003|CT7D|CNTT", profileRow());
        });
        check("the web console locks and unblocks both applets with the admin PUK and the DB follows", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertHas(puk("12345678", "LOCK"), "403|", "Sai mã PUK");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertHas(puk(cardPuk(), "LOCK"), "200|");
            assertEquals("123456|77|3|1|PIN_LOCKED", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertTrue("campus PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertTrue("wallet PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertHas(puk(cardPuk(), "UNBLOCK"), "200|", "PIN hiện tại");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertHas(puk(cardPuk(), "UNPLUG"), "400|");
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertHas(puk(cardPuk(), "UNBLOCK"), "409|", "thu hồi");
            assertHas(puk(cardPuk(), "LOCK"), "409|");
        });
        check("the web console runs PUK actions with the admin password and never shows the card PUK", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
            java.lang.reflect.Method salt = DatabaseManager.class.getDeclaredMethod("generateSalt");
            java.lang.reflect.Method hash = DatabaseManager.class.getDeclaredMethod("hashPassword", String.class, String.class);
            salt.setAccessible(true);
            hash.setAccessible(true);
            String s = (String) salt.invoke(null);
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.PreparedStatement ps = c.prepareStatement(
                         "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('puk_adm', ?, ?, 'Quản trị PUK', 'ADMIN')")) {
                ps.setString(1, (String) hash.invoke(null, "Puk-Admin-1", s));
                ps.setString(2, s);
                ps.executeUpdate();
            }
            String login = http("POST", "/api/auth/admin-login", "{\"username\":\"puk_adm\",\"password\":\"Puk-Admin-1\"}", null);
            assertHas(login, "200|");
            String token = "Bearer " + between(login, "\"token\":\"", "\"");
            String own = cardPuk();
            assertTrue("detail hides the PUK", !http("GET", "/api/cards/detail?studentId=" + SID, null, token).contains(own));
            assertTrue("list hides the PUK", !DatabaseManager.getAllCardsJson().contains("\"puk\""));

            String lock = "{\"studentId\":\"" + SID + "\",\"action\":\"LOCK\",\"adminPassword\":\"";
            assertHas(http("POST", "/api/admin/cards/puk", lock + "sai-mat-khau\"}", token), "403|", "Mật khẩu quản trị");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertHas(http("POST", "/api/admin/cards/puk", lock + "Puk-Admin-1\"}", token), "200|");
            assertEquals("123456|77|3|1|PIN_LOCKED", row());
            // Edge: wrong admin passwords never reach the chip, so they do not use up its PUK tries
            for (int i = 0; i < 6; i++) {
                assertHas(http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                        + "\",\"action\":\"UNBLOCK\",\"adminPassword\":\"sai\"}", token), "403|");
            }
            assertHas(http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                    + "\",\"action\":\"UNBLOCK\",\"adminPassword\":\"Puk-Admin-1\"}", token), "200|", "PIN hiện tại");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertHas(http("POST", "/api/admin/cards/update", "{\"studentId\":\"" + SID + "\",\"fullName\":\"Đỗ Văn Dũng\",\"dob\":\"01/01/2003\","
                    + "\"className\":\"CT7D\",\"department\":\"CNTT\",\"trainingScore\":80,\"adminPassword\":\"Puk-Admin-1\"}", token), "200|");
            assertEquals("Đỗ Văn Dũng|01/01/2003|CT7D|CNTT", profileRow());
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        });
        check("the PC station unblocks a PIN-locked card with the admin password, never with a typed PUK", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = pukAdminToken();
            for (int i = 0; i < 3; i++) reader("READ", "000000", "", "");
            assertHas(reader("STATUS", "", "", ""), "\"triesLeft\":0");
            String unblock = "{\"action\":\"UNBLOCK\",\"puk\":\"" + cardPuk() + "\"";
            // A typed PUK without the admin password is refused before the card is touched
            assertHas(http("POST", "/api/reader/card", unblock + "}", token), "403|", "\"success\":false", "Mật khẩu quản trị");
            // Edge: wrong passwords never reach the chip, so they do not use up its 5 PUK tries
            for (int i = 0; i < 6; i++) {
                assertHas(http("POST", "/api/reader/card", unblock + ",\"adminPassword\":\"sai\"}", token), "403|", "\"success\":false");
            }
            assertHas(reader("STATUS", "", "", ""), "\"triesLeft\":0");
            assertHas(http("POST", "/api/reader/card", "{\"action\":\"UNBLOCK\",\"puk\":\"00000000\",\"adminPassword\":\"Puk-Admin-1\"}", token),
                    "200|", "\"success\":true", "\"triesLeft\":3");
            assertHas(reader("READ", "123456", "", ""), "\"success\":true");
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        });
        check("issuing and reissuing never hand the card PUK to the web console", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String issued = issue("Nguyễn Văn An", "15/08/2003", 0, "");
            assertHas(issued, "200|");
            String own = cardPuk();
            assertTrue("issue message hides the PUK", own.matches("[0-9]{8}") && !issued.contains(own) && !issued.contains("Mã PUK của thẻ"));
            String again = reissue(SID);
            assertHas(again, "200|");
            assertTrue("reissue response has no PUK", !again.contains("\"puk\"") && !again.contains(cardPuk()));
            // Edge: the PC/SC blank-card path of the database tab hides it too
            String blank = writeBlank("NOBODY");
            assertTrue("write-blank error has no PUK", !blank.contains("\"puk\""));
        });
        check("revoking or reissuing a card asks for the admin password, like the PUK actions", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = pukAdminToken();
            String revoke = "{\"studentId\":\"" + SID + "\",\"reason\":\"Mất thẻ\"";
            assertHas(http("POST", "/api/cards/revoke", revoke + "}", token), "403|", "Mật khẩu quản trị");
            assertHas(http("POST", "/api/cards/revoke", revoke + ",\"adminPassword\":\"sai\"}", token), "403|");
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertHas(http("POST", "/api/admin/cards/reissue", "{\"studentId\":\"" + SID + "\"}", token), "403|", "Mật khẩu quản trị");
            assertHas(http("POST", "/api/cards/write-blank", "{\"studentId\":\"" + SID + "\"}", token), "403|", "Mật khẩu quản trị");
            assertHas(http("POST", "/api/cards/revoke", revoke + ",\"adminPassword\":\"Puk-Admin-1\"}", token), "200|", "\"revoked\":true");
            assertEquals("REVOKED", DatabaseManager.getCardStatus(SID));
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        });
        check("old card endpoints that changed the DB without the chip are gone", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = pukAdminToken();
            assertHas(http("POST", "/api/cards/lock-state", "{\"studentId\":\"" + SID + "\",\"locked\":true}", token), "410|");
            assertHas(http("POST", "/api/cards", "{\"studentId\":\"" + SID + "\",\"fullName\":\"X\",\"cardLocked\":true}", token), "410|");
            assertHas(http("POST", "/api/cards/reissue", "{\"studentId\":\"" + SID + "\"}", token), "410|");
            assertHas(http("DELETE", "/api/cards?studentId=" + SID, null, token), "410|");
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertEquals("Test Student", profileRow().split("\\|")[0]);
            for (int i = 0; i < 3; i++) reader("READ", "000000", "", "");
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
            // Edge: the DB-only unblock cannot mark a locked chip as active any more
            assertHas(http("POST", "/api/cards/unblock", "{\"studentId\":\"" + SID + "\"}", token), "410|");
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
            assertHas(http("GET", "/api/cards", null, token), "200|");
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        });
        check("the chip memory tab hides the PUK and PIN records of the virtual card", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 0, ""), "200|");
            mount(SID, SID + "|Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin");
            // The virtual chip stores its PUK record on the first PUK action
            assertHas(puk(cardPuk(), "LOCK"), "200|");
            assertHas(puk(cardPuk(), "UNBLOCK"), "200|");
            java.util.Properties props = new java.util.Properties();
            try (java.io.Reader in = new java.io.InputStreamReader(new java.io.FileInputStream(
                    "bridge-server/data/virtual-eeprom/" + SID + ".eeprom.properties"), StandardCharsets.UTF_8)) {
                props.load(in);
            }
            Method mDump = BridgeServer.class.getDeclaredMethod("dumpActiveChipJson", String.class, String.class);
            mDump.setAccessible(true);
            String dump = (String) mDump.invoke(null, "", "");
            int checked = 0;
            for (String k : props.stringPropertyNames()) {
                if (!k.toLowerCase(java.util.Locale.ROOT).matches(".*(puk|pin).*record.*|.*pinhash.*|.*pinsalt.*")) continue;
                String v = props.getProperty(k);
                if (v.length() < 8) continue;
                checked++;
                assertTrue(k + " is masked", !dump.contains(v));
            }
            assertTrue("the card has a PUK record to hide", props.getProperty("campus.pukRecord", "").length() > 8 && checked > 0);
        });
        check("WC-11: a payment that is not a multiple of 1.000 d is refused before the card is asked", () -> {
            FakeReader reader = insertChip();
            assertEquals("400|INVALID_AMOUNT", posPay(1500, "000000"));
            assertEquals("400|INVALID_AMOUNT", posPay(999, "000000"));
            assertEquals("400|INVALID_AMOUNT", posPay(10_001_000, "000000"));
            assertEquals("400|UNKNOWN_MERCHANT", charge(null, "POS", "QUAY_TAI_VU", 1000, "000000"));
            assertEquals("3", String.valueOf(reader.chip.walletPinTries));
            assertEquals("500000", balance());
            // Edge: the smallest valid step still goes through
            assertEquals("200|499000", posPay(1000, "123456"));
        });
        check("WC-26: two equal payments in the same second get different references", () -> {
            walletCard(500000);
            String[] refs = new String[3];
            for (int i = 0; i < 3; i++) {
                refs[i] = DatabaseManager.debitSignedWalletPayment(SID, 20000, "Căng-tin", "x",
                        String.format("%032X", 0xC0DE00L + i), "AB", null, null).txRef;
            }
            assertTrue("refs differ: " + String.join(" ", refs),
                    !refs[0].equals(refs[1]) && !refs[1].equals(refs[2]) && !refs[0].equals(refs[2]));
            assertEquals("440000", balance());
            // Edge: each ref still follows SID|DEBIT|amount|ts, the formula the app uses
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT tx_ref, timestamp_seconds FROM wallet_transactions "
                         + "WHERE student_id = ? AND tx_type = 'DEBIT' ORDER BY id")) {
                ps.setString(1, SID);
                try (ResultSet rs = ps.executeQuery()) {
                    int n = 0;
                    while (rs.next()) {
                        n++;
                        assertEquals(DatabaseManager.generateBankTxRef(SID, false, rs.getLong(2), 20000), rs.getString(1));
                    }
                    assertEquals("3", String.valueOf(n));
                }
            }
        });
        check("SEC-01: the cards table never holds a readable PUK, and old plain PUKs are sealed", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String puk = cardPuk();
            assertTrue("8-digit PUK", puk.matches("\\d{8}"));
            String stored = storedPuk();
            assertTrue("column does not hold the PUK: " + stored, !stored.contains(puk) && !stored.matches("\\d{8}"));
            assertEquals(puk, DatabaseManager.getCardPuk(SID));
            // Edge: a PUK stored in plain text by an older version is still usable and is sealed on first use
            exec("UPDATE cards SET puk = '12345678' WHERE student_id = '" + SID + "'");
            assertEquals("12345678", DatabaseManager.getCardPuk(SID));
            assertTrue("legacy PUK sealed", !storedPuk().contains("12345678"));
            assertEquals("12345678", DatabaseManager.getCardPuk(SID));
            // A tampered value is never handed to the chip
            exec("UPDATE cards SET puk = 'enc1:AAAA' WHERE student_id = '" + SID + "'");
            assertEquals("", DatabaseManager.getCardPuk(SID));
        });
        check("the web console unlocks only the wallet and keeps the campus PIN", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606363534333231"));
            assertSw("9000", apdu(SELECT_WALLET));
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            assertTrue("wallet locked", !apdu("8010000006313233343536").endsWith("9000"));
            assertHas(puk(cardPuk(), "UNLOCK_WALLET"), "200|", "giữ nguyên");
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006363534333231"));
            assertEquals("123456|77|3|0|ACTIVE", row());
        });
        check("admin unblock keeps the student's own PINs and does not force a PIN change", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606323436383130"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606313335373930"));
            assertTrue("PIN marked changed", DatabaseManager.markPinChanged(SID));
            assertSw("9000", apdu(SELECT_CAMPUS));
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
            assertHas(puk(cardPuk(), "UNBLOCK"), "200|", "PIN hiện tại");
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertTrue("default PIN no longer opens the card", !apdu("8010000006313233343536").endsWith("9000"));
            assertSw("9000", apdu("8010000006323436383130"));
            assertEquals(INFO, text(apdu("8021000000")));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313335373930"));
            // Edge: the PC station unblock keeps the PIN too and does not need to know it
            assertSw("9000", apdu(SELECT_CAMPUS));
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            assertHas(reader("UNBLOCK", "", "", cardPuk()), "\"success\":true", "PIN hiện tại", "\"triesLeft\":3");
            assertHas(reader("READ", "246810", "", ""), "\"success\":true", "\"fullName\":\"Test Student\"");
        });
        check("a forgotten PIN is reset with the card on the reader and the OTP sent to the student's email", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            clearAudit();
            assertTrue("email stored", DatabaseManager.setCardEmail(SID, "sinhvien.test@example.com"));
            java.util.List<String[]> mails = captureMail();
            try {
                assertSw("9000", apdu(SELECT_CAMPUS));
                assertSw("9000", apdu("8010000006313233343536"));
                assertSw("9000", apdu("801100000E0631323334353606323436383130"));
                for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
                assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));

                String start = resetStart(SID, "CARD");
                assertHas(start, "200|", "\"ok\":true", "\"maskedEmail\":\"s***@example.com\"");
                assertEquals("1", String.valueOf(mails.size()));
                assertEquals("sinhvien.test@example.com", mails.get(0)[0]);
                String otp = otpOf(mails.get(0)[2]);
                String resetId = jsonText(start.substring(4), "resetId");
                assertTrue("the start answer never carries the OTP", !start.contains(otp));

                // A weak PIN is refused before the OTP is checked, so it does not use up a try
                assertHas(resetConfirm(resetId, otp, "123456"), "400|", "WEAK_PIN");
                assertHas(resetConfirm(resetId, otp, "12a456"), "400|", "INVALID_PIN");
                String wrong = otp.equals("000000") ? "111111" : "000000";
                assertHas(resetConfirm(resetId, wrong, "975310"), "400|", "OTP_INVALID", "\"triesLeft\":2");
                assertHas(resetConfirm(resetId, otp, "975310"), "200|", "\"ok\":true");

                assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
                assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
                assertSw("9000", apdu(SELECT_CAMPUS));
                assertSw("9000", apdu("8010000006393735333130"));
                assertEquals(INFO, text(apdu("8021000000")));
                assertEquals("2", String.valueOf(mails.size()));
                assertHas(mails.get(1)[2], "đặt lại");
                assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'PIN_RESET_BY_OTP' AND target_student_id = '" + SID + "'"));
                // Edge: a used reset cannot be replayed
                assertHas(resetConfirm(resetId, otp, "864200"), "410|", "RESET_EXPIRED");
            } finally {
                restoreMail();
            }
        });
        check("a forgotten wallet PIN is reset alone and the campus PIN stays", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            DatabaseManager.setCardEmail(SID, "ab@example.com");
            java.util.List<String[]> mails = captureMail();
            try {
                assertSw("9000", apdu(SELECT_WALLET));
                for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
                String start = resetStart(SID, "WALLET");
                assertHas(start, "200|", "\"maskedEmail\":\"a***@example.com\"");
                assertHas(resetConfirm(jsonText(start.substring(4), "resetId"), otpOf(mails.get(0)[2]), "246813"), "200|");
                assertSw("9000", apdu(SELECT_WALLET));
                assertSw("9000", apdu("8010000006323436383133"));
                assertSw("9000", apdu(SELECT_CAMPUS));
                assertSw("9000", apdu("8010000006313233343536"));
                // The email code proved the owner, so the next payment goes through at once (no hold)
                exec("UPDATE cards SET wallet_balance = 100000 WHERE student_id = '" + SID + "'");
                field("virtualCardSlot").set(null, "PHONE");
                String session = "Bearer " + BridgeServer.newStudentSession(SID);
                String paid = http("POST", "/api/wallet/pay",
                        "{\"merchantCode\":\"CANTEEN_A\",\"amount\":10000,\"walletPin\":\"246813\"}", session);
                assertTrue("payment goes through: " + paid, paid.startsWith("200|") && !paid.contains("WALLET_HOLD"));
                assertEquals("90000", balance());
                // Edge: the notice mail no longer announces a payment hold
                assertTrue("no hold in the notice", !mails.get(mails.size() - 1)[2].contains("tạm khóa"));
            } finally {
                restoreMail();
            }
        });
        check("a logged-in student changes the reset email with the card PIN and a code sent to the new address", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            clearAudit();
            DatabaseManager.setCardEmail(SID, "cu@example.com");
            java.util.List<String[]> mails = captureMail();
            try {
                String session = "Bearer " + BridgeServer.newStudentSession(SID);
                assertHas(http("GET", "/api/student/email", null, session), "200|", "\"email\":\"cu@example.com\"");
                // No student session, another student's session, or a staff token cannot start it
                assertHas(emailStart(SID, "123456", "moi@example.com", null), "401|");
                assertHas(emailStart(SID, "123456", "moi@example.com", "Bearer " + BridgeServer.newStudentSession("OTHER01")), "403|");
                assertHas(emailStart(SID, "123456", "moi@example.com", pukAdminToken()), "403|", "STUDENT_ONLY");
                // A wrong PIN costs a try on the card and sends nothing
                assertHas(emailStart(SID, "000000", "moi@example.com", session), "403|", "PIN_WRONG", "\"triesLeft\":2");
                assertEquals("0", String.valueOf(mails.size()));

                String start = emailStart(SID, "123456", "Moi@Example.com", session);
                assertHas(start, "200|", "\"maskedEmail\":\"m***@example.com\"");
                assertEquals("1", String.valueOf(mails.size()));
                assertEquals("moi@example.com", mails.get(0)[0]);
                String otp = otpOf(mails.get(0)[2]);
                String changeId = jsonText(start.substring(4), "changeId");
                assertTrue("the start answer never carries the code", !start.contains(otp));
                assertEquals("cu@example.com", DatabaseManager.getCardEmail(SID));

                String wrong = otp.equals("000000") ? "111111" : "000000";
                assertHas(emailConfirm(changeId, wrong, session), "400|", "OTP_INVALID", "\"triesLeft\":2");
                assertHas(emailConfirm(changeId, otp, "Bearer " + BridgeServer.newStudentSession("OTHER01")), "403|");
                assertHas(emailConfirm(changeId, otp, session), "200|", "\"ok\":true");
                assertEquals("moi@example.com", DatabaseManager.getCardEmail(SID));
                // The old address is told, without the full new one
                assertEquals("2", String.valueOf(mails.size()));
                assertEquals("cu@example.com", mails.get(1)[0]);
                assertHas(mails.get(1)[2], "m***@example.com");
                assertTrue("full new address not in the notice", !mails.get(1)[2].contains("moi@example.com"));
                assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'EMAIL_CHANGED' AND target_student_id = '" + SID + "'"));
                // A used code cannot be replayed, and the next forgotten-PIN code goes to the new address
                assertHas(emailConfirm(changeId, otp, session), "410|", "CHANGE_EXPIRED");
                assertHas(resetStart(SID, "CARD"), "200|", "\"maskedEmail\":\"m***@example.com\"");
                assertEquals("moi@example.com", mails.get(2)[0]);
            } finally {
                restoreMail();
            }
        });
        check("an email change refuses a bad or unchanged address, too many codes and a dead code; a first email needs no notice", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            DatabaseManager.setCardEmail(SID, "");
            java.util.List<String[]> mails = captureMail();
            try {
                String session = "Bearer " + BridgeServer.newStudentSession(SID);
                assertHas(emailStart(SID, "123456", "khong-hop-le", session), "400|", "INVALID_EMAIL");
                assertHas(emailStart(SID, "12345", "a@example.com", session), "400|", "INVALID_PIN");
                // Edge: the first email has no old address to tell
                String first = emailStart(SID, "123456", "dau@example.com", session);
                assertHas(emailConfirm(jsonText(first.substring(4), "changeId"), otpOf(mails.get(0)[2]), session), "200|");
                assertEquals("1", String.valueOf(mails.size()));
                assertHas(emailStart(SID, "123456", "DAU@example.com", session), "400|", "SAME_EMAIL");
                // Three wrong codes kill it; an expired one is refused
                String s2 = emailStart(SID, "123456", "hai@example.com", session);
                String id2 = jsonText(s2.substring(4), "changeId");
                String otp2 = otpOf(mails.get(1)[2]);
                String wrong = otp2.equals("000000") ? "111111" : "000000";
                emailConfirm(id2, wrong, session);
                emailConfirm(id2, wrong, session);
                assertHas(emailConfirm(id2, wrong, session), "429|", "OTP_LOCKED");
                assertHas(emailConfirm(id2, otp2, session), "410|");
                String s3 = emailStart(SID, "123456", "ba@example.com", session);
                String id3 = jsonText(s3.substring(4), "changeId");
                BridgeServer.pendingEmailChanges.get(id3).expiresAtMs = 0L;
                assertHas(emailConfirm(id3, otpOf(mails.get(2)[2]), session), "410|", "CHANGE_EXPIRED");
                // At most 3 codes a day
                assertHas(emailStart(SID, "123456", "bon@example.com", session), "429|", "TOO_MANY_CHANGES");
                assertEquals("dau@example.com", DatabaseManager.getCardEmail(SID));
            } finally {
                restoreMail();
            }
        });
        check("a PIN reset is refused without the right card, an email, a mail server or for an admin-locked card", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            // No email on file
            assertHas(resetStart(SID, "CARD"), "409|", "NO_EMAIL");
            DatabaseManager.setCardEmail(SID, "sv@example.com");
            // The mail server is not configured in the test folder: nothing is sent and no try is counted
            assertHas(resetStart(SID, "CARD"), "503|", "MAIL_NOT_CONFIGURED");
            java.util.List<String[]> mails = captureMail();
            try {
                // Another student's card is on the reader
                DatabaseManager.upsertCardAtomic("VICTIM", "Nạn Nhân", "01/01/2003", "CT7C", "CNTT", "123456",
                        false, 77, 3, "", "", "", true);
                DatabaseManager.setCardEmail("VICTIM", "victim@example.com");
                assertHas(resetStart("VICTIM", "CARD"), "409|", "CARD_MISMATCH");
                assertHas(resetStart(SID, "BOTH"), "400|");
                // The OTP dies after 3 wrong tries
                String start = resetStart(SID, "CARD");
                String resetId = jsonText(start.substring(4), "resetId");
                String otp = otpOf(mails.get(0)[2]);
                String wrong = otp.equals("000000") ? "111111" : "000000";
                resetConfirm(resetId, wrong, "975310");
                resetConfirm(resetId, wrong, "975310");
                assertHas(resetConfirm(resetId, wrong, "975310"), "429|", "OTP_LOCKED");
                assertHas(resetConfirm(resetId, otp, "975310"), "410|");
                // An expired OTP is refused
                String late = resetStart(SID, "CARD");
                String lateId = jsonText(late.substring(4), "resetId");
                BridgeServer.pendingPinResets.get(lateId).expiresAtMs = 0L;
                assertHas(resetConfirm(lateId, otpOf(mails.get(1)[2]), "975310"), "410|", "RESET_EXPIRED");
                // At most 3 codes a day
                assertHas(resetStart(SID, "CARD"), "200|");
                assertHas(resetStart(SID, "CARD"), "429|", "TOO_MANY_RESETS");
                assertSw("9000", apdu(SELECT_CAMPUS));
                assertSw("9000", apdu("8010000006313233343536"));
                // Edge: a card the counter locked is sent back to the counter and no mail goes out
                exec("DELETE FROM admin_audit_logs WHERE target_student_id = '" + SID + "'");
                assertHas(puk(cardPuk(), "LOCK"), "200|");
                int before = mails.size();
                assertHas(resetStart(SID, "CARD"), "403|", "CARD_ADMIN_LOCKED");
                assertEquals(String.valueOf(before), String.valueOf(mails.size()));
            } finally {
                restoreMail();
            }
        });
        check("the web console stores a valid student email and refuses a malformed one", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = pukAdminToken();
            String body = "{\"studentId\":\"" + SID + "\",\"fullName\":\"Test Student\",\"dob\":\"01/01/2003\","
                    + "\"className\":\"CT7C\",\"department\":\"CNTT\",\"trainingScore\":77,\"adminPassword\":\"Puk-Admin-1\",\"email\":\"";
            assertHas(http("POST", "/api/admin/cards/update", body + "khong-hop-le\"}", token), "400|", "Email");
            assertEquals("", DatabaseManager.getCardEmail(SID));
            assertHas(http("POST", "/api/admin/cards/update", body + "SV.Moi@Example.com\"}", token), "200|");
            assertEquals("sv.moi@example.com", DatabaseManager.getCardEmail(SID));
            assertHas(http("GET", "/api/cards/detail?studentId=" + SID, null, token), "\"email\":\"sv.moi@example.com\"");
            exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        });
        check("the web console reissues a virtual card with new keys and refuses an unknown student", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String oldKey = String.valueOf(DatabaseManager.getCardPublicKey(SID) == null ? ""
                    : DatabaseManager.getCardPublicKey(SID).modulusHex);
            assertHas(reissue(SID), "200|", "\"written\":true", "cardSerial");
            String newKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
            assertTrue("new key", !newKey.equalsIgnoreCase(oldKey));
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSameKey(newKey, apdu("8013010000"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(INFO, text(apdu("8021000000")));
            assertHas(reissue("NOBODY"), "404|");
        });

        check("the APDU Monitor shows no PIN or PUK, only their length", () -> {
            BridgeServer.clearApduTrace();
            BridgeServer.recordApduTrace("PHONE", bytes("8010000006313233343536"), new byte[0], 0x9000, 1L);
            BridgeServer.recordApduTrace("PC_INSPECT", bytes("801100000E0631323334353606363534333231"), new byte[0], 0x9000, 1L);
            BridgeServer.recordApduTrace("PC_INSPECT", bytes("80120000083837363534333231"), new byte[0], 0x9000, 1L);
            BridgeServer.recordApduTrace("PC_INSPECT", bytes("80160000083837363534333231"), new byte[0], 0x9000, 1L);
            BridgeServer.recordApduTrace("PC_INSPECT", bytes("8016020003010001"), new byte[0], 0x9000, 1L);
            String json = BridgeServer.getApduTraceJsonSince(0L);
            for (String secret : new String[]{"31 32 33 34 35 36", "36 35 34 33 32 31", "38 37 36 35", "313233", "383736", "87654321"}) {
                assertTrue("leaks " + secret + ": " + json, !json.contains(secret));
            }
            assertHas(json, "80 10 00 00 06 ** ** ** ** ** **", "80 16 00 00 08 ** ** ** ** ** ** ** **");
            // Edge: the issuer key exponent of INS 16 P1=02 is public and stays readable
            assertHas(json, "80 16 02 00 03 01 00 01");
            Method line = BridgeServer.class.getDeclaredMethod("formatApduTraceLine", String.class, byte[].class, byte[].class);
            line.setAccessible(true);
            String kiosk = (String) line.invoke(null, "VERIFY PIN", bytes("8010000006313233343536"), bytes("9000"));
            assertTrue("kiosk trace leaks the PIN: " + kiosk, !kiosk.contains("313233343536"));
            assertHas(kiosk, "8010000006************");
        });
        check("a borrow receipt cannot record the book as returned", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            long ts = System.currentTimeMillis() / 1000L;
            String payloadHex = "0A01" + String.format("%08X", ts);
            String borrow = apdu("8031020006" + payloadHex);
            assertSw("9000", borrow);
            String sig = borrow.substring(0, borrow.length() - 4);
            byte[] payload = bytes(payloadHex);
            assertTrue("borrow receipt accepted as a borrow", receiptVerifies(SID, 0x31, 0x02, payload, sig));
            assertTrue("borrow receipt refused as a return", !receiptVerifies(SID, 0x32, 0x01, payload, sig));
            String body = "{\"studentId\":\"" + SID + "\",\"bookCode\":2561,\"bookTitle\":\"T\",\"author\":\"A\","
                    + "\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\"" + sig + "\",\"borrowed\":";
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            exec("DELETE FROM book_loans WHERE book_code = 2561");
            assertHas(http("POST", "/api/books", body + "false}", own), "403|", "INVALID_RSA_SIGNATURE");
            // Edge: the same receipt still records the borrow it was made for
            assertHas(http("POST", "/api/books", body + "true}", own), "200|");
        });
        check("a chip on the reader cannot vouch for itself with the key it reports", () -> {
            newCard("123456", false);
            FakeReader reader = new FakeReader();
            insert(reader);
            assertTrue("self-reported key accepted", !verify(SID, sign(reader.chip.rsaKeyPair)));
            // Edge: once its key is the one registered for the student, the same chip logs in
            String modulus = ((RSAPublicKey) reader.chip.rsaKeyPair.getPublic()).getModulus().toString(16).toUpperCase();
            assertTrue("key stored", DatabaseManager.updateCardPublicKey(SID, modulus, "010001"));
            assertTrue("registered key accepted", verify(SID, sign(reader.chip.rsaKeyPair)));
        });
        check("a PIN-locked card still proves itself but cannot log in; a counter-locked card does not sign", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            String challenge = "80140000" + "10" + "00112233445566778899AABBCCDDEEFF";
            assertSw("9000", apdu(challenge));
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            // The forgotten-PIN flow needs the PIN-locked card to sign; login is refused by the card status
            assertSw("9000", apdu(challenge));
            assertTrue("card is PIN_LOCKED", row().endsWith("|PIN_LOCKED"));
            assertHas(http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null), "403|", "CARD_PIN_LOCKED");
            assertSw("6983", apdu("8010000006313233343536"));
            // Edge: a card the counter locked refuses to sign at all
            assertHas(puk(cardPuk(), "LOCK"), "200|");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("6983", apdu(challenge));
        });
        check("changing or unblocking the virtual card PIN keeps the profile ciphertext", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String c0 = apdu("8021010000");
            assertSw("9000", c0);
            assertSw("9000", apdu("801100000E0631323334353606363534333231"));
            assertEquals(c0, apdu("8021010000"));
            assertEquals(INFO, text(apdu("8021000000")));
            // Edge: lock the new PIN, unblock with the PUK, and the student's PIN 654321 opens the same ciphertext
            assertSw("9000", apdu(SELECT_CAMPUS));
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            assertSw("9000", apdu("8012000008" + hex(cardPuk().getBytes(StandardCharsets.UTF_8))));
            assertSw("63C2", apdu("8010000006313233343536"));
            assertSw("9000", apdu("8010000006363534333231"));
            assertEquals(c0, apdu("8021010000"));
            assertEquals(INFO, text(apdu("8021000000")));
        });
        check("a phone sends card commands only with the session of the card's student", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", null), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", null), "401|");
            String victim = BridgeServer.newStudentSession("VICTIM");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", "Bearer " + victim), "403|");
            String own = BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", "Bearer " + own), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"80140000100011223344556677889900AABBCCDDEEFF\"}", null), "200|");
            // Edge: only an exact 16-byte challenge is open; a longer one would be a signature of chosen data
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8014000011001122334455667788990011AABBCCDDEEFF\"}", null), "401|");
            assertTrue("0x13 P1=00 generates a key", !BridgeServer.isPreLoginApdu(bytes("8013000000")));
            assertTrue("0x13 P1=01 reads the key", BridgeServer.isPreLoginApdu(bytes("8013010000")));
        });
        check("attendance sessions and precheck need the student's own card session", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String path = "/api/attendance/active-sessions?studentId=" + SID;
            assertHas(http("GET", path, null, null), "401|");
            assertHas(http("GET", path, null, "Bearer " + BridgeServer.newStudentSession("VICTIM")), "403|");
            assertHas(http("GET", path, null, "Bearer " + BridgeServer.newStudentSession(SID)), "200|");
            String pre = "{\"studentId\":\"" + SID + "\",\"sessionId\":0,\"method\":\"OTP\",\"otpCode\":\"000000\"}";
            assertHas(http("POST", "/api/attendance/precheck", pre, null), "401|");
            assertHas(http("POST", "/api/attendance/precheck", pre, "Bearer " + BridgeServer.newStudentSession("VICTIM")), "403|");
            String ownPre = http("POST", "/api/attendance/precheck", pre, "Bearer " + BridgeServer.newStudentSession(SID));
            assertTrue("own precheck refused: " + ownPre, !ownPre.startsWith("401|") && !ownPre.contains("\"FORBIDDEN\""));
            // Edge: without a studentId the session's own student is used
            String noId = http("GET", "/api/attendance/active-sessions", null, "Bearer " + BridgeServer.newStudentSession(SID));
            assertHas(noId, "200|");
        });
        check("admin login waits 5 minutes after 5 wrong passwords in a row", () -> {
            long now = 1_000_000L;
            String key = "throttle-test|10.0.0.1";
            for (int i = 0; i < BridgeServer.ADMIN_LOGIN_MAX_FAILURES - 1; i++) BridgeServer.recordAdminLoginFailure(key, now);
            assertEquals("0", String.valueOf(BridgeServer.adminLoginRetryAfterMs(key, now)));
            BridgeServer.recordAdminLoginFailure(key, now);
            assertEquals(String.valueOf(BridgeServer.ADMIN_LOGIN_LOCK_MS), String.valueOf(BridgeServer.adminLoginRetryAfterMs(key, now)));
            assertEquals("0", String.valueOf(BridgeServer.adminLoginRetryAfterMs(key, now + BridgeServer.ADMIN_LOGIN_LOCK_MS)));
            BridgeServer.recordAdminLoginFailure(key, now + BridgeServer.ADMIN_LOGIN_LOCK_MS);
            assertEquals("0", String.valueOf(BridgeServer.adminLoginRetryAfterMs(key, now + BridgeServer.ADMIN_LOGIN_LOCK_MS)));

            String wrong = "{\"username\":\"ghost\",\"password\":\"bad-pass\"}";
            for (int i = 0; i < BridgeServer.ADMIN_LOGIN_MAX_FAILURES; i++) assertHas(http("POST", "/api/auth/admin-login", wrong, null), "401|");
            assertHas(http("POST", "/api/auth/admin-login", wrong, null), "429|", "TOO_MANY_ATTEMPTS");
            // Edge: the locked name does not lock another account
            assertHas(http("POST", "/api/auth/admin-login", "{\"username\":\"admin\",\"password\":\"bad-pass\"}", null), "401|");
        });
        check("the default admin password opens the console without a forced change, and can still be changed", () -> {
            assertTrue("login page shows the default password", !http("GET", "/", null, null).contains("admin123"));
            String login = http("POST", "/api/auth/admin-login", "{\"username\":\"admin\",\"password\":\"admin123\"}", null);
            assertHas(login, "200|", "\"mustChangePassword\":false");
            String token = "Bearer " + between(login, "\"token\":\"", "\"");
            assertHas(http("GET", "/api/db-summary", null, token), "200|");
            assertHas(http("GET", "/api/auth/me", null, token), "200|", "\"mustChangePassword\":false");
            assertHas(http("POST", "/api/admin/change-password", "{\"oldPassword\":\"admin123\",\"newPassword\":\"admin123\"}", token), "400|");
            assertHas(http("POST", "/api/admin/change-password", "{\"oldPassword\":\"admin123\",\"newPassword\":\"Kh0a-Moi-2026\"}", token), "200|");
            assertHas(http("GET", "/api/db-summary", null, token), "200|");
            // Edge: a login with the new password is not asked to change it again
            String again = http("POST", "/api/auth/admin-login", "{\"username\":\"admin\",\"password\":\"Kh0a-Moi-2026\"}", null);
            assertHas(again, "200|", "\"mustChangePassword\":false");
            assertHas(http("POST", "/api/auth/admin-login", "{\"username\":\"admin\",\"password\":\"admin123\"}", null), "401|");
        });

        check("an old return receipt cannot clear a later loan of the same book", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("DELETE FROM book_loans WHERE book_code = 2562");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            long now = System.currentTimeMillis() / 1000L;
            String borrow1 = bookReceipt(0x31, 0x02, 0x0A02, now - 20);
            String return1 = bookReceipt(0x32, 0x01, 0x0A02, now - 10);
            String borrow2 = bookReceipt(0x31, 0x02, 0x0A02, now);
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now - 20, borrow1, true), own), "200|");
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now - 10, return1, false), own), "200|");
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now, borrow2, true), own), "200|");
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now - 10, return1, false), own), "409|", "REPLAYED_RECEIPT");
            assertHas(http("GET", "/api/books", null, own), "\"bookCode\":2562", "\"borrowed\":true");
            // Edge: a receipt older than 5 minutes is refused, and nobody without the student's session may post one
            String old = bookReceipt(0x32, 0x01, 0x0A02, now - 1000);
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now - 1000, old, false), own), "409|", "STALE_RECEIPT");
            assertHas(http("POST", "/api/books", bookBody(0x0A02, now - 10, return1, false), null), "401|");
            assertEquals("null", String.valueOf(BridgeServer.bookReceiptRejection(now, now, now - 1)));
            assertEquals("REPLAYED_RECEIPT", BridgeServer.bookReceiptRejection(now, now, now));
            assertEquals("STALE_RECEIPT", BridgeServer.bookReceiptRejection(now - 301, now, 0));
        });
        check("a student asks for several books on the phone and the counter lends them after a card tap", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("DELETE FROM library_request_items");
            exec("DELETE FROM library_requests");
            exec("UPDATE book_loans SET borrowed = 0, student_id = NULL WHERE student_id = '" + SID + "'");
            exec("DELETE FROM book_loans WHERE book_code IN (2817, 6913, 2818, 2819, 6914)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2817, 'Sach thu A', 'Tac gia A', 0)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (6913, 'Sach thu A', 'Tac gia A', 0)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2818, 'Sach thu B', 'Tac gia B', 0)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2819, 'Sach thu C', 'Tac gia C', 0)");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String admin = pukAdminToken();
            // Copies of one title are counted together, and the seeded titles have more than one copy
            String catalog = http("GET", "/api/library/catalog", null, own);
            assertHas(catalog, "200|", "\"titleCode\":2817,\"bookTitle\":\"Sach thu A\",\"author\":\"Tac gia A\",\"total\":2,\"available\":2",
                    "\"bookTitle\":\"Java Card Technology for Smart Cards\",\"author\":\"Zhiqun Chen\",\"total\":3");
            assertHas(http("GET", "/api/library/catalog", null, null), "401|");
            // The phone asks without a card; one free copy of each title is held for the student
            String made = http("POST", "/api/library/requests", "{\"bookCodes\":[2817,2818]}", own);
            assertHas(made, "200|", "\"status\":\"PENDING\"");
            long requestId = Long.parseLong(made.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("GET", "/api/library/catalog", null, own), "\"titleCode\":2817,\"bookTitle\":\"Sach thu A\",\"author\":\"Tac gia A\",\"total\":2,\"available\":1,\"mineBorrowed\":0,\"mineHeld\":1",
                    "\"titleCode\":2818,\"bookTitle\":\"Sach thu B\",\"author\":\"Tac gia B\",\"total\":1,\"available\":0");
            assertHas(http("POST", "/api/library/requests", "{\"bookCodes\":[6913]}", own), "409|", "REQUEST_PENDING");
            assertHas(http("POST", "/api/library/requests", "{\"bookCodes\":[6913]}", admin), "403|");
            assertHas(http("GET", "/api/library/requests", null, admin), "200|", "\"requestId\":" + requestId, "\"studentId\":\"" + SID + "\"", "Sach thu B");
            // A held copy is not lent to anyone at the counter outside the request
            assertHas(http("POST", "/api/library/kiosk-transact", "{\"action\":\"BORROW\",\"bookCode\":2818,\"pin\":\"123456\"}", admin),
                    "\"success\":false", "yêu cầu mượn");
            // The counter approves with the student's card alone, no PIN; no card or a locked card changes nothing
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + requestId + "}", own), "401|");
            field("virtualCardInserted").set(null, false);
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + requestId + "}", admin),
                    "200|", "\"success\":false", "Chưa có thẻ");
            field("virtualCardInserted").set(null, true);
            card.pinTriesRemaining = 0;
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + requestId + "}", admin),
                    "200|", "\"success\":false", "\"swHex\":\"6983\"");
            card.pinTriesRemaining = 3;
            assertHas(http("GET", "/api/library/requests", null, own), "\"status\":\"PENDING\"");
            card.pinValidated = false;
            String approved = http("POST", "/api/library/requests/approve", "{\"requestId\":" + requestId + "}", admin);
            assertHas(approved, "200|", "\"success\":true", "\"borrowed\":[2817,2818]", "\"chipBorrowedCount\":2");
            assertHas(http("GET", "/api/books", null, own), "\"bookCode\":2817,\"studentId\":\"" + SID + "\"", "\"bookCode\":2818,\"studentId\":\"" + SID + "\"");
            assertHas(http("GET", "/api/library/requests", null, own), "\"requestId\":" + requestId + ",", "\"status\":\"APPROVED\"");
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + requestId + "}", admin), "409|", "REQUEST_NOT_PENDING");
            // Nothing out of stock, nothing borrowed twice, and never past five books with the ones held
            assertHas(http("POST", "/api/library/requests", "{\"bookCodes\":[2818]}", own), "409|", "ALREADY_BORROWED");
            assertHas(http("POST", "/api/library/requests", "{\"bookCodes\":[6913,258,517,777,1042]}", own), "409|", "LIMIT_REACHED");
            assertHas(http("POST", "/api/library/requests", "{\"bookCodes\":[]}", own), "400|", "EMPTY_REQUEST");
            // Cancelled, rejected and expired requests let the copy go
            String second = http("POST", "/api/library/requests", "{\"bookCodes\":[2819]}", own);
            long secondId = Long.parseLong(second.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests/cancel", "{\"requestId\":" + secondId + "}", own), "200|", "\"status\":\"CANCELLED\"");
            assertHas(http("GET", "/api/library/catalog", null, own), "\"titleCode\":2819,\"bookTitle\":\"Sach thu C\",\"author\":\"Tac gia C\",\"total\":1,\"available\":1");
            String third = http("POST", "/api/library/requests", "{\"bookCodes\":[2819]}", own);
            long thirdId = Long.parseLong(third.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests/reject", "{\"requestId\":" + thirdId + ",\"reason\":\"Sach dang sua\"}", admin), "200|", "\"status\":\"REJECTED\"");
            assertHas(http("GET", "/api/library/requests", null, own), "\"status\":\"REJECTED\"", "Sach dang sua");
            String fourth = http("POST", "/api/library/requests", "{\"bookCodes\":[2819]}", own);
            assertHas(fourth, "200|");
            exec("UPDATE library_requests SET expires_at = 1 WHERE status = 'PENDING'");
            assertHas(http("GET", "/api/library/catalog", null, own), "\"titleCode\":2817,\"bookTitle\":\"Sach thu A\",\"author\":\"Tac gia A\",\"total\":2,\"available\":1,\"mineBorrowed\":1,\"mineHeld\":0", "\"titleCode\":2819,\"bookTitle\":\"Sach thu C\",\"author\":\"Tac gia C\",\"total\":1,\"available\":1");
            assertHas(http("GET", "/api/library/requests", null, own), "\"status\":\"EXPIRED\"");
            // Edge: staff add a copy of a title, the copy gets its own code, and students cannot add copies
            assertHas(http("POST", "/api/library/copies", "{\"bookCode\":2818}", own), "401|");
            assertHas(http("POST", "/api/library/copies", "{\"bookCode\":2818}", admin), "200|", "\"bookCode\":6914");
            assertHas(http("GET", "/api/library/catalog", null, own), "\"titleCode\":2818,\"bookTitle\":\"Sach thu B\",\"author\":\"Tac gia B\",\"total\":2,\"available\":1");
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            assertHas((String) page.invoke(null), "Yêu cầu mượn", "id='kioskRequestsBody'", "/api/library/requests/approve", "/api/library/requests/reject");
        });
        check("a student asks on the phone to return books and the counter takes them back after a card tap without PIN", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("DELETE FROM library_request_items");
            exec("DELETE FROM library_requests");
            exec("UPDATE book_loans SET borrowed = 0, student_id = NULL WHERE student_id = '" + SID + "'");
            exec("DELETE FROM book_loans WHERE book_code IN (2817, 2818, 2819)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2817, 'Sach thu A', 'Tac gia A', 0)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2818, 'Sach thu B', 'Tac gia B', 0)");
            exec("INSERT INTO book_loans (book_code, book_title, author, borrowed) VALUES (2819, 'Sach thu C', 'Tac gia C', 0)");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String admin = pukAdminToken();
            String lend = http("POST", "/api/library/requests", "{\"bookCodes\":[2817,2818]}", own);
            long lendId = Long.parseLong(lend.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + lendId + "}", admin), "\"success\":true");
            // Only books the student has on loan can be given back, and one return request waits at a time
            assertHas(http("POST", "/api/library/requests", "{\"kind\":\"RETURN\",\"bookCodes\":[2819]}", own), "409|", "NOT_BORROWED");
            assertHas(http("POST", "/api/library/requests", "{\"kind\":\"RETURN\",\"bookCodes\":[]}", own), "400|", "EMPTY_REQUEST");
            String first = http("POST", "/api/library/requests", "{\"kind\":\"RETURN\",\"bookCodes\":[2817]}", own);
            assertHas(first, "200|", "\"status\":\"PENDING\"");
            long firstId = Long.parseLong(first.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests", "{\"kind\":\"RETURN\",\"bookCodes\":[2818]}", own), "409|", "RETURN_PENDING");
            assertHas(http("GET", "/api/library/requests", null, own), "\"requestId\":" + firstId + ",", "\"kind\":\"RETURN\"");
            // A return waiting does not stop a new borrow request
            String borrow = http("POST", "/api/library/requests", "{\"bookCodes\":[2819]}", own);
            assertHas(borrow, "200|");
            long borrowId = Long.parseLong(borrow.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests/cancel", "{\"requestId\":" + borrowId + "}", own), "200|");
            assertHas(http("POST", "/api/library/requests/cancel", "{\"requestId\":" + firstId + "}", own), "200|", "\"status\":\"CANCELLED\"");
            assertHas(http("GET", "/api/books", null, own), "\"bookCode\":2817,\"studentId\":\"" + SID + "\"");
            // The counter approves the return with the student's card alone, no PIN; no card or a locked card changes nothing
            String second = http("POST", "/api/library/requests", "{\"kind\":\"RETURN\",\"bookCodes\":[2817,2818]}", own);
            long secondId = Long.parseLong(second.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1"));
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + secondId + "}", own), "401|");
            field("virtualCardInserted").set(null, false);
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + secondId + "}", admin),
                    "200|", "\"success\":false", "Chưa có thẻ");
            field("virtualCardInserted").set(null, true);
            card.pinTriesRemaining = 0;
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + secondId + "}", admin),
                    "200|", "\"success\":false", "\"swHex\":\"6983\"");
            card.pinTriesRemaining = 3;
            assertHas(http("GET", "/api/library/requests", null, own), "\"requestId\":" + secondId + ",", "\"status\":\"PENDING\"");
            card.pinValidated = false;
            String done = http("POST", "/api/library/requests/approve", "{\"requestId\":" + secondId + "}", admin);
            assertHas(done, "200|", "\"success\":true", "\"returned\":[2817,2818]", "\"chipBorrowedCount\":0");
            assertHas(http("GET", "/api/books", null, own), "\"bookCode\":2817,\"studentId\":\"\"", "\"bookCode\":2818,\"studentId\":\"\"");
            assertHas(http("GET", "/api/library/requests", null, own), "\"requestId\":" + secondId + ",", "\"status\":\"APPROVED\"");
            assertHas(http("POST", "/api/library/requests/approve", "{\"requestId\":" + secondId + "}", admin), "409|", "REQUEST_NOT_PENDING");
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            String pageHtml = (String) page.invoke(null);
            assertHas(pageHtml, "Nhận sách trả");
            assertTrue("kiosk has no PIN input or return-desk", !pageHtml.contains("kioskPinInput") && !pageHtml.contains("/api/library/return-desk"));
            Method sim = BridgeServer.class.getDeclaredMethod("buildSimulatorHtml");
            sim.setAccessible(true);
            String simHtml = (String) sim.invoke(null);
            assertTrue("simulator has no counter-pin", !simHtml.contains("/api/simulator/counter-pin") && !simHtml.contains("state.counterReturn"));
        });
        check("the admin finds the POS card payment and the payment QR under Services, and no counter top-up", () -> {
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            String html = (String) page.invoke(null);
            int services = html.indexOf("<div class='nav-group' data-label='Dịch vụ'>");
            int walletBtn = html.indexOf("id='tab-btn-wallet'");
            int nextGroup = html.indexOf("<div class='nav-group'", services + 1);
            assertTrue("the Services menu lists Ví & thanh toán", services >= 0 && walletBtn > services && walletBtn < nextGroup);
            assertHas(html, "<section id='tab-wallet' class='tab-panel'>", "switchTab('wallet')",
                    "onclick='admDoMerchantQr(this)'", "Object.assign({action:'START'},body)", "'/api/wallet/pos-charge'",
                    "id='admPayCode'", "onclick='admDoMerchantQr(this)'",
                    "if(role==='ADMIN') return ['cards','manage','issue','audit','chip','kiosk','wallet','attendance','database','home'];");
            assertTrue("the payment QR form is built once, in the Services tab", html.split("id='admPayCode'", -1).length == 2);
            // One order form: the order gets a QR and goes on the POS at once, the student picks how to pay.
            // There is no second amount form for the card, and the counter page never asks the wallet PIN.
            assertTrue("one payment form", !html.contains("id='walPosAmount'") && !html.contains("id='walPosPanel'"));
            assertHas(html, "Tạo đơn thanh toán", "walPosStart({requestId:r.requestId");
            assertTrue("the counter page asks no wallet PIN", !html.contains("id='walPosPin'") && !html.contains("walPinModal"));
            assertHas(html, "Thanh toán bằng thẻ tại máy POS và tạo QR thanh toán");
            for (String gone : new String[]{"walDoTopup", "admShowTopup", "/api/cards/topup", "Nạp tiền tại quầy và"}) {
                assertTrue("no counter top-up: " + gone, !html.contains(gone));
            }
            // The virtual card wallet has a POS zone the card can be dragged onto
            Method sim = BridgeServer.class.getDeclaredMethod("buildSimulatorHtml");
            sim.setAccessible(true);
            // The wallet PIN is typed on the POS: a keypad on the virtual card page that pays the charge set there
            assertHas((String) sim.invoke(null), "id='zone-POS'", "POS:{name:'máy POS'", "id='pinm'", "pinKey('del')",
                    "'/api/simulator/pos-pay'", "state.posOrder");
        });

        check("the card signs book loans and returns without its PIN, while attendance and status still need it", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            card.pinValidated = false;
            assertSw("9000", apdu(SELECT_CAMPUS));
            String loan = apdu("80310200060B0300000001" + "00");
            assertSw("9000", loan);
            assertTrue("the loan is signed", loan.length() > 4 + 2 * 64);
            String ret = apdu("80320100060B0300000002" + "00");
            assertSw("9000", ret);
            assertTrue("the return is signed", ret.length() > 4 + 2 * 64);
            assertSw("6982", apdu("80310100060B0300000003" + "00"));
            assertSw("6982", apdu("8030000000"));
            // Edge: a card locked by wrong PINs or by the counter neither lends nor returns
            card.pinTriesRemaining = 0;
            assertSw("6983", apdu("80310200060B0400000004" + "00"));
            assertSw("6983", apdu("80320100060B0400000004" + "00"));
            card.pinTriesRemaining = 3;
            card.adminLocked = true;
            assertSw("6983", apdu("80310200060B0400000005" + "00"));
            assertSw("6983", apdu("80320100060B0400000005" + "00"));
            card.adminLocked = false;
            // The counter page never asks for a PIN
            Method page = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            page.setAccessible(true);
            assertTrue("kiosk has no PIN input", !((String) page.invoke(null)).contains("kioskPinInput"));
        });
        check("a student session cannot write to a blank card on the reader", () -> {
            newCard("123456", false);
            FakeReader blank = new FakeReader();
            insert(blank);
            String student = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", student), "403|", "CARD_NOT_ISSUED");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8021000000\"}", student), "403|", "CARD_NOT_ISSUED");
            // Edge: the pre-login commands still reach the card
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", null), "200|");
        });
        check("the APDU reply to the phone does not echo the PIN", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", own);
            String reply = http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", own);
            assertHas(reply, "200|", "\"command\":\"8010000006************\"", "9000");
            assertTrue("reply echoes the PIN: " + reply, !reply.contains("313233343536"));
            // Edge: a command without a secret is echoed as sent
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8013010000\"}", own), "\"command\":\"8013010000\"");
        });
        check("load-scr reads only scripts inside the scripts folder", () -> {
            File work = java.nio.file.Files.createTempDirectory("scr-test").toFile();
            File dir = new File(work, "scripts-test");
            new File(dir, "sub").mkdirs();
            assertTrue("../ escapes", BridgeServer.scriptFileIn(dir, "../secret.txt") == null);
            assertTrue("deep ../ escapes", BridgeServer.scriptFileIn(dir, "sub/../../x.scr") == null);
            assertTrue("absolute path escapes", BridgeServer.scriptFileIn(dir, new File(work, "x.scr").getAbsolutePath()) == null);
            // Edge: a script in a subfolder is allowed
            assertTrue("subfolder script", BridgeServer.scriptFileIn(dir, "sub/a.scr") != null);
            assertTrue("plain script", BridgeServer.scriptFileIn(dir, "a.scr") != null);
        });
        check("logging out ends the student session on the bridge at once", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = BridgeServer.newStudentSession(SID);
            String other = BridgeServer.newStudentSession(SID);
            String path = "/api/attendance/active-sessions?studentId=" + SID;
            assertHas(http("GET", path, null, "Bearer " + token), "200|");
            assertHas(http("POST", "/api/auth/student-logout", "{}", "Bearer " + token), "200|");
            assertHas(http("GET", path, null, "Bearer " + token), "401|");
            // Edge: a logout without a token changes nothing, and another session of the student stays valid
            assertHas(http("POST", "/api/auth/student-logout", "{}", null), "200|");
            assertHas(http("GET", path, null, "Bearer " + other), "200|");
        });
        check("each profile write on the virtual card gets a new IV", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String a = apdu("8021010000");
            String info = hex(INFO.getBytes(StandardCharsets.UTF_8));
            assertSw("9000", apdu("80200000" + String.format("%02X", INFO.length()) + info));
            String b = apdu("8021010000");
            assertTrue("same raw bytes after a new write: " + a, !a.equals(b) && !a.substring(0, 32).equals(b.substring(0, 32)));
            assertEquals(info + "9000", apdu("8021000000"));
            // Edge: mounting the same card again keeps the stored IV and ciphertext
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(b, apdu("8021010000"));
        });
        check("a student cannot send INS 20 over /api/apdu to overwrite another student's profile", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            DatabaseManager.upsertCardAtomic("VICTIM", "Real Victim", "01/01/2003", "CT7C", "CNTT", "123456",
                    false, 80, 0, "", "", "", true);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            byte[] spoof = "VICTIM|Fake Name|01/01/2003|CT7C|CNTT".getBytes(StandardCharsets.UTF_8);
            String apduCmd = String.format("80200000%02X%s", spoof.length, hex(spoof));
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + apduCmd + "\"}", own), "403|", "ISSUER_ONLY");
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement("SELECT full_name FROM cards WHERE student_id = 'VICTIM'");
                 ResultSet rs = ps.executeQuery()) {
                assertTrue("victim exists", rs.next());
                assertEquals("Real Victim", rs.getString(1));
            }
        });
        check("attendance checkin requires a student session and rejects CARD_READER from students", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            long now = System.currentTimeMillis() / 1000L;
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('SEC999', 'Mobile Sec', 'GV', 'B101')");
            exec("INSERT OR IGNORE INTO enrollments (student_id, course_code) VALUES ('" + SID + "', 'SEC999')");
            exec("DELETE FROM attendance_sessions WHERE course_code = 'SEC999'");
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement(
                         "INSERT INTO attendance_sessions (course_code, course_name, opened_at, expires_at, rotation_seconds, session_secret, status) "
                                 + "VALUES ('SEC999', 'Mobile Sec', ?, ?, 20, '00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF', 'OPEN')")) {
                ps.setLong(1, now - 10);
                ps.setLong(2, now + 600);
                ps.executeUpdate();
            }
            int sidSessionId;
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement("SELECT MAX(id) FROM attendance_sessions WHERE course_code = 'SEC999'");
                 ResultSet rs = ps.executeQuery()) {
                rs.next();
                sidSessionId = rs.getInt(1);
            }
            String cardReaderPre = "{\"studentId\":\"" + SID + "\",\"sessionId\":" + sidSessionId + ",\"method\":\"CARD_READER\"}";
            String cardReaderCheckin = "{\"studentId\":\"" + SID + "\",\"sessionId\":" + sidSessionId + ",\"method\":\"CARD_READER\",\"timestampSeconds\":" + now + ",\"rsaSignatureHex\":\"00\"}";
            assertHas(http("POST", "/api/attendance/checkin", cardReaderCheckin, null), "401|");
            assertHas(http("POST", "/api/attendance/checkin", cardReaderCheckin, "Bearer " + BridgeServer.newStudentSession("VICTIM")), "403|", "FORBIDDEN");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/attendance/precheck", cardReaderPre, own), "403|", "CARD_READER_ADMIN_ONLY");
            assertHas(http("POST", "/api/attendance/checkin", cardReaderCheckin, own), "403|", "CARD_READER_ADMIN_ONLY");
            exec("DELETE FROM attendance_sessions WHERE course_code = 'SEC999'");
        });
        check("QR and the 6-digit code check in with the card login alone; tapping the card needs its signature", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('SEC998', 'Card Tap', 'GV', 'B102')");
            exec("INSERT OR IGNORE INTO enrollments (student_id, course_code) VALUES ('" + SID + "', 'SEC998')");
            exec("DELETE FROM attendance_sessions WHERE course_code = 'SEC998'");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            Method otpOf = BridgeServer.class.getDeclaredMethod("computeSessionOtp6Digits", DatabaseManager.AttendanceSession.class, long.class);
            otpOf.setAccessible(true);
            Method qrOf = BridgeServer.class.getDeclaredMethod("buildSessionQrPayload", DatabaseManager.AttendanceSession.class, long.class);
            qrOf.setAccessible(true);
            long now = System.currentTimeMillis() / 1000L;

            // The 6-digit code: no card at hand, the card login's session is enough
            DatabaseManager.AttendanceSession s1 = openTestSession("SEC998", now);
            String otp = (String) otpOf.invoke(null, s1, now / 20);
            assertHas(http("POST", "/api/attendance/checkin", "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s1.id
                    + ",\"method\":\"OTP_CODE\",\"otpCode\":\"" + otp + "\",\"timestampSeconds\":" + now + "}", own),
                    "200|", "\"method\":\"OTP_CODE\"");

            // The QR the same way
            DatabaseManager.AttendanceSession s2 = openTestSession("SEC998", now);
            long slot = now / 20;
            String qr = (String) qrOf.invoke(null, s2, slot);
            assertHas(http("POST", "/api/attendance/checkin", "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s2.id
                    + ",\"method\":\"QR_SCAN\",\"qrPayload\":\"" + qr + "\",\"timeSlot\":" + slot + ",\"timestampSeconds\":" + now + "}", own),
                    "200|", "\"method\":\"QR_SCAN\"");

            // Tapping the card: refused without the card's signature, saved with it
            DatabaseManager.AttendanceSession s3 = openTestSession("SEC998", now);
            String tapNoSig = "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s3.id + ",\"method\":\"CARD_TAP\",\"timestampSeconds\":" + now + "}";
            assertHas(http("POST", "/api/attendance/precheck", tapNoSig, own), "200|", "\"ok\":true");
            assertHas(http("POST", "/api/attendance/checkin", tapNoSig, own), "403|", "INVALID_RSA_SIGNATURE");
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            String payloadHex = String.format("%04X%08X%08X", s3.id, now, 0);
            String signed = apdu("803101000A" + payloadHex);
            assertSw("9000", signed);
            String tapSigned = tapNoSig.replace("}", ",\"rsaSignatureHex\":\"" + signed.substring(0, signed.length() - 4) + "\"}");
            assertHas(http("POST", "/api/attendance/checkin", tapSigned, own), "200|", "\"method\":\"CARD_TAP\"");

            // Edge: the code without a student session is still refused
            DatabaseManager.AttendanceSession s4 = openTestSession("SEC998", now);
            String otp4 = (String) otpOf.invoke(null, s4, now / 20);
            assertHas(http("POST", "/api/attendance/checkin", "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s4.id
                    + ",\"method\":\"OTP_CODE\",\"otpCode\":\"" + otp4 + "\",\"timestampSeconds\":" + now + "}", null), "401|");
            exec("DELETE FROM attendance_sessions WHERE course_code = 'SEC998'");
        });

        check("wallet receipt references differ per student, direction and amount even in adjacent seconds", () -> {
            long t = 1_765_000_000L;
            // the old ts*100 + amount/1000 formula gave these two the same reference
            assertTrue("spill into the time", !DatabaseManager.generateBankTxRef("CT070318", false, t, 150_000)
                    .equals(DatabaseManager.generateBankTxRef("CT070318", false, t + 1, 50_000)));
            assertTrue("two students, same second", !DatabaseManager.generateBankTxRef("CT070318", true, t, 20_000)
                    .equals(DatabaseManager.generateBankTxRef("CT070319", true, t, 20_000)));
            assertTrue("credit vs debit", !DatabaseManager.generateBankTxRef("CT070318", true, t, 20_000)
                    .equals(DatabaseManager.generateBankTxRef("CT070318", false, t, 20_000)));
            assertEquals(DatabaseManager.generateBankTxRef("CT070318", true, t, 50_000),
                    DatabaseManager.generateBankTxRef(" ct070318 ", true, t, 50_000));
            assertTrue("format", DatabaseManager.generateBankTxRef("CT070318", false, 0xFFFFFFFFL, 1_000)
                    .matches("FT\\d{12}"));
        });

        check("top-ups without a counterparty show the Finance desk, never a made-up bank, and old rows are renamed", () -> {
            exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
            String ins = "INSERT INTO wallet_transactions (student_id, tx_type, amount, balance_before, balance_after, "
                    + "tx_ref, counterparty, description, timestamp_seconds, rsa_signature_hex, verified_by_server) VALUES ";
            exec(ins + "('" + SID + "', 'CREDIT', 50000, 0, 50000, 'FTA', '', 'n', 100, '', 1)");
            exec(ins + "('" + SID + "', 'CREDIT', 50000, 50000, 100000, 'FTB', 'Vietcombank • *8829 (Napas 247)', 'n', 200, '', 1)");
            exec(ins + "('" + SID + "', 'CREDIT', 50000, 100000, 150000, 'FTC', 'Quầy giao dịch - admin', 'n', 300, '', 1)");
            exec(ins + "('" + SID + "', 'DEBIT', 10000, 150000, 140000, 'FTD', '', 'n', 400, '', 1)");
            java.lang.reflect.Method migrate = DatabaseManager.class.getDeclaredMethod("ensureWalletTxColumnsExists", Connection.class);
            migrate.setAccessible(true);
            try (Connection c = DatabaseManager.getConnection()) {
                migrate.invoke(null, c);
            }
            String json = DatabaseManager.getWalletTransactionsJsonByStudent(SID);
            assertTrue("no made-up bank left: " + json, !json.contains("Vietcombank") && !json.contains("Napas"));
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement("SELECT tx_ref, counterparty FROM wallet_transactions "
                         + "WHERE student_id = ? ORDER BY tx_ref")) {
                ps.setString(1, SID);
                StringBuilder rows = new StringBuilder();
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) rows.append(rs.getString(1)).append('=').append(rs.getString(2)).append(';');
                }
                // the old bank label is renamed in place; a real counter name and an empty debit are left alone
                assertEquals("FTA=;FTB=Quầy Tài vụ;FTC=Quầy giao dịch - admin;FTD=;", rows.toString());
            }
            assertHas(json, "\"FTA\"", "Quầy Tài vụ", "POS Dịch vụ Smart Campus");
            exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
        });

        check("a merchant payment QR is for staff only and carries only listed merchants and wallet amounts", () -> {
            assertEquals("SSPAY|1|CANTEEN_A|Căng-tin Học viện Khu A|35000|Cơm trưa",
                    BridgeServer.buildMerchantPaymentQr("CANTEEN_A", 35000, "Cơm|trưa"));
            assertEquals("SSPAY|1|PARKING|Trạm Gửi xe Học viện KMA||",
                    BridgeServer.buildMerchantPaymentQr("PARKING", 0, null));
            assertEquals("SSPAY|1|PARKING|Trạm Gửi xe Học viện KMA|10000000|",
                    BridgeServer.buildMerchantPaymentQr("PARKING", 10_000_000, ""));
            assertTrue("unknown merchant", BridgeServer.buildMerchantPaymentQr("QUAY_TAI_VU", 1000, "") == null);
            assertTrue("below 1.000", BridgeServer.buildMerchantPaymentQr("PARKING", 999, "") == null);
            assertTrue("not a 1.000 step", BridgeServer.buildMerchantPaymentQr("PARKING", 1500, "") == null);
            assertTrue("over the limit", BridgeServer.buildMerchantPaymentQr("PARKING", 10_001_000, "") == null);
            for (String[] m : BridgeServer.PAYMENT_MERCHANTS) {
                String lower = m[1].toLowerCase(java.util.Locale.ROOT);
                assertTrue("top-up counter listed as a merchant", !lower.contains("quầy") && !lower.contains("tài vụ"));
            }
            assertHas(http("GET", "/api/wallet/merchant-qr?code=PARKING", null, null), "401|");
            assertHas(http("GET", "/api/wallet/merchant-qr?code=PARKING", null,
                    "Bearer " + BridgeServer.newStudentSession(SID)), "401|");
            @SuppressWarnings("unchecked")
            java.util.Map<String, BridgeServer.AdminSession> sessions =
                    (java.util.Map<String, BridgeServer.AdminSession>) field("activeAdminSessions").get(null);
            String token = "merchant-qr-test-token";
            sessions.put(token, new BridgeServer.AdminSession(token, "admin", "Admin", "ADMIN",
                    System.currentTimeMillis() + 600_000L));
            try {
                assertHas(http("GET", "/api/wallet/merchant-qr", null, "Bearer " + token), "200|", "CANTEEN_A", "LIBRARY_PRINT");
                assertHas(http("GET", "/api/wallet/merchant-qr?code=LIBRARY_PRINT&amount=15000&note=In%20tai%20lieu", null,
                        "Bearer " + token), "200|", "SSPAY|1|LIBRARY_PRINT|", "|15000|In tai lieu", "svg");
                assertHas(http("GET", "/api/wallet/merchant-qr?code=LIBRARY_PRINT&amount=1500", null, "Bearer " + token),
                        "400|", "INVALID_PAYMENT_QR");
                // Payment requests: staff create them; a student lists only their own open ones
                assertHas(http("POST", "/api/wallet/payment-requests", "{\"studentId\":\"" + SID + "\"}", null), "401|");
                String student = "Bearer " + BridgeServer.newStudentSession(SID);
                assertHas(http("POST", "/api/wallet/payment-requests",
                        "{\"studentId\":\"" + SID + "\",\"merchantCode\":\"PARKING\",\"amount\":5000}", student), "401|");
                assertHas(http("POST", "/api/wallet/payment-requests",
                        "{\"studentId\":\"" + SID + "\",\"merchantCode\":\"PARKING\"}", "Bearer " + token),
                        "400|", "INVALID_PAYMENT_QR");
                String made = http("POST", "/api/wallet/payment-requests",
                        "{\"studentId\":\"" + SID + "\",\"merchantCode\":\"PARKING\",\"amount\":5000,\"note\":\"Gui xe\"}",
                        "Bearer " + token);
                assertHas(made, "200|", "\"status\":\"PENDING\"", "|5000|Gui xe|PR", "svg");
                String id = between(made, "\"requestId\":\"", "\"");
                assertHas(http("GET", "/api/wallet/payment-requests", null, student), "200|", id, "Gui xe");
                assertTrue("not listed for another student", !http("GET", "/api/wallet/payment-requests", null,
                        "Bearer " + BridgeServer.newStudentSession("VICTIM")).contains(id));
                assertHas(http("GET", "/api/wallet/payment-requests", null, null), "401|");
                assertHas(http("GET", "/api/wallet/payment-requests?id=" + id, null, student), "401|");
                assertHas(http("GET", "/api/wallet/payment-requests?id=" + id, null, "Bearer " + token), "200|", id, "PENDING");
                exec("DELETE FROM wallet_payment_requests");
            } finally {
                sessions.remove(token);
            }
        });

        check("online top-up orders need a student session, valid amounts and stay with their owner", () -> {
            walletCard(100000);
            mount(SID, INFO);
            exec("DELETE FROM topup_orders");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", null), "401|");
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", null), "401|");
            assertHas(http("GET", "/api/wallet/topup-orders", null, null), "401|");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":9000}", own), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":50500}", own), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":5001000}", own), "400|", "INVALID_AMOUNT");
            String created = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", own);
            assertHas(created, "200|", "AWAITING_PAYMENT", "/sandbox-bank/pay?order=", "NAP ");
            String id = between(created, "\"orderId\":\"", "\"");
            assertTrue("unguessable id", id.matches("[A-HJ-NP-Z2-9]{12}"));
            String victim = "Bearer " + BridgeServer.newStudentSession("VICTIM");
            assertTrue("other student sees the order", !http("GET", "/api/wallet/topup-orders", null, victim).contains(id));
            assertHas(http("GET", "/api/wallet/topup-orders", null, own), "200|", id);
            BridgeServer.sandboxPayOrder(id, System.currentTimeMillis() / 1000L);
            // Paid money goes straight into the owner's account; nobody claims it with a card any more
            assertEquals("APPLIED", orderStatus(id));
            assertEquals("150000", balance());
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own), "410|", "CLAIM_REMOVED");
            assertHas(http("GET", "/api/wallet/account", null, own), "200|", "\"balance\":150000");
            assertHas(http("GET", "/api/wallet/account?studentId=" + SID, null, victim), "403|");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own), "200|");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own), "200|");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own), "200|");
            assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":10000}", own), "429|", "TOO_MANY_OPEN_ORDERS");
        });
        check("the gateway notice needs a valid HMAC, a fresh time and the order amount, and a repeat changes nothing", () -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 100000, now).order.orderId;
            String body = BridgeServer.gatewayWebhookBody(id, 100000, "SBXTEST000000001", now);
            String forged = BridgeServer.gatewayWebhookBody(id, 100000, "SBXTEST000000009", now);
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, forged), body), "401|", "BAD_SIGNATURE");
            assertHas(webhook(String.valueOf(now), "", body), "401|", "BAD_SIGNATURE");
            assertHas(webhook(null, BridgeServer.signGatewayWebhook(now, body), body), "401|", "BAD_TIMESTAMP");
            long stale = now - BridgeServer.GATEWAY_MAX_SKEW_SECONDS - 1;
            String staleBody = BridgeServer.gatewayWebhookBody(id, 100000, "SBXTEST000000001", stale);
            assertHas(webhook(String.valueOf(stale), BridgeServer.signGatewayWebhook(stale, staleBody), staleBody),
                    "401|", "STALE_TIMESTAMP");
            String cheap = BridgeServer.gatewayWebhookBody(id, 10000, "SBXTEST000000002", now);
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, cheap), cheap), "400|", "AMOUNT_MISMATCH");
            String loose = body.replace("{", "{ ");
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, loose), loose), "400|", "BAD_BODY");
            assertEquals("AWAITING_PAYMENT", orderStatus(id));

            String sig = BridgeServer.signGatewayWebhook(now, body);
            assertHas(webhook(String.valueOf(now), sig, body), "200|", "\"accepted\":true", "\"duplicate\":false");
            assertHas(webhook(String.valueOf(now), sig.toUpperCase(java.util.Locale.ROOT), body), "200|", "\"duplicate\":true");
            String second = BridgeServer.gatewayWebhookBody(id, 100000, "SBXTEST000000003", now);
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, second), second), "409|", "ALREADY_PAID");
            String other = DatabaseManager.createTopUpOrder(SID, 100000, now).order.orderId;
            String reused = BridgeServer.gatewayWebhookBody(other, 100000, "SBXTEST000000001", now);
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, reused), reused), "409|", "TXN_ALREADY_USED");
            String missing = BridgeServer.gatewayWebhookBody("ABCDEFGHJKLM", 100000, "SBXTEST000000004", now);
            assertHas(webhook(String.valueOf(now), BridgeServer.signGatewayWebhook(now, missing), missing), "404|", "ORDER_NOT_FOUND");
            assertEquals("APPLIED", orderStatus(id));
            assertEquals("200000", balance());
            assertEquals("AWAITING_PAYMENT", orderStatus(other));
        });
        check("counter top-up, phone wallet receipts and card claims are gone and say so", () -> {
            walletCard(100000);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/cards/topup", "{\"studentId\":\"" + SID + "\",\"amount\":50000}", devToken()),
                    "410|", "COUNTER_TOPUP_REMOVED");
            assertHas(http("POST", "/api/wallet", "{\"studentId\":\"" + SID + "\",\"txType\":\"CREDIT\",\"amount\":50000}", own),
                    "410|", "WALLET_RECEIPTS_REMOVED");
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own), "410|", "CLAIM_REMOVED");
            assertEquals("100000", balance());
            // Edge: reading the history still works
            assertHas(http("GET", "/api/wallet?studentId=" + SID, null, own), "200|");
        });
        check("an expired top-up order cannot be paid", () -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 20000, now).order.orderId;
            exec("UPDATE topup_orders SET expires_at = " + now + " WHERE order_id = '" + id + "'");
            assertEquals("410", String.valueOf(BridgeServer.sandboxPayOrder(id, now).getKey()));
            assertEquals("EXPIRED", orderStatus(id));
        });
        check("a paid order is credited to the student's own account at once, with no card and no PIN", () -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            field("virtualCardInserted").set(null, false);
            try {
                String own = "Bearer " + BridgeServer.newStudentSession(SID);
                long now = System.currentTimeMillis() / 1000L;
                String id = DatabaseManager.createTopUpOrder(SID, 50000, now).order.orderId;
                assertEquals("100000", balance());
                assertEquals("200", String.valueOf(BridgeServer.sandboxPayOrder(id, now).getKey()));
                assertEquals("APPLIED", orderStatus(id));
                assertEquals("150000", balance());
                assertHas(http("GET", "/api/wallet/topup-orders", null, own), "\"pendingAmount\":0");
                assertEquals("1", count("wallet_transactions"));
                assertEquals(BridgeServer.ONLINE_TOPUP_COUNTERPARTY, query(
                        "SELECT counterparty FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                assertEquals(DatabaseManager.getTopUpOrder(id).txRef, query(
                        "SELECT tx_ref FROM wallet_transactions WHERE student_id = '" + SID + "'"));
                // Edge: paying the same order again adds nothing
                assertTrue("second payment refused", BridgeServer.sandboxPayOrder(id, now).getKey() != 200);
                assertEquals("150000", balance());
                assertEquals("1", count("wallet_transactions"));
            } finally {
                field("virtualCardInserted").set(null, true);
            }
        });
        check("a paid order that would pass the wallet limit stays paid and goes in once there is room", () -> {
            walletCard(49_990_000);
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 20000, now).order.orderId;
            BridgeServer.sandboxPayOrder(id, now);
            assertEquals("PAID", orderStatus(id));
            assertEquals("49990000", balance());
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("GET", "/api/wallet/topup-orders", null, own), "\"pendingAmount\":20000");
            assertEquals("PAID", orderStatus(id));
            exec("UPDATE cards SET wallet_balance = 49900000 WHERE student_id = '" + SID + "'");
            assertHas(http("GET", "/api/wallet/account", null, own), "200|", "\"balance\":49920000");
            assertEquals("APPLIED", orderStatus(id));
        });
        check("the sandbox bank says it is a test, escapes what it shows and pays only through the signed notice", () -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            String id = DatabaseManager.createTopUpOrder(SID, 70000, System.currentTimeMillis() / 1000L).order.orderId;
            assertHas(http("GET", "/sandbox-bank/pay?order=" + id, null, null),
                    "200|", "MÔI TRƯỜNG THỬ NGHIỆM", "NAP " + id, "70.000", "/sandbox-bank/pay/confirm");
            String evil = http("GET", "/sandbox-bank/pay?order=%3Cscript%3E", null, null);
            assertHas(evil, "404|");
            assertTrue("script echoed", !evil.contains("<script>"));
            assertHas(formPost("/sandbox-bank/pay/confirm", "order=" + id + "&x=1"), "400|");
            assertEquals("AWAITING_PAYMENT", orderStatus(id));
            assertHas(formPost("/sandbox-bank/pay/confirm", "order=" + id), "200|", "Đã thanh toán", "Tiền đã vào ví");
            assertEquals("APPLIED", orderStatus(id));
            assertEquals("170000", balance());
            assertHas(formPost("/sandbox-bank/pay/confirm", "order=" + id), "409|", "đã được thanh toán");
        });

        check("a profile with a birth date in the future or outside ages 16-70 is refused", () -> {
            java.time.LocalDate today = java.time.LocalDate.now();
            java.time.format.DateTimeFormatter f = java.time.format.DateTimeFormatter.ofPattern("dd/MM/uuuu");
            String tomorrow = today.plusDays(1).format(f);
            assertTrue("future dob accepted", BridgeServer.cardProfileError(SID, "Test Student", tomorrow, "CT7C", "CNTT") != null);
            String under16 = today.minusYears(16).plusDays(1).format(f);
            assertTrue("15-year-old accepted", BridgeServer.cardProfileError(SID, "Test Student", under16, "CT7C", "CNTT") != null);
            String exactly16 = today.minusYears(16).format(f);
            assertEquals("null", String.valueOf(BridgeServer.cardProfileError(SID, "Test Student", exactly16, "CT7C", "CNTT")));
            String over70 = today.minusYears(71).format(f);
            assertTrue("71-year-old accepted", BridgeServer.cardProfileError(SID, "Test Student", over70, "CT7C", "CNTT") != null);
        });

        System.out.println("total=" + (passed + failed) + " passed=" + passed + " failed=" + failed);
        System.exit(failed == 0 ? 0 : 1);
    }


    private static java.util.List<String[]> capturedMail;

    /** Sends the bridge's mail to a list instead of the mail server. */
    private static java.util.List<String[]> captureMail() {
        capturedMail = new java.util.ArrayList<>();
        java.util.List<String[]> box = capturedMail;
        BridgeServer.mailTransport = (to, subject, body) -> box.add(new String[]{to, subject, body});
        exec0("DELETE FROM admin_audit_logs WHERE action_type IN ('PIN_RESET_OTP_SENT', 'EMAIL_CHANGE_OTP_SENT')");
        return box;
    }

    private static void restoreMail() {
        BridgeServer.mailTransport = BridgeServer.DEFAULT_MAIL_TRANSPORT;
    }

    private static void exec0(String sql) {
        try {
            exec(sql);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String otpOf(String mailBody) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\b(\\d{6})\\b").matcher(mailBody);
        assertTrue("mail carries a 6-digit code", m.find());
        return m.group(1);
    }

    private static String resetStart(String sid, String scope) throws Exception {
        return http("POST", "/api/student/pin-reset/start", "{\"studentId\":\"" + sid + "\",\"scope\":\"" + scope + "\"}", null);
    }

    private static String emailStart(String sid, String pin, String email, String auth) throws Exception {
        return http("POST", "/api/student/email/start", "{\"studentId\":\"" + sid + "\",\"pin\":\"" + pin
                + "\",\"email\":\"" + email + "\"}", auth);
    }

    private static String emailConfirm(String changeId, String otp, String auth) throws Exception {
        return http("POST", "/api/student/email/confirm", "{\"changeId\":\"" + changeId + "\",\"otp\":\"" + otp + "\"}", auth);
    }

    private static String resetConfirm(String resetId, String otp, String newPin) throws Exception {
        return http("POST", "/api/student/pin-reset/confirm", "{\"resetId\":\"" + resetId + "\",\"otp\":\"" + otp
                + "\",\"newPin\":\"" + newPin + "\"}", null);
    }

    private static void check(String name, Check body) throws Exception {
        pcsc().detach();
        field("virtualCardInserted").set(null, true);
        try {
            body.run();
            passed++;
            System.out.println("PASS " + name);
        } catch (Throwable t) {
            failed++;
            Throwable cause = t instanceof InvocationTargetException ? t.getCause() : t;
            System.out.println("FAIL " + name + " -> " + cause);
        }
    }

    /** Puts a fresh SID row in the DB and clears what the emulator remembers about it. */
    private static void newCard(String pin, boolean locked) throws Exception {
        card.loadSnapshot("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT", "123456");
        card.clearPersistedEeprom(SID);
        card.clearPersistedEeprom("VICTIM");
        exec("DELETE FROM enrollments WHERE student_id IN ('" + SID + "', 'VICTIM')");
        exec("DELETE FROM cards WHERE student_id IN ('" + SID + "', 'VICTIM')");
        for (Field f : card.getClass().getDeclaredFields()) {
            if (f.getName().startsWith("perCard")) {
                f.setAccessible(true);
                ((java.util.Map<?, ?>) f.get(card)).remove(SID);
            }
        }
        int res = DatabaseManager.upsertCardAtomic(SID, "Test Student", "01/01/2003", "CT7C", "CNTT", pin,
                locked, 77, 3, "", "", "", true);
        assertEquals("1", String.valueOf(res));
    }

    /** Same steps as POST /api/activate-card without a PIN. */
    private static void mount(String sid, String info) throws Exception {
        card.loadSnapshot(sid, info, "");
        card.applyLockState(DatabaseManager.isCardLocked(sid)
                || "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(sid)));
        sync();
    }

    private static void sync() throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("syncActiveCardInfoToDatabase");
        m.setAccessible(true);
        m.invoke(null);
    }

    private static boolean receiptVerifies(String sid, int ins, int p1, byte[] payload, String sigHex) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("verifyAttendanceSignatureOnServer",
                String.class, int.class, int.class, byte[].class, String.class);
        m.setAccessible(true);
        return (Boolean) m.invoke(null, sid, ins, p1, payload, sigHex);
    }


    private static String orderStatus(String orderId) {
        DatabaseManager.TopUpOrder o = DatabaseManager.getTopUpOrder(orderId);
        return o == null ? "MISSING" : o.status;
    }

    private static String query(String sql) throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    /** "status|body" of a payment notice sent to the webhook with these headers. */
    private static String webhook(String timestamp, String signature, String body) throws Exception {
        http("GET", "/api/status", null, null);
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + httpServer.getAddress().getPort() + "/api/payment-gateway/webhook").openConnection();
        c.setRequestMethod("POST");
        if (timestamp != null) c.setRequestProperty("X-Gateway-Timestamp", timestamp);
        if (signature != null) c.setRequestProperty("X-Gateway-Signature", signature);
        c.setDoOutput(true);
        try (java.io.OutputStream os = c.getOutputStream()) {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        }
        int code = c.getResponseCode();
        java.io.InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        return code + "|" + (in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8));
    }

    private static String formPost(String path, String form) throws Exception {
        http("GET", "/api/status", null, null);
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + httpServer.getAddress().getPort() + path).openConnection();
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        c.setDoOutput(true);
        try (java.io.OutputStream os = c.getOutputStream()) {
            os.write(form.getBytes(StandardCharsets.UTF_8));
        }
        int code = c.getResponseCode();
        java.io.InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        return code + "|" + (in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8));
    }

    private static com.sun.net.httpserver.HttpServer httpServer;

    /** "status|body" of a request to the bridge endpoints, served on a local port of this test. */
    private static String http(String method, String path, String body, String authorization) throws Exception {
        if (httpServer == null) {
            httpServer = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            BridgeServer.registerEndpoints(httpServer);
            httpServer.start();
        }
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + httpServer.getAddress().getPort() + path).openConnection();
        c.setRequestMethod(method);
        if (authorization != null) c.setRequestProperty("Authorization", authorization);
        if (body != null) {
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            try (java.io.OutputStream os = c.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
        }
        int code = c.getResponseCode();
        java.io.InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        String text = in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        return code + "|" + text;
    }

    /** Signature hex of a library receipt the virtual card makes for this book and time. */
    private static String bookReceipt(int ins, int p1, int bookCode, long ts) throws Exception {
        assertSw("9000", apdu(SELECT_CAMPUS));
        assertSw("9000", apdu("8010000006313233343536"));
        String r = apdu(String.format("%02X%02X%02X0006%04X%08X", 0x80, ins, p1, bookCode, ts));
        assertSw("9000", r);
        return r.substring(0, r.length() - 4);
    }

    private static String bookBody(int bookCode, long ts, String sig, boolean borrowed) {
        return "{\"studentId\":\"" + SID + "\",\"bookCode\":" + bookCode + ",\"bookTitle\":\"T\",\"author\":\"A\","
                + "\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\"" + sig + "\",\"borrowed\":" + borrowed + "}";
    }

    private static String between(String text, String start, String end) {
        int i = text.indexOf(start) + start.length();
        return text.substring(i, text.indexOf(end, i));
    }

    private static boolean verify(String sid, byte[] signature) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("verifyCardSignature",
                String.class, byte[].class, byte[].class);
        m.setAccessible(true);
        return (Boolean) m.invoke(null, sid, CHALLENGE, signature);
    }

    private static String storeForeignKey(String sid) throws Exception {
        String modulus = ((RSAPublicKey) newKey().getPublic()).getModulus().toString(16).toUpperCase();
        assertTrue("key stored", DatabaseManager.updateCardPublicKey(sid, modulus, "010001"));
        return modulus;
    }

    private static KeyPair newKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }

    private static byte[] sign(KeyPair key) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(key.getPrivate());
        s.update(CHALLENGE);
        return s.sign();
    }

    /** PUK the DB holds for the card of SID, which the virtual card takes as its own. */
    private static String storedPuk() throws Exception {
        try (Connection conn = DatabaseManager.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT COALESCE(puk, '') FROM cards WHERE student_id = ?")) {
            ps.setString(1, SID);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : "";
            }
        }
    }

    private static int walletBalance() throws Exception {
        try (Connection conn = DatabaseManager.getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT COALESCE(wallet_balance, 0) FROM cards WHERE student_id = ?")) {
            ps.setString(1, SID);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : -1;
            }
        }
    }

    /** Bearer token of a fresh ADMIN account puk_adm whose password is Puk-Admin-1. */
    private static String devToken() throws Exception {
        String login = http("POST", "/api/auth/admin-login", "{\"username\":\"dev\",\"password\":\"dev123\"}", null);
        assertHas(login, "200|", "\"role\":\"DEV\"");
        return "Bearer " + between(login, "\"token\":\"", "\"");
    }

    private static String pukAdminToken() throws Exception {
        exec("DELETE FROM admin_accounts WHERE username = 'puk_adm'");
        Method salt = DatabaseManager.class.getDeclaredMethod("generateSalt");
        Method hash = DatabaseManager.class.getDeclaredMethod("hashPassword", String.class, String.class);
        salt.setAccessible(true);
        hash.setAccessible(true);
        String s = (String) salt.invoke(null);
        try (java.sql.Connection c = DatabaseManager.getConnection();
             java.sql.PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('puk_adm', ?, ?, 'Quản trị PUK', 'ADMIN')")) {
            ps.setString(1, (String) hash.invoke(null, "Puk-Admin-1", s));
            ps.setString(2, s);
            ps.executeUpdate();
        }
        String login = http("POST", "/api/auth/admin-login", "{\"username\":\"puk_adm\",\"password\":\"Puk-Admin-1\"}", null);
        assertHas(login, "200|");
        return "Bearer " + between(login, "\"token\":\"", "\"");
    }

    private static String cardPuk() {
        return DatabaseManager.getOrCreateCardPuk(SID);
    }

    /** Pays the charge the counter put on the POS, as the POS keypad does: status|balanceAfter or errorCode. */
    private static String posOrderPay(long orderId, String walletPin) {
        java.util.Map.Entry<Integer, String> r = BridgeServer.payPosOrder(orderId, walletPin);
        String body = r.getValue();
        return r.getKey() + "|" + (body.contains("\"ok\":true")
                ? between(body, "\"balanceAfter\":", ",") : between(body, "\"errorCode\":\"", "\""));
    }

    /** Charges SID's wallet at the POS through the server, as the counter page does: status|balanceAfter or errorCode. */
    private static String posPay(int amount, String walletPin) throws Exception {
        return charge(null, "POS", "CANTEEN_A", amount, walletPin);
    }

    private static String charge(String expectedSid, String slot, String merchant, int amount, String walletPin)
            throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("chargeWalletCard", String.class, String.class, String.class,
                int.class, String.class, String.class, String.class, String.class);
        m.setAccessible(true);
        java.util.Map.Entry<?, ?> r = (java.util.Map.Entry<?, ?>) m.invoke(null, expectedSid, slot, merchant, amount, "",
                walletPin, "admin", "ADMIN");
        String body = String.valueOf(r.getValue());
        return r.getKey() + "|" + (body.contains("\"ok\":true")
                ? between(body, "\"balanceAfter\":", ",") : between(body, "\"errorCode\":\"", "\""));
    }

    /** Pays a payment request with SID's card on the reader as the POS does: status|balanceAfter or errorCode. */
    private static String payRequest(String expectedSid, String slot, String requestId, String walletPin) {
        java.util.Map.Entry<Integer, String> r = BridgeServer.chargeWalletCard(expectedSid, slot, "CANTEEN_A", 1000, "x",
                walletPin, null, null, requestId);
        return status(r);
    }

    /** Pays a payment request as the phone's QR flow does: no card, the student's id and the wallet PIN. */
    private static String payPin(String sid, String requestId, String walletPin) {
        return status(BridgeServer.payWalletByPin(sid, "CANTEEN_A", 1000, "x", walletPin, requestId));
    }

    /** A plain QR payment of 1.000 đ to the canteen with the wallet PIN alone. */
    private static String qrPay(String sid, String walletPin) {
        return status(BridgeServer.payWalletByPin(sid, "CANTEEN_A", 1000, "", walletPin, null));
    }

    private static String status(java.util.Map.Entry<Integer, String> r) {
        String body = String.valueOf(r.getValue());
        return r.getKey() + "|" + (body.contains("\"ok\":true")
                ? between(body, "\"balanceAfter\":", ",") : between(body, "\"errorCode\":\"", "\""));
    }

    /** Data of an INS 44 payment approval: amount, time, a 16-byte nonce and the merchant code. */
    private static String payData(int amount, int ts, String nonceHex, String merchant) {
        return String.format("%08X%08X", amount, ts) + nonceHex + hex(merchant.getBytes(StandardCharsets.US_ASCII));
    }

    private static String pay44(String data) {
        return "80440000" + String.format("%02X", data.length() / 2) + data;
    }

    /** Whether resp (signature + SW) is the wallet key's signature over [0x44] || data. */
    private static boolean walletSigned(BridgeServer.VirtualSmartCardEmulator chip, String data, String resp)
            throws Exception {
        Signature v = Signature.getInstance("SHA1withRSA");
        v.initVerify(chip.walletRsaKeyPair.getPublic());
        v.update((byte) 0x44);
        v.update(bytes(data));
        return v.verify(bytes(resp.substring(0, resp.length() - 4)));
    }

    private static String apdu(String hexCommand) {
        return hex(card.processApdu(bytes(hexCommand)));
    }

    private static byte[] bytes(String hexText) {
        byte[] out = new byte[hexText.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hexText.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    /** Response data without its status word, as UTF-8. */
    private static String text(String response) {
        return new String(bytes(response.substring(0, response.length() - 4)), StandardCharsets.UTF_8);
    }

    /** A payment approval of 500.000 d at CANTEEN_A and a 128-byte signature, spaced as the JCIDE log writes them. */
    private static final String PAY44_SPACED = pay44(payData(500000, 0, "00112233445566778899AABBCCDDEEFF", "CANTEEN_A"))
            .replaceAll("(..)(?!$)", "$1 ");
    private static final String SIG_SPACED = String.join(" ", java.util.Collections.nCopies(128, "AB"));

    private static String zeros(int count) {
        return hex(new byte[count]);
    }

    private static void walletCard(int balance) throws Exception {
        newCard("123456", false);
        exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
        exec("DELETE FROM wallet_payment_nonces WHERE student_id = '" + SID + "'");
        exec("DELETE FROM wallet_pin_credentials");
        exec("UPDATE cards SET wallet_balance = " + balance + " WHERE student_id = '" + SID + "'");
    }

    private static String balance() {
        return String.valueOf(DatabaseManager.getCardWalletBalance(SID));
    }

    private static void clearAudit() throws Exception {
        exec("DELETE FROM card_audit_logs WHERE student_id = '" + SID + "'");
        exec("DELETE FROM admin_audit_logs WHERE target_student_id = '" + SID + "'");
    }

    private static String count(String table) throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT COUNT(*) FROM " + table + " WHERE student_id = ?")) {
            ps.setString(1, SID);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getString(1);
            }
        }
    }

    /** Puts SID's physical chip, whose campus key the DB already knows, on a PC/SC reader. */
    /** PUK that insertChip gives the chips of the tests, as issuance gives every card its own. */
    private static final String CHIP_PUK = "24681357";

    private static FakeReader insertChip() throws Exception {
        return insertChip(true);
    }

    /** Puts a chip of SID on the reader; withPuk is false for a chip that was never personalised. */
    private static FakeReader insertChip(boolean withPuk) throws Exception {
        walletCard(500000);
        FakeReader reader = new FakeReader();
        reader.chip.activeCardId = "";
        if (withPuk) {
            String pukHex = hex(CHIP_PUK.getBytes(StandardCharsets.UTF_8));
            for (String select : new String[]{"00A404000AA00000006203010C070100", SELECT_CAMPUS}) {
                assertSw("9000", hex(reader.chip.processApdu(bytes(select))));
                assertSw("9000", hex(reader.chip.processApdu(bytes("8010000006313233343536"))));
                assertSw("9000", hex(reader.chip.processApdu(bytes("8016000008" + pukHex))));
            }
            assertSw("9000", hex(reader.chip.processApdu(bytes(SELECT_CAMPUS))));
        }
        DatabaseManager.updateCardPublicKey(SID,
                ((RSAPublicKey) reader.chip.rsaKeyPair.getPublic()).getModulus().toString(16), "010001");
        DatabaseManager.updateWalletPublicKey(SID,
                ((RSAPublicKey) reader.chip.walletRsaKeyPair.getPublic()).getModulus().toString(16), "010001");
        insert(reader);
        return reader;
    }

    /** Puts a new chip that no student has on the reader. SID has another card and this balance in the DB. */
    private static FakeReader insertBlankChip(int dbBalance) throws Exception {
        FakeReader reader = insertChip(false);
        walletCard(dbBalance);
        storeForeignKey(SID);
        return reader;
    }

    /** Changes the PIN of one applet from 123456 to 654321. */
    private static void changeChipPin(FakeReader r, String select) {
        assertSw("9000", hex(r.chip.processApdu(bytes(select))));
        assertSw("9000", hex(r.chip.processApdu(bytes("8010000006313233343536"))));
        assertSw("9000", hex(r.chip.processApdu(bytes("801100000E0631323334353606363534333231"))));
    }

    /** POST /api/cards/write-blank. */
    private static String writeBlank(String sid) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("writeBlankChip", String.class, String.class, String.class);
        m.setAccessible(true);
        java.util.Map.Entry<?, ?> r = (java.util.Map.Entry<?, ?>) m.invoke(null, sid, "admin", "ADMIN");
        return r.getKey() + "|" + r.getValue();
    }

    /** Same steps as the reader monitor when a card is put in. */
    private static void insert(FakeReader reader) throws Exception {
        pcsc().attach(reader, "Test reader");
        call("onCardAttached");
    }

    private static CardReader pcsc() throws Exception {
        return (CardReader) field("cardReader").get(null);
    }

    /** Opens a 10-minute attendance session for the course, rotating its QR every 20 seconds. */
    private static DatabaseManager.AttendanceSession openTestSession(String course, long now) throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO attendance_sessions (course_code, course_name, opened_at, expires_at, rotation_seconds, session_secret, status) "
                             + "VALUES (?, 'Card Tap', ?, ?, 20, '00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF', 'OPEN')")) {
            ps.setString(1, course);
            ps.setLong(2, now - 10);
            ps.setLong(3, now + 600);
            ps.executeUpdate();
        }
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT MAX(id) FROM attendance_sessions WHERE course_code = ?")) {
            ps.setString(1, course);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return DatabaseManager.getAttendanceSessionById(rs.getInt(1));
            }
        }
    }

    private static Object call(String name) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod(name);
        m.setAccessible(true);
        return m.invoke(null);
    }

    /** Answer to a command sent by the phone, or "NO_CARD". */
    private static String phone(String hexCommand) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("transmitForPhone", byte[].class);
        m.setAccessible(true);
        byte[] response = (byte[]) m.invoke(null, (Object) bytes(hexCommand));
        return response == null ? "NO_CARD" : hex(response);
    }

    /** POST /api/activate-card. mode is "mount", "new" or "reissue". */
    private static String activate(String sid, String mode) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("mountCard", String.class, String.class, String.class,
                boolean.class, boolean.class);
        m.setAccessible(true);
        java.util.Map.Entry<?, ?> r = (java.util.Map.Entry<?, ?>) m.invoke(null, sid, sid + "|Test Student|01/01/2003|CT7C|CNTT",
                "", "new".equals(mode), "reissue".equals(mode));
        return r.getKey() + "|" + r.getValue();
    }

    /** PC/SC channel to a second card emulator, which can be pulled out at a chosen instruction. */
/** Just enough of an HTTP exchange for the session checks: one Authorization header and the response code. */
    private static class FakeExchange extends com.sun.net.httpserver.HttpExchange {
        final com.sun.net.httpserver.Headers request = new com.sun.net.httpserver.Headers();
        final com.sun.net.httpserver.Headers response = new com.sun.net.httpserver.Headers();
        final java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
        int code = -1;

        FakeExchange(String authorization) {
            if (authorization != null) request.add("Authorization", authorization);
        }

        @Override public com.sun.net.httpserver.Headers getRequestHeaders() { return request; }
        @Override public com.sun.net.httpserver.Headers getResponseHeaders() { return response; }
        @Override public java.net.URI getRequestURI() { return java.net.URI.create("/api/test"); }
        @Override public String getRequestMethod() { return "GET"; }
        @Override public com.sun.net.httpserver.HttpContext getHttpContext() { return null; }
        @Override public void close() { }
        @Override public java.io.InputStream getRequestBody() { return new java.io.ByteArrayInputStream(new byte[0]); }
        @Override public java.io.OutputStream getResponseBody() { return body; }
        @Override public void sendResponseHeaders(int rCode, long len) { code = rCode; }
        @Override public java.net.InetSocketAddress getRemoteAddress() { return new java.net.InetSocketAddress("127.0.0.1", 1); }
        @Override public int getResponseCode() { return code; }
        @Override public java.net.InetSocketAddress getLocalAddress() { return new java.net.InetSocketAddress("127.0.0.1", 2); }
        @Override public String getProtocol() { return "HTTP/1.1"; }
        @Override public Object getAttribute(String name) { return null; }
        @Override public void setAttribute(String name, Object value) { }
        @Override public void setStreams(java.io.InputStream i, java.io.OutputStream o) { }
        @Override public com.sun.net.httpserver.HttpPrincipal getPrincipal() { return null; }
    }

    private static class FakeReader extends CardChannel {
        final BridgeServer.VirtualSmartCardEmulator chip = new BridgeServer.VirtualSmartCardEmulator();
        int failAtIns = -1;

        @Override
        public ResponseAPDU transmit(CommandAPDU command) throws CardException {
            if (command.getINS() == failAtIns) throw new CardException("card removed");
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

    /** A reader whose card can be taken out. Every connection reaches the same chip. */
    private static class FakeTerminal extends CardTerminal {
        final FakeReader channel;
        boolean present = true;

        FakeTerminal(FakeReader channel) {
            this.channel = channel;
        }

        @Override
        public String getName() {
            return "Test reader";
        }

        @Override
        public Card connect(String protocol) {
            channel.failAtIns = -1;
            return new Card() {
                @Override
                public ATR getATR() {
                    return null;
                }

                @Override
                public String getProtocol() {
                    return "T=1";
                }

                @Override
                public CardChannel getBasicChannel() {
                    return channel;
                }

                @Override
                public CardChannel openLogicalChannel() {
                    return null;
                }

                @Override
                public void beginExclusive() {
                }

                @Override
                public void endExclusive() {
                }

                @Override
                public byte[] transmitControlCommand(int controlCode, byte[] command) {
                    return null;
                }

                @Override
                public void disconnect(boolean reset) {
                }
            };
        }

        @Override
        public boolean isCardPresent() {
            return present;
        }

        @Override
        public boolean waitForCardPresent(long timeout) {
            return present;
        }

        @Override
        public boolean waitForCardAbsent(long timeout) {
            return !present;
        }
    }

    /** Runs one action of the PC station: pin, new PIN, PUK, then the profile fields when it writes one. */
    private static String reader(String action, String pin, String newPin, String puk, String... profile)
            throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("operateReaderCard", String.class, String.class, String.class,
                String.class, String[].class, String.class, String.class);
        m.setAccessible(true);
        return (String) m.invoke(null, action, pin, newPin, puk, profile, "admin", "ADMIN");
    }

    private static String adminCard(String name, Class<?>[] types, Object... args) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod(name, types);
        m.setAccessible(true);
        java.util.Map.Entry<?, ?> r = (java.util.Map.Entry<?, ?>) m.invoke(null, args);
        return r.getKey() + "|" + r.getValue();
    }

    /** POST /api/admin/cards/issue for SID. */
    private static String issue(String name, String dob, long balance, String photo) throws Exception {
        return issueTo(pcsc().isAttached() ? "PCSC" : "VIRTUAL", name, dob, balance, photo);
    }

    /** POST /api/admin/cards/issue for SID with the target the admin chose. */
    private static String issueTo(String target, String name, String dob, long balance, String photo) throws Exception {
        return adminCard("issueCard", new Class<?>[]{String.class, String.class, String.class, String.class,
                String.class, long.class, String.class, String.class, String.class, String.class},
                SID, name, dob, "CT7C", "Công nghệ thông tin", balance, photo, target, "admin", "ADMIN");
    }

    /** POST /api/admin/cards/update for SID. */
    private static String update(String name, String className, int score, String puk) throws Exception {
        return adminCard("updateCardInfo", new Class<?>[]{String.class, String.class, String.class, String.class,
                String.class, int.class, String.class, String.class, String.class, String.class},
                SID, name, "01/01/2003", className, "CNTT", score, "", puk, "admin", "ADMIN");
    }

    /** POST /api/admin/cards/puk for SID. */
    private static String puk(String puk, String action) throws Exception {
        return adminCard("pukCardAction", new Class<?>[]{String.class, String.class, String.class, String.class,
                String.class}, SID, puk, action, "admin", "ADMIN");
    }

    /** POST /api/admin/cards/reissue. */
    private static String reissue(String sid) throws Exception {
        return adminCard("reissueCardOnReader", new Class<?>[]{String.class, String.class, String.class},
                sid, "admin", "ADMIN");
    }

    private static void assertSameKey(String modulusHex, String response) {
        assertSw("9000", response);
        assertEquals(new java.math.BigInteger(modulusHex, 16).toString(16),
                new java.math.BigInteger(1, bytes(response.substring(0, response.length() - 4))).toString(16));
    }

    private static String jsonText(String json, String key) {
        String start = "\"" + key + "\":\"";
        int from = json.indexOf(start) + start.length();
        return json.substring(from, json.indexOf('"', from));
    }

    private static void putProfile(FakeReader r, String info) {
        byte[] data = info.getBytes(StandardCharsets.UTF_8);
        assertSw("9000", hex(r.chip.processApdu(bytes(SELECT_CAMPUS))));
        assertSw("9000", hex(r.chip.processApdu(bytes("8010000006313233343536"))));
        assertSw("9000", hex(r.chip.processApdu(bytes("80200000" + String.format("%02X", data.length) + hex(data)))));
    }

    private static String profileRow() throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT full_name || '|' || dob || '|' || class_name || '|' "
                     + "|| department FROM cards WHERE student_id = '" + SID + "'");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getString(1) : "missing";
        }
    }

    private static void assertHas(String text, String... parts) {
        for (String part : parts) {
            if (!text.contains(part)) throw new AssertionError("expected " + part + " in " + text);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b & 0xFF));
        return sb.toString();
    }

    private static String row() throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT default_pin, training_score, "
                     + "attendance_count, card_locked, card_status FROM cards WHERE student_id = ?")) {
            ps.setString(1, SID);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return "missing";
                String[] v = new String[5];
                for (int i = 0; i < v.length; i++) v[i] = rs.getString(i + 1);
                return String.join("|", Arrays.asList(v));
            }
        }
    }

    private static void exec(String sql) throws Exception {
        try (Connection c = DatabaseManager.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.executeUpdate();
        }
    }

    private static Field field(String name) throws Exception {
        Field f = BridgeServer.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    private static String staffRole(String username) throws Exception {
        try (java.sql.Connection c = DatabaseManager.getConnection();
             java.sql.PreparedStatement ps = c.prepareStatement("SELECT role FROM admin_accounts WHERE username = ?")) {
            ps.setString(1, username);
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : "";
            }
        }
    }

    private static void assertTrue(String what, boolean ok) {
        if (!ok) throw new AssertionError("expected: " + what);
    }

    private static void assertSw(String sw, String response) {
        if (!response.endsWith(sw)) throw new AssertionError("expected SW " + sw + " but got " + response);
    }

    private static void assertEquals(String expected, String actual) {
        if (!expected.equals(actual)) throw new AssertionError("expected " + expected + " but got " + actual);
    }
}
