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
    private static VirtualSmartCardEmulator card;

    public static void main(String[] args) throws Exception {
        if (new File("bridge-server/data/smartcard.db").exists()) {
            throw new IllegalStateException("Refusing to run against an existing smartcard.db");
        }
        // The top-up checks below pay through the sandbox, which is off unless switched on
        new File("bridge-server/data").mkdirs();
        java.nio.file.Files.write(java.nio.file.Paths.get("bridge-server/data/payment-gateway.properties"),
                "sandbox.enabled=true\n".getBytes(StandardCharsets.UTF_8));
        DatabaseManager.initDatabase();
        field("dbInitialized").set(null, true);
        card = (VirtualSmartCardEmulator) field("virtualCard").get(null);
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
            VirtualSmartCardEmulator restarted = new VirtualSmartCardEmulator(true);
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertEquals(edited, text(hex(restarted.processApdu(bytes("8021000000")))));

            assertSw("63C4", hex(restarted.processApdu(bytes("80120000083939393939393939"))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006303030303030"))));
            restarted = new VirtualSmartCardEmulator(true);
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
                    "<<80 42 00 00 00",
                    ">>00 07 A1 20 90 00", ""));
            assertEquals("7", String.valueOf(log.size()));
            assertEquals(DebugShellLog.SYSTEM, log.get(0).applet);
            assertEquals("00 A4 → 6A 86", log.get(0).code());
            assertEquals("<< 00 A4 00 00 02 3F 00\n>> 6A 86", log.get(0).hex());
            assertEquals("<< 80 10 00 00 06 •• •• •• •• •• ••\n>> 63 C2", log.get(2).hex());
            assertEquals("<< 80 42 00 00 00\n>> 00 07 A1 20 90 00", log.get(6).hex());
            assertHas(log.get(1).result(), "thành công", "Còn 3 lần thử PIN", "Đã có hồ sơ");
            assertEquals(DebugShellLog.CAMPUS, log.get(2).applet);
            assertHas(log.get(2).result(), "còn 2 lần thử");
            assertHas(log.get(3).result(), "Thẻ bị khóa");
            assertEquals(DebugShellLog.WALLET, log.get(5).applet);
            assertHas(log.get(5).result(), "Thành công", "PIN hợp lệ");
            assertHas(log.get(6).result(), "Thành công", "500.000");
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
            newCard("123456", false);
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
            VirtualSmartCardEmulator restarted = new VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006303030303030"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertEquals(INFO, text(hex(restarted.processApdu(bytes("8021000000")))));
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_WALLET))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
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
            VirtualSmartCardEmulator restarted = new VirtualSmartCardEmulator(true);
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
            assertEquals("0|77|3|0|ACTIVE", row());
        });
        check("editing a card without a PIN keeps the stored PIN", () -> {
            newCard("654321", false);
            DatabaseManager.upsertCardAtomic(SID, "Renamed", "", "", "", "", false, 77, 3, "", "", "", false);
            assertEquals("0|77|3|0|ACTIVE", row());
        });
        check("a new card without a PIN gets the default PIN", () -> {
            newCard("", false);
            assertEquals("1|77|3|0|ACTIVE", row());
        });
        check("syncing a card while another unlocked card state is loaded keeps its lock", () -> {
            newCard("123456", true);
            card.activeCardId = SID;
            card.activeInfoUtf8 = INFO;
            card.adminLocked = false;
            card.pinTriesRemaining = 3;
            sync();
            assertEquals("1|77|3|1|PIN_LOCKED", row());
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

        check("replaying a recorded wallet receipt does not bring the old balance back", () -> {
            walletCard(500000);
            record("CREDIT", 100000, 600000, 1000);
            record("DEBIT", 90000, 510000, 1001);
            record("CREDIT", 100000, 600000, 1000);
            assertEquals("510000", balance());
            assertEquals("2", count("wallet_transactions"));
        });
        check("a late receipt is stored but does not replace a newer balance", () -> {
            walletCard(500000);
            record("DEBIT", 90000, 510000, 1001);
            record("CREDIT", 100000, 600000, 1000);
            assertEquals("510000", balance());
            assertEquals("2", count("wallet_transactions"));
        });
        check("two equal payments in the same second are both recorded", () -> {
            walletCard(500000);
            record("DEBIT", 10000, 490000, 1000);
            record("DEBIT", 10000, 480000, 1000);
            assertEquals("480000", balance());
            assertEquals("2", count("wallet_transactions"));
        });
        check("a receipt that continues the balance counts even when the phone clock is slow", () -> {
            walletCard(500000);
            record("CREDIT", 100000, 600000, 2000);
            record("DEBIT", 50000, 550000, 1500);
            assertEquals("550000", balance());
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
        check("there is no counter top-up: the endpoint, its console form and the opening balance are gone", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String before = balance();
            String chipBefore = String.valueOf(card.walletBalance);
            String admin = pukAdminToken();
            assertHas(http("POST", "/api/cards/topup", "{\"studentId\":\"" + SID
                    + "\",\"amount\":50000,\"walletPin\":\"123456\"}", admin), "404|");
            assertEquals(before, balance());
            assertEquals(chipBefore, String.valueOf(card.walletBalance));
            String html = (String) call("buildPcLoaderHtml");
            for (String gone : new String[]{"/api/cards/topup", "admShowTopup", "admDoTopup", "admIssueBalance", "initialBalance"}) {
                assertTrue("web console still has " + gone, !html.contains(gone));
            }
            // Edge: an old console page that still sends an opening balance gets an empty wallet, not free money
            exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(http("POST", "/api/admin/cards/issue", "{\"studentId\":\"" + SID
                    + "\",\"fullName\":\"Nguyễn Văn An\",\"dob\":\"15/08/2003\",\"className\":\"CT7C\",\"department\":\"CNTT\","
                    + "\"initialBalance\":120000,\"target\":\"VIRTUAL\"}", admin), "200|");
            assertEquals("0", balance());
            assertEquals("0", String.valueOf(card.walletBalance));
            assertEquals("0", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID
                    + "' AND tx_type = 'CREDIT'"));
        });
        check("a paid order credits the chip on the PC/SC reader and stores its receipt", () -> {
            FakeReader reader = insertChip(200000);
            String id = paidOrder(50000);
            assertHas(claim("123456"), "200|", id, "\"balanceAfter\":250000");
            assertEquals("250000", String.valueOf(reader.chip.walletBalance));
            assertEquals("250000", balance());
            assertEquals("1", count("wallet_transactions"));
            assertEquals("APPLIED", orderStatus(id));
        });
        check("a paid order with a missing or wrong wallet PIN changes nothing on the chip", () -> {
            FakeReader reader = insertChip(200000);
            String id = paidOrder(50000);
            for (String malformed : new String[]{"", "12345", "1234567"}) {
                assertHas(claim(malformed), "400|", "WALLET_PIN_REQUIRED");
            }
            assertEquals("3", String.valueOf(reader.chip.walletPinTries));
            assertHas(claim("000000"), "403|", "WALLET_PIN_WRONG");
            assertEquals("200000", String.valueOf(reader.chip.walletBalance));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertEquals("PAID", orderStatus(id));
        });
        check("a paid order is not put on a chip that is not the registered card of the student", () -> {
            FakeReader reader = insertChip(200000);
            String id = paidOrder(50000);
            storeForeignKey(SID);
            assertHas(claim("123456"), "409|", "CARD_NOT_ON_READER");
            assertEquals("200000", String.valueOf(reader.chip.walletBalance));
            assertEquals("500000", balance());
            assertEquals("PAID", orderStatus(id));
        });
        check("a paid order whose credit loses the reader is unknown, then credited once when the card is back", () -> {
            FakeReader reader = insertChip(200000);
            String id = paidOrder(50000);
            reader.failAtIns = 0x40;
            assertHas(claim("123456"), "502|", "RESULT_UNKNOWN");
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertEquals("UNKNOWN", orderStatus(id));
            reader.failAtIns = -1;
            insert(reader);
            assertHas(claim("123456"), "200|", id);
            assertEquals("250000", String.valueOf(reader.chip.walletBalance));
            assertEquals("APPLIED", orderStatus(id));
            assertHas(claim("123456"), "200|", "Không có khoản");
            assertEquals("250000", String.valueOf(reader.chip.walletBalance));
        });
        check("a command lost by the reader is not run on the virtual card instead", () -> {
            FakeReader reader = insertChip(200000);
            card.walletAppletSelected = true;
            card.walletPinValidated = true;
            card.walletTransactionAuthorized = true;
            int before = card.walletBalance;
            reader.failAtIns = 0x41;
            Method m = BridgeServer.class.getDeclaredMethod("transmitApdu", byte[].class);
            m.setAccessible(true);
            assertEquals("6F00", hex((byte[]) m.invoke(null, (Object) bytes("80410000080000271000000064"))));
            assertEquals(String.valueOf(before), String.valueOf(card.walletBalance));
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
            FakeReader r = insertChip(0);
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
            insertChip(0);
            assertSw("9000", phone(SELECT_CAMPUS));
            assertSw("63C2", phone("8010000006393939393939"));
            assertSw("63C1", phone("8010000006393939393939"));
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));
            assertSw("6983", phone("8010000006393939393939"));
            assertEquals("PIN_LOCKED", DatabaseManager.getCardStatus(SID));
            assertTrue("card_locked", DatabaseManager.isCardLocked(SID));
        });
        check("a chip that is already locked when it is put on the reader is shown as locked until its PUK unlock", () -> {
            FakeReader r = insertChip(0);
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
            FakeReader r = insertChip(0);
            assertSw("9000", phone(SELECT_WALLET));
            for (int i = 0; i < 3; i++) phone("8010000006393939393939");
            assertSw("6983", phone("8010000006393939393939"));
            assertSw("9000", phone(SELECT_CAMPUS));
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));

            storeForeignKey(SID);
            r.chip.pinTriesRemaining = 0;
            insert(r);
            assertEquals("ACTIVE", DatabaseManager.getCardStatus(SID));

            r = insertChip(0);
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            r.chip.pinTriesRemaining = 0;
            insert(r);
            assertEquals("REVOKED", DatabaseManager.getCardStatus(SID));
        });
        check("PC station stops when the PC/SC card is removed instead of using the virtual card", () -> {
            FakeReader r = insertChip(0);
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
            FakeReader r = insertChip(0);
            putProfile(r, INFO);
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertHas(reader("CHANGE_PIN", "123456", "246810", ""), "\"success\":false", "thu hồi");
            assertHas(reader("READ", "123456", "", ""), "\"success\":true");
        });
        check("the server names the student whose chip is on the reader, not the virtual card", () -> {
            FakeReader r = insertChip(0);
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
            insertChip(0);
            exec("DELETE FROM cards WHERE student_id = 'TEST02'");
            DatabaseManager.upsertCardAtomic("TEST02", "B", "01/01/2003", "CT7C", "CNTT", "123456", false, 77, 3,
                    "", "", "", true);
            DatabaseManager.updateCardPublicKey("TEST02", DatabaseManager.getCardPublicKey(SID).modulusHex, "010001");
            assertEquals("", (String) call("readerStudentId"));
            exec("DELETE FROM cards WHERE student_id = 'TEST02'");
            assertEquals(SID, (String) call("readerStudentId"));
        });
        check("after the chip is taken out the reader is empty until staff mount a card", () -> {
            FakeReader r = insertChip(0);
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
            FakeReader r = insertChip(0);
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
            insertChip(0);
            assertEquals("6700", phone("8010"));
            assertEquals(SID, (String) call("readerStudentId"));
        });
        check("mounting, issuing and reissuing need the right chip and leave the virtual card alone", () -> {
            FakeReader r = insertChip(0);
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
        check("writing a student onto a blank chip gives it their profile, photo, balance and new keys", () -> {
            for (int dbBalance : new int[]{120000, 500000, 700000, 0}) {
                FakeReader r = insertBlankChip(dbBalance);
                byte[] photo = new byte[500];
                Arrays.fill(photo, (byte) 7);
                DatabaseManager.saveCardAvatarBase64(SID, java.util.Base64.getEncoder().encodeToString(photo));
                String oldKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
                assertHas(writeBlank(SID), "200|", "\"written\":true");
                assertEquals(String.valueOf(dbBalance), String.valueOf(r.chip.walletBalance));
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
            assertEquals("500000", String.valueOf(r.chip.walletBalance));
            assertEquals(oldKey, DatabaseManager.getCardPublicKey(SID).modulusHex);
        });
        check("a chip lost while it is written keeps the old card valid and can be written again", () -> {
            for (int ins : new int[]{0x20, 0x22, 0x13, 0x42, 0x41}) {
                FakeReader r = insertBlankChip(120000);
                String oldKey = DatabaseManager.getCardPublicKey(SID).modulusHex;
                r.failAtIns = ins;
                assertHas(writeBlank(SID), "502|", "\"written\":false");
                assertEquals(oldKey, DatabaseManager.getCardPublicKey(SID).modulusHex);
                r.failAtIns = -1;
                insert(r);
                assertHas(writeBlank(SID), "200|");
                assertEquals("120000", String.valueOf(r.chip.walletBalance));
            }
        });
        check("a chip issued from the app gets the stored balance, another chip is left alone", () -> {
            FakeReader r = insertBlankChip(120000);
            String chipKey = pcsc().campusModulusHex();
            assertEquals("null", setNewChipBalance(DatabaseManager.getCardPublicKey(SID).modulusHex, 50000));
            assertEquals("null", setNewChipBalance("", 50000));
            assertEquals("500000", String.valueOf(r.chip.walletBalance));
            assertEquals("null", setNewChipBalance(chipKey, 50000));
            assertEquals("50000", String.valueOf(r.chip.walletBalance));
            changeChipPin(r, "00A404000AA00000006203010C070100");
            assertHas(setNewChipBalance(chipKey, 60000), "PIN mặc định");
            assertEquals("50000", String.valueOf(r.chip.walletBalance));
        });
        check("a script run on the chip does not change the virtual card", () -> {
            FakeReader r = insertChip(0);
            card.loadBlankForIssuance("NEW001", "NEW001|A|15/08/2003|CT7C|CNTT", "123456", false);
            Method m = BridgeServer.class.getDeclaredMethod("loadScrScript", String.class);
            m.setAccessible(true);
            assertHas(String.valueOf(m.invoke(null, "00 A4 04 00 0A A0 00 00 00 62 03 01 0C 06 01 00;")), "SW=9000");
            assertTrue("still being issued", card.ephemeralIssuance);
            assertTrue("no DB row", DatabaseManager.getCardStatus("NEW001") == null);
        });
        check("PC station proves a card genuine with a fresh RSA challenge and no PIN", () -> {
            FakeReader r = insertChip(0);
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
            FakeReader r = insertChip(0);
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
            FakeReader r = insertChip(0);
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
            assertHas(html, "id='tab-staff'", "id='tab-btn-staff'", "/api/admin/accounts");
            assertHas(html, "id='tab-manage'", "id='tab-issue'", "id='tab-audit'",
                    "id='tab-btn-manage'", "id='btnWebChangePw'",
                    "/api/admin/cards/issue", "/api/admin/cards/update", "/api/admin/cards/puk",
                    "/api/admin/cards/reissue", "/api/cards/revoke",
                    "/api/cards/detail", "/api/audit-logs",
                    "/api/admin/change-password", "UNLOCK_WALLET");
            assertHas(html, "if(role==='ADMIN') return ['cards','manage','issue','audit','chip'");
            for (String gone : new String[]{"SUPER_ADMIN", "CARD_ADMIN"}) {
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
                    "id='zone-PHONE'", "id='zone-COUNTER'", "id='zone-POS'", "/api/simulator/pos-pay", "draggable='true'", "Áp vào điện thoại", "Đặt lên đầu đọc quầy", "Đang chờ thẻ");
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
            insertChip(0);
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
            insertChip(0);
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
        check("a restart keeps every staff account and only renames the two old admin roles", () -> {
            try (java.sql.Connection c = DatabaseManager.getConnection();
                 java.sql.Statement st = c.createStatement()) {
                st.executeUpdate("DELETE FROM admin_accounts WHERE username IN ('old_sa','old_ca','thuthu','old_lib','old_fin','old_odd')");
                for (String[] acc : new String[][]{{"old_sa", "SUPER_ADMIN"}, {"old_ca", "CARD_ADMIN"},
                        {"thuthu", "LECTURER"}, {"old_lib", "LIBRARIAN"}, {"old_fin", "FINANCE"}, {"old_odd", "JANITOR"}}) {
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
            assertEquals("LECTURER", staffRole("thuthu"));
            assertEquals("LIBRARIAN", staffRole("old_lib"));
            assertEquals("FINANCE", staffRole("old_fin"));
            assertEquals("JANITOR", staffRole("old_odd"));
            exec("DELETE FROM admin_accounts WHERE username IN ('old_sa','old_ca','thuthu','old_lib','old_fin','old_odd')");
        });
        check("the admin creates a staff account whose temporary password must be changed first", () -> {
            exec("DELETE FROM admin_accounts WHERE username IN ('gv.an', 'gv.an2')");
            String admin = pukAdminToken();
            String created = staffPost(admin, "CREATE", "gv.an", "\"fullName\":\"Nguyễn Văn An\",\"role\":\"LECTURER\"");
            assertHas(created, "200|", "\"ok\":true");
            String temp = between(created, "\"tempPassword\":\"", "\"");
            String list = http("GET", "/api/admin/accounts", null, admin);
            assertHas(list, "200|", "\"username\":\"gv.an\"", "\"mustChangePassword\":true");
            assertTrue("no password or hash in the list", !list.contains(temp) && !list.contains("pbkdf2") && !list.contains("salt"));
            String login = staffLogin("gv.an", temp);
            assertHas(login, "200|", "\"mustChangePassword\":true", "\"role\":\"LECTURER\"");
            String token = "Bearer " + between(login, "\"token\":\"", "\"");
            assertHas(http("GET", "/api/student/email?studentId=" + SID, null, token), "403|");
            assertHas(http("GET", "/api/auth/me", null, token), "200|", "\"mustChangePassword\":true");
            assertHas(http("POST", "/api/admin/change-password", "{\"oldPassword\":\"" + temp + "\",\"newPassword\":\"" + temp + "\"}", token), "400|");
            assertHas(http("POST", "/api/admin/change-password", "{\"oldPassword\":\"" + temp + "\",\"newPassword\":\"Rieng-2026\"}", token), "200|");
            assertHas(staffLogin("gv.an", "Rieng-2026"), "200|", "\"mustChangePassword\":false");
            // Edge: the same name in capitals is the same account
            assertHas(staffPost(admin, "CREATE", "GV.An", "\"fullName\":\"Trùng Tên\",\"role\":\"FINANCE\""), "409|");
            assertHas(staffPost(admin, "CREATE", "gv.an2", "\"fullName\":\"Sai Vai\",\"role\":\"JANITOR\""), "400|");
            assertHas(staffPost(admin, "CREATE", "a b", "\"fullName\":\"Sai Tên\",\"role\":\"FINANCE\""), "400|");
            assertHas(staffPost(admin, "CREATE", "gv.an2", "\"fullName\":\" \",\"role\":\"FINANCE\""), "400|");
        });
        check("the librarian runs the library counter and the finance officer the bank screen, not each other's", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String[][] library = {{"GET", "/api/library/status"}, {"GET", "/api/library/requests"}, {"POST", "/api/library/copies"},
                    {"POST", "/api/library/kiosk-transact"}, {"POST", "/api/library/requests/approve"}, {"POST", "/api/library/requests/reject"}};
            String[][] finance = {{"GET", "/api/admin/refunds"}, {"GET", "/api/admin/bank-transactions"},
                    {"POST", "/api/admin/refunds"}, {"POST", "/api/admin/bank-transactions"}, {"GET", "/api/wallet/merchant-qr"}};
            String librarian = staffToken("LIBRARIAN"), officer = staffToken("FINANCE"), lecturer = staffToken("LECTURER");
            for (String[] c : library) {
                String body = "POST".equals(c[0]) ? "{}" : null;
                String own = http(c[0], c[1], body, librarian);
                assertTrue("librarian on " + c[1] + ": " + own, !own.startsWith("401|") && !own.contains("\"FORBIDDEN\""));
                if (body == null) assertHas(own, "200|");
                for (String other : new String[]{officer, lecturer, devToken()}) assertHas(http(c[0], c[1], body, other), "403|", "FORBIDDEN");
            }
            for (String[] c : finance) {
                String body = "POST".equals(c[0]) ? "{}" : null;
                String own = http(c[0], c[1], body, officer);
                assertTrue("finance on " + c[1] + ": " + own, !own.startsWith("401|") && !own.contains("\"FORBIDDEN\""));
                if (body == null) assertHas(own, "200|");
                for (String other : new String[]{librarian, lecturer, devToken()}) assertHas(http(c[0], c[1], body, other), "403|", "FORBIDDEN");
            }
            // The officer confirms with their own password; an unknown transfer is then what stops the action
            String close = "{\"txnId\":\"NO-SUCH-TXN\",\"way\":\"OTHER\",\"note\":\"kiem tra vai tro\",\"adminPassword\":\"";
            assertHas(http("POST", "/api/admin/bank-transactions", close + "wrong\"}", officer), "403|");
            assertHas(http("POST", "/api/admin/bank-transactions", close + "Staff-Pass-1\"}", officer), "404|");
            // Edge: a librarian reads the request list but cannot borrow in a student's name
            assertHas(http("POST", "/api/library/requests", "{}", librarian), "403|");
        });
        check("a lecturer runs attendance for the courses assigned to them and no other", () -> {
            long now = System.currentTimeMillis() / 1000L;
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room, semester) VALUES "
                    + "('ROLE01', 'Mon cua toi', 'Cu', 'P1', 'HK1'), ('ROLE02', 'Mon nguoi khac', 'Cu', 'P2', 'HK1')");
            String admin = pukAdminToken();
            String lecturer = staffToken("LECTURER");
            String assign = "{\"courseCode\":\"ROLE01\",\"username\":\"staff_lecturer\"}";
            assertEquals("200|[]", http("GET", "/api/courses", null, lecturer));
            assertHas(http("POST", "/api/admin/courses/lecturer", assign, lecturer), "403|");
            assertHas(http("POST", "/api/admin/courses/lecturer", assign, null), "401|");
            assertHas(http("POST", "/api/admin/courses/lecturer", assign, admin), "200|");
            String own = http("GET", "/api/courses", null, lecturer);
            assertTrue("own course only: " + own, own.contains("ROLE01") && !own.contains("ROLE02"));
            assertHas(http("GET", "/api/courses", null, admin), "\"lecturerUsername\":\"staff_lecturer\"", "ROLE02");
            String open = http("GET", "/api/courses", null, null);
            assertTrue("the app sees every course but no account name", open.contains("ROLE02") && !open.contains("lecturerUsername"));

            int mine = DatabaseManager.openAttendanceSession("ROLE01", 10, 20).id;
            int other = openTestSession("ROLE02", now).id;
            String list = http("GET", "/api/attendance/sessions", null, lecturer);
            assertTrue("own sessions only: " + list, list.contains("ROLE01") && !list.contains("ROLE02"));
            for (String path : new String[]{"/api/attendance/sessions/roster", "/api/attendance/session-qr"}) {
                assertHas(http("GET", path + "?sessionId=" + mine, null, lecturer), "200|");
                assertHas(http("GET", path + "?sessionId=" + other, null, lecturer), "403|", "NOT_YOUR_COURSE");
                assertHas(http("GET", path + "?sessionId=" + other, null, admin), "200|");
                for (String role : new String[]{"LIBRARIAN", "FINANCE"}) {
                    assertHas(http("GET", path + "?sessionId=" + mine, null, staffToken(role)), "403|", "FORBIDDEN");
                }
            }
            assertHas(http("POST", "/api/attendance/sessions/close", "{\"sessionId\":" + other + "}", lecturer), "403|", "NOT_YOUR_COURSE");
            assertEquals("OPEN", DatabaseManager.getAttendanceSessionById(other).status);
            assertHas(http("POST", "/api/attendance/sessions/close", "{\"sessionId\":" + mine + "}", lecturer), "200|", "\"closed\":true");
            assertHas(http("POST", "/api/attendance/sessions", "{\"courseCode\":\"ROLE02\"}", lecturer), "403|", "NOT_YOUR_COURSE");
            assertHas(http("POST", "/api/attendance/sessions", "{\"courseCode\":\"ROLE01\"}", lecturer), "200|", "\"opened\":true");

            // Edge: taking the course away works on the session that is still logged in
            assertHas(http("POST", "/api/admin/courses/lecturer", "{\"courseCode\":\"ROLE01\",\"username\":\"\"}", admin), "200|");
            assertHas(http("POST", "/api/attendance/sessions", "{\"courseCode\":\"ROLE01\"}", lecturer), "403|");
            staffToken("FINANCE");
            assertHas(http("POST", "/api/admin/courses/lecturer", "{\"courseCode\":\"ROLE01\",\"username\":\"staff_finance\"}", admin), "400|");
            assertHas(http("POST", "/api/admin/courses/lecturer", "{\"courseCode\":\"NOPE\",\"username\":\"staff_lecturer\"}", admin), "404|");
            // Edge: an account that stops being a lecturer keeps no course for later
            assertHas(http("POST", "/api/admin/courses/lecturer", assign, admin), "200|");
            assertHas(staffPost(admin, "SET_ROLE", "staff_lecturer", "\"role\":\"FINANCE\""), "200|");
            assertTrue("course still linked", !DatabaseManager.isCourseLecturer("ROLE01", "staff_lecturer"));
            exec("DELETE FROM attendance_sessions WHERE course_code IN ('ROLE01', 'ROLE02')");
            exec("DELETE FROM courses WHERE course_code IN ('ROLE01', 'ROLE02')");
        });
        check("every staff endpoint refuses each role that does not do that job", () -> {
            String[] roles = {"ADMIN", "LECTURER", "LIBRARIAN", "FINANCE", "DEV"};
            java.util.Map<String, String> tokens = new java.util.LinkedHashMap<>();
            for (String role : roles) tokens.put(role, "DEV".equals(role) ? devToken() : "ADMIN".equals(role) ? pukAdminToken() : staffToken(role));
            // method, path, roles that may use it
            String[][] matrix = {
                    {"GET", "/api/admin/accounts", "ADMIN"}, {"POST", "/api/admin/accounts", "ADMIN"},
                    {"POST", "/api/admin/courses/lecturer", "ADMIN"}, {"GET", "/api/audit-logs", "ADMIN"}, {"GET", "/api/db-summary", "ADMIN"},
                    {"POST", "/api/cards/revoke", "ADMIN"}, {"POST", "/api/cards/write-blank", "ADMIN"},
                    {"GET", "/api/cards/detail?studentId=" + SID, "ADMIN"},
                    {"GET", "/api/attendance/sessions", "ADMIN LECTURER"}, {"POST", "/api/attendance/sessions", "ADMIN LECTURER"},
                    {"POST", "/api/attendance/sessions/close", "ADMIN LECTURER"},
                    {"GET", "/api/attendance/sessions/roster?sessionId=0", "ADMIN LECTURER"},
                    {"GET", "/api/attendance/session-qr?sessionId=0", "ADMIN LECTURER"},
                    {"GET", "/api/library/status", "ADMIN LIBRARIAN"}, {"GET", "/api/library/requests", "ADMIN LIBRARIAN"},
                    {"POST", "/api/library/copies", "ADMIN LIBRARIAN"}, {"POST", "/api/library/kiosk-transact", "ADMIN LIBRARIAN"},
                    {"POST", "/api/library/requests/approve", "ADMIN LIBRARIAN"}, {"POST", "/api/library/requests/reject", "ADMIN LIBRARIAN"},
                    {"GET", "/api/admin/refunds", "ADMIN FINANCE"}, {"POST", "/api/admin/refunds", "ADMIN FINANCE"},
                    {"GET", "/api/admin/bank-transactions", "ADMIN FINANCE"}, {"POST", "/api/admin/bank-transactions", "ADMIN FINANCE"},
                    {"GET", "/api/wallet/merchant-qr", "ADMIN FINANCE"},
                    {"GET", "/api/db/tables", "DEV"}, {"POST", "/api/db/query", "DEV"}, {"GET", "/api/chip/dump", "DEV"},
            };
            StringBuilder wrong = new StringBuilder();
            for (String[] row : matrix) {
                String body = "POST".equals(row[0]) ? "{}" : null;
                String anonymous = http(row[0], row[1], body, null);
                if (!anonymous.startsWith("401|")) wrong.append("\nno login ").append(row[1]).append(": ").append(anonymous);
                for (String role : roles) {
                    String r = http(row[0], row[1], body, tokens.get(role));
                    boolean refused = r.startsWith("403|") && r.contains("\"FORBIDDEN\"");
                    boolean allowed = Arrays.asList(row[2].split(" ")).contains(role);
                    if (refused == allowed || r.startsWith("401|")) wrong.append("\n").append(role).append(" ").append(row[0]).append(" ").append(row[1]).append(": ").append(r, 0, Math.min(160, r.length()));
                }
            }
            assertTrue("wrong access:" + wrong, wrong.length() == 0);
        });
        check("locking an account, changing its role or resetting its password ends its sessions at once", () -> {
            String admin = pukAdminToken();
            String token = staffToken("LIBRARIAN");
            assertHas(staffPost(admin, "LOCK", "staff_librarian", ""), "200|");
            assertHas(http("GET", "/api/auth/me", null, token), "401|");
            assertHas(staffLogin("staff_librarian", "Staff-Pass-1"), "401|");
            assertHas(staffPost(admin, "UNLOCK", "staff_librarian", ""), "200|");
            token = "Bearer " + between(staffLogin("staff_librarian", "Staff-Pass-1"), "\"token\":\"", "\"");
            assertHas(staffPost(admin, "SET_ROLE", "staff_librarian", "\"role\":\"FINANCE\""), "200|");
            assertHas(http("GET", "/api/auth/me", null, token), "401|");
            String login = staffLogin("staff_librarian", "Staff-Pass-1");
            assertHas(login, "200|", "\"role\":\"FINANCE\"");
            token = "Bearer " + between(login, "\"token\":\"", "\"");
            String reset = staffPost(admin, "RESET_PASSWORD", "staff_librarian", "");
            assertHas(reset, "200|", "tempPassword");
            assertHas(http("GET", "/api/auth/me", null, token), "401|");
            assertHas(staffLogin("staff_librarian", "Staff-Pass-1"), "401|");
            assertHas(staffLogin("staff_librarian", between(reset, "\"tempPassword\":\"", "\"")), "200|", "\"mustChangePassword\":true");
            // Edge: another account's session is untouched
            assertHas(http("GET", "/api/auth/me", null, admin), "200|");
            assertHas(staffPost(admin, "LOCK", "nobody_here", ""), "404|");
        });
        check("only an admin with their own password manages accounts, and never locks out the last admin", () -> {
            for (String role : new String[]{"LECTURER", "LIBRARIAN", "FINANCE", "DEV"}) {
                assertHas(http("GET", "/api/admin/accounts", null, staffToken(role)), "403|");
                assertHas(staffPost(staffToken(role), "LOCK", "admin", ""), "403|", "FORBIDDEN");
            }
            assertHas(http("GET", "/api/admin/accounts", null, null), "401|");
            String admin = pukAdminToken();
            assertHas(http("POST", "/api/admin/accounts", "{\"action\":\"LOCK\",\"username\":\"staff_finance\",\"adminPassword\":\"wrong\"}", admin), "403|");
            assertHas(staffLogin("staff_finance", "Staff-Pass-1"), "200|");
            assertHas(staffPost(admin, "LOCK", "PUK_adm", ""), "409|");
            assertHas(staffPost(admin, "SET_ROLE", "puk_adm", "\"role\":\"DEV\""), "409|");
            // Edge: two admins demoting each other at once; whoever is last stays
            exec("UPDATE admin_accounts SET disabled = 1 WHERE role = 'ADMIN' AND username != 'puk_adm'");
            try {
                assertTrue("last admin locked", !DatabaseManager.updateStaffAccount("puk_adm", "LOCK", null, null).ok);
                assertTrue("last admin demoted", !DatabaseManager.updateStaffAccount("puk_adm", "SET_ROLE", "DEV", null).ok);
                assertEquals("ADMIN", staffRole("puk_adm"));
            } finally {
                exec("UPDATE admin_accounts SET disabled = 0");
            }
        });
        check("an account of a known staff role logs in and one of an unknown role cannot", () -> {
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
            assertTrue("a lecturer logs in", DatabaseManager.authenticateAdmin("new_adm", "secret1") != null);
            exec("UPDATE admin_accounts SET role = 'JANITOR' WHERE username = 'new_adm'");
            assertTrue("an unknown role is refused", DatabaseManager.authenticateAdmin("new_adm", "secret1") == null);
            exec("DELETE FROM admin_accounts WHERE username = 'new_adm'");
        });
        check("lecturer, librarian and finance accounts see no student data outside their job", () -> {
            String[][] closed = {{"GET", "/api/db-summary"}, {"GET", "/api/audit-logs"}, {"GET", "/api/cards/detail?studentId=" + SID},
                    {"POST", "/api/cards/write-blank"}, {"POST", "/api/cards/revoke"}, {"POST", "/api/admin/cards/issue"}, {"POST", "/api/reader/card"},
                    {"GET", "/api/student/email?studentId=" + SID}, {"GET", "/api/attendance"},
                    {"GET", "/api/attendance/active-sessions?studentId=" + SID}, {"GET", "/api/wallet"},
                    {"POST", "/api/wallet"}, {"POST", "/api/books"}, {"POST", "/api/attendance/checkin"},
                    {"POST", "/api/attendance/precheck"}, {"GET", "/api/db/tables"}, {"GET", "/api/apdu/logs"}};
            newCard("123456", false);
            mount(SID, INFO);
            for (String role : new String[]{"LECTURER", "LIBRARIAN", "FINANCE"}) {
                String token = staffToken(role);
                assertHas(http("GET", "/api/auth/me", null, token), "200|", "\"role\":\"" + role + "\"");
                for (String[] c : closed) {
                    String body = "POST".equals(c[0]) ? "{\"studentId\":\"" + SID + "\",\"sessionId\":1,\"method\":\"CARD_READER\"}" : null;
                    String res = http(c[0], c[1], body, token);
                    assertTrue(role + " on " + c[0] + " " + c[1] + ": " + res.substring(0, Math.min(140, res.length())), res.startsWith("403|"));
                }
                // Edge: reading the profile of the card on the reader is a card command, not a staff function
                assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8021000000\"}", token), "403|", "FORBIDDEN");
            }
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

            Method mBuild = BridgeServer.class.getDeclaredMethod("buildCanonicalWalletReceipt",
                    byte.class, int.class, int.class, int.class);
            mBuild.setAccessible(true);
            byte[] receiptPayload = (byte[]) mBuild.invoke(null, (byte) 0x40, 1000, 501000, 1000);
            Signature ws = Signature.getInstance("SHA1withRSA");
            ws.initSign(reader.chip.walletRsaKeyPair.getPrivate());
            ws.update(receiptPayload);
            Method mWal = BridgeServer.class.getDeclaredMethod("verifyWalletReceiptOnServer",
                    String.class, boolean.class, int.class, int.class, long.class, String.class);
            mWal.setAccessible(true);
            assertTrue("wallet sig rejected",
                    !(Boolean) mWal.invoke(null, SID, true, 1000, 501000, 1000L, hex(ws.sign())));
            assertEquals(registeredWallet, DatabaseManager.getWalletPublicKey(SID).modulusHex);
        });
        check("updateBookLoan does not auto-create an unknown student card", () -> {
            exec("DELETE FROM cards WHERE student_id = 'UNKNOWN_BOOK_SID'");
            assertTrue("rejected unknown student",
                    !DatabaseManager.updateBookLoan(0x0102, "UNKNOWN_BOOK_SID", "Book", "Author", true, 1000L, "00"));
            assertTrue("no card created", DatabaseManager.getCardStatus("UNKNOWN_BOOK_SID") == null);
        });
        check("replayed wallet receipt does not overwrite existing description", () -> {
            walletCard(500000);
            assertTrue("recorded initial",
                    DatabaseManager.recordWalletTransaction(SID, "CREDIT", 10000, 510000, "Original Note", 2000L, "sig-orig", true));
            assertTrue("replay returned true",
                    DatabaseManager.recordWalletTransaction(SID, "CREDIT", 10000, 510000, "Tampered Note", 2000L, "sig-fake", true));
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement("SELECT description FROM wallet_transactions WHERE student_id = ?")) {
                ps.setString(1, SID);
                try (ResultSet rs = ps.executeQuery()) {
                    assertTrue("row exists", rs.next());
                    assertEquals("Original Note", rs.getString(1));
                }
            }
        });
        check("only finance and admin staff can put a charge on the POS, and only from the server's merchants and limits", () -> {
            resetPos();
            walletCard(500000);
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 25000), null), "401|");
            for (String role : new String[]{"LIBRARIAN", "LECTURER"}) {
                assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 25000), staffToken(role)), "403|");
                assertHas(http("GET", "/api/wallet/pos-charge", null, staffToken(role)), "403|");
            }
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 25000), devToken()), "403|");
            String officer = staffToken("FINANCE");
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("MY_SHOP", 25000), officer), "400|", "INVALID_MERCHANT");
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 0), officer), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", -5000), officer), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 25500), officer), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("CANTEEN_A", 10_001_000), officer), "400|", "INVALID_AMOUNT");
            assertHas(http("POST", "/api/wallet/pos-charge", "{\"action\":\"JUMP\"}", officer), "400|", "BAD_ACTION");
            String started = http("POST", "/api/wallet/pos-charge",
                    "{\"action\":\"START\",\"merchantCode\":\"CANTEEN_A\",\"amount\":25000,\"note\":\"Cơm <b>trưa</b>\"}", officer);
            assertHas(started, "200|", "\"status\":\"WAITING\"", "\"amount\":25000", "\"note\":\"Cơm  b trưa /b\"");
            // Edge: one charge at a time; the admin cannot stack a second one either
            assertHas(http("POST", "/api/wallet/pos-charge", posStartBody("PARKING", 5000), pukAdminToken()), "409|", "POS_BUSY");
            assertHas(http("GET", "/api/simulator/cards", null, null), "\"pos\":{\"id\":\"", "\"waits\":{\"POS\":");
            assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_CHARGE_STARTED'"));
            // Only a charge opens a wait on the POS, never the phone app
            assertHas(http("POST", "/api/card-wait", "{\"slot\":\"POS\",\"action\":\"START\",\"purpose\":\"Thu\"}", null), "403|", "POS_WAIT_BY_CHARGE");
            String id = between(started, "\"id\":\"", "\"");
            assertHas(http("POST", "/api/wallet/pos-charge", "{\"action\":\"CANCEL\",\"chargeId\":\"" + id + "\"}", officer),
                    "200|", "\"status\":\"CANCELLED\"");
            assertHas(http("POST", "/api/wallet/pos-charge", "{\"action\":\"CANCEL\",\"chargeId\":\"" + id + "\"}", officer), "409|", "POS_CHARGE_CLOSED");
            assertHas(posPayHttp(id, "123456"), "409|", "NO_POS_CHARGE");
        });
        check("a card on the POS pays the charge with its wallet PIN and a receipt signed by its own wallet key", () -> {
            resetPos();
            walletCard(500000);
            mount(SID, INFO);
            http("POST", "/api/simulator/remove", "{}", null);
            String officer = staffToken("FINANCE");
            String id = posStart(officer, "CANTEEN_A", 25000);
            // No card yet, or the card on the phone instead of the POS: nothing is charged
            assertHas(posPayHttp(id, "123456"), "409|", "CARD_NOT_ON_POS");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"PHONE\"}", null), "200|");
            assertHas(posPayHttp(id, "123456"), "409|", "CARD_NOT_ON_POS");
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null), "200|", "\"slot\":\"POS\"");
            // The PIN goes with the charge it was typed for
            assertHas(posPayHttp("000000000000", "123456"), "409|", "CHARGE_CHANGED");
            assertHas(posPayHttp(id, "12345"), "400|", "WALLET_PIN_REQUIRED");
            assertEquals("500000", String.valueOf(card.walletBalance));
            String paid = posPayHttp(id, "123456");
            assertHas(paid, "200|", "Thanh toán thành công", "\"status\":\"PAID\"");
            assertTrue("the POS shows no balance or PIN", !paid.contains("balanceAfter") && !paid.contains("123456"));
            assertEquals("475000", String.valueOf(card.walletBalance));
            assertEquals("475000", balance());
            assertEquals("DEBIT|25000|500000|475000|Căng-tin Học viện Khu A", query("SELECT tx_type || '|' || amount || '|' || balance_before || '|' || balance_after || '|' || counterparty "
                    + "FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            assertEquals("1", query("SELECT verified_by_server FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_CHARGE_PAID' AND target_student_id = '" + SID + "'"));
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "200|", "\"status\":\"PAID\"",
                    "\"studentId\":\"" + SID + "\"", "\"balanceAfter\":475000");
            // The card left the POS: the same PIN cannot pay again, nor pay a new charge without a new tap
            assertEquals("", (String) call("readerStudentId"));
            assertHas(posPayHttp(id, "123456"), "409|", "NO_POS_CHARGE");
            String next = posStart(officer, "PARKING", 5000);
            assertHas(posPayHttp(next, "123456"), "409|", "CARD_NOT_ON_POS");
            assertEquals("475000", String.valueOf(card.walletBalance));
            assertTrue("the wallet page still carries no balances", !http("GET", "/api/simulator/cards", null, null).contains("walletBalance"));
        });
        check("the wallet state the app polls shows a POS payment at once, only to the card's own student", () -> {
            resetPos();
            walletCard(500000);
            mount(SID, INFO);
            http("POST", "/api/simulator/remove", "{}", null);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String path = "/api/wallet/state?studentId=" + SID;
            String before = http("GET", path, null, own);
            assertHas(before, "200|", "\"studentId\":\"" + SID + "\"", "\"balance\":500000");
            String lastBefore = between(before, "\"lastTxId\":", "}");
            String id = posStart(staffToken("FINANCE"), "CANTEEN_A", 25000);
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null), "200|");
            assertHas(posPayHttp(id, "123456"), "200|", "\"status\":\"PAID\"");
            String after = http("GET", path, null, own);
            assertHas(after, "200|", "\"balance\":475000");
            String lastAfter = between(after, "\"lastTxId\":", "}");
            assertTrue("the newest transaction id moves on: " + lastBefore + " -> " + lastAfter,
                    Long.parseLong(lastAfter) > Long.parseLong(lastBefore));
            // Edge: the state is the student's own; another session, or none, gets nothing
            assertHas(http("GET", path, null, "Bearer " + BridgeServer.newStudentSession("OTHER01")), "403|", "FORBIDDEN");
            assertHas(http("GET", path, null, null), "401|");
            assertHas(http("GET", "/api/wallet/state?studentId=NOSUCH1", null, pukAdminToken()), "404|", "CARD_NOT_FOUND");
            assertHas(http("POST", path, "{}", own), "405|");
        });
        check("a wrong wallet PIN or a short balance on the POS takes no money, and three wrong PINs close the charge", () -> {
            resetPos();
            walletCard(20000);
            mount(SID, INFO);
            String officer = staffToken("FINANCE");
            String id = posStart(officer, "CANTEEN_A", 25000);
            http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null);
            assertHas(posPayHttp(id, "123456"), "409|", "INSUFFICIENT_FUNDS");
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "\"status\":\"WAITING\"");
            http("POST", "/api/wallet/pos-charge", "{\"action\":\"CANCEL\",\"chargeId\":\"" + id + "\"}", officer);
            id = posStart(officer, "CANTEEN_A", 5000);
            http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null);
            assertHas(posPayHttp(id, "000000"), "403|", "WALLET_PIN_WRONG");
            assertHas(posPayHttp(id, "000000"), "403|", "WALLET_PIN_WRONG");
            // Edge: the third wrong PIN locks the wallet on the card, and the charge is closed with it
            assertHas(posPayHttp(id, "000000"), "403|");
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "\"status\":\"REJECTED\"");
            assertHas(posPayHttp(id, "123456"), "409|", "NO_POS_CHARGE");
            assertEquals("20000", String.valueOf(card.walletBalance));
            assertEquals("20000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_CHARGE_REJECTED' AND target_student_id = '" + SID + "'"));
        });
        check("an expired POS charge or a revoked card pays nothing", () -> {
            resetPos();
            walletCard(500000);
            mount(SID, INFO);
            String officer = staffToken("FINANCE");
            String id = posStart(officer, "CANTEEN_A", 25000);
            http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null);
            Object charge = field("posCharge").get(null);
            Field expires = charge.getClass().getDeclaredField("expiresMs");
            expires.setAccessible(true);
            expires.setLong(charge, System.currentTimeMillis() - 1);
            assertHas(posPayHttp(id, "123456"), "409|", "NO_POS_CHARGE");
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "\"status\":\"EXPIRED\"");
            id = posStart(officer, "CANTEEN_A", 25000);
            http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"POS\"}", null);
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertHas(posPayHttp(id, "123456"), "403|", "CARD_NOT_ACTIVE");
            assertEquals("500000", String.valueOf(card.walletBalance));
            assertEquals("0", count("wallet_transactions"));
        });
        check("a POS receipt that does not match the student's registered wallet key is not counted", () -> {
            resetPos();
            FakeReader reader = insertChip(200000);
            DatabaseManager.updateWalletPublicKey(SID, ((RSAPublicKey) newKey().getPublic()).getModulus().toString(16), "010001");
            String officer = staffToken("FINANCE");
            String id = posStart(officer, "CANTEEN_A", 25000);
            assertHas(posPayHttp(id, "123456"), "403|", "INVALID_RSA_SIGNATURE");
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "\"status\":\"REJECTED\"");
            assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_RECEIPT_INVALID'"));
        });
        check("a POS debit whose answer is lost is left unknown and never counted from the unsigned wallet log", () -> {
            resetPos();
            FakeReader reader = insertChip(200000);
            String officer = staffToken("FINANCE");
            String id = posStart(officer, "CANTEEN_A", 25000);
            reader.failAtIns = 0x41;
            assertHas(posPayHttp(id, "123456"), "502|", "RESULT_UNKNOWN");
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            assertHas(http("GET", "/api/wallet/pos-charge", null, officer), "\"status\":\"UNKNOWN\"");
            assertEquals("1", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'POS_CHARGE_UNKNOWN'"));
            // Edge: an unknown charge is closed, so the same PIN cannot be used to charge it twice
            assertHas(posPayHttp(id, "123456"), "409|", "NO_POS_CHARGE");
        });
        check("the wallet asks for its PIN again for each top-up and payment", () -> {
            walletCard(500000);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("6982", apdu("80410000080000271000000BB8"));
            assertSw("9000", apdu("8010000006313233343536"));
            // Refused for lack of money: nothing changed, so the PIN entry is still good.
            assertSw("6985", apdu("8041000008000F424000000BB9"));
            assertSw("9000", apdu("80410000080000271000000BBA"));
            assertSw("6982", apdu("80410000080000271000000BBB"));
            assertSw("6982", apdu("80400000080000271000000BBC"));
            assertEquals("490000", String.valueOf(card.walletBalance));
            // The balance and the log can still be read.
            assertEquals("00077A109000", apdu("8042000000"));
            assertSw("9000", apdu("8033000000"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("6700", apdu("80400000080000271000000BBD"));
            assertEquals("490000", String.valueOf(card.walletBalance));
            assertSw("9000", signedCredit(10000, 0xBBD));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("63C2", apdu("8010000006303030303030"));
            assertSw("6982", apdu("80400000080000271000000BBE"));
            assertEquals("500000", String.valueOf(card.walletBalance));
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
        check("virtual card wallet APDU allows one-time description enrichment then blocks replay overwrite", () -> {
            walletCard(500000);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            String resp = apdu("80410000080000271000000BB8");
            assertSw("9000", resp);
            String sigHex = resp.substring(0, resp.length() - 4);
            assertTrue("first POST enriches empty fields",
                    DatabaseManager.recordWalletTransaction(SID, "DEBIT", 10000, 490000,
                            "Thanh toán Căng-tin", 3000L, sigHex, true, "POS-3000", 500000, "Căng-tin A1"));
            assertTrue("replayed POST does not overwrite",
                    DatabaseManager.recordWalletTransaction(SID, "DEBIT", 10000, 490000,
                            "Tampered Note", 3000L, sigHex, true, "POS-FAKE", 500000, "Fake POS"));
            try (Connection c = DatabaseManager.getConnection();
                 PreparedStatement ps = c.prepareStatement(
                         "SELECT description, counterparty, tx_ref FROM wallet_transactions WHERE student_id = ?")) {
                ps.setString(1, SID);
                try (ResultSet rs = ps.executeQuery()) {
                    assertTrue("row exists", rs.next());
                    assertEquals("Thanh toán Căng-tin", rs.getString(1));
                    assertEquals("Căng-tin A1", rs.getString(2));
                    assertEquals("POS-3000", rs.getString(3));
                }
            }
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
        check("APDU monitor decodes plaintext meaning for profile, avatar chunk, wallet balance and PIN errors", () -> {
            BridgeServer.clearApduTrace();
            byte[] profile = "CT070318|Vũ Ngọc Hải|17/09/2004|CT7C|CNTT".getBytes(StandardCharsets.UTF_8);
            BridgeServer.recordApduTrace("PHONE", bytes("8021000000"), profile, 0x9000, 2L);
            BridgeServer.recordApduTrace("PHONE", bytes("8023087001F0"), new byte[188], 0x9000, 1L);
            BridgeServer.recordApduTrace("PHONE", bytes("8042000004"), bytes("0007A120"), 0x9000, 1L);
            BridgeServer.recordApduTrace("PHONE", bytes("8010000006303030303030"), new byte[0], 0x63C2, 1L);

            String json = BridgeServer.getApduTraceJsonSince(0L);
            assertTrue("has profile plaintext", json.contains("Vũ Ngọc Hải") && json.contains("CT070318"));
            assertTrue("has avatar offset and byte count", json.contains("2160") && json.contains("188 byte"));
            assertTrue("has formatted wallet balance", json.contains("500.000") || json.contains("500,000"));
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
        check("the SQLite explorer and its download mask names, classes, balances, payments, attendance and loans", () -> {
            walletCard(7654321);
            DatabaseManager.upsertCardAtomic(SID, "Họ Tên Che", "", "LOPCHE9", "KhoaCheKín", "", false, 77, 3, "", "", "", false);
            for (String[] row : new String[][]{
                    {"wallet_transactions", "tx_type, amount, balance_after, counterparty, description, timestamp_seconds, rsa_signature_hex",
                            "'DEBIT', 8765432, 9876543, 'QuayCheKin', 'NoiDungCheKin', 1, ''"},
                    {"attendance_logs", "course_code, course_name, timestamp_seconds, rsa_signature_hex", "'CHE777', 'MonCheKin', 1788888881, ''"},
                    {"attendance_logs", "course_code, course_name, timestamp_seconds, rsa_signature_hex", "'CHE777', 'MonCheKin', 1788888882, ''"},
                    {"book_loans", "book_code, book_title, author, borrowed, timestamp_seconds", "64999, 'Sách mẫu', 'TG', 1, 1788888883"},
                    {"card_audit_logs", "action_type, description, timestamp_seconds", "'X', 'NhatKyCheKin', 1"},
                    {"fee_invoices", "title, amount, due_date, status, created_at, created_by", "'HocPhiCheKin', 6543219, '2027-01-31', 'UNPAID', 1, 'admin'"}}) {
                exec("INSERT INTO " + row[0] + " (student_id, " + row[1] + ") VALUES ('" + SID + "', " + row[2] + ")");
            }
            exec("INSERT INTO admin_audit_logs (admin_username, admin_role, action_type, target_student_id, description, timestamp_seconds) "
                    + "VALUES ('" + SID + "', 'STUDENT', 'X', '" + SID + "', 'NhatKyCheKin', 1)");
            // Enough rows to move data between pages: the old text must not stay in the free space of a page either
            for (int i = 0; i < 300; i++) {
                exec("INSERT INTO card_audit_logs (student_id, action_type, description, timestamp_seconds) VALUES ('" + SID
                        + "', 'X', 'NhatKyCheKin dong so " + i + " " + "x".repeat(i % 60) + "', 1)");
            }
            String[] hidden = {"Họ Tên Che", "LOPCHE9", "KhoaCheKín", "7654321", "8765432", "9876543", "QuayCheKin", "NoiDungCheKin",
                    "CHE777", "MonCheKin", "1788888881", "1788888883", "NhatKyCheKin", "HocPhiCheKin", "6543219"};
            StringBuilder seen = new StringBuilder();
            for (String table : new String[]{"cards", "wallet_transactions", "attendance_logs", "book_loans", "card_audit_logs",
                    "admin_audit_logs", "fee_invoices"}) {
                String json = DatabaseManager.getExplorerTableDataJson(table, 200, 0, "");
                assertHas(json, "***", "\"rows\":[[");
                if (!table.equals("cards")) assertTrue(table + " says whose row it is", !json.contains("\"" + SID + "\""));
                seen.append(json);
            }
            // Edge: an alias, an expression, a sum and a search do not bring the value back
            seen.append(DatabaseManager.executeReadOnlySqlJson("SELECT 'x' || full_name || class_name AS a, wallet_balance + 0 AS b, "
                    + "(SELECT group_concat(amount) FROM \"main\".wallet_transactions) AS c FROM cards", 200));
            assertHas(DatabaseManager.executeReadOnlySqlJson("SELECT COUNT(*) AS n FROM cards WHERE wallet_balance = 7654321", 5), "[[0]]");
            assertHas(DatabaseManager.getExplorerTableDataJson("cards", 50, 0, "LOPCHE9"), "\"totalRows\":0");
            byte[] file = DatabaseManager.createConsistentDbSnapshotBytes();
            String bytes = new String(file, StandardCharsets.UTF_8);
            for (String value : hidden) {
                assertTrue("readable in the explorer: " + value, !seen.toString().contains(value));
                assertTrue("readable in the download: " + value, !bytes.contains(value));
            }
            // The real data is untouched and no copy is left behind
            assertHas(DatabaseManager.getCardByIdJson(SID), "Họ Tên Che", "LOPCHE9", "7654321");
            File[] left = new File("bridge-server/data").listFiles((d, n) -> n.startsWith("masked-"));
            assertEquals("0", String.valueOf(left == null ? 0 : left.length));
            for (String table : new String[]{"wallet_transactions", "attendance_logs", "book_loans", "card_audit_logs", "fee_invoices"}) {
                exec("DELETE FROM " + table + " WHERE student_id = '" + SID + "'");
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
            assertTrue("no PIN in the DB file", !dbFileText().contains("889900") && !dbFileText().contains("246810"));

            VirtualSmartCardEmulator restarted = new VirtualSmartCardEmulator(true);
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

            VirtualSmartCardEmulator restarted = new VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006313233343536"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006383839393030"))));
            String decryptedHex = hex(restarted.processApdu(bytes("8021000000")));
            assertSw("9000", decryptedHex);
            assertEquals(INFO, new String(bytes(decryptedHex.substring(0, decryptedHex.length() - 4)), StandardCharsets.UTF_8));
        });

        check("the web console issues a new card onto the virtual reader with its photo and an empty wallet", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            clearAudit();
            byte[] photo = new byte[700];
            Arrays.fill(photo, (byte) 5);
            String b64 = java.util.Base64.getEncoder().encodeToString(photo);
            String info = SID + "|Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin";
            assertHas(issue("Nguyễn Văn An", "15/08/2003", b64), "200|", "\"ok\":true");
            assertEquals("Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin", profileRow());
            assertEquals("1|85|0|0|ACTIVE", row());
            assertEquals("0", balance());
            assertEquals(b64, DatabaseManager.getCardAvatarBase64(SID));
            assertEquals(SID, card.activeCardId);
            assertTrue("issued card is not a blank any more", !card.ephemeralIssuance);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSameKey(DatabaseManager.getCardPublicKey(SID).modulusHex, apdu("8013010000"));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(info, text(apdu("8021000000")));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals("000000009000", apdu("8042000000"));
            assertEquals("1", String.valueOf(DatabaseManager.getAuditLogsJson(SID, 50).split("ISSUE_CARD", -1).length - 1));
        });
        check("issuance gives every card its own PUK and the old shared 88888888 no longer unblocks it", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String issued = issue("Nguyễn Văn An", "15/08/2003", "");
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
            VirtualSmartCardEmulator chip = new FakeReader().chip;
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
        check("the wallet adds money only with a fresh issuer signature over its challenge", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("6982", apdu("8043000000"));
            assertSw("9000", apdu("8010000006313233343536"));
            int before = card.walletBalance;
            BridgeServer.CreditApproval ok = BridgeServer.approveCredit(c -> card.processApdu(c), 20000, 0x1001);
            assertEquals("9000", String.format("%04X", ok.sw));
            byte[] tampered = ok.data.clone();
            tampered[2] ^= 0x01; // other amount than the issuer signed
            assertSw("6982", apdu("80400000" + String.format("%02X", tampered.length) + hex(tampered)));
            assertEquals(String.valueOf(before), String.valueOf(card.walletBalance));

            assertSw("9000", apdu("8010000006313233343536"));
            BridgeServer.CreditApproval approval = BridgeServer.approveCredit(c -> card.processApdu(c), 20000, 0x1002);
            String signed = "80400000" + String.format("%02X", approval.data.length) + hex(approval.data);
            assertSw("9000", apdu(signed));
            assertEquals(String.valueOf(before + 20000), String.valueOf(card.walletBalance));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("6985", apdu(signed)); // replay: the challenge was used up
            assertSw("9000", apdu("8043000000"));
            assertSw("6982", apdu(signed)); // an old approval does not fit a new challenge
            assertEquals(String.valueOf(before + 20000), String.valueOf(card.walletBalance));

            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(1024);
            KeyPair forger = g.generateKeyPair();
            assertSw("9000", apdu("8010000006313233343536"));
            String challenge = apdu("8043000000");
            assertSw("9000", challenge);
            byte[] body = bytes("00004E20" + "00001003");
            Signature s = Signature.getInstance("SHA1withRSA");
            s.initSign(forger.getPrivate());
            s.update(bytes(challenge.substring(0, 16)));
            s.update(body);
            assertSw("6982", apdu("8040000088" + hex(body) + hex(s.sign())));
            assertEquals(String.valueOf(before + 20000), String.valueOf(card.walletBalance));
        });
        check("phones may not send PUK, personalisation, profile writes, keygen or top-up commands to a card", () -> {
            for (String c : new String[]{"8012000008", "8016000008", "8020000003", "8022000004", "8013000000", "8040000088", "8043000000"}) {
                assertTrue(c, BridgeServer.isIssuerOnlyApdu(bytes(c)));
            }
            for (String c : new String[]{"8010000006", "8013010000", "8013020000", "8041000008", "8042000000", "8021000000", SELECT_CAMPUS, "0012000000"}) {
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
            assertHas(issueTo("NFC", "Nguyễn Văn An", "15/08/2003", ""), "400|", "Nơi ghi thẻ không hợp lệ");
            // Omitted or empty target defaults to a new virtual card
            assertHas(issueTo("", "Nguyễn Văn An", "15/08/2003", ""), "200|", "thẻ ảo mới");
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
            assertHas(issueTo("PCSC", "Nguyễn Văn An", "15/08/2003", ""), "409|", "Chưa có thẻ trắng trên đầu đọc PC/SC");
            assertTrue("no DB row", !DatabaseManager.cardExists(SID));
            assertEquals(mounted, card.activeCardId);
            assertTrue("no blank virtual card", !card.ephemeralIssuance);
            // a virtual card chosen while a PC/SC card is in: the chip is left alone
            FakeReader r = insertChip(0);
            mounted = card.activeCardId;
            String chipKey = r.chip.rsaKeyPair.getPublic().toString();
            assertHas(issueTo("VIRTUAL", "Nguyễn Văn An", "15/08/2003", ""), "409|", "Rút thẻ thật ra");
            assertEquals(chipKey, r.chip.rsaKeyPair.getPublic().toString());
            assertEquals(mounted, card.activeCardId);
            // Edge: lower case still names a target, and a virtual card is made with no PC/SC reader
            pcsc().detach();
            field("virtualCardInserted").set(null, true);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(issueTo("virtual", "Nguyễn Văn An", "15/08/2003", ""), "200|", "thẻ ảo mới");
            assertEquals(SID, card.activeCardId);
            assertTrue("issued card is not a blank any more", !card.ephemeralIssuance);
            Method m = BridgeServer.class.getDeclaredMethod("buildPcLoaderHtml");
            m.setAccessible(true);
            String html = (String) m.invoke(null);
            assertTrue("target radio removed", !html.contains("name='admIssueTarget'") && !html.contains("Ghi thẻ lên"));
            assertHas(html, "target:'VIRTUAL'");
        });
        check("the web console refuses a bad or duplicate new card before it touches the reader", () -> {
            newCard("123456", false);
            String mounted = card.activeCardId;
            assertHas(issue("Nguyễn Văn An", "15/08/2003", ""), "409|", "đã tồn tại");
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            assertHas(issue("Nguyễn Văn An", "01/01/2020", ""), "400|", "Ngày sinh");
            assertHas(issue("Nguyễn Văn An", "31/02/2003", ""), "400|", "Ngày sinh");
            assertHas(issue("An 2", "15/08/2003", ""), "400|", "Họ tên");
            String bigPhoto = java.util.Base64.getEncoder().encodeToString(new byte[8193]);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", bigPhoto), "400|", "8 KB");
            assertEquals("missing", row());
            assertEquals(mounted, card.activeCardId);
        });
        check("the web console issues onto a blank PC/SC chip and empties its wallet", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String mounted = card.activeCardId;
            FakeReader r = new FakeReader();
            r.chip.activeCardId = "";
            insert(r);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", ""), "200|");
            assertEquals("0", String.valueOf(r.chip.walletBalance));
            assertEquals("0", balance());
            assertEquals(SID + "|Nguyễn Văn An|15/08/2003|CT7C|Công nghệ thông tin", r.chip.activeInfoUtf8);
            assertEquals(SID, (String) call("readerStudentId"));
            assertEquals(mounted, card.activeCardId);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", ""), "409|");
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
            assertEquals("1|90|3|0|ACTIVE", row());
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
            assertEquals("1|77|3|0|ACTIVE", row());
            assertHas(puk(cardPuk(), "LOCK"), "200|");
            assertEquals("1|77|3|1|PIN_LOCKED", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertTrue("campus PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertTrue("wallet PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertHas(puk(cardPuk(), "UNBLOCK"), "200|", "PIN hiện tại");
            assertEquals("1|77|3|0|ACTIVE", row());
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
            assertEquals("1|77|3|0|ACTIVE", row());
            assertHas(http("POST", "/api/admin/cards/puk", lock + "Puk-Admin-1\"}", token), "200|");
            assertEquals("1|77|3|1|PIN_LOCKED", row());
            // Edge: wrong admin passwords never reach the chip, so they do not use up its PUK tries
            for (int i = 0; i < 6; i++) {
                assertHas(http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                        + "\",\"action\":\"UNBLOCK\",\"adminPassword\":\"sai\"}", token), "403|");
            }
            assertHas(http("POST", "/api/admin/cards/puk", "{\"studentId\":\"" + SID
                    + "\",\"action\":\"UNBLOCK\",\"adminPassword\":\"Puk-Admin-1\"}", token), "200|", "PIN hiện tại");
            assertEquals("1|77|3|0|ACTIVE", row());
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
            String issued = issue("Nguyễn Văn An", "15/08/2003", "");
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
        check("revoking a card ends the sessions its owner already has", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String token = pukAdminToken();
            String path = "/api/attendance/active-sessions";
            String phone = "Bearer " + BridgeServer.newStudentSession(SID);
            String second = "Bearer " + BridgeServer.newStudentSession(SID);
            String other = "Bearer " + BridgeServer.newStudentSession("OTHER01");
            // A refused revoke leaves the sessions alone
            String revoke = "{\"studentId\":\" " + SID.toLowerCase(java.util.Locale.ROOT) + " \",\"reason\":\"Mất thẻ\"";
            assertHas(http("POST", "/api/cards/revoke", revoke + ",\"adminPassword\":\"sai\"}", token), "403|");
            assertHas(http("GET", path, null, phone), "200|");
            // The id typed with other letter case and spaces still reaches every session of that student
            assertHas(http("POST", "/api/cards/revoke", revoke + ",\"adminPassword\":\"Puk-Admin-1\"}", token), "200|", "\"revoked\":true");
            assertHas(http("GET", path, null, phone), "401|", "UNAUTHORIZED");
            assertHas(http("GET", path, null, second), "401|", "UNAUTHORIZED");
            // Edge: another student stays signed in
            assertHas(http("GET", path, null, other), "200|");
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
            assertHas(issue("Nguyễn Văn An", "15/08/2003", ""), "200|");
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
        check("WC-26: equal paid orders credited in the same second get different references", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            java.util.Set<String> refs = new java.util.HashSet<>();
            String[] ids = new String[3];
            for (int i = 0; i < 3; i++) {
                ids[i] = DatabaseManager.createTopUpOrder(SID, 20000, now).order.orderId;
                BridgeServer.sandboxPayOrder(ids[i], now);
            }
            assertHas(claim("123456"), "200|", ids[0], ids[1], ids[2]);
            for (String id : ids) refs.add(DatabaseManager.getTopUpOrder(id).txRef);
            assertEquals("3", String.valueOf(refs.size()));
            // Edge: each ref still follows SID|CREDIT|amount|ts, the formula the app uses for chip entries
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT tx_ref, timestamp_seconds FROM wallet_transactions "
                         + "WHERE student_id = ? AND tx_type = 'CREDIT' ORDER BY id")) {
                ps.setString(1, SID);
                try (ResultSet rs = ps.executeQuery()) {
                    int n = 0;
                    while (rs.next()) {
                        n++;
                        assertEquals(DatabaseManager.generateBankTxRef(SID, true, rs.getLong(2), 20000), rs.getString(1));
                    }
                    assertEquals("3", String.valueOf(n));
                }
            }
        });
        check("the DB file holds no readable birth date, email, photo or QR secret, and each opens only in its own row", () -> {
            newCard("123456", false);
            String photo = java.util.Base64.getEncoder().encodeToString("a photo of this student".getBytes(StandardCharsets.UTF_8));
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('SEAL01', 'Sealed', 'GV', 'B101')");
            DatabaseManager.upsertCardAtomic(SID, "Test Student", "17/09/1999", "", "", "", false, 77, 3, "", "", "", false);
            assertTrue("email stored", DatabaseManager.setCardEmail(SID, "Bi.Mat@example.com"));
            assertTrue("photo stored", DatabaseManager.saveCardAvatarBase64(SID, photo));
            DatabaseManager.AttendanceSession opened = DatabaseManager.openAttendanceSession("SEAL01", 10, 20);
            String file = dbFileText();
            for (String secret : new String[]{"17/09/1999", "bi.mat@example.com", photo, opened.sessionSecret}) {
                assertTrue("readable in the DB file: " + secret, !file.contains(secret));
            }
            assertEquals("Test Student|17/09/1999|CT7C|CNTT", profileRow());
            assertEquals("bi.mat@example.com", DatabaseManager.getCardEmail(SID.toLowerCase()));
            assertEquals(photo, DatabaseManager.getCardAvatarBase64(SID));
            assertEquals(opened.sessionSecret, DatabaseManager.getAttendanceSessionById(opened.id).sessionSecret);
            assertHas(DatabaseManager.getCardByIdJson(SID), "\"dob\":\"17/09/1999\"", "\"email\":\"bi.mat@example.com\"");
            assertHas(DatabaseManager.getAllCardsJson(), "\"dob\":\"17/09/1999\"");
            // Edge: a sealed value copied to another student or another column does not open
            DatabaseManager.upsertCardAtomic("VICTIM", "Nạn Nhân", "", "CT7C", "CNTT", "", false, 77, 3, "", "", "", true);
            exec("UPDATE cards SET email = (SELECT email FROM cards WHERE student_id = '" + SID + "') WHERE student_id = 'VICTIM'");
            assertEquals("", DatabaseManager.getCardEmail("VICTIM"));
            exec("UPDATE cards SET email = dob WHERE student_id = '" + SID + "'");
            assertEquals("", DatabaseManager.getCardEmail(SID));
            // Edge: a QR secret that does not open is never replaced by the same known key
            exec("UPDATE attendance_sessions SET session_secret = 'enc1:AAAA' WHERE id = " + opened.id);
            String first = DatabaseManager.getAttendanceSessionById(opened.id).sessionSecret;
            assertTrue("random hex secret", first.matches("[0-9a-f]{32}")
                    && !first.equals(DatabaseManager.getAttendanceSessionById(opened.id).sessionSecret));
        });
        check("starting with a DB of an older version seals its plain data, drops the PIN column and leaves no old text", () -> {
            newCard("123456", false);
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('SEAL02', 'Sealed', 'GV', 'B101')");
            String secret = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
            exec("ALTER TABLE cards ADD COLUMN default_pin VARCHAR(8) DEFAULT '123456'");
            exec("UPDATE cards SET dob = '18/10/1998', email = 'ban.cu@example.com', avatar_webp_base64 = 'QU5IQ1U=', "
                    + "default_pin = '975310' WHERE student_id = '" + SID + "'");
            exec("INSERT INTO attendance_sessions (course_code, course_name, opened_at, expires_at, rotation_seconds, session_secret, status) "
                    + "VALUES ('SEAL02', 'Sealed', 1, 2, 20, '" + secret + "', 'CLOSED')");
            exec("PRAGMA user_version = 0");
            assertTrue("the old file is readable", dbFileText().contains("ban.cu@example.com"));
            DatabaseManager.initDatabase();
            String file = dbFileText();
            for (String old : new String[]{"18/10/1998", "ban.cu@example.com", "QU5IQ1U=", "975310", "default_pin", secret}) {
                assertTrue("still in the DB file: " + old, !file.contains(old));
            }
            assertEquals("Test Student|18/10/1998|CT7C|CNTT", profileRow());
            assertEquals("ban.cu@example.com", DatabaseManager.getCardEmail(SID));
            assertEquals("QU5IQ1U=", DatabaseManager.getCardAvatarBase64(SID));
            // Edge: another start changes nothing
            DatabaseManager.initDatabase();
            assertEquals("Test Student|18/10/1998|CT7C|CNTT", profileRow());
            assertEquals("ban.cu@example.com", DatabaseManager.getCardEmail(SID));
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
            assertEquals("1|77|3|0|ACTIVE", row());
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
                // The email code proved the owner, so the next payment goes to the card at once (no hold)
                String session = "Bearer " + BridgeServer.newStudentSession(SID);
                assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_WALLET + "\"}", session), "200|", "9000");
                assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006323436383133\"}", session), "200|", "9000");
                String debit = http("POST", "/api/apdu", "{\"apdu\":\"80410000080000271000000001\"}", session);
                assertTrue("debit reaches the card: " + debit, debit.startsWith("200|") && !debit.contains("WALLET_HOLD"));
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
            freeCopy(2561);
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
            assertHas(cardLogin(SID), "403|", "CARD_PIN_LOCKED");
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
            // The campus PIN is the login's first step and runs without a session; reading the card does not
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8021000000\"}", null), "401|");
            String victim = BridgeServer.newStudentSession("VICTIM");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8021000000\"}", "Bearer " + victim), "403|");
            String own = BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", "Bearer " + own), "200|", "9000");
            // A login challenge is signed only inside the card's PIN session (see the check below); a SELECT ends it
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", null), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"80140000100011223344556677889900AABBCCDDEEFF\"}", null), "403|", "PIN_REQUIRED");
            // Edge: only an exact 16-byte challenge is open; a longer one would be a signature of chosen data
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8014000011001122334455667788990011AABBCCDDEEFF\"}", null), "403|", "SIGN_REFUSED");
            assertTrue("0x13 P1=00 generates a key", !BridgeServer.isPreLoginApdu(bytes("8013000000")));
            assertTrue("0x13 P1=01 reads the key", BridgeServer.isPreLoginApdu(bytes("8013010000")));
        });
        check("a phone has the card sign a login challenge only after the card's PIN", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String select = "{\"apdu\":\"" + SELECT_CAMPUS + "\"}";
            String sign = "{\"apdu\":\"80140000100011223344556677889900AABBCCDDEEFF\"}";
            assertHas(http("POST", "/api/apdu", select, null), "200|", "9000");
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006303030303030\"}", null), "200|", "\"sw\":\"63C2\"");
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            String verified = http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", null);
            assertHas(verified, "200|", "\"sw\":\"9000\"");
            assertHas(signInPinSession(sign, verified), "200|", "\"sw\":\"9000\"");
            // Edge: another phone on the network has not typed this PIN, so the card does not sign for it
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            // Edge: a SELECT ends the PIN session on the chip, so the next challenge needs the PIN again
            assertHas(http("POST", "/api/apdu", select, null), "200|", "9000");
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            // Edge: before login the wallet PIN cannot be tried, only the campus PIN of the login
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_WALLET + "\"}", null), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", null), "401|");
        });
        check("the app's SELECT without an Le byte opens the login's PIN session like the one with it", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            // ApduClient.selectCampusApplet() sends no Le; ISO 7816-4 allows a SELECT with or without it
            String appSelect = SELECT_CAMPUS.substring(0, SELECT_CAMPUS.length() - 2);
            String sign = "{\"apdu\":\"80140000100011223344556677889900AABBCCDDEEFF\"}";
            String verify = "{\"apdu\":\"8010000006313233343536\"}";
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + appSelect + "\"}", null), "200|", "\"sw\":\"9000\"");
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            String verified = http("POST", "/api/apdu", verify, null);
            assertHas(verified, "200|", "\"sw\":\"9000\"");
            assertHas(signInPinSession(sign, verified), "200|", "\"sw\":\"9000\"");
            // Edge: the same SELECT again ends the PIN session
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + appSelect + "\"}", null), "200|", "\"sw\":\"9000\"");
            assertHas(http("POST", "/api/apdu", sign, null), "403|", "PIN_REQUIRED");
            // Edge: the wallet's SELECT without Le still does not open the PIN before login
            String walletSelect = SELECT_WALLET.substring(0, SELECT_WALLET.length() - 2);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + walletSelect + "\"}", null), "200|", "\"sw\":\"9000\"");
            assertHas(http("POST", "/api/apdu", verify, null), "401|");
        });
        check("the bridge clears a forced PIN change only from the chip's answer to a new PIN", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String changed = "{\"studentId\":\"" + SID + "\"}";
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\"}", own), "200|", "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", own), "200|", "\"sw\":\"9000\"");
            // The card signs any data inside its PIN session, so a phone never gets a signed "PIN changed" claim
            String claim = hex(("PIN_CHANGED|" + SID + "|" + (System.currentTimeMillis() / 1000L)).getBytes(StandardCharsets.UTF_8));
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"80140000" + String.format("%02X", claim.length() / 2) + claim + "\"}", own),
                    "403|", "SIGN_REFUSED");
            assertHas(http("POST", "/api/cards/pin-changed", changed, own), "409|", "PIN_CHANGE_NOT_SEEN");
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":true");
            // Edge: trailing bytes after the command cannot slip the default PIN past the weak-PIN filter
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"801100000E06313233343536063132333435360000\"}", own), "400|", "BAD_APDU");
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":true");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"801100000E0631323334353606363534333231\"}", own), "200|", "\"sw\":\"9000\"");
            assertHas(DatabaseManager.getCardPinStatusJson(SID), "\"mustChangePin\":false");
            assertHas(http("POST", "/api/cards/pin-changed", changed, own), "200|", "\"updated\":true");
            // Edge: another student cannot ask about this card, and no session gets nothing
            assertHas(http("POST", "/api/cards/pin-changed", changed, "Bearer " + BridgeServer.newStudentSession("OTHER01")), "403|");
            assertHas(http("POST", "/api/cards/pin-changed", changed, null), "401|");
        });
        check("the bridge refuses a request body over 64 KB without reading it all", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String pad = "A".repeat(70 * 1024);
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\",\"pad\":\"" + pad + "\"}", null),
                    "413|", "BODY_TOO_LARGE");
            // Edge: a body just under the limit is still read and answered
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_CAMPUS + "\",\"pad\":\"" + pad.substring(0, 60 * 1024) + "\"}", null),
                    "200|", "9000");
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
            freeCopy(2562);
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
        check("a signed receipt cannot take over or close another student's loan, nor add a book to the library", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            long now = System.currentTimeMillis() / 1000L;
            freeCopy(2563);
            exec("UPDATE book_loans SET borrowed = 1, student_id = 'CT070318', timestamp_seconds = " + (now - 100)
                    + " WHERE book_code = 2563");
            assertHas(http("POST", "/api/books", bookBody(2563, now - 5, bookReceipt(0x31, 0x02, 2563, now - 5), true), own),
                    "409|", "BOOK_ON_LOAN");
            assertHas(http("POST", "/api/books", bookBody(2563, now - 4, bookReceipt(0x32, 0x01, 2563, now - 4), false), own),
                    "409|", "NOT_BORROWER");
            DatabaseManager.BookRecord kept = DatabaseManager.getBookByCode(2563);
            assertTrue("the loan is untouched", kept.borrowed && "CT070318".equals(kept.studentId)
                    && kept.timestampSeconds == now - 100);
            exec("DELETE FROM book_loans WHERE book_code = 2564");
            assertHas(http("POST", "/api/books", bookBody(2564, now - 5, bookReceipt(0x31, 0x02, 2564, now - 5), true), own),
                    "404|", "BOOK_NOT_FOUND");
            assertTrue("no book was added", DatabaseManager.getBookByCode(2564) == null);
            // Edge: a book already lent to this student is not lent again, a free one is not returned, and the
            // rightful borrower still returns theirs. The chip signs a return only for a book it holds.
            freeCopy(2563);
            bookReceipt(0x31, 0x02, 2563, now - 4);
            assertHas(http("POST", "/api/books", bookBody(2563, now - 3, bookReceipt(0x32, 0x01, 2563, now - 3), false), own),
                    "409|", "NOT_BORROWER");
            String lent = bookReceipt(0x31, 0x02, 2563, now - 2);
            bookReceipt(0x32, 0x01, 2563, now - 2);
            String again = bookReceipt(0x31, 0x02, 2563, now - 1);
            assertHas(http("POST", "/api/books", bookBody(2563, now - 2, lent, true), own), "200|");
            assertHas(http("POST", "/api/books", bookBody(2563, now - 1, again, true), own), "409|", "ALREADY_BORROWED");
            assertHas(http("POST", "/api/books", bookBody(2563, now, bookReceipt(0x32, 0x01, 2563, now), false), own), "200|");
            assertTrue("returned", !DatabaseManager.getBookByCode(2563).borrowed);
            // A copy kept for a waiting request is not lent past the counter
            freeCopy(2563);
            exec("UPDATE book_loans SET book_title = 'Held copy test', author = 'Held' WHERE book_code = 2563");
            String asked = http("POST", "/api/library/requests", "{\"bookCodes\":[2563]}", own);
            assertHas(asked, "200|");
            try {
                assertHas(http("POST", "/api/books", bookBody(2563, now, bookReceipt(0x31, 0x02, 2563, now), true), own),
                        "409|", "BOOK_HELD");
            } finally {
                http("POST", "/api/library/requests/cancel", "{\"requestId\":" + asked.replaceAll("(?s).*\"requestId\":(\\d+).*", "$1") + "}", own);
                exec("DELETE FROM book_loans WHERE book_code = 2563");
            }
        });
        check("a wallet receipt is recorded only for its own student, with names the server knows", () -> {
            walletCard(500000);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_WALLET));
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String other = "Bearer " + BridgeServer.newStudentSession("CT070318");
            long ts = System.currentTimeMillis() / 1000L;
            String real = "Căng-tin Học viện Khu A";
            assertSw("9000", apdu("8010000006313233343536"));
            int start = Integer.parseInt(apdu("8042000000").substring(0, 8), 16);
            String first = walletBody(ts, start, "Cơm trưa", real);
            assertHas(http("POST", "/api/wallet", first, null), "401|", "UNAUTHORIZED");
            assertHas(http("POST", "/api/wallet", first, other), "403|", "FORBIDDEN");
            // Edge: without a student id in the body the card on the reader does not stand in for a login
            assertHas(http("POST", "/api/wallet", first.replace("\"studentId\":\"" + SID + "\",", ""), null), "401|");
            // The virtual card wrote its own bare row; the refused requests named nothing on it
            assertEquals("", query("SELECT tx_ref || counterparty || description FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            assertHas(http("POST", "/api/wallet", first, own), "200|", "\"saved\":true");
            assertHas(http("GET", "/api/wallet", null, own), "\"counterparty\":\"" + real + "\"", "Cơm trưa",
                    DatabaseManager.generateBankTxRef(SID, false, ts, 10000));
            // The money has left the card, so an invented payee is recorded, but not under the invented name
            assertHas(http("POST", "/api/wallet", walletBody(ts + 1, start - 10000, "x", "Ngân hàng giả"), own), "200|");
            String list = http("GET", "/api/wallet", null, own);
            assertHas(list, "Đơn vị không có trong danh mục");
            assertTrue("no invented name or reference", !list.contains("Ngân hàng giả") && !list.contains("FT-FAKE"));
            assertEquals("2", count("wallet_transactions"));
        });
        check("the login challenge does not tell which student ids have a card, and one address cannot ask without limit", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            loginChallenges().clear();
            String known = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID.toLowerCase() + "\"}", null);
            String unknown = http("POST", "/api/auth/challenge", "{\"studentId\":\"zz999999\"}", null);
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            String revoked = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID.toLowerCase() + "\"}", null);
            assertHas(known, "200|");
            assertEquals(challengeShape(known, SID.toLowerCase()), challengeShape(unknown, "zz999999"));
            assertEquals(challengeShape(known, SID.toLowerCase()), challengeShape(revoked, SID.toLowerCase()));
            // A wrong signature gets one answer for all three, and an unknown id leaves no audit row
            String bad = "0".repeat(256);
            String before = query("SELECT COUNT(*) FROM card_audit_logs");
            String refused = answerChallenge(unknown, "zz999999", bad);
            assertHas(refused, "403|", "INVALID_RSA_SIGNATURE");
            assertEquals(before, query("SELECT COUNT(*) FROM card_audit_logs"));
            assertEquals(refused, answerChallenge(known, SID, bad));
            assertEquals(refused, answerChallenge(revoked, SID, bad));
            // Edge: the owner of a revoked card proves it and is told why; an active card still logs in
            assertHas(cardLogin(SID), "403|", "CARD_REVOKED");
            exec("UPDATE cards SET card_status = 'ACTIVE' WHERE student_id = '" + SID + "'");
            assertHas(cardLogin(SID), "200|", "\"studentId\":\"" + SID + "\"", "studentToken");
            loginChallenges().clear();
            for (int i = 0; i < 30; i++) {
                assertHas(http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null), "200|");
            }
            assertHas(http("POST", "/api/auth/challenge", "{\"studentId\":\"" + SID + "\"}", null), "429|", "TOO_MANY_REQUESTS");
            // Edge: another address is not affected, and the first may ask again after the minute
            long t = 1_000_000L;
            for (int i = 0; i < 30; i++) assertEquals("0", String.valueOf(BridgeServer.challengeRetryAfterMs("10.0.0.1", t)));
            assertTrue("31st refused", BridgeServer.challengeRetryAfterMs("10.0.0.1", t + 59_000) == 1000);
            assertEquals("0", String.valueOf(BridgeServer.challengeRetryAfterMs("10.0.0.2", t)));
            assertEquals("0", String.valueOf(BridgeServer.challengeRetryAfterMs("10.0.0.1", t + 60_000)));
            loginChallenges().clear();
        });
        check("the phone cannot set a card or wallet PIN back to the default", () -> {
            walletCard(0);
            mount(SID, INFO);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            for (String select : new String[]{SELECT_CAMPUS, SELECT_WALLET}) {
                assertSw("9000", apdu(select));
                assertSw("9000", apdu("8010000006313233343536"));
                assertSw("9000", apdu("801100000E0631323334353606363534333231"));
                assertSw("9000", apdu("8010000006363534333231"));
                // The same command with a trailing Le byte or in the extended form is still a PIN change
                for (String change : new String[]{"801100000E0636353433323106313233343536",
                        "801100000E063635343332310631323334353600", "8011000000000E0636353433323106313233343536"}) {
                    assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + change + "\"}", own), "400|", "WEAK_PIN");
                }
                // The refused commands never reached the chip: the PIN is still the student's own
                assertSw("9000", apdu("8010000006363534333231"));
                // Edge: another new PIN goes through
                assertHas(http("POST", "/api/apdu", "{\"apdu\":\"801100000E0636353433323106323436383130\"}", own),
                        "200|", "\"sw\":\"9000\"");
            }
            assertTrue("console form", BridgeServer.readerInputError("CHANGE_PIN", "654321", "123456", "", null) != null);
        });
        check("a paid top-up whose card is revoked is refunded once by an admin, and never also put on a card", () -> withBank(() -> {
            walletCard(100000);
            mount(SID, INFO);
            loginChallenges().clear();
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String admin = pukAdminToken();
            long now = System.currentTimeMillis() / 1000L;
            exec("DELETE FROM topup_orders");
            String id = paidTopUp(20000, "rf-1", now);
            String second = paidTopUp(30000, "rf-2", now);
            assertHas(http("GET", "/api/admin/refunds", null, own), "401|");
            assertHas(refund("START", id, "", "Puk-Admin-1", own), "401|");
            // Edge: a card that still works takes its money by the normal way
            assertTrue("active card not listed", !http("GET", "/api/admin/refunds", null, admin).contains(id));
            assertHas(refund("START", id, "", "Puk-Admin-1", admin), "409|", "CARD_STILL_USABLE");
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertHas(http("GET", "/api/admin/refunds", null, admin), "200|", id, "\"bankTxnId\":\"rf-1\"", "\"status\":\"PAID\"");
            assertHas(refund("START", id, "", "wrong", admin), "403|");
            assertHas(refund("COMPLETE", id, "FT26123456", "Puk-Admin-1", admin), "409|");
            assertEquals("PAID", orderStatus(id));
            assertHas(refund("START", id, "", "Puk-Admin-1", admin), "200|", "\"ok\":true");
            assertHas(refund("START", id, "", "Puk-Admin-1", admin), "409|");
            // The card is issued again while the refund runs: only the other order may reach it
            exec("UPDATE cards SET card_status = 'ACTIVE' WHERE student_id = '" + SID + "'");
            assertHas(http("GET", "/api/wallet/topup-orders", null, own), "\"pendingAmount\":30000", "\"status\":\"REFUNDING\"");
            java.util.Map.Entry<Integer, String> claimed = BridgeServer.claimTopUpOrders(SID, "123456");
            assertHas(claimed.getValue(), second);
            assertTrue("a refunding order is not claimed", !claimed.getValue().contains(id));
            assertHas(refund("COMPLETE", id, "", "Puk-Admin-1", admin), "400|", "INVALID_BANK_REF");
            assertHas(refund("COMPLETE", id, "ft26123456", "Puk-Admin-1", admin), "200|");
            assertEquals("REFUNDED|FT26123456|puk_adm",
                    query("SELECT status || '|' || refund_ref || '|' || refunded_by FROM topup_orders WHERE order_id = '" + id + "'"));
            assertHas(refund("CANCEL", id, "", "Puk-Admin-1", admin), "409|");
            // The bank statement repeats the transfer: nothing changes
            BankGateway.poll(BANK, statement(transfer("rf-1", "0123456789", 20000, "NAP " + id)), now);
            assertEquals("REFUNDED", orderStatus(id));
            assertHas(http("GET", "/api/audit-logs?studentId=" + SID, null, admin), "TOPUP_REFUND_STARTED", "TOPUP_REFUNDED");
            // Edge: one bank transfer cannot settle two refunds, and a cancelled refund gives the money back to the order
            String third = paidTopUp(40000, "rf-3", now);
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertHas(refund("START", third, "", "Puk-Admin-1", admin), "200|");
            assertHas(refund("COMPLETE", third, "FT26123456", "Puk-Admin-1", admin), "409|", "BANK_REF_USED");
            assertHas(refund("CANCEL", third, "", "Puk-Admin-1", admin), "200|");
            assertEquals("PAID", orderStatus(third));
            // Edge: a credit whose answer was lost may be on the chip, and play money is not refunded
            exec("UPDATE topup_orders SET status = 'UNKNOWN' WHERE order_id = '" + third + "'");
            assertHas(refund("START", third, "", "Puk-Admin-1", admin), "409|", "NOT_REFUNDABLE");
            exec("UPDATE topup_orders SET status = 'PAID', gateway_txn_id = 'SBX1' WHERE order_id = '" + third + "'");
            assertHas(refund("START", third, "", "Puk-Admin-1", admin), "409|", "NOT_REFUNDABLE");
            exec("DELETE FROM topup_orders");
        }));
        check("bank orders and wrong transfers are listed for the admin, who closes each wrong transfer once", () -> withBank(() -> {
            walletCard(100000);
            loginChallenges().clear();
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String admin = pukAdminToken();
            long now = System.currentTimeMillis() / 1000L;
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM bank_transfers");
            String id = paidTopUp(20000, "bt-ok", now);
            String lost = paidTopUp(30000, "bt-lost", now);
            exec("UPDATE topup_orders SET status = 'UNKNOWN' WHERE order_id = '" + lost + "'");
            BankGateway.poll(BANK, statement(transfer("bt-twice", "0123456789", 20000, "NAP " + id),
                    transfer("bt-extra", "0123456789", 7000, "NAP " + id)), now);
            assertHas(bankTransactions("", own), "401|");
            assertHas(bankTransactions("", devToken()), "403|");
            assertHas(handleTransfer("bt-twice", "OTHER", "", "Da goi sinh vien", "Puk-Admin-1", own), "401|");
            String all = bankTransactions("", admin);
            assertHas(all, "200|", id, lost, "\"bankTxnId\":\"bt-ok\"", "\"unknownCount\":1", "\"waitingAmount\":20000",
                    "\"txnId\":\"bt-twice\"", "\"outcome\":\"ALREADY_PAID\"", "\"openTransfers\":2");
            assertTrue("a matched transfer needs no handling", !all.contains("\"txnId\":\"bt-ok\""));
            String unknown = between(bankTransactions("?status=UNKNOWN", admin), "\"orders\":", "\"matchingOrders\"");
            assertTrue("only unknown orders", unknown.contains(lost) && !unknown.contains(id));
            assertHas(bankTransactions("?q=" + lost.toLowerCase(), admin), "\"orders\":[{\"orderId\":\"" + lost);
            assertHas(bankTransactions("?q=%25", admin), "\"orders\":[]");
            assertHas(bankTransactions("?status=EVIL", admin), "400|");

            assertHas(handleTransfer("bt-twice", "RETURNED", "FT26999001", "", "wrong", admin), "403|");
            assertHas(handleTransfer("bt-twice", "RETURNED", "", "", "Puk-Admin-1", admin), "400|", "INVALID_BANK_REF");
            assertHas(handleTransfer("bt-twice", "OTHER", "", "ok", "Puk-Admin-1", admin), "400|", "NOTE_REQUIRED");
            assertHas(handleTransfer("bt-ok", "OTHER", "", "Da goi sinh vien", "Puk-Admin-1", admin), "409|", "TRANSFER_MATCHED");
            assertHas(handleTransfer("bt-none", "OTHER", "", "Da goi sinh vien", "Puk-Admin-1", admin), "404|");
            assertEquals("0", query("SELECT COUNT(*) FROM bank_transfers WHERE handled_at > 0"));
            assertHas(handleTransfer("bt-twice", "RETURNED", "ft26999001", "", "Puk-Admin-1", admin), "200|", "\"ok\":true");
            assertEquals("FT26999001|puk_adm", query("SELECT handled_ref || '|' || handled_by FROM bank_transfers WHERE txn_id = 'bt-twice'"));
            // Edge: closed once, and one outgoing transfer settles one return, whether of a wrong transfer or a refund
            assertHas(handleTransfer("bt-twice", "OTHER", "", "Da goi sinh vien", "Puk-Admin-1", admin), "409|", "ALREADY_HANDLED");
            assertHas(handleTransfer("bt-extra", "RETURNED", "FT26999001", "", "Puk-Admin-1", admin), "409|", "BANK_REF_USED");
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertHas(refund("START", id, "", "Puk-Admin-1", admin), "200|");
            assertHas(refund("COMPLETE", id, "FT26999001", "Puk-Admin-1", admin), "409|", "BANK_REF_USED");
            assertHas(refund("COMPLETE", id, "FT26999002", "Puk-Admin-1", admin), "200|");
            assertHas(handleTransfer("bt-extra", "RETURNED", "FT26999002", "", "Puk-Admin-1", admin), "409|", "BANK_REF_USED");
            assertHas(handleTransfer("bt-extra", "OTHER", "", "Sinh vien xin giu lai", "Puk-Admin-1", admin), "200|");
            assertHas(bankTransactions("", admin), "\"openTransfers\":0", "Sinh vien xin giu lai");
            assertHas(http("GET", "/api/audit-logs?studentId=" + SID, null, admin), "BANK_TRANSFER_HANDLED", "FT26999001");
            exec("UPDATE cards SET card_status = 'ACTIVE' WHERE student_id = '" + SID + "'");
            exec("DELETE FROM topup_orders");
        }));
        check("a transfer table from before manual handling gains the new columns and keeps its rows", () -> {
            exec("DROP TABLE bank_transfers");
            exec("CREATE TABLE bank_transfers (txn_id TEXT PRIMARY KEY, order_id TEXT NOT NULL, amount INTEGER NOT NULL, "
                    + "outcome TEXT NOT NULL, recorded_at INTEGER NOT NULL)");
            exec("INSERT INTO bank_transfers VALUES ('old-1', 'ABCDEFGH2345', 9000, 'AMOUNT_MISMATCH', 5)");
            DatabaseManager.initDatabase();
            assertEquals("9000|0|", query("SELECT amount || '|' || handled_at || '|' || handled_ref FROM bank_transfers"));
            exec("DELETE FROM bank_transfers");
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
            // A drive path that Windows cannot join onto the folder is refused, not thrown at the handler
            assertTrue("drive path escapes", BridgeServer.scriptFileIn(dir, "C:/Windows/win.ini") == null);
            // Edge: with the scripts folder missing, Windows joins a drive path into an illegal name
            File missing = new File(work, "no-scripts");
            assertTrue("drive path, folder missing", BridgeServer.scriptFileIn(missing, "C:/Windows/win.ini") == null);
            assertTrue("absolute path, folder missing",
                    BridgeServer.scriptFileIn(missing, new File(work, "x.scr").getAbsolutePath()) == null);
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

        check("only an address in the subnet of the classroom PC is on the class network", () -> {
            for (String[] c : new String[][]{{"192.168.1.77", "192.168.1.10", "24", "true"}, {"192.168.2.77", "192.168.1.10", "24", "false"},
                    {"10.20.3.4", "10.20.200.1", "16", "true"}, {"192.168.43.130", "192.168.43.10", "25", "false"},
                    {"100.101.1.2", "100.101.1.1", "24", "false"}, {"113.160.1.2", "113.160.1.1", "24", "false"},
                    {"192.168.1.77", "192.168.1.10", "0", "false"}, {"fe80::1", "192.168.1.10", "24", "false"}}) {
                assertEquals(c[3], String.valueOf(BridgeServer.sameLan(java.net.InetAddress.getByName(c[0]),
                        java.net.InetAddress.getByName(c[1]), Integer.parseInt(c[2]))));
            }
        });

        check("a correct code sent on from outside the class network does not check in", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            exec("INSERT OR IGNORE INTO courses (course_code, course_name, lecturer_name, room) VALUES ('SEC997', 'Class network', 'GV', 'B103')");
            exec("INSERT OR IGNORE INTO enrollments (student_id, course_code) VALUES ('" + SID + "', 'SEC997')");
            Method otpOf = BridgeServer.class.getDeclaredMethod("computeSessionOtp6Digits", DatabaseManager.AttendanceSession.class, long.class);
            otpOf.setAccessible(true);
            Method qrOf = BridgeServer.class.getDeclaredMethod("buildSessionQrPayload", DatabaseManager.AttendanceSession.class, long.class);
            qrOf.setAccessible(true);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            long now = System.currentTimeMillis() / 1000L;
            long slot = now / 20;
            DatabaseManager.AttendanceSession s = openTestSession("SEC997", now);
            String start = "{\"studentId\":\"" + SID + "\",\"sessionId\":" + s.id + ",\"timestampSeconds\":" + now;
            String qr = start + ",\"method\":\"QR_SCAN\",\"qrPayload\":\"" + qrOf.invoke(null, s, slot) + "\",\"timeSlot\":" + slot + "}";
            String otp = start + ",\"method\":\"OTP_CODE\",\"otpCode\":\"" + otpOf.invoke(null, s, slot) + "\"}";
            // Over the VPN, from the Internet, and from a private network this PC is not on
            for (String[] at : new String[][]{{"100.101.102.103", "100.64.1.2"}, {"113.160.1.2", "192.168.1.10"}, {"10.9.9.9", "192.168.1.10"}}) {
                for (String path : new String[]{"/api/attendance/precheck", "/api/attendance/checkin"}) {
                    for (String body : new String[]{qr, otp}) {
                        assertHas(httpFrom(at[0], at[1], path, body, own), "403|", "NOT_ON_CLASS_NETWORK");
                    }
                }
            }
            assertTrue("no check-in was saved", !DatabaseManager.hasStudentCheckedIn(s.id, SID));
            // The same code from this PC (USB cable, emulator) still works
            assertHas(http("POST", "/api/attendance/checkin", qr, own), "200|", "\"method\":\"QR_SCAN\"");
            exec("DELETE FROM attendance_sessions WHERE course_code = 'SEC997'");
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
            assertTrue("other student claimed", !http("POST", "/api/wallet/topup-orders/claim",
                    "{\"walletPin\":\"123456\"}", victim).startsWith("200|{\"ok\":true,\"errorCode\":\"\",\"message\":\"Đã nạp"));
            assertEquals("PAID", orderStatus(id));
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
            assertEquals("PAID", orderStatus(id));
            assertEquals("AWAITING_PAYMENT", orderStatus(other));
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
        check("a paid order goes onto the student's own card once, with the PIN and a chip receipt", () -> {
            walletCard(100000);
            mount(SID, INFO);
            card.walletBalance = 100000;
            exec("UPDATE cards SET wallet_balance = 100000 WHERE student_id = '" + SID + "'");
            exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
            exec("DELETE FROM topup_orders");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own),
                    "200|", "Không có khoản");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 50000, now).order.orderId;
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own),
                    "200|", "Không có khoản");
            assertEquals("200", String.valueOf(BridgeServer.sandboxPayOrder(id, now).getKey()));
            assertHas(http("GET", "/api/wallet/topup-orders", null, own), "\"pendingAmount\":50000");

            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"12345\"}", own), "400|", "WALLET_PIN_REQUIRED");
            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"000000\"}", own), "403|", "WALLET_PIN_WRONG");
            assertEquals("100000", String.valueOf(card.walletBalance));
            assertEquals("PAID", orderStatus(id));

            String done = http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own);
            assertHas(done, "200|", id, "\"balanceAfter\":150000", "\"pendingAmount\":0");
            assertEquals("150000", String.valueOf(card.walletBalance));
            assertEquals("150000", balance());
            assertEquals("APPLIED", orderStatus(id));
            assertEquals("1", count("wallet_transactions"));
            assertEquals(BridgeServer.ONLINE_TOPUP_COUNTERPARTY, query(
                    "SELECT counterparty FROM wallet_transactions WHERE student_id = '" + SID + "'"));
            assertEquals(DatabaseManager.getTopUpOrder(id).txRef, query(
                    "SELECT tx_ref FROM wallet_transactions WHERE student_id = '" + SID + "'"));

            assertHas(http("POST", "/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}", own),
                    "200|", "Không có khoản");
            assertEquals("150000", String.valueOf(card.walletBalance));
            assertEquals("1", count("wallet_transactions"));
        });
        check("a paid order waits until the student's own card is on the reader", () -> {
            walletCard(100000);
            mount(SID, INFO);
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 50000, now).order.orderId;
            BridgeServer.sandboxPayOrder(id, now);
            field("virtualCardInserted").set(null, false);
            assertEquals("409", String.valueOf(BridgeServer.claimTopUpOrders(SID, "123456").getKey()));
            field("virtualCardInserted").set(null, true);
            mount("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT");
            assertEquals("409", String.valueOf(BridgeServer.claimTopUpOrders(SID, "123456").getKey()));
            assertEquals("PAID", orderStatus(id));
        });
        check("a credit whose answer was lost is found in the chip log and never added twice", () -> {
            walletCard(100000);
            mount(SID, INFO);
            card.walletBalance = 100000;
            exec("UPDATE cards SET wallet_balance = 100000 WHERE student_id = '" + SID + "'");
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String lost = DatabaseManager.createTopUpOrder(SID, 30000, now).order.orderId;
            String never = DatabaseManager.createTopUpOrder(SID, 20000, now).order.orderId;
            BridgeServer.sandboxPayOrder(lost, now);
            BridgeServer.sandboxPayOrder(never, now);
            // The chip took the first credit, but its answer never came back.
            long ts = BridgeServer.nextCreditTs();
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            BridgeServer.CreditApproval a = BridgeServer.approveCredit(c -> card.processApdu(c), 30000, (int) ts);
            assertSw("9000", apdu("80400000" + String.format("%02X", a.data.length) + hex(a.data)));
            assertTrue("moved", DatabaseManager.transitionTopUpOrder(lost, "PAID", "UNKNOWN", ts, "", now));
            // The second never reached the chip: its time is not in the log.
            assertTrue("moved", DatabaseManager.transitionTopUpOrder(never, "PAID", "UNKNOWN", ts + 1000, "", now));

            java.util.Map.Entry<Integer, String> r = BridgeServer.claimTopUpOrders(SID, "123456");
            assertEquals("200", String.valueOf(r.getKey()));
            assertHas(r.getValue(), lost, "\"reconciled\":true", never, "\"reconciled\":false", "\"balanceAfter\":150000");
            assertEquals("150000", String.valueOf(card.walletBalance));
            assertEquals("150000", balance());
            assertEquals("APPLIED", orderStatus(lost));
            assertEquals("APPLIED", orderStatus(never));
            assertEquals("2", count("wallet_transactions"));
        });
        check("a paid order that would pass the wallet limit stays paid", () -> {
            walletCard(49_990_000);
            mount(SID, INFO);
            card.walletBalance = 49_990_000;
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 20000, now).order.orderId;
            BridgeServer.sandboxPayOrder(id, now);
            java.util.Map.Entry<Integer, String> r = BridgeServer.claimTopUpOrders(SID, "123456");
            assertEquals("409", String.valueOf(r.getKey()));
            assertHas(r.getValue(), "OVER_LIMIT", "\"pendingAmount\":20000");
            assertEquals("49990000", String.valueOf(card.walletBalance));
            assertEquals("PAID", orderStatus(id));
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
            assertHas(formPost("/sandbox-bank/pay/confirm", "order=" + id), "200|", "Đã thanh toán");
            assertEquals("PAID", orderStatus(id));
            assertHas(formPost("/sandbox-bank/pay/confirm", "order=" + id), "409|", "đã được thanh toán");
        });

        check("the VietQR carries the account, amount and content with a valid checksum", () -> {
            assertEquals("29B1", String.format("%04X", BankGateway.crc16("123456789")));
            String qr = BankGateway.vietQr(new BankGateway.Config("970403", "Sacombank", "0011012345678", "", "A", "t"),
                    180000, "thanh toan don hang");
            assertEquals("00020101021238570010A00000072701270006970403011300110123456780208QRIBFTTA53037045406180000"
                    + "5802VN62230819thanh toan don hang6304", qr.substring(0, qr.length() - 4));
            assertEquals(String.format("%04X", BankGateway.crc16(qr.substring(0, qr.length() - 4))), qr.substring(qr.length() - 4));
        });
        check("a half-filled bank configuration is refused and an empty one leaves the bank off", () -> {
            java.util.Properties p = new java.util.Properties();
            assertTrue("empty", BankGateway.parseConfig(p) == null);
            p.setProperty("bank.bin", "970436");
            p.setProperty("bank.name", "Vietcombank");
            p.setProperty("bank.accountNumber", "0123456789");
            p.setProperty("bank.accountName", "NGUYEN VAN A");
            try {
                BankGateway.parseConfig(p);
                throw new AssertionError("accepted without a token");
            } catch (IllegalArgumentException expected) {
                assertHas(expected.getMessage(), "sepay.apiToken");
            }
            p.setProperty("sepay.apiToken", "0123456789ABCDEF0123");
            assertEquals("0123456789", BankGateway.parseConfig(p).payToNumber);
            p.setProperty("bank.virtualAccount", "VA12345");
            assertEquals("VA12345", BankGateway.parseConfig(p).payToNumber);
        });
        check("with a bank account set the sandbox is off and play money can no longer reach the card", () -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            long now = System.currentTimeMillis() / 1000L;
            String fake = DatabaseManager.createTopUpOrder(SID, 90000, now).order.orderId;
            BridgeServer.sandboxPayOrder(fake, now);
            assertEquals("PAID", orderStatus(fake));
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            withBank(() -> {
                assertHas(http("GET", "/sandbox-bank/pay?order=" + fake, null, null), "404|");
                assertHas(http("POST", "/api/payment-gateway/webhook", "{}", null), "404|");
                assertHas(http("GET", "/api/wallet/topup-orders", null, own), "200|", "\"pendingAmount\":0", "\"sandbox\":false");
                assertHas(BridgeServer.claimTopUpOrders(SID, "123456").getValue(), "Không có khoản nào chờ nạp vào thẻ");
            });
            assertEquals("PAID", orderStatus(fake));
        });
        check("without a bank account or sandbox no order is opened", () -> {
            exec("DELETE FROM topup_orders");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            field("sandboxGatewayEnabled").set(null, false);
            try {
                assertHas(http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", own), "503|", "BANK_NOT_CONFIGURED");
                assertHas(http("POST", "/api/wallet/bank-payments", "{\"merchantCode\":\"PARKING\",\"amount\":5000}", own),
                        "503|", "BANK_NOT_CONFIGURED");
            } finally {
                field("sandboxGatewayEnabled").set(null, true);
            }
        });
        check("a real transfer pays its top-up once, even late, and the money goes on the card", () -> withBank(() -> {
            walletCard(100000);
            mount(SID, INFO);
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM bank_transfers");
            long now = System.currentTimeMillis() / 1000L;
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String created = http("POST", "/api/wallet/topup-orders", "{\"amount\":50000}", own);
            String id = between(created, "\"orderId\":\"", "\"");
            assertHas(created, "200|", "\"payUrl\":\"/bank/pay?order=" + id, "NAP " + id);
            assertHas(http("GET", "/bank/pay?order=" + id, null, null), "200|", "Vietcombank", "0123456789", "NGUYEN VAN A",
                    "50.000", "NAP " + id, "data:image/png;base64,iVBOR", "http-equiv='refresh'");
            java.awt.image.BufferedImage png = javax.imageio.ImageIO.read(new java.io.ByteArrayInputStream(
                    java.util.Base64.getDecoder().decode(between(http("GET", "/bank/pay?order=" + id, null, null), "base64,", "'"))));
            assertEquals(BankGateway.vietQr(BANK, 50000, "NAP " + id), new com.google.zxing.qrcode.QRCodeReader().decode(
                    new com.google.zxing.BinaryBitmap(new com.google.zxing.common.HybridBinarizer(
                            new com.google.zxing.RGBLuminanceSource(png.getWidth(), png.getHeight(), png.getRGB(0, 0,
                                    png.getWidth(), png.getHeight(), null, 0, png.getWidth())))),
                    // A drawn picture, not a photo: without this ZXing misses about one clean code in three
                    java.util.Map.of(com.google.zxing.DecodeHintType.PURE_BARCODE, true)).getText());
            assertHas(http("GET", "/bank/pay?order=%3Cscript%3E", null, null), "404|");
            assertTrue("still waiting", BankGateway.poll(BANK, statement(), now));
            // Out of the window of the order: the transfer has already happened, so it still counts
            exec("UPDATE topup_orders SET expires_at = " + (now - 1) + " WHERE order_id = '" + id + "'");
            String paid = transfer("tx-1", "0123456789", 50000, "MBVCB.123.nap " + id.toLowerCase() + ".CT tu 0999");
            BankGateway.poll(BANK, statement(paid), now);
            assertEquals("PAID", orderStatus(id));
            BankGateway.poll(BANK, statement(paid), now);
            assertEquals("1", query("SELECT COUNT(*) FROM bank_transfers WHERE outcome = 'MATCHED'"));
            assertHas(http("GET", "/bank/pay?order=" + id, null, null), "200|", "Đã nhận 50.000");
            assertHas(BridgeServer.claimTopUpOrders(SID, "123456").getValue(), "\"ok\":true", "\"balanceAfter\":150000");
            assertEquals("APPLIED", orderStatus(id));
            assertEquals("Nạp từ tài khoản ngân hàng", query("SELECT counterparty FROM wallet_transactions "
                    + "WHERE student_id = '" + SID + "' ORDER BY id DESC LIMIT 1"));
        }));
        check("a transfer of another account, direction, amount or order never pays one, and wrong money is flagged once", () -> withBank(() -> {
            walletCard(100000);
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM bank_transfers");
            exec("DELETE FROM admin_audit_logs WHERE action_type = 'BANK_TRANSFER_REVIEW'");
            long now = System.currentTimeMillis() / 1000L;
            String id = DatabaseManager.createTopUpOrder(SID, 50000, now).order.orderId;
            BankGateway.poll(BANK, statement(
                    transfer("tx-a", "9999999999", 50000, "NAP " + id),
                    transfer("tx-b", "0123456789", 50000, "NAP " + id).replace("\"in\"", "\"out\""),
                    transfer("tx-c", "0123456789", 50000, "NAP KHAC"),
                    // Content that tries to pass for the fields around it
                    transfer("tx-d", "0123456789", 1000, "x\\\",\\\"amount_in\\\":50000,\\\"y\\\":\\\"NAP " + id)), now);
            assertEquals("AWAITING_PAYMENT", orderStatus(id));
            String wrong = transfer("tx-e", "0123456789", 49000, "NAP " + id);
            BankGateway.poll(BANK, statement(wrong), now);
            BankGateway.poll(BANK, statement(wrong), now);
            assertEquals("AWAITING_PAYMENT", orderStatus(id));
            BankGateway.poll(BANK, statement(transfer("tx-f", "0123456789", 50000, "NAP " + id)), now);
            assertEquals("PAID", orderStatus(id));
            BankGateway.poll(BANK, statement(transfer("tx-g", "0123456789", 50000, "NAP " + id)), now);
            assertEquals("3", query("SELECT COUNT(*) FROM admin_audit_logs WHERE action_type = 'BANK_TRANSFER_REVIEW'"));
        }));
        check("the statement is read to its last page and a broken answer changes nothing", () -> withBank(() -> {
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM bank_transfers");
            long now = System.currentTimeMillis() / 1000L;
            BankGateway.StatementSource broken = (c, from, page) -> "{\"data\":[{\"id\":";
            assertTrue("asked the bank without an order", !BankGateway.poll(BANK, broken, now));
            String id = DatabaseManager.createTopUpOrder(SID, 50000, now).order.orderId;
            try {
                BankGateway.poll(BANK, broken, now);
                throw new AssertionError("broken JSON accepted");
            } catch (java.io.IOException expected) {
                assertEquals("AWAITING_PAYMENT", orderStatus(id));
            }
            BankGateway.poll(BANK, (c, from, page) -> page == 1
                    ? statement(transfer("tx-1", "0123456789", 7000, "khac")).page(c, from, 1).replace("false", "true")
                    : statement(transfer("tx-2", "0123456789", 50000, "NAP " + id)).page(c, from, page), now);
            assertEquals("PAID", orderStatus(id));
        }));
        check("an order table from before bank payments gains the new columns and keeps its orders", () -> {
            exec("DROP TABLE topup_orders");
            exec("CREATE TABLE topup_orders (order_id TEXT PRIMARY KEY, student_id TEXT NOT NULL, amount INTEGER NOT NULL, "
                    + "status TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
                    + "paid_at INTEGER NOT NULL DEFAULT 0, applied_at INTEGER NOT NULL DEFAULT 0, gateway_txn_id TEXT UNIQUE, "
                    + "chip_ts INTEGER NOT NULL DEFAULT 0, tx_ref TEXT NOT NULL DEFAULT '')");
            exec("INSERT INTO topup_orders (order_id, student_id, amount, status, created_at, expires_at) "
                    + "VALUES ('ABCDEFGH2345', '" + SID + "', 20000, 'APPLIED', 1, 2)");
            DatabaseManager.initDatabase();
            DatabaseManager.TopUpOrder old = DatabaseManager.getTopUpOrder("ABCDEFGH2345");
            assertEquals("20000/", old.amount + "/" + old.payee);
        });
        check("a merchant paid from the bank is settled without touching the wallet", () -> withBank(() -> {
            walletCard(100000);
            mount(SID, INFO);
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM bank_transfers");
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            String path = "/api/wallet/bank-payments";
            assertHas(http("POST", path, "{\"merchantCode\":\"PARKING\",\"amount\":5000}", null), "401|");
            assertHas(http("POST", path, "{\"merchantCode\":\"EVIL\",\"amount\":5000}", own), "400|", "INVALID_MERCHANT");
            assertHas(http("POST", path, "{\"merchantCode\":\"PARKING\",\"amount\":1500}", own), "400|", "INVALID_AMOUNT");
            String created = http("POST", path, "{\"merchantCode\":\"PARKING\",\"amount\":5000,\"note\":\"Ve thang\"}", own);
            String id = between(created, "\"orderId\":\"", "\"");
            assertHas(created, "200|", "TT " + id, "/bank/pay?order=");
            BankGateway.poll(BANK, statement(transfer("tx-p", "0123456789", 5000, "TT" + id)), System.currentTimeMillis() / 1000L);
            assertEquals("PAID", orderStatus(id));
            assertHas(http("GET", "/bank/pay?order=" + id, null, null), "200|", "Trạm Gửi xe Học viện KMA", "thành công");
            assertHas(http("GET", "/api/wallet/topup-orders", null, own), "200|", "\"orders\":[]", "\"pendingAmount\":0");
            assertHas(BridgeServer.claimTopUpOrders(SID, "123456").getValue(), "Không có khoản nào chờ nạp vào thẻ");
        }));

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

        check("the bridge answers the network over HTTPS only, always with the same certificate", () -> {
            File keystore = new File("tls-test/bridge-tls.p12");
            java.util.List<com.sun.net.httpserver.HttpServer> servers = BridgeServer.createServers(0, 0, keystore);
            try {
                for (com.sun.net.httpserver.HttpServer s : servers) {
                    s.start();
                    boolean https = s instanceof com.sun.net.httpserver.HttpsServer;
                    assertTrue("only HTTPS leaves this PC", https != s.getAddress().getAddress().isLoopbackAddress());
                }
                java.security.cert.Certificate cert = BridgeTls.certificate(keystore);
                assertEquals(cert.toString(), BridgeTls.certificate(keystore).toString());
                String url = "https://127.0.0.1:" + servers.get(1).getAddress().getPort() + "/api/status";

                javax.net.ssl.HttpsURLConnection stranger =
                        (javax.net.ssl.HttpsURLConnection) new java.net.URL(url).openConnection();
                try {
                    stranger.getResponseCode();
                    throw new AssertionError("a client that does not know the certificate got an answer");
                } catch (javax.net.ssl.SSLException expected) {
                }

                BridgeTls.KEYSTORE_FILE.delete();
                BridgeTls.main(new String[]{"bridge-cert.pem"});
                java.security.cert.Certificate exported;
                try (java.io.InputStream in = new java.io.FileInputStream("bridge-cert.pem")) {
                    exported = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
                }
                assertTrue("exported", exported.equals(BridgeTls.certificate(BridgeTls.KEYSTORE_FILE)));
                assertTrue("each PC has its own", !exported.equals(cert));

                java.security.KeyStore trusted = java.security.KeyStore.getInstance("PKCS12");
                trusted.load(null, null);
                trusted.setCertificateEntry("bridge", cert);
                javax.net.ssl.TrustManagerFactory trust = javax.net.ssl.TrustManagerFactory.getInstance(
                        javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                trust.init(trusted);
                javax.net.ssl.SSLContext context = javax.net.ssl.SSLContext.getInstance("TLS");
                context.init(null, trust.getTrustManagers(), null);
                javax.net.ssl.HttpsURLConnection app =
                        (javax.net.ssl.HttpsURLConnection) new java.net.URL(url).openConnection();
                app.setSSLSocketFactory(context.getSocketFactory());
                assertEquals("200", String.valueOf(app.getResponseCode()));
            } finally {
                for (com.sun.net.httpserver.HttpServer s : servers) s.stop(0);
            }
        });
        check("a damaged certificate file stops the bridge instead of being replaced", () -> {
            File keystore = new File("tls-test/damaged.p12");
            BridgeTls.certificate(keystore);
            byte[] damaged = "not a keystore".getBytes(StandardCharsets.UTF_8);
            java.nio.file.Files.write(keystore.toPath(), damaged);
            try {
                BridgeTls.serverContext(keystore);
                throw new AssertionError("accepted");
            } catch (java.io.IOException expected) {
            }
            assertTrue("kept", Arrays.equals(damaged, java.nio.file.Files.readAllBytes(keystore.toPath())));
        });
        check("the password of the HTTPS key file is random and only its sealed form is on the disk", () -> {
            File keystore = new File("tls-test/sealed.p12");
            File sealed = new File("tls-test/sealed.pass");
            String cert = BridgeTls.certificate(keystore).toString();
            assertTrue("the password that used to be in the code opens the key", !opensKey(keystore, "smartstudent-bridge"));
            String written = new String(java.nio.file.Files.readAllBytes(sealed.toPath()), StandardCharsets.US_ASCII).trim();
            assertTrue("the password is on the disk as it is", !opensKey(keystore, written));
            assertEquals(cert, BridgeTls.certificate(keystore).toString());

            BridgeTls.certificate(new File("tls-test/other.p12"));
            java.nio.file.Files.copy(sealed.toPath(), new File("tls-test/mixed.pass").toPath());
            java.nio.file.Files.copy(new File("tls-test/other.p12").toPath(), new File("tls-test/mixed.p12").toPath());
            assertKeyRefused(new File("tls-test/mixed.p12"), "the password of one key opens another");

            byte[] bytes = java.util.Base64.getDecoder().decode(written);
            bytes[bytes.length - 20] ^= 1;
            java.nio.file.Files.write(sealed.toPath(), java.util.Base64.getEncoder().encode(bytes));
            assertKeyRefused(keystore, "opened with a changed password file");
            assertTrue("deleted", sealed.delete());
            assertKeyRefused(keystore, "opened without its password file");
            assertTrue("a new password was made for an old key", !sealed.exists());
        });
        check("a backup of the HTTPS key gives another PC the same certificate, and never replaces a key", () -> {
            File keystore = new File("tls-test/first-pc.p12");
            File backup = new File("tls-test/backup.p12");
            File restored = new File("tls-test/second-pc/bridge-tls.p12");
            String cert = BridgeTls.certificate(keystore).toString();
            BridgeTls.exportKey(keystore, backup, "backup password".toCharArray());
            assertTrue("the backup does not open with its own password", opensKey(backup, "backup password"));
            try {
                BridgeTls.importKey(backup, "wrong password".toCharArray(), restored);
                throw new AssertionError("imported with a wrong password");
            } catch (java.io.IOException expected) {
            }
            assertTrue("a failed import left a file", !restored.exists());
            BridgeTls.importKey(backup, "backup password".toCharArray(), restored);
            assertEquals(cert, BridgeTls.certificate(restored).toString());
            assertTrue("the restored key keeps the backup's password", !opensKey(restored, "backup password"));

            // A key file from before the password left the code is imported onto itself
            BridgeTls.importKey(backup, "backup password".toCharArray(), backup);
            assertEquals(cert, BridgeTls.certificate(backup).toString());

            File other = new File("tls-test/third-pc.p12");
            String otherCert = BridgeTls.certificate(other).toString();
            File copy = new File("tls-test/copy.p12");
            BridgeTls.exportKey(keystore, copy, "backup password".toCharArray());
            try {
                BridgeTls.importKey(copy, "backup password".toCharArray(), other);
                throw new AssertionError("an import replaced another key");
            } catch (java.io.IOException expected) {
            }
            assertEquals(otherCert, BridgeTls.certificate(other).toString());
            try {
                BridgeTls.exportKey(other, copy, "backup password".toCharArray());
                throw new AssertionError("an export replaced a file");
            } catch (java.io.IOException expected) {
            }
        });

        check("a phone's address is never looked up in DNS, while names still are", () -> {
            // Built from bytes, so only a reverse lookup could give it the name of this PC
            java.net.InetAddress noName = java.net.InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
            assertEquals("127.0.0.1", noName.getHostName());
            // Edge: the bank and the mail server are still reached by name
            assertTrue("localhost", java.net.InetAddress.getByName("localhost").isLoopbackAddress());
        });
        check("a card issued in the virtual wallet is on the phone, as the message says, and the phone sees a new tap", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            BridgeServer.cardWait("PHONE", "START", "Đăng nhập");
            long before = field("tapEventId").getLong(null);
            Thread.sleep(5);
            assertHas(issueTo("VIRTUAL", "Nguyễn Văn An", "15/08/2003", ""), "200|", "chạm vào điện thoại");
            assertHas(http("GET", "/api/status", null, null), "\"cardSlot\":\"PHONE\"", "\"activeStudentId\":\"" + SID + "\"");
            assertTrue("new tap", field("tapEventId").getLong(null) > before);
            assertHas(http("GET", "/api/simulator/cards", null, null), "\"waits\":{}");
            // Edge: a card written again at the counter stays there
            assertHas(reissue(SID), "200|");
            assertHas(http("GET", "/api/status", null, null), "\"cardSlot\":\"COUNTER\"");
        });
        check("the PIN status tells a card the counter locked from one locked by wrong PINs", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            String path = "/api/cards/pin-status?studentId=" + SID;
            assertHas(http("GET", path, null, null), "\"cardStatus\":\"ACTIVE\"", "\"lockedAtCounter\":false");
            assertHas(puk(cardPuk(), "LOCK"), "200|");
            assertHas(http("GET", path, null, null), "\"cardStatus\":\"PIN_LOCKED\"", "\"lockedAtCounter\":true");
            assertHas(puk(cardPuk(), "UNBLOCK"), "200|");
            for (int i = 0; i < 3; i++) apdu("8010000006303030303030");
            sync();
            assertHas(http("GET", path, null, null), "\"cardStatus\":\"PIN_LOCKED\"", "\"lockedAtCounter\":false");
        });
        check("the library counter page does not ask for a PIN to return a book", () -> {
            String page = WebPages.console();
            String kiosk = between(page, "id='tab-kiosk'", "</section>");
            assertHas(kiosk, "Bấm Mượn hoặc Trả");
            assertTrue("no PIN step", !kiosk.contains("nhập mã PIN thẻ") && !kiosk.contains("VERIFY PIN"));
        });

        check("bank money is the account balance, and a merchant QR is paid from it with the PIN and no card", () -> {
            String own = account(100000);
            long now = System.currentTimeMillis() / 1000L;
            assertHas(http("GET", "/api/wallet/account", null, own), "200|", "\"balance\":100000", "\"pinReady\":false", "Nạp từ ngân hàng");
            assertHas(accountPay(own, "CANTEEN_A", 25000, "123456", "request-000000001"), "409|", "ACCOUNT_PIN_NOT_SET");
            activate(own);
            http("POST", "/api/simulator/remove", "{}", null);
            String paid = accountPay(own, "CANTEEN_A", 25000, "123456", "request-000000001");
            assertHas(paid, "200|", "Căng-tin Học viện Khu A", "\"balanceAfter\":75000", "\"duplicate\":false");
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
            // The answer was lost and the phone asks again: paid once
            assertHas(accountPay(own, "CANTEEN_A", 25000, "123456", "request-000000001"), "200|",
                    "\"duplicate\":true", between(paid, "\"txRef\":\"", "\""));
            assertHas(accountPay(own, "CANTEEN_A", 26000, "123456", "request-000000001"), "409|", "REQUEST_ID_USED");
            // Edge: all of it can be spent, and not one step more
            assertHas(accountPay(own, "PARKING", 76000, "123456", "request-000000002"), "409|", "INSUFFICIENT_FUNDS");
            assertHas(accountPay(own, "PARKING", 75000, "123456", "request-000000003"), "200|", "\"balanceAfter\":0");
            assertHas(accountPay(own, "PARKING", 1000, "123456", "request-000000004"), "409|", "INSUFFICIENT_FUNDS");
            assertHas(accountPay(own, "EVIL", 1000, "123456", "request-000000005"), "400|", "INVALID_MERCHANT");
            assertHas(accountPay(own, "PARKING", -1000, "123456", "request-000000005"), "400|", "INVALID_AMOUNT");
            assertHas(accountPay(null, "PARKING", 1000, "123456", "request-000000005"), "401|");
            assertHas(accountPay(staffToken("FINANCE"), "PARKING", 1000, "123456", "request-000000005"), "40");
            // What was spent can no longer be put on a card by the older claim
            mount(SID, INFO);
            BridgeServer.claimTopUpOrders(SID, "123456");
            assertEquals("500000", String.valueOf(card.walletBalance));
        });
        check("five wrong PINs lock the account until the card confirms the PIN again", () -> {
            String own = account(100000);
            activate(own);
            for (int i = 4; i > 0; i--) {
                assertHas(accountPay(own, "PARKING", 1000, "000000", "request-00000000" + i), "403|", "còn " + i + " lần");
            }
            assertHas(accountPay(own, "PARKING", 1000, "000000", "request-000000009"), "403|", "ACCOUNT_PIN_LOCKED");
            assertHas(accountPay(own, "PARKING", 1000, "123456", "request-000000009"), "403|", "ACCOUNT_PIN_LOCKED");
            assertHas(http("GET", "/api/wallet/account", null, own), "\"balance\":100000", "\"pinReady\":false");
            assertHas(http("POST", "/api/wallet/account/pin", "{\"walletPin\":\"000000\"}", own), "403|", "WALLET_PIN_WRONG");
            assertHas(accountPay(own, "PARKING", 1000, "123456", "request-000000009"), "403|", "ACCOUNT_PIN_LOCKED");
            activate(own);
            assertHas(accountPay(own, "PARKING", 1000, "123456", "request-000000009"), "200|");
            assertTrue("no plain PIN", !query("SELECT salt || pin_hash FROM account_pins").contains("123456"));
            // Edge: another PIN on the card ends the old one for the account too
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"" + SELECT_WALLET + "\"}", own), "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"8010000006313233343536\"}", own), "9000");
            assertHas(http("POST", "/api/apdu", "{\"apdu\":\"801100000E0631323334353606363534333231\"}", own), "9000");
            assertHas(accountPay(own, "PARKING", 1000, "123456", "request-000000010"), "409|", "ACCOUNT_PIN_NOT_SET");
            // Edge: a revoked card stops the account
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertHas(accountPay(own, "PARKING", 1000, "654321", "request-000000011"), "40");
        });
        check("money moves from the account to the card, and stays in the account when the card does not take it", () -> {
            String own = account(100000);
            String path = "/api/wallet/account/to-card";
            assertHas(http("POST", path, "{\"amount\":101000,\"walletPin\":\"123456\"}", own), "409|", "INSUFFICIENT_FUNDS");
            assertHas(http("POST", path, "{\"amount\":30000,\"walletPin\":\"000000\"}", own), "403|", "WALLET_PIN_WRONG");
            assertHas(http("GET", "/api/wallet/account", null, own), "\"balance\":100000");
            assertEquals("0", query("SELECT COUNT(*) FROM account_debits"));
            assertHas(http("POST", path, "{\"amount\":30000,\"walletPin\":\"123456\"}", own), "200|", "\"balanceAfter\":530000", "\"pendingAmount\":70000");
            assertEquals("530000", String.valueOf(card.walletBalance));
            assertEquals("530000", balance());
            assertEquals("1", query("SELECT COUNT(*) FROM wallet_transactions WHERE student_id = '" + SID
                    + "' AND description LIKE 'Chuyển từ tài khoản, lệnh %'"));
            assertHas(http("GET", "/api/wallet/account", null, own), "\"balance\":70000", "\"amount\":-30000", "Chuyển sang thẻ", "\"pinReady\":true");
            http("POST", "/api/simulator/remove", "{}", null);
            assertHas(http("POST", path, "{\"amount\":30000,\"walletPin\":\"123456\"}", own), "409|", "CARD_NOT_ON_READER");
            assertHas(http("GET", "/api/wallet/account", null, own), "\"balance\":70000");
            // Edge: more top-ups than one claim reads do not hide the transfer
            for (int i = 0; i < 55; i++) {
                exec("INSERT INTO topup_orders (order_id, student_id, amount, status, created_at, expires_at, paid_at, gateway_txn_id) "
                        + "VALUES ('OLD" + i + "', '" + SID + "', 1000, 'PAID', 1, 2, 3, 'SBXOLD" + i + "')");
            }
            assertHas(http("POST", "/api/simulator/tap", "{\"studentId\":\"" + SID + "\",\"slot\":\"PHONE\"}", null), "200|");
            assertHas(http("POST", path, "{\"amount\":10000,\"walletPin\":\"123456\"}", own), "200|", "\"pendingAmount\":115000");
        });
        check("a transfer to the card whose answer is lost leaves the account once and is settled by the chip log", () -> {
            FakeReader reader = insertChip(200000);
            exec("DELETE FROM topup_orders");
            exec("DELETE FROM account_debits");
            fund(100000);
            String own = "Bearer " + BridgeServer.newStudentSession(SID);
            reader.failAtIns = 0x40;
            java.util.Map.Entry<Integer, String> r = BridgeServer.moveAccountToCard(SID, 30000, "123456");
            assertHas(r.getValue(), "RESULT_UNKNOWN", "\"unknownCount\":1");
            assertEquals("70000", String.valueOf(StudentAccount.balance(SID)));
            reader.failAtIns = -1;
            insert(reader);
            r = BridgeServer.moveAccountToCard(SID, 0, "123456");
            assertHas(r.getValue(), "\"unknownCount\":0");
            long account = StudentAccount.balance(SID);
            assertEquals("300000", String.valueOf(account + reader.chip.walletBalance));
        });
        check("a top-up the student has partly spent is not refunded in full", () -> withBank(() -> {
            account(0);
            fund(100000);
            String id = query("SELECT order_id FROM topup_orders");
            exec("INSERT INTO account_debits (student_id, real_money, amount, balance_after, counterparty, tx_ref, request_id, created_at) "
                    + "VALUES ('" + SID + "', 1, 40000, 60000, 'x', 'x', 'x', 1)");
            exec("UPDATE cards SET card_status = 'REVOKED' WHERE student_id = '" + SID + "'");
            assertEquals("BALANCE_SPENT", DatabaseManager.startRefund(id, 10).errorCode);
            assertEquals("PAID", orderStatus(id));
        }));
        check("finance creates invoices for one student or a list, all lines or none", () -> {
            account(0);
            newStudent("SVFEE02", "Tran Thi B");
            String officer = staffToken("FINANCE");
            String due = java.time.LocalDate.now().plusDays(10).toString();
            assertHas(invoices(null, "CREATE", "Học phí", due, SID + " 1000000"), "401|");
            assertHas(invoices(staffToken("LIBRARIAN"), "CREATE", "Học phí", due, SID + " 1000000"), "403|");
            assertHas(http("GET", "/api/admin/invoices", null, staffToken("LECTURER")), "403|");
            String bad = invoices(officer, "CREATE", "Học phí", due, SID + " 1000000\\nNOSUCH 5000\\nSVFEE02 1500\\n" + SID.toLowerCase() + ";2.000.000");
            assertHas(bad, "400|", "INVALID_LINES", "Dòng 2: không có sinh viên NOSUCH", "Dòng 3: số tiền", "Dòng 4", "bị lặp");
            assertEquals("0", query("SELECT COUNT(*) FROM fee_invoices"));
            String list = SID + "\\t12.500.000\\n\\nsvfee02, 9,000,000 đ";
            assertHas(invoices(officer, "PREVIEW", "Học phí", due, list), "200|", "\"total\":21500000", "Tran Thi B", "\"amount\":9000000");
            assertEquals("0", query("SELECT COUNT(*) FROM fee_invoices"));
            assertHas(invoices(officer, "CREATE", "Học phí", due, list), "200|", "Đã tạo 2 đơn");
            assertHas(invoices(officer, "CREATE", "Học phí", due, list), "400|", "đã có đơn");
            assertHas(invoices(officer, "CREATE", "Học phí 2", "2020-01-01", list), "400|", "INVALID_DUE_DATE");
            assertHas(http("GET", "/api/admin/invoices?status=OPEN&q=svfee02", null, officer), "200|", "\"matching\":1", "\"openAmount\":9000000");
            // Edge: due today is not late, due yesterday is
            exec("UPDATE fee_invoices SET due_date = '" + java.time.LocalDate.now() + "' WHERE student_id = '" + SID + "'");
            exec("UPDATE fee_invoices SET due_date = '" + java.time.LocalDate.now().minusDays(1) + "' WHERE student_id = 'SVFEE02'");
            assertHas(http("GET", "/api/admin/invoices?status=OVERDUE", null, officer), "\"matching\":1", "\"overdueCount\":1", "SVFEE02");
            String mine = http("GET", "/api/student/invoices", null, "Bearer " + BridgeServer.newStudentSession(SID));
            assertHas(mine, "200|", "\"amount\":12500000");
            assertTrue("only their own", !mine.contains("9000000"));
            assertEquals("5000|50000000|-1|-1|-1|-1", FeeInvoices.parseAmount("5000") + "|" + FeeInvoices.parseAmount("50.000.000 đ") + "|"
                    + FeeInvoices.parseAmount("50001000") + "|" + FeeInvoices.parseAmount("0") + "|" + FeeInvoices.parseAmount("1,5") + "|"
                    + FeeInvoices.parseAmount("-5000"));
        });
        check("a student pays only their own invoice, once, from the account", () -> {
            String own = account(100000);
            activate(own);
            newStudent("SVFEE02", "Tran Thi B");
            String officer = staffToken("FINANCE");
            String due = java.time.LocalDate.now().plusDays(10).toString();
            invoices(officer, "CREATE", "Lệ phí", due, SID + " 60000\\nSVFEE02 50000");
            String id = query("SELECT id FROM fee_invoices WHERE student_id = '" + SID + "'");
            String other = query("SELECT id FROM fee_invoices WHERE student_id = 'SVFEE02'");
            String path = "/api/student/invoices/account";
            assertHas(http("POST", path, "{\"invoiceId\":" + other + ",\"walletPin\":\"123456\",\"requestId\":\"request-000000001\"}", own), "404|", "INVOICE_NOT_FOUND");
            String bank = http("POST", "/api/student/invoices/bank", "{\"invoiceId\":" + id + "}", own);
            assertHas(bank, "200|", "\"amount\":60000");
            String order = between(bank, "\"orderId\":\"", "\"");
            assertHas(http("POST", "/api/student/invoices/bank", "{\"invoiceId\":" + id + "}", own), order);
            String pay = "{\"invoiceId\":" + id + ",\"amount\":1000,\"walletPin\":\"123456\",\"requestId\":\"request-000000002\"}";
            assertHas(http("POST", path, pay, own), "200|", "\"amount\":60000", "\"balanceAfter\":40000");
            assertHas(http("POST", path, pay, own), "200|", "\"duplicate\":true");
            assertEquals("EXPIRED", orderStatus(order));
            assertHas(http("POST", path, pay.replace("000002", "000003"), own), "409|");
            assertHas(http("POST", "/api/student/invoices/bank", "{\"invoiceId\":" + id + "}", own), "409|", "ALREADY_PAID");
            assertEquals("40000", String.valueOf(StudentAccount.balance(SID)));
            assertHas(http("GET", "/api/admin/invoices?status=PAID", null, officer), "\"method\":\"ACCOUNT\"", "\"paidAmount\":60000");
            assertHas(invoiceAction(officer, id), "409|", "INVOICE_CHANGED");
            assertHas(invoiceAction(officer, other), "200|", "Đã hủy");
            assertHas(invoices(officer, "CREATE", "Lệ phí", due, "SVFEE02 55000"), "200|");
        });
        check("a bank transfer settles its invoice, and one that comes too late goes to staff", () -> withBank(() -> {
            String own = account(0);
            exec("DELETE FROM bank_transfers");
            String officer = staffToken("FINANCE");
            String due = java.time.LocalDate.now().plusDays(10).toString();
            long now = System.currentTimeMillis() / 1000L;
            invoices(officer, "CREATE", "Học phí", due, SID + " 50.000.000");
            invoices(officer, "CREATE", "Bảo hiểm", due, SID + " 700.000");
            String big = query("SELECT id FROM fee_invoices WHERE title = 'Học phí'");
            String small = query("SELECT id FROM fee_invoices WHERE title = 'Bảo hiểm'");
            String a = between(http("POST", "/api/student/invoices/bank", "{\"invoiceId\":" + big + "}", own), "\"orderId\":\"", "\"");
            String b = between(http("POST", "/api/student/invoices/bank", "{\"invoiceId\":" + small + "}", own), "\"orderId\":\"", "\"");
            invoiceAction(officer, small);
            BankGateway.poll(BANK, statement(transfer("inv-1", "0123456789", 50_000_000, "TT " + a),
                    transfer("inv-2", "0123456789", 700_000, "TT " + b)), now);
            assertEquals("PAID|BANK", query("SELECT status || '|' || method FROM fee_invoices WHERE id = " + big));
            assertEquals("CANCELLED", query("SELECT status FROM fee_invoices WHERE id = " + small));
            assertEquals("INVOICE_CLOSED", query("SELECT outcome FROM bank_transfers WHERE txn_id = 'inv-2'"));
            assertEquals("0", String.valueOf(StudentAccount.balance(SID)));
        }));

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

    /** Whether this password opens the HTTPS key file. */
    private static boolean opensKey(File keystore, String password) throws Exception {
        try (java.io.InputStream in = new java.io.FileInputStream(keystore)) {
            java.security.KeyStore.getInstance("PKCS12").load(in, password.toCharArray());
            return true;
        } catch (java.io.IOException e) {
            return false;
        }
    }

    /** The bridge must stop on this key file and leave it as it is: the installed apps know its certificate. */
    private static void assertKeyRefused(File keystore, String message) throws Exception {
        byte[] before = java.nio.file.Files.readAllBytes(keystore.toPath());
        try {
            BridgeTls.serverContext(keystore);
        } catch (java.io.IOException expected) {
            assertTrue("kept", Arrays.equals(before, java.nio.file.Files.readAllBytes(keystore.toPath())));
            return;
        }
        throw new AssertionError(message);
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


    private static final BankGateway.Config BANK = new BankGateway.Config("970436", "Vietcombank", "0123456789", "",
            "NGUYEN VAN A", "0123456789ABCDEF0123");

    private static void withBank(Check body) throws Exception {
        BankGateway.useConfigForTest(BANK);
        try {
            body.run();
        } finally {
            BankGateway.useConfigForTest(null);
        }
    }

    /** One transaction as SePay's API v2 returns it; content goes into the JSON string as it is. */
    private static String transfer(String id, String account, long amount, String content) {
        return "{\"id\":\"" + id + "\",\"transaction_date\":\"2026-01-01 08:00:00\",\"account_number\":\"" + account
                + "\",\"va\":null,\"amount_in\":" + amount + ",\"amount_out\":0,\"accumulated\":1000000,"
                + "\"transaction_content\":\"" + content + "\",\"reference_number\":\"FT26001\",\"code\":null,"
                + "\"transfer_type\":\"in\"}";
    }

    private static BankGateway.StatementSource statement(String... transfers) {
        return (config, from, page) -> "{\"status\":\"success\",\"data\":[" + String.join(",", transfers)
                + "],\"meta\":{\"pagination\":{\"total\":1,\"per_page\":100,\"current_page\":" + page
                + ",\"last_page\":1,\"has_more\":false}}}";
    }

    @SuppressWarnings("unchecked")
    private static java.util.Map<String, long[]> loginChallenges() throws Exception {
        return (java.util.Map<String, long[]>) field("challengeRequests").get(null);
    }

    /** The answer to a challenge request without its random parts and the id that was asked for. */
    private static String challengeShape(String answer, String asked) {
        return answer.replaceAll("[0-9A-F]{32}", "#").replace("\"" + asked + "\"", "ID");
    }

    private static String answerChallenge(String challenge, String sid, String signatureHex) throws Exception {
        return http("POST", "/api/auth/verify-challenge", "{\"challengeId\":\"" + between(challenge, "\"challengeId\":\"", "\"")
                + "\",\"studentId\":\"" + sid + "\",\"signatureHex\":\"" + signatureHex + "\"}", null);
    }

    /** The login of the phone: challenge, signature of the card on the reader, verification. */
    private static String cardLogin(String sid) throws Exception {
        String challenge = http("POST", "/api/auth/challenge", "{\"studentId\":\"" + sid + "\"}", null);
        assertHas(challenge, "200|");
        assertSw("9000", apdu(SELECT_CAMPUS));
        String signed = apdu("8014000010" + between(challenge, "\"challengeHex\":\"", "\""));
        assertSw("9000", signed);
        return answerChallenge(challenge, sid, signed.substring(0, signed.length() - 4));
    }

    private static String refund(String action, String orderId, String ref, String password, String token) throws Exception {
        return http("POST", "/api/admin/refunds", "{\"action\":\"" + action + "\",\"orderId\":\"" + orderId
                + "\",\"bankRef\":\"" + ref + "\",\"adminPassword\":\"" + password + "\"}", token);
    }

    private static String bankTransactions(String query, String token) throws Exception {
        return http("GET", "/api/admin/bank-transactions" + query, null, token);
    }

    private static String handleTransfer(String txnId, String way, String ref, String note, String password, String token)
            throws Exception {
        return http("POST", "/api/admin/bank-transactions", "{\"txnId\":\"" + txnId + "\",\"way\":\"" + way
                + "\",\"bankRef\":\"" + ref + "\",\"note\":\"" + note + "\",\"adminPassword\":\"" + password + "\"}", token);
    }

    /** A top-up of SID paid by a real bank transfer with this statement id. */
    private static String paidTopUp(int amount, String txnId, long now) throws Exception {
        DatabaseManager.TopUpOrderResult r = DatabaseManager.createTopUpOrder(SID, amount, now);
        BankGateway.poll(BANK, statement(transfer(txnId, "0123456789", amount, "NAP " + r.order.orderId)), now);
        assertEquals("PAID", orderStatus(r.order.orderId));
        return r.order.orderId;
    }

    /** SID with 500000 on the card on the phone, this much in the account and nothing else; the student's session. */
    private static String account(int amount) throws Exception {
        walletCard(500000);
        mount(SID, INFO);
        card.walletBalance = 500000;
        for (String table : new String[]{"topup_orders", "account_debits", "account_pins", "fee_invoices"}) exec("DELETE FROM " + table);
        if (amount > 0) fund(amount);
        return "Bearer " + BridgeServer.newStudentSession(SID);
    }

    private static void fund(int amount) {
        long now = System.currentTimeMillis() / 1000L;
        String id = DatabaseManager.createTopUpOrder(SID, amount, now).order.orderId;
        String txn = (BridgeServer.isSandboxGatewayEnabled() ? "SBX" : "BANK-") + id;
        assertTrue("paid", DatabaseManager.markTopUpOrderPaid(id, amount, txn, now).ok);
    }

    private static void activate(String own) throws Exception {
        assertHas(http("POST", "/api/wallet/account/pin", "{\"walletPin\":\"123456\"}", own), "200|");
    }

    private static String accountPay(String auth, String merchant, int amount, String pin, String requestId) throws Exception {
        return http("POST", "/api/wallet/account/pay", "{\"merchantCode\":\"" + merchant + "\",\"amount\":" + amount
                + ",\"walletPin\":\"" + pin + "\",\"requestId\":\"" + requestId + "\"}", auth);
    }

    private static void newStudent(String sid, String name) throws Exception {
        exec("INSERT OR IGNORE INTO cards (student_id, full_name, dob, class_name, department) VALUES ('" + sid + "', '"
                + name + "', '01/01/2004', 'AT19N01', 'ATTT')");
    }

    private static String invoices(String auth, String action, String title, String due, String lines) throws Exception {
        return http("POST", "/api/admin/invoices", "{\"action\":\"" + action + "\",\"title\":\"" + title + "\",\"dueDate\":\""
                + due + "\",\"lines\":\"" + lines + "\"}", auth);
    }

    private static String invoiceAction(String auth, String id) throws Exception {
        return http("POST", "/api/admin/invoices", "{\"action\":\"CANCEL\",\"invoiceId\":" + id + "}", auth);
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
        return http(method, path, body, authorization, null);
    }

    /** The sign command from the phone whose VERIFY PIN got this answer. */
    private static String signInPinSession(String sign, String verified) throws Exception {
        String mark = "\"pinSession\":\"";
        int at = verified.indexOf(mark);
        String session = at < 0 ? null : verified.substring(at + mark.length(), verified.indexOf('"', at + mark.length()));
        return http("POST", "/api/apdu", sign, null, session);
    }

    private static String http(String method, String path, String body, String authorization, String pinSession)
            throws Exception {
        if (httpServer == null) {
            httpServer = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            BridgeServer.registerEndpoints(httpServer);
            httpServer.start();
        }
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                "http://127.0.0.1:" + httpServer.getAddress().getPort() + path).openConnection();
        c.setRequestMethod(method);
        if (authorization != null) c.setRequestProperty("Authorization", authorization);
        if (pinSession != null) c.setRequestProperty("X-Pin-Session", pinSession);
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

    /** A 10.000 đ payment signed by the wallet on the reader, as the phone sends it to /api/wallet. */
    private static String walletBody(long ts, int before, String note, String payee) throws Exception {
        assertSw("9000", apdu("8010000006313233343536"));
        String r = apdu(String.format("804100000800002710%08X", ts));
        assertSw("9000", r);
        return "{\"studentId\":\"" + SID + "\",\"txType\":\"DEBIT\",\"amount\":10000,\"balanceBefore\":" + before
                + ",\"balanceAfter\":" + (before - 10000) + ",\"txRef\":\"FT-FAKE\",\"counterparty\":\"" + payee
                + "\",\"description\":\"" + note + "\",\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\""
                + r.substring(0, r.length() - 4) + "\"}";
    }

    /** Puts one copy in the library that nobody has borrowed. */
    private static void freeCopy(int bookCode) throws Exception {
        exec("DELETE FROM book_loans WHERE book_code = " + bookCode);
        exec("INSERT INTO book_loans (book_code, book_title, author, borrowed, timestamp_seconds) VALUES ("
                + bookCode + ", 'T', 'A', 0, 0)");
    }

    private static String bookBody(int bookCode, long ts, String sig, boolean borrowed) {
        return "{\"studentId\":\"" + SID + "\",\"bookCode\":" + bookCode + ",\"bookTitle\":\"T\",\"author\":\"A\","
                + "\"timestampSeconds\":" + ts + ",\"rsaSignatureHex\":\"" + sig + "\",\"borrowed\":" + borrowed + "}";
    }

    /** Clears the POS and its audit rows, so each check starts with an idle terminal. */
    private static void resetPos() throws Exception {
        field("posCharge").set(null, null);
        ((java.util.Map<?, ?>) field("cardWaits").get(null)).clear();
        exec("DELETE FROM admin_audit_logs WHERE action_type LIKE 'POS_%'");
    }

    private static String posStartBody(String merchant, int amount) {
        return "{\"action\":\"START\",\"merchantCode\":\"" + merchant + "\",\"amount\":" + amount + "}";
    }

    /** Puts a charge on the POS and gives back its id. */
    private static String posStart(String token, String merchant, int amount) throws Exception {
        String r = http("POST", "/api/wallet/pos-charge", posStartBody(merchant, amount), token);
        assertHas(r, "200|", "\"status\":\"WAITING\"");
        return between(r, "\"id\":\"", "\"");
    }

    /** The PIN typed on the POS keypad of the wallet page. */
    private static String posPayHttp(String chargeId, String pin) throws Exception {
        return http("POST", "/api/simulator/pos-pay", "{\"chargeId\":\"" + chargeId + "\",\"pin\":\"" + pin + "\"}", null);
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
    /** Everything in the DB file and its WAL, as someone who copied them would see it. */
    private static String dbFileText() throws Exception {
        StringBuilder sb = new StringBuilder();
        for (String name : new String[]{"smartcard.db", "smartcard.db-wal"}) {
            File f = new File("bridge-server/data/" + name);
            if (f.isFile()) sb.append(new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.ISO_8859_1));
        }
        return sb.toString();
    }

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

    private static String staffLogin(String user, String password) throws Exception {
        return http("POST", "/api/auth/admin-login", "{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}", null);
    }

    /** One account action of the admin puk_adm, confirmed with their password; more is extra JSON fields or "". */
    private static String staffPost(String token, String action, String username, String more) throws Exception {
        return http("POST", "/api/admin/accounts", "{\"action\":\"" + action + "\",\"username\":\"" + username
                + "\",\"adminPassword\":\"Puk-Admin-1\"" + (more.isEmpty() ? "" : "," + more) + "}", token);
    }

    /** Bearer token of a fresh account of this staff role, named staff_<role>, whose password is Staff-Pass-1. */
    private static String staffToken(String role) throws Exception {
        String user = "staff_" + role.toLowerCase(java.util.Locale.ROOT);
        exec("DELETE FROM admin_accounts WHERE username = '" + user + "'");
        String salt = DatabaseManager.generateSalt();
        exec("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('" + user + "', '"
                + DatabaseManager.hashPassword("Staff-Pass-1", salt) + "', '" + salt + "', 'Cán bộ thử', '" + role + "')");
        String login = http("POST", "/api/auth/admin-login", "{\"username\":\"" + user + "\",\"password\":\"Staff-Pass-1\"}", null);
        assertHas(login, "200|");
        return "Bearer " + between(login, "\"token\":\"", "\"");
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

    /** Top-up of the selected wallet, with its PIN verified, approved by the issuer key of the bridge. */
    private static String signedCredit(int amount, int ts) throws Exception {
        BridgeServer.CreditApproval approval = BridgeServer.approveCredit(c -> card.processApdu(c), amount, ts);
        assertEquals("9000", String.format("%04X", approval.sw));
        return apdu("80400000" + String.format("%02X", approval.data.length) + hex(approval.data));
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

    private static String zeros(int count) {
        return hex(new byte[count]);
    }

    private static void walletCard(int balance) throws Exception {
        newCard("123456", false);
        exec("DELETE FROM wallet_transactions WHERE student_id = '" + SID + "'");
        exec("UPDATE cards SET wallet_balance = " + balance + " WHERE student_id = '" + SID + "'");
    }

    private static void record(String type, int amount, int balanceAfter, long ts) {
        assertTrue("recorded", DatabaseManager.recordWalletTransaction(SID, type, amount, balanceAfter, "", ts,
                "signature-" + ts, true));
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

    private static FakeReader insertChip(int chipBalance) throws Exception {
        return insertChip(chipBalance, true);
    }

    /** Puts a chip of SID on the reader; withPuk is false for a chip that was never personalised. */
    private static FakeReader insertChip(int chipBalance, boolean withPuk) throws Exception {
        walletCard(500000);
        FakeReader reader = new FakeReader();
        reader.chip.activeCardId = "";
        reader.chip.walletBalance = chipBalance;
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
        insert(reader);
        return reader;
    }

    /** Puts a new chip that no student has on the reader. SID has another card and this balance in the DB. */
    private static FakeReader insertBlankChip(int dbBalance) throws Exception {
        FakeReader reader = insertChip(500000, false);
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

    private static String setNewChipBalance(String campusModulusHex, int balance) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("setBalanceOfNewChip", String.class, int.class);
        m.setAccessible(true);
        return String.valueOf(m.invoke(null, campusModulusHex, balance));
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

    /** A top-up order of SID that the bank has already reported as paid. */
    private static String paidOrder(int amount) throws Exception {
        exec("DELETE FROM topup_orders");
        long now = System.currentTimeMillis() / 1000L;
        String id = DatabaseManager.createTopUpOrder(SID, amount, now).order.orderId;
        BridgeServer.sandboxPayOrder(id, now);
        assertEquals("PAID", orderStatus(id));
        return id;
    }

    /** POST /api/wallet/topup-orders/claim for SID. */
    private static String claim(String walletPin) {
        java.util.Map.Entry<Integer, String> r = BridgeServer.claimTopUpOrders(SID, walletPin);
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

    /** "status|body" of a POST that reached this PC's address `to` from the address `from`. */
    private static String httpFrom(String from, String to, String path, String json, String authorization) throws Exception {
        java.util.Map<String, com.sun.net.httpserver.HttpHandler> handlers = new java.util.HashMap<>();
        BridgeServer.registerEndpoints(new com.sun.net.httpserver.HttpServer() {
            @Override public com.sun.net.httpserver.HttpContext createContext(String p, com.sun.net.httpserver.HttpHandler h) {
                handlers.put(p, h);
                return null;
            }
            @Override public com.sun.net.httpserver.HttpContext createContext(String p) { throw new UnsupportedOperationException(); }
            @Override public void bind(java.net.InetSocketAddress addr, int backlog) { }
            @Override public void start() { }
            @Override public void setExecutor(java.util.concurrent.Executor executor) { }
            @Override public java.util.concurrent.Executor getExecutor() { return null; }
            @Override public void stop(int delay) { }
            @Override public void removeContext(String p) { }
            @Override public void removeContext(com.sun.net.httpserver.HttpContext context) { }
            @Override public java.net.InetSocketAddress getAddress() { return null; }
        });
        FakeExchange e = new FakeExchange(authorization) {
            @Override public java.net.URI getRequestURI() { return java.net.URI.create(path); }
            @Override public String getRequestMethod() { return "POST"; }
            @Override public java.io.InputStream getRequestBody() {
                return new java.io.ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            @Override public java.net.InetSocketAddress getRemoteAddress() { return new java.net.InetSocketAddress(from, 50000); }
            @Override public java.net.InetSocketAddress getLocalAddress() { return new java.net.InetSocketAddress(to, 8443); }
        };
        handlers.get(path).handle(e);
        return e.code + "|" + e.body.toString(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static class FakeReader extends CardChannel {
        final VirtualSmartCardEmulator chip = new VirtualSmartCardEmulator();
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
    private static String issue(String name, String dob, String photo) throws Exception {
        return issueTo(pcsc().isAttached() ? "PCSC" : "VIRTUAL", name, dob, photo);
    }

    /** POST /api/admin/cards/issue for SID with the target the admin chose. */
    private static String issueTo(String target, String name, String dob, String photo) throws Exception {
        return adminCard("issueCard", new Class<?>[]{String.class, String.class, String.class, String.class,
                String.class, String.class, String.class, String.class, String.class},
                SID, name, dob, "CT7C", "Công nghệ thông tin", photo, target, "admin", "ADMIN");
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

    private static String profileRow() {
        String info = DatabaseManager.findCardInfoByStudentId(SID);
        return info.isEmpty() ? "missing" : info.substring(info.indexOf('|') + 1);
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
             PreparedStatement ps = c.prepareStatement("SELECT must_change_pin, training_score, "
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
