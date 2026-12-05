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
        check("counter top-up credits the chip on the reader and stores its receipt", () -> {
            FakeReader reader = insertChip(200000);
            assertEquals("200|250000", topUp(50000, "123456"));
            assertEquals("250000", String.valueOf(reader.chip.walletBalance));
            assertEquals("250000", balance());
            assertEquals("1", count("wallet_transactions"));
        });
        check("counter top-up with a missing or wrong wallet PIN changes nothing", () -> {
            FakeReader reader = insertChip(200000);
            assertEquals("400|WALLET_PIN_REQUIRED", topUp(50000, ""));
            assertEquals("400|WALLET_PIN_REQUIRED", topUp(50000, "12345"));
            assertEquals("400|WALLET_PIN_REQUIRED", topUp(50000, "1234567"));
            assertEquals("3", String.valueOf(reader.chip.walletPinTries));
            assertEquals("403|WALLET_PIN_WRONG", topUp(50000, "000000"));
            assertEquals("200000", String.valueOf(reader.chip.walletBalance));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
        });
        check("counter top-up refuses another student's chip", () -> {
            FakeReader reader = insertChip(200000);
            storeForeignKey(SID);
            assertEquals("409|CARD_MISMATCH", topUp(50000, "123456"));
            assertEquals("200000", String.valueOf(reader.chip.walletBalance));
            assertEquals("500000", balance());
        });
        check("counter top-up reports an unknown result when the reader is lost during the credit", () -> {
            FakeReader reader = insertChip(200000);
            reader.failAtIns = 0x40;
            assertEquals("502|RESULT_UNKNOWN", topUp(50000, "123456"));
            assertEquals("500000", balance());
            assertEquals("0", count("wallet_transactions"));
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
        check("virtual INS 20 accepts 1 to 240 bytes like the applet", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("6700", apdu("8020000000"));
            assertSw("6700", apdu("80200000F1" + zeros(241)));
            assertEquals(hex(INFO.getBytes(StandardCharsets.UTF_8)) + "9000", apdu("8021000000"));
            assertSw("9000", apdu("80200000F0" + zeros(240)));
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
            assertHas(reader("UNBLOCK", "", "", "88888888"), "\"success\":true", "\"triesLeft\":3");
            assertHas(reader("READ", "123456", "", ""), "\"success\":true", "\"fullName\":\"Test Student\"");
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

            assertHas(reader("UNBLOCK", "", "", "88888888"), "\"success\":true", "\"dbUpdated\":true");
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
            assertHas(html, "id='tab-manage'", "id='tab-issue'", "id='tab-audit'",
                    "id='tab-btn-manage'", "id='btnWebChangePw'",
                    "/api/admin/cards/issue", "/api/admin/cards/update", "/api/admin/cards/puk",
                    "/api/admin/cards/reissue", "/api/admin/cards/mount", "/api/cards/topup", "/api/cards/revoke",
                    "/api/cards/detail", "/api/identity/verify-qr", "/api/audit-logs",
                    "/api/admin/change-password", "UNLOCK_WALLET");
            assertHas(html, "if(role==='ADMIN') return ['cards','manage','issue','audit','chip'");
            for (String gone : new String[]{"SUPER_ADMIN", "CARD_ADMIN", "LECTURER", "LIBRARIAN", "admStaffRole",
                    "tab-staff", "tab-btn-staff", "admLoadStaff", "admCreateStaff", "/api/admin/accounts", "'staff'"}) {
                assertTrue("web console still knows " + gone, !html.contains(gone));
            }
        });
        check("old staff roles become ADMIN or are removed, leaving only the admin role", () -> {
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
            assertEquals("", staffRole("old_lec"));
            assertEquals("", staffRole("old_lib"));
            String accounts = DatabaseManager.getAllAdminAccountsJson();
            assertTrue("only admins listed", !accounts.matches("(?s).*\"role\":\"(?!ADMIN\").*"));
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
            String cipherA = apdu("8021010000");
            assertSw("9000", cipherA);
            String sid2 = "TEST02";
            exec("DELETE FROM cards WHERE student_id = '" + sid2 + "'");
            DatabaseManager.upsertCardAtomic(sid2, "Same Name", "01/01/2003", "CT7C", "CNTT",
                    "123456", false, 77, 3, "", "", "", true);
            mount(sid2, "SAME|Same Name|01/01/2003|CT7C|CNTT");
            assertSw("9000", apdu(SELECT_CAMPUS));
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
            byte[] attSig = sign(reader.chip.rsaKeyPair);
            Method mAtt = BridgeServer.class.getDeclaredMethod("verifyAttendanceSignatureOnServer",
                    String.class, byte[].class, String.class);
            mAtt.setAccessible(true);
            assertTrue("attendance sig rejected", !(Boolean) mAtt.invoke(null, SID, bookPayload, hex(attSig)));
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
            assertSw("9000", apdu("80400000080000271000000BBD"));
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
            assertTrue("AES inspect succeeded", aesJson.contains("\"ok\":true") && aesJson.contains("\"action\":\"AES_RAW\""));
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
        check("chip memory dump returns public AES/RSA without PIN and full profile/wallet with PIN", () -> {
            walletCard(500000);
            mount(SID, INFO);
            Method mDump = BridgeServer.class.getDeclaredMethod("dumpActiveChipJson", String.class, String.class);
            mDump.setAccessible(true);

            String pubDump = (String) mDump.invoke(null, "", "");
            assertTrue("public dump ok", pubDump.contains("\"ok\":true") && pubDump.contains("\"cardPresent\":true"));
            assertTrue("has raw AES ciphertext", !pubDump.contains("\"aesCipherLen\":0"));
            assertTrue("has campus & wallet RSA keys", pubDump.contains("\"modulusLen\":128"));
            assertTrue("did not unlock without PIN", pubDump.contains("\"pinVerified\":false"));
            assertTrue("no PIN try consumed", pubDump.contains("\"triesLeft\":3"));

            String fullDump = (String) mDump.invoke(null, "123456", "123456");
            assertTrue("full dump unlocked", fullDump.contains("\"pinVerified\":true"));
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
            // Accented letters take several bytes; a 48-byte profile gets one more full block of padding
            String fullBlocks = SID + "|" + "A".repeat(20) + "|01/01/2003|CT7C|CNTT";
            assertEquals("48", String.valueOf(fullBlocks.length()));
            for (String info : new String[]{INFO, SID + "|Vũ Ngọc Hải|01/01/2003|CT7C|CNTT", fullBlocks}) {
                walletCard(500000);
                mount(SID, info);
                byte[] plain = info.getBytes(StandardCharsets.UTF_8);
                String open = (String) mDump.invoke(null, "123456", "123456");
                assertHas(open, "\"profileHex\":\"" + hex(plain) + "\"",
                        "\"aesCipherLen\":" + (plain.length / 16 + 1) * 16 + ",", "[Khóa bí mật AES-128");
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
            assertTrue("topped up", DatabaseManager.topUpCardWallet(SID, 1000, "", "admin", "ADMIN").ok);
            String logs = DatabaseManager.getAuditLogsJson(SID, 50);
            assertEquals("4", String.valueOf(logs.split("\"actionType\"", -1).length - 1));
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
        check("PUK unblock resets persisted virtual EEPROM PIN back to 123456 across restart", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu("801100000E0631323334353606383839393030"));
            assertSw("9000", apdu("80120000083838383838383838"));

            BridgeServer.VirtualSmartCardEmulator restarted = new BridgeServer.VirtualSmartCardEmulator(true);
            restarted.loadSnapshot(SID, INFO, "");
            assertSw("9000", hex(restarted.processApdu(bytes(SELECT_CAMPUS))));
            assertSw("63C2", hex(restarted.processApdu(bytes("8010000006383839393030"))));
            assertSw("9000", hex(restarted.processApdu(bytes("8010000006313233343536"))));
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
            assertEquals("0001D4C09000", apdu("8042000000"));
            assertEquals("1", String.valueOf(DatabaseManager.getAuditLogsJson(SID, 50).split("ISSUE_CARD", -1).length - 1));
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
        check("the web console issues onto a blank PC/SC chip and gives it the opening balance", () -> {
            newCard("123456", false);
            exec("DELETE FROM cards WHERE student_id = '" + SID + "'");
            String mounted = card.activeCardId;
            FakeReader r = new FakeReader();
            r.chip.activeCardId = "";
            insert(r);
            assertHas(issue("Nguyễn Văn An", "15/08/2003", 70000, ""), "200|");
            assertEquals("70000", String.valueOf(r.chip.walletBalance));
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
            assertHas(update("Trần Thị Bình", "CT7D", 101, "88888888"), "400|", "rèn luyện");
            assertHas(update("Trần Thị Bình", "CT7D", 90, "88888888"), "200|");
            assertEquals("Trần Thị Bình|01/01/2003|CT7D|CNTT", profileRow());
            assertEquals("123456|90|3|0|ACTIVE", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertEquals(SID + "|Trần Thị Bình|01/01/2003|CT7D|CNTT", text(apdu("8021000000")));
            assertEquals("1", String.valueOf(DatabaseManager.getAuditLogsJson(SID, 50).split("UPDATE_CARD", -1).length - 1));
            assertTrue("locked", DatabaseManager.lockCardByPuk(SID, "admin", "ADMIN"));
            assertHas(update("Lê Văn C", "CT7D", 90, "88888888"), "409|", "khóa");
            assertEquals("Trần Thị Bình|01/01/2003|CT7D|CNTT", profileRow());
        });
        check("the web console locks and unblocks both applets with the admin PUK and the DB follows", () -> {
            newCard("123456", false);
            mount(SID, INFO);
            assertHas(puk("12345678", "LOCK"), "403|", "Sai mã PUK");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertHas(puk("88888888", "LOCK"), "200|");
            assertEquals("123456|77|3|1|PIN_LOCKED", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertTrue("campus PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertTrue("wallet PIN refused", !apdu("8010000006313233343536").endsWith("9000"));
            assertHas(puk("88888888", "UNBLOCK"), "200|", "123456");
            assertEquals("123456|77|3|0|ACTIVE", row());
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertHas(puk("88888888", "UNPLUG"), "400|");
            assertTrue("revoked", DatabaseManager.revokeCard(SID, "lost", "admin", "ADMIN"));
            assertHas(puk("88888888", "UNBLOCK"), "409|", "thu hồi");
            assertHas(puk("88888888", "LOCK"), "409|");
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
            assertHas(puk("88888888", "UNLOCK_WALLET"), "200|", "PIN Ví về 123456");
            assertSw("9000", apdu(SELECT_WALLET));
            assertSw("9000", apdu("8010000006313233343536"));
            assertSw("9000", apdu(SELECT_CAMPUS));
            assertSw("9000", apdu("8010000006363534333231"));
            assertEquals("123456|77|3|0|ACTIVE", row());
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

        System.out.println("total=" + (passed + failed) + " passed=" + passed + " failed=" + failed);
        System.exit(failed == 0 ? 0 : 1);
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

    private static boolean verify(String sid, byte[] signature) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("verifyIdentityQrSignature",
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
    private static FakeReader insertChip(int chipBalance) throws Exception {
        walletCard(500000);
        FakeReader reader = new FakeReader();
        reader.chip.activeCardId = "";
        reader.chip.walletBalance = chipBalance;
        DatabaseManager.updateCardPublicKey(SID,
                ((RSAPublicKey) reader.chip.rsaKeyPair.getPublic()).getModulus().toString(16), "010001");
        insert(reader);
        return reader;
    }

    /** Puts a new chip that no student has on the reader. SID has another card and this balance in the DB. */
    private static FakeReader insertBlankChip(int dbBalance) throws Exception {
        FakeReader reader = insertChip(500000);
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

    private static String topUp(int amount, String walletPin) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("topUpPhysicalCard", String.class, int.class, String.class,
                String.class, String.class, String.class);
        m.setAccessible(true);
        DatabaseManager.TopUpResult r = (DatabaseManager.TopUpResult) m.invoke(null, SID, amount, "", walletPin,
                "admin", "ADMIN");
        return r.httpStatus + "|" + (r.ok ? String.valueOf(r.balanceAfter) : r.errorCode);
    }

    /** PC/SC channel to a second card emulator, which can be pulled out at a chosen instruction. */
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
        return adminCard("issueCard", new Class<?>[]{String.class, String.class, String.class, String.class,
                String.class, long.class, String.class, String.class, String.class},
                SID, name, dob, "CT7C", "Công nghệ thông tin", balance, photo, "admin", "ADMIN");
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
