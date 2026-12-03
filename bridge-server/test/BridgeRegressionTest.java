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
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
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

        check("virtual card login works when the DB holds a key from an earlier run", () -> {
            newCard("123456", true, false);
            storeForeignKey(SID);
            mount(SID, INFO);
            assertTrue("signature accepted", verify(SID, sign(card.rsaKeyPair)));
        });
        check("mounting a virtual card keeps the key registered in the DB", () -> {
            newCard("123456", true, false);
            String registered = storeForeignKey(SID);
            mount(SID, INFO);
            verify(SID, sign(card.rsaKeyPair));
            assertEquals(registered, DatabaseManager.getCardPublicKey(SID).modulusHex);
        });
        check("a key that belongs to neither the card nor the DB is rejected", () -> {
            newCard("123456", true, false);
            mount(SID, INFO);
            assertTrue("signature rejected", !verify(SID, sign(newKey())));
        });
        check("renaming the mounted card with INS 20 does not give it another student's identity", () -> {
            newCard("123456", true, false);
            DatabaseManager.upsertCardAtomic("VICTIM", "Victim", "01/01/2003", "C", "D", "", false, 80, 0, true,
                    "", "", "", true);
            storeForeignKey("VICTIM");
            mount(SID, INFO);
            assertSw("9000", apdu("8010000006313233343536"));
            byte[] info = "VICTIM|Victim|01/01/2003|C|D".getBytes(StandardCharsets.UTF_8);
            assertSw("9000", apdu(String.format("80200000%02X", info.length) + hex(info)));
            assertTrue("signature rejected", !verify("VICTIM", sign(card.rsaKeyPair)));
        });
        check("mounting keeps PIN, lab access, score and attendance", () -> {
            newCard("654321", false, false);
            mount(SID, INFO);
            assertEquals("654321|0|77|3|0|ACTIVE", row());
        });
        check("editing a card without a PIN keeps the stored PIN", () -> {
            newCard("654321", true, false);
            DatabaseManager.upsertCardAtomic(SID, "Renamed", "", "", "", "", false, 77, 3, true, "", "", "", false);
            assertEquals("654321|1|77|3|0|ACTIVE", row());
        });
        check("a new card without a PIN gets the default PIN", () -> {
            newCard("", true, false);
            assertEquals("123456|1|77|3|0|ACTIVE", row());
        });
        check("syncing a card while another unlocked card state is loaded keeps its lock", () -> {
            newCard("123456", true, true);
            card.activeCardId = SID;
            card.activeInfoUtf8 = INFO;
            card.adminLocked = false;
            card.pinTriesRemaining = 3;
            sync();
            assertEquals("123456|1|77|3|1|PIN_LOCKED", row());
        });
        check("mounting an expired card keeps it EXPIRED", () -> {
            newCard("123456", true, false);
            exec("UPDATE cards SET expires_at = 1 WHERE student_id = '" + SID + "'");
            mount(SID, INFO);
            assertEquals("EXPIRED", DatabaseManager.getCardStatus(SID));
        });
        check("three wrong PINs still lock the card in the DB", () -> {
            newCard("123456", true, false);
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
            newCard("123456", true, false);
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
            newCard("123456", true, false);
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
            int before = card.walletBalance;
            reader.failAtIns = 0x41;
            Method m = BridgeServer.class.getDeclaredMethod("transmitApdu", byte[].class);
            m.setAccessible(true);
            assertEquals("6F00", hex((byte[]) m.invoke(null, (Object) bytes("80410000080000271000000064"))));
            assertEquals(String.valueOf(before), String.valueOf(card.walletBalance));
        });

        System.out.println("total=" + (passed + failed) + " passed=" + passed + " failed=" + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    private static void check(String name, Check body) throws Exception {
        field("pcscChannel").set(null, null);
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
    private static void newCard(String pin, boolean lab, boolean locked) throws Exception {
        card.loadSnapshot("CT070318", "CT070318|A|15/08/2003|CT7C|CNTT", "123456");
        exec("DELETE FROM enrollments WHERE student_id IN ('" + SID + "', 'VICTIM')");
        exec("DELETE FROM cards WHERE student_id IN ('" + SID + "', 'VICTIM')");
        for (Field f : card.getClass().getDeclaredFields()) {
            if (f.getName().startsWith("perCard")) {
                f.setAccessible(true);
                ((java.util.Map<?, ?>) f.get(card)).remove(SID);
            }
        }
        int res = DatabaseManager.upsertCardAtomic(SID, "Test Student", "01/01/2003", "CT7C", "CNTT", pin,
                locked, 77, 3, lab, "", "", "", true);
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

    private static String zeros(int count) {
        return hex(new byte[count]);
    }

    private static void walletCard(int balance) throws Exception {
        newCard("123456", true, false);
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
        field("pcscChannel").set(null, reader);
        return reader;
    }

    private static String topUp(int amount, String walletPin) throws Exception {
        Method m = BridgeServer.class.getDeclaredMethod("topUpPhysicalCard", String.class, int.class, String.class,
                String.class, String.class, String.class);
        m.setAccessible(true);
        DatabaseManager.TopUpResult r = (DatabaseManager.TopUpResult) m.invoke(null, SID, amount, "", walletPin,
                "admin", "CARD_ADMIN");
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

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b & 0xFF));
        return sb.toString();
    }

    private static String row() throws Exception {
        try (Connection c = DatabaseManager.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT default_pin, lab_access_granted, training_score, "
                     + "attendance_count, card_locked, card_status FROM cards WHERE student_id = ?")) {
            ps.setString(1, SID);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return "missing";
                String[] v = new String[6];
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
