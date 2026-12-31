import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Properties;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.List;

/**
 * ============================================================================
 * RELATIONAL SQLITE DATABASE MANAGER (smartcard.db)
 * ============================================================================
 * Manages persistent relational storage for the Smart Student ID system using
 * SQLite (JDBC) in 3NF schema with Foreign Key constraints and ACID transactions:
 *  1. cards             - Issued student smart cards, RSA-1024 public keys & status
 *  2. attendance_logs   - Class attendance records signed by on-card RSA private key
 *  3. book_loans        - Library book borrowing/returning records
 *  4. card_audit_logs   - System security & transaction audit trail
 */
public class DatabaseManager {

    /** Staff role of the card office: admins manage cards on the web console; students use the app with their card. */
    public static final String ADMIN_ROLE = "ADMIN";
    /** Staff role of the development team: opens only the technical tools (APDU monitor, chip memory, JCIDE, SQLite). */
    public static final String DEV_ROLE = "DEV";
    /** Runs the attendance sessions of the courses assigned to them. */
    public static final String LECTURER_ROLE = "LECTURER";
    /** Lends and takes back books at the library counter. */
    public static final String LIBRARIAN_ROLE = "LIBRARIAN";
    /** Handles bank transfers, refunds and the payment QR codes. */
    public static final String FINANCE_ROLE = "FINANCE";
    /** Every role that may log in to the web console; an account of any other role cannot. */
    static final List<String> STAFF_ROLES = List.of(ADMIN_ROLE, LECTURER_ROLE, LIBRARIAN_ROLE, FINANCE_ROLE, DEV_ROLE);

    private static final File DB_FILE = new File("bridge-server/data/smartcard.db");
    private static final String JDBC_URL = "jdbc:sqlite:" + DB_FILE.getPath();

    static {
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            System.err.println("[SQLite] Warning: org.sqlite.JDBC driver not found in classpath: " + e.getMessage());
        }
    }

    public static Connection getConnection() throws SQLException {
        if (DB_FILE.getParentFile() != null && !DB_FILE.getParentFile().exists()) {
            DB_FILE.getParentFile().mkdirs();
        }
        Connection conn = DriverManager.getConnection(JDBC_URL);
        try (Statement pragma = conn.createStatement()) {
            pragma.execute("PRAGMA foreign_keys = ON;");
            pragma.execute("PRAGMA journal_mode = WAL;");
        }
        return conn;
    }

    /**
     * Creates all relational tables and seeds default records inside an ACID transaction.
     */
    public static synchronized void initDatabase() {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try (Statement stmt = conn.createStatement()) {
                // 1. Table: cards (Primary entity for issued student smart cards)
                stmt.execute("CREATE TABLE IF NOT EXISTS cards ("
                        + "student_id VARCHAR(20) PRIMARY KEY, "
                        + "full_name VARCHAR(100) NOT NULL, "
                        + "dob TEXT NOT NULL, "
                        + "class_name VARCHAR(50) NOT NULL, "
                        + "department VARCHAR(100) NOT NULL, "
                        + "card_locked INTEGER DEFAULT 0, "
                        + "training_score INTEGER DEFAULT 85, "
                        + "attendance_count INTEGER DEFAULT 0, "
                        + "public_key_modulus_hex TEXT, "
                        + "public_key_exponent_hex TEXT, "
                        + "wallet_public_key_modulus_hex TEXT, "
                        + "wallet_public_key_exponent_hex TEXT, "
                        + "raw_aes_ciphertext_hex TEXT, "
                        + "avatar_webp_base64 TEXT, "
                        + "wallet_balance INTEGER DEFAULT 0, "
                        + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                        + "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                        + ");");

                // 2. Table: attendance_logs (RSA-1024 signed attendance history)
                stmt.execute("CREATE TABLE IF NOT EXISTS attendance_logs ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "student_id VARCHAR(20) NOT NULL, "
                        + "course_code VARCHAR(50) NOT NULL, "
                        + "course_name VARCHAR(150) NOT NULL, "
                        + "timestamp_seconds INTEGER NOT NULL, "
                        + "rsa_signature_hex TEXT NOT NULL, "
                        + "verified_by_server INTEGER DEFAULT 1, "
                        + "FOREIGN KEY (student_id) REFERENCES cards(student_id) ON DELETE CASCADE"
                        + ");");

                // 3. Table: book_loans (Library book inventory & borrowing state)
                stmt.execute("CREATE TABLE IF NOT EXISTS book_loans ("
                        + "book_code INTEGER PRIMARY KEY, "
                        + "student_id VARCHAR(20), "
                        + "book_title VARCHAR(200) NOT NULL, "
                        + "author VARCHAR(100) NOT NULL, "
                        + "borrowed INTEGER DEFAULT 0, "
                        + "timestamp_seconds INTEGER DEFAULT 0, "
                        + "rsa_signature_hex TEXT, "
                        + "FOREIGN KEY (student_id) REFERENCES cards(student_id) ON DELETE SET NULL"
                        + ");");

                // 4. Table: card_audit_logs (Security & APDU operation audit trail)
                stmt.execute("CREATE TABLE IF NOT EXISTS card_audit_logs ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "student_id VARCHAR(20) NOT NULL, "
                        + "action_type VARCHAR(50) NOT NULL, "
                        + "item_code INTEGER DEFAULT 0, "
                        + "description TEXT, "
                        + "rsa_signature_hex TEXT, "
                        + "timestamp_seconds INTEGER NOT NULL, "
                        + "FOREIGN KEY (student_id) REFERENCES cards(student_id) ON DELETE CASCADE"
                        + ");");

                // 5. Table: admin_accounts (Administrator accounts with salted SHA-256 hashes)
                stmt.execute("CREATE TABLE IF NOT EXISTS admin_accounts ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "username VARCHAR(50) UNIQUE NOT NULL, "
                        + "password_hash VARCHAR(128) NOT NULL, "
                        + "salt VARCHAR(64) NOT NULL, "
                        + "full_name VARCHAR(100) NOT NULL, "
                        + "role VARCHAR(50) DEFAULT 'ADMIN', "
                        + "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                        + "last_login DATETIME"
                        + ");");

                // 6. Table: wallet_transactions (RSA-1024 signed E-Wallet top-ups and payments)
                stmt.execute("CREATE TABLE IF NOT EXISTS wallet_transactions ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "student_id VARCHAR(20) NOT NULL, "
                        + "tx_type VARCHAR(20) NOT NULL, "
                        + "amount INTEGER NOT NULL, "
                        + "balance_before INTEGER DEFAULT 0, "
                        + "balance_after INTEGER NOT NULL, "
                        + "tx_ref VARCHAR(40) DEFAULT '', "
                        + "counterparty VARCHAR(120) DEFAULT '', "
                        + "description VARCHAR(200) NOT NULL, "
                        + "timestamp_seconds INTEGER NOT NULL, "
                        + "rsa_signature_hex TEXT NOT NULL, "
                        + "verified_by_server INTEGER DEFAULT 1, "
                        + "FOREIGN KEY (student_id) REFERENCES cards(student_id) ON DELETE CASCADE"
                        + ");");

                // 7. Table: courses (Semester courses catalog)
                stmt.execute("CREATE TABLE IF NOT EXISTS courses ("
                        + "course_code VARCHAR(30) PRIMARY KEY, "
                        + "course_name VARCHAR(150) NOT NULL, "
                        + "lecturer_name VARCHAR(100) NOT NULL, "
                        + "room VARCHAR(50) NOT NULL, "
                        + "semester VARCHAR(30) DEFAULT 'HK1 2026-2027', "
                        + "schedule_text VARCHAR(100) DEFAULT '', "
                        + "total_sessions INTEGER DEFAULT 15"
                        + ");");

                // 8. Table: enrollments (Student semester course registrations)
                stmt.execute("CREATE TABLE IF NOT EXISTS enrollments ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "student_id VARCHAR(20) NOT NULL, "
                        + "course_code VARCHAR(30) NOT NULL, "
                        + "semester VARCHAR(30) DEFAULT 'HK1 2026-2027', "
                        + "UNIQUE(student_id, course_code, semester), "
                        + "FOREIGN KEY (student_id) REFERENCES cards(student_id) ON DELETE CASCADE, "
                        + "FOREIGN KEY (course_code) REFERENCES courses(course_code) ON DELETE CASCADE"
                        + ");");

                // 9. Table: attendance_sessions (Lecturer-opened class check-in sessions)
                stmt.execute("CREATE TABLE IF NOT EXISTS attendance_sessions ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "course_code VARCHAR(30) NOT NULL, "
                        + "course_name VARCHAR(150) NOT NULL, "
                        + "room VARCHAR(50) DEFAULT '', "
                        + "lecturer_name VARCHAR(100) DEFAULT '', "
                        + "opened_at INTEGER NOT NULL, "
                        + "expires_at INTEGER NOT NULL, "
                        + "rotation_seconds INTEGER DEFAULT 20, "
                        + "session_secret TEXT NOT NULL, "
                        + "status VARCHAR(16) DEFAULT 'OPEN', "
                        + "FOREIGN KEY (course_code) REFERENCES courses(course_code) ON DELETE CASCADE"
                        + ");");

                // 10. Table: admin_audit_logs (Administrator & Staff action audit trail)
                stmt.execute("CREATE TABLE IF NOT EXISTS admin_audit_logs ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "admin_username VARCHAR(50) NOT NULL, "
                        + "admin_role VARCHAR(30) DEFAULT '', "
                        + "action_type VARCHAR(50) NOT NULL, "
                        + "target_student_id VARCHAR(20) DEFAULT '', "
                        + "description TEXT, "
                        + "timestamp_seconds INTEGER NOT NULL"
                        + ");");

                // Indexes for fast relational lookup
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance_logs(student_id);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_books_student ON book_loans(student_id);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_audit_student ON card_audit_logs(student_id);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_admin_username ON admin_accounts(username);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_wallet_student ON wallet_transactions(student_id);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_enrollments_student ON enrollments(student_id);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_enrollments_course ON enrollments(course_code);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_sessions_course_status ON attendance_sessions(course_code, status);");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_admin_audit_ts ON admin_audit_logs(timestamp_seconds DESC);");

                // Borrow requests sent from the phone; each item holds one free copy until the counter decides
                stmt.execute("CREATE TABLE IF NOT EXISTS library_requests ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "student_id VARCHAR(20) NOT NULL, "
                        + "status VARCHAR(16) NOT NULL, "
                        + "created_at INTEGER NOT NULL, "
                        + "expires_at INTEGER NOT NULL, "
                        + "decided_at INTEGER DEFAULT 0, "
                        + "decided_by VARCHAR(60) DEFAULT '', "
                        + "note TEXT DEFAULT ''"
                        + ");");
                stmt.execute("CREATE TABLE IF NOT EXISTS library_request_items ("
                        + "request_id INTEGER NOT NULL, "
                        + "book_code INTEGER NOT NULL, "
                        + "book_title VARCHAR(200) NOT NULL, "
                        + "author VARCHAR(100) NOT NULL, "
                        + "status VARCHAR(16) NOT NULL, "
                        + "PRIMARY KEY (request_id, book_code)"
                        + ");");
                stmt.execute("CREATE INDEX IF NOT EXISTS idx_library_requests_student ON library_requests(student_id, status);");
            }

            ensureAvatarColumnExists(conn);
            ensureLibraryRequestKindColumn(conn);
            ensureWalletColumnExists(conn);
            ensureCardPukColumnExists(conn);
            sealPlainCardPuks(conn);
            ensureWalletTxColumnsExists(conn);
            ensureTopUpOrdersTable(conn);
            FeeInvoices.ensureTable(conn);
            StudentAccount.ensureTables(conn);
            ensureAttendanceSessionColumnsExists(conn);
            ensureCourseTotalSessionsColumnExists(conn);
            ensureWalletPublicKeyColumnsExists(conn);
            ensureBookLoanColumnsExists(conn);
            seedDefaultDataIfEmpty(conn);
            ensureCardLifecycleColumnsExists(conn);
            ensurePinResetColumnsExist(conn);
            ensureCourseLecturerColumnExists(conn);
            ensureStaffAccountColumnsExist(conn);
            ensureStaffAccountsSeeded(conn);
            ensureExtraLibraryBooksSeeded(conn);
            seedCoursesAndEnrollmentsIfEmpty(conn);
            sealPersonalData(conn);
            conn.commit();
            eraseOldPlainText(conn);
            System.out.println("[SQLite DB] Initialized relational database at: " + DB_FILE.getAbsolutePath());
        } catch (Exception e) {
            System.err.println("[SQLite DB] Initialization error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /** Requests are BORROW (the phone asks for books) or RETURN (the phone gives books back). */
    private static void ensureLibraryRequestKindColumn(Connection conn) throws SQLException {
        boolean has = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(library_requests)")) {
            while (rs.next()) {
                if ("kind".equalsIgnoreCase(rs.getString("name"))) has = true;
            }
        }
        if (!has) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE library_requests ADD COLUMN kind VARCHAR(8) NOT NULL DEFAULT 'BORROW'");
            }
        }
    }

    private static void ensureAvatarColumnExists(Connection conn) throws SQLException {
        boolean hasColumn = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                if ("avatar_webp_base64".equalsIgnoreCase(rs.getString("name"))) {
                    hasColumn = true;
                    break;
                }
            }
        }
        if (!hasColumn) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE cards ADD COLUMN avatar_webp_base64 TEXT");
                System.out.println("[SQLite DB] Migrated `cards` table: added column `avatar_webp_base64`.");
            }
        }
    }

    /** Each card gets its own PUK at issuance; the column keeps it for the admin who unblocks the card. */
    private static void ensureCardPukColumnExists(Connection conn) throws SQLException {
        boolean hasColumn = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                if ("puk".equalsIgnoreCase(rs.getString("name"))) {
                    hasColumn = true;
                    break;
                }
            }
        }
        if (!hasColumn) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE cards ADD COLUMN puk TEXT DEFAULT ''");
                System.out.println("[SQLite DB] Migrated `cards` table: added column `puk`.");
            }
        }
    }

    /** A random 8-digit PUK. */
    public static String newPuk() {
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder(8);
        for (int i = 0; i < 8; i++) sb.append((char) ('0' + random.nextInt(10)));
        return sb.toString();
    }

    /*
     * cards.puk never holds a readable PUK: it is sealed with AES-256-GCM under a key kept beside the DB
     * (bridge-server/data/card-secret.properties, git-ignored), so the SQL explorer, a DB download or a copied
     * smartcard.db does not give out the PUKs. The student id is the associated data, so a sealed PUK copied
     * onto another card does not open.
     */
    private static final File CARD_SECRET_FILE = new File("bridge-server/data/card-secret.properties");
    private static final String PUK_SEAL_PREFIX = "enc1:";
    private static byte[] pukKey;

    private static synchronized byte[] pukKey() {
        if (pukKey != null) return pukKey;
        Properties props = new Properties();
        try {
            if (CARD_SECRET_FILE.isFile()) {
                try (java.io.InputStream in = new java.io.FileInputStream(CARD_SECRET_FILE)) {
                    props.load(in);
                }
            }
            String b64 = props.getProperty("puk.key", "").trim();
            byte[] key = b64.isEmpty() ? null : Base64.getDecoder().decode(b64);
            if (key == null || key.length != 32) {
                if (key != null) throw new IllegalStateException("puk.key in " + CARD_SECRET_FILE + " is not a 256-bit key");
                key = new byte[32];
                new SecureRandom().nextBytes(key);
                props.setProperty("puk.key", Base64.getEncoder().encodeToString(key));
                File dir = CARD_SECRET_FILE.getAbsoluteFile().getParentFile();
                if (dir != null) dir.mkdirs();
                try (java.io.OutputStream out = new java.io.FileOutputStream(CARD_SECRET_FILE)) {
                    props.store(out, "Key that seals card PUKs in smartcard.db. Losing it makes every stored PUK unreadable.");
                }
            }
            pukKey = key;
            return key;
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Cannot read or create " + CARD_SECRET_FILE + ": " + e.getMessage(), e);
        }
    }

    /**
     * A wallet PIN mixed with the card secret, which is not in the database, before it is hashed: six digits are few
     * enough to try them all against a stolen database, but not without that secret.
     */
    static String pepperPin(String studentId, String pin) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pukKey(), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(("account-pin|"
                    + studentId.trim().toUpperCase(java.util.Locale.ROOT) + "|" + pin).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("Cannot protect PIN: " + e.getMessage(), e);
        }
    }

    static String sealPuk(String studentId, String puk) {
        return seal(studentId, puk);
    }

    /** AES-256-GCM. The value opens again only with the same context, so it cannot be moved to another row or column. */
    private static String seal(String context, String value) {
        try {
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(pukKey(), "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(context.trim().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8));
            byte[] ct = c.doFinal(value.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return PUK_SEAL_PREFIX + Base64.getEncoder().encodeToString(out);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("Cannot seal a value: " + e.getMessage(), e);
        }
    }

    /** The PUK in a sealed value, or "" when it is empty, tampered with or sealed for another card. */
    static String openPuk(String studentId, String sealed) {
        String puk = open(studentId, sealed);
        return puk.matches("\\d{8}") ? puk : "";
    }

    /** The value inside, or "" when it is not sealed, was tampered with, or was sealed for another context or key. */
    private static String open(String context, String sealed) {
        if (sealed == null || !sealed.startsWith(PUK_SEAL_PREFIX)) return "";
        try {
            byte[] in = Base64.getDecoder().decode(sealed.substring(PUK_SEAL_PREFIX.length()));
            if (in.length <= 12 + 16) return "";
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(pukKey(), "AES"), new GCMParameterSpec(128, in, 0, 12));
            c.updateAAD(context.trim().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8));
            return new String(c.doFinal(in, 12, in.length - 12), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | java.security.GeneralSecurityException e) {
            System.err.println("[SQLite DB] A sealed value does not open (tampered or other key).");
            return "";
        }
    }

    // ---- Personal data: date of birth, email and photo of a card, and the QR secret of an attendance session, are
    // sealed with the same key as the PUKs. Names, classes and balances stay readable because queries use them. ----

    /** What to store for this value; "" stays "". id is the student id, or the course code of a session secret. */
    private static String sealField(String column, String id, String value) {
        return value == null || value.isEmpty() ? "" : seal(column + "|" + id, value);
    }

    /** The readable value of a stored one. A row written in plain text is readable until the next start seals it. */
    private static String openField(String column, String id, String stored) {
        if (stored == null || stored.isEmpty()) return "";
        return stored.startsWith(PUK_SEAL_PREFIX) ? open(column + "|" + id, stored) : stored;
    }

    /** Seals the personal data an older version stored in plain text and drops its column of factory PINs. */
    private static void sealPersonalData(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            boolean hasPin = false;
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(cards)")) {
                while (rs.next()) hasPin |= "default_pin".equalsIgnoreCase(rs.getString("name"));
            }
            if (hasPin) st.execute("ALTER TABLE cards DROP COLUMN default_pin");
        }
        int sealed = sealColumn(conn, "cards", "student_id", "dob") + sealColumn(conn, "cards", "student_id", "email")
                + sealColumn(conn, "cards", "student_id", "avatar_webp_base64")
                + sealColumn(conn, "attendance_sessions", "course_code", "session_secret");
        if (sealed > 0) System.out.println("[SQLite DB] Sealed " + sealed + " plain-text value(s) of personal data.");
    }

    private static int sealColumn(Connection conn, String table, String idColumn, String column) throws SQLException {
        int count = 0;
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT rowid, " + idColumn + ", " + column + " FROM " + table
                     + " WHERE COALESCE(" + column + ", '') != '' AND " + column + " NOT LIKE '" + PUK_SEAL_PREFIX + "%'");
             PreparedStatement ps = conn.prepareStatement("UPDATE " + table + " SET " + column + " = ? WHERE rowid = ?")) {
            List<Object[]> rows = new ArrayList<>();
            while (rs.next()) rows.add(new Object[]{rs.getLong(1), rs.getString(2), rs.getString(3)});
            for (Object[] row : rows) {
                ps.setString(1, sealField(column, (String) row[1], (String) row[2]));
                ps.setLong(2, (Long) row[0]);
                count += ps.executeUpdate();
            }
        }
        return count;
    }

    /**
     * An update leaves the old text in free pages and in the WAL file. Rewrites the file once after the data was sealed;
     * user_version 1 says it is done, so a start that could not finish it tries again next time.
     */
    private static void eraseOldPlainText(Connection conn) {
        try (Statement st = conn.createStatement()) {
            conn.setAutoCommit(true);
            try (ResultSet rs = st.executeQuery("PRAGMA user_version")) {
                if (rs.next() && rs.getInt(1) >= 1) return;
            }
            st.execute("VACUUM");
            try (ResultSet rs = st.executeQuery("PRAGMA wal_checkpoint(TRUNCATE)")) {
                if (rs.next() && rs.getInt(1) != 0) throw new SQLException("the database is in use");
            }
            st.execute("PRAGMA user_version = 1");
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Old plain text may remain in the file until the next start: " + e.getMessage());
        }
    }

    /** Seals the PUKs that an older version stored in plain text. */
    private static void sealPlainCardPuks(Connection conn) throws SQLException {
        List<String[]> plain = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT student_id, puk FROM cards WHERE puk GLOB '[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'")) {
            while (rs.next()) plain.add(new String[]{rs.getString(1), rs.getString(2)});
        }
        if (plain.isEmpty()) return;
        try (PreparedStatement ps = conn.prepareStatement("UPDATE cards SET puk = ? WHERE student_id = ?")) {
            for (String[] row : plain) {
                ps.setString(1, sealPuk(row[0], row[1]));
                ps.setString(2, row[0]);
                ps.executeUpdate();
            }
        }
        System.out.println("[SQLite DB] Sealed " + plain.size() + " plain-text card PUK(s).");
    }

    /** PUK stored for the card of this student, or "" when the student has no card or no readable PUK. */
    public static synchronized String getCardPuk(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return "";
        String stored;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT puk FROM cards WHERE student_id = ?")) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                stored = rs.next() ? rs.getString(1) : null;
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading card PUK: " + e.getMessage());
            return "";
        }
        if (stored == null || stored.isEmpty()) return "";
        if (stored.matches("\\d{8}")) {
            // Written in plain text by an older version: seal it now
            setCardPuk(studentId, stored);
            return stored;
        }
        return openPuk(studentId, stored);
    }

    public static synchronized boolean setCardPuk(String studentId, String puk) {
        if (studentId == null || puk == null || !puk.matches("\\d{8}")) return false;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("UPDATE cards SET puk = ? WHERE student_id = ?")) {
            ps.setString(1, sealPuk(studentId, puk));
            ps.setString(2, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error storing card PUK: " + e.getMessage());
            return false;
        }
    }

    /** PUK of the student's card, drawn and stored the first time it is asked for. "" when there is no such card. */
    public static synchronized String getOrCreateCardPuk(String studentId) {
        String puk = getCardPuk(studentId);
        if (puk.matches("\\d{8}")) return puk;
        String fresh = newPuk();
        return setCardPuk(studentId, fresh) ? fresh : "";
    }

    private static void ensureWalletColumnExists(Connection conn) throws SQLException {
        boolean hasColumn = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                if ("wallet_balance".equalsIgnoreCase(rs.getString("name"))) {
                    hasColumn = true;
                    break;
                }
            }
        }
        if (!hasColumn) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE cards ADD COLUMN wallet_balance INTEGER DEFAULT 0");
                System.out.println("[SQLite DB] Migrated `cards` table: added column `wallet_balance`.");
            }
        }
    }

    private static void ensureCardLifecycleColumnsExists(Connection conn) throws SQLException {
        boolean hasSerial = false;
        boolean hasStatus = false;
        boolean hasIssuedAt = false;
        boolean hasExpiresAt = false;
        boolean hasRevokeReason = false;
        boolean hasMustChangePin = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("card_serial".equalsIgnoreCase(col)) hasSerial = true;
                else if ("card_status".equalsIgnoreCase(col)) hasStatus = true;
                else if ("issued_at".equalsIgnoreCase(col)) hasIssuedAt = true;
                else if ("expires_at".equalsIgnoreCase(col)) hasExpiresAt = true;
                else if ("revoke_reason".equalsIgnoreCase(col)) hasRevokeReason = true;
                else if ("must_change_pin".equalsIgnoreCase(col)) hasMustChangePin = true;
            }
        }
        try (Statement stmt = conn.createStatement()) {
            if (!hasSerial) stmt.execute("ALTER TABLE cards ADD COLUMN card_serial VARCHAR(32) DEFAULT ''");
            if (!hasStatus) stmt.execute("ALTER TABLE cards ADD COLUMN card_status VARCHAR(20) DEFAULT 'ACTIVE'");
            if (!hasIssuedAt) stmt.execute("ALTER TABLE cards ADD COLUMN issued_at INTEGER DEFAULT 0");
            if (!hasExpiresAt) stmt.execute("ALTER TABLE cards ADD COLUMN expires_at INTEGER DEFAULT 0");
            if (!hasRevokeReason) stmt.execute("ALTER TABLE cards ADD COLUMN revoke_reason TEXT DEFAULT ''");
            if (!hasMustChangePin) stmt.execute("ALTER TABLE cards ADD COLUMN must_change_pin INTEGER DEFAULT 0");

            long nowSec = System.currentTimeMillis() / 1000L;
            long expSec = nowSec + 4L * 365L * 86400L;
            stmt.executeUpdate("UPDATE cards SET card_serial = 'KMA-2026-' || student_id "
                    + "WHERE card_serial IS NULL OR card_serial = ''");
            stmt.executeUpdate("UPDATE cards SET card_status = CASE WHEN card_locked = 1 THEN 'PIN_LOCKED' ELSE 'ACTIVE' END "
                    + "WHERE card_status IS NULL OR card_status = ''");
            stmt.executeUpdate("UPDATE cards SET issued_at = " + nowSec
                    + " WHERE issued_at IS NULL OR issued_at = 0");
            stmt.executeUpdate("UPDATE cards SET expires_at = " + expSec
                    + " WHERE expires_at IS NULL OR expires_at = 0");
        }
    }

    public static String generateCardSerial(String studentId) {
        byte[] rnd = new byte[3];
        new SecureRandom().nextBytes(rnd);
        StringBuilder hex = new StringBuilder(6);
        for (byte b : rnd) {
            hex.append(String.format(java.util.Locale.US, "%02X", b & 0xFF));
        }
        String sid = (studentId != null && !studentId.trim().isEmpty())
                ? studentId.trim().toUpperCase(java.util.Locale.ROOT)
                : "CARD";
        int year = java.util.Calendar.getInstance().get(java.util.Calendar.YEAR);
        return "KMA-" + year + "-" + sid + "-" + hex;
    }

    /** Who an old top-up came from when its row does not say: at that time cash was paid in at the Finance desk. */
    static final String DEFAULT_CREDIT_COUNTERPARTY = "Quầy Tài vụ";
    /** Label of a newer top-up without a counterparty, e.g. one read from the chip before its order is reconciled. */
    private static final String UNNAMED_CREDIT_COUNTERPARTY = "Nạp tiền vào ví";
    /** Made-up bank label older versions wrote into rows without a counterparty. */
    private static final String LEGACY_FAKE_BANK_COUNTERPARTY = "Vietcombank • *8829 (Napas 247)";

    private static void ensureWalletTxColumnsExists(Connection conn) throws SQLException {
        boolean hasTxRef = false;
        boolean hasBalanceBefore = false;
        boolean hasCounterparty = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(wallet_transactions)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("tx_ref".equalsIgnoreCase(col)) hasTxRef = true;
                else if ("balance_before".equalsIgnoreCase(col)) hasBalanceBefore = true;
                else if ("counterparty".equalsIgnoreCase(col)) hasCounterparty = true;
            }
        }
        try (Statement stmt = conn.createStatement()) {
            if (!hasTxRef) {
                stmt.execute("ALTER TABLE wallet_transactions ADD COLUMN tx_ref VARCHAR(40) DEFAULT ''");
                System.out.println("[SQLite DB] Migrated `wallet_transactions`: added column `tx_ref`.");
            }
            if (!hasBalanceBefore) {
                stmt.execute("ALTER TABLE wallet_transactions ADD COLUMN balance_before INTEGER DEFAULT 0");
                System.out.println("[SQLite DB] Migrated `wallet_transactions`: added column `balance_before`.");
            }
            if (!hasCounterparty) {
                stmt.execute("ALTER TABLE wallet_transactions ADD COLUMN counterparty VARCHAR(120) DEFAULT ''");
                System.out.println("[SQLite DB] Migrated `wallet_transactions`: added column `counterparty`.");
            }
            // Backfill legacy/seed rows that lack banking ledger metadata
            stmt.executeUpdate("UPDATE wallet_transactions SET "
                    + "tx_ref = 'FT2631800001', balance_before = 0, "
                    + "counterparty = '" + DEFAULT_CREDIT_COUNTERPARTY + "' "
                    + "WHERE id = 1 AND (tx_ref IS NULL OR tx_ref = '')");
            stmt.executeUpdate("UPDATE wallet_transactions SET "
                    + "tx_ref = 'FT2631850002', balance_before = 550000, "
                    + "counterparty = 'POS Căng-tin Học viện Khu A' "
                    + "WHERE id = 2 AND (tx_ref IS NULL OR tx_ref = '')");
            stmt.executeUpdate("UPDATE wallet_transactions SET "
                    + "balance_before = CASE WHEN tx_type = 'CREDIT' THEN MAX(0, balance_after - amount) ELSE balance_after + amount END, "
                    + "tx_ref = 'FT' || printf('%010d', ABS((timestamp_seconds * 100 + (amount / 1000)) % 10000000000)), "
                    + "counterparty = CASE WHEN tx_type = 'CREDIT' THEN '" + DEFAULT_CREDIT_COUNTERPARTY + "' ELSE 'POS Dịch vụ Smart Campus' END "
                    + "WHERE tx_ref IS NULL OR tx_ref = ''");
        }
        // Rows written by older versions name a bank the wallet was never linked to
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE wallet_transactions SET counterparty = ? WHERE counterparty = ?")) {
            ps.setString(1, DEFAULT_CREDIT_COUNTERPARTY);
            ps.setString(2, LEGACY_FAKE_BANK_COUNTERPARTY);
            ps.executeUpdate();
        }
    }

    private static void ensureAttendanceSessionColumnsExists(Connection conn) throws SQLException {
        boolean hasSessionId = false;
        boolean hasCheckinMethod = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(attendance_logs)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("session_id".equalsIgnoreCase(col)) hasSessionId = true;
                else if ("checkin_method".equalsIgnoreCase(col)) hasCheckinMethod = true;
            }
        }
        try (Statement stmt = conn.createStatement()) {
            if (!hasSessionId) {
                stmt.execute("ALTER TABLE attendance_logs ADD COLUMN session_id INTEGER DEFAULT 0");
                System.out.println("[SQLite DB] Migrated `attendance_logs`: added column `session_id`.");
            }
            if (!hasCheckinMethod) {
                stmt.execute("ALTER TABLE attendance_logs ADD COLUMN checkin_method VARCHAR(20) DEFAULT 'CARD_READER'");
                System.out.println("[SQLite DB] Migrated `attendance_logs`: added column `checkin_method`.");
            }
            stmt.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_attendance_unique_session_student "
                    + "ON attendance_logs(session_id, student_id) WHERE session_id > 0");
        }
    }

    private static void ensureCourseTotalSessionsColumnExists(Connection conn) throws SQLException {
        boolean hasTotalSessions = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(courses)")) {
            while (rs.next()) {
                if ("total_sessions".equalsIgnoreCase(rs.getString("name"))) {
                    hasTotalSessions = true;
                    break;
                }
            }
        }
        if (!hasTotalSessions) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE courses ADD COLUMN total_sessions INTEGER DEFAULT 15");
                stmt.executeUpdate("UPDATE courses SET total_sessions = 15 WHERE total_sessions IS NULL OR total_sessions <= 0");
                stmt.executeUpdate("UPDATE courses SET total_sessions = 12 WHERE course_code = 'AT19N03' AND total_sessions = 15");
                System.out.println("[SQLite DB] Migrated `courses`: added column `total_sessions`.");
            }
        }
    }

    private static void ensureWalletPublicKeyColumnsExists(Connection conn) throws SQLException {
        boolean hasWalletMod = false;
        boolean hasWalletExp = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("wallet_public_key_modulus_hex".equalsIgnoreCase(col)) hasWalletMod = true;
                else if ("wallet_public_key_exponent_hex".equalsIgnoreCase(col)) hasWalletExp = true;
            }
        }
        try (Statement stmt = conn.createStatement()) {
            if (!hasWalletMod) {
                stmt.execute("ALTER TABLE cards ADD COLUMN wallet_public_key_modulus_hex TEXT");
                System.out.println("[SQLite DB] Migrated `cards`: added column `wallet_public_key_modulus_hex`.");
            }
            if (!hasWalletExp) {
                stmt.execute("ALTER TABLE cards ADD COLUMN wallet_public_key_exponent_hex TEXT");
                System.out.println("[SQLite DB] Migrated `cards`: added column `wallet_public_key_exponent_hex`.");
            }
        }
    }

    private static void ensureBookLoanColumnsExists(Connection conn) throws SQLException {
        boolean hasDueTs = false;
        boolean hasVerified = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(book_loans)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("due_timestamp_seconds".equalsIgnoreCase(col)) hasDueTs = true;
                else if ("verified_by_server".equalsIgnoreCase(col)) hasVerified = true;
            }
        }
        try (Statement stmt = conn.createStatement()) {
            if (!hasDueTs) {
                stmt.execute("ALTER TABLE book_loans ADD COLUMN due_timestamp_seconds INTEGER DEFAULT 0");
                System.out.println("[SQLite DB] Migrated `book_loans`: added column `due_timestamp_seconds`.");
            }
            if (!hasVerified) {
                stmt.execute("ALTER TABLE book_loans ADD COLUMN verified_by_server INTEGER DEFAULT 0");
                System.out.println("[SQLite DB] Migrated `book_loans`: added column `verified_by_server`.");
            }
            stmt.executeUpdate("UPDATE book_loans SET due_timestamp_seconds = timestamp_seconds + 1209600 "
                    + "WHERE borrowed = 1 AND (due_timestamp_seconds IS NULL OR due_timestamp_seconds = 0) "
                    + "AND timestamp_seconds > 0");
        }
    }

    private static void ensureExtraLibraryBooksSeeded(Connection conn) throws SQLException {
        String sql = "INSERT OR IGNORE INTO book_loans (book_code, student_id, book_title, author, "
                + "borrowed, timestamp_seconds, due_timestamp_seconds, rsa_signature_hex, verified_by_server) "
                + "VALUES (?, NULL, ?, ?, 0, 0, 0, '', 0)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            insertIgnoreBook(ps, 0x0102, "Java Card Technology for Smart Cards", "Zhiqun Chen");
            insertIgnoreBook(ps, 0x0205, "OWASP Mobile Security Testing Guide", "Sven Schleier");
            insertIgnoreBook(ps, 0x0309, "High Performance Android Apps", "Doug Sillars");
            insertIgnoreBook(ps, 0x0412, "Applied Cryptography & PKI Systems", "Bruce Schneier");
            insertIgnoreBook(ps, 0x0518, "Cryptography and Network Security", "William Stallings");
            insertIgnoreBook(ps, 0x0621, "Smart Card Handbook (4th Edition)", "Wolfgang Rankl");
            // Two more copies of each title; a copy keeps the title's low 12 bits and takes 0x1000/0x2000 on top
            for (int copy = 1; copy <= 2; copy++) {
                int high = copy << 12;
                insertIgnoreBook(ps, high | 0x0102, "Java Card Technology for Smart Cards", "Zhiqun Chen");
                insertIgnoreBook(ps, high | 0x0205, "OWASP Mobile Security Testing Guide", "Sven Schleier");
                insertIgnoreBook(ps, high | 0x0309, "High Performance Android Apps", "Doug Sillars");
                insertIgnoreBook(ps, high | 0x0412, "Applied Cryptography & PKI Systems", "Bruce Schneier");
                insertIgnoreBook(ps, high | 0x0518, "Cryptography and Network Security", "William Stallings");
                insertIgnoreBook(ps, high | 0x0621, "Smart Card Handbook (4th Edition)", "Wolfgang Rankl");
            }
        }
    }

    private static void insertIgnoreBook(PreparedStatement ps, int code, String title, String author) throws SQLException {
        ps.setInt(1, code);
        ps.setString(2, title);
        ps.setString(3, author);
        ps.executeUpdate();
    }

    private static void ensureCourseLecturerColumnExists(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(courses)")) {
                while (rs.next()) if ("lecturer_username".equalsIgnoreCase(rs.getString("name"))) return;
            }
            // Staff account that runs the attendance of this course; '' when only the admin does
            st.execute("ALTER TABLE courses ADD COLUMN lecturer_username TEXT NOT NULL DEFAULT ''");
        }
    }

    private static void ensureStaffAccountColumnsExist(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            boolean migrated = false;
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(admin_accounts)")) {
                while (rs.next()) migrated |= "disabled".equalsIgnoreCase(rs.getString("name"));
            }
            if (migrated) return;
            // must_change_password: the password is a temporary one the admin handed over
            st.execute("ALTER TABLE admin_accounts ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0");
            st.execute("ALTER TABLE admin_accounts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0");
        }
    }

    private static void ensureStaffAccountsSeeded(Connection conn) throws SQLException {
        // Two old admin roles are plain ADMIN now. Nothing is deleted here: accounts are staff's own, and one whose role
        // is not in STAFF_ROLES cannot log in
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("UPDATE admin_accounts SET role = 'ADMIN' WHERE UPPER(role) IN ('SUPER_ADMIN', 'CARD_ADMIN', 'ADMIN')");
        }
        String sql = "INSERT OR IGNORE INTO admin_accounts (username, password_hash, salt, full_name, role) "
                + "VALUES (?, ?, ?, ?, ?)";
        String[][] accounts = new String[][]{
                {"admin", DEFAULT_ADMIN_PASSWORD, "Quản trị viên Hệ thống", ADMIN_ROLE},
                {"dev", DEFAULT_DEV_PASSWORD, "Kỹ thuật viên", DEV_ROLE}
        };
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (String[] acc : accounts) {
                String salt = generateSalt();
                ps.setString(1, acc[0]);
                ps.setString(2, hashPassword(acc[1], salt));
                ps.setString(3, salt);
                ps.setString(4, acc[2]);
                ps.setString(5, acc[3]);
                ps.executeUpdate();
            }
        }
    }

    /**
     * Receipt reference "FT" + 12 digits: a hash of the fields that identify one wallet transaction (the same
     * fields duplicates are dropped by), so different students, directions or amounts in the same second get
     * different references. Keep in step with WalletTxRef in the app.
     */
    public static String generateBankTxRef(String studentId, boolean credit, long ts, int amount) {
        String sid = studentId != null ? studentId.trim().toUpperCase(java.util.Locale.ROOT) : "";
        String material = sid + "|" + (credit ? "CREDIT" : "DEBIT") + "|" + amount + "|" + ts;
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(material.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        long value = 0L;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (digest[i] & 0xFFL);
        }
        return "FT" + String.format(java.util.Locale.US, "%012d", (value & Long.MAX_VALUE) % 1_000_000_000_000L);
    }

    private static void seedDefaultDataIfEmpty(Connection conn) throws SQLException {
        int cardCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM cards")) {
            if (rs.next()) {
                cardCount = rs.getInt(1);
            }
        }

        if (cardCount == 0) {
            String insertCardSql = "INSERT INTO cards (student_id, full_name, dob, class_name, department, "
                    + "card_locked, training_score, attendance_count, "
                    + "public_key_modulus_hex, public_key_exponent_hex, wallet_balance) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertCardSql)) {
                insertSeedCard(ps, "CT070318", "Vũ Ngọc Hải", "15/08/2003", "CT7C", "Công nghệ thông tin",
                        0, 88, 12, "B4F29C01A8E3...", "010001", 500000);
                insertSeedCard(ps, "CT070301", "Nguyễn Minh Quân", "20/11/2003", "CT7C", "An toàn Thông tin",
                        0, 85, 9, "C9A14E77D20B...", "010001", 250000);
                insertSeedCard(ps, "CT070322", "Trần Thu Hà", "05/03/2003", "CT7C", "Công nghệ Thông tin",
                        1, 92, 15, "E1883B54F912...", "010001", 150000);
            }
        }

        int bookCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM book_loans")) {
            if (rs.next()) {
                bookCount = rs.getInt(1);
            }
        }

        if (bookCount == 0 && cardCount == 0) {
            long now = System.currentTimeMillis() / 1000L;
            String insertBookSql = "INSERT INTO book_loans (book_code, student_id, book_title, author, "
                    + "borrowed, timestamp_seconds, rsa_signature_hex) VALUES (?, ?, ?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertBookSql)) {
                insertSeedBook(ps, 0x0102, "CT070318", "Java Card Technology for Smart Cards", "Zhiqun Chen",
                        1, now - 86400, "9A4F2C81E03B7712D4A9...");
                insertSeedBook(ps, 0x0205, "CT070318", "OWASP Mobile Security Testing Guide", "Sven Schleier",
                        1, now - 43200, "3E81B509C2A74490F1E2...");
                insertSeedBook(ps, 0x0309, null, "High Performance Android Apps", "Doug Sillars",
                        0, 0, "");
                insertSeedBook(ps, 0x0412, null, "Applied Cryptography & PKI Systems", "Bruce Schneier",
                        0, 0, "");
            }
        }

        int attCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM attendance_logs")) {
            if (rs.next()) {
                attCount = rs.getInt(1);
            }
        }

        if (attCount == 0 && cardCount == 0) {
            long now = System.currentTimeMillis() / 1000L;
            String insertAttSql = "INSERT INTO attendance_logs (student_id, course_code, course_name, "
                    + "timestamp_seconds, rsa_signature_hex, verified_by_server) VALUES (?, ?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertAttSql)) {
                ps.setString(1, "CT070318");
                ps.setString(2, "AT19N01");
                ps.setString(3, "AT19N01 - Phát triển PM Thẻ thông minh");
                ps.setLong(4, now - 7200);
                ps.setString(5, "7F3A9C12E8B04152D6F188A3...");
                ps.setInt(6, 1);
                ps.executeUpdate();

                ps.setString(1, "CT070301");
                ps.setString(2, "AT19N02");
                ps.setString(3, "AT19N02 - An toàn Hệ điều hành Di động");
                ps.setLong(4, now - 86400);
                ps.setString(5, "4C81E52A90F311B76D20A9C4...");
                ps.setInt(6, 1);
                ps.executeUpdate();
            }
        }

        int adminCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM admin_accounts")) {
            if (rs.next()) {
                adminCount = rs.getInt(1);
            }
        }

        if (adminCount == 0) {
            String insertAdminSql = "INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES (?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertAdminSql)) {
                // Super Admin: admin / admin123
                String saltAdmin = generateSalt();
                ps.setString(1, "admin");
                ps.setString(2, hashPassword("admin123", saltAdmin));
                ps.setString(3, saltAdmin);
                ps.setString(4, "Quản trị viên Hệ thống");
                ps.setString(5, ADMIN_ROLE);
                ps.executeUpdate();

                System.out.println("[SQLite DB] Seeded default admin account 'admin'; its default password must be changed at first login");
            }
        }

        int walletTxCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM wallet_transactions")) {
            if (rs.next()) {
                walletTxCount = rs.getInt(1);
            }
        }

        if (walletTxCount == 0 && cardCount == 0) {
            long now = System.currentTimeMillis() / 1000L;
            String insertWalletSql = "INSERT INTO wallet_transactions (student_id, tx_type, amount, "
                    + "balance_before, balance_after, tx_ref, counterparty, description, "
                    + "timestamp_seconds, rsa_signature_hex, verified_by_server) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertWalletSql)) {
                ps.setString(1, "CT070318");
                ps.setString(2, "CREDIT");
                ps.setInt(3, 550000);
                ps.setInt(4, 0);
                ps.setInt(5, 550000);
                ps.setString(6, "FT2631800001");
                ps.setString(7, DEFAULT_CREDIT_COUNTERPARTY);
                ps.setString(8, "Nạp tiền khởi tạo ví sinh viên");
                ps.setLong(9, now - 172800);
                ps.setString(10, "8B21F04C91A355E07C12D8B4...");
                ps.setInt(11, 1);
                ps.executeUpdate();

                ps.setString(1, "CT070318");
                ps.setString(2, "DEBIT");
                ps.setInt(3, 50000);
                ps.setInt(4, 550000);
                ps.setInt(5, 500000);
                ps.setString(6, "FT2631850002");
                ps.setString(7, "POS Căng-tin Học viện Khu A");
                ps.setString(8, "Thanh toán cơm trưa Căng-tin");
                ps.setLong(9, now - 43200);
                ps.setString(10, "5D94A1E20B7C3891F46A120E...");
                ps.setInt(11, 1);
                ps.executeUpdate();
            }
        }
    }

    private static void seedCoursesAndEnrollmentsIfEmpty(Connection conn) throws SQLException {
        int courseCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM courses")) {
            if (rs.next()) {
                courseCount = rs.getInt(1);
            }
        }
        if (courseCount == 0) {
            String insertCourseSql = "INSERT INTO courses (course_code, course_name, lecturer_name, room, semester, schedule_text, total_sessions) "
                    + "VALUES (?, ?, ?, ?, 'HK1 2026-2027', ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertCourseSql)) {
                insertSeedCourse(ps, "AT19N01", "Phát triển PM Thẻ thông minh", "TS. Nguyễn Văn An", "Phòng Lab 302-TA1", "Thứ 3, Tiết 1-3 (07:00 - 09:30)", 15);
                insertSeedCourse(ps, "AT19N02", "An toàn Hệ điều hành Di động", "ThS. Lê Thị Bình", "Phòng Lab 405-TA1", "Thứ 4, Tiết 4-6 (09:40 - 12:10)", 15);
                insertSeedCourse(ps, "AT19N03", "Tối ưu Phần mềm Di động", "TS. Phạm Minh Cường", "Phòng Máy 201-TA2", "Thứ 5, Tiết 7-9 (12:30 - 15:00)", 12);
                insertSeedCourse(ps, "CN19N04", "Kiến trúc Hướng Dịch vụ", "TS. Trần Quang Dũng", "Giảng đường 102-TA2", "Thứ 6, Tiết 1-3 (07:00 - 09:30)", 15);
            }
        }

        int enrollCount = 0;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM enrollments")) {
            if (rs.next()) {
                enrollCount = rs.getInt(1);
            }
        }
        if (enrollCount == 0) {
            String insertEnrollSql = "INSERT OR IGNORE INTO enrollments (student_id, course_code, semester) "
                    + "SELECT ?, ?, 'HK1 2026-2027' "
                    + "WHERE EXISTS (SELECT 1 FROM cards WHERE student_id = ?) "
                    + "AND EXISTS (SELECT 1 FROM courses WHERE course_code = ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertEnrollSql)) {
                String[][] pairs = {
                        {"CT070318", "AT19N01"},
                        {"CT070318", "AT19N02"},
                        {"CT070318", "AT19N03"},
                        {"CT070301", "AT19N01"},
                        {"CT070301", "AT19N02"},
                        {"CT070301", "AT19N03"},
                        {"CT070322", "AT19N01"},
                        {"CT070322", "CN19N04"}
                };
                for (String[] pair : pairs) {
                    ps.setString(1, pair[0]);
                    ps.setString(2, pair[1]);
                    ps.setString(3, pair[0]);
                    ps.setString(4, pair[1]);
                    ps.executeUpdate();
                }
            }
        }
    }

    private static void insertSeedCourse(PreparedStatement ps, String code, String name, String lecturer,
                                         String room, String schedule, int totalSessions) throws SQLException {
        ps.setString(1, code);
        ps.setString(2, name);
        ps.setString(3, lecturer);
        ps.setString(4, room);
        ps.setString(5, schedule);
        ps.setInt(6, totalSessions);
        ps.executeUpdate();
    }

    private static void insertSeedCard(PreparedStatement ps, String id, String name, String dob,
                                       String cls, String dept, int locked,
                                       int score, int attCount,
                                       String modHex, String expHex, int walletBalance) throws SQLException {
        ps.setString(1, id);
        ps.setString(2, name);
        ps.setString(3, sealField("dob", id, dob));
        ps.setString(4, cls);
        ps.setString(5, dept);
        ps.setInt(6, locked);
        ps.setInt(7, score);
        ps.setInt(8, attCount);
        ps.setString(9, modHex);
        ps.setString(10, expHex);
        ps.setInt(11, walletBalance);
        ps.executeUpdate();
    }

    private static void insertSeedBook(PreparedStatement ps, int code, String studentId,
                                       String title, String author, int borrowed,
                                       long ts, String sig) throws SQLException {
        ps.setInt(1, code);
        ps.setString(2, studentId);
        ps.setString(3, title);
        ps.setString(4, author);
        ps.setInt(5, borrowed);
        ps.setLong(6, ts);
        ps.setString(7, sig);
        ps.executeUpdate();
    }

    private static String formatCardRowJson(ResultSet rs, long nowSec) throws SQLException {
        String rawStatus = rs.getString("card_status");
        boolean locked = rs.getInt("card_locked") != 0;
        long expiresAt = rs.getLong("expires_at");
        String effectiveStatus = (rawStatus != null && !rawStatus.trim().isEmpty())
                ? rawStatus.trim().toUpperCase(java.util.Locale.ROOT)
                : (locked ? "PIN_LOCKED" : "ACTIVE");
        if ("ACTIVE".equals(effectiveStatus) && expiresAt > 0 && nowSec > expiresAt) {
            effectiveStatus = "EXPIRED";
        }
        if ("ACTIVE".equals(effectiveStatus) && locked) {
            effectiveStatus = "PIN_LOCKED";
        }
        return "{"
                + "\"studentId\":\"" + esc(rs.getString("student_id")) + "\","
                + "\"fullName\":\"" + esc(rs.getString("full_name")) + "\","
                + "\"dob\":\"" + esc(openField("dob", rs.getString("student_id"), rs.getString("dob"))) + "\","
                + "\"className\":\"" + esc(rs.getString("class_name")) + "\","
                + "\"department\":\"" + esc(rs.getString("department")) + "\","
                + "\"cardLocked\":" + locked + ","
                + "\"trainingScore\":" + rs.getInt("training_score") + ","
                + "\"attendanceCount\":" + rs.getInt("attendance_count") + ","
                + "\"publicKeyModulusHex\":\"" + esc(rs.getString("public_key_modulus_hex")) + "\","
                + "\"publicKeyExponentHex\":\"" + esc(rs.getString("public_key_exponent_hex")) + "\","
                + "\"walletPublicKeyModulusHex\":\"" + esc(rs.getString("wallet_public_key_modulus_hex")) + "\","
                + "\"walletPublicKeyExponentHex\":\"" + esc(rs.getString("wallet_public_key_exponent_hex")) + "\","
                + "\"rawAesCiphertextHex\":\"" + esc(rs.getString("raw_aes_ciphertext_hex")) + "\","
                + "\"walletBalance\":" + rs.getInt("wallet_balance") + ","
                + "\"cardSerial\":\"" + esc(rs.getString("card_serial")) + "\","
                + "\"cardStatus\":\"" + esc(effectiveStatus) + "\","
                + "\"issuedAt\":" + rs.getLong("issued_at") + ","
                + "\"expiresAt\":" + expiresAt + ","
                + "\"revokeReason\":\"" + esc(rs.getString("revoke_reason")) + "\","
                + "\"mustChangePin\":" + (rs.getInt("must_change_pin") != 0)
                + "}";
    }

    /**
     * Queries all student cards from the `cards` table in SQLite.
     */
    public static synchronized String getAllCardsJson() {
        StringBuilder sb = new StringBuilder("[");
        long nowSec = System.currentTimeMillis() / 1000L;
        String sql = "SELECT student_id, full_name, dob, class_name, department, "
                + "card_locked, training_score, attendance_count, "
                + "public_key_modulus_hex, public_key_exponent_hex, "
                + "wallet_public_key_modulus_hex, wallet_public_key_exponent_hex, "
                + "raw_aes_ciphertext_hex, "
                + "COALESCE(wallet_balance, 0) AS wallet_balance, "
                + "COALESCE(card_serial, '') AS card_serial, "
                + "COALESCE(card_status, 'ACTIVE') AS card_status, "
                + "COALESCE(issued_at, 0) AS issued_at, "
                + "COALESCE(expires_at, 0) AS expires_at, "
                + "COALESCE(revoke_reason, '') AS revoke_reason, "
                + "COALESCE(must_change_pin, 0) AS must_change_pin "
                + "FROM cards ORDER BY created_at DESC, student_id ASC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            boolean first = true;
            while (rs.next()) {
                if (!first) sb.append(",");
                first = false;
                sb.append(formatCardRowJson(rs, nowSec));
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying cards: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    /** Cards of the virtual card wallet: what is printed on a card and its status, no keys or balances. */
    public static synchronized String getWalletCardsJson() {
        StringBuilder sb = new StringBuilder("[");
        String sql = "SELECT student_id, full_name, class_name, department, card_locked, COALESCE(card_status, 'ACTIVE') AS card_status "
                + "FROM cards ORDER BY created_at DESC, student_id ASC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                if (sb.length() > 1) sb.append(",");
                sb.append("{\"studentId\":\"").append(esc(rs.getString("student_id")))
                        .append("\",\"fullName\":\"").append(esc(rs.getString("full_name")))
                        .append("\",\"className\":\"").append(esc(rs.getString("class_name")))
                        .append("\",\"department\":\"").append(esc(rs.getString("department")))
                        .append("\",\"cardLocked\":").append(rs.getInt("card_locked") == 1)
                        .append(",\"cardStatus\":\"").append(esc(rs.getString("card_status"))).append("\"}");
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying wallet cards: " + e.getMessage());
        }
        return sb.append("]").toString();
    }

    public static synchronized String getCardByIdJson(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        long nowSec = System.currentTimeMillis() / 1000L;
        String sql = "SELECT student_id, full_name, dob, class_name, department, "
                + "card_locked, training_score, attendance_count, "
                + "public_key_modulus_hex, public_key_exponent_hex, "
                + "wallet_public_key_modulus_hex, wallet_public_key_exponent_hex, "
                + "raw_aes_ciphertext_hex, "
                + "COALESCE(wallet_balance, 0) AS wallet_balance, "
                + "COALESCE(card_serial, '') AS card_serial, "
                + "COALESCE(card_status, 'ACTIVE') AS card_status, "
                + "COALESCE(issued_at, 0) AS issued_at, "
                + "COALESCE(expires_at, 0) AS expires_at, "
                + "COALESCE(revoke_reason, '') AS revoke_reason, "
                + "COALESCE(must_change_pin, 0) AS must_change_pin, "
                + "COALESCE(email, '') AS email "
                + "FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String row = formatCardRowJson(rs, nowSec);
                    return row.substring(0, row.lastIndexOf('}'))
                            + ",\"email\":\"" + esc(openField("email", rs.getString("student_id"), rs.getString("email"))) + "\"}";
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying card " + studentId + ": " + e.getMessage());
        }
        return null;
    }

    public static synchronized boolean cardExists(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (Exception e) {
            return false;
        }
    }

    public static synchronized String getCardStatus(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT card_locked, COALESCE(card_status, 'ACTIVE') AS card_status, "
                + "COALESCE(expires_at, 0) AS expires_at FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                String status = rs.getString("card_status");
                boolean locked = rs.getInt("card_locked") != 0;
                long exp = rs.getLong("expires_at");
                String norm = (status != null && !status.trim().isEmpty())
                        ? status.trim().toUpperCase(java.util.Locale.ROOT)
                        : (locked ? "PIN_LOCKED" : "ACTIVE");
                if ("ACTIVE".equals(norm) && exp > 0 && (System.currentTimeMillis() / 1000L) > exp) {
                    return "EXPIRED";
                }
                if ("ACTIVE".equals(norm) && locked) {
                    return "PIN_LOCKED";
                }
                return norm;
            }
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Saves the profile of the card on the reader. PIN, lock state, score and attendance of an
     * existing row are kept, because the DB owns them and the reader may still hold another card's values.
     * The given lock state, score and attendance are only used when the row does not exist yet.
     */
    public static synchronized boolean syncMountedCard(String studentId, String fullName, String dob,
                                                       String className, String department,
                                                       boolean cardLocked, int trainingScore, int attendanceCount,
                                                       String cipherHex) {
        int[] stored = getCardAcademicFlags(studentId);
        if (stored != null) {
            cardLocked = isCardLocked(studentId);
            trainingScore = stored[0];
            attendanceCount = stored[1];
        }
        return upsertCardAtomic(studentId, fullName, dob, className, department, "",
                cardLocked, trainingScore, attendanceCount,
                "", "", cipherHex, false) == 1;
    }

    public static synchronized boolean upsertCard(String studentId, String fullName, String dob,
                                                  String className, String department, String defaultPin,
                                                  boolean cardLocked, int trainingScore, int attendanceCount,
                                                  String modulusHex, String exponentHex, String cipherHex) {
        return upsertCardAtomic(studentId, fullName, dob, className, department, defaultPin,
                cardLocked, trainingScore, attendanceCount,
                modulusHex, exponentHex, cipherHex, false) == 1;
    }

    /**
     * Atomically creates or updates a card record.
     * defaultPin is not stored: a new card whose PIN is "" or 123456 must change it at first login.
     * Returns 1 = saved, 0 = duplicate when createOnly=true, -1 = card is REVOKED, -2 = error.
     */
    public static synchronized int upsertCardAtomic(String studentId, String fullName, String dob,
                                                    String className, String department, String defaultPin,
                                                    boolean cardLocked, int trainingScore, int attendanceCount,
                                                    String modulusHex, String exponentHex, String cipherHex,
                                                    boolean createOnly) {
        if (studentId == null || studentId.trim().isEmpty()) return -2;
        String sid = studentId.trim();
        long nowSec = System.currentTimeMillis() / 1000L;
        long expiresAt = nowSec + 4L * 365L * 86400L;
        String newSerial = generateCardSerial(sid);
        String initialStatus = cardLocked ? "PIN_LOCKED" : "ACTIVE";

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);

            String existingStatus = null;
            String canonicalExistingId = null;
            try (PreparedStatement chk = conn.prepareStatement(
                    "SELECT student_id, COALESCE(card_status, 'ACTIVE') AS card_status FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                chk.setString(1, sid);
                try (ResultSet rs = chk.executeQuery()) {
                    if (rs.next()) {
                        canonicalExistingId = rs.getString("student_id");
                        existingStatus = rs.getString("card_status");
                    }
                }
            }
            if (createOnly && canonicalExistingId != null) {
                conn.rollback();
                return 0;
            }
            if (canonicalExistingId != null && "REVOKED".equalsIgnoreCase(existingStatus)) {
                conn.rollback();
                return -1;
            }
            String effectiveId = canonicalExistingId != null ? canonicalExistingId : sid;

            String sql = "INSERT INTO cards (student_id, full_name, dob, class_name, department, "
                    + "card_locked, training_score, attendance_count, "
                    + "public_key_modulus_hex, public_key_exponent_hex, raw_aes_ciphertext_hex, "
                    + "wallet_balance, card_serial, card_status, issued_at, expires_at, revoke_reason, must_change_pin, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, CURRENT_TIMESTAMP) "
                    + "ON CONFLICT(student_id) DO UPDATE SET "
                    + "full_name = CASE WHEN excluded.full_name != '' THEN excluded.full_name ELSE cards.full_name END, "
                    + "dob = CASE WHEN excluded.dob != '' THEN excluded.dob ELSE cards.dob END, "
                    + "class_name = CASE WHEN excluded.class_name != '' THEN excluded.class_name ELSE cards.class_name END, "
                    + "department = CASE WHEN excluded.department != '' THEN excluded.department ELSE cards.department END, "
                    + "card_locked = CASE WHEN COALESCE(cards.card_status,'ACTIVE') = 'REVOKED' THEN 1 ELSE excluded.card_locked END, "
                    + "card_status = CASE WHEN COALESCE(cards.card_status,'ACTIVE') = 'REVOKED' THEN 'REVOKED' "
                    + "  WHEN excluded.card_locked = 1 THEN 'PIN_LOCKED' ELSE 'ACTIVE' END, "
                    + "training_score = excluded.training_score, "
                    + "attendance_count = excluded.attendance_count, "
                    + "public_key_modulus_hex = CASE WHEN excluded.public_key_modulus_hex != '' THEN excluded.public_key_modulus_hex ELSE cards.public_key_modulus_hex END, "
                    + "public_key_exponent_hex = CASE WHEN excluded.public_key_exponent_hex != '' THEN excluded.public_key_exponent_hex ELSE cards.public_key_exponent_hex END, "
                    + "raw_aes_ciphertext_hex = CASE WHEN excluded.raw_aes_ciphertext_hex != '' THEN excluded.raw_aes_ciphertext_hex ELSE cards.raw_aes_ciphertext_hex END, "
                    + "updated_at = CURRENT_TIMESTAMP";

            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, effectiveId);
                ps.setString(2, fullName != null ? fullName.trim() : "");
                ps.setString(3, sealField("dob", effectiveId, dob != null ? dob.trim() : ""));
                ps.setString(4, className != null ? className.trim() : "");
                ps.setString(5, department != null ? department.trim() : "");
                ps.setInt(6, cardLocked ? 1 : 0);
                ps.setInt(7, Math.max(0, Math.min(100, trainingScore >= 0 ? trainingScore : 85)));
                ps.setInt(8, Math.max(0, attendanceCount));
                ps.setString(9, modulusHex != null ? modulusHex : "");
                ps.setString(10, exponentHex != null ? exponentHex : "");
                ps.setString(11, cipherHex != null ? cipherHex : "");
                ps.setInt(12, 0); // money enters the wallet only through a paid top-up order
                ps.setString(13, newSerial);
                ps.setString(14, initialStatus);
                ps.setLong(15, nowSec);
                ps.setLong(16, expiresAt);
                // A new card still on the factory PIN must change it at first login; edits keep the flag.
                ps.setInt(17, defaultPin == null || defaultPin.isEmpty() || "123456".equals(defaultPin) ? 1 : 0);
                ps.executeUpdate();
            }

            int existingEnrollments = 0;
            try (PreparedStatement eps = conn.prepareStatement("SELECT COUNT(*) FROM enrollments WHERE student_id = ?")) {
                eps.setString(1, effectiveId);
                try (ResultSet rs = eps.executeQuery()) {
                    if (rs.next()) existingEnrollments = rs.getInt(1);
                }
            }
            if (existingEnrollments == 0) {
                boolean isSecurityDept = department != null && department.toLowerCase(java.util.Locale.ROOT).contains("an toàn");
                String[] defaultCourses = isSecurityDept
                        ? new String[]{"AT19N01", "AT19N02", "AT19N03"}
                        : new String[]{"AT19N01", "CN19N04"};
                String enrollSql = "INSERT OR IGNORE INTO enrollments (student_id, course_code, semester) "
                        + "SELECT ?, ?, 'HK1 2026-2027' WHERE EXISTS (SELECT 1 FROM courses WHERE course_code = ?)";
                try (PreparedStatement eps = conn.prepareStatement(enrollSql)) {
                    for (String cCode : defaultCourses) {
                        eps.setString(1, effectiveId);
                        eps.setString(2, cCode);
                        eps.setString(3, cCode);
                        eps.executeUpdate();
                    }
                }
            }

            conn.commit();
            return 1;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error upserting card: " + e.getMessage());
            return -2;
        }
    }

    /**
     * Persists a card's WebP avatar (Base64-encoded) in `cards.avatar_webp_base64`.
     */
    public static synchronized boolean saveCardAvatarBase64(String studentId, String avatarBase64) {
        if (studentId == null || studentId.trim().isEmpty()
                || avatarBase64 == null || avatarBase64.isEmpty()) {
            return false;
        }
        String sql = "UPDATE cards SET avatar_webp_base64 = ?, updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, sealField("avatar_webp_base64", studentId, avatarBase64));
            ps.setString(2, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error saving card avatar: " + e.getMessage());
            return false;
        }
    }

    /**
     * Reads a card's persisted WebP avatar (Base64-encoded) from `cards.avatar_webp_base64`.
     */
    public static synchronized String getCardAvatarBase64(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) {
            return null;
        }
        String sql = "SELECT avatar_webp_base64 FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String b64 = openField("avatar_webp_base64", studentId, rs.getString("avatar_webp_base64"));
                    if (!b64.trim().isEmpty()) {
                        return b64.trim();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /**
     * Checks whether a card is currently locked by the admin PUK or by 3 failed PIN attempts.
     */
    public static synchronized boolean isCardLocked(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String sql = "SELECT card_locked FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt("card_locked") != 0;
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading card lock state: " + e.getMessage());
            return false;
        }
    }

    /**
     * Updates the PIN lock status of a card in SQLite without overriding REVOKED cards.
     */
    public static synchronized void updateCardLockState(String studentId, boolean locked) {
        if (studentId == null || studentId.isEmpty()) return;
        String sql = "UPDATE cards SET card_locked = ?, "
                + "card_status = CASE WHEN ? = 1 THEN 'PIN_LOCKED' ELSE 'ACTIVE' END, "
                + "updated_at = CURRENT_TIMESTAMP "
                + "WHERE LOWER(student_id) = LOWER(?) AND COALESCE(card_status, 'ACTIVE') != 'REVOKED'";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, locked ? 1 : 0);
            ps.setInt(2, locked ? 1 : 0);
            ps.setString(3, studentId);
            ps.executeUpdate();
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating card lock state: " + e.getMessage());
        }
    }

    public static synchronized void updateCardUnblockFromApdu(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return;
        // Unblocking keeps the student's own PIN, so the PIN fields stay as they are
        String sql = "UPDATE cards SET card_locked = 0, card_status = 'ACTIVE', updated_at = CURRENT_TIMESTAMP "
                + "WHERE LOWER(student_id) = LOWER(?) AND COALESCE(card_status, 'ACTIVE') != 'REVOKED'";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            ps.executeUpdate();
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error unblocking card from APDU: " + e.getMessage());
        }
    }

    public static synchronized boolean lockCardByPuk(String studentId, String adminUsername, String adminRole) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String sid = studentId.trim();
        String sql = "UPDATE cards SET card_locked = 1, "
                + "card_status = CASE WHEN COALESCE(card_status, 'ACTIVE') = 'REVOKED' THEN 'REVOKED' ELSE 'PIN_LOCKED' END, "
                + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int affected;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, sid);
                affected = ps.executeUpdate();
            }
            if (affected > 0) {
                insertAdminAuditLogInternal(conn, adminUsername, adminRole, "LOCK_BY_PUK", sid,
                        "Khóa thẻ bằng PUK: " + sid);
            }
            conn.commit();
            return affected > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error locking card " + sid + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * Unblocks a specific PIN-locked card via Admin PUK in SQLite inside a transaction.
     * Refuses to reactivate a REVOKED card. Sets must_change_pin = 1. The caller writes the admin audit row.
     */
    public static synchronized boolean unblockCardByPuk(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) {
            return false;
        }
        String sid = studentId.trim();
        // Unblocking keeps the student's own PIN, so the PIN fields stay as they are
        String sql = "UPDATE cards SET card_locked = 0, card_status = 'ACTIVE', updated_at = CURRENT_TIMESTAMP "
                + "WHERE LOWER(student_id) = LOWER(?) AND COALESCE(card_status, 'ACTIVE') != 'REVOKED'";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int affected;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, sid);
                affected = ps.executeUpdate();
            }
            conn.commit();
            return affected > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error unblocking card " + studentId + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * Soft-revokes a student smart card while preserving all attendance, financial, library, and audit history.
     */
    public static synchronized boolean revokeCard(String studentId, String reason,
                                                  String adminUsername, String adminRole) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String sid = studentId.trim();
        String cleanReason = (reason != null && !reason.trim().isEmpty())
                ? reason.trim()
                : "Thu hồi thẻ qua quản trị";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int affected;
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE cards SET card_status = 'REVOKED', card_locked = 1, revoke_reason = ?, "
                            + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)")) {
                ps.setString(1, cleanReason);
                ps.setString(2, sid);
                affected = ps.executeUpdate();
            }
            if (affected > 0) {
                insertAdminAuditLogInternal(conn, adminUsername, adminRole, "REVOKE_CARD", sid,
                        "Thu hồi thẻ " + sid + " (" + cleanReason + ")");
            }
            conn.commit();
            return affected > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error revoking card " + sid + ": " + e.getMessage());
            return false;
        }
    }

    /**
     * Re-issues a new smart card for an existing student: rotates serial & RSA-1024 keys,
     * sets card_status = ACTIVE & must_change_pin = 1, while preserving wallet balance and history.
     */
    public static synchronized String reissueCard(String studentId, String newSerial,
                                                  String campusModHex, String campusExpHex,
                                                  String walletModHex, String walletExpHex,
                                                  String adminUsername, String adminRole) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sid = studentId.trim();
        String serial = (newSerial != null && !newSerial.trim().isEmpty())
                ? newSerial.trim()
                : generateCardSerial(sid);
        long nowSec = System.currentTimeMillis() / 1000L;
        long expiresAt = nowSec + 4L * 365L * 86400L;
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int affected;
            String sql = "UPDATE cards SET card_serial = ?, card_status = 'ACTIVE', card_locked = 0, "
                    + "revoke_reason = '', must_change_pin = 1, "
                    + "issued_at = ?, expires_at = ?, "
                    + "public_key_modulus_hex = CASE WHEN ? != '' THEN ? ELSE public_key_modulus_hex END, "
                    + "public_key_exponent_hex = CASE WHEN ? != '' THEN ? ELSE public_key_exponent_hex END, "
                    + "wallet_public_key_modulus_hex = CASE WHEN ? != '' THEN ? ELSE wallet_public_key_modulus_hex END, "
                    + "wallet_public_key_exponent_hex = CASE WHEN ? != '' THEN ? ELSE wallet_public_key_exponent_hex END, "
                    + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, serial);
                ps.setLong(2, nowSec);
                ps.setLong(3, expiresAt);
                String cMod = campusModHex != null ? campusModHex.trim() : "";
                String cExp = campusExpHex != null ? campusExpHex.trim() : "";
                String wMod = walletModHex != null ? walletModHex.trim() : "";
                String wExp = walletExpHex != null ? walletExpHex.trim() : "";
                ps.setString(4, cMod);
                ps.setString(5, cMod);
                ps.setString(6, cExp);
                ps.setString(7, cExp);
                ps.setString(8, wMod);
                ps.setString(9, wMod);
                ps.setString(10, wExp);
                ps.setString(11, wExp);
                ps.setString(12, sid);
                affected = ps.executeUpdate();
            }
            if (affected > 0) {
                StudentAccount.forgetPin(conn, sid);
                insertAdminAuditLogInternal(conn, adminUsername, adminRole, "REISSUE_CARD", sid,
                        "Cấp lại thẻ " + sid + " (số thẻ mới " + serial + ")");
            }
            conn.commit();
            return affected > 0 ? serial : null;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error re-issuing card " + sid + ": " + e.getMessage());
            return null;
        }
    }

    /**
     * Soft-revokes a student card via revokeCard so historical records are never destroyed.
     */
    public static synchronized boolean deleteCard(String studentId) {
        return revokeCard(studentId, "Thu hồi thẻ qua quản trị", "admin", ADMIN_ROLE);
    }

    /**
     * Queries attendance check-in records from `attendance_logs` (optionally filtered by student_id).
     */
    public static synchronized String getAllAttendanceJson() {
        return getAttendanceJsonByStudent(null);
    }

    public static synchronized String getAttendanceJsonByStudent(String studentIdFilter) {
        StringBuilder sb = new StringBuilder("[");
        boolean hasFilter = studentIdFilter != null && !studentIdFilter.trim().isEmpty();
        String sql = "SELECT student_id, course_code, course_name, timestamp_seconds, "
                + "rsa_signature_hex, verified_by_server, "
                + "COALESCE(session_id, 0) AS session_id, "
                + "COALESCE(checkin_method, 'CARD_READER') AS checkin_method "
                + "FROM attendance_logs "
                + (hasFilter ? "WHERE LOWER(student_id) = LOWER(?) " : "")
                + "ORDER BY timestamp_seconds DESC, id DESC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            if (hasFilter) {
                ps.setString(1, studentIdFilter.trim());
            }
            try (ResultSet rs = ps.executeQuery()) {
                boolean first = true;
                while (rs.next()) {
                    if (!first) sb.append(",");
                    first = false;
                    sb.append("{")
                            .append("\"studentId\":\"").append(esc(rs.getString("student_id"))).append("\",")
                            .append("\"courseCode\":\"").append(esc(rs.getString("course_code"))).append("\",")
                            .append("\"courseName\":\"").append(esc(rs.getString("course_name"))).append("\",")
                            .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds")).append(",")
                            .append("\"rsaSignatureHex\":\"").append(esc(rs.getString("rsa_signature_hex"))).append("\",")
                            .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0).append(",")
                            .append("\"sessionId\":").append(rs.getInt("session_id")).append(",")
                            .append("\"checkinMethod\":\"").append(esc(rs.getString("checkin_method"))).append("\"")
                            .append("}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying attendance_logs: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    /**
     * Inserts a new RSA-signed attendance record and atomically increments the card's attendance counter.
     */
    public static synchronized boolean insertAttendance(String studentId, String courseCode,
                                                        String courseName, long timestampSeconds,
                                                        String rsaSignatureHex, boolean verified) {
        if (studentId == null || studentId.isEmpty()) return false;
        long ts = timestampSeconds > 0 ? timestampSeconds : (System.currentTimeMillis() / 1000L);
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            ensureCardExists(conn, studentId);

            String insertSql = "INSERT INTO attendance_logs (student_id, course_code, course_name, "
                    + "timestamp_seconds, rsa_signature_hex, verified_by_server) VALUES (?, ?, ?, ?, ?, ?)";
            try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                ps.setString(1, studentId);
                ps.setString(2, (courseCode != null && !courseCode.isEmpty()) ? courseCode : "AT19N01");
                ps.setString(3, (courseName != null && !courseName.isEmpty()) ? courseName : "AT19N01 - Phát triển PM Thẻ thông minh");
                ps.setLong(4, ts);
                ps.setString(5, rsaSignatureHex != null ? rsaSignatureHex : "");
                ps.setInt(6, verified ? 1 : 0);
                ps.executeUpdate();
            }

            String updateCardSql = "UPDATE cards SET attendance_count = attendance_count + 1, "
                    + "training_score = MIN(100, training_score + 1), updated_at = CURRENT_TIMESTAMP "
                    + "WHERE student_id = ?";
            try (PreparedStatement ps = conn.prepareStatement(updateCardSql)) {
                ps.setString(1, studentId);
                ps.executeUpdate();
            }

            insertAuditLogInternal(conn, studentId, "ATTENDANCE_CHECKIN", 0x0101,
                    "Điểm danh môn học: " + courseName, rsaSignatureHex);

            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error inserting attendance: " + e.getMessage());
            return false;
        }
    }

    /**
     * Reads a card's persisted wallet balance from `cards.wallet_balance` (defaults to 0).
     */
    public static synchronized int getCardWalletBalance(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) {
            return 0;
        }
        String sql = "SELECT wallet_balance FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && rs.getObject("wallet_balance") != null) {
                    return rs.getInt("wallet_balance");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading wallet balance: " + e.getMessage());
        }
        return 0;
    }

    /** Overwrites the stored balance with one just read from the student's chip. */
    static synchronized boolean updateCardWalletBalance(String studentId, int balance) {
        String sql = "UPDATE cards SET wallet_balance = ?, updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, balance);
            ps.setString(2, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating wallet balance: " + e.getMessage());
            return false;
        }
    }

    /**
     * Records an RSA-signed E-Wallet transaction (CREDIT / DEBIT) and atomically updates `cards.wallet_balance`.
     * A receipt that is already stored only gets its description and metadata refreshed; see the full overload.
     */
    public static synchronized boolean recordWalletTransaction(String studentId, String txType, int amount,
                                                                 int balanceAfter, String description,
                                                                 long timestampSeconds, String rsaSignatureHex,
                                                                 boolean verified) {
        return recordWalletTransaction(studentId, txType, amount, balanceAfter, description,
                timestampSeconds, rsaSignatureHex, verified, "", 0, "");
    }

    /**
     * Records an RSA-signed E-Wallet banking ledger entry (CREDIT / DEBIT) and atomically updates `cards.wallet_balance`.
     * Enforces accounting consistency (balance_before +/- amount == balance_after) and deduplicates matching APDU/POST pairs.
     * The card balance moves only for a new receipt that continues the stored balance or is newer than every stored
     * receipt, so a replayed or late receipt cannot bring an old balance back.
     */
    // ---- Online top-up orders paid through the payment gateway (sandbox in this project) ----

    static final int TOPUP_ORDER_MIN_AMOUNT = 10_000;
    static final int TOPUP_ORDER_MAX_AMOUNT = 5_000_000;
    static final int TOPUP_ORDER_STEP = 1_000;

    static final int TOPUP_ORDER_MAX_OPEN = 3;
    static final long TOPUP_ORDER_TTL_SECONDS = 15 * 60L;
    static final String TOPUP_ORDER_ID_PATTERN = "[A-HJ-NP-Z2-9]{12}";
    private static final String TOPUP_ORDER_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final java.security.SecureRandom TOPUP_RANDOM = new java.security.SecureRandom();

    /**
     * One row of topup_orders. Status: AWAITING_PAYMENT, PAID, APPLYING, APPLIED, UNKNOWN or EXPIRED; a paid order
     * whose card is gone goes from PAID to REFUNDING and REFUNDED instead of to the card.
     */
    public static final class TopUpOrder {
        public final String orderId;
        public final String studentId;
        public final int amount;
        public final String status;
        public final long createdAt;
        public final long expiresAt;
        public final long paidAt;
        public final long appliedAt;
        public final String gatewayTxnId;
        public final long chipTs;
        public final String txRef;
        /** Merchant of a purchase paid straight from the bank; empty for a top-up. */
        public final String payee;

        TopUpOrder(String orderId, String studentId, int amount, String status, long createdAt, long expiresAt,
                   long paidAt, long appliedAt, String gatewayTxnId, long chipTs, String txRef, String payee) {
            this.orderId = orderId;
            this.studentId = studentId;
            this.amount = amount;
            this.status = status;
            this.createdAt = createdAt;
            this.expiresAt = expiresAt;
            this.paidAt = paidAt;
            this.appliedAt = appliedAt;
            this.gatewayTxnId = gatewayTxnId;
            this.chipTs = chipTs;
            this.txRef = txRef;
            this.payee = payee;
        }
    }

    /** Outcome of creating or paying an order; order is null when ok is false. */
    public static final class TopUpOrderResult {
        public final boolean ok;
        public final int httpStatus;
        public final String errorCode;
        public final String message;
        public final TopUpOrder order;
        /** The same payment was reported again: nothing changed. */
        public final boolean duplicate;

        TopUpOrderResult(boolean ok, int httpStatus, String errorCode, String message, TopUpOrder order, boolean duplicate) {
            this.ok = ok;
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
            this.message = message;
            this.order = order;
            this.duplicate = duplicate;
        }

        static TopUpOrderResult error(int httpStatus, String code, String message) {
            return new TopUpOrderResult(false, httpStatus, code, message, null, false);
        }
    }

    private static void ensureTopUpOrdersTable(Connection conn) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE IF NOT EXISTS topup_orders ("
                    + "order_id TEXT PRIMARY KEY, "
                    + "student_id TEXT NOT NULL, "
                    + "amount INTEGER NOT NULL CHECK (amount > 0), "
                    + "status TEXT NOT NULL, "
                    + "created_at INTEGER NOT NULL, "
                    + "expires_at INTEGER NOT NULL, "
                    + "paid_at INTEGER NOT NULL DEFAULT 0, "
                    + "applied_at INTEGER NOT NULL DEFAULT 0, "
                    + "gateway_txn_id TEXT UNIQUE, "
                    + "chip_ts INTEGER NOT NULL DEFAULT 0, "
                    + "tx_ref TEXT NOT NULL DEFAULT '', "
                    + "payee TEXT NOT NULL DEFAULT '', "
                    + "note TEXT NOT NULL DEFAULT '', "
                    + "refund_ref TEXT NOT NULL DEFAULT '', "
                    + "refunded_at INTEGER NOT NULL DEFAULT 0, "
                    + "refunded_by TEXT NOT NULL DEFAULT '')");
            boolean hasPayee = false;
            boolean hasRefund = false;
            try (ResultSet rs = stmt.executeQuery("PRAGMA table_info(topup_orders)")) {
                while (rs.next()) {
                    hasPayee |= "payee".equalsIgnoreCase(rs.getString("name"));
                    hasRefund |= "refund_ref".equalsIgnoreCase(rs.getString("name"));
                }
            }
            if (!hasRefund) {
                stmt.execute("ALTER TABLE topup_orders ADD COLUMN refund_ref TEXT NOT NULL DEFAULT ''");
                stmt.execute("ALTER TABLE topup_orders ADD COLUMN refunded_at INTEGER NOT NULL DEFAULT 0");
                stmt.execute("ALTER TABLE topup_orders ADD COLUMN refunded_by TEXT NOT NULL DEFAULT ''");
            }
            if (!hasPayee) {
                stmt.execute("ALTER TABLE topup_orders ADD COLUMN payee TEXT NOT NULL DEFAULT ''");
                stmt.execute("ALTER TABLE topup_orders ADD COLUMN note TEXT NOT NULL DEFAULT ''");
            }
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_topup_orders_student ON topup_orders(student_id, status)");
            // One outgoing bank transfer settles one refund
            stmt.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_topup_orders_refund_ref ON topup_orders(refund_ref) "
                    + "WHERE refund_ref != ''");
            // Bank transfers that named an order: MATCHED, or why staff must handle the money by hand
            stmt.execute("CREATE TABLE IF NOT EXISTS bank_transfers ("
                    + "txn_id TEXT PRIMARY KEY, "
                    + "order_id TEXT NOT NULL, "
                    + "amount INTEGER NOT NULL, "
                    + "outcome TEXT NOT NULL, "
                    + "recorded_at INTEGER NOT NULL)");
            boolean hasHandled = false;
            try (ResultSet rs = stmt.executeQuery("PRAGMA table_info(bank_transfers)")) {
                while (rs.next()) hasHandled |= "handled_at".equalsIgnoreCase(rs.getString("name"));
            }
            if (!hasHandled) {
                // How staff closed a transfer that paid no order: handled_ref is set when the money was sent back
                stmt.execute("ALTER TABLE bank_transfers ADD COLUMN handled_ref TEXT NOT NULL DEFAULT ''");
                stmt.execute("ALTER TABLE bank_transfers ADD COLUMN handled_note TEXT NOT NULL DEFAULT ''");
                stmt.execute("ALTER TABLE bank_transfers ADD COLUMN handled_by TEXT NOT NULL DEFAULT ''");
                stmt.execute("ALTER TABLE bank_transfers ADD COLUMN handled_at INTEGER NOT NULL DEFAULT 0");
            }
            stmt.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_bank_transfers_handled_ref ON bank_transfers(handled_ref) "
                    + "WHERE handled_ref != ''");
        }
    }

    private static TopUpOrder readTopUpOrder(ResultSet rs) throws SQLException {
        String txn = rs.getString("gateway_txn_id");
        return new TopUpOrder(rs.getString("order_id"), rs.getString("student_id"), rs.getInt("amount"),
                rs.getString("status"), rs.getLong("created_at"), rs.getLong("expires_at"), rs.getLong("paid_at"),
                rs.getLong("applied_at"), txn != null ? txn : "", rs.getLong("chip_ts"),
                rs.getString("tx_ref") != null ? rs.getString("tx_ref") : "", rs.getString("payee"));
    }

    private static void expireStaleTopUpOrders(Connection conn, long nowSeconds) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE topup_orders SET status = 'EXPIRED' WHERE status = 'AWAITING_PAYMENT' AND expires_at <= ?")) {
            ps.setLong(1, nowSeconds);
            ps.executeUpdate();
        }
    }

    static String newTopUpOrderId() {
        StringBuilder sb = new StringBuilder(12);
        for (int i = 0; i < 12; i++) {
            sb.append(TOPUP_ORDER_ALPHABET.charAt(TOPUP_RANDOM.nextInt(TOPUP_ORDER_ALPHABET.length())));
        }
        return sb.toString();
    }

    /** Opens an order that waits for payment for 15 minutes. A student has at most 3 such orders at a time. */
    static synchronized TopUpOrderResult createTopUpOrder(String studentId, int amount, long nowSeconds) {
        if (amount < TOPUP_ORDER_MIN_AMOUNT || amount > TOPUP_ORDER_MAX_AMOUNT || amount % TOPUP_ORDER_STEP != 0) {
            return TopUpOrderResult.error(400, "INVALID_AMOUNT",
                    "Số tiền nạp phải từ 10.000 đ đến 5.000.000 đ, là bội số của 1.000 đ.");
        }
        return createOrder(studentId, amount, "", "", 0, nowSeconds);
    }

    /** Opens an order for a purchase paid straight from the bank. It never reaches the card. */
    static synchronized TopUpOrderResult createBankPayment(String studentId, int amount, String payee, String note,
                                                           long nowSeconds) {
        if (amount < 1_000 || amount > 10_000_000 || amount % 1_000 != 0) {
            return TopUpOrderResult.error(400, "INVALID_AMOUNT",
                    "Số tiền thanh toán phải từ 1.000 đ đến 10.000.000 đ, là bội số của 1.000 đ.");
        }
        if (payee == null || payee.isEmpty()) {
            return TopUpOrderResult.error(400, "INVALID_MERCHANT", "Đơn vị nhận tiền không có trong danh mục.");
        }
        return createOrder(studentId, amount, payee, note == null ? "" : note, 0, nowSeconds);
    }

    /** The order to pay an invoice by transfer: the one still open, or a new one. The amount is the invoice's own. */
    static synchronized TopUpOrderResult createInvoiceOrder(FeeInvoices.Invoice invoice, String payee, long nowSeconds) {
        TopUpOrder open = getTopUpOrder(FeeInvoices.openOrder(invoice.id(), nowSeconds));
        if (open != null) return new TopUpOrderResult(true, 200, "", "Lệnh đang chờ thanh toán.", open, false);
        return createOrder(invoice.studentId(), invoice.amount(), payee, invoice.title(), invoice.id(), nowSeconds);
    }

    /** invoiceId 0: the order pays no invoice. */
    private static TopUpOrderResult createOrder(String studentId, int amount, String payee, String note, long invoiceId,
                                                long nowSeconds) {
        String sid = studentId != null ? studentId.trim() : "";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            String canonicalId = null;
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                ps.setString(1, sid);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) canonicalId = rs.getString("student_id");
                }
            }
            String status = canonicalId != null ? getCardStatus(canonicalId) : null;
            boolean locked = canonicalId != null && isCardLocked(canonicalId);
            if (canonicalId == null) {
                conn.rollback();
                return TopUpOrderResult.error(404, "CARD_NOT_FOUND", "Không tìm thấy thẻ sinh viên.");
            }
            if ("REVOKED".equals(status) || "EXPIRED".equals(status) || locked) {
                conn.rollback();
                return TopUpOrderResult.error(403, "CARD_NOT_ACTIVE",
                        "Thẻ đang bị khóa, thu hồi hoặc hết hạn nên không tạo được lệnh.");
            }
            expireStaleTopUpOrders(conn, nowSeconds);
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT COUNT(*) FROM topup_orders WHERE student_id = ? AND status = 'AWAITING_PAYMENT'")) {
                ps.setString(1, canonicalId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next() && rs.getInt(1) >= TOPUP_ORDER_MAX_OPEN) {
                        conn.commit();
                        return TopUpOrderResult.error(429, "TOO_MANY_OPEN_ORDERS",
                                "Bạn đang có 3 lệnh chờ thanh toán. Hãy thanh toán hoặc đợi chúng hết hạn (15 phút).");
                    }
                }
            }
            TopUpOrder order = new TopUpOrder(newTopUpOrderId(), canonicalId, amount, "AWAITING_PAYMENT",
                    nowSeconds, nowSeconds + TOPUP_ORDER_TTL_SECONDS, 0, 0, "", 0, "", payee);
            try (PreparedStatement ps = conn.prepareStatement("INSERT INTO topup_orders "
                    + "(order_id, student_id, amount, status, created_at, expires_at, payee, note, invoice_id) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                ps.setString(1, order.orderId);
                ps.setString(2, order.studentId);
                ps.setInt(3, order.amount);
                ps.setString(4, order.status);
                ps.setLong(5, order.createdAt);
                ps.setLong(6, order.expiresAt);
                ps.setString(7, payee);
                ps.setString(8, note);
                ps.setLong(9, invoiceId);
                ps.executeUpdate();
            }
            conn.commit();
            return new TopUpOrderResult(true, 200, "", "Đã tạo lệnh nạp.", order, false);
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error creating top-up order: " + e.getMessage());
            return TopUpOrderResult.error(500, "DB_ERROR", "Máy chủ chưa tạo được lệnh nạp.");
        }
    }

    /**
     * Records the payment the gateway confirmed. The same gateway transaction reported again changes nothing;
     * an amount other than the order's, an expired order or a second payment of a paid order is refused.
     */
    static synchronized TopUpOrderResult markTopUpOrderPaid(String orderId, int amount, String gatewayTxnId, long nowSeconds) {
        return markTopUpOrderPaid(orderId, amount, gatewayTxnId, nowSeconds, false);
    }

    /** acceptLate: a bank transfer has already moved the money, so it counts even when the order has expired. */
    static synchronized TopUpOrderResult markTopUpOrderPaid(String orderId, int amount, String gatewayTxnId,
                                                            long nowSeconds, boolean acceptLate) {
        if (orderId == null || !orderId.matches(TOPUP_ORDER_ID_PATTERN) || gatewayTxnId == null || gatewayTxnId.isEmpty()) {
            return TopUpOrderResult.error(400, "INVALID_PAYMENT", "Thông báo thanh toán không hợp lệ.");
        }
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            TopUpOrder order = null;
            try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM topup_orders WHERE order_id = ?")) {
                ps.setString(1, orderId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) order = readTopUpOrder(rs);
                }
            }
            if (order == null) {
                conn.rollback();
                return TopUpOrderResult.error(404, "ORDER_NOT_FOUND", "Không có lệnh nạp này.");
            }
            if (!"AWAITING_PAYMENT".equals(order.status) && !"EXPIRED".equals(order.status)) {
                conn.rollback();
                if (gatewayTxnId.equals(order.gatewayTxnId)) {
                    return new TopUpOrderResult(true, 200, "", "Lệnh nạp đã được ghi nhận trước đó.", order, true);
                }
                return TopUpOrderResult.error(409, "ALREADY_PAID", "Lệnh nạp này đã được thanh toán.");
            }
            if (!acceptLate && ("EXPIRED".equals(order.status) || order.expiresAt <= nowSeconds)) {
                expireStaleTopUpOrders(conn, nowSeconds);
                conn.commit();
                return TopUpOrderResult.error(410, "ORDER_EXPIRED", "Lệnh nạp đã hết hạn, hãy tạo lệnh mới.");
            }
            if (order.amount != amount) {
                conn.rollback();
                return TopUpOrderResult.error(400, "AMOUNT_MISMATCH", "Số tiền thanh toán khác số tiền của lệnh nạp.");
            }
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT order_id FROM topup_orders WHERE gateway_txn_id = ?")) {
                ps.setString(1, gatewayTxnId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        conn.rollback();
                        return TopUpOrderResult.error(409, "TXN_ALREADY_USED", "Giao dịch thanh toán này đã dùng cho lệnh khác.");
                    }
                }
            }
            int changed;
            try (PreparedStatement ps = conn.prepareStatement("UPDATE topup_orders SET status = 'PAID', paid_at = ?, "
                    + "gateway_txn_id = ? WHERE order_id = ? AND status IN ('AWAITING_PAYMENT', 'EXPIRED')")) {
                ps.setLong(1, nowSeconds);
                ps.setString(2, gatewayTxnId);
                ps.setString(3, orderId);
                changed = ps.executeUpdate();
            }
            if (changed != 1) {
                conn.rollback();
                return TopUpOrderResult.error(409, "ALREADY_PAID", "Lệnh nạp này đã được thanh toán.");
            }
            String refused = FeeInvoices.settleOrder(conn, orderId, gatewayTxnId, nowSeconds);
            if (refused != null) {
                conn.rollback();
                return TopUpOrderResult.error(409, refused, "Đơn thu của lệnh này đã nộp hoặc đã hủy.");
            }
            conn.commit();
            TopUpOrder paid = new TopUpOrder(order.orderId, order.studentId, order.amount, "PAID", order.createdAt,
                    order.expiresAt, nowSeconds, 0, gatewayTxnId, 0, "", order.payee);
            return new TopUpOrderResult(true, 200, "", "Đã ghi nhận thanh toán.", paid, false);
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error marking top-up order paid: " + e.getMessage());
            return TopUpOrderResult.error(500, "DB_ERROR", "Máy chủ chưa ghi nhận được thanh toán.");
        }
    }

    static synchronized TopUpOrder getTopUpOrder(String orderId) {
        if (orderId == null || !orderId.matches(TOPUP_ORDER_ID_PATTERN)) return null;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT * FROM topup_orders WHERE order_id = ?")) {
            ps.setString(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? readTopUpOrder(rs) : null;
            }
        } catch (Exception e) {
            return null;
        }
    }

    /** Every order, top-up or purchase, made at or after this time. */
    static synchronized java.util.List<TopUpOrder> listOrdersCreatedSince(long sinceSeconds) {
        java.util.List<TopUpOrder> out = new java.util.ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT * FROM topup_orders WHERE created_at >= ?")) {
            ps.setLong(1, sinceSeconds);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(readTopUpOrder(rs));
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error listing recent orders: " + e.getMessage());
        }
        return out;
    }

    static synchronized boolean isBankTransferRecorded(String txnId) {
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM bank_transfers WHERE txn_id = ?")) {
            ps.setString(1, txnId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (Exception e) {
            return false;
        }
    }

    static synchronized void recordBankTransfer(String txnId, String orderId, long amount, String outcome, long nowSeconds) {
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("INSERT OR IGNORE INTO bank_transfers "
                     + "(txn_id, order_id, amount, outcome, recorded_at) VALUES (?, ?, ?, ?, ?)")) {
            ps.setString(1, txnId);
            ps.setString(2, orderId);
            ps.setLong(3, amount);
            ps.setString(4, outcome);
            ps.setLong(5, nowSeconds);
            ps.executeUpdate();
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error recording bank transfer: " + e.getMessage());
        }
    }

    /**
     * Top-up orders of a student, newest first, or only those with this status (oldest first) when status is given.
     * Play money of the sandbox that is not on a card yet is left out once the sandbox is off.
     */
    static synchronized java.util.List<TopUpOrder> listTopUpOrders(String studentId, String status, int limit, long nowSeconds) {
        java.util.List<TopUpOrder> out = new java.util.ArrayList<>();
        String hidden = BridgeServer.isSandboxGatewayEnabled() ? ""
                : " AND NOT (status = 'PAID' AND COALESCE(gateway_txn_id, '') LIKE 'SBX%')";
        String sql = status == null
                ? "SELECT * FROM topup_orders WHERE LOWER(student_id) = LOWER(?) AND payee = ''" + hidden
                        + " ORDER BY created_at DESC, order_id LIMIT ?"
                : "SELECT * FROM topup_orders WHERE LOWER(student_id) = LOWER(?) AND payee = ''" + hidden
                        + " AND status = ? ORDER BY paid_at, created_at, order_id LIMIT ?";
        try (Connection conn = getConnection()) {
            expireStaleTopUpOrders(conn, nowSeconds);
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, studentId != null ? studentId.trim() : "");
                if (status == null) {
                    ps.setInt(2, limit);
                } else {
                    ps.setString(2, status);
                    ps.setInt(3, limit);
                }
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) out.add(readTopUpOrder(rs));
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error listing top-up orders: " + e.getMessage());
        }
        return out;
    }

    /**
     * Moves an order from one status to the next only when it still has the expected one. A paid top-up is money in the
     * student's account: it leaves for the card or for a refund only while the account still holds that much.
     */
    static synchronized boolean transitionTopUpOrder(String orderId, String fromStatus, String toStatus,
                                                     long chipTs, String txRef, long nowSeconds) {
        String sql = "UPDATE topup_orders SET status = ?, "
                + "chip_ts = CASE WHEN ? > 0 THEN ? ELSE chip_ts END, "
                + "tx_ref = CASE WHEN ? != '' THEN ? ELSE tx_ref END, "
                + "applied_at = CASE WHEN ? = 'APPLIED' THEN ? ELSE applied_at END "
                + "WHERE order_id = ? AND status = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            if ("PAID".equals(fromStatus) && ("APPLYING".equals(toStatus) || "REFUNDING".equals(toStatus))) {
                TopUpOrder order = getTopUpOrder(orderId);
                if (order == null || StudentAccount.balance(conn, order.studentId,
                        order.gatewayTxnId.startsWith("BANK-")) < order.amount) return false;
            }
            String ref = txRef != null ? txRef : "";
            ps.setString(1, toStatus);
            ps.setLong(2, chipTs);
            ps.setLong(3, chipTs);
            ps.setString(4, ref);
            ps.setString(5, ref);
            ps.setString(6, toStatus);
            ps.setLong(7, nowSeconds);
            ps.setString(8, orderId);
            ps.setString(9, fromStatus);
            return ps.executeUpdate() == 1;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating top-up order: " + e.getMessage());
            return false;
        }
    }

    /** True for a top-up paid by a real transfer that is not on a card: the only orders that can be refunded. */
    private static boolean isRefundCandidate(TopUpOrder o) {
        return o.payee.isEmpty() && o.gatewayTxnId.startsWith("BANK-") && !StudentAccount.isToCard(o.gatewayTxnId);
    }

    /** A card that is gone for good: revoked, expired or deleted. A PIN-locked card can still take its money. */
    static boolean isCardGone(String studentId) {
        String status = getCardStatus(studentId);
        return status == null || "REVOKED".equals(status) || "EXPIRED".equals(status);
    }

    /** Orders to refund (paid, card gone), refunds in progress and finished ones, as a JSON array, newest first. */
    static synchronized String getRefundsJson() {
        java.util.List<String> rows = new java.util.ArrayList<>();
        String sql = "SELECT o.*, COALESCE(c.full_name, '') AS full_name FROM topup_orders o "
                + "LEFT JOIN cards c ON c.student_id = o.student_id "
                + "WHERE o.payee = '' AND o.gateway_txn_id LIKE 'BANK-%' AND o.status IN ('PAID', 'REFUNDING', 'REFUNDED') "
                + "ORDER BY o.paid_at DESC, o.order_id";
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                TopUpOrder o = readTopUpOrder(rs);
                if (!isRefundCandidate(o) || "PAID".equals(o.status) && !isCardGone(o.studentId)) continue;
                rows.add("{\"orderId\":\"" + esc(o.orderId) + "\",\"studentId\":\"" + esc(o.studentId)
                        + "\",\"fullName\":\"" + esc(rs.getString("full_name")) + "\",\"amount\":" + o.amount
                        + ",\"status\":\"" + esc(o.status) + "\",\"paidAt\":" + o.paidAt
                        + ",\"bankTxnId\":\"" + esc(o.gatewayTxnId.substring("BANK-".length()))
                        + "\",\"refundRef\":\"" + esc(rs.getString("refund_ref"))
                        + "\",\"refundedAt\":" + rs.getLong("refunded_at")
                        + ",\"refundedBy\":\"" + esc(rs.getString("refunded_by")) + "\"}");
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error listing refunds: " + e.getMessage());
        }
        return "[" + String.join(",", rows) + "]";
    }

    /** Holds a paid order for a refund, so it can no longer be put on a card, not even on a reissued one. */
    static synchronized TopUpOrderResult startRefund(String orderId, long nowSeconds) {
        TopUpOrder order = getTopUpOrder(orderId);
        if (order == null) return TopUpOrderResult.error(404, "ORDER_NOT_FOUND", "Không có lệnh nạp này.");
        if (!"PAID".equals(order.status) || !isRefundCandidate(order)) {
            return TopUpOrderResult.error(409, "NOT_REFUNDABLE",
                    "Chỉ hoàn được khoản nạp đã nhận tiền qua ngân hàng và chưa vào thẻ.");
        }
        if (!isCardGone(order.studentId)) {
            return TopUpOrderResult.error(409, "CARD_STILL_USABLE", "Thẻ của sinh viên vẫn dùng được, khoản này sẽ nạp "
                    + "vào thẻ. Nếu thẻ bị mất, hãy thu hồi thẻ trước.");
        }
        long held = StudentAccount.balance(order.studentId);
        if (held >= 0 && held < order.amount) {
            return TopUpOrderResult.error(409, "BALANCE_SPENT", "Sinh viên đã tiêu một phần khoản này, tài khoản chỉ còn "
                    + formatVnd((int) held) + " nên không hoàn đủ " + formatVnd(order.amount) + " được.");
        }
        return refundStep(order, "PAID", "REFUNDING", nowSeconds, "Đã giữ khoản này để hoàn tiền.");
    }

    /** Gives a held order back: the money waits for the card again. */
    static synchronized TopUpOrderResult cancelRefund(String orderId, long nowSeconds) {
        TopUpOrder order = getTopUpOrder(orderId);
        if (order == null) return TopUpOrderResult.error(404, "ORDER_NOT_FOUND", "Không có lệnh nạp này.");
        return refundStep(order, "REFUNDING", "PAID", nowSeconds, "Đã hủy hoàn tiền, khoản này lại chờ nạp vào thẻ.");
    }

    private static TopUpOrderResult refundStep(TopUpOrder order, String from, String to, long nowSeconds, String message) {
        if (!transitionTopUpOrder(order.orderId, from, to, 0, "", nowSeconds)) {
            return TopUpOrderResult.error(409, "WRONG_REFUND_STATE", "Khoản này đang ở bước khác, hãy tải lại danh sách.");
        }
        return new TopUpOrderResult(true, 200, "", message, order, false);
    }

    /** Closes a held order with the reference of the transfer staff made at the bank. */
    static synchronized TopUpOrderResult completeRefund(String orderId, String bankRef, String admin, long nowSeconds) {
        TopUpOrder order = getTopUpOrder(orderId);
        if (order == null) return TopUpOrderResult.error(404, "ORDER_NOT_FOUND", "Không có lệnh nạp này.");
        String ref = bankRef == null ? "" : bankRef.trim().toUpperCase(java.util.Locale.ROOT);
        if (!ref.matches(RETURN_REF_PATTERN)) return invalidReturnRef();
        try (Connection conn = getConnection()) {
            if (isReturnRefUsed(conn, ref)) return returnRefUsed();
            try (PreparedStatement ps = conn.prepareStatement("UPDATE topup_orders SET status = 'REFUNDED', refund_ref = ?, "
                    + "refunded_at = ?, refunded_by = ? WHERE order_id = ? AND status = 'REFUNDING'")) {
                ps.setString(1, ref);
                ps.setLong(2, nowSeconds);
                ps.setString(3, admin);
                ps.setString(4, order.orderId);
                if (ps.executeUpdate() != 1) {
                    return TopUpOrderResult.error(409, "WRONG_REFUND_STATE", "Khoản này đang ở bước khác, hãy tải lại danh sách.");
                }
            }
            return new TopUpOrderResult(true, 200, "", "Đã ghi nhận hoàn tiền.", order, false);
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error completing refund: " + e.getMessage());
            return TopUpOrderResult.error(500, "DB_ERROR", "Máy chủ chưa ghi được việc hoàn tiền.");
        }
    }

    private static final String RETURN_REF_PATTERN = "[A-Z0-9._-]{6,40}";

    private static TopUpOrderResult invalidReturnRef() {
        return TopUpOrderResult.error(400, "INVALID_BANK_REF",
                "Nhập mã giao dịch chuyển trả: 6 đến 40 chữ cái, chữ số hoặc dấu . _ -");
    }

    private static TopUpOrderResult returnRefUsed() {
        return TopUpOrderResult.error(409, "BANK_REF_USED", "Mã giao dịch này đã dùng cho lần hoàn tiền khác.");
    }

    /** One outgoing bank transfer settles one return: a refunded top-up or a transfer that paid no order. */
    private static boolean isReturnRefUsed(Connection conn, String ref) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM topup_orders WHERE refund_ref = ? "
                + "UNION ALL SELECT 1 FROM bank_transfers WHERE handled_ref = ?")) {
            ps.setString(1, ref);
            ps.setString(2, ref);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    static final java.util.Set<String> ORDER_STATUSES = java.util.Set.of("AWAITING_PAYMENT", "PAID", "APPLYING", "APPLIED",
            "UNKNOWN", "EXPIRED", "REFUNDING", "REFUNDED");
    private static final int BANK_SCREEN_ORDERS = 200;
    private static final int BANK_SCREEN_HANDLED = 100;

    /**
     * What the bank screen shows: the newest orders that match status and text (both may be empty), the transfers that
     * paid no order (all open ones, the latest closed ones) and totals over everything. Null when the DB failed.
     */
    static synchronized String getBankTransactionsJson(String status, String text, long nowSeconds) {
        String wanted = text == null ? "" : text.trim().toLowerCase(java.util.Locale.ROOT);
        java.util.List<String> orders = new java.util.ArrayList<>();
        java.util.List<String> transfers = new java.util.ArrayList<>();
        int matching = 0;
        int unknown = 0;
        int open = 0;
        long waiting = 0;
        try (Connection conn = getConnection(); Statement st = conn.createStatement()) {
            expireStaleTopUpOrders(conn, nowSeconds);
            try (ResultSet rs = st.executeQuery("SELECT o.*, COALESCE(c.full_name, '') AS full_name FROM topup_orders o "
                    + "LEFT JOIN cards c ON c.student_id = o.student_id ORDER BY o.created_at DESC, o.order_id")) {
                while (rs.next()) {
                    TopUpOrder o = readTopUpOrder(rs);
                    if (StudentAccount.isToCard(o.gatewayTxnId) && !"UNKNOWN".equals(o.status)) continue;
                    boolean real = o.gatewayTxnId.startsWith("BANK-");
                    if ("UNKNOWN".equals(o.status)) unknown++;
                    if (real && o.payee.isEmpty() && "PAID".equals(o.status)) waiting += o.amount;
                    if (!status.isEmpty() && !status.equals(o.status)) continue;
                    String bankTxn = real ? o.gatewayTxnId.substring("BANK-".length()) : o.gatewayTxnId;
                    String name = rs.getString("full_name");
                    if (!(o.orderId + "\n" + o.studentId + "\n" + name + "\n" + bankTxn + "\n" + o.payee)
                            .toLowerCase(java.util.Locale.ROOT).contains(wanted)) {
                        continue;
                    }
                    if (++matching > BANK_SCREEN_ORDERS) continue;
                    orders.add("{\"orderId\":\"" + esc(o.orderId) + "\",\"studentId\":\"" + esc(o.studentId)
                            + "\",\"fullName\":\"" + esc(name) + "\",\"amount\":" + o.amount
                            + ",\"status\":\"" + esc(o.status) + "\",\"payee\":\"" + esc(o.payee)
                            + "\",\"createdAt\":" + o.createdAt + ",\"paidAt\":" + o.paidAt
                            + ",\"bankTxnId\":\"" + esc(bankTxn)
                            + "\",\"sandbox\":" + (!real && !o.gatewayTxnId.isEmpty()) + "}");
                }
            }
            // What the students' accounts hold now: what came in less what they spent or moved to the card
            try (ResultSet rs = st.executeQuery("SELECT COALESCE(SUM(amount), 0) FROM account_debits WHERE real_money = 1")) {
                if (rs.next()) waiting -= rs.getLong(1);
            }
            int handled = 0;
            try (ResultSet rs = st.executeQuery("SELECT t.*, COALESCE(o.student_id, '') AS student_id, "
                    + "COALESCE(o.amount, 0) AS order_amount, COALESCE(c.full_name, '') AS full_name FROM bank_transfers t "
                    + "LEFT JOIN topup_orders o ON o.order_id = t.order_id LEFT JOIN cards c ON c.student_id = o.student_id "
                    + "WHERE t.outcome != 'MATCHED' ORDER BY t.handled_at > 0, t.handled_at DESC, t.recorded_at, t.txn_id")) {
                while (rs.next()) {
                    if (rs.getLong("handled_at") == 0) open++;
                    else if (++handled > BANK_SCREEN_HANDLED) break;
                    transfers.add("{\"txnId\":\"" + esc(rs.getString("txn_id")) + "\",\"orderId\":\"" + esc(rs.getString("order_id"))
                            + "\",\"studentId\":\"" + esc(rs.getString("student_id")) + "\",\"fullName\":\"" + esc(rs.getString("full_name"))
                            + "\",\"amount\":" + rs.getLong("amount") + ",\"orderAmount\":" + rs.getLong("order_amount")
                            + ",\"outcome\":\"" + esc(rs.getString("outcome")) + "\",\"recordedAt\":" + rs.getLong("recorded_at")
                            + ",\"handledAt\":" + rs.getLong("handled_at") + ",\"handledBy\":\"" + esc(rs.getString("handled_by"))
                            + "\",\"handledRef\":\"" + esc(rs.getString("handled_ref"))
                            + "\",\"handledNote\":\"" + esc(rs.getString("handled_note")) + "\"}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error listing bank transactions: " + e.getMessage());
            return null;
        }
        return "{\"orders\":[" + String.join(",", orders) + "],\"matchingOrders\":" + matching
                + ",\"transfers\":[" + String.join(",", transfers) + "],\"openTransfers\":" + open
                + ",\"unknownCount\":" + unknown + ",\"waitingAmount\":" + waiting + "}";
    }

    /**
     * Closes a transfer that paid no order, once: the money was sent back (returned, with the reference of that
     * transfer) or settled another way (a note says how). The order of the result is the one the transfer named.
     */
    static synchronized TopUpOrderResult handleBankTransfer(String txnId, boolean returned, String bankRef, String note,
                                                            String admin, long nowSeconds) {
        String ref = returned && bankRef != null ? bankRef.trim().toUpperCase(java.util.Locale.ROOT) : "";
        String why = note == null ? "" : note.replaceAll("[\\s\\p{Cntrl}]+", " ").trim();
        if (returned && !ref.matches(RETURN_REF_PATTERN)) return invalidReturnRef();
        if (why.length() > 200 || (!returned && why.length() < 5)) {
            return TopUpOrderResult.error(400, "NOTE_REQUIRED", "Ghi rõ cách đã xử lý, từ 5 đến 200 ký tự.");
        }
        try (Connection conn = getConnection()) {
            String orderId;
            try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM bank_transfers WHERE txn_id = ?")) {
                ps.setString(1, txnId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) return TopUpOrderResult.error(404, "TRANSFER_NOT_FOUND", "Không có khoản chuyển này.");
                    if ("MATCHED".equals(rs.getString("outcome"))) {
                        return TopUpOrderResult.error(409, "TRANSFER_MATCHED", "Khoản này đã khớp lệnh, không cần xử lý.");
                    }
                    if (rs.getLong("handled_at") > 0) {
                        return TopUpOrderResult.error(409, "ALREADY_HANDLED", "Khoản này đã được đánh dấu xử lý trước đó.");
                    }
                    orderId = rs.getString("order_id");
                }
            }
            if (returned && isReturnRefUsed(conn, ref)) return returnRefUsed();
            try (PreparedStatement ps = conn.prepareStatement("UPDATE bank_transfers SET handled_ref = ?, handled_note = ?, "
                    + "handled_by = ?, handled_at = ? WHERE txn_id = ?")) {
                ps.setString(1, ref);
                ps.setString(2, why);
                ps.setString(3, admin);
                ps.setLong(4, nowSeconds);
                ps.setString(5, txnId);
                ps.executeUpdate();
            }
            return new TopUpOrderResult(true, 200, "", returned ? "Đã ghi nhận chuyển trả." : "Đã đánh dấu xử lý.",
                    getTopUpOrder(orderId), false);
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error handling bank transfer: " + e.getMessage());
            return TopUpOrderResult.error(500, "DB_ERROR", "Máy chủ chưa ghi được việc xử lý.");
        }
    }

    /** Highest chip time used by an online top-up, so times stay unique after a restart. */
    static synchronized long maxTopUpChipTs() {
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT COALESCE(MAX(chip_ts), 0) FROM topup_orders")) {
            return rs.next() ? rs.getLong(1) : 0L;
        } catch (Exception e) {
            return 0L;
        }
    }

    /**
     * Stores a top-up found in the chip log after its receipt was lost. The row the virtual card wrote itself gets
     * the reference; otherwise a row without a receipt is added (verified_by_server = 0, balances unknown = 0).
     */
    static synchronized boolean recordReconciledTopUp(String studentId, int amount, long ts, String txRef,
                                                      String counterparty, String description) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            String canonicalId = null;
            try (PreparedStatement chk = conn.prepareStatement(
                    "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                chk.setString(1, studentId);
                try (ResultSet rs = chk.executeQuery()) {
                    if (rs.next()) canonicalId = rs.getString(1);
                }
            }
            if (canonicalId == null) {
                conn.rollback();
                return false;
            }
            int updated;
            try (PreparedStatement ps = conn.prepareStatement("UPDATE wallet_transactions SET "
                    + "tx_ref = CASE WHEN COALESCE(tx_ref, '') = '' THEN ? ELSE tx_ref END, "
                    + "counterparty = CASE WHEN COALESCE(counterparty, '') = '' THEN ? ELSE counterparty END, "
                    + "description = CASE WHEN COALESCE(description, '') = '' THEN ? ELSE description END "
                    + "WHERE student_id = ? AND tx_type = 'CREDIT' AND amount = ? AND timestamp_seconds = ?")) {
                ps.setString(1, txRef);
                ps.setString(2, counterparty);
                ps.setString(3, description);
                ps.setString(4, canonicalId);
                ps.setInt(5, amount);
                ps.setLong(6, ts);
                updated = ps.executeUpdate();
            }
            if (updated == 0) {
                try (PreparedStatement ps = conn.prepareStatement("INSERT INTO wallet_transactions (student_id, tx_type, "
                        + "amount, balance_before, balance_after, tx_ref, counterparty, description, timestamp_seconds, "
                        + "rsa_signature_hex, verified_by_server) VALUES (?, 'CREDIT', ?, 0, 0, ?, ?, ?, ?, '', 0)")) {
                    ps.setString(1, canonicalId);
                    ps.setInt(2, amount);
                    ps.setString(3, txRef);
                    ps.setString(4, counterparty);
                    ps.setString(5, description);
                    ps.setLong(6, ts);
                    ps.executeUpdate();
                }
            }
            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error storing reconciled top-up: " + e.getMessage());
            return false;
        }
    }

    static synchronized boolean recordChipWalletMutation(String studentId, String txType, int amount,
                                                       int balanceAfter, long timestampSeconds,
                                                       String rsaSignatureHex, int balanceBefore) {
        return recordWalletTransactionInternal(studentId, txType, amount, balanceAfter, "",
                timestampSeconds, rsaSignatureHex, true, "", balanceBefore, "", true);
    }

    public static synchronized boolean recordWalletTransaction(String studentId, String txType, int amount,
                                                                 int balanceAfter, String description,
                                                                 long timestampSeconds, String rsaSignatureHex,
                                                                 boolean verified, String txRef,
                                                                 int balanceBefore, String counterparty) {
        return recordWalletTransactionInternal(studentId, txType, amount, balanceAfter, description,
                timestampSeconds, rsaSignatureHex, verified, txRef, balanceBefore, counterparty, false);
    }

    private static synchronized boolean recordWalletTransactionInternal(String studentId, String txType, int amount,
                                                                         int balanceAfter, String description,
                                                                         long timestampSeconds, String rsaSignatureHex,
                                                                         boolean verified, String txRef,
                                                                         int balanceBefore, String counterparty,
                                                                         boolean isChipPlaceholder) {
        if (!verified || studentId == null || studentId.trim().isEmpty()) return false;
        if (amount <= 0 || balanceAfter < 0 || balanceAfter > 50_000_000) return false;
        String sid = studentId.trim();
        String type = (txType != null && !txType.trim().isEmpty()) ? txType.trim().toUpperCase() : "";
        if (!"CREDIT".equals(type) && !"DEBIT".equals(type)) return false;
        boolean isCredit = "CREDIT".equals(type);
        long ts = timestampSeconds > 0 ? timestampSeconds : (System.currentTimeMillis() / 1000L);
        String desc = isChipPlaceholder ? "" : ((description != null && !description.trim().isEmpty())
                ? description.trim()
                : (isCredit ? "Nạp tiền ví điện tử" : "Thanh toán ví điện tử"));
        String sig = rsaSignatureHex != null ? rsaSignatureHex : "";
        String ref = isChipPlaceholder ? "" : ((txRef != null && !txRef.trim().isEmpty())
                ? txRef.trim() : generateBankTxRef(sid, isCredit, ts, amount));
        String party = isChipPlaceholder ? "" : ((counterparty != null && !counterparty.trim().isEmpty())
                ? counterparty.trim()
                : (isCredit ? UNNAMED_CREDIT_COUNTERPARTY : "POS Dịch vụ Smart Campus"));

        int resolvedBalanceBefore = balanceBefore;
        if (resolvedBalanceBefore <= 0) {
            resolvedBalanceBefore = Math.max(0, isCredit ? (balanceAfter - amount) : (balanceAfter + amount));
        } else {
            int expectedAfter = isCredit ? (resolvedBalanceBefore + amount) : (resolvedBalanceBefore - amount);
            if (expectedAfter != balanceAfter) {
                resolvedBalanceBefore = Math.max(0, isCredit ? (balanceAfter - amount) : (balanceAfter + amount));
            }
        }

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            String canonicalId = null;
            try (PreparedStatement chk = conn.prepareStatement(
                    "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                chk.setString(1, sid);
                try (ResultSet rs = chk.executeQuery()) {
                    if (rs.next()) {
                        canonicalId = rs.getString("student_id");
                    }
                }
            }
            if (canonicalId == null) {
                conn.rollback();
                return false;
            }
            sid = canonicalId;

            long existingId = -1L;
            String findSql = "SELECT id FROM wallet_transactions WHERE student_id = ? AND tx_type = ? "
                    + "AND amount = ? AND timestamp_seconds = ? AND balance_after = ? ORDER BY id DESC LIMIT 1";
            try (PreparedStatement ps = conn.prepareStatement(findSql)) {
                ps.setString(1, sid);
                ps.setString(2, type);
                ps.setInt(3, amount);
                ps.setLong(4, ts);
                ps.setInt(5, balanceAfter);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        existingId = rs.getLong("id");
                    }
                }
            }

            if (existingId > 0) {
                String updTxSql = "UPDATE wallet_transactions SET "
                        + "description = CASE WHEN COALESCE(description, '') = '' THEN ? ELSE description END, "
                        + "tx_ref = CASE WHEN COALESCE(tx_ref, '') = '' AND ? != '' THEN ? ELSE tx_ref END, "
                        + "counterparty = CASE WHEN COALESCE(counterparty, '') = '' AND ? != '' THEN ? ELSE counterparty END, "
                        + "rsa_signature_hex = CASE WHEN COALESCE(rsa_signature_hex, '') = '' AND ? != '' THEN ? ELSE rsa_signature_hex END, "
                        + "verified_by_server = CASE WHEN ? != 0 THEN 1 ELSE verified_by_server END WHERE id = ?";
                try (PreparedStatement ps = conn.prepareStatement(updTxSql)) {
                    ps.setString(1, desc);
                    ps.setString(2, ref);
                    ps.setString(3, ref);
                    ps.setString(4, party);
                    ps.setString(5, party);
                    ps.setString(6, sig);
                    ps.setString(7, sig);
                    ps.setInt(8, verified ? 1 : 0);
                    ps.setLong(9, existingId);
                    ps.executeUpdate();
                }
            } else {
                String updateCardSql = "UPDATE cards SET wallet_balance = ?, updated_at = CURRENT_TIMESTAMP "
                        + "WHERE student_id = ? AND (COALESCE(wallet_balance, 0) = ? OR ? > "
                        + "(SELECT COALESCE(MAX(timestamp_seconds), 0) FROM wallet_transactions WHERE student_id = ?))";
                try (PreparedStatement ps = conn.prepareStatement(updateCardSql)) {
                    ps.setInt(1, balanceAfter);
                    ps.setString(2, sid);
                    ps.setInt(3, resolvedBalanceBefore);
                    ps.setLong(4, ts);
                    ps.setString(5, sid);
                    ps.executeUpdate();
                }

                String insertSql = "INSERT INTO wallet_transactions (student_id, tx_type, amount, "
                        + "balance_before, balance_after, tx_ref, counterparty, description, "
                        + "timestamp_seconds, rsa_signature_hex, verified_by_server) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                    ps.setString(1, sid);
                    ps.setString(2, type);
                    ps.setInt(3, amount);
                    ps.setInt(4, resolvedBalanceBefore);
                    ps.setInt(5, balanceAfter);
                    ps.setString(6, ref);
                    ps.setString(7, party);
                    ps.setString(8, desc);
                    ps.setLong(9, ts);
                    ps.setString(10, sig);
                    ps.setInt(11, verified ? 1 : 0);
                    ps.executeUpdate();
                }

                int itemCode = isCredit ? 0x0040 : 0x0041;
                insertAuditLogInternal(conn, sid, "WALLET_" + type, itemCode,
                        desc + " (" + formatVnd(amount) + ")", sig);
            }

            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error recording wallet transaction: " + e.getMessage());
            return false;
        }
    }

    /**
     * Queries E-Wallet transactions from `wallet_transactions` (optionally filtered by student_id).
     */
    /**
     * The student's wallet in a few bytes: the balance the bridge last confirmed from the card and the newest
     * transaction. The app asks for it every few seconds to see a payment made away from the phone, such as on the POS.
     */
    public static synchronized String getWalletStateJson(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT c.student_id, COALESCE(c.wallet_balance, 0) AS balance, "
                + "(SELECT COALESCE(MAX(t.id), 0) FROM wallet_transactions t WHERE t.student_id = c.student_id) AS last_tx_id "
                + "FROM cards c WHERE LOWER(c.student_id) = LOWER(?) LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return "{\"studentId\":\"" + esc(rs.getString("student_id")) + "\",\"balance\":" + rs.getInt("balance")
                        + ",\"accountBalance\":" + StudentAccount.balance(rs.getString("student_id"))
                        + ",\"lastTxId\":" + rs.getLong("last_tx_id") + "}";
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading wallet state: " + e.getMessage());
            return null;
        }
    }

    public static synchronized String getWalletTransactionsJsonByStudent(String studentIdFilter) {
        StringBuilder sb = new StringBuilder("[");
        boolean hasFilter = studentIdFilter != null && !studentIdFilter.trim().isEmpty();
        String sql = "SELECT id, student_id, tx_type, amount, balance_before, balance_after, "
                + "tx_ref, counterparty, description, timestamp_seconds, rsa_signature_hex, verified_by_server "
                + "FROM wallet_transactions "
                + (hasFilter ? "WHERE LOWER(student_id) = LOWER(?) " : "")
                + "ORDER BY timestamp_seconds DESC, id DESC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            if (hasFilter) {
                ps.setString(1, studentIdFilter.trim());
            }
            try (ResultSet rs = ps.executeQuery()) {
                boolean first = true;
                while (rs.next()) {
                    if (!first) sb.append(",");
                    first = false;
                    String rowType = rs.getString("tx_type");
                    boolean isCredit = "CREDIT".equalsIgnoreCase(rowType);
                    int rowAmount = rs.getInt("amount");
                    long rowTs = rs.getLong("timestamp_seconds");
                    String rowRef = rs.getString("tx_ref");
                    if (rowRef == null || rowRef.trim().isEmpty()) {
                        rowRef = generateBankTxRef(rs.getString("student_id"), isCredit, rowTs, rowAmount);
                    }
                    String rowParty = rs.getString("counterparty");
                    if (rowParty == null || rowParty.trim().isEmpty()) {
                        rowParty = isCredit ? UNNAMED_CREDIT_COUNTERPARTY : "POS Dịch vụ Smart Campus";
                    }
                    String rowDesc = rs.getString("description");
                    if (rowDesc == null || rowDesc.trim().isEmpty()) {
                        rowDesc = isCredit ? "Nạp tiền ví điện tử trên chip" : "Thanh toán dịch vụ khuôn viên";
                    }
                    sb.append("{")
                            .append("\"id\":").append(rs.getLong("id")).append(",")
                            .append("\"studentId\":\"").append(esc(rs.getString("student_id"))).append("\",")
                            .append("\"txType\":\"").append(esc(rowType)).append("\",")
                            .append("\"amount\":").append(rowAmount).append(",")
                            .append("\"balanceBefore\":").append(rs.getInt("balance_before")).append(",")
                            .append("\"balanceAfter\":").append(rs.getInt("balance_after")).append(",")
                            .append("\"txRef\":\"").append(esc(rowRef)).append("\",")
                            .append("\"counterparty\":\"").append(esc(rowParty)).append("\",")
                            .append("\"description\":\"").append(esc(rowDesc)).append("\",")
                            .append("\"timestampSeconds\":").append(rowTs).append(",")
                            .append("\"rsaSignatureHex\":\"").append(esc(rs.getString("rsa_signature_hex"))).append("\",")
                            .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0)
                            .append("}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying wallet_transactions: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    public static class BookRecord {
        public int bookCode;
        public String studentId;
        public String borrowerName;
        public String bookTitle;
        public String author;
        public boolean borrowed;
        public long timestampSeconds;
        public long dueTimestampSeconds;
        public String rsaSignatureHex;
        public boolean verifiedByServer;
    }

    public static synchronized BookRecord getBookByCode(int bookCode) {
        String sql = "SELECT b.book_code, b.student_id, COALESCE(c.full_name, '') AS borrower_name, "
                + "b.book_title, b.author, b.borrowed, b.timestamp_seconds, "
                + "COALESCE(b.due_timestamp_seconds, 0) AS due_timestamp_seconds, "
                + "COALESCE(b.rsa_signature_hex, '') AS rsa_signature_hex, "
                + "COALESCE(b.verified_by_server, 0) AS verified_by_server "
                + "FROM book_loans b LEFT JOIN cards c ON b.student_id = c.student_id "
                + "WHERE b.book_code = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, bookCode);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    BookRecord r = new BookRecord();
                    r.bookCode = rs.getInt("book_code");
                    r.studentId = rs.getString("student_id") != null ? rs.getString("student_id") : "";
                    r.borrowerName = rs.getString("borrower_name") != null ? rs.getString("borrower_name") : "";
                    r.bookTitle = rs.getString("book_title");
                    r.author = rs.getString("author");
                    r.borrowed = rs.getInt("borrowed") != 0;
                    r.timestampSeconds = rs.getLong("timestamp_seconds");
                    r.dueTimestampSeconds = rs.getLong("due_timestamp_seconds");
                    r.rsaSignatureHex = rs.getString("rsa_signature_hex");
                    r.verifiedByServer = rs.getInt("verified_by_server") != 0;
                    return r;
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading book " + bookCode + ": " + e.getMessage());
        }
        return null;
    }

    public static synchronized List<Integer> getBorrowedBookCodesForStudent(String studentId) {
        List<Integer> codes = new ArrayList<>();
        if (studentId == null || studentId.trim().isEmpty()) {
            return codes;
        }
        String sql = "SELECT book_code FROM book_loans WHERE student_id = ? AND borrowed = 1 "
                + "ORDER BY timestamp_seconds ASC, book_code ASC LIMIT 5";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    codes.add(rs.getInt("book_code"));
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading borrowed books for " + studentId + ": " + e.getMessage());
        }
        return codes;
    }

    public static synchronized boolean markPinChanged(String studentId) {
        return markPinChanged(studentId, "");
    }

    public static synchronized boolean markPinChanged(String studentId, String rsaSignatureHex) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String sid = studentId.trim();
        String sql = "UPDATE cards SET must_change_pin = 0, updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int updated;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, sid);
                updated = ps.executeUpdate();
            }
            if (updated > 0) {
                insertAuditLogInternal(conn, sid, "STUDENT_PIN_CHANGED", 0x0011,
                        "Sinh viên xác nhận đổi mã PIN trên thẻ chip",
                        rsaSignatureHex != null ? rsaSignatureHex : "");
            }
            conn.commit();
            return updated > 0;
        } catch (Exception e) {
            return false;
        }
    }

    // ===== Forgotten PIN: the student's email for the reset code =====

    private static void ensurePinResetColumnsExist(Connection conn) throws SQLException {
        boolean hasEmail = false;
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(cards)")) {
            while (rs.next()) {
                String col = rs.getString("name");
                if ("email".equalsIgnoreCase(col)) hasEmail = true;
            }
        }
        if (!hasEmail) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute("ALTER TABLE cards ADD COLUMN email TEXT DEFAULT ''");
            }
        }
    }

    /** Lower-case email of the student, or "" when none is on file. */
    public static synchronized String getCardEmail(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return "";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT COALESCE(email, '') FROM cards WHERE LOWER(student_id) = LOWER(?)")) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? openField("email", studentId, rs.getString(1)) : "";
            }
        } catch (Exception e) {
            return "";
        }
    }

    /** Stores the email (lower case; "" removes it). The caller checks the format. */
    public static synchronized boolean setCardEmail(String studentId, String email) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String clean = email == null ? "" : email.trim().toLowerCase(java.util.Locale.ROOT);
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "UPDATE cards SET email = ?, updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)")) {
            ps.setString(1, sealField("email", studentId, clean));
            ps.setString(2, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    /** Admin audit rows of this action for the student since an epoch second. */
    public static synchronized int countStudentAuditSince(String studentId, String actionType, long sinceSec) {
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT COUNT(*) FROM admin_audit_logs "
                     + "WHERE LOWER(target_student_id) = LOWER(?) AND action_type = ? AND timestamp_seconds >= ?")) {
            ps.setString(1, studentId == null ? "" : studentId.trim());
            ps.setString(2, actionType);
            ps.setLong(3, sinceSec);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        } catch (Exception e) {
            return Integer.MAX_VALUE;
        }
    }

    /**
     * Records a PIN the student reset with the card and an email code: a campus reset clears the PIN lock and the
     * forced change (the new PIN is the student's own). The email code already proved the owner, so the wallet is
     * not held afterwards.
     */
    public static synchronized boolean completePinReset(String studentId, boolean wallet) {
        if (studentId == null || studentId.trim().isEmpty()) return false;
        String sid = studentId.trim();
        String sql = wallet
                ? "UPDATE cards SET updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)"
                : "UPDATE cards SET must_change_pin = 0, card_locked = 0, "
                + "card_status = CASE WHEN COALESCE(card_status, 'ACTIVE') = 'PIN_LOCKED' THEN 'ACTIVE' ELSE card_status END, "
                + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            int updated;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, sid);
                updated = ps.executeUpdate();
            }
            if (updated > 0) {
                if (wallet) StudentAccount.forgetPin(conn, sid);
                insertAdminAuditLogInternal(conn, sid, "STUDENT", wallet ? "WALLET_PIN_RESET_BY_OTP" : "PIN_RESET_BY_OTP",
                        sid, (wallet ? "Sinh viên đặt lại PIN Ví" : "Sinh viên đặt lại PIN Thẻ SV")
                                + " bằng thẻ + mã OTP email");
            }
            conn.commit();
            return updated > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error storing PIN reset of " + sid + ": " + e.getMessage());
            return false;
        }
    }

    public static synchronized String getCardPinStatusJson(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT student_id, card_locked, COALESCE(card_status,'ACTIVE') AS card_status, "
                + "COALESCE(expires_at,0) AS expires_at, COALESCE(must_change_pin,0) AS must_change_pin "
                + "FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                boolean locked = rs.getInt("card_locked") != 0;
                long exp = rs.getLong("expires_at");
                String raw = rs.getString("card_status");
                String eff = (raw != null && !raw.trim().isEmpty())
                        ? raw.trim().toUpperCase(java.util.Locale.ROOT)
                        : (locked ? "PIN_LOCKED" : "ACTIVE");
                long now = System.currentTimeMillis() / 1000L;
                if ("ACTIVE".equals(eff) && exp > 0 && now > exp) eff = "EXPIRED";
                if ("ACTIVE".equals(eff) && locked) eff = "PIN_LOCKED";
                boolean mustChange = rs.getInt("must_change_pin") != 0;
                return "{\"studentId\":\"" + esc(rs.getString("student_id")) + "\","
                        + "\"mustChangePin\":" + mustChange + ","
                        + "\"cardStatus\":\"" + esc(eff) + "\"}";
            }
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Queries all library books and their borrowing status from `book_loans`.
     */
    public static synchronized String getAllBooksJson() {
        return getBooksJson(null);
    }

    /** All loans; when viewerStudentId is set, who borrowed the other books (and their signatures) is hidden. */
    public static synchronized String getBooksJson(String viewerStudentId) {
        StringBuilder sb = new StringBuilder("[");
        String sql = "SELECT b.book_code, b.student_id, COALESCE(c.full_name, '') AS borrower_name, "
                + "b.book_title, b.author, b.borrowed, b.timestamp_seconds, "
                + "COALESCE(b.due_timestamp_seconds, 0) AS due_timestamp_seconds, "
                + "COALESCE(b.rsa_signature_hex, '') AS rsa_signature_hex, "
                + "COALESCE(b.verified_by_server, 0) AS verified_by_server, "
                + "COALESCE(h.request_id, 0) AS held_request_id, COALESCE(h.student_id, '') AS held_by "
                + "FROM book_loans b LEFT JOIN cards c ON b.student_id = c.student_id "
                + "LEFT JOIN (" + HELD_COPIES_SQL + ") h ON h.book_code = b.book_code "
                + "ORDER BY b.book_code ASC";
        try (Connection conn = getConnection()) {
            expireLibraryRequests(conn, System.currentTimeMillis() / 1000L);
            try (PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            boolean first = true;
            while (rs.next()) {
                if (!first) sb.append(",");
                first = false;
                boolean hidden = viewerStudentId != null
                        && !viewerStudentId.equalsIgnoreCase(String.valueOf(rs.getString("student_id")).trim());
                sb.append("{")
                        .append("\"bookCode\":").append(rs.getInt("book_code")).append(",")
                        .append("\"studentId\":\"").append(hidden ? "" : esc(rs.getString("student_id"))).append("\",")
                        .append("\"borrowerName\":\"").append(hidden ? "" : esc(rs.getString("borrower_name"))).append("\",")
                        .append("\"bookTitle\":\"").append(esc(rs.getString("book_title"))).append("\",")
                        .append("\"author\":\"").append(esc(rs.getString("author"))).append("\",")
                        .append("\"borrowed\":").append(rs.getInt("borrowed") != 0).append(",")
                        .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds")).append(",")
                        .append("\"dueTimestampSeconds\":").append(rs.getLong("due_timestamp_seconds")).append(",")
                        .append("\"rsaSignatureHex\":\"").append(hidden ? "" : esc(rs.getString("rsa_signature_hex"))).append("\",")
                        .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0).append(",")
                        .append("\"heldRequestId\":").append(rs.getLong("held_request_id")).append(",")
                        .append("\"heldBy\":\"").append(viewerStudentId == null ? esc(rs.getString("held_by")) : "").append("\"")
                        .append("}");
            }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying book_loans: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    /**
     * Updates a library book loan transaction in `book_loans` and logs the audit trail atomically.
     */
    /** Timestamp of the last receipt stored for a book, or 0 when the book has none. */
    public static synchronized long getBookLoanTimestamp(int bookCode) {
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT timestamp_seconds FROM book_loans WHERE book_code = ?")) {
            ps.setInt(1, bookCode);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        } catch (SQLException e) {
            System.err.println("[DB] Cannot read the loan of book " + bookCode + ": " + e.getMessage());
            return Long.MAX_VALUE;
        }
    }

    public static synchronized boolean updateBookLoan(int bookCode, String studentId, String bookTitle,
                                                      String author, boolean borrowed,
                                                      long timestampSeconds, String rsaSignatureHex) {
        long ts = timestampSeconds > 0 ? timestampSeconds : (System.currentTimeMillis() / 1000L);
        long dueTs = borrowed ? (ts + 14L * 86400L) : 0L;
        boolean verified = rsaSignatureHex != null && rsaSignatureHex.trim().length() >= 64;
        return updateBookLoan(bookCode, studentId, bookTitle, author, borrowed, ts, dueTs, rsaSignatureHex, verified);
    }

    public static synchronized boolean updateBookLoan(int bookCode, String studentId, String bookTitle,
                                                      String author, boolean borrowed,
                                                      long timestampSeconds, long dueTimestampSeconds,
                                                      String rsaSignatureHex, boolean verifiedByServer) {
        long ts = timestampSeconds > 0 ? timestampSeconds : (System.currentTimeMillis() / 1000L);
        long dueTs = borrowed ? (dueTimestampSeconds > 0 ? dueTimestampSeconds : (ts + 14L * 86400L)) : 0L;
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            String resolvedStudentId = null;
            if (studentId != null && !studentId.trim().isEmpty()) {
                try (PreparedStatement chk = conn.prepareStatement(
                        "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                    chk.setString(1, studentId.trim());
                    try (ResultSet rs = chk.executeQuery()) {
                        if (rs.next()) {
                            resolvedStudentId = rs.getString("student_id");
                        }
                    }
                }
                if (resolvedStudentId == null) {
                    conn.rollback();
                    return false;
                }
            }

            String sql = "INSERT INTO book_loans (book_code, student_id, book_title, author, "
                    + "borrowed, timestamp_seconds, due_timestamp_seconds, rsa_signature_hex, verified_by_server) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT(book_code) DO UPDATE SET "
                    + "student_id = excluded.student_id, "
                    + "borrowed = excluded.borrowed, "
                    + "timestamp_seconds = excluded.timestamp_seconds, "
                    + "due_timestamp_seconds = excluded.due_timestamp_seconds, "
                    + "rsa_signature_hex = excluded.rsa_signature_hex, "
                    + "verified_by_server = excluded.verified_by_server";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setInt(1, bookCode);
                ps.setString(2, borrowed ? resolvedStudentId : null);
                ps.setString(3, (bookTitle != null && !bookTitle.isEmpty()) ? bookTitle : ("Sách mã 0x" + String.format("%04X", bookCode)));
                ps.setString(4, (author != null && !author.isEmpty()) ? author : "Thư viện Học viện");
                ps.setInt(5, borrowed ? 1 : 0);
                ps.setLong(6, ts);
                ps.setLong(7, dueTs);
                ps.setString(8, rsaSignatureHex != null ? rsaSignatureHex : "");
                ps.setInt(9, verifiedByServer ? 1 : 0);
                ps.executeUpdate();
            }

            if (resolvedStudentId != null) {
                insertAuditLogInternal(conn, resolvedStudentId, borrowed ? "BORROW_BOOK" : "RETURN_BOOK",
                        bookCode, (borrowed ? "Mượn sách: " : "Trả sách: ") + bookTitle, rsaSignatureHex);
            }

            conn.commit();
            return true;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating book loan: " + e.getMessage());
            return false;
        }
    }

    // =========================================================================
    // LIBRARY TITLES, COPIES AND BORROW REQUESTS
    // A title is every row of book_loans with the same book_title and author; each row is one copy
    // with its own 2-byte code, which is what the card signs and stores.
    // =========================================================================

    public static final int LIBRARY_MAX_BOOKS = 5;

    /** Copies held by a request that is still waiting at the counter. */
    private static final String HELD_COPIES_SQL = "SELECT i.book_code, i.request_id, r.student_id "
            + "FROM library_request_items i JOIN library_requests r ON r.id = i.request_id "
            + "WHERE r.status = 'PENDING' AND i.status = 'HELD'";

    /** Outcome of a request change: the HTTP status, an error code ("" when it worked) and a message. */
    public static class LibraryResult {
        public final int httpStatus;
        public final String errorCode;
        public final String message;
        public final long requestId;

        LibraryResult(int httpStatus, String errorCode, String message, long requestId) {
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
            this.message = message;
            this.requestId = requestId;
        }

        public boolean ok() {
            return errorCode.isEmpty();
        }

        static LibraryResult fail(int httpStatus, String errorCode, String message) {
            return new LibraryResult(httpStatus, errorCode, message, 0);
        }
    }

    public static class LibraryRequestItem {
        public int bookCode;
        public String bookTitle;
        public String author;
        public String status;
    }

    public static class LibraryRequest {
        public long id;
        public String studentId;
        public String status;
        public long expiresAt;
        /** BORROW or RETURN. */
        public String kind = "BORROW";
        public final List<LibraryRequestItem> items = new ArrayList<>();
    }

    /** Requests past their hold time give their copies back. */
    private static void expireLibraryRequests(Connection conn, long now) throws SQLException {
        try (PreparedStatement items = conn.prepareStatement("UPDATE library_request_items SET status = 'RELEASED' "
                + "WHERE status IN ('HELD', 'RETURNING') AND request_id IN (SELECT id FROM library_requests "
                + "WHERE status = 'PENDING' AND expires_at <= ?)");
             PreparedStatement reqs = conn.prepareStatement("UPDATE library_requests SET status = 'EXPIRED', "
                     + "decided_at = ? WHERE status = 'PENDING' AND expires_at <= ?")) {
            items.setLong(1, now);
            items.executeUpdate();
            reqs.setLong(1, now);
            reqs.setLong(2, now);
            reqs.executeUpdate();
        }
    }

    /** One entry per title: copies in total, copies free to request, and the viewer's loans and holds. */
    public static synchronized String getLibraryCatalogJson(String viewerStudentId, long now) {
        String viewer = viewerStudentId == null ? "" : viewerStudentId.trim();
        String sql = "SELECT MIN(b.book_code) AS title_code, b.book_title, b.author, COUNT(*) AS total, "
                + "SUM(CASE WHEN b.borrowed = 0 AND h.book_code IS NULL THEN 1 ELSE 0 END) AS available, "
                + "SUM(CASE WHEN b.borrowed <> 0 AND LOWER(b.student_id) = LOWER(?) THEN 1 ELSE 0 END) AS mine_borrowed, "
                + "SUM(CASE WHEN h.book_code IS NOT NULL AND LOWER(h.student_id) = LOWER(?) THEN 1 ELSE 0 END) AS mine_held "
                + "FROM book_loans b LEFT JOIN (" + HELD_COPIES_SQL + ") h ON h.book_code = b.book_code "
                + "GROUP BY b.book_title, b.author ORDER BY b.book_title COLLATE NOCASE ASC";
        StringBuilder sb = new StringBuilder("[");
        try (Connection conn = getConnection()) {
            expireLibraryRequests(conn, now);
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, viewer);
                ps.setString(2, viewer);
                try (ResultSet rs = ps.executeQuery()) {
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) sb.append(",");
                        first = false;
                        sb.append("{\"titleCode\":").append(rs.getInt("title_code"))
                                .append(",\"bookTitle\":\"").append(esc(rs.getString("book_title")))
                                .append("\",\"author\":\"").append(esc(rs.getString("author")))
                                .append("\",\"total\":").append(rs.getInt("total"))
                                .append(",\"available\":").append(rs.getInt("available"))
                                .append(",\"mineBorrowed\":").append(rs.getInt("mine_borrowed"))
                                .append(",\"mineHeld\":").append(rs.getInt("mine_held"))
                                .append("}");
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading the library catalog: " + e.getMessage());
            return null;
        }
        return sb.append("]").toString();
    }

    /** Codes of the copies the student has on loan, lowest first; what the card holds after its loans. */
    public static synchronized List<Integer> getBorrowedBookCodes(String studentId) {
        List<Integer> codes = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT book_code FROM book_loans "
                     + "WHERE borrowed <> 0 AND LOWER(student_id) = LOWER(?) ORDER BY book_code ASC")) {
            ps.setString(1, studentId == null ? "" : studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) codes.add(rs.getInt(1));
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading the loans of " + studentId + ": " + e.getMessage());
        }
        return codes;
    }

    /**
     * Holds one free copy of each chosen title for the student until expiresAt. bookCodes may name any copy
     * of a title. Refused while the student has a request waiting, past five books counting loans and the
     * new titles, for a title the student already has, and when a title has no free copy.
     */
    public static synchronized LibraryResult createLibraryRequest(String studentId, List<Integer> bookCodes,
                                                                  long now, long expiresAt) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                LibraryResult r = createLibraryRequest(conn, studentId, bookCodes, now, expiresAt);
                if (r.ok()) conn.commit(); else conn.rollback();
                return r;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error creating a library request: " + e.getMessage());
            return LibraryResult.fail(500, "DB_ERROR", "Không lưu được yêu cầu mượn.");
        }
    }

    private static LibraryResult createLibraryRequest(Connection conn, String studentId, List<Integer> bookCodes,
                                                      long now, long expiresAt) throws SQLException {
        expireLibraryRequests(conn, now);
        try (PreparedStatement ps = conn.prepareStatement("SELECT id FROM library_requests "
                + "WHERE LOWER(student_id) = LOWER(?) AND status = 'PENDING' AND kind = 'BORROW' LIMIT 1")) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return LibraryResult.fail(409, "REQUEST_PENDING",
                            "Bạn đang có yêu cầu #" + rs.getLong(1) + " chờ duyệt. Huỷ yêu cầu đó trước khi gửi yêu cầu mới.");
                }
            }
        }
        // Each title once, in the order chosen
        java.util.LinkedHashMap<String, String[]> titles = new java.util.LinkedHashMap<>();
        for (Integer code : bookCodes) {
            if (code == null) continue;
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT book_title, author FROM book_loans WHERE book_code = ?")) {
                ps.setInt(1, code);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return LibraryResult.fail(404, "BOOK_NOT_FOUND",
                                "Không tìm thấy sách mã 0x" + String.format("%04X", code) + ".");
                    }
                    String title = rs.getString(1);
                    String author = rs.getString(2);
                    titles.putIfAbsent(title + "|" + author, new String[]{title, author});
                }
            }
        }
        if (titles.isEmpty()) {
            return LibraryResult.fail(400, "EMPTY_REQUEST", "Hãy chọn ít nhất một cuốn sách.");
        }
        int borrowed = 0;
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT COUNT(*) FROM book_loans WHERE borrowed <> 0 AND LOWER(student_id) = LOWER(?)")) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) borrowed = rs.getInt(1);
            }
        }
        if (borrowed + titles.size() > LIBRARY_MAX_BOOKS) {
            return LibraryResult.fail(409, "LIMIT_REACHED", "Mỗi thẻ mượn tối đa " + LIBRARY_MAX_BOOKS
                    + " cuốn: bạn đang mượn " + borrowed + " cuốn, chỉ chọn thêm được "
                    + Math.max(0, LIBRARY_MAX_BOOKS - borrowed) + " cuốn.");
        }
        List<Integer> picked = new ArrayList<>();
        for (String[] t : titles.values()) {
            try (PreparedStatement ps = conn.prepareStatement("SELECT COUNT(*) FROM book_loans WHERE book_title = ? "
                    + "AND author = ? AND borrowed <> 0 AND LOWER(student_id) = LOWER(?)")) {
                ps.setString(1, t[0]);
                ps.setString(2, t[1]);
                ps.setString(3, studentId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next() && rs.getInt(1) > 0) {
                        return LibraryResult.fail(409, "ALREADY_BORROWED", "Bạn đang mượn cuốn \"" + t[0] + "\" rồi.");
                    }
                }
            }
            try (PreparedStatement ps = conn.prepareStatement("SELECT book_code FROM book_loans WHERE book_title = ? "
                    + "AND author = ? AND borrowed = 0 AND book_code NOT IN (SELECT book_code FROM ("
                    + HELD_COPIES_SQL + ")) ORDER BY book_code ASC LIMIT 1")) {
                ps.setString(1, t[0]);
                ps.setString(2, t[1]);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return LibraryResult.fail(409, "NOT_AVAILABLE", "Cuốn \"" + t[0] + "\" đã hết, không còn bản nào để giữ.");
                    }
                    picked.add(rs.getInt(1));
                }
            }
        }
        long requestId;
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO library_requests "
                + "(student_id, status, created_at, expires_at) VALUES (?, 'PENDING', ?, ?)", Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, studentId);
            ps.setLong(2, now);
            ps.setLong(3, expiresAt);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (!keys.next()) throw new SQLException("no request id");
                requestId = keys.getLong(1);
            }
        }
        int i = 0;
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO library_request_items "
                + "(request_id, book_code, book_title, author, status) VALUES (?, ?, ?, ?, 'HELD')")) {
            for (String[] t : titles.values()) {
                ps.setLong(1, requestId);
                ps.setInt(2, picked.get(i++));
                ps.setString(3, t[0]);
                ps.setString(4, t[1]);
                ps.executeUpdate();
            }
        }
        return new LibraryResult(200, "", "Đã gửi yêu cầu mượn " + titles.size() + " cuốn.", requestId);
    }

    /**
     * A request to give back copies the student has on loan; the counter takes them back once the student types
     * the card PIN there. One return request waits at a time; it does not stop a borrow request.
     */
    public static synchronized LibraryResult createLibraryReturnRequest(String studentId, List<Integer> bookCodes,
                                                                        long now, long expiresAt) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                LibraryResult r = createLibraryReturnRequest(conn, studentId, bookCodes, now, expiresAt);
                if (r.ok()) conn.commit(); else conn.rollback();
                return r;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error creating a library return request: " + e.getMessage());
            return LibraryResult.fail(500, "DB_ERROR", "Không lưu được yêu cầu trả sách.");
        }
    }

    private static LibraryResult createLibraryReturnRequest(Connection conn, String studentId, List<Integer> bookCodes,
                                                            long now, long expiresAt) throws SQLException {
        expireLibraryRequests(conn, now);
        try (PreparedStatement ps = conn.prepareStatement("SELECT id FROM library_requests "
                + "WHERE LOWER(student_id) = LOWER(?) AND status = 'PENDING' AND kind = 'RETURN' LIMIT 1")) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return LibraryResult.fail(409, "RETURN_PENDING",
                            "Bạn đang có yêu cầu trả #" + rs.getLong(1) + " chờ quầy nhận. Huỷ yêu cầu đó trước khi gửi yêu cầu mới.");
                }
            }
        }
        java.util.LinkedHashMap<Integer, String[]> books = new java.util.LinkedHashMap<>();
        for (Integer code : bookCodes) {
            if (code == null || books.containsKey(code)) continue;
            try (PreparedStatement ps = conn.prepareStatement("SELECT book_title, author FROM book_loans "
                    + "WHERE book_code = ? AND borrowed <> 0 AND LOWER(student_id) = LOWER(?)")) {
                ps.setInt(1, code);
                ps.setString(2, studentId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return LibraryResult.fail(409, "NOT_BORROWED",
                                "Bạn không đứng tên mượn cuốn sách mã 0x" + String.format("%04X", code) + ".");
                    }
                    books.put(code, new String[]{rs.getString(1), rs.getString(2)});
                }
            }
        }
        if (books.isEmpty()) {
            return LibraryResult.fail(400, "EMPTY_REQUEST", "Hãy chọn ít nhất một cuốn sách để trả.");
        }
        long requestId;
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO library_requests "
                + "(student_id, status, created_at, expires_at, kind) VALUES (?, 'PENDING', ?, ?, 'RETURN')",
                Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, studentId);
            ps.setLong(2, now);
            ps.setLong(3, expiresAt);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (!keys.next()) throw new SQLException("no request id");
                requestId = keys.getLong(1);
            }
        }
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO library_request_items "
                + "(request_id, book_code, book_title, author, status) VALUES (?, ?, ?, ?, 'RETURNING')")) {
            for (java.util.Map.Entry<Integer, String[]> b : books.entrySet()) {
                ps.setLong(1, requestId);
                ps.setInt(2, b.getKey());
                ps.setString(3, b.getValue()[0]);
                ps.setString(4, b.getValue()[1]);
                ps.executeUpdate();
            }
        }
        return new LibraryResult(200, "", "Đã gửi yêu cầu trả " + books.size() + " cuốn.", requestId);
    }

    /** Ends a waiting request as CANCELLED (by its student) or REJECTED (by staff) and lets its copies go. */
    public static synchronized LibraryResult closeLibraryRequest(long requestId, String ownerStudentId, String status,
                                                                 String decidedBy, String note, long now) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            expireLibraryRequests(conn, now);
            String sql = "UPDATE library_requests SET status = ?, decided_at = ?, decided_by = ?, note = ? "
                    + "WHERE id = ? AND status = 'PENDING'" + (ownerStudentId != null ? " AND LOWER(student_id) = LOWER(?)" : "");
            int changed;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, status);
                ps.setLong(2, now);
                ps.setString(3, decidedBy == null ? "" : decidedBy);
                ps.setString(4, note == null ? "" : note);
                ps.setLong(5, requestId);
                if (ownerStudentId != null) ps.setString(6, ownerStudentId);
                changed = ps.executeUpdate();
            }
            if (changed == 0) {
                conn.commit();
                return LibraryResult.fail(409, "REQUEST_NOT_PENDING", "Yêu cầu không còn chờ duyệt.");
            }
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE library_request_items SET status = 'RELEASED' WHERE request_id = ? AND status IN ('HELD', 'RETURNING')")) {
                ps.setLong(1, requestId);
                ps.executeUpdate();
            }
            conn.commit();
            return new LibraryResult(200, "", "", requestId);
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error closing library request " + requestId + ": " + e.getMessage());
            return LibraryResult.fail(500, "DB_ERROR", "Không cập nhật được yêu cầu mượn.");
        }
    }

    /** A request with its items, or null when there is none with this id. */
    public static synchronized LibraryRequest getLibraryRequest(long requestId, long now) {
        try (Connection conn = getConnection()) {
            expireLibraryRequests(conn, now);
            LibraryRequest req = null;
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT id, student_id, status, expires_at, kind FROM library_requests WHERE id = ?")) {
                ps.setLong(1, requestId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        req = new LibraryRequest();
                        req.id = rs.getLong(1);
                        req.studentId = rs.getString(2);
                        req.status = rs.getString(3);
                        req.expiresAt = rs.getLong(4);
                        req.kind = rs.getString(5);
                    }
                }
            }
            if (req == null) return null;
            try (PreparedStatement ps = conn.prepareStatement("SELECT book_code, book_title, author, status "
                    + "FROM library_request_items WHERE request_id = ? ORDER BY rowid ASC")) {
                ps.setLong(1, requestId);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        LibraryRequestItem item = new LibraryRequestItem();
                        item.bookCode = rs.getInt(1);
                        item.bookTitle = rs.getString(2);
                        item.author = rs.getString(3);
                        item.status = rs.getString(4);
                        req.items.add(item);
                    }
                }
            }
            return req;
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading library request " + requestId + ": " + e.getMessage());
            return null;
        }
    }

    /** Marks a waiting request APPROVED: the lent copies BORROWED and the rest RELEASED. */
    public static synchronized boolean completeLibraryRequest(long requestId, String decidedBy, List<Integer> lent,
                                                              String note, long now) {
        return completeLibraryRequest(requestId, decidedBy, lent, note, now, "BORROWED");
    }

    /** Marks a waiting request APPROVED: the copies done (lent or taken back) get doneStatus, the rest RELEASED. */
    public static synchronized boolean completeLibraryRequest(long requestId, String decidedBy, List<Integer> lent,
                                                              String note, long now, String doneStatus) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement("UPDATE library_requests SET status = 'APPROVED', "
                    + "decided_at = ?, decided_by = ?, note = ? WHERE id = ? AND status = 'PENDING'")) {
                ps.setLong(1, now);
                ps.setString(2, decidedBy == null ? "" : decidedBy);
                ps.setString(3, note == null ? "" : note);
                ps.setLong(4, requestId);
                if (ps.executeUpdate() == 0) {
                    conn.rollback();
                    return false;
                }
            }
            List<Integer> codes = new ArrayList<>();
            try (PreparedStatement all = conn.prepareStatement("SELECT book_code FROM library_request_items WHERE request_id = ?")) {
                all.setLong(1, requestId);
                try (ResultSet rs = all.executeQuery()) {
                    while (rs.next()) codes.add(rs.getInt(1));
                }
            }
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE library_request_items SET status = ? WHERE request_id = ? AND book_code = ?")) {
                for (int code : codes) {
                    ps.setString(1, lent.contains(code) ? doneStatus : "RELEASED");
                    ps.setLong(2, requestId);
                    ps.setInt(3, code);
                    ps.executeUpdate();
                }
            }
            conn.commit();
            return true;
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error approving library request " + requestId + ": " + e.getMessage());
            return false;
        }
    }

    /** The waiting request that holds this copy, 0 when none does, -1 when it cannot be read. */
    public static synchronized long libraryRequestHolding(int bookCode, long now) {
        try (Connection conn = getConnection()) {
            expireLibraryRequests(conn, now);
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT request_id FROM (" + HELD_COPIES_SQL + ") WHERE book_code = ? LIMIT 1")) {
                ps.setInt(1, bookCode);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? rs.getLong(1) : 0L;
                }
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading the hold on book " + bookCode + ": " + e.getMessage());
            return -1L;
        }
    }

    /**
     * The student's last ten requests, or for staff (studentId null) every waiting request and those decided
     * in the last day, waiting ones first. Newest first.
     */
    public static synchronized String getLibraryRequestsJson(String studentId, long now) {
        String where = studentId != null
                ? "WHERE LOWER(r.student_id) = LOWER(?) ORDER BY r.id DESC LIMIT 10"
                : "WHERE r.status = 'PENDING' OR r.decided_at >= ? "
                + "ORDER BY CASE WHEN r.status = 'PENDING' THEN 0 ELSE 1 END, r.id DESC LIMIT 30";
        String sql = "SELECT r.id, r.student_id, COALESCE(c.full_name, '') AS full_name, r.status, r.created_at, "
                + "r.expires_at, r.decided_at, r.decided_by, r.note, r.kind FROM library_requests r "
                + "LEFT JOIN cards c ON LOWER(c.student_id) = LOWER(r.student_id) " + where;
        StringBuilder sb = new StringBuilder("[");
        try (Connection conn = getConnection()) {
            expireLibraryRequests(conn, now);
            try (PreparedStatement ps = conn.prepareStatement(sql);
                 PreparedStatement items = conn.prepareStatement("SELECT book_code, book_title, author, status "
                         + "FROM library_request_items WHERE request_id = ? ORDER BY rowid ASC")) {
                if (studentId != null) ps.setString(1, studentId); else ps.setLong(1, now - 86400L);
                try (ResultSet rs = ps.executeQuery()) {
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) sb.append(",");
                        first = false;
                        long id = rs.getLong("id");
                        sb.append("{\"requestId\":").append(id)
                                .append(",\"studentId\":\"").append(esc(rs.getString("student_id")))
                                .append("\",\"fullName\":\"").append(esc(rs.getString("full_name")))
                                .append("\",\"kind\":\"").append(esc(rs.getString("kind")))
                                .append("\",\"status\":\"").append(esc(rs.getString("status")))
                                .append("\",\"createdAt\":").append(rs.getLong("created_at"))
                                .append(",\"expiresAt\":").append(rs.getLong("expires_at"))
                                .append(",\"decidedAt\":").append(rs.getLong("decided_at"))
                                .append(",\"decidedBy\":\"").append(studentId != null ? "" : esc(rs.getString("decided_by")))
                                .append("\",\"note\":\"").append(esc(rs.getString("note")))
                                .append("\",\"items\":[");
                        items.setLong(1, id);
                        try (ResultSet it = items.executeQuery()) {
                            boolean firstItem = true;
                            while (it.next()) {
                                if (!firstItem) sb.append(",");
                                firstItem = false;
                                sb.append("{\"bookCode\":").append(it.getInt(1))
                                        .append(",\"bookTitle\":\"").append(esc(it.getString(2)))
                                        .append("\",\"author\":\"").append(esc(it.getString(3)))
                                        .append("\",\"status\":\"").append(esc(it.getString(4))).append("\"}");
                            }
                        }
                        sb.append("]}");
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading library requests: " + e.getMessage());
            return null;
        }
        return sb.append("]").toString();
    }

    /**
     * Adds one free copy of the title of an existing copy. The new code keeps the copy's low 12 bits with the
     * first free high nibble, or else is the first free code. Returns the new code, or 0 when there is none.
     */
    public static synchronized int addLibraryCopy(int existingCode) {
        try (Connection conn = getConnection()) {
            String title;
            String author;
            try (PreparedStatement ps = conn.prepareStatement("SELECT book_title, author FROM book_loans WHERE book_code = ?")) {
                ps.setInt(1, existingCode);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) return 0;
                    title = rs.getString(1);
                    author = rs.getString(2);
                }
            }
            java.util.Set<Integer> used = new java.util.HashSet<>();
            try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT book_code FROM book_loans")) {
                while (rs.next()) used.add(rs.getInt(1));
            }
            int code = 0;
            for (int high = 0; high <= 0xF && code == 0; high++) {
                int candidate = (high << 12) | (existingCode & 0x0FFF);
                if (candidate != 0 && !used.contains(candidate)) code = candidate;
            }
            for (int candidate = 1; candidate <= 0xFFFF && code == 0; candidate++) {
                if (!used.contains(candidate)) code = candidate;
            }
            if (code == 0) return 0;
            try (PreparedStatement ps = conn.prepareStatement("INSERT INTO book_loans (book_code, student_id, book_title, "
                    + "author, borrowed, timestamp_seconds, due_timestamp_seconds, rsa_signature_hex, verified_by_server) "
                    + "VALUES (?, NULL, ?, ?, 0, 0, 0, '', 0)")) {
                ps.setInt(1, code);
                ps.setString(2, title);
                ps.setString(3, author);
                ps.executeUpdate();
            }
            return code;
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error adding a copy of book " + existingCode + ": " + e.getMessage());
            return 0;
        }
    }

    public static class AdminUser {
        public int id;
        public String username;
        public String fullName;
        public String role;
        public String lastLogin;
        /** True while the password is a temporary one from the admin, which must be replaced first. */
        public boolean mustChangePassword;

        public AdminUser(int id, String username, String fullName, String role, String lastLogin) {
            this.id = id;
            this.username = username;
            this.fullName = fullName;
            this.role = role;
            this.lastLogin = lastLogin != null ? lastLogin : "";
        }
    }

    private static final String PBKDF2_PREFIX = "pbkdf2$";
    private static final int PBKDF2_ITERATIONS = 120_000;

    /** PBKDF2-HMAC-SHA256 of the password, stored as "pbkdf2$iterations$hex" so a slow guess costs every attacker. */
    public static String hashPassword(String password, String salt) {
        try {
            javax.crypto.SecretKeyFactory f = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = f.generateSecret(new javax.crypto.spec.PBEKeySpec(password.toCharArray(),
                    salt.getBytes(StandardCharsets.UTF_8), PBKDF2_ITERATIONS, 256)).getEncoded();
            StringBuilder sb = new StringBuilder(PBKDF2_PREFIX).append(PBKDF2_ITERATIONS).append('$');
            for (byte b : hash) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("PBKDF2 error: " + e.getMessage(), e);
        }
    }

    /** True when the password matches a stored hash, PBKDF2 or a salted SHA-256 from earlier versions. */
    static boolean passwordMatches(String storedHash, String password, String salt) {
        if (storedHash == null || password == null || salt == null) return false;
        String computed;
        if (storedHash.startsWith(PBKDF2_PREFIX)) {
            String[] parts = storedHash.split("\\$", -1);
            int iterations;
            try {
                iterations = Integer.parseInt(parts[1]);
            } catch (Exception e) {
                return false;
            }
            if (parts.length != 3 || iterations != PBKDF2_ITERATIONS) return false;
            computed = hashPassword(password, salt);
        } else {
            computed = legacySha256Hash(password, salt);
        }
        return MessageDigest.isEqual(storedHash.toLowerCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8),
                computed.toLowerCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8));
    }

    /** Hash of earlier versions, kept only to check a password before it is moved to PBKDF2. */
    static String legacySha256Hash(String password, String salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt.getBytes(StandardCharsets.UTF_8));
            byte[] hash = md.digest(password.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 error: " + e.getMessage(), e);
        }
    }

    public static String generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        StringBuilder sb = new StringBuilder();
        for (byte b : salt) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Authenticates an administrator directly against the relational `admin_accounts` table.
     * Compares the salted SHA-256 hash of the input password with the stored hash.
     * Updates `last_login` timestamp and logs audit entry on success.
     */
    /** Password of the seeded admin account. A login with it must change it before anything else. */
    static final String DEFAULT_ADMIN_PASSWORD = "admin123";
    /** Password of the seeded developer account. */
    static final String DEFAULT_DEV_PASSWORD = "dev123";

    /** True when this is the password of this admin or finance account. Unlike a login it changes nothing in the DB. */
    public static synchronized boolean verifyAdminPassword(String username, String password) {
        if (username == null || password == null || password.isEmpty()) return false;
        String sql = "SELECT password_hash, salt FROM admin_accounts WHERE LOWER(username) = LOWER(?) AND disabled = 0 "
                + "AND role IN ('" + ADMIN_ROLE + "', '" + FINANCE_ROLE + "')";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && passwordMatches(rs.getString("password_hash"), password, rs.getString("salt"));
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error verifying admin password: " + e.getMessage());
            return false;
        }
    }

    public static synchronized AdminUser authenticateAdmin(String username, String password) {
        if (username == null || password == null) return null;
        String sql = "SELECT id, username, password_hash, salt, full_name, role, last_login, must_change_password "
                + "FROM admin_accounts WHERE LOWER(username) = LOWER(?) AND disabled = 0";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && STAFF_ROLES.contains(rs.getString("role"))) {
                    String storedHash = rs.getString("password_hash");
                    String salt = rs.getString("salt");
                    if (passwordMatches(storedHash, password, salt)) {
                        AdminUser user = new AdminUser(
                                rs.getInt("id"),
                                rs.getString("username"),
                                rs.getString("full_name"),
                                rs.getString("role"),
                                rs.getString("last_login")
                        );
                        user.mustChangePassword = rs.getInt("must_change_password") != 0;

                        // Update last_login timestamp in database
                        try (PreparedStatement updatePs = conn.prepareStatement("UPDATE admin_accounts SET last_login = CURRENT_TIMESTAMP WHERE id = ?")) {
                            updatePs.setInt(1, user.id);
                            updatePs.executeUpdate();
                        }
                        if (!storedHash.startsWith(PBKDF2_PREFIX)) {
                            // A hash of an earlier version moves to PBKDF2 now that the password is known
                            String newSalt = generateSalt();
                            try (PreparedStatement upgrade = conn.prepareStatement(
                                    "UPDATE admin_accounts SET password_hash = ?, salt = ? WHERE id = ?")) {
                                upgrade.setString(1, hashPassword(password, newSalt));
                                upgrade.setString(2, newSalt);
                                upgrade.setInt(3, user.id);
                                upgrade.executeUpdate();
                            }
                        }

                        // Audit log for admin login into admin_audit_logs (no FK constraint on cards)
                        try {
                            insertAdminAuditLogInternal(conn, user.username, user.role, "ADMIN_LOGIN", "",
                                    "Đăng nhập quản trị thành công: " + user.username + " (" + user.fullName + ")");
                        } catch (Exception ignored) {
                        }

                        return user;
                    }
                }
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Admin authentication error: " + e.getMessage());
        }
        return null;
    }

    /**
     * Returns JSON list of all registered administrator accounts (excluding hashes and salts).
     */
    public static synchronized String getAllAdminAccountsJson() {
        StringBuilder sb = new StringBuilder("[");
        String sql = "SELECT id, username, full_name, role, created_at, last_login, must_change_password, disabled "
                + "FROM admin_accounts ORDER BY id ASC";
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            boolean first = true;
            while (rs.next()) {
                if (!first) sb.append(",");
                sb.append("{")
                  .append("\"id\":").append(rs.getInt("id")).append(",")
                  .append("\"username\":\"").append(esc(rs.getString("username"))).append("\",")
                  .append("\"fullName\":\"").append(esc(rs.getString("full_name"))).append("\",")
                  .append("\"role\":\"").append(esc(rs.getString("role"))).append("\",")
                  .append("\"createdAt\":\"").append(esc(rs.getString("created_at"))).append("\",")
                  .append("\"lastLogin\":\"").append(esc(rs.getString("last_login"))).append("\",")
                  .append("\"mustChangePassword\":").append(rs.getInt("must_change_password") != 0).append(",")
                  .append("\"disabled\":").append(rs.getInt("disabled") != 0)
                  .append("}");
                first = false;
            }
        } catch (Exception ignored) {
        }
        sb.append("]");
        return sb.toString();
    }

    /** Outcome of an account action: the HTTP status and what to tell the admin. */
    static final class StaffResult {
        final int status;
        final boolean ok;
        final String message;

        StaffResult(int status, String message) {
            this.status = status;
            this.ok = status == 200;
            this.message = message;
        }
    }

    /** Adds an account that must replace this temporary password at its first login. */
    static synchronized StaffResult createStaffAccount(String username, String fullName, String role, String tempPassword) {
        String user = username.trim().toLowerCase(java.util.Locale.ROOT);
        String name = fullName.trim();
        if (!user.matches("[a-z0-9._-]{3,50}")) {
            return new StaffResult(400, "Tên đăng nhập gồm 3-50 ký tự: chữ không dấu, số, dấu chấm, gạch ngang hoặc gạch dưới.");
        }
        if (name.isEmpty() || name.length() > 100) return new StaffResult(400, "Hãy nhập họ tên, tối đa 100 ký tự.");
        if (!STAFF_ROLES.contains(role)) return new StaffResult(400, "Vai trò không hợp lệ.");
        try (Connection conn = getConnection()) {
            if (staffRoleOf(conn, user) != null) return new StaffResult(409, "Tên đăng nhập " + user + " đã có người dùng.");
            String salt = generateSalt();
            try (PreparedStatement ps = conn.prepareStatement("INSERT INTO admin_accounts "
                    + "(username, password_hash, salt, full_name, role, must_change_password) VALUES (?, ?, ?, ?, ?, 1)")) {
                ps.setString(1, user);
                ps.setString(2, hashPassword(tempPassword, salt));
                ps.setString(3, salt);
                ps.setString(4, name);
                ps.setString(5, role);
                ps.executeUpdate();
            }
            return new StaffResult(200, "Đã tạo tài khoản " + user + ".");
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error creating staff account: " + e.getMessage());
            return new StaffResult(500, "Máy chủ chưa lưu được tài khoản. Vui lòng thử lại.");
        }
    }

    /**
     * LOCK, UNLOCK, SET_ROLE (role) or RESET_PASSWORD (tempPassword) on one account. Refuses to leave the console
     * without an unlocked admin. The caller ends the sessions of the account.
     */
    static synchronized StaffResult updateStaffAccount(String username, String action, String role, String tempPassword) {
        String user = username.trim();
        if ("SET_ROLE".equals(action) && !STAFF_ROLES.contains(role)) return new StaffResult(400, "Vai trò không hợp lệ.");
        try (Connection conn = getConnection()) {
            String oldRole = staffRoleOf(conn, user);
            if (oldRole == null) return new StaffResult(404, "Không tìm thấy tài khoản " + user + ".");
            boolean losesAdmin = ADMIN_ROLE.equals(oldRole)
                    && ("LOCK".equals(action) || "SET_ROLE".equals(action) && !ADMIN_ROLE.equals(role));
            if (losesAdmin) {
                try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM admin_accounts "
                        + "WHERE role = '" + ADMIN_ROLE + "' AND disabled = 0 AND LOWER(username) != LOWER(?)")) {
                    ps.setString(1, user);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next()) return new StaffResult(409, "Đây là quản trị viên cuối cùng còn hoạt động, không thể khóa hoặc đổi vai trò.");
                    }
                }
            }
            String set;
            String message;
            String[] values = {};
            switch (action) {
                case "LOCK":
                    set = "disabled = 1";
                    message = "Đã khóa tài khoản " + user + ".";
                    break;
                case "UNLOCK":
                    set = "disabled = 0";
                    message = "Đã mở khóa tài khoản " + user + ".";
                    break;
                case "SET_ROLE":
                    set = "role = ?";
                    values = new String[]{role};
                    message = "Đã đổi vai trò tài khoản " + user + " từ " + oldRole + " sang " + role + ".";
                    break;
                case "RESET_PASSWORD":
                    String salt = generateSalt();
                    set = "password_hash = ?, salt = ?, must_change_password = 1";
                    values = new String[]{hashPassword(tempPassword, salt), salt};
                    message = "Đã đặt lại mật khẩu tài khoản " + user + ".";
                    break;
                default:
                    return new StaffResult(400, "Thao tác không hợp lệ.");
            }
            try (PreparedStatement ps = conn.prepareStatement("UPDATE admin_accounts SET " + set + " WHERE LOWER(username) = LOWER(?)")) {
                for (int i = 0; i < values.length; i++) ps.setString(i + 1, values[i]);
                ps.setString(values.length + 1, user);
                ps.executeUpdate();
            }
            if ("SET_ROLE".equals(action) && !LECTURER_ROLE.equals(role)) {
                try (PreparedStatement ps = conn.prepareStatement(
                        "UPDATE courses SET lecturer_username = '' WHERE LOWER(lecturer_username) = LOWER(?)")) {
                    ps.setString(1, user);
                    ps.executeUpdate();
                }
            }
            return new StaffResult(200, message);
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error updating staff account: " + e.getMessage());
            return new StaffResult(500, "Máy chủ chưa lưu được thay đổi. Vui lòng thử lại.");
        }
    }

    /** Gives the course to this lecturer account, whose name students then see; "" takes it from any lecturer. */
    static synchronized StaffResult assignCourseLecturer(String courseCode, String username) {
        String user = username.trim();
        try (Connection conn = getConnection()) {
            if (!user.isEmpty() && !LECTURER_ROLE.equals(staffRoleOf(conn, user))) {
                return new StaffResult(400, "Tài khoản " + user + " không phải giảng viên.");
            }
            String sql = user.isEmpty() ? "UPDATE courses SET lecturer_username = '' WHERE UPPER(course_code) = UPPER(?)"
                    : "UPDATE courses SET (lecturer_username, lecturer_name) = "
                            + "(SELECT username, full_name FROM admin_accounts WHERE LOWER(username) = LOWER(?)) WHERE UPPER(course_code) = UPPER(?)";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                int i = 1;
                if (!user.isEmpty()) ps.setString(i++, user);
                ps.setString(i, courseCode.trim());
                if (ps.executeUpdate() == 0) return new StaffResult(404, "Không tìm thấy học phần " + courseCode + ".");
            }
            return new StaffResult(200, user.isEmpty() ? "Đã bỏ phân công học phần " + courseCode + "."
                    : "Đã phân công học phần " + courseCode + " cho " + user + ".");
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error assigning course: " + e.getMessage());
            return new StaffResult(500, "Máy chủ chưa lưu được phân công. Vui lòng thử lại.");
        }
    }

    /** False also when the course is unknown or the DB cannot be read. */
    static synchronized boolean isCourseLecturer(String courseCode, String username) {
        if (courseCode == null || username == null || username.isEmpty()) return false;
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT 1 FROM courses WHERE UPPER(course_code) = UPPER(?) AND LOWER(lecturer_username) = LOWER(?)")) {
            ps.setString(1, courseCode.trim());
            ps.setString(2, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            System.err.println("[SQLite DB] Error reading course lecturer: " + e.getMessage());
            return false;
        }
    }

    /** Role of this account, "" when it has none, null when there is no such account. */
    private static String staffRoleOf(Connection conn, String username) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT role FROM admin_accounts WHERE LOWER(username) = LOWER(?)")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                String role = rs.getString("role");
                return role == null ? "" : role;
            }
        }
    }

    public static synchronized String changeAdminPassword(String username, String oldPassword, String newPassword) {
        String u = username != null ? username.trim() : "";
        if (u.isEmpty() || oldPassword == null || newPassword == null || newPassword.length() < 6) {
            return "{\"changed\":false,\"message\":\"Mật khẩu mới phải có ít nhất 6 ký tự.\"}";
        }
        if (DEFAULT_ADMIN_PASSWORD.equals(newPassword) || DEFAULT_DEV_PASSWORD.equals(newPassword) || newPassword.equals(oldPassword)) {
            return "{\"changed\":false,\"message\":\"Mật khẩu mới phải khác mật khẩu hiện tại và mật khẩu mặc định.\"}";
        }
        try (Connection conn = getConnection()) {
            String storedHash = "";
            String salt = "";
            String role = "";
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT password_hash, salt, role FROM admin_accounts WHERE username = ?")) {
                ps.setString(1, u);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return "{\"changed\":false,\"message\":\"Không tìm thấy tài khoản.\"}";
                    }
                    storedHash = rs.getString("password_hash");
                    salt = rs.getString("salt");
                    role = rs.getString("role");
                }
            }
            if (!passwordMatches(storedHash, oldPassword, salt)) {
                return "{\"changed\":false,\"message\":\"Mật khẩu hiện tại không chính xác.\"}";
            }

            conn.setAutoCommit(false);
            String newSalt = generateSalt();
            String newHash = hashPassword(newPassword, newSalt);
            try (PreparedStatement upd = conn.prepareStatement(
                    "UPDATE admin_accounts SET password_hash = ?, salt = ?, must_change_password = 0 WHERE username = ?")) {
                upd.setString(1, newHash);
                upd.setString(2, newSalt);
                upd.setString(3, u);
                upd.executeUpdate();
            }
            insertAdminAuditLogInternal(conn, u, role, "CHANGE_ADMIN_PASSWORD", "",
                    "Đổi mật khẩu tài khoản quản trị: " + u);
            conn.commit();
            return "{\"changed\":true,\"message\":\"Đổi mật khẩu thành công.\"}";
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error changing admin password: " + e.getMessage());
            return "{\"changed\":false,\"message\":\"Không đổi được mật khẩu. Vui lòng thử lại.\"}";
        }
    }

    public static synchronized void insertAdminAuditLog(String adminUsername, String adminRole,
                                                        String actionType, String targetStudentId,
                                                        String description) {
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            insertAdminAuditLogInternal(conn, adminUsername, adminRole, actionType, targetStudentId, description);
            conn.commit();
        } catch (Exception ignored) {
        }
    }

    private static void insertAdminAuditLogInternal(Connection conn, String adminUsername, String adminRole,
                                                    String actionType, String targetStudentId,
                                                    String description) throws SQLException {
        String sql = "INSERT INTO admin_audit_logs (admin_username, admin_role, action_type, target_student_id, "
                + "description, timestamp_seconds) VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, adminUsername != null && !adminUsername.isEmpty() ? adminUsername : "system");
            ps.setString(2, adminRole != null ? adminRole : "");
            ps.setString(3, actionType != null ? actionType : "ADMIN_ACTION");
            ps.setString(4, targetStudentId != null ? targetStudentId : "");
            ps.setString(5, description != null ? description : "");
            ps.setLong(6, System.currentTimeMillis() / 1000L);
            ps.executeUpdate();
        }
    }

    /** Rows older versions stored for card signing, syncing and mounting: kept in the DB, not shown to people. */
    private static final String VISIBLE_AUDIT_ROW = "action_type NOT IN ('RSA_AUTH_SUCCESS', 'ISSUE_OR_SYNC_CARD', "
            + "'APDU_ATTENDANCE', 'APDU_BORROW_BOOK', 'APDU_RETURN_BOOK', 'ACTIVATE_CARD', 'LOAD_SCR') ";

    static String formatVnd(int amount) {
        return String.format(java.util.Locale.US, "%,d", amount).replace(',', '.') + " đ";
    }

    public static synchronized String getAuditLogsJson(String studentIdFilter, int limit) {
        int safeLimit = Math.max(1, Math.min(200, limit > 0 ? limit : 50));
        boolean hasFilter = studentIdFilter != null && !studentIdFilter.trim().isEmpty();
        String sid = hasFilter ? studentIdFilter.trim() : "";
        String sql = "SELECT source, id, actor, actor_role, student_id, action_type, item_code, description, "
                + "rsa_signature_hex, timestamp_seconds FROM ("
                + "SELECT 'CARD' AS source, id, student_id AS actor, 'CARD' AS actor_role, student_id, action_type, "
                + "item_code, COALESCE(description,'') AS description, COALESCE(rsa_signature_hex,'') AS rsa_signature_hex, "
                + "timestamp_seconds FROM card_audit_logs WHERE " + VISIBLE_AUDIT_ROW
                + (hasFilter ? "AND LOWER(student_id) = LOWER(?) " : "")
                + "UNION ALL "
                + "SELECT 'ADMIN' AS source, id, admin_username AS actor, COALESCE(admin_role,'') AS actor_role, "
                + "COALESCE(target_student_id,'') AS student_id, action_type, 0 AS item_code, "
                + "COALESCE(description,'') AS description, '' AS rsa_signature_hex, "
                + "timestamp_seconds FROM admin_audit_logs WHERE " + VISIBLE_AUDIT_ROW
                + (hasFilter ? "AND LOWER(target_student_id) = LOWER(?) " : "")
                + ") ORDER BY timestamp_seconds DESC, id DESC LIMIT ?";
        StringBuilder sb = new StringBuilder("[");
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            int idx = 1;
            if (hasFilter) {
                ps.setString(idx++, sid);
                ps.setString(idx++, sid);
            }
            ps.setInt(idx, safeLimit);
            try (ResultSet rs = ps.executeQuery()) {
                boolean first = true;
                while (rs.next()) {
                    if (!first) sb.append(",");
                    first = false;
                    sb.append("{")
                            .append("\"source\":\"").append(esc(rs.getString("source"))).append("\",")
                            .append("\"id\":").append(rs.getLong("id")).append(",")
                            .append("\"actor\":\"").append(esc(rs.getString("actor"))).append("\",")
                            .append("\"actorRole\":\"").append(esc(rs.getString("actor_role"))).append("\",")
                            .append("\"studentId\":\"").append(esc(rs.getString("student_id"))).append("\",")
                            .append("\"actionType\":\"").append(esc(rs.getString("action_type"))).append("\",")
                            .append("\"itemCode\":").append(rs.getInt("item_code")).append(",")
                            .append("\"description\":\"").append(esc(rs.getString("description"))).append("\",")
                            .append("\"rsaSignatureHex\":\"").append(esc(rs.getString("rsa_signature_hex"))).append("\",")
                            .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds"))
                            .append("}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying audit logs: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    public static synchronized String getCardDetailJson(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String cardJson = getCardByIdJson(studentId.trim());
        if (cardJson == null) return null;

        String canonicalId = studentId.trim();
        StringBuilder walletSb = new StringBuilder("[");
        StringBuilder booksSb = new StringBuilder("[");
        StringBuilder attSb = new StringBuilder("[");

        try (Connection conn = getConnection()) {
            try (PreparedStatement idPs = conn.prepareStatement(
                    "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
                idPs.setString(1, studentId.trim());
                try (ResultSet irs = idPs.executeQuery()) {
                    if (irs.next()) canonicalId = irs.getString("student_id");
                }
            }
            try (PreparedStatement wPs = conn.prepareStatement(
                    "SELECT id, tx_type, amount, balance_before, balance_after, tx_ref, counterparty, "
                            + "description, timestamp_seconds, verified_by_server "
                            + "FROM wallet_transactions WHERE LOWER(student_id) = LOWER(?) "
                            + "ORDER BY timestamp_seconds DESC, id DESC LIMIT 20")) {
                wPs.setString(1, canonicalId);
                try (ResultSet rs = wPs.executeQuery()) {
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) walletSb.append(",");
                        first = false;
                        walletSb.append("{")
                                .append("\"id\":").append(rs.getLong("id")).append(",")
                                .append("\"txType\":\"").append(esc(rs.getString("tx_type"))).append("\",")
                                .append("\"amount\":").append(rs.getInt("amount")).append(",")
                                .append("\"balanceBefore\":").append(rs.getInt("balance_before")).append(",")
                                .append("\"balanceAfter\":").append(rs.getInt("balance_after")).append(",")
                                .append("\"txRef\":\"").append(esc(rs.getString("tx_ref"))).append("\",")
                                .append("\"counterparty\":\"").append(esc(rs.getString("counterparty"))).append("\",")
                                .append("\"description\":\"").append(esc(rs.getString("description"))).append("\",")
                                .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds")).append(",")
                                .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0)
                                .append("}");
                    }
                }
            }
            try (PreparedStatement bPs = conn.prepareStatement(
                    "SELECT book_code, book_title, author, borrowed, timestamp_seconds "
                            + "FROM book_loans WHERE LOWER(student_id) = LOWER(?) "
                            + "ORDER BY borrowed DESC, timestamp_seconds DESC")) {
                bPs.setString(1, canonicalId);
                try (ResultSet rs = bPs.executeQuery()) {
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) booksSb.append(",");
                        first = false;
                        booksSb.append("{")
                                .append("\"bookCode\":").append(rs.getInt("book_code")).append(",")
                                .append("\"bookTitle\":\"").append(esc(rs.getString("book_title"))).append("\",")
                                .append("\"author\":\"").append(esc(rs.getString("author"))).append("\",")
                                .append("\"borrowed\":").append(rs.getInt("borrowed") != 0).append(",")
                                .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds"))
                                .append("}");
                    }
                }
            }
            try (PreparedStatement aPs = conn.prepareStatement(
                    "SELECT course_code, course_name, timestamp_seconds, COALESCE(checkin_method, 'CARD_READER') AS checkin_method, "
                            + "verified_by_server FROM attendance_logs WHERE LOWER(student_id) = LOWER(?) "
                            + "ORDER BY timestamp_seconds DESC, id DESC LIMIT 20")) {
                aPs.setString(1, canonicalId);
                try (ResultSet rs = aPs.executeQuery()) {
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) attSb.append(",");
                        first = false;
                        attSb.append("{")
                                .append("\"courseCode\":\"").append(esc(rs.getString("course_code"))).append("\",")
                                .append("\"courseName\":\"").append(esc(rs.getString("course_name"))).append("\",")
                                .append("\"timestampSeconds\":").append(rs.getLong("timestamp_seconds")).append(",")
                                .append("\"checkinMethod\":\"").append(esc(rs.getString("checkin_method"))).append("\",")
                                .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0)
                                .append("}");
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying card detail: " + e.getMessage());
        }
        walletSb.append("]");
        booksSb.append("]");
        attSb.append("]");
        String auditJson = getAuditLogsJson(canonicalId, 20);

        return "{\"card\":" + cardJson
                + ",\"walletTransactions\":" + walletSb
                + ",\"bookLoans\":" + booksSb
                + ",\"attendanceLogs\":" + attSb
                + ",\"auditLogs\":" + auditJson + "}";
    }

    /**
     * Records an on-card APDU action (attendance, borrow, return) directly into SQLite.
     */
    public static synchronized void recordApduTransaction(String studentId, String actionType,
                                                          int itemCode, String description, String sigHex) {
        if (studentId == null || studentId.isEmpty()) return;
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            ensureCardExists(conn, studentId);
            insertAuditLogInternal(conn, studentId, actionType, itemCode, description, sigHex);
            conn.commit();
        } catch (Exception ignored) {
        }
    }

    /**
     * Returns a comprehensive JSON summary of all relational tables in `smartcard.db`.
     */
    public static synchronized String getDatabaseSummaryJson() {
        return getDatabaseSummaryJson(true);
    }

    public static synchronized String getDatabaseSummaryJson(boolean includeAdmins) {
        int totalCards = 0;
        int lockedCards = 0;
        int totalAttendance = 0;
        int borrowedBooks = 0;
        int totalAuditLogs = 0;
        int totalAdmins = 0;

        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement()) {
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*), SUM(CASE WHEN card_locked=1 THEN 1 ELSE 0 END) FROM cards")) {
                if (rs.next()) {
                    totalCards = rs.getInt(1);
                    lockedCards = rs.getInt(2);
                }
            }
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM attendance_logs")) {
                if (rs.next()) totalAttendance = rs.getInt(1);
            }
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM book_loans WHERE borrowed = 1")) {
                if (rs.next()) borrowedBooks = rs.getInt(1);
            }
            try (ResultSet rs = stmt.executeQuery(
                    "SELECT (SELECT COUNT(*) FROM card_audit_logs WHERE " + VISIBLE_AUDIT_ROW
                            + ") + (SELECT COUNT(*) FROM admin_audit_logs WHERE " + VISIBLE_AUDIT_ROW + ")")) {
                if (rs.next()) totalAuditLogs = rs.getInt(1);
            }
            try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM admin_accounts")) {
                if (rs.next()) totalAdmins = rs.getInt(1);
            }
        } catch (Exception ignored) {
        }

        return String.format(
                "{\"dbEngine\":\"SQLite 3 (JDBC)\",\"dbFile\":\"%s\",\"totalCards\":%d,\"lockedCards\":%d,"
                        + "\"totalAttendance\":%d,\"borrowedBooks\":%d,\"totalAuditLogs\":%d,\"totalAdmins\":%d,"
                        + "\"cards\":%s,\"attendance\":%s,\"books\":%s,\"admins\":%s}",
                esc(DB_FILE.getPath()), totalCards, lockedCards, totalAttendance, borrowedBooks, totalAuditLogs, totalAdmins,
                getAllCardsJson(), getAllAttendanceJson(), getAllBooksJson(),
                includeAdmins ? getAllAdminAccountsJson() : "[]"
        );
    }

    public static synchronized String resolveCanonicalStudentId(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT student_id FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("student_id");
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static void ensureCardExists(Connection conn, String studentId) throws SQLException {
        if (studentId == null || studentId.trim().isEmpty()) return;
        try (PreparedStatement chk = conn.prepareStatement(
                "SELECT 1 FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1")) {
            chk.setString(1, studentId.trim());
            try (ResultSet rs = chk.executeQuery()) {
                if (rs.next()) return;
            }
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        long expiresAt = nowSec + 4L * 365L * 86400L;
        String sql = "INSERT OR IGNORE INTO cards (student_id, full_name, dob, class_name, department, "
                + "card_serial, card_status, issued_at, expires_at) "
                + "VALUES (?, ?, ?, 'CT7C', 'An toàn Thông tin', ?, 'ACTIVE', ?, ?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            ps.setString(2, "Sinh viên " + studentId.trim());
            ps.setString(3, sealField("dob", studentId, "01/01/2003"));
            ps.setString(4, generateCardSerial(studentId.trim()));
            ps.setLong(5, nowSec);
            ps.setLong(6, expiresAt);
            ps.executeUpdate();
        }
    }

    private static void insertAuditLogInternal(Connection conn, String studentId, String actionType,
                                               int itemCode, String description, String sigHex) throws SQLException {
        String sql = "INSERT INTO card_audit_logs (student_id, action_type, item_code, description, "
                + "rsa_signature_hex, timestamp_seconds) VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId);
            ps.setString(2, actionType);
            ps.setInt(3, itemCode);
            ps.setString(4, description != null ? description : "");
            ps.setString(5, sigHex != null ? sigHex : "");
            ps.setLong(6, System.currentTimeMillis() / 1000L);
            ps.executeUpdate();
        }
    }

    // =========================================================================
    // REAL-WORLD ATTENDANCE SESSIONS, COURSES, ENROLLMENTS & RSA KEY LOOKUP
    // =========================================================================

    public static class AttendanceSession {
        public int id;
        public String courseCode;
        public String courseName;
        public String room;
        public String lecturerName;
        public long openedAt;
        public long expiresAt;
        public int rotationSeconds;
        public String sessionSecret;
        public String status;
    }

    public static class CardPublicKeyRecord {
        public String modulusHex;
        public String exponentHex;

        public CardPublicKeyRecord(String modulusHex, String exponentHex) {
            this.modulusHex = modulusHex != null ? modulusHex : "";
            this.exponentHex = exponentHex != null ? exponentHex : "";
        }
    }

    public static class SessionCheckInInfo {
        public long timestampSeconds;
        public String checkinMethod;

        public SessionCheckInInfo(long timestampSeconds, String checkinMethod) {
            this.timestampSeconds = timestampSeconds;
            this.checkinMethod = checkinMethod != null ? checkinMethod : "CARD_READER";
        }
    }

    public static class CheckInCommitResult {
        public boolean saved;
        public boolean duplicate;
        public int attendanceCount;
        public int trainingScore;
        public String errorMessage;

        public CheckInCommitResult(boolean saved, boolean duplicate, int attendanceCount,
                                   int trainingScore, String errorMessage) {
            this.saved = saved;
            this.duplicate = duplicate;
            this.attendanceCount = attendanceCount;
            this.trainingScore = trainingScore;
            this.errorMessage = errorMessage != null ? errorMessage : "";
        }
    }

    public static synchronized CardPublicKeyRecord getCardPublicKey(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT public_key_modulus_hex, public_key_exponent_hex FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new CardPublicKeyRecord(
                            rs.getString("public_key_modulus_hex"),
                            rs.getString("public_key_exponent_hex")
                    );
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading card public key: " + e.getMessage());
        }
        return null;
    }

    /** "studentId|fullName|dob|className|department" of this student, or empty. */
    static synchronized String findCardInfoByStudentId(String studentId) {
        String sql = "SELECT student_id, full_name, dob, class_name, department FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) + "|" + rs.getString(2) + "|"
                        + openField("dob", rs.getString(1), rs.getString(3)) + "|"
                        + rs.getString(4) + "|" + rs.getString(5) : "";
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading card info: " + e.getMessage());
            return "";
        }
    }

    /**
     * "studentId|fullName|dob|className|department" of the card registered with this campus key. Empty when no
     * student has it, or when several have it and the key cannot tell whose card it is.
     */
    public static synchronized String findCardInfoByPublicKey(String modulusHex) {
        if (modulusHex == null || modulusHex.isEmpty()) return "";
        BigInteger modulus = new BigInteger(modulusHex, 16);
        String info = "";
        String sql = "SELECT student_id, full_name, dob, class_name, department, public_key_modulus_hex FROM cards";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String stored = rs.getString(6) != null ? rs.getString(6).replaceAll("[^0-9A-Fa-f]", "") : "";
                if (stored.isEmpty() || !new BigInteger(stored, 16).equals(modulus)) continue;
                if (!info.isEmpty()) return "";
                info = rs.getString(1) + "|" + rs.getString(2) + "|"
                        + openField("dob", rs.getString(1), rs.getString(3)) + "|" + rs.getString(4)
                        + "|" + rs.getString(5);
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error finding card by public key: " + e.getMessage());
            return "";
        }
        return info;
    }

    public static synchronized boolean updateCardPublicKey(String studentId, String modulusHex, String exponentHex) {
        if (studentId == null || studentId.trim().isEmpty()
                || modulusHex == null || modulusHex.trim().isEmpty()
                || exponentHex == null || exponentHex.trim().isEmpty()) {
            return false;
        }
        String sql = "UPDATE cards SET public_key_modulus_hex = ?, public_key_exponent_hex = ?, "
                + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, modulusHex.trim());
            ps.setString(2, exponentHex.trim());
            ps.setString(3, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating card public key: " + e.getMessage());
            return false;
        }
    }

    public static synchronized CardPublicKeyRecord getWalletPublicKey(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT wallet_public_key_modulus_hex, wallet_public_key_exponent_hex FROM cards WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new CardPublicKeyRecord(
                            rs.getString("wallet_public_key_modulus_hex"),
                            rs.getString("wallet_public_key_exponent_hex")
                    );
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading wallet public key: " + e.getMessage());
        }
        return null;
    }

    public static synchronized int[] getCardAcademicFlags(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT training_score, attendance_count FROM cards WHERE LOWER(student_id) = LOWER(?) LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new int[]{
                            rs.getInt("training_score"),
                            rs.getInt("attendance_count")
                    };
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public static synchronized boolean updateWalletPublicKey(String studentId, String modulusHex, String exponentHex) {
        if (studentId == null || studentId.trim().isEmpty()
                || modulusHex == null || modulusHex.trim().isEmpty()
                || exponentHex == null || exponentHex.trim().isEmpty()) {
            return false;
        }
        String sql = "UPDATE cards SET wallet_public_key_modulus_hex = ?, wallet_public_key_exponent_hex = ?, "
                + "updated_at = CURRENT_TIMESTAMP WHERE LOWER(student_id) = LOWER(?)";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, modulusHex.trim());
            ps.setString(2, exponentHex.trim());
            ps.setString(3, studentId.trim());
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error updating wallet public key: " + e.getMessage());
            return false;
        }
    }

    public static String getAllCoursesJson() {
        return getCoursesJson(null, false);
    }

    /** Courses of one lecturer account, or all when it is null. withAccount adds the account name, for the admin only. */
    static synchronized String getCoursesJson(String lecturer, boolean withAccount) {
        StringBuilder sb = new StringBuilder("[");
        String sql = "SELECT c.course_code, c.course_name, c.lecturer_name, c.room, c.semester, c.schedule_text, c.lecturer_username, "
                + "COALESCE(c.total_sessions, 15) AS total_sessions, "
                + "(SELECT COUNT(*) FROM enrollments e WHERE e.course_code = c.course_code) AS enrolled_count "
                + "FROM courses c WHERE ? IS NULL OR LOWER(c.lecturer_username) = LOWER(?) ORDER BY c.course_code ASC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, lecturer);
            ps.setString(2, lecturer);
            ResultSet rs = ps.executeQuery();
            boolean first = true;
            while (rs.next()) {
                if (!first) sb.append(",");
                first = false;
                sb.append("{")
                        .append("\"courseCode\":\"").append(esc(rs.getString("course_code"))).append("\",")
                        .append("\"courseName\":\"").append(esc(rs.getString("course_name"))).append("\",")
                        .append("\"lecturerName\":\"").append(esc(rs.getString("lecturer_name"))).append("\",")
                        .append("\"room\":\"").append(esc(rs.getString("room"))).append("\",")
                        .append("\"semester\":\"").append(esc(rs.getString("semester"))).append("\",")
                        .append("\"scheduleText\":\"").append(esc(rs.getString("schedule_text"))).append("\",")
                        .append("\"totalSessions\":").append(rs.getInt("total_sessions")).append(",")
                        .append("\"enrolledCount\":").append(rs.getInt("enrolled_count"));
                if (withAccount) sb.append(",\"lecturerUsername\":\"").append(esc(rs.getString("lecturer_username"))).append("\"");
                sb.append("}");
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying courses: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    public static synchronized String getEnrolledCoursesJson(String studentId) {
        StringBuilder sb = new StringBuilder("[");
        if (studentId == null || studentId.trim().isEmpty()) {
            sb.append("]");
            return sb.toString();
        }
        String sql = "SELECT c.course_code, c.course_name, c.lecturer_name, c.room, c.semester, c.schedule_text, "
                + "COALESCE(c.total_sessions, 15) AS total_sessions, "
                + "(SELECT COUNT(*) FROM attendance_logs a "
                + " WHERE a.student_id = e.student_id AND a.course_code = c.course_code) AS attended_sessions, "
                + "(SELECT COALESCE(MAX(a.timestamp_seconds), 0) FROM attendance_logs a "
                + " WHERE a.student_id = e.student_id AND a.course_code = c.course_code) AS last_attended_at "
                + "FROM enrollments e "
                + "JOIN courses c ON c.course_code = e.course_code "
                + "WHERE LOWER(e.student_id) = LOWER(?) "
                + "ORDER BY c.course_code ASC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                boolean first = true;
                while (rs.next()) {
                    if (!first) sb.append(",");
                    first = false;
                    sb.append("{")
                            .append("\"courseCode\":\"").append(esc(rs.getString("course_code"))).append("\",")
                            .append("\"courseName\":\"").append(esc(rs.getString("course_name"))).append("\",")
                            .append("\"lecturerName\":\"").append(esc(rs.getString("lecturer_name"))).append("\",")
                            .append("\"room\":\"").append(esc(rs.getString("room"))).append("\",")
                            .append("\"semester\":\"").append(esc(rs.getString("semester"))).append("\",")
                            .append("\"scheduleText\":\"").append(esc(rs.getString("schedule_text"))).append("\",")
                            .append("\"totalSessions\":").append(rs.getInt("total_sessions")).append(",")
                            .append("\"attendedSessions\":").append(rs.getInt("attended_sessions")).append(",")
                            .append("\"lastAttendedAt\":").append(rs.getLong("last_attended_at"))
                            .append("}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying enrolled courses: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    public static synchronized boolean isStudentEnrolled(String studentId, String courseCode) {
        if (studentId == null || studentId.trim().isEmpty()
                || courseCode == null || courseCode.trim().isEmpty()) {
            return false;
        }
        String sql = "SELECT 1 FROM enrollments WHERE LOWER(student_id) = LOWER(?) AND LOWER(course_code) = LOWER(?) LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            ps.setString(2, courseCode.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error checking enrollment: " + e.getMessage());
            return false;
        }
    }

    public static synchronized void closeExpiredSessions(long nowSec) {
        String sql = "UPDATE attendance_sessions SET status = 'CLOSED' WHERE status = 'OPEN' AND expires_at <= ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, nowSec);
            ps.executeUpdate();
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error closing expired sessions: " + e.getMessage());
        }
    }

    public static synchronized AttendanceSession openAttendanceSession(String courseCode, int durationMinutes, int rotationSeconds) {
        if (courseCode == null || courseCode.trim().isEmpty()) return null;
        String code = courseCode.trim();
        int safeDuration = Math.max(1, Math.min(180, durationMinutes));
        int safeRotation = Math.max(10, Math.min(60, rotationSeconds));
        long nowSec = System.currentTimeMillis() / 1000L;
        long expiresAt = nowSec + safeDuration * 60L;

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);

            String courseName = "";
            String room = "";
            String lecturerName = "";
            String findCourseSql = "SELECT course_name, room, lecturer_name FROM courses WHERE course_code = ?";
            try (PreparedStatement ps = conn.prepareStatement(findCourseSql)) {
                ps.setString(1, code);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        conn.rollback();
                        return null;
                    }
                    courseName = rs.getString("course_name");
                    room = rs.getString("room");
                    lecturerName = rs.getString("lecturer_name");
                }
            }

            try (PreparedStatement closeOld = conn.prepareStatement(
                    "UPDATE attendance_sessions SET status = 'CLOSED' WHERE course_code = ? AND status = 'OPEN'")) {
                closeOld.setString(1, code);
                closeOld.executeUpdate();
            }

            byte[] secretBytes = new byte[32];
            new SecureRandom().nextBytes(secretBytes);
            StringBuilder secretHex = new StringBuilder(64);
            for (byte b : secretBytes) {
                secretHex.append(String.format("%02x", b));
            }

            String insertSql = "INSERT INTO attendance_sessions "
                    + "(course_code, course_name, room, lecturer_name, opened_at, expires_at, rotation_seconds, session_secret, status) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN')";
            int newId = 0;
            try (PreparedStatement ins = conn.prepareStatement(insertSql, Statement.RETURN_GENERATED_KEYS)) {
                ins.setString(1, code);
                ins.setString(2, courseName);
                ins.setString(3, room);
                ins.setString(4, lecturerName);
                ins.setLong(5, nowSec);
                ins.setLong(6, expiresAt);
                ins.setInt(7, safeRotation);
                ins.setString(8, sealField("session_secret", code, secretHex.toString()));
                ins.executeUpdate();
                try (ResultSet gk = ins.getGeneratedKeys()) {
                    if (gk.next()) newId = gk.getInt(1);
                }
            }
            if (newId <= 0) {
                try (Statement st = conn.createStatement();
                     ResultSet rs = st.executeQuery("SELECT last_insert_rowid()")) {
                    if (rs.next()) newId = rs.getInt(1);
                }
            }

            conn.commit();

            AttendanceSession session = new AttendanceSession();
            session.id = newId;
            session.courseCode = code;
            session.courseName = courseName;
            session.room = room;
            session.lecturerName = lecturerName;
            session.openedAt = nowSec;
            session.expiresAt = expiresAt;
            session.rotationSeconds = safeRotation;
            session.sessionSecret = secretHex.toString();
            session.status = "OPEN";
            return session;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error opening attendance session: " + e.getMessage());
            return null;
        }
    }

    public static synchronized boolean closeAttendanceSession(int sessionId) {
        if (sessionId <= 0) return false;
        String sql = "UPDATE attendance_sessions SET status = 'CLOSED' WHERE id = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, sessionId);
            return ps.executeUpdate() > 0;
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error closing attendance session: " + e.getMessage());
            return false;
        }
    }

    private static AttendanceSession mapSessionRow(ResultSet rs) throws SQLException {
        AttendanceSession s = new AttendanceSession();
        s.id = rs.getInt("id");
        s.courseCode = rs.getString("course_code");
        s.courseName = rs.getString("course_name");
        s.room = rs.getString("room");
        s.lecturerName = rs.getString("lecturer_name");
        s.openedAt = rs.getLong("opened_at");
        s.expiresAt = rs.getLong("expires_at");
        s.rotationSeconds = rs.getInt("rotation_seconds");
        s.sessionSecret = openField("session_secret", s.courseCode, rs.getString("session_secret"));
        // A secret that does not open must not fall back to a known key: a random one refuses every code
        if (s.sessionSecret.isEmpty()) s.sessionSecret = java.util.UUID.randomUUID().toString().replace("-", "");
        s.status = rs.getString("status");
        return s;
    }

    public static synchronized AttendanceSession getAttendanceSessionById(int sessionId) {
        if (sessionId <= 0) return null;
        long nowSec = System.currentTimeMillis() / 1000L;
        closeExpiredSessions(nowSec);
        String sql = "SELECT id, course_code, course_name, room, lecturer_name, opened_at, expires_at, "
                + "rotation_seconds, session_secret, status FROM attendance_sessions WHERE id = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return mapSessionRow(rs);
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error reading attendance session: " + e.getMessage());
        }
        return null;
    }

    /** The 20 latest sessions, of one lecturer account's courses or of every course when it is null. */
    public static synchronized List<AttendanceSession> getAllAttendanceSessions(String lecturer) {
        long nowSec = System.currentTimeMillis() / 1000L;
        closeExpiredSessions(nowSec);
        List<AttendanceSession> list = new ArrayList<>();
        String sql = "SELECT id, course_code, course_name, room, lecturer_name, opened_at, expires_at, "
                + "rotation_seconds, session_secret, status FROM attendance_sessions WHERE ? IS NULL OR course_code IN "
                + "(SELECT course_code FROM courses WHERE LOWER(lecturer_username) = LOWER(?)) ORDER BY id DESC LIMIT 20";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, lecturer);
            ps.setString(2, lecturer);
            ResultSet rs = ps.executeQuery();
            while (rs.next()) {
                list.add(mapSessionRow(rs));
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error listing attendance sessions: " + e.getMessage());
        }
        return list;
    }

    public static synchronized List<AttendanceSession> getActiveSessionsForStudent(String studentId) {
        long nowSec = System.currentTimeMillis() / 1000L;
        closeExpiredSessions(nowSec);
        List<AttendanceSession> list = new ArrayList<>();
        if (studentId == null || studentId.trim().isEmpty()) return list;
        String sql = "SELECT s.id, s.course_code, s.course_name, s.room, s.lecturer_name, "
                + "s.opened_at, s.expires_at, s.rotation_seconds, s.session_secret, s.status "
                + "FROM attendance_sessions s "
                + "JOIN enrollments e ON e.course_code = s.course_code "
                + "WHERE e.student_id = ? AND s.status = 'OPEN' AND s.expires_at > ? "
                + "ORDER BY s.id DESC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, studentId.trim());
            ps.setLong(2, nowSec);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    list.add(mapSessionRow(rs));
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying active sessions for student: " + e.getMessage());
        }
        return list;
    }

    public static synchronized boolean hasStudentCheckedIn(int sessionId, String studentId) {
        return getStudentSessionCheckInInfo(sessionId, studentId) != null;
    }

    public static synchronized SessionCheckInInfo getStudentSessionCheckInInfo(int sessionId, String studentId) {
        if (sessionId <= 0 || studentId == null || studentId.trim().isEmpty()) return null;
        String sql = "SELECT timestamp_seconds, COALESCE(checkin_method, 'CARD_READER') AS checkin_method "
                + "FROM attendance_logs WHERE session_id = ? AND student_id = ? LIMIT 1";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, sessionId);
            ps.setString(2, studentId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new SessionCheckInInfo(rs.getLong("timestamp_seconds"), rs.getString("checkin_method"));
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error checking session check-in: " + e.getMessage());
        }
        return null;
    }

    public static synchronized int countCheckedInForSession(int sessionId) {
        if (sessionId <= 0) return 0;
        String sql = "SELECT COUNT(*) FROM attendance_logs WHERE session_id = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return rs.getInt(1);
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error counting checked-in students: " + e.getMessage());
        }
        return 0;
    }

    public static synchronized int countEnrolledForCourse(String courseCode) {
        if (courseCode == null || courseCode.trim().isEmpty()) return 0;
        String sql = "SELECT COUNT(*) FROM enrollments WHERE course_code = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, courseCode.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return rs.getInt(1);
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error counting enrolled students: " + e.getMessage());
        }
        return 0;
    }

    public static synchronized String getSessionRosterJson(int sessionId) {
        AttendanceSession session = getAttendanceSessionById(sessionId);
        if (session == null) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        String sql = "SELECT e.student_id, c.full_name, c.class_name, c.department, "
                + "a.timestamp_seconds, COALESCE(a.checkin_method, '') AS checkin_method, "
                + "COALESCE(a.verified_by_server, 0) AS verified_by_server "
                + "FROM enrollments e "
                + "JOIN cards c ON c.student_id = e.student_id "
                + "LEFT JOIN attendance_logs a ON a.student_id = e.student_id AND a.session_id = ? "
                + "WHERE e.course_code = ? "
                + "ORDER BY (CASE WHEN a.id IS NOT NULL THEN 0 ELSE 1 END) ASC, e.student_id ASC";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, sessionId);
            ps.setString(2, session.courseCode);
            try (ResultSet rs = ps.executeQuery()) {
                boolean first = true;
                while (rs.next()) {
                    if (!first) sb.append(",");
                    first = false;
                    long ts = rs.getLong("timestamp_seconds");
                    boolean checkedIn = !rs.wasNull() && ts > 0;
                    sb.append("{")
                            .append("\"studentId\":\"").append(esc(rs.getString("student_id"))).append("\",")
                            .append("\"fullName\":\"").append(esc(rs.getString("full_name"))).append("\",")
                            .append("\"className\":\"").append(esc(rs.getString("class_name"))).append("\",")
                            .append("\"department\":\"").append(esc(rs.getString("department"))).append("\",")
                            .append("\"checkedIn\":").append(checkedIn).append(",")
                            .append("\"timestampSeconds\":").append(checkedIn ? ts : 0L).append(",")
                            .append("\"checkinMethod\":\"").append(esc(rs.getString("checkin_method"))).append("\",")
                            .append("\"verifiedByServer\":").append(rs.getInt("verified_by_server") != 0)
                            .append("}");
                }
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error querying session roster: " + e.getMessage());
        }
        sb.append("]");
        return sb.toString();
    }

    public static synchronized CheckInCommitResult insertVerifiedSessionAttendance(
            int sessionId, String studentId, String courseCode, String courseName,
            long timestampSeconds, String rsaSignatureHex, String checkinMethod) {
        if (sessionId <= 0 || studentId == null || studentId.trim().isEmpty()) {
            return new CheckInCommitResult(false, false, 0, 0, "Thông tin điểm danh không hợp lệ.");
        }
        String sid = studentId.trim();
        String methodNorm = (checkinMethod != null && !checkinMethod.trim().isEmpty())
                ? checkinMethod.trim().toUpperCase(java.util.Locale.ROOT)
                : "QR_SCAN";
        long ts = timestampSeconds > 0 ? timestampSeconds : (System.currentTimeMillis() / 1000L);
        String sigHex = rsaSignatureHex != null ? rsaSignatureHex : "";
        String fullCourseDisplay = (courseName != null && !courseName.trim().isEmpty())
                ? (courseName.startsWith(courseCode) ? courseName : (courseCode + " - " + courseName))
                : courseCode;

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                String insertSql = "INSERT INTO attendance_logs "
                        + "(student_id, course_code, course_name, timestamp_seconds, rsa_signature_hex, "
                        + "verified_by_server, session_id, checkin_method) "
                        + "VALUES (?, ?, ?, ?, ?, 1, ?, ?)";
                try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                    ps.setString(1, sid);
                    ps.setString(2, courseCode);
                    ps.setString(3, fullCourseDisplay);
                    ps.setLong(4, ts);
                    ps.setString(5, sigHex);
                    ps.setInt(6, sessionId);
                    ps.setString(7, methodNorm);
                    ps.executeUpdate();
                }

                String updateCardSql = "UPDATE cards SET attendance_count = attendance_count + 1, "
                        + "training_score = MIN(100, training_score + 1), updated_at = CURRENT_TIMESTAMP "
                        + "WHERE student_id = ?";
                try (PreparedStatement ps = conn.prepareStatement(updateCardSql)) {
                    ps.setString(1, sid);
                    ps.executeUpdate();
                }

                int attCount = 0;
                int score = 85;
                try (PreparedStatement ps = conn.prepareStatement(
                        "SELECT attendance_count, training_score FROM cards WHERE student_id = ?")) {
                    ps.setString(1, sid);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (rs.next()) {
                            attCount = rs.getInt("attendance_count");
                            score = rs.getInt("training_score");
                        }
                    }
                }

                insertAuditLogInternal(conn, sid, "ATTENDANCE_" + methodNorm, sessionId,
                        "Điểm danh môn " + courseCode, sigHex);

                conn.commit();
                return new CheckInCommitResult(true, false, attCount, score, "");
            } catch (SQLException sqle) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                String msg = sqle.getMessage() != null ? sqle.getMessage().toUpperCase(java.util.Locale.ROOT) : "";
                if (msg.contains("UNIQUE") || msg.contains("CONSTRAINT")) {
                    return new CheckInCommitResult(false, true, 0, 0, "Bạn đã điểm danh buổi học này rồi.");
                }
                System.err.println("[SQLite DB] SQL error inserting session attendance: " + sqle.getMessage());
                return new CheckInCommitResult(false, false, 0, 0, "Không lưu được điểm danh. Vui lòng thử lại.");
            }
        } catch (Exception e) {
            System.err.println("[SQLite DB] Error inserting verified session attendance: " + e.getMessage());
            return new CheckInCommitResult(false, false, 0, 0, "Lỗi kết nối cơ sở dữ liệu.");
        }
    }

    private static String escJsonFull(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(java.util.Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static void appendCellJson(StringBuilder sb, ResultSet rs, int colIdx) throws SQLException {
        Object val = rs.getObject(colIdx);
        if (val == null) {
            sb.append("null");
        } else if (val instanceof byte[]) {
            byte[] bytes = (byte[]) val;
            int previewLen = Math.min(bytes.length, 32);
            StringBuilder hex = new StringBuilder(previewLen * 2);
            for (int i = 0; i < previewLen; i++) {
                hex.append(String.format(java.util.Locale.US, "%02X", bytes[i] & 0xFF));
            }
            String text = "[BLOB " + bytes.length + " bytes] " + hex + (bytes.length > previewLen ? "..." : "");
            sb.append("\"").append(escJsonFull(text)).append("\"");
        } else if (val instanceof Number) {
            if (val instanceof Double && !Double.isFinite((Double) val)) {
                sb.append("\"").append(escJsonFull(String.valueOf(val))).append("\"");
            } else if (val instanceof Float && !Float.isFinite((Float) val)) {
                sb.append("\"").append(escJsonFull(String.valueOf(val))).append("\"");
            } else {
                sb.append(val.toString());
            }
        } else if (val instanceof Boolean) {
            sb.append((Boolean) val ? "true" : "false");
        } else {
            sb.append("\"").append(escJsonFull(String.valueOf(val))).append("\"");
        }
    }

    private static List<String> listUserTableNames(Connection conn) throws SQLException {
        List<String> names = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(
                     "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")) {
            while (rs.next()) {
                names.add(rs.getString(1));
            }
        }
        return names;
    }

    private static String stripLeadingSqlComments(String sql) {
        int i = 0;
        int n = sql.length();
        while (i < n) {
            char c = sql.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
            } else if (c == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                int nl = sql.indexOf('\n', i + 2);
                if (nl < 0) return "";
                i = nl + 1;
            } else if (c == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                int end = sql.indexOf("*/", i + 2);
                if (end < 0) return "";
                i = end + 2;
            } else {
                break;
            }
        }
        return sql.substring(i);
    }

    private static boolean containsSemicolonOutsideQuotes(String sql) {
        boolean inSingle = false;
        boolean inDouble = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        int n = sql.length();
        for (int i = 0; i < n; i++) {
            char c = sql.charAt(i);
            char next = (i + 1 < n) ? sql.charAt(i + 1) : '\0';
            if (inLineComment) {
                if (c == '\n') inLineComment = false;
            } else if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
            } else if (inSingle) {
                if (c == '\'' && next == '\'') {
                    i++;
                } else if (c == '\'') {
                    inSingle = false;
                }
            } else if (inDouble) {
                if (c == '"' && next == '"') {
                    i++;
                } else if (c == '"') {
                    inDouble = false;
                }
            } else {
                if (c == '-' && next == '-') {
                    inLineComment = true;
                    i++;
                } else if (c == '/' && next == '*') {
                    inBlockComment = true;
                    i++;
                } else if (c == '\'') {
                    inSingle = true;
                } else if (c == '"') {
                    inDouble = true;
                } else if (c == ';') {
                    return true;
                }
            }
        }
        return false;
    }

    public static synchronized String getExplorerTablesJson() {
        StringBuilder tablesJson = new StringBuilder("[");
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(
                     "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")) {
            boolean first = true;
            while (rs.next()) {
                String name = rs.getString("name");
                String ddl = rs.getString("sql");
                String quoted = "\"" + name.replace("\"", "\"\"") + "\"";
                int rowCount = 0;
                int colCount = 0;
                try (Statement cSt = conn.createStatement();
                     ResultSet cRs = cSt.executeQuery("SELECT COUNT(*) FROM " + quoted)) {
                    if (cRs.next()) rowCount = cRs.getInt(1);
                } catch (SQLException ignored) {
                }
                try (Statement pSt = conn.createStatement();
                     ResultSet pRs = pSt.executeQuery("PRAGMA table_info(" + quoted + ")")) {
                    while (pRs.next()) colCount++;
                } catch (SQLException ignored) {
                }
                if (!first) tablesJson.append(",");
                first = false;
                tablesJson.append("{")
                        .append("\"name\":\"").append(escJsonFull(name)).append("\",")
                        .append("\"rowCount\":").append(rowCount).append(",")
                        .append("\"columnCount\":").append(colCount).append(",")
                        .append("\"ddl\":\"").append(escJsonFull(ddl != null ? ddl : "")).append("\"")
                        .append("}");
            }
        } catch (Exception e) {
            return "{\"error\":\"" + escJsonFull(e.getMessage() != null ? e.getMessage() : "Không đọc được danh sách bảng") + "\"}";
        }
        tablesJson.append("]");
        long sizeBytes = DB_FILE.exists() ? DB_FILE.length() : 0L;
        return "{\"dbPath\":\"" + escJsonFull(DB_FILE.getPath()) + "\",\"fileSizeBytes\":" + sizeBytes
                + ",\"tables\":" + tablesJson + "}";
    }

    public static synchronized String getExplorerTableDataJson(String tableName, int limit, int offset, String search) {
        String target = tableName != null ? tableName.trim() : "";
        int safeLimit = Math.max(1, Math.min(200, limit <= 0 ? 50 : limit));
        int safeOffset = Math.max(0, offset);
        String q = search != null ? search.trim() : "";

        try (MaskedCopy copy = new MaskedCopy()) {
            Connection conn = copy.conn;
            List<String> validTables = listUserTableNames(conn);
            String matchedTable = null;
            for (String t : validTables) {
                if (t.equals(target)) {
                    matchedTable = t;
                    break;
                }
            }
            if (matchedTable == null) {
                return "{\"error\":\"Bảng không tồn tại: " + escJsonFull(target) + "\"}";
            }

            String quoted = "\"" + matchedTable.replace("\"", "\"\"") + "\"";
            String ddl = "";
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name = ?")) {
                ps.setString(1, matchedTable);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next() && rs.getString(1) != null) ddl = rs.getString(1);
                }
            }

            java.util.Map<String, String> fkMap = new java.util.HashMap<>();
            try (Statement fkSt = conn.createStatement();
                 ResultSet fkRs = fkSt.executeQuery("PRAGMA foreign_key_list(" + quoted + ")")) {
                while (fkRs.next()) {
                    String fromCol = fkRs.getString("from");
                    String refTable = fkRs.getString("table");
                    String toCol = fkRs.getString("to");
                    if (fromCol != null) {
                        fkMap.put(fromCol, refTable + "(" + (toCol != null ? toCol : "") + ")");
                    }
                }
            }

            List<String> colNames = new ArrayList<>();
            StringBuilder schemaJson = new StringBuilder("[");
            try (Statement pSt = conn.createStatement();
                 ResultSet pRs = pSt.executeQuery("PRAGMA table_info(" + quoted + ")")) {
                boolean firstCol = true;
                while (pRs.next()) {
                    int cid = pRs.getInt("cid");
                    String colName = pRs.getString("name");
                    String colType = pRs.getString("type");
                    boolean notNull = pRs.getInt("notnull") != 0;
                    String dflt = pRs.getString("dflt_value");
                    boolean pk = pRs.getInt("pk") != 0;
                    String fk = fkMap.getOrDefault(colName, "");
                    colNames.add(colName);
                    if (!firstCol) schemaJson.append(",");
                    firstCol = false;
                    schemaJson.append("{")
                            .append("\"cid\":").append(cid).append(",")
                            .append("\"name\":\"").append(escJsonFull(colName)).append("\",")
                            .append("\"type\":\"").append(escJsonFull(colType != null ? colType : "")).append("\",")
                            .append("\"notNull\":").append(notNull).append(",")
                            .append("\"defaultValue\":").append(dflt == null ? "null" : ("\"" + escJsonFull(dflt) + "\"")).append(",")
                            .append("\"pk\":").append(pk).append(",")
                            .append("\"fk\":\"").append(escJsonFull(fk)).append("\"")
                            .append("}");
                }
            }
            schemaJson.append("]");

            StringBuilder colsJson = new StringBuilder("[");
            for (int i = 0; i < colNames.size(); i++) {
                if (i > 0) colsJson.append(",");
                colsJson.append("\"").append(escJsonFull(colNames.get(i))).append("\"");
            }
            colsJson.append("]");

            String whereClause = "";
            if (!q.isEmpty() && !colNames.isEmpty()) {
                StringBuilder w = new StringBuilder(" WHERE (");
                for (int i = 0; i < colNames.size(); i++) {
                    if (i > 0) w.append(" OR ");
                    w.append("CAST(\"").append(colNames.get(i).replace("\"", "\"\"")).append("\" AS TEXT) LIKE ?");
                }
                w.append(")");
                whereClause = w.toString();
            }

            int totalRows = 0;
            String countSql = "SELECT COUNT(*) FROM " + quoted + whereClause;
            try (PreparedStatement ps = conn.prepareStatement(countSql)) {
                if (!whereClause.isEmpty()) {
                    String pattern = "%" + q + "%";
                    for (int i = 1; i <= colNames.size(); i++) {
                        ps.setString(i, pattern);
                    }
                }
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) totalRows = rs.getInt(1);
                }
            }

            StringBuilder rowsJson = new StringBuilder("[");
            String dataSql = "SELECT * FROM " + quoted + whereClause + " ORDER BY rowid DESC LIMIT ? OFFSET ?";
            try {
                appendTableRows(conn, dataSql, colNames, q, !whereClause.isEmpty(), safeLimit, safeOffset, rowsJson);
            } catch (SQLException sqle) {
                String msg = sqle.getMessage() != null ? sqle.getMessage().toLowerCase(java.util.Locale.ROOT) : "";
                if (msg.contains("rowid")) {
                    rowsJson.setLength(1);
                    String fallbackSql = "SELECT * FROM " + quoted + whereClause + " LIMIT ? OFFSET ?";
                    appendTableRows(conn, fallbackSql, colNames, q, !whereClause.isEmpty(), safeLimit, safeOffset, rowsJson);
                } else {
                    throw sqle;
                }
            }
            rowsJson.append("]");

            return "{"
                    + "\"table\":\"" + escJsonFull(matchedTable) + "\","
                    + "\"ddl\":\"" + escJsonFull(ddl) + "\","
                    + "\"totalRows\":" + totalRows + ","
                    + "\"limit\":" + safeLimit + ","
                    + "\"offset\":" + safeOffset + ","
                    + "\"schema\":" + schemaJson + ","
                    + "\"columns\":" + colsJson + ","
                    + "\"rows\":" + rowsJson
                    + "}";
        } catch (Exception e) {
            return "{\"error\":\"" + escJsonFull(e.getMessage() != null ? e.getMessage() : "Lỗi truy vấn bảng") + "\"}";
        }
    }

    private static void appendTableRows(Connection conn, String sql, List<String> colNames, String q,
            boolean hasSearch, int limit, int offset, StringBuilder rowsJson) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int idx = 1;
            if (hasSearch) {
                String pattern = "%" + q + "%";
                for (int i = 0; i < colNames.size(); i++) {
                    ps.setString(idx++, pattern);
                }
            }
            ps.setInt(idx++, limit);
            ps.setInt(idx, offset);
            try (ResultSet rs = ps.executeQuery()) {
                int numCols = rs.getMetaData().getColumnCount();
                boolean firstRow = true;
                while (rs.next()) {
                    if (!firstRow) rowsJson.append(",");
                    firstRow = false;
                    rowsJson.append("[");
                    for (int c = 1; c <= numCols; c++) {
                        if (c > 1) rowsJson.append(",");
                        appendCellJson(rowsJson, rs, c);
                    }
                    rowsJson.append("]");
                }
            }
        }
    }

    public static synchronized String executeReadOnlySqlJson(String rawSql, int maxRows) {
        String sql = rawSql != null ? rawSql.trim() : "";
        while (sql.endsWith(";")) {
            sql = sql.substring(0, sql.length() - 1).trim();
        }
        if (sql.isEmpty()) {
            return "{\"ok\":false,\"error\":\"Vui lòng nhập câu lệnh SQL.\"}";
        }
        if (containsSemicolonOutsideQuotes(sql)) {
            return "{\"ok\":false,\"error\":\"Chỉ cho phép chạy 1 câu lệnh truy vấn mỗi lần.\"}";
        }

        String body = stripLeadingSqlComments(sql).trim();
        String upper = body.toUpperCase(java.util.Locale.ROOT);
        boolean allowedStart = false;
        String matchedKw = "";
        for (String kw : new String[]{"SELECT", "WITH", "PRAGMA", "EXPLAIN"}) {
            if (upper.equals(kw) || (upper.startsWith(kw)
                    && (Character.isWhitespace(upper.charAt(kw.length())) || upper.charAt(kw.length()) == '('))) {
                allowedStart = true;
                matchedKw = kw;
                break;
            }
        }
        if (!allowedStart) {
            return "{\"ok\":false,\"error\":\"Chỉ cho phép câu lệnh chỉ đọc (SELECT, WITH, PRAGMA, EXPLAIN).\"}";
        }
        if ("PRAGMA".equals(matchedKw) && body.indexOf('=') >= 0) {
            return "{\"ok\":false,\"error\":\"Chỉ cho phép PRAGMA đọc thông tin, không cho phép ghi cấu hình.\"}";
        }

        int safeMax = Math.max(1, Math.min(200, maxRows <= 0 ? 100 : maxRows));
        long startNs = System.nanoTime();
        try (MaskedCopy copy = new MaskedCopy()) {
            Connection conn = copy.conn;
            try (Statement ro = conn.createStatement()) {
                ro.execute("PRAGMA query_only = ON;");
            }
            try (Statement st = conn.createStatement()) {
                st.setQueryTimeout(5);
                st.setMaxRows(safeMax + 1);
                try (ResultSet rs = st.executeQuery(sql)) {
                    java.sql.ResultSetMetaData md = rs.getMetaData();
                    int colCount = md.getColumnCount();
                    StringBuilder colsJson = new StringBuilder("[");
                    for (int c = 1; c <= colCount; c++) {
                        if (c > 1) colsJson.append(",");
                        String lbl = md.getColumnLabel(c);
                        if (lbl == null || lbl.isEmpty()) lbl = md.getColumnName(c);
                        colsJson.append("\"").append(escJsonFull(lbl != null ? lbl : ("col_" + c))).append("\"");
                    }
                    colsJson.append("]");

                    StringBuilder rowsJson = new StringBuilder("[");
                    int count = 0;
                    boolean truncated = false;
                    while (rs.next()) {
                        if (count >= safeMax) {
                            truncated = true;
                            break;
                        }
                        if (count > 0) rowsJson.append(",");
                        rowsJson.append("[");
                        for (int c = 1; c <= colCount; c++) {
                            if (c > 1) rowsJson.append(",");
                            appendCellJson(rowsJson, rs, c);
                        }
                        rowsJson.append("]");
                        count++;
                    }
                    rowsJson.append("]");
                    long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
                    return "{"
                            + "\"ok\":true,"
                            + "\"columns\":" + colsJson + ","
                            + "\"rows\":" + rowsJson + ","
                            + "\"rowCount\":" + count + ","
                            + "\"truncated\":" + truncated + ","
                            + "\"elapsedMs\":" + elapsedMs
                            + "}";
                }
            }
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + escJsonFull(e.getMessage() != null ? e.getMessage() : "Lỗi thực thi SQL") + "\"}";
        }
    }

    /** The bytes of a masked copy of the DB. It is for inspection, not a backup: the masked values are not in it. */
    public static synchronized byte[] createConsistentDbSnapshotBytes() throws Exception {
        try (MaskedCopy copy = new MaskedCopy()) {
            copy.conn.close();
            return java.nio.file.Files.readAllBytes(copy.file.toPath());
        }
    }

    /** What the explorer hides. "id" columns are masked too: they say whose loan, payment or attendance a row is. */
    private static final String[][] MASKED_COLUMNS = {
            {"cards", "", "full_name", "class_name", "department", "wallet_balance", "attendance_count"},
            {"wallet_transactions", "student_id", "amount", "balance_before", "balance_after", "counterparty", "description"},
            {"account_debits", "student_id", "real_money", "amount", "balance_after", "counterparty", "description"},
            {"fee_invoices", "student_id", "title", "amount"},
            {"topup_orders", "student_id", "amount", "payee", "note"},
            {"wallet_payment_requests", "student_id", "merchant_code", "merchant_name", "amount", "note"},
            {"wallet_payment_nonces", "student_id"},
            {"bank_transfers", "", "amount", "handled_note"},
            {"attendance_logs", "student_id", "course_code", "course_name", "timestamp_seconds"},
            {"book_loans", "student_id", "borrowed", "timestamp_seconds", "due_timestamp_seconds"},
            {"library_requests", "student_id", "note"},
            {"library_request_items", "", "book_title", "author"},
            {"card_audit_logs", "student_id", "item_code", "description"},
            {"admin_audit_logs", "target_student_id", "description"}
    };

    /**
     * A temporary copy of the DB with the readable personal data replaced by ***, for the DEV explorer. Masking the data
     * and not the result means no alias, expression, join or search can bring a hidden value back.
     */
    private static final class MaskedCopy implements AutoCloseable {
        private final File file;
        private final Connection conn;

        MaskedCopy() throws SQLException {
            // In the data folder, whose access is restricted: the copy holds plain values until they are masked
            file = new File(DB_FILE.getParentFile(), "masked-" + java.util.UUID.randomUUID() + ".tmp");
            Connection opened = null;
            try {
                try (Connection source = getConnection(); PreparedStatement ps = source.prepareStatement("VACUUM INTO ?")) {
                    ps.setString(1, file.getAbsolutePath());
                    ps.execute();
                }
                opened = DriverManager.getConnection("jdbc:sqlite:" + file.getPath().replace('\\', '/'));
                mask(opened);
            } catch (SQLException e) {
                if (opened != null) opened.close();
                delete();
                throw e;
            }
            conn = opened;
        }

        private static void mask(Connection c) throws SQLException {
            try (Statement st = c.createStatement()) {
                st.execute("PRAGMA journal_mode = MEMORY");
                st.execute("PRAGMA ignore_check_constraints = ON"); // *** in an amount column
                c.setAutoCommit(false);
                List<String> tables = listUserTableNames(c);
                for (String[] table : MASKED_COLUMNS) {
                    if (!tables.contains(table[0])) continue; // the wallet_payment tables only exist in older DBs
                    StringBuilder set = new StringBuilder();
                    for (int i = 1; i < table.length; i++) {
                        String col = table[i];
                        if (col.isEmpty()) continue;
                        // The row number keeps masked ids different where the table wants them unique
                        String mask = i == 1 ? "'***' || rowid" : "'***'";
                        set.append(set.length() > 0 ? ", " : "").append(col).append(" = CASE WHEN COALESCE(").append(col)
                                .append(", '') = '' THEN ").append(col).append(" ELSE ").append(mask).append(" END");
                    }
                    st.executeUpdate("UPDATE " + table[0] + " SET " + set);
                }
                // A student who acts in the app is the author of that log line
                st.executeUpdate("UPDATE admin_audit_logs SET admin_username = '***' || rowid WHERE admin_role = 'STUDENT'");
                c.commit();
                c.setAutoCommit(true);
                st.execute("VACUUM"); // builds every page anew: the old text stays in the free space of the pages otherwise
            }
        }

        private void delete() {
            if (file.exists() && !file.delete()) file.deleteOnExit();
        }

        @Override
        public void close() throws SQLException {
            try {
                conn.close();
            } finally {
                delete();
            }
        }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    public static void main(String[] args) {
        initDatabase();
        System.out.println("[SQLite DB Summary] " + getDatabaseSummaryJson());
    }
}
