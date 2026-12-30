import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.Map;

/**
 * The student's account balance, which the server keeps, next to the balance on the card, which the chip keeps.
 *
 * Money comes in with a bank top-up: a paid order of topup_orders that has not gone to a card is money in the account.
 * Money goes out through account_debits: a merchant QR, a fee invoice, or a transfer to the card. So the balance is
 * always the paid orders less the debits, and there is no second copy of it to drift.
 *
 * A transfer to the card is a debit and, in the same transaction, a paid order of the same amount that only the card
 * can take: until the chip confirms it, the two cancel out and the money is still in the account.
 *
 * Play money of the sandbox and real money are two balances; only the one of the gateway in use is shown or spent.
 */
final class StudentAccount {

    static final int MIN_PAYMENT = 1_000;
    static final int MAX_PAYMENT = 10_000_000;
    static final int MAX_PIN_TRIES = 5;
    /** gateway_txn_id of an order that moves money to the card starts with the kind and this. */
    private static final String TO_CARD = "ACC-";

    private StudentAccount() {
    }

    static void ensureTables(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS account_debits ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "student_id TEXT NOT NULL, "
                    + "real_money INTEGER NOT NULL, "
                    + "amount INTEGER NOT NULL CHECK (amount > 0), "
                    + "balance_after INTEGER NOT NULL, "
                    + "counterparty TEXT NOT NULL, "
                    + "description TEXT NOT NULL DEFAULT '', "
                    + "tx_ref TEXT NOT NULL UNIQUE, "
                    + "request_id TEXT NOT NULL, "
                    + "created_at INTEGER NOT NULL, "
                    + "UNIQUE (student_id, request_id))");
            // The wallet PIN as the card last confirmed it, so a payment without the card can check it
            st.execute("CREATE TABLE IF NOT EXISTS account_pins ("
                    + "student_id TEXT PRIMARY KEY, "
                    + "salt TEXT NOT NULL, "
                    + "pin_hash TEXT NOT NULL, "
                    + "wrong_tries INTEGER NOT NULL DEFAULT 0)");
        }
    }

    private static boolean realMoney() {
        return !BridgeServer.isSandboxGatewayEnabled();
    }

    static boolean isToCard(String gatewayTxnId) {
        return gatewayTxnId.startsWith("BANK-" + TO_CARD) || gatewayTxnId.startsWith("SBX" + TO_CARD);
    }

    static long balance(Connection conn, String studentId, boolean real) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT "
                + "(SELECT COALESCE(SUM(amount), 0) FROM topup_orders WHERE LOWER(student_id) = LOWER(?1) AND payee = '' "
                + "AND status = 'PAID' AND (COALESCE(gateway_txn_id, '') LIKE 'BANK-%') = ?2) - "
                + "(SELECT COALESCE(SUM(amount), 0) FROM account_debits WHERE LOWER(student_id) = LOWER(?1) AND real_money = ?2)")) {
            ps.setString(1, studentId);
            ps.setInt(2, real ? 1 : 0);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0;
            }
        }
    }

    /** The balance in use now, or -1 when it cannot be read. */
    static long balance(String studentId) {
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                return balance(conn, studentId, realMoney());
            } catch (SQLException e) {
                System.err.println("[Account] Error reading a balance: " + e.getMessage());
                return -1;
            }
        }
    }

    /** Balance, whether the PIN is ready, and the newest movements. Null on a DB error. */
    static String json(String studentId) {
        boolean real = realMoney();
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                StringBuilder sb = new StringBuilder("{\"balance\":").append(balance(conn, studentId, real))
                        .append(",\"pinReady\":").append(pinReady(conn, studentId))
                        .append(",\"sandbox\":").append(!real).append(",\"entries\":[");
                try (PreparedStatement ps = conn.prepareStatement(
                        "SELECT -amount AS amount, counterparty, description, tx_ref, created_at AS at, id AS seq FROM account_debits "
                        + "WHERE LOWER(student_id) = LOWER(?1) AND real_money = ?2 "
                        + "UNION ALL SELECT amount, 'Nạp từ ngân hàng', 'Lệnh ' || order_id, order_id, paid_at, 0 FROM topup_orders "
                        + "WHERE LOWER(student_id) = LOWER(?1) AND payee = '' AND status = 'PAID' "
                        + "AND (COALESCE(gateway_txn_id, '') LIKE 'BANK-%') = ?2 "
                        + "AND COALESCE(gateway_txn_id, '') NOT LIKE '%" + TO_CARD + "%' ORDER BY at DESC, seq DESC LIMIT 20")) {
                    ps.setString(1, studentId);
                    ps.setInt(2, real ? 1 : 0);
                    try (ResultSet rs = ps.executeQuery()) {
                        boolean first = true;
                        while (rs.next()) {
                            sb.append(first ? "" : ",").append("{\"amount\":").append(rs.getLong("amount"))
                                    .append(",\"counterparty\":\"").append(esc(rs.getString("counterparty")))
                                    .append("\",\"description\":\"").append(esc(rs.getString("description")))
                                    .append("\",\"txRef\":\"").append(esc(rs.getString("tx_ref")))
                                    .append("\",\"at\":").append(rs.getLong("at")).append('}');
                            first = false;
                        }
                    }
                }
                return sb.append("]}").toString();
            } catch (SQLException e) {
                System.err.println("[Account] Error reading an account: " + e.getMessage());
                return null;
            }
        }
    }

    // ---------------------------------------------------------------- PIN

    private static boolean pinReady(Connection conn, String studentId) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT 1 FROM account_pins WHERE LOWER(student_id) = LOWER(?) AND wrong_tries < " + MAX_PIN_TRIES)) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    /** Call only right after the student's own card accepted this wallet PIN, in a request of that student. */
    static boolean rememberPin(String studentId, String pin) {
        String salt = BridgeServer.newAccountSalt();
        String hash = DatabaseManager.hashPassword(DatabaseManager.pepperPin(studentId, pin), salt);
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "INSERT OR REPLACE INTO account_pins (student_id, salt, pin_hash, wrong_tries) VALUES (?, ?, ?, 0)")) {
                ps.setString(1, studentId.toUpperCase(Locale.ROOT));
                ps.setString(2, salt);
                ps.setString(3, hash);
                return ps.executeUpdate() == 1;
            } catch (SQLException e) {
                System.err.println("[Account] Error saving a PIN: " + e.getMessage());
                return false;
            }
        }
    }

    /** The card has another wallet PIN now, or is another card: the account waits for that card to confirm the PIN again. */
    static void forgetPin(Connection conn, String studentId) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM account_pins WHERE LOWER(student_id) = LOWER(?)")) {
            ps.setString(1, studentId);
            ps.executeUpdate();
        }
    }

    static void forgetPin(String studentId) {
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                forgetPin(conn, studentId);
            } catch (SQLException e) {
                System.err.println("[Account] Error forgetting a PIN: " + e.getMessage());
            }
        }
    }

    /** Why this PIN is refused, or null. A wrong one is counted before the answer, so parallel guesses gain nothing. */
    private static Map.Entry<Integer, String> checkPin(Connection conn, String studentId, String pin) throws SQLException {
        String id = studentId.toUpperCase(Locale.ROOT);
        String salt;
        String hash;
        int wrong;
        try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM account_pins WHERE student_id = ?")) {
            ps.setString(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return error(409, "ACCOUNT_PIN_NOT_SET", "Hãy áp thẻ một lần để dùng PIN Ví cho số dư tài khoản.");
                }
                salt = rs.getString("salt");
                hash = rs.getString("pin_hash");
                wrong = rs.getInt("wrong_tries");
            }
        }
        if (wrong >= MAX_PIN_TRIES) return locked();
        if (pin == null || !pin.matches("\\d{6}")) return error(400, "WALLET_PIN_REQUIRED", "Nhập PIN Ví gồm 6 chữ số.");
        boolean right = DatabaseManager.passwordMatches(hash, DatabaseManager.pepperPin(studentId, pin), salt);
        if (right && wrong == 0) return null;
        try (PreparedStatement ps = conn.prepareStatement("UPDATE account_pins SET wrong_tries = ? WHERE student_id = ?")) {
            ps.setInt(1, right ? 0 : wrong + 1);
            ps.setString(2, id);
            ps.executeUpdate();
        }
        if (right) return null;
        return wrong + 1 >= MAX_PIN_TRIES ? locked()
                : error(403, "WALLET_PIN_WRONG", "PIN Ví không đúng, còn " + (MAX_PIN_TRIES - wrong - 1) + " lần thử.");
    }

    private static Map.Entry<Integer, String> locked() {
        return error(403, "ACCOUNT_PIN_LOCKED", "Đã nhập sai PIN Ví " + MAX_PIN_TRIES
                + " lần. Hãy áp thẻ và nhập đúng PIN Ví để mở lại số dư tài khoản.");
    }

    // ---------------------------------------------------------------- paying

    /** Pays a merchant of the server's list. The same requestId again answers for the first payment. */
    static Map.Entry<Integer, String> payMerchant(String studentId, String payee, int amount, String note, String pin,
                                                  String requestId, long nowSeconds) {
        if (payee == null || payee.isEmpty()) {
            return error(400, "INVALID_MERCHANT", "Đơn vị nhận tiền không có trong danh mục.");
        }
        if (amount < MIN_PAYMENT || amount > MAX_PAYMENT || amount % 1_000 != 0) {
            return error(400, "INVALID_AMOUNT", "Số tiền thanh toán phải từ 1.000 đ đến 10.000.000 đ, là bội số của 1.000 đ.");
        }
        return pay(studentId, payee, amount, note == null ? "" : note, 0, pin, requestId, nowSeconds);
    }

    /** Pays one of the student's own open invoices, with its own amount. */
    static Map.Entry<Integer, String> payInvoice(String studentId, long invoiceId, String payee, String pin,
                                                 String requestId, long nowSeconds) {
        FeeInvoices.Invoice invoice = FeeInvoices.find(invoiceId, studentId);
        if (invoice == null) return FeeInvoices.notPayable(null);
        return pay(studentId, payee, invoice.amount(), invoice.title(), invoiceId, pin, requestId, nowSeconds);
    }

    private static Map.Entry<Integer, String> pay(String studentId, String payee, int amount, String description,
                                                  long invoiceId, String pin, String requestId, long nowSeconds) {
        if (requestId == null || !requestId.matches("[A-Za-z0-9-]{16,64}")) {
            return error(400, "INVALID_REQUEST_ID", "Yêu cầu thanh toán không hợp lệ.");
        }
        if (DatabaseManager.isCardGone(studentId) || DatabaseManager.isCardLocked(studentId)) {
            return error(403, "CARD_NOT_ACTIVE", "Thẻ đang bị khóa, thu hồi hoặc hết hạn nên không thanh toán được.");
        }
        boolean real = realMoney();
        String txRef;
        long after;
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                Map.Entry<Integer, String> refused = checkPin(conn, studentId, pin);
                if (refused != null) return refused;
                Map.Entry<Integer, String> earlier = replay(conn, studentId, payee, amount, description, requestId);
                if (earlier != null) return earlier;
                conn.setAutoCommit(false);
                after = balance(conn, studentId, real) - amount;
                if (after < 0) {
                    conn.rollback();
                    return error(409, "INSUFFICIENT_FUNDS", "Số dư tài khoản không đủ. Hãy nạp thêm từ ngân hàng.");
                }
                if (invoiceId > 0 && !FeeInvoices.settle(conn, invoiceId, "ACCOUNT", requestId, nowSeconds)) {
                    conn.rollback();
                    Map.Entry<Integer, String> why = FeeInvoices.notPayable(FeeInvoices.find(invoiceId, studentId));
                    return why != null ? why : error(409, "INVOICE_CHANGED", "Khoản cần nộp vừa thay đổi. Chưa trừ tiền.");
                }
                txRef = debit(conn, studentId, real, amount, after, payee, description, requestId, nowSeconds);
                if (invoiceId > 0) FeeInvoices.paidBy(conn, invoiceId, txRef);
                conn.commit();
            } catch (SQLException e) {
                System.err.println("[Account] Error paying: " + e.getMessage());
                return error(500, "DB_ERROR", "Máy chủ chưa ghi được thanh toán, chưa trừ tiền. Hãy thử lại.");
            }
        }
        DatabaseManager.insertAdminAuditLog(studentId, "STUDENT", invoiceId > 0 ? "FEE_INVOICE_PAID" : "ACCOUNT_PAYMENT",
                studentId, "Trả " + DatabaseManager.formatVnd(amount) + " từ số dư tài khoản cho " + payee
                        + (invoiceId > 0 ? ", đơn " + invoiceId : "") + " (" + txRef + ")");
        return paid(amount, payee, after, txRef, nowSeconds, false);
    }

    private static Map.Entry<Integer, String> replay(Connection conn, String studentId, String payee, int amount,
                                                     String description, String requestId) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT * FROM account_debits WHERE LOWER(student_id) = LOWER(?) AND request_id = ?")) {
            ps.setString(1, studentId);
            ps.setString(2, requestId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                if (rs.getInt("amount") != amount || !payee.equals(rs.getString("counterparty"))
                        || !description.equals(rs.getString("description"))) {
                    return error(409, "REQUEST_ID_USED", "Yêu cầu này đã dùng cho thanh toán khác.");
                }
                return paid(amount, payee, rs.getLong("balance_after"), rs.getString("tx_ref"), rs.getLong("created_at"), true);
            }
        }
    }

    private static Map.Entry<Integer, String> paid(int amount, String payee, long after, String txRef, long at, boolean duplicate) {
        return Map.entry(200, "{\"ok\":true,\"message\":\"" + esc("Đã thanh toán " + DatabaseManager.formatVnd(amount) + " cho " + payee)
                + "\",\"amount\":" + amount + ",\"payee\":\"" + esc(payee) + "\",\"balanceAfter\":" + after
                + ",\"txRef\":\"" + esc(txRef) + "\",\"paidAt\":" + at + ",\"duplicate\":" + duplicate + "}");
    }

    private static String debit(Connection conn, String studentId, boolean real, int amount, long after, String counterparty,
                                String description, String requestId, long nowSeconds) throws SQLException {
        String txRef = "TK" + DatabaseManager.newTopUpOrderId();
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO account_debits (student_id, real_money, amount, "
                + "balance_after, counterparty, description, tx_ref, request_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            ps.setString(1, studentId);
            ps.setInt(2, real ? 1 : 0);
            ps.setInt(3, amount);
            ps.setLong(4, after);
            ps.setString(5, counterparty);
            ps.setString(6, description);
            ps.setString(7, txRef);
            ps.setString(8, requestId);
            ps.setLong(9, nowSeconds);
            ps.executeUpdate();
        }
        return txRef;
    }

    // ---------------------------------------------------------------- to the card

    /** Sets this much aside for the card: the id of the paid order that carries it, or why not. */
    static Map.Entry<Integer, String> openTransfer(String studentId, int amount, long nowSeconds) {
        if (amount < 10_000 || amount > MAX_PAYMENT || amount % 1_000 != 0) {
            return error(400, "INVALID_AMOUNT", "Số tiền chuyển sang thẻ phải từ 10.000 đ đến 10.000.000 đ, là bội số của 1.000 đ.");
        }
        boolean real = realMoney();
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                conn.setAutoCommit(false);
                long after = balance(conn, studentId, real) - amount;
                if (after < 0) {
                    conn.rollback();
                    return error(409, "INSUFFICIENT_FUNDS", "Số dư tài khoản không đủ để chuyển sang thẻ.");
                }
                String orderId = DatabaseManager.newTopUpOrderId();
                debit(conn, studentId, real, amount, after, "Chuyển sang thẻ", "Lệnh " + orderId, TO_CARD + orderId, nowSeconds);
                try (PreparedStatement ps = conn.prepareStatement("INSERT INTO topup_orders (order_id, student_id, amount, "
                        + "status, created_at, expires_at, paid_at, gateway_txn_id) VALUES (?, ?, ?, 'PAID', ?, ?, ?, ?)")) {
                    ps.setString(1, orderId);
                    ps.setString(2, studentId);
                    ps.setInt(3, amount);
                    ps.setLong(4, nowSeconds);
                    ps.setLong(5, nowSeconds);
                    ps.setLong(6, nowSeconds);
                    ps.setString(7, (real ? "BANK-" : "SBX") + TO_CARD + orderId);
                    ps.executeUpdate();
                }
                conn.commit();
                return Map.entry(200, orderId);
            } catch (SQLException e) {
                System.err.println("[Account] Error opening a transfer: " + e.getMessage());
                return error(500, "DB_ERROR", "Máy chủ chưa chuyển được tiền. Hãy thử lại.");
            }
        }
    }

    /** Undoes the transfers of this student that certainly did not reach the card. The balance does not change. */
    static void dropFailedTransfers(String studentId) {
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                conn.setAutoCommit(false);
                String failed = " FROM topup_orders WHERE LOWER(student_id) = LOWER(?) AND status = 'PAID' "
                        + "AND (gateway_txn_id LIKE 'BANK-" + TO_CARD + "%' OR gateway_txn_id LIKE 'SBX" + TO_CARD + "%')";
                try (PreparedStatement debits = conn.prepareStatement(
                             "DELETE FROM account_debits WHERE request_id IN (SELECT '" + TO_CARD + "' || order_id" + failed + ")");
                     PreparedStatement orders = conn.prepareStatement("DELETE" + failed)) {
                    debits.setString(1, studentId);
                    debits.executeUpdate();
                    orders.setString(1, studentId);
                    orders.executeUpdate();
                }
                conn.commit();
            } catch (SQLException e) {
                System.err.println("[Account] Error undoing a transfer: " + e.getMessage());
            }
        }
    }

    private static String esc(String text) {
        return BridgeServer.escapeJson(text);
    }

    private static Map.Entry<Integer, String> error(int status, String code, String message) {
        return FeeInvoices.error(status, code, message);
    }
}
