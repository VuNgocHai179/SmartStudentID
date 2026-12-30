import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Fees the finance office asks one student to pay, such as their own tuition. The amount and the student are fixed
 * when staff create it; the student only chooses how to pay: by bank transfer, through an order of topup_orders that
 * names the invoice, or from the account balance (StudentAccount).
 *
 * Status: OPEN, PAID or CANCELLED.
 * Every method that changes a status holds the lock of DatabaseManager, like the orders do.
 */
final class FeeInvoices {

    static final int MIN_AMOUNT = 1_000;
    static final int MAX_AMOUNT = 50_000_000;
    static final int AMOUNT_STEP = 1_000;
    static final int MAX_LINES = 500;
    private static final int SCREEN_ROWS = 300;
    private static final int SHOWN_ERRORS = 20;

    private FeeInvoices() {
    }

    record Invoice(long id, String studentId, String title, int amount, String dueDate, String status,
                   String method, String paidRef, long paidAt) {
    }

    private record Line(String studentId, String fullName, String className, int amount) {
    }

    static void ensureTable(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS fee_invoices ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "student_id TEXT NOT NULL, "
                    + "title TEXT NOT NULL, "
                    + "amount INTEGER NOT NULL CHECK (amount > 0), "
                    + "due_date TEXT NOT NULL, "
                    + "status TEXT NOT NULL DEFAULT 'OPEN', "
                    + "method TEXT NOT NULL DEFAULT '', "
                    + "paid_ref TEXT NOT NULL DEFAULT '', "
                    + "paid_at INTEGER NOT NULL DEFAULT 0, "
                    + "created_at INTEGER NOT NULL, "
                    + "created_by TEXT NOT NULL)");
            // Sending the same list twice must not ask a student for the same fee twice
            st.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_fee_invoices_once ON fee_invoices(student_id, title) "
                    + "WHERE status != 'CANCELLED'");
            boolean linked = false;
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(topup_orders)")) {
                while (rs.next()) linked |= "invoice_id".equalsIgnoreCase(rs.getString("name"));
            }
            if (!linked) st.execute("ALTER TABLE topup_orders ADD COLUMN invoice_id INTEGER NOT NULL DEFAULT 0");
        }
    }

    // ---------------------------------------------------------------- finance office

    /**
     * Creates one invoice for each line "student id, then amount", or none when any line is wrong. preview only checks
     * the lines and says who would be asked for how much.
     */
    static Map.Entry<Integer, String> create(String staff, String role, String titleText, String dueText, String lines,
                                             boolean preview, LocalDate today) {
        String title = clean(titleText);
        if (title.length() < 3 || title.length() > 100) return error(400, "INVALID_TITLE", "Nội dung thu gồm 3-100 ký tự.");
        LocalDate due;
        try {
            due = LocalDate.parse(dueText == null ? "" : dueText.trim());
        } catch (DateTimeParseException e) {
            return error(400, "INVALID_DUE_DATE", "Hãy chọn hạn nộp.");
        }
        if (due.isBefore(today) || due.isAfter(today.plusYears(2))) {
            return error(400, "INVALID_DUE_DATE", "Hạn nộp phải từ hôm nay và không quá 2 năm.");
        }
        String[] raw = (lines == null ? "" : lines).split("\\R");
        List<String> errors = new ArrayList<>();
        Map<String, Line> wanted = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        long total = 0;
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection()) {
                conn.setAutoCommit(false);
                int count = 0;
                for (int i = 0; i < raw.length; i++) {
                    String text = raw[i].trim();
                    if (text.isEmpty()) continue;
                    if (++count > MAX_LINES) {
                        conn.rollback();
                        return error(400, "TOO_MANY_LINES", "Mỗi lần tạo tối đa " + MAX_LINES + " đơn.");
                    }
                    String where = "Dòng " + (i + 1) + ": ";
                    String[] parts = text.split("[\\s;,:|]+", 2);
                    int amount = parts.length == 2 ? parseAmount(parts[1]) : -1;
                    if (amount < 0) {
                        errors.add(where + "số tiền không hợp lệ. Cần bội số của 1.000 đ, từ 1.000 đ đến 50.000.000 đ.");
                        continue;
                    }
                    Line line = findStudent(conn, parts[0], amount);
                    if (line == null) {
                        errors.add(where + "không có sinh viên " + clean(parts[0]) + ".");
                    } else if (wanted.putIfAbsent(line.studentId, line) != null) {
                        errors.add(where + "sinh viên " + line.studentId + " bị lặp trong danh sách.");
                    } else if (alreadyAsked(conn, line.studentId, title)) {
                        errors.add(where + "sinh viên " + line.studentId + " đã có đơn \"" + title + "\".");
                    } else {
                        total += amount;
                    }
                }
                if (count == 0) {
                    conn.rollback();
                    return error(400, "NO_LINES", "Hãy nhập mã sinh viên và số tiền.");
                }
                if (!errors.isEmpty()) {
                    conn.rollback();
                    StringBuilder sb = new StringBuilder("{\"ok\":false,\"errorCode\":\"INVALID_LINES\",\"message\":\"Có ")
                            .append(errors.size()).append(" dòng sai, chưa tạo đơn nào.\",\"errors\":[");
                    for (int i = 0; i < Math.min(SHOWN_ERRORS, errors.size()); i++) {
                        sb.append(i > 0 ? "," : "").append('"').append(esc(errors.get(i))).append('"');
                    }
                    return Map.entry(400, sb.append("]}").toString());
                }
                if (preview) {
                    conn.rollback();
                    StringBuilder sb = new StringBuilder("{\"ok\":true,\"preview\":true,\"total\":").append(total).append(",\"lines\":[");
                    boolean first = true;
                    for (Line l : wanted.values()) {
                        sb.append(first ? "" : ",").append("{\"studentId\":\"").append(esc(l.studentId))
                                .append("\",\"fullName\":\"").append(esc(l.fullName))
                                .append("\",\"className\":\"").append(esc(l.className))
                                .append("\",\"amount\":").append(l.amount).append('}');
                        first = false;
                    }
                    return Map.entry(200, sb.append("]}").toString());
                }
                try (PreparedStatement ps = conn.prepareStatement("INSERT INTO fee_invoices "
                        + "(student_id, title, amount, due_date, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)")) {
                    for (Line l : wanted.values()) {
                        ps.setString(1, l.studentId);
                        ps.setString(2, title);
                        ps.setInt(3, l.amount);
                        ps.setString(4, due.toString());
                        ps.setLong(5, System.currentTimeMillis() / 1000L);
                        ps.setString(6, staff);
                        ps.executeUpdate();
                    }
                }
                conn.commit();
            } catch (SQLException e) {
                return dbError("creating", e);
            }
        }
        String message = "Đã tạo " + wanted.size() + " đơn \"" + title + "\", tổng " + money(total) + ".";
        DatabaseManager.insertAdminAuditLog(staff, role, "FEE_INVOICE_CREATED",
                wanted.size() == 1 ? wanted.keySet().iterator().next() : "", message + " Hạn nộp " + due + ".");
        return ok(message);
    }

    /** The amount of a line, with or without thousands separators, or -1 when nobody can be asked for it. */
    static int parseAmount(String text) {
        String t = text.trim().replaceAll("(?i)\\s*(đ|₫|vnd|vnđ)$", "");
        if (!t.matches("\\d{1,9}|\\d{1,3}([., ]\\d{3}){1,2}")) return -1;
        int amount = Integer.parseInt(t.replaceAll("\\D", ""));
        return amount < MIN_AMOUNT || amount > MAX_AMOUNT || amount % AMOUNT_STEP != 0 ? -1 : amount;
    }

    private static Line findStudent(Connection conn, String studentId, int amount) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT student_id, full_name, class_name FROM cards WHERE LOWER(student_id) = LOWER(?)")) {
            ps.setString(1, studentId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new Line(rs.getString(1), rs.getString(2), rs.getString(3), amount) : null;
            }
        }
    }

    private static boolean alreadyAsked(Connection conn, String studentId, String title) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT 1 FROM fee_invoices WHERE student_id = ? AND title = ? AND status != 'CANCELLED'")) {
            ps.setString(1, studentId);
            ps.setString(2, title);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    /** Withdraws an invoice nobody has paid. */
    static Map.Entry<Integer, String> cancel(String staff, String role, long id) {
        Invoice inv;
        synchronized (DatabaseManager.class) {
            inv = find(id, null);
            if (inv == null) return error(404, "INVOICE_NOT_FOUND", "Không tìm thấy đơn thu.");
            try (Connection conn = DatabaseManager.getConnection()) {
                conn.setAutoCommit(false);
                try (PreparedStatement ps = conn.prepareStatement(
                        "UPDATE fee_invoices SET status = 'CANCELLED' WHERE id = ? AND status = 'OPEN'")) {
                    ps.setLong(1, id);
                    if (ps.executeUpdate() != 1) {
                        conn.rollback();
                        return error(409, "INVOICE_CHANGED", "Đơn này đã nộp hoặc đã hủy. Hãy tải lại danh sách.");
                    }
                }
                closeOrders(conn, id);
                conn.commit();
            } catch (SQLException e) {
                return dbError("cancelling", e);
            }
        }
        String message = "Đã hủy đơn \"" + inv.title + "\" " + DatabaseManager.formatVnd(inv.amount) + " của " + inv.studentId + ".";
        DatabaseManager.insertAdminAuditLog(staff, role, "FEE_INVOICE_CANCEL", inv.studentId, message);
        return ok(message);
    }

    /** Invoices for the finance screen, newest first, with totals of what the filter found. Null on a DB error. */
    static String listForStaff(String status, String text, LocalDate today) {
        String wanted = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
        StringBuilder rows = new StringBuilder();
        int matching = 0;
        int openCount = 0;
        int overdueCount = 0;
        int paidCount = 0;
        long openAmount = 0;
        long paidAmount = 0;
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection(); Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT f.*, COALESCE(c.full_name, '') AS full_name, "
                         + "COALESCE(c.class_name, '') AS class_name FROM fee_invoices f "
                         + "LEFT JOIN cards c ON c.student_id = f.student_id ORDER BY f.id DESC")) {
                while (rs.next()) {
                    Invoice i = read(rs);
                    String name = rs.getString("full_name");
                    String className = rs.getString("class_name");
                    if (!(i.studentId + "\n" + name + "\n" + className + "\n" + i.title + "\n" + i.paidRef)
                            .toLowerCase(Locale.ROOT).contains(wanted)) continue;
                    boolean overdue = isOverdue(i, today);
                    if ("OPEN".equals(i.status)) {
                        openCount++;
                        openAmount += i.amount;
                        if (overdue) overdueCount++;
                    } else if ("PAID".equals(i.status)) {
                        paidCount++;
                        paidAmount += i.amount;
                    }
                    if (!status.isEmpty() && !("OVERDUE".equals(status) ? overdue : status.equals(i.status))) continue;
                    if (++matching > SCREEN_ROWS) continue;
                    String json = json(i, today);
                    rows.append(rows.length() > 0 ? "," : "").append(json, 0, json.length() - 1)
                            .append(",\"studentId\":\"").append(esc(i.studentId))
                            .append("\",\"fullName\":\"").append(esc(name))
                            .append("\",\"className\":\"").append(esc(className))
                            .append("\",\"createdAt\":").append(rs.getLong("created_at"))
                            .append(",\"createdBy\":\"").append(esc(rs.getString("created_by"))).append("\"}");
                }
            } catch (SQLException e) {
                System.err.println("[Fee invoices] Error listing: " + e.getMessage());
                return null;
            }
        }
        return "{\"invoices\":[" + rows + "],\"matching\":" + matching + ",\"openCount\":" + openCount
                + ",\"openAmount\":" + openAmount + ",\"overdueCount\":" + overdueCount + ",\"paidCount\":" + paidCount
                + ",\"paidAmount\":" + paidAmount + "}";
    }

    // ---------------------------------------------------------------- student

    /** What the student owes, the earliest due first, then what they paid lately. Null on a DB error. */
    static String listForStudent(String studentId, LocalDate today) {
        StringBuilder rows = new StringBuilder();
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT * FROM fee_invoices WHERE LOWER(student_id) = LOWER(?) "
                         + "AND status != 'CANCELLED' ORDER BY status = 'PAID', CASE WHEN status = 'PAID' THEN -paid_at END, "
                         + "due_date, id LIMIT 50")) {
                ps.setString(1, studentId);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) rows.append(rows.length() > 0 ? "," : "").append(json(read(rs), today));
                }
            } catch (SQLException e) {
                System.err.println("[Fee invoices] Error listing: " + e.getMessage());
                return null;
            }
        }
        return "{\"invoices\":[" + rows + "]}";
    }

    /** The invoice, only when it is this student's; studentId null means any student. */
    static Invoice find(long id, String studentId) {
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT * FROM fee_invoices WHERE id = ?")) {
                ps.setLong(1, id);
                try (ResultSet rs = ps.executeQuery()) {
                    Invoice i = rs.next() ? read(rs) : null;
                    return i != null && (studentId == null || i.studentId.equalsIgnoreCase(studentId)) ? i : null;
                }
            } catch (SQLException e) {
                System.err.println("[Fee invoices] Error reading: " + e.getMessage());
                return null;
            }
        }
    }

    /** Why the student cannot pay this invoice now, or null. */
    static Map.Entry<Integer, String> notPayable(Invoice i) {
        if (i == null) return error(404, "INVOICE_NOT_FOUND", "Không tìm thấy khoản cần nộp này.");
        switch (i.status) {
            case "OPEN":
                return null;
            case "PAID":
                return error(409, "ALREADY_PAID", "Khoản này đã được nộp.");
            default:
                return error(409, "INVOICE_CLOSED", "Khoản này đã bị hủy, không cần nộp.");
        }
    }

    /**
     * Marks an open invoice paid inside the caller's transaction, and closes its open transfer order so it is not paid
     * twice. False when it is no longer open.
     */
    static boolean settle(Connection conn, long id, String method, String ref, long nowSeconds) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("UPDATE fee_invoices SET status = 'PAID', method = ?, "
                + "paid_ref = ?, paid_at = ? WHERE id = ? AND status = 'OPEN'")) {
            ps.setString(1, method);
            ps.setString(2, ref);
            ps.setLong(3, nowSeconds);
            ps.setLong(4, id);
            if (ps.executeUpdate() != 1) return false;
        }
        closeOrders(conn, id);
        return true;
    }

    static void paidBy(Connection conn, long id, String txRef) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("UPDATE fee_invoices SET paid_ref = ? WHERE id = ?")) {
            ps.setString(1, txRef);
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    // ---------------------------------------------------------------- bank transfer orders

    /**
     * Records on the invoice, in the transaction that marks its order paid, that the money came. Returns why it cannot
     * take the money, so the transfer goes to staff, or null when done or when the order pays no invoice.
     */
    static String settleOrder(Connection conn, String orderId, String gatewayTxnId, long nowSeconds) throws SQLException {
        long id;
        try (PreparedStatement ps = conn.prepareStatement("SELECT invoice_id FROM topup_orders WHERE order_id = ?")) {
            ps.setString(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                id = rs.next() ? rs.getLong(1) : 0;
            }
        }
        if (id == 0) return null;
        if (settle(conn, id, "BANK", gatewayTxnId, nowSeconds)) return null;
        try (PreparedStatement ps = conn.prepareStatement("SELECT status FROM fee_invoices WHERE id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && "PAID".equals(rs.getString(1)) ? "ALREADY_PAID" : "INVOICE_CLOSED";
            }
        }
    }

    /** The transfer order of this invoice that still has a few minutes left, or null. */
    static String openOrder(long id, long nowSeconds) {
        synchronized (DatabaseManager.class) {
            try (Connection conn = DatabaseManager.getConnection();
                 PreparedStatement ps = conn.prepareStatement("SELECT order_id FROM topup_orders WHERE invoice_id = ? "
                         + "AND status = 'AWAITING_PAYMENT' AND expires_at > ? ORDER BY expires_at DESC LIMIT 1")) {
                ps.setLong(1, id);
                ps.setLong(2, nowSeconds + 180L);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? rs.getString(1) : null;
                }
            } catch (SQLException e) {
                return null;
            }
        }
    }

    /** The payment page of these orders then says not to transfer any more. */
    private static void closeOrders(Connection conn, long id) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "UPDATE topup_orders SET status = 'EXPIRED' WHERE invoice_id = ? AND status = 'AWAITING_PAYMENT'")) {
            ps.setLong(1, id);
            ps.executeUpdate();
        }
    }

    // ---------------------------------------------------------------- helpers

    private static Invoice read(ResultSet rs) throws SQLException {
        return new Invoice(rs.getLong("id"), rs.getString("student_id"), rs.getString("title"), rs.getInt("amount"),
                rs.getString("due_date"), rs.getString("status"), rs.getString("method"), rs.getString("paid_ref"),
                rs.getLong("paid_at"));
    }

    private static boolean isOverdue(Invoice i, LocalDate today) {
        return "OPEN".equals(i.status) && i.dueDate.compareTo(today.toString()) < 0;
    }

    private static String json(Invoice i, LocalDate today) {
        return "{\"id\":" + i.id + ",\"title\":\"" + esc(i.title) + "\",\"amount\":" + i.amount
                + ",\"dueDate\":\"" + esc(i.dueDate) + "\",\"status\":\"" + esc(i.status)
                + "\",\"overdue\":" + isOverdue(i, today)
                + ",\"method\":\"" + esc(i.method) + "\",\"paidRef\":\"" + esc(i.paidRef) + "\",\"paidAt\":" + i.paidAt + "}";
    }

    private static String clean(String text) {
        return (text == null ? "" : text).replaceAll("[\\p{Cntrl}<>\"'&\\\\]", " ").replaceAll("\\s+", " ").trim();
    }

    private static String money(long amount) {
        return String.format(Locale.US, "%,d", amount).replace(',', '.') + " đ";
    }

    private static String esc(String text) {
        return BridgeServer.escapeJson(text);
    }

    private static Map.Entry<Integer, String> ok(String message) {
        return Map.entry(200, "{\"ok\":true,\"message\":\"" + esc(message) + "\"}");
    }

    static Map.Entry<Integer, String> error(int status, String code, String message) {
        return Map.entry(status, "{\"ok\":false,\"errorCode\":\"" + code + "\",\"message\":\"" + esc(message) + "\"}");
    }

    private static Map.Entry<Integer, String> dbError(String what, SQLException e) {
        System.err.println("[Fee invoices] Error " + what + ": " + e.getMessage());
        return error(500, "DB_ERROR", "Máy chủ chưa lưu được đơn thu. Hãy thử lại.");
    }
}
