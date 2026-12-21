import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.math.BigDecimal;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Real bank transfers. An order is paid by a VietQR transfer to the account in bridge-server/data/bank.properties,
 * and the bridge finds the money by reading that account's statement through the SePay API (v2). The bridge asks
 * SePay, so it needs no public address. Nothing here can send money out of the account.
 */
final class BankGateway {
    static final File CONFIG_FILE = new File("bridge-server/data/bank.properties");
    private static final String TRANSACTIONS_URL = "https://userapi.sepay.vn/v2/transactions";
    /** A transfer is still matched this long after its order was made, so late money is not lost. */
    static final long MATCH_WINDOW_SECONDS = 24L * 3600L;
    private static final long FAST_POLL_MS = 5_000L;
    private static final long SLOW_POLL_MS = 60_000L;
    private static final int TIMEOUT_MS = 10_000;
    private static final int MAX_PAGES = 50;
    private static final int MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
    private static final DateTimeFormatter BANK_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.of("Asia/Ho_Chi_Minh"));

    /** The receiving account. */
    static final class Config {
        final String bin;
        final String bankName;
        final String accountNumber;
        /** What the QR pays to: the SePay virtual account when the bank needs one, else the account itself. */
        final String payToNumber;
        final String accountName;
        final String apiToken;

        Config(String bin, String bankName, String accountNumber, String virtualAccount, String accountName, String apiToken) {
            this.bin = bin;
            this.bankName = bankName;
            this.accountNumber = accountNumber;
            this.payToNumber = virtualAccount.isEmpty() ? accountNumber : virtualAccount;
            this.accountName = accountName;
            this.apiToken = apiToken;
        }
    }

    /** One page of the statement, as the JSON text SePay returns. Tests put their own in place of the network. */
    interface StatementSource {
        String page(Config config, String fromTime, int page) throws IOException;
    }

    private static boolean loaded;
    private static Config config;

    private BankGateway() {
    }

    /** The receiving account, or null when bank.properties is not (completely) filled in. */
    static synchronized Config config() {
        if (!loaded) {
            loaded = true;
            writeTemplateIfMissing();
            Properties p = new Properties();
            try (Reader in = new InputStreamReader(Files.newInputStream(CONFIG_FILE.toPath()), StandardCharsets.UTF_8)) {
                p.load(in);
                config = parseConfig(p);
            } catch (IOException | IllegalArgumentException e) {
                System.err.println("[Bank] " + CONFIG_FILE + ": " + e.getMessage());
            }
        }
        return config;
    }

    static synchronized void useConfigForTest(Config c) {
        loaded = true;
        config = c;
    }

    /** Null when nothing is filled in; an error naming the wrong setting when it is only partly right. */
    static Config parseConfig(Properties p) {
        String bin = value(p, "bank.bin");
        String account = value(p, "bank.accountNumber");
        String token = value(p, "sepay.apiToken");
        if (bin.isEmpty() && account.isEmpty() && token.isEmpty()) return null;
        String virtual = value(p, "bank.virtualAccount");
        String name = value(p, "bank.accountName");
        String bankName = value(p, "bank.name");
        if (!bin.matches("[0-9]{6}")) throw new IllegalArgumentException("bank.bin phải là mã BIN 6 chữ số.");
        if (!account.matches("[A-Za-z0-9]{4,19}")) throw new IllegalArgumentException("bank.accountNumber không hợp lệ.");
        if (!virtual.isEmpty() && !virtual.matches("[A-Za-z0-9]{4,19}")) {
            throw new IllegalArgumentException("bank.virtualAccount không hợp lệ.");
        }
        if (name.isEmpty() || bankName.isEmpty()) throw new IllegalArgumentException("Thiếu bank.name hoặc bank.accountName.");
        if (!token.matches("[A-Za-z0-9._-]{16,512}")) throw new IllegalArgumentException("sepay.apiToken trống hoặc không hợp lệ.");
        return new Config(bin, bankName, account, virtual, name, token);
    }

    private static String value(Properties p, String key) {
        return p.getProperty(key, "").trim();
    }

    private static void writeTemplateIfMissing() {
        if (CONFIG_FILE.exists()) return;
        try {
            File dir = CONFIG_FILE.getParentFile();
            if (!dir.isDirectory() && !dir.mkdirs()) return;
            String template = "# Tai khoan ngan hang THAT nhan tien nap va thanh toan (khong commit file nay).\n"
                    + "# 1. Dang ky https://my.sepay.vn va lien ket tai khoan ngan hang.\n"
                    + "# 2. Tao API token cua API v2 (Cau hinh Cong ty > API), dan vao sepay.apiToken.\n"
                    + "# 3. Dien cac dong duoi day (UTF-8, ghi tieng Viet co dau duoc) roi khoi dong lai may chu.\n"
                    + "# Ma BIN: Vietcombank 970436, VietinBank 970415, BIDV 970418, Techcombank 970407,\n"
                    + "#         MB 970422, ACB 970416, VPBank 970432, TPBank 970423\n"
                    + "bank.bin=\n"
                    + "bank.name=\n"
                    + "bank.accountNumber=\n"
                    + "bank.accountName=\n"
                    + "# Chi dien khi SePay chi nhan bien dong qua tai khoan ao (VA) cua ngan hang do\n"
                    + "bank.virtualAccount=\n"
                    + "sepay.apiToken=\n";
            Files.write(CONFIG_FILE.toPath(), template.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            System.err.println("[Bank] cannot write " + CONFIG_FILE + ": " + e.getMessage());
        }
    }

    // ---- VietQR (EMVCo merchant-presented QR, NAPAS transfer to an account) ----

    static String vietQr(Config c, int amount, String content) {
        String account = tlv("00", c.bin) + tlv("01", c.payToNumber);
        String body = tlv("00", "01") + tlv("01", "12")
                + tlv("38", tlv("00", "A000000727") + tlv("01", account) + tlv("02", "QRIBFTTA"))
                + tlv("53", "704") + tlv("54", String.valueOf(amount)) + tlv("58", "VN")
                + tlv("62", tlv("08", content)) + "6304";
        return body + String.format("%04X", crc16(body));
    }

    private static String tlv(String id, String value) {
        return id + String.format("%02d", value.length()) + value;
    }

    /** CRC-16/CCITT-FALSE. */
    static int crc16(String text) {
        int crc = 0xFFFF;
        for (byte b : text.getBytes(StandardCharsets.US_ASCII)) {
            crc ^= (b & 0xFF) << 8;
            for (int i = 0; i < 8; i++) {
                crc = (crc & 0x8000) != 0 ? (crc << 1) ^ 0x1021 : crc << 1;
            }
            crc &= 0xFFFF;
        }
        return crc;
    }

    // ---- Statement check ----

    /** Looks for the money of recent orders in the background while an account is configured. */
    static void startPolling() {
        Config c = config();
        if (c == null) {
            System.out.println("[Bank] Chua cau hinh tai khoan ngan hang that: dien " + CONFIG_FILE);
            return;
        }
        Thread t = new Thread(() -> {
            String lastError = "";
            while (true) {
                long wait = SLOW_POLL_MS;
                try {
                    if (poll(c, BankGateway::fetchPage, System.currentTimeMillis() / 1000L)) wait = FAST_POLL_MS;
                    lastError = "";
                } catch (Exception e) {
                    wait = 15_000L;
                    String error = String.valueOf(e.getMessage());
                    if (!error.equals(lastError)) System.err.println("[Bank] Khong doc duoc sao ke: " + error);
                    lastError = error;
                }
                try {
                    Thread.sleep(wait);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "bank-statement");
        t.setDaemon(true);
        t.start();
    }

    /** Reads the statement since the oldest recent order. True while an order still waits for its money. */
    static boolean poll(Config c, StatementSource source, long nowSeconds) throws IOException {
        List<DatabaseManager.TopUpOrder> orders = DatabaseManager.listOrdersCreatedSince(nowSeconds - MATCH_WINDOW_SECONDS);
        if (orders.isEmpty()) return false;
        long oldest = nowSeconds;
        boolean waiting = false;
        for (DatabaseManager.TopUpOrder o : orders) {
            oldest = Math.min(oldest, o.createdAt);
            waiting |= "AWAITING_PAYMENT".equals(o.status) && o.expiresAt > nowSeconds;
        }
        // The bank's clock may run behind ours
        String from = BANK_TIME.format(Instant.ofEpochSecond(oldest - 300L));
        for (int page = 1; page <= MAX_PAGES; page++) {
            Object root;
            try {
                root = new Json(source.page(c, from, page)).parse();
            } catch (IllegalArgumentException e) {
                throw new IOException("SePay trả dữ liệu không đọc được.");
            }
            Object data = field(root, "data");
            if (!(data instanceof List)) throw new IOException("SePay trả dữ liệu thiếu danh sách giao dịch.");
            for (Object tx : (List<?>) data) settle(c, tx, orders, nowSeconds);
            if (!Boolean.TRUE.equals(field(field(field(root, "meta"), "pagination"), "has_more"))) return waiting;
            pause();
        }
        throw new IOException("Sao kê quá dài, chưa đọc hết.");
    }

    /** Marks the order named in one incoming transfer as paid, or notes for staff why it could not be. */
    private static void settle(Config c, Object tx, List<DatabaseManager.TopUpOrder> orders, long nowSeconds) {
        String id = text(tx, "id");
        if (!"in".equals(text(tx, "transfer_type")) || !c.accountNumber.equalsIgnoreCase(text(tx, "account_number"))
                || !id.matches("[A-Za-z0-9-]{1,64}")) {
            return;
        }
        long amount;
        try {
            amount = new BigDecimal(text(tx, "amount_in")).longValueExact();
        } catch (ArithmeticException | NumberFormatException e) {
            return;
        }
        if (amount <= 0) return;
        // Banks add their own text around the content and may drop or add spaces
        String content = text(tx, "transaction_content").toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "");
        DatabaseManager.TopUpOrder order = null;
        for (DatabaseManager.TopUpOrder o : orders) {
            if (content.contains(o.orderId)) {
                order = o;
                break;
            }
        }
        if (order == null || DatabaseManager.isBankTransferRecorded(id)) return;

        int asInt = (int) Math.min(amount, Integer.MAX_VALUE);
        DatabaseManager.TopUpOrderResult r =
                DatabaseManager.markTopUpOrderPaid(order.orderId, asInt, "BANK-" + id, nowSeconds, true);
        if (r.httpStatus >= 500) return; // not stored: the next poll tries again
        DatabaseManager.recordBankTransfer(id, order.orderId, amount, r.ok ? "MATCHED" : r.errorCode, nowSeconds);
        if (r.duplicate) return;
        String detail = DatabaseManager.formatVnd(asInt) + " cho lệnh " + order.orderId
                + (order.payee.isEmpty() ? "" : " (" + order.payee + ")") + ", mã ngân hàng " + text(tx, "reference_number");
        DatabaseManager.insertAdminAuditLog("bank-statement", "GATEWAY",
                r.ok ? (order.payee.isEmpty() ? "ONLINE_TOPUP_PAID" : "BANK_PAYMENT_PAID") : "BANK_TRANSFER_REVIEW",
                order.studentId, r.ok ? "Đã nhận chuyển khoản " + detail
                        : "Cần xử lý thủ công (" + r.errorCode + "): nhận " + detail);
    }

    private static void pause() throws IOException {
        try {
            Thread.sleep(400L); // SePay allows 3 requests a second
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted");
        }
    }

    private static String fetchPage(Config c, String from, int page) throws IOException {
        String url = TRANSACTIONS_URL + "?transfer_type=in&transaction_date_sort=asc&per_page=100&page=" + page
                + "&transaction_date_from=" + URLEncoder.encode(from, StandardCharsets.UTF_8);
        HttpURLConnection http = (HttpURLConnection) new URL(url).openConnection();
        try {
            http.setInstanceFollowRedirects(false);
            http.setConnectTimeout(TIMEOUT_MS);
            http.setReadTimeout(TIMEOUT_MS);
            http.setRequestProperty("Authorization", "Bearer " + c.apiToken);
            http.setRequestProperty("Accept", "application/json");
            int status = http.getResponseCode();
            if (status == 401) throw new IOException("SePay từ chối API token (401).");
            if (status != 200) throw new IOException("SePay trả mã HTTP " + status + ".");
            try (InputStream in = http.getInputStream()) {
                byte[] body = in.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (body.length > MAX_RESPONSE_BYTES) throw new IOException("SePay trả dữ liệu quá lớn.");
                return new String(body, StandardCharsets.UTF_8);
            }
        } finally {
            http.disconnect();
        }
    }

    private static Object field(Object object, String key) {
        return object instanceof Map ? ((Map<?, ?>) object).get(key) : null;
    }

    private static String text(Object object, String key) {
        Object v = field(object, key);
        return v == null ? "" : v.toString().trim();
    }

    /**
     * Strict JSON reader. The payer writes the transfer content, so fields are read from the parsed structure and
     * never searched for in the text, where that content could pose as another field.
     */
    static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s == null ? "" : s;
        }

        Object parse() {
            Object v = value(0);
            if (peek() != 0) throw bad();
            return v;
        }

        private Object value(int depth) {
            if (depth > 20) throw bad();
            char c = peek();
            if (c == '"') return string();
            if (c == '{') {
                Map<String, Object> m = new LinkedHashMap<>();
                i++;
                if (peek() == '}') {
                    i++;
                    return m;
                }
                while (true) {
                    if (peek() != '"') throw bad();
                    String k = string();
                    if (peek() != ':') throw bad();
                    i++;
                    m.put(k, value(depth + 1));
                    char n = peek();
                    i++;
                    if (n == '}') return m;
                    if (n != ',') throw bad();
                }
            }
            if (c == '[') {
                List<Object> l = new ArrayList<>();
                i++;
                if (peek() == ']') {
                    i++;
                    return l;
                }
                while (true) {
                    l.add(value(depth + 1));
                    char n = peek();
                    i++;
                    if (n == ']') return l;
                    if (n != ',') throw bad();
                }
            }
            int start = i;
            while (i < s.length() && ",]} \t\r\n".indexOf(s.charAt(i)) < 0) i++;
            String raw = s.substring(start, i);
            if ("null".equals(raw)) return null;
            if ("true".equals(raw)) return Boolean.TRUE;
            if ("false".equals(raw)) return Boolean.FALSE;
            return new BigDecimal(raw); // NumberFormatException is an IllegalArgumentException
        }

        private String string() {
            StringBuilder sb = new StringBuilder();
            i++;
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                if (i >= s.length()) break;
                char e = s.charAt(i++);
                switch (e) {
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        if (i + 4 > s.length()) throw bad();
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    case '"': case '\\': case '/': sb.append(e); break;
                    default: throw bad();
                }
            }
            throw bad();
        }

        /** Next character after white space, 0 at the end. */
        private char peek() {
            while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
            return i < s.length() ? s.charAt(i) : 0;
        }

        private IllegalArgumentException bad() {
            return new IllegalArgumentException("JSON không hợp lệ");
        }
    }
}
