package com.example.smartstudentid.wallet;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Online top-up orders as the bridge returns them. The app only creates orders and asks the bridge to put paid
 * orders on the card; whether an order is paid is decided by the bridge from the bank statement, never
 * by the app. The limits match the bridge so most mistakes are caught before a request is sent.
 */
public final class OnlineTopUp {

    public static final int MIN_AMOUNT = 10_000;
    public static final int MAX_AMOUNT = 5_000_000;
    public static final int AMOUNT_STEP = 1_000;

    public static final String AWAITING = "AWAITING_PAYMENT";
    public static final String PAID = "PAID";
    public static final String APPLYING = "APPLYING";
    public static final String APPLIED = "APPLIED";
    public static final String UNKNOWN = "UNKNOWN";
    public static final String EXPIRED = "EXPIRED";
    public static final String REFUNDING = "REFUNDING";
    public static final String REFUNDED = "REFUNDED";

    /** Same alphabet as the bridge: no 0/O/1/I so the id can be typed into a bank transfer. */
    private static final Pattern ORDER_ID = Pattern.compile("[A-HJ-NP-Z2-9]{12}");
    private static final String BANK_PAY_PATH = "/bank/pay?order=";
    private static final String SANDBOX_PAY_PATH = "/sandbox-bank/pay?order=";

    private OnlineTopUp() {
    }

    /** Null when the amount can be ordered, otherwise the reason in Vietnamese. */
    public static String validateAmount(long amount) {
        if (amount < MIN_AMOUNT) return "Số tiền nạp tối thiểu là 10.000 đ.";
        if (amount > MAX_AMOUNT) return "Mỗi lệnh nạp tối đa 5.000.000 đ.";
        if (amount % AMOUNT_STEP != 0) return "Số tiền nạp phải là bội số của 1.000 đ.";
        return null;
    }

    public static boolean isValidOrderId(String id) {
        return id != null && ORDER_ID.matcher(id).matches();
    }

    /**
     * The payment page of the order on the bridge, built from the bridge address the app already uses rather
     * than from a URL in the response, so a tampered response cannot send the student to another site.
     * Null when the id is not a well-formed order id.
     */
    public static String paymentPageUrl(String serverBaseUrl, String orderId, boolean realBank) {
        if (serverBaseUrl == null || serverBaseUrl.isEmpty() || !isValidOrderId(orderId)) return null;
        String base = serverBaseUrl.endsWith("/") ? serverBaseUrl.substring(0, serverBaseUrl.length() - 1) : serverBaseUrl;
        return base + (realBank ? BANK_PAY_PATH : SANDBOX_PAY_PATH) + orderId;
    }

    public static String statusLabel(String status) {
        if (AWAITING.equals(status)) return "Chờ thanh toán";
        if (PAID.equals(status)) return "Đã thanh toán – chờ nạp vào thẻ";
        if (APPLYING.equals(status)) return "Đang nạp vào thẻ";
        if (APPLIED.equals(status)) return "Đã nạp vào thẻ";
        if (UNKNOWN.equals(status)) return "Đang đối soát với thẻ";
        if (EXPIRED.equals(status)) return "Hết hạn, chưa thanh toán";
        if (REFUNDING.equals(status)) return "Đang hoàn tiền";
        if (REFUNDED.equals(status)) return "Đã hoàn tiền về ngân hàng";
        return "Không rõ trạng thái";
    }

    public static final class Order {
        public String orderId = "";
        public long amount;
        public String status = "";
        public long createdAt;
        public long expiresAt;
        public long paidAt;
        public long appliedAt;
        public String txRef = "";
        public String transferContent = "";
        public String payUrl = "";

        public boolean isAwaitingPayment() {
            return AWAITING.equals(status);
        }

        /** True when the order is paid by a real transfer, false for the test gateway. */
        public boolean isRealBank() {
            return payUrl != null && payUrl.startsWith(BANK_PAY_PATH);
        }

        /** The bridge only offers a payment page while the order waits and a way to pay is set up. */
        public boolean canOpenPaymentPage() {
            return isAwaitingPayment() && payUrl != null && !payUrl.isEmpty() && isValidOrderId(orderId);
        }
    }

    /** GET /api/wallet/topup-orders */
    public static final class Listing {
        public List<Order> orders = new ArrayList<>();
        public long pendingAmount;
        public int unknownCount;
        public boolean sandbox;

        /** Money paid but not on the card yet, including orders whose credit answer was lost. */
        public boolean needsClaim() {
            return pendingAmount > 0 || unknownCount > 0;
        }
    }

    public static final class AppliedOrder {
        public String orderId = "";
        public long amount;
        public String txRef = "";
        public boolean reconciled;
    }

    /** POST /api/wallet/topup-orders/claim */
    public static final class ClaimResult {
        public boolean ok;
        public String errorCode = "";
        public String message = "";
        public List<AppliedOrder> applied = new ArrayList<>();
        public long balanceAfter = -1;
        public long pendingAmount;
        public int unknownCount;

        public long appliedTotal() {
            long sum = 0;
            for (AppliedOrder a : applied) sum += a.amount;
            return sum;
        }

        public boolean isWrongPin() {
            return "WALLET_PIN_WRONG".equals(errorCode);
        }
    }

    private static final Gson GSON = new Gson();

    /** An empty listing when the body is not the expected JSON; orders with a malformed id are dropped. */
    public static Listing parseListing(String json) {
        Listing l = parse(json, Listing.class);
        if (l == null) return new Listing();
        List<Order> kept = new ArrayList<>();
        if (l.orders != null) {
            for (Order o : l.orders) {
                if (o != null && isValidOrderId(o.orderId) && o.amount > 0) kept.add(o);
            }
        }
        l.orders = kept;
        l.pendingAmount = Math.max(0, l.pendingAmount);
        l.unknownCount = Math.max(0, l.unknownCount);
        return l;
    }

    /** The order of a successful create response, or null. */
    public static Order parseCreatedOrder(String json) {
        CreateResponse r = parse(json, CreateResponse.class);
        if (r == null || !r.ok || r.order == null || !isValidOrderId(r.order.orderId)) return null;
        return r.order;
    }

    /** Null when the body is not the expected JSON. */
    public static ClaimResult parseClaim(String json) {
        ClaimResult r = parse(json, ClaimResult.class);
        if (r == null) return null;
        if (r.applied == null) r.applied = Collections.emptyList();
        if (r.errorCode == null) r.errorCode = "";
        if (r.message == null) r.message = "";
        return r;
    }

    private static final class CreateResponse {
        boolean ok;
        Order order;
    }

    private static <T> T parse(String json, Class<T> type) {
        if (json == null || json.trim().isEmpty()) return null;
        try {
            return GSON.fromJson(json, type);
        } catch (JsonParseException | IllegalStateException | NumberFormatException e) {
            return null;
        }
    }
}
