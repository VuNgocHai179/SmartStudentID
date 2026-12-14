package com.example.smartstudentid.wallet;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;

import java.util.ArrayList;
import java.util.List;

/**
 * Answers of the wallet account the server holds: the balance (GET /api/wallet/account) and the result of a
 * payment the card signed (POST /api/wallet/pay). The card keeps no balance, so these are the figures to show.
 */
public final class WalletPayment {

    private static final Gson GSON = new Gson();

    private WalletPayment() {
    }

    public static final class Result {
        public boolean ok;
        public String errorCode = "";
        public String message = "";
        public long amount;
        public long balanceBefore = -1;
        public long balanceAfter = -1;
        public String txRef = "";
        public String merchant = "";

        /** Wrong wallet PIN with tries left; a locked wallet comes as WALLET_LOCKED. */
        public boolean isWrongPin() {
            return "WALLET_PIN_WRONG".equals(errorCode);
        }
    }

    /** Null when the body is not the expected JSON; a success without a balance is not taken as one. */
    public static Result parse(String json) {
        Result r = parse(json, Result.class);
        if (r == null) return null;
        if (r.errorCode == null) r.errorCode = "";
        if (r.message == null) r.message = "";
        if (r.txRef == null) r.txRef = "";
        if (r.merchant == null) r.merchant = "";
        if (r.ok && r.balanceAfter < 0) r.ok = false;
        return r;
    }

    /** A payment the service counter asked this student for (GET /api/wallet/payment-requests). */
    public static final class PaymentRequest {
        public String requestId = "";
        public String merchantCode = "";
        public String merchantName = "";
        public int amount;
        public String note = "";
        public String status = "";
        public long createdAt;
        public long expiresAt;

        public MerchantPaymentQr toPayment() {
            return new MerchantPaymentQr(merchantCode, merchantName, amount, note, requestId);
        }
    }

    private static final class RequestList {
        List<PaymentRequest> requests;
    }

    /**
     * The open requests of an answer, skipping malformed ones; null when the body is not the expected JSON, so
     * a failed poll does not clear the list on screen.
     */
    public static List<PaymentRequest> parseRequests(String json) {
        RequestList list = parse(json, RequestList.class);
        if (list == null || list.requests == null) return null;
        List<PaymentRequest> out = new ArrayList<>();
        for (PaymentRequest r : list.requests) {
            if (r == null || r.requestId == null || !r.requestId.matches("[A-Z0-9]{6,24}")) continue;
            if (r.merchantCode == null || r.merchantCode.isEmpty() || r.amount <= 0) continue;
            if (!"PENDING".equals(r.status)) continue;
            if (r.merchantName == null || r.merchantName.isEmpty()) r.merchantName = r.merchantCode;
            if (r.note == null) r.note = "";
            out.add(r);
        }
        return out;
    }

    /** The balance of an account answer, or -1 when the body has none. */
    public static long parseBalance(String json) {
        Account a = parse(json, Account.class);
        return a != null && a.balance != null && a.balance >= 0 ? a.balance : -1L;
    }

    private static final class Account {
        Long balance;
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
