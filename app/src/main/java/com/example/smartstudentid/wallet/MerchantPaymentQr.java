package com.example.smartstudentid.wallet;

import java.util.Locale;

/**
 * Payment QR shown at a campus point of sale: {@code SSPAY|1|<merchant code>|<merchant name>|<amount>|<note>}.
 * An empty amount means the payer types it, as with a static QR sticker at a counter; a filled amount is fixed by
 * the merchant. The bridge prints these codes on its admin page (Quản lý thẻ, QR thanh toán).
 * A QR made for one student's payment request has a seventh part, the request id; the bridge then charges the
 * request's merchant and amount, and only that student's card.
 */
public final class MerchantPaymentQr {

    public static final String PREFIX = "SSPAY|";
    private static final String VERSION = "1";
    private static final int MAX_NAME_LENGTH = 80;
    private static final int MAX_NOTE_LENGTH = 120;

    public final String merchantCode;
    public final String merchantName;
    /** 0 when the payer enters the amount. */
    public final int amount;
    public final String note;
    /** Empty for a shared QR; the payment request id otherwise. */
    public final String requestId;

    public MerchantPaymentQr(String merchantCode, String merchantName, int amount, String note, String requestId) {
        this.merchantCode = merchantCode;
        this.merchantName = merchantName;
        this.amount = amount;
        this.note = note;
        this.requestId = requestId != null ? requestId : "";
    }

    public boolean isRequest() {
        return !requestId.isEmpty();
    }

    public boolean hasFixedAmount() {
        return amount > 0;
    }

    /** The payment request in the QR, or null when the text is not a valid campus payment QR. */
    public static MerchantPaymentQr parse(String text) {
        if (text == null) return null;
        String[] parts = text.trim().split("\\|", -1);
        if ((parts.length != 6 && parts.length != 7) || !"SSPAY".equals(parts[0]) || !VERSION.equals(parts[1])) return null;
        String code = parts[2].trim();
        String name = parts[3].trim();
        String rawAmount = parts[4].trim();
        String note = parts[5].trim();
        String requestId = parts.length == 7 ? parts[6].trim() : "";
        if (parts.length == 7 && !requestId.matches("[A-Z0-9]{6,24}")) return null;
        if (!code.matches("[A-Z0-9_]{2,24}")) return null;
        if (name.isEmpty() || name.length() > MAX_NAME_LENGTH || note.length() > MAX_NOTE_LENGTH) return null;
        // Top-ups happen only at the finance counter; the bridge refuses a payment to it as well
        String lowerName = name.toLowerCase(Locale.ROOT);
        if (lowerName.contains("quầy") || lowerName.contains("tài vụ")) return null;
        int amount = 0;
        if (!rawAmount.isEmpty()) {
            if (!rawAmount.matches("[0-9]{1,9}")) return null;
            long value = Long.parseLong(rawAmount);
            if (WalletRules.debitAmountError(value) != null) return null;
            amount = (int) value;
        }
        // A request always has its amount set by the counter
        if (!requestId.isEmpty() && amount == 0) return null;
        return new MerchantPaymentQr(code, name, amount, note, requestId);
    }
}
