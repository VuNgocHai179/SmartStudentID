package com.example.smartstudentid.wallet;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;

import java.util.ArrayList;
import java.util.List;

/**
 * The balance the bridge keeps for the student, apart from the balance on the card, and the fees the finance office
 * asks the student to pay. The app only shows them and asks the bridge to pay; every amount and check is the bridge's.
 */
public final class StudentAccount {

    /** The bridge takes a payment without the card only after the card has confirmed the wallet PIN once. */
    public static final String PIN_NOT_SET = "ACCOUNT_PIN_NOT_SET";
    public static final String PIN_LOCKED = "ACCOUNT_PIN_LOCKED";
    public static final String PIN_WRONG = "WALLET_PIN_WRONG";

    public static final long MIN_TO_CARD = 10_000;
    public static final long MAX_TO_CARD = 10_000_000;

    private static final Gson GSON = new Gson();

    private StudentAccount() {
    }

    /** One movement of the account; money that left is negative. */
    public static final class Entry {
        public long amount;
        public String counterparty = "";
        public String description = "";
        public String txRef = "";
        public long at;
    }

    /** GET /api/wallet/account */
    public static final class State {
        public long balance;
        public boolean pinReady;
        public boolean sandbox;
        public List<Entry> entries = new ArrayList<>();
    }

    /** One fee of the student. */
    public static final class Invoice {
        public long id;
        public String title = "";
        public long amount;
        public String dueDate = "";
        public String status = "";
        public boolean overdue;
        public String method = "";
        public long paidAt;

        public boolean isOpen() {
            return "OPEN".equals(status);
        }

        /** "Hạn 30/01/2027", "Quá hạn 30/01/2027" or how it was paid. */
        public String statusLine() {
            if ("PAID".equals(status)) {
                return "Đã nộp bằng " + ("BANK".equals(method) ? "chuyển khoản" : "số dư tài khoản");
            }
            return (overdue ? "Quá hạn " : "Hạn ") + day(dueDate);
        }
    }

    /** The answer to a payment from the account. */
    public static final class Payment {
        public boolean ok;
        public String errorCode = "";
        public String message = "";
        public long amount;
        public String payee = "";
        public long balanceAfter = -1;
        public String txRef = "";
        public long paidAt;

        public boolean isWrongPin() {
            return PIN_WRONG.equals(errorCode);
        }

        /** The card has to confirm the PIN before the account can pay. */
        public boolean needsCard() {
            return PIN_NOT_SET.equals(errorCode) || PIN_LOCKED.equals(errorCode);
        }
    }

    /** Null when the body is not the expected JSON, so the screen keeps what it shows. */
    public static State parseState(String json) {
        State s = parse(json, State.class);
        if (s == null || !json.contains("\"balance\"")) return null;
        List<Entry> kept = new ArrayList<>();
        if (s.entries != null) {
            for (Entry e : s.entries) if (e != null && e.amount != 0) kept.add(e);
        }
        s.entries = kept;
        return s;
    }

    /** Null when the body is not the expected JSON. */
    public static List<Invoice> parseInvoices(String json) {
        InvoiceList l = parse(json, InvoiceList.class);
        if (l == null || l.invoices == null) return null;
        List<Invoice> kept = new ArrayList<>();
        for (Invoice i : l.invoices) if (i != null && i.id > 0 && i.amount > 0) kept.add(i);
        return kept;
    }

    /** Null when there was no readable answer: the payment may or may not have been made. */
    public static Payment parsePayment(String json) {
        Payment p = parse(json, Payment.class);
        if (p == null || (!p.ok && (p.errorCode == null || p.errorCode.isEmpty()))) return null;
        if (p.message == null) p.message = "";
        return p;
    }

    /** Why this much cannot move to the card, or null. */
    public static String toCardError(long amount, long accountBalance) {
        if (amount < MIN_TO_CARD) return "Số tiền chuyển tối thiểu là 10.000 đ.";
        if (amount > MAX_TO_CARD) return "Mỗi lần chuyển tối đa 10.000.000 đ.";
        if (amount % 1_000 != 0) return "Số tiền chuyển phải là bội số của 1.000 đ.";
        if (amount > accountBalance) return "Số dư tài khoản không đủ.";
        return null;
    }

    private static String day(String iso) {
        String[] p = iso == null ? new String[0] : iso.split("-");
        return p.length == 3 ? p[2] + "/" + p[1] + "/" + p[0] : "--";
    }

    private static final class InvoiceList {
        List<Invoice> invoices;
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
