package com.example.smartstudentid.wallet;

import com.example.smartstudentid.model.WalletTransactionRecord;

/** Limits and wording of the e-wallet screen, kept apart from the views so they can be tested. */
public final class WalletRules {

    public static final long MIN_DEBIT_VND = 1_000L;
    public static final long MAX_DEBIT_VND = 10_000_000L;
    public static final long DENOMINATION_STEP_VND = 1_000L;

    public static final String LOCKED_MESSAGE = "Ví điện tử đã bị khóa do nhập sai mã PIN Ví quá 3 lần. "
            + "Chọn \"Quên PIN Ví\" để tự đặt lại bằng thẻ và mã gửi về email, "
            + "hoặc mang thẻ đến quầy Tài vụ để cán bộ mở khóa.";

    public static final String STATUS_SUCCESS = "Thành công";
    public static final String STATUS_PENDING_UPLOAD = "Chờ đồng bộ máy chủ";
    public static final String STATUS_PENDING_RECONCILE = "Chờ đối soát";
    public static final String STATUS_UNVERIFIED = "Chưa xác thực chữ ký";

    private WalletRules() {
    }

    /** Why the amount cannot be paid, or null when it can. */
    public static String debitAmountError(long amount) {
        if (amount <= 0) return "Vui lòng nhập số tiền hợp lệ.";
        if (amount % DENOMINATION_STEP_VND != 0) return "Số tiền giao dịch phải là bội số của 1.000 đ.";
        if (amount < MIN_DEBIT_VND || amount > MAX_DEBIT_VND) {
            return "Hạn mức thanh toán từ 1.000 đ đến 10.000.000 đ cho mỗi giao dịch.";
        }
        return null;
    }

    public static boolean canAfford(long balance, long amount) {
        return amount > 0 && balance >= amount;
    }

    /** The status a receipt shows: only a transaction with a checked card signature and a server copy succeeded. */
    public static String statusLabel(WalletTransactionRecord tx) {
        if (tx == null) return STATUS_UNVERIFIED;
        if (WalletTransactionRecord.SYNC_PENDING_RECONCILE.equals(tx.getSyncState())) return STATUS_PENDING_RECONCILE;
        if (WalletTransactionRecord.SYNC_PENDING_UPLOAD.equals(tx.getSyncState())) return STATUS_PENDING_UPLOAD;
        return tx.isVerifiedByServer() ? STATUS_SUCCESS : STATUS_UNVERIFIED;
    }
}
