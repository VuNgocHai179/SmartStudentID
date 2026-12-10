package com.example.smartstudentid.wallet;

import com.example.smartstudentid.model.WalletTransactionRecord;

import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;

/** Money in and out of the wallet during one calendar month. */
public final class WalletMonthlySummary {

    public final int year;
    /** 1 to 12. */
    public final int month;
    public final long totalCredit;
    public final long totalDebit;

    private WalletMonthlySummary(int year, int month, long totalCredit, long totalDebit) {
        this.year = year;
        this.month = month;
        this.totalCredit = totalCredit;
        this.totalDebit = totalDebit;
    }

    /**
     * Sums the transactions whose time falls in the given month of {@code zone}. A transaction without a time
     * (timestamp 0, just made) counts as happening at {@code nowSeconds}.
     */
    public static WalletMonthlySummary of(List<WalletTransactionRecord> transactions, int year, int month,
                                          long nowSeconds, TimeZone zone) {
        long credit = 0L;
        long debit = 0L;
        if (transactions != null) {
            Calendar cal = Calendar.getInstance(zone);
            for (WalletTransactionRecord tx : transactions) {
                if (tx == null || tx.getAmount() <= 0) continue;
                long ts = tx.getTimestampSeconds() > 0 ? tx.getTimestampSeconds() : nowSeconds;
                cal.setTimeInMillis(ts * 1000L);
                if (cal.get(Calendar.YEAR) != year || cal.get(Calendar.MONTH) + 1 != month) continue;
                if (tx.isCredit()) {
                    credit += tx.getAmount();
                } else {
                    debit += tx.getAmount();
                }
            }
        }
        return new WalletMonthlySummary(year, month, credit, debit);
    }

    /** {year, month} of the month before; month is 1 to 12. */
    public static int[] previous(int year, int month) {
        return month <= 1 ? new int[]{year - 1, 12} : new int[]{year, month - 1};
    }

    /** {year, month} of the month after; month is 1 to 12. */
    public static int[] next(int year, int month) {
        return month >= 12 ? new int[]{year + 1, 1} : new int[]{year, month + 1};
    }

    /** {year, month} that {@code nowSeconds} falls in. */
    public static int[] monthOf(long nowSeconds, TimeZone zone) {
        Calendar cal = Calendar.getInstance(zone);
        cal.setTimeInMillis(nowSeconds * 1000L);
        return new int[]{cal.get(Calendar.YEAR), cal.get(Calendar.MONTH) + 1};
    }
}
