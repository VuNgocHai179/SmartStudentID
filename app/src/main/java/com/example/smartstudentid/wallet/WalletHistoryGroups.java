package com.example.smartstudentid.wallet;

import com.example.smartstudentid.model.WalletTransactionRecord;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

/** Splits the transaction history into days: "Hôm nay", "Hôm qua", then dd/MM/yyyy. */
public final class WalletHistoryGroups {

    public static final String TODAY = "Hôm nay";
    public static final String YESTERDAY = "Hôm qua";

    public static final class Group {
        public final String label;
        public final List<WalletTransactionRecord> items;

        Group(String label, List<WalletTransactionRecord> items) {
            this.label = label;
            this.items = Collections.unmodifiableList(items);
        }
    }

    private WalletHistoryGroups() {
    }

    /**
     * Groups transactions by calendar day in {@code zone}, keeping their order: the input is newest first, so the
     * groups are too. A transaction without a time (timestamp 0, just made) belongs to today.
     */
    public static List<Group> byDay(List<WalletTransactionRecord> transactions, long nowSeconds, TimeZone zone) {
        Map<Long, List<WalletTransactionRecord>> days = new LinkedHashMap<>();
        Map<Long, String> labels = new LinkedHashMap<>();
        if (transactions != null) {
            for (WalletTransactionRecord tx : transactions) {
                if (tx == null) continue;
                long ts = tx.getTimestampSeconds() > 0 ? tx.getTimestampSeconds() : nowSeconds;
                long key = dayKey(ts, zone);
                List<WalletTransactionRecord> bucket = days.get(key);
                if (bucket == null) {
                    bucket = new ArrayList<>();
                    days.put(key, bucket);
                    labels.put(key, dayLabel(ts, nowSeconds, zone));
                }
                bucket.add(tx);
            }
        }
        List<Group> groups = new ArrayList<>();
        for (Map.Entry<Long, List<WalletTransactionRecord>> e : days.entrySet()) {
            groups.add(new Group(labels.get(e.getKey()), e.getValue()));
        }
        return groups;
    }

    public static String dayLabel(long timestampSeconds, long nowSeconds, TimeZone zone) {
        long day = dayKey(timestampSeconds, zone);
        Calendar today = Calendar.getInstance(zone);
        today.setTimeInMillis(nowSeconds * 1000L);
        if (day == dayKey(today)) return TODAY;
        today.add(Calendar.DAY_OF_MONTH, -1);
        if (day == dayKey(today)) return YESTERDAY;
        Calendar cal = Calendar.getInstance(zone);
        cal.setTimeInMillis(timestampSeconds * 1000L);
        return String.format(Locale.US, "%02d/%02d/%04d",
                cal.get(Calendar.DAY_OF_MONTH), cal.get(Calendar.MONTH) + 1, cal.get(Calendar.YEAR));
    }

    private static long dayKey(long timestampSeconds, TimeZone zone) {
        Calendar cal = Calendar.getInstance(zone);
        cal.setTimeInMillis(timestampSeconds * 1000L);
        return dayKey(cal);
    }

    private static long dayKey(Calendar cal) {
        return cal.get(Calendar.YEAR) * 10_000L + (cal.get(Calendar.MONTH) + 1) * 100L + cal.get(Calendar.DAY_OF_MONTH);
    }
}
