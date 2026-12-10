package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;

import com.example.smartstudentid.model.WalletTransactionRecord;

import org.junit.Test;

import java.util.Arrays;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;

public class WalletHistoryGroupsTest {

    private static final TimeZone VN = TimeZone.getTimeZone("Asia/Ho_Chi_Minh");

    private static long at(int y, int m, int d, int h, int min) {
        Calendar c = Calendar.getInstance(VN);
        c.clear();
        c.set(y, m - 1, d, h, min, 0);
        return c.getTimeInMillis() / 1000L;
    }

    private static WalletTransactionRecord tx(String ref, long ts) {
        return new WalletTransactionRecord("CT070318", "DEBIT", 10_000, 0, 0, ref, "", "", ts, "", true);
    }

    @Test
    public void historyIsSplitIntoTodayYesterdayAndDatedDaysInOrder() {
        long now = at(2026, 12, 10, 9, 0);
        List<WalletHistoryGroups.Group> groups = WalletHistoryGroups.byDay(Arrays.asList(
                tx("a", at(2026, 12, 10, 8, 0)),
                tx("b", at(2026, 12, 10, 0, 1)),
                tx("c", at(2026, 12, 9, 23, 59)),
                tx("d", at(2026, 12, 2, 12, 0)),
                tx("e", at(2026, 12, 2, 7, 0))), now, VN);
        assertEquals(3, groups.size());
        assertEquals("Hôm nay", groups.get(0).label);
        assertEquals(2, groups.get(0).items.size());
        assertEquals("Hôm qua", groups.get(1).label);
        assertEquals("c", groups.get(1).items.get(0).getTxRef());
        assertEquals("02/12/2026", groups.get(2).label);
        assertEquals("e", groups.get(2).items.get(1).getTxRef());
    }

    @Test
    public void yesterdayWorksAcrossNewYearAndATimelessTransactionIsToday() {
        long now = at(2027, 1, 1, 0, 5);
        assertEquals("Hôm qua", WalletHistoryGroups.dayLabel(at(2026, 12, 31, 23, 50), now, VN));
        assertEquals("30/12/2026", WalletHistoryGroups.dayLabel(at(2026, 12, 30, 23, 50), now, VN));
        List<WalletHistoryGroups.Group> groups = WalletHistoryGroups.byDay(Arrays.asList(tx("x", 0L)), now, VN);
        assertEquals("Hôm nay", groups.get(0).label);
        assertEquals(0, WalletHistoryGroups.byDay(null, now, VN).size());
    }
}
