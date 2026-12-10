package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import com.example.smartstudentid.model.WalletTransactionRecord;

import org.junit.Test;

import java.util.Arrays;
import java.util.Calendar;
import java.util.List;
import java.util.TimeZone;

public class WalletMonthlySummaryTest {

    private static final TimeZone VN = TimeZone.getTimeZone("Asia/Ho_Chi_Minh");

    private static long at(int y, int m, int d, int h, int min, int sec) {
        Calendar c = Calendar.getInstance(VN);
        c.clear();
        c.set(y, m - 1, d, h, min, sec);
        return c.getTimeInMillis() / 1000L;
    }

    private static WalletTransactionRecord tx(boolean credit, int amount, long ts) {
        return new WalletTransactionRecord("CT070318", credit ? "CREDIT" : "DEBIT", amount, 0, 0,
                "", "", "", ts, "", true);
    }

    @Test
    public void onlyTheChosenMonthIsSummedNotTheWholeHistory() {
        List<WalletTransactionRecord> all = Arrays.asList(
                tx(true, 500_000, at(2026, 11, 3, 9, 0, 0)),
                tx(false, 30_000, at(2026, 12, 2, 12, 0, 0)),
                tx(true, 200_000, at(2026, 12, 5, 8, 0, 0)),
                tx(false, 20_000, at(2026, 12, 9, 18, 0, 0)));
        long now = at(2026, 12, 10, 11, 0, 0);
        WalletMonthlySummary dec = WalletMonthlySummary.of(all, 2026, 12, now, VN);
        assertEquals(200_000, dec.totalCredit);
        assertEquals(50_000, dec.totalDebit);
        WalletMonthlySummary nov = WalletMonthlySummary.of(all, 2026, 11, now, VN);
        assertEquals(500_000, nov.totalCredit);
        assertEquals(0, nov.totalDebit);
    }

    @Test
    public void monthEdgesFollowLocalTimeNotUtc() {
        // 00:30 on 1 Dec in Vietnam is still 30 Nov in UTC
        List<WalletTransactionRecord> all = Arrays.asList(
                tx(false, 10_000, at(2026, 12, 1, 0, 30, 0)),
                tx(false, 7_000, at(2026, 11, 30, 23, 59, 59)));
        long now = at(2026, 12, 10, 11, 0, 0);
        assertEquals(10_000, WalletMonthlySummary.of(all, 2026, 12, now, VN).totalDebit);
        assertEquals(7_000, WalletMonthlySummary.of(all, 2026, 11, now, VN).totalDebit);
    }

    @Test
    public void aTransactionWithoutATimeCountsInTheCurrentMonth() {
        long now = at(2026, 12, 10, 11, 0, 0);
        assertEquals(15_000, WalletMonthlySummary.of(Arrays.asList(tx(false, 15_000, 0L)), 2026, 12, now, VN).totalDebit);
        assertEquals(0, WalletMonthlySummary.of(null, 2026, 12, now, VN).totalDebit);
    }

    @Test
    public void steppingMonthsCrossesTheYear() {
        assertArrayEquals(new int[]{2025, 12}, WalletMonthlySummary.previous(2026, 1));
        assertArrayEquals(new int[]{2027, 1}, WalletMonthlySummary.next(2026, 12));
        assertArrayEquals(new int[]{2026, 12}, WalletMonthlySummary.monthOf(at(2026, 12, 31, 23, 59, 59), VN));
    }
}
