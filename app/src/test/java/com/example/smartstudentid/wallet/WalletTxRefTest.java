package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WalletTxRefTest {

    private static final long T = 1_765_000_000L;

    @Test
    public void paymentsInAdjacentSecondsWhoseAmountsSpillIntoTheTimeNoLongerShareAReference() {
        // old formula: ts*100 + amount/1000 gave the same FT for 150.000 at t and 50.000 at t+1
        assertNotEquals(WalletTxRef.of("CT070318", false, 150_000, T),
                WalletTxRef.of("CT070318", false, 50_000, T + 1));
    }

    @Test
    public void twoStudentsPayingTheSameAmountInTheSameSecondGetDifferentReferences() {
        assertNotEquals(WalletTxRef.of("CT070318", false, 20_000, T),
                WalletTxRef.of("CT070319", false, 20_000, T));
        assertNotEquals(WalletTxRef.of("CT070318", true, 20_000, T),
                WalletTxRef.of("CT070318", false, 20_000, T));
    }

    @Test
    public void theSameTransactionAlwaysGetsTheSameReferenceWhateverTheCaseOfTheStudentId() {
        assertEquals(WalletTxRef.of("CT070318", true, 50_000, T), WalletTxRef.of(" ct070318 ", true, 50_000, T));
    }

    @Test
    public void referencesAreFtAndTwelveDigitsEvenForTimesPastTwoToTheThirtyOne() {
        assertTrue(WalletTxRef.of("CT070318", false, 1_000, 0xFFFFFFFFL).matches("FT\\d{12}"));
        assertTrue(WalletTxRef.of(null, true, 50_000_000, 0L).matches("FT\\d{12}"));
    }

    @Test
    public void manyPaymentsOfOneStudentOverADayDoNotCollide() {
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int s = 0; s < 86_400; s += 7) {
            for (int k = 1; k <= 5; k++) {
                assertTrue(seen.add(WalletTxRef.of("CT070318", false, k * 10_000, T + s)));
            }
        }
    }
}
