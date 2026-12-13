package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.smartstudentid.model.WalletTransactionRecord;

import org.junit.Test;

public class WalletRulesTest {

    private static WalletTransactionRecord tx(boolean verified, String syncState) {
        WalletTransactionRecord tx = new WalletTransactionRecord("CT070318", "DEBIT", 20000, 100000, 80000,
                "TX1", "Căng-tin", "Cơm", 1_765_000_000L, "ab", verified);
        tx.setSyncState(syncState);
        return tx;
    }

    @Test
    public void aBalanceEqualToTheAmountIsEnoughButOneDongLessIsNot() {
        assertTrue(WalletRules.canAfford(20000, 20000));
        assertFalse(WalletRules.canAfford(19999, 20000));
        assertFalse(WalletRules.canAfford(0, 0));
    }

    @Test
    public void debitLimits() {
        assertNull(WalletRules.debitAmountError(1000));
        assertNull(WalletRules.debitAmountError(10_000_000));
        assertNotNull(WalletRules.debitAmountError(0));
        assertNotNull(WalletRules.debitAmountError(10_001_000));
        assertNotNull(WalletRules.debitAmountError(1500));
    }

    @Test
    public void onlyASignedAndStoredTransactionIsShownAsSuccessful() {
        assertEquals(WalletRules.STATUS_SUCCESS, WalletRules.statusLabel(tx(true, null)));
        assertEquals(WalletRules.STATUS_UNVERIFIED, WalletRules.statusLabel(tx(false, null)));
        assertEquals(WalletRules.STATUS_PENDING_UPLOAD,
                WalletRules.statusLabel(tx(true, WalletTransactionRecord.SYNC_PENDING_UPLOAD)));
        assertEquals(WalletRules.STATUS_PENDING_RECONCILE,
                WalletRules.statusLabel(tx(false, WalletTransactionRecord.SYNC_PENDING_RECONCILE)));
        assertEquals(WalletRules.STATUS_UNVERIFIED, WalletRules.statusLabel(null));
    }

    @Test
    public void theLockMessageSendsTheStudentToTheCounterWithoutMentioningThePuk() {
        assertFalse("students never handle the PUK", WalletRules.LOCKED_MESSAGE.contains("PUK"));
        assertTrue(WalletRules.LOCKED_MESSAGE.contains("cán bộ mở khóa"));
        assertTrue(WalletRules.LOCKED_MESSAGE.contains("quầy Tài vụ"));
    }
}
