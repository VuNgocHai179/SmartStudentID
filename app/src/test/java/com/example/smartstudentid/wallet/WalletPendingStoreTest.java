package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.example.smartstudentid.model.WalletTransactionRecord;
import com.example.smartstudentid.security.InMemorySharedPreferences;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class WalletPendingStoreTest {

    private final InMemorySharedPreferences prefs = new InMemorySharedPreferences();

    private static WalletTransactionRecord tx(String sid, int amount, long ts, String state) {
        WalletTransactionRecord tx = new WalletTransactionRecord(sid, "DEBIT", amount, 100000, 100000 - amount,
                "TX" + ts, "Căng-tin", "", ts, state == null ? "sig" : "", false);
        tx.setSyncState(state);
        return tx;
    }

    @Test
    public void pendingTransactionsSurviveANewStoreOnTheSamePreferences() {
        new WalletPendingStore(prefs).add(tx("CT1", 20000, 100, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        List<WalletTransactionRecord> again = new WalletPendingStore(prefs).forStudent("ct1");
        assertEquals(1, again.size());
        assertEquals(WalletTransactionRecord.SYNC_PENDING_UPLOAD, again.get(0).getSyncState());
    }

    @Test
    public void flushSendsOnlyTheStudentsSignedReceiptsAndKeepsFailures() {
        WalletPendingStore store = new WalletPendingStore(prefs);
        store.add(tx("CT1", 10000, 100, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        store.add(tx("CT1", 20000, 200, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        store.add(tx("CT1", 30000, 300, WalletTransactionRecord.SYNC_PENDING_RECONCILE));
        store.add(tx("CT2", 40000, 400, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        List<Integer> sent = new ArrayList<>();
        int ok = store.flush("CT1", t -> {
            sent.add(t.getAmount());
            return t.getAmount() == 10000;
        });
        assertEquals(1, ok);
        Collections.sort(sent);
        assertEquals(Arrays.asList(10000, 20000), sent);
        assertEquals(2, store.forStudent("CT1").size());
        assertEquals(1, store.forStudent("CT2").size());
    }

    @Test
    public void mergeShowsPendingOnesAndForgetsThoseTheServerHas() {
        WalletPendingStore store = new WalletPendingStore(prefs);
        store.add(tx("CT1", 30000, 300, WalletTransactionRecord.SYNC_PENDING_RECONCILE));
        store.add(tx("CT1", 20000, 200, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        WalletTransactionRecord onServer = tx("CT1", 30000, 300, null);
        onServer.setVerifiedByServer(true);
        WalletTransactionRecord older = tx("CT1", 5000, 50, null);

        List<WalletTransactionRecord> merged = store.mergeWithServer("CT1", Arrays.asList(onServer, older));
        assertEquals(3, merged.size());
        assertEquals(300, merged.get(0).getTimestampSeconds());
        assertTrue(merged.get(0).isVerifiedByServer());
        assertEquals(200, merged.get(1).getTimestampSeconds());
        assertEquals(50, merged.get(2).getTimestampSeconds());
        assertEquals(1, store.forStudent("CT1").size());
    }

    @Test
    public void noAnswerFromTheServerStillShowsPendingOnes() {
        WalletPendingStore store = new WalletPendingStore(prefs);
        store.add(tx("CT1", 20000, 200, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        assertEquals(1, store.mergeWithServer("CT1", null).size());
        assertEquals(1, store.forStudent("CT1").size());
    }

    @Test
    public void addingTheSameTransactionTwiceKeepsOneAndTheStoreIsCapped() {
        WalletPendingStore store = new WalletPendingStore(prefs);
        store.add(tx("CT1", 20000, 200, WalletTransactionRecord.SYNC_PENDING_RECONCILE));
        store.add(tx("CT1", 20000, 200, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        assertEquals(1, store.forStudent("CT1").size());
        assertEquals(WalletTransactionRecord.SYNC_PENDING_UPLOAD, store.forStudent("CT1").get(0).getSyncState());
        for (int i = 0; i < WalletPendingStore.MAX_ENTRIES + 5; i++) {
            store.add(tx("CT1", 1000, 1000 + i, WalletTransactionRecord.SYNC_PENDING_UPLOAD));
        }
        assertEquals(WalletPendingStore.MAX_ENTRIES, store.forStudent("CT1").size());
        assertEquals(1000 + WalletPendingStore.MAX_ENTRIES + 4, store.forStudent("CT1").get(0).getTimestampSeconds());
    }
}
