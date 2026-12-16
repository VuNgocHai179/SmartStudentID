package com.example.smartstudentid.wallet;

import android.content.SharedPreferences;

import com.example.smartstudentid.model.WalletTransactionRecord;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Transactions the card has applied but the server has not recorded yet, kept in the encrypted preferences so a
 * restart does not lose them. PENDING_UPLOAD entries carry the card's signed receipt and are sent again;
 * PENDING_RECONCILE entries were confirmed from the chip log without a receipt and stay until the server lists them.
 */
public class WalletPendingStore {

    static final String KEY = "wallet_pending_transactions";
    static final int MAX_ENTRIES = 50;

    /** Sends one transaction to the server; true when the server stored it. */
    public interface Uploader {
        boolean upload(WalletTransactionRecord tx);
    }

    private final SharedPreferences prefs;
    private final Gson gson = new Gson();

    public WalletPendingStore(SharedPreferences prefs) {
        this.prefs = prefs;
    }

    public synchronized void add(WalletTransactionRecord tx) {
        if (tx == null || tx.getStudentId() == null || tx.getStudentId().trim().isEmpty()) return;
        List<WalletTransactionRecord> all = readAll();
        String key = keyOf(tx);
        all.removeIf(t -> keyOf(t).equals(key));
        all.add(0, tx);
        while (all.size() > MAX_ENTRIES) all.remove(all.size() - 1);
        writeAll(all);
    }

    public synchronized List<WalletTransactionRecord> forStudent(String studentId) {
        List<WalletTransactionRecord> out = new ArrayList<>();
        for (WalletTransactionRecord tx : readAll()) {
            if (sameStudent(tx, studentId)) out.add(tx);
        }
        return out;
    }

    /** Sends the signed receipts of the student again and forgets those the server stored. Returns how many. */
    public synchronized int flush(String studentId, Uploader uploader) {
        List<WalletTransactionRecord> all = readAll();
        int sent = 0;
        for (Iterator<WalletTransactionRecord> it = all.iterator(); it.hasNext(); ) {
            WalletTransactionRecord tx = it.next();
            if (!sameStudent(tx, studentId)
                    || !WalletTransactionRecord.SYNC_PENDING_UPLOAD.equals(tx.getSyncState())) {
                continue;
            }
            if (uploader.upload(tx)) {
                it.remove();
                sent++;
            }
        }
        if (sent > 0) writeAll(all);
        return sent;
    }

    /**
     * The history to show: the server's list plus the student's pending transactions it does not hold yet, newest
     * first. Pending transactions the server already lists are forgotten. A null server list (no answer) keeps
     * everything and shows only the pending ones.
     */
    public synchronized List<WalletTransactionRecord> mergeWithServer(String studentId,
                                                                    List<WalletTransactionRecord> serverList) {
        List<WalletTransactionRecord> merged = new ArrayList<>();
        Set<String> onServer = new HashSet<>();
        if (serverList != null) {
            for (WalletTransactionRecord tx : serverList) {
                if (tx == null) continue;
                merged.add(tx);
                onServer.add(keyOf(tx));
            }
        }
        List<WalletTransactionRecord> all = readAll();
        boolean changed = false;
        for (Iterator<WalletTransactionRecord> it = all.iterator(); it.hasNext(); ) {
            WalletTransactionRecord tx = it.next();
            if (!sameStudent(tx, studentId)) continue;
            if (onServer.contains(keyOf(tx))) {
                it.remove();
                changed = true;
            } else {
                merged.add(tx);
            }
        }
        if (changed) writeAll(all);
        merged.sort(Comparator.comparingLong(WalletTransactionRecord::getTimestampSeconds).reversed());
        return merged;
    }

    static String keyOf(WalletTransactionRecord tx) {
        String sid = tx.getStudentId() != null ? tx.getStudentId().trim().toLowerCase(Locale.ROOT) : "";
        String type = tx.isCredit() ? "CREDIT" : "DEBIT";
        return sid + "|" + type + "|" + tx.getAmount() + "|" + tx.getTimestampSeconds();
    }

    private static boolean sameStudent(WalletTransactionRecord tx, String studentId) {
        return studentId != null && tx.getStudentId() != null
                && tx.getStudentId().trim().equalsIgnoreCase(studentId.trim());
    }

    private List<WalletTransactionRecord> readAll() {
        String raw = prefs.getString(KEY, null);
        if (raw == null || raw.isEmpty()) return new ArrayList<>();
        try {
            Type type = new TypeToken<ArrayList<WalletTransactionRecord>>() {}.getType();
            List<WalletTransactionRecord> list = gson.fromJson(raw, type);
            return list != null ? list : new ArrayList<>();
        } catch (RuntimeException e) {
            return new ArrayList<>();
        }
    }

    private void writeAll(List<WalletTransactionRecord> all) {
        prefs.edit().putString(KEY, gson.toJson(all)).apply();
    }
}
