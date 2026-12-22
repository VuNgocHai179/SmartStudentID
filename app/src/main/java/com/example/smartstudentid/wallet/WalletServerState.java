package com.example.smartstudentid.wallet;

import androidx.annotation.Nullable;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * The wallet as the bridge last confirmed it from the card: the balance and the id of the newest transaction.
 * The wallet screen polls it so that a payment the card made away from the phone, such as on the POS, shows at once.
 */
public final class WalletServerState {

    public final String studentId;
    public final int balance;
    public final long lastTxId;

    public WalletServerState(String studentId, int balance, long lastTxId) {
        this.studentId = studentId;
        this.balance = balance;
        this.lastTxId = lastTxId;
    }

    /** The answer of GET /api/wallet/state, or null when it is missing or malformed. */
    @Nullable
    public static WalletServerState parse(@Nullable String json) {
        if (json == null || json.trim().isEmpty()) return null;
        try {
            JsonObject o = JsonParser.parseString(json).getAsJsonObject();
            if (!o.has("studentId") || !o.has("balance") || !o.has("lastTxId")) return null;
            int balance = o.get("balance").getAsInt();
            long lastTxId = o.get("lastTxId").getAsLong();
            if (balance < 0 || lastTxId < 0) return null;
            return new WalletServerState(o.get("studentId").getAsString(), balance, lastTxId);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** What the screen should do with a fresh state. */
    public static final class Decision {
        /** Show this balance; false keeps the one on screen. */
        public final boolean adoptBalance;
        /** A transaction was added since the last poll: load the history again. */
        public final boolean reloadHistory;

        Decision(boolean adoptBalance, boolean reloadHistory) {
            this.adoptBalance = adoptBalance;
            this.reloadHistory = reloadHistory;
        }
    }

    /**
     * lastSeenTxId is the newest id the screen already knows, or -1 before the first poll. While a receipt of
     * this phone still waits to reach the bridge, the bridge's balance is older than the card's, so it is not shown.
     */
    public Decision decide(String currentStudentId, long lastSeenTxId, int shownBalance, int pendingReceipts) {
        if (studentId == null || !studentId.equalsIgnoreCase(currentStudentId)) {
            return new Decision(false, false);
        }
        boolean reload = lastSeenTxId >= 0 && lastTxId != lastSeenTxId;
        boolean adopt = pendingReceipts == 0 && balance != shownBalance;
        return new Decision(adopt, reload);
    }
}
