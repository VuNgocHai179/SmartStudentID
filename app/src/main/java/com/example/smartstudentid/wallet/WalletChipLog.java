package com.example.smartstudentid.wallet;

/**
 * Reads the wallet log on the chip (INS 0x33 on the wallet applet): [count 1B] then entries of 7 bytes,
 * newest first: [type 1B: 05 credit, 06 debit][00][INS 1B][timestamp 4B]. Used to learn whether a transaction
 * whose answer was lost reached the card.
 */
public final class WalletChipLog {

    public enum Outcome { APPLIED, NOT_APPLIED, UNKNOWN }

    static final int ENTRY_SIZE = 7;
    static final int MAX_ENTRIES = 10;
    private static final byte TYPE_CREDIT = 0x05;
    private static final byte TYPE_DEBIT = 0x06;

    private WalletChipLog() {
    }

    public static Outcome find(byte[] log, boolean credit, int timestamp) {
        if (log == null || log.length < 1) return Outcome.UNKNOWN;
        int count = log[0] & 0xFF;
        if (count > MAX_ENTRIES || log.length < 1 + count * ENTRY_SIZE) return Outcome.UNKNOWN;
        byte type = credit ? TYPE_CREDIT : TYPE_DEBIT;
        for (int i = 0; i < count; i++) {
            int p = 1 + i * ENTRY_SIZE;
            int ts = ((log[p + 3] & 0xFF) << 24) | ((log[p + 4] & 0xFF) << 16)
                    | ((log[p + 5] & 0xFF) << 8) | (log[p + 6] & 0xFF);
            if (log[p] == type && ts == timestamp) return Outcome.APPLIED;
        }
        return Outcome.NOT_APPLIED;
    }
}
