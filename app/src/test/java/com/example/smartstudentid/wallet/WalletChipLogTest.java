package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class WalletChipLogTest {

    private static byte[] log(int[]... entries) {
        byte[] out = new byte[1 + entries.length * 7];
        out[0] = (byte) entries.length;
        for (int i = 0; i < entries.length; i++) {
            int p = 1 + i * 7;
            int type = entries[i][0];
            int ts = entries[i][1];
            out[p] = (byte) type;
            out[p + 2] = (byte) (type == 0x05 ? 0x40 : 0x41);
            out[p + 3] = (byte) (ts >>> 24);
            out[p + 4] = (byte) (ts >>> 16);
            out[p + 5] = (byte) (ts >>> 8);
            out[p + 6] = (byte) ts;
        }
        return out;
    }

    @Test
    public void findsADebitByItsTimestamp() {
        byte[] data = log(new int[]{0x06, 1_765_000_123}, new int[]{0x05, 1_764_000_000});
        assertEquals(WalletChipLog.Outcome.APPLIED, WalletChipLog.find(data, false, 1_765_000_123));
    }

    @Test
    public void aCreditWithTheSameTimestampIsNotTheDebit() {
        byte[] data = log(new int[]{0x05, 1_765_000_123});
        assertEquals(WalletChipLog.Outcome.NOT_APPLIED, WalletChipLog.find(data, false, 1_765_000_123));
        assertEquals(WalletChipLog.Outcome.APPLIED, WalletChipLog.find(data, true, 1_765_000_123));
    }

    @Test
    public void anEmptyLogMeansTheCardNeverAppliedIt() {
        assertEquals(WalletChipLog.Outcome.NOT_APPLIED, WalletChipLog.find(new byte[]{0}, false, 42));
    }

    @Test
    public void timestampsAboveTwoToThe31stStillMatch() {
        int ts = 0xF0000001;
        assertEquals(WalletChipLog.Outcome.APPLIED, WalletChipLog.find(log(new int[]{0x06, ts}), false, ts));
    }

    @Test
    public void aShortOrMissingLogIsUnknown() {
        assertEquals(WalletChipLog.Outcome.UNKNOWN, WalletChipLog.find(null, false, 1));
        assertEquals(WalletChipLog.Outcome.UNKNOWN, WalletChipLog.find(new byte[0], false, 1));
        assertEquals(WalletChipLog.Outcome.UNKNOWN, WalletChipLog.find(new byte[]{2, 6, 0, 0x41}, false, 1));
        assertEquals(WalletChipLog.Outcome.UNKNOWN, WalletChipLog.find(new byte[]{(byte) 0xFF}, false, 1));
    }
}
