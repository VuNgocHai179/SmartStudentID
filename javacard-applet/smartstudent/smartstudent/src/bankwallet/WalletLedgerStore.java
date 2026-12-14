package bankwallet;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Signs payment approvals and keeps a 10-entry log of them. The chip has no balance: the server holds
 * the account and debits it only after checking the signature of INS 0x44 over its own one-time nonce.
 */
class WalletLedgerStore {

    /** 50,000,000 VND, the largest payment the chip approves, as a 4-byte big-endian value. */
    private static final byte[] MAX_PAYMENT_AMOUNT = new byte[]{
            (byte) 0x02, (byte) 0xFA, (byte) 0xF0, (byte) 0x80
    };

    private final byte[] txLogBuffer;
    private byte logHeadIndex;
    private byte logCount;

    WalletLedgerStore() {
        txLogBuffer = new byte[(short) (WalletConstants.MAX_LOG_ENTRIES * WalletConstants.LOG_ENTRY_SIZE)];
        logHeadIndex = (byte) 0;
        logCount = (byte) 0;
    }

    /**
     * INS 0x44: data = amount(4) || timestamp(4) || nonce(16) || merchant code(1..16). Answers the
     * RSA signature over [0x44] || data. The PIN entry is used up first, so each VERIFY approves once.
     */
    void handleAuthorizePayment(APDU apdu, WalletPinCrypto pinCrypto, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = WalletPinCrypto.receiveAll(apdu);
        short merchantLen = (short) (dataLen - WalletConstants.PAYMENT_FIXED_SIZE);
        if (dataLen != apdu.getIncomingLength()
                || merchantLen < (short) 1 || merchantLen > WalletConstants.MERCHANT_CODE_MAX) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (!isValidAmount(buffer, ISO7816.OFFSET_CDATA)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        pinCrypto.consumeTransactionAuthorization();
        transientBuffer[0] = WalletConstants.INS_AUTHORIZE_PAYMENT;
        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, transientBuffer, (short) 1, dataLen);

        JCSystem.beginTransaction();
        appendLogInTransaction(buffer, ISO7816.OFFSET_CDATA);
        JCSystem.commitTransaction();

        short sigLen = pinCrypto.signRsa(transientBuffer, (short) 0, (short) (dataLen + 1), buffer, (short) 0);
        Util.arrayFillNonAtomic(transientBuffer, (short) 0, (short) (dataLen + 1), (byte) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }

    void handleGetTxLog(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short outOffset = (short) 0;
        buffer[outOffset++] = logCount;

        for (byte i = (byte) 0; i < logCount; i++) {
            short idx = (short) ((logHeadIndex - 1 - i + WalletConstants.MAX_LOG_ENTRIES)
                    % WalletConstants.MAX_LOG_ENTRIES);
            short srcPos = (short) (idx * WalletConstants.LOG_ENTRY_SIZE);
            Util.arrayCopyNonAtomic(txLogBuffer, srcPos, buffer, outOffset, WalletConstants.LOG_ENTRY_SIZE);
            outOffset += WalletConstants.LOG_ENTRY_SIZE;
        }

        apdu.setOutgoingAndSend((short) 0, outOffset);
    }

    /** Stores [PAYMENT][amount 4][timestamp 4] taken from the command data. */
    private void appendLogInTransaction(byte[] dataBuf, short dataOffset) {
        short destPos = (short) (logHeadIndex * WalletConstants.LOG_ENTRY_SIZE);
        txLogBuffer[destPos] = WalletConstants.LOG_TYPE_PAYMENT;
        Util.arrayCopy(dataBuf, dataOffset, txLogBuffer, (short) (destPos + 1), (short) 8);

        logHeadIndex = (byte) ((logHeadIndex + 1) % WalletConstants.MAX_LOG_ENTRIES);
        if (logCount < WalletConstants.MAX_LOG_ENTRIES) {
            logCount++;
        }
    }

    /** 1 .. 50,000,000 as a 4-byte big-endian value. */
    private boolean isValidAmount(byte[] buf, short offset) {
        if ((buf[offset] & (byte) 0x80) != (byte) 0) {
            return false;
        }
        if (buf[offset] == (byte) 0 && buf[(short) (offset + 1)] == (byte) 0
                && buf[(short) (offset + 2)] == (byte) 0 && buf[(short) (offset + 3)] == (byte) 0) {
            return false;
        }
        for (short i = (short) 0; i < (short) 4; i++) {
            short v = (short) (buf[(short) (offset + i)] & 0xFF);
            short c = (short) (MAX_PAYMENT_AMOUNT[i] & 0xFF);
            if (v < c) {
                return true;
            }
            if (v > c) {
                return false;
            }
        }
        return true;
    }
}
