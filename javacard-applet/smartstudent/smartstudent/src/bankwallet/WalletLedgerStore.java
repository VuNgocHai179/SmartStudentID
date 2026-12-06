package bankwallet;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Manages the on-card e-wallet balance (4-byte big-endian VND) with 50,000,000 VND
 * cap, atomic balance updates, dedicated 10-entry circular financial log, and
 * canonical 13-byte RSA-1024 transaction receipts.
 */
class WalletLedgerStore {

    // 50,000,000 VND cap in big-endian unsigned 32-bit format
    private static final byte[] MAX_WALLET_BALANCE = new byte[]{
            (byte) 0x02, (byte) 0xFA, (byte) 0xF0, (byte) 0x80
    };

    // Initial balance: 500,000 VND
    private final byte[] walletBalance;

    // Dedicated circular log for financial operations (10 entries x 7 bytes)
    private final byte[] txLogBuffer;
    private byte logHeadIndex;
    private byte logCount;

    WalletLedgerStore() {
        walletBalance = new byte[]{(byte) 0x00, (byte) 0x07, (byte) 0xA1, (byte) 0x20};
        txLogBuffer = new byte[(short) (WalletConstants.MAX_LOG_ENTRIES * WalletConstants.LOG_ENTRY_SIZE)];
        logHeadIndex = (byte) 0;
        logCount = (byte) 0;
    }

    void handleGetBalance(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        Util.arrayCopyNonAtomic(walletBalance, (short) 0, buffer, (short) 0, (short) 4);
        apdu.setOutgoingAndSend((short) 0, (short) 4);
    }

    /**
     * Top-up: [amount 4B][timestamp 4B][issuer signature 128B]. The signature covers the challenge from
     * INS 0x43 with amount and timestamp, so only the issuer can add money and each approval works once.
     */
    void handleCredit(APDU apdu, WalletPinCrypto pinCrypto, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = WalletPinCrypto.receiveAll(apdu);
        if (dataLen != (short) (8 + WalletConstants.RSA_1024_BLOCK_SIZE) || dataLen != apdu.getIncomingLength()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        pinCrypto.requireIssuerCreditSignature(buffer, ISO7816.OFFSET_CDATA, (short) (ISO7816.OFFSET_CDATA + 8),
                transientBuffer, (short) 48);
        if (isNonPositiveAmount(buffer, ISO7816.OFFSET_CDATA)) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

        short carry = (short) 0;
        for (byte i = (byte) 3; i >= (byte) 0; i--) {
            short sum = (short) ((walletBalance[i] & 0xFF)
                    + (buffer[(short) (ISO7816.OFFSET_CDATA + i)] & 0xFF)
                    + carry);
            transientBuffer[i] = (byte) (sum & 0xFF);
            carry = (short) ((sum >> 8) & 0x01);
        }
        if (carry != (short) 0
                || (transientBuffer[0] & (byte) 0x80) != (byte) 0
                || exceedsMaxWalletBalance(transientBuffer)) {
            ISOException.throwIt(ISO7816.SW_FILE_FULL);
        }

        transientBuffer[16] = (byte) 0x00;
        transientBuffer[17] = WalletConstants.INS_WALLET_CREDIT;
        Util.arrayCopyNonAtomic(buffer, (short) (ISO7816.OFFSET_CDATA + 4), transientBuffer, (short) 18, (short) 4);

        pinCrypto.consumeTransactionAuthorization();
        JCSystem.beginTransaction();
        Util.arrayCopy(transientBuffer, (short) 0, walletBalance, (short) 0, (short) 4);
        appendLogInTransaction(WalletConstants.LOG_TYPE_CREDIT, transientBuffer, (short) 16);
        JCSystem.commitTransaction();

        signCanonicalWalletReceipt(apdu, pinCrypto, WalletConstants.INS_WALLET_CREDIT, buffer, transientBuffer);
    }

    void handleDebit(APDU apdu, WalletPinCrypto pinCrypto, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen < (short) 8) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (isNonPositiveAmount(buffer, ISO7816.OFFSET_CDATA)) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }

        for (byte i = (byte) 0; i < (byte) 4; i++) {
            short balByte = (short) (walletBalance[i] & 0xFF);
            short amtByte = (short) (buffer[(short) (ISO7816.OFFSET_CDATA + i)] & 0xFF);
            if (balByte < amtByte) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            } else if (balByte > amtByte) {
                break;
            }
        }

        short borrow = (short) 0;
        for (byte i = (byte) 3; i >= (byte) 0; i--) {
            short diff = (short) ((walletBalance[i] & 0xFF)
                    - (buffer[(short) (ISO7816.OFFSET_CDATA + i)] & 0xFF)
                    - borrow);
            if (diff < (short) 0) {
                diff += (short) 256;
                borrow = (short) 1;
            } else {
                borrow = (short) 0;
            }
            transientBuffer[i] = (byte) (diff & 0xFF);
        }

        transientBuffer[16] = (byte) 0x00;
        transientBuffer[17] = WalletConstants.INS_WALLET_DEBIT;
        Util.arrayCopyNonAtomic(buffer, (short) (ISO7816.OFFSET_CDATA + 4), transientBuffer, (short) 18, (short) 4);

        pinCrypto.consumeTransactionAuthorization();
        JCSystem.beginTransaction();
        Util.arrayCopy(transientBuffer, (short) 0, walletBalance, (short) 0, (short) 4);
        appendLogInTransaction(WalletConstants.LOG_TYPE_DEBIT, transientBuffer, (short) 16);
        JCSystem.commitTransaction();

        signCanonicalWalletReceipt(apdu, pinCrypto, WalletConstants.INS_WALLET_DEBIT, buffer, transientBuffer);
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

    private void appendLogInTransaction(byte actionType, byte[] dataBuf, short dataOffset) {
        short destPos = (short) (logHeadIndex * WalletConstants.LOG_ENTRY_SIZE);
        txLogBuffer[destPos] = actionType;
        Util.arrayCopy(dataBuf, dataOffset, txLogBuffer, (short) (destPos + 1), (short) 6);

        logHeadIndex = (byte) ((logHeadIndex + 1) % WalletConstants.MAX_LOG_ENTRIES);
        if (logCount < WalletConstants.MAX_LOG_ENTRIES) {
            logCount++;
        }
    }

    private void signCanonicalWalletReceipt(APDU apdu, WalletPinCrypto pinCrypto,
                                            byte insCode, byte[] apduBuffer, byte[] transientBuffer) {
        // Canonical 13-byte receipt: [INS 1B][Amount 4B][NewBalance 4B][Timestamp 4B]
        transientBuffer[32] = insCode;
        Util.arrayCopyNonAtomic(apduBuffer, ISO7816.OFFSET_CDATA, transientBuffer, (short) 33, (short) 4);
        Util.arrayCopyNonAtomic(walletBalance, (short) 0, transientBuffer, (short) 37, (short) 4);
        Util.arrayCopyNonAtomic(apduBuffer, (short) (ISO7816.OFFSET_CDATA + 4), transientBuffer, (short) 41, (short) 4);

        short sigLen = pinCrypto.signRsa(transientBuffer, (short) 32, (short) 13, apduBuffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }

    private boolean exceedsMaxWalletBalance(byte[] balBuf) {
        for (byte i = (byte) 0; i < (byte) 4; i++) {
            short val = (short) (balBuf[i] & 0xFF);
            short cap = (short) (MAX_WALLET_BALANCE[i] & 0xFF);
            if (val > cap) {
                return true;
            }
            if (val < cap) {
                return false;
            }
        }
        return false;
    }

    private boolean isNonPositiveAmount(byte[] buf, short offset) {
        if ((buf[offset] & (byte) 0x80) != (byte) 0) {
            return true;
        }
        return buf[offset] == (byte) 0
                && buf[(short) (offset + 1)] == (byte) 0
                && buf[(short) (offset + 2)] == (byte) 0
                && buf[(short) (offset + 3)] == (byte) 0;
    }
}
