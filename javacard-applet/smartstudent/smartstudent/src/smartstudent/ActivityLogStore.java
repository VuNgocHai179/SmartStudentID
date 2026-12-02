package smartstudent;

import javacard.framework.APDU;
import javacard.framework.Util;

/**
 * Circular EEPROM buffer storing the 10 most recent on-card transactions
 * (attendance, library borrow/return, lab door access, and e-wallet events).
 */
class ActivityLogStore {

    private final byte[] activityLogBuffer;
    private byte logHeadIndex;
    private byte logCount;

    ActivityLogStore() {
        activityLogBuffer = new byte[(short) (ApduConstants.MAX_LOG_ENTRIES * ApduConstants.LOG_ENTRY_SIZE)];
        logHeadIndex = (byte) 0;
        logCount = (byte) 0;
    }

    /**
     * Appends one 7-byte log record inside the caller's active JCSystem transaction
     * so aborted transactions roll back the log entry atomically.
     */
    void append(byte actionType, byte[] dataBuf, short dataOffset) {
        short destPos = (short) (logHeadIndex * ApduConstants.LOG_ENTRY_SIZE);
        activityLogBuffer[destPos] = actionType;
        Util.arrayCopy(dataBuf, dataOffset, activityLogBuffer, (short) (destPos + 1), (short) 6);

        logHeadIndex = (byte) ((logHeadIndex + 1) % ApduConstants.MAX_LOG_ENTRIES);
        if (logCount < ApduConstants.MAX_LOG_ENTRIES) {
            logCount++;
        }
    }

    /**
     * Handles INS 0x33: returns logCount followed by entries ordered newest to oldest.
     */
    void handleGetActivityLog(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short outOffset = (short) 0;
        buffer[outOffset++] = logCount;

        for (byte i = (byte) 0; i < logCount; i++) {
            short idx = (short) ((logHeadIndex - 1 - i + ApduConstants.MAX_LOG_ENTRIES) % ApduConstants.MAX_LOG_ENTRIES);
            short srcPos = (short) (idx * ApduConstants.LOG_ENTRY_SIZE);
            Util.arrayCopyNonAtomic(activityLogBuffer, srcPos, buffer, outOffset, ApduConstants.LOG_ENTRY_SIZE);
            outOffset += ApduConstants.LOG_ENTRY_SIZE;
        }

        apdu.setOutgoingAndSend((short) 0, outOffset);
    }
}
