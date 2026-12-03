package smartstudent;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Manages academic metrics, class attendance check-ins, atomic library book loans,
 * and laboratory door access verification with RSA-1024 signatures.
 */
class CampusServiceManager {

    private short trainingScore;
    private short attendanceCount;
    private byte labAccessPermission;
    private final short[] borrowedBooks;
    private byte borrowedBookCount;

    CampusServiceManager() {
        trainingScore = (short) 85;
        attendanceCount = (short) 0;
        labAccessPermission = (byte) 1;
        borrowedBooks = new short[ApduConstants.MAX_BORROWED_BOOKS];
        borrowedBookCount = (byte) 0;
    }

    void handleGetAcademicAndLibraryStatus(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short pos = (short) 0;

        Util.setShort(buffer, pos, trainingScore);
        pos += (short) 2;
        Util.setShort(buffer, pos, attendanceCount);
        pos += (short) 2;
        buffer[pos++] = labAccessPermission;
        buffer[pos++] = borrowedBookCount;

        for (byte i = (byte) 0; i < borrowedBookCount; i++) {
            Util.setShort(buffer, pos, borrowedBooks[i]);
            pos += (short) 2;
        }

        apdu.setOutgoingAndSend((short) 0, pos);
    }

    void handleBorrowOrAttendance(APDU apdu, PinCryptoManager crypto, ActivityLogStore logStore) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen < (short) 6) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        byte actionType = buffer[ISO7816.OFFSET_P1];
        short itemCode = Util.getShort(buffer, ISO7816.OFFSET_CDATA);

        JCSystem.beginTransaction();
        if (actionType == ApduConstants.P1_ACTION_ATTENDANCE) {
            attendanceCount++;
            if (trainingScore < (short) 100) {
                trainingScore++;
            }
        } else if (actionType == ApduConstants.P1_ACTION_BORROW_BOOK) {
            for (byte i = (byte) 0; i < borrowedBookCount; i++) {
                if (borrowedBooks[i] == itemCode) {
                    JCSystem.abortTransaction();
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
            }
            if (borrowedBookCount >= ApduConstants.MAX_BORROWED_BOOKS) {
                JCSystem.abortTransaction();
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            }
            borrowedBooks[borrowedBookCount++] = itemCode;
        } else {
            JCSystem.abortTransaction();
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }

        logStore.append(actionType, buffer, ISO7816.OFFSET_CDATA);
        JCSystem.commitTransaction();

        short sigLen = crypto.signRsa(buffer, ISO7816.OFFSET_CDATA, dataLen, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }

    void handleReturnOrLabAccess(APDU apdu, PinCryptoManager crypto, ActivityLogStore logStore) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen < (short) 6) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        byte p1 = buffer[ISO7816.OFFSET_P1];
        short itemCode = Util.getShort(buffer, ISO7816.OFFSET_CDATA);

        JCSystem.beginTransaction();
        if (p1 == ApduConstants.P1_ACTION_RETURN_BOOK) {
            byte foundIndex = (byte) -1;
            for (byte i = (byte) 0; i < borrowedBookCount; i++) {
                if (borrowedBooks[i] == itemCode) {
                    foundIndex = i;
                    break;
                }
            }
            if (foundIndex < (byte) 0) {
                JCSystem.abortTransaction();
                ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
            }
            for (byte i = foundIndex; i < (byte) (borrowedBookCount - 1); i++) {
                borrowedBooks[i] = borrowedBooks[(byte) (i + 1)];
            }
            borrowedBookCount--;
            logStore.append(ApduConstants.LOG_TYPE_RETURN_BOOK, buffer, ISO7816.OFFSET_CDATA);
        } else if (p1 == ApduConstants.P1_ACTION_LAB_ACCESS) {
            if (labAccessPermission == (byte) 0) {
                JCSystem.abortTransaction();
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            }
            logStore.append(ApduConstants.LOG_TYPE_LAB_ACCESS, buffer, ISO7816.OFFSET_CDATA);
        } else {
            JCSystem.abortTransaction();
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        JCSystem.commitTransaction();

        short sigLen = crypto.signRsa(buffer, ISO7816.OFFSET_CDATA, dataLen, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }
}
