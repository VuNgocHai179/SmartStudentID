package smartstudent;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

/**
 * Smart Campus Applet entry point and APDU dispatcher.
 * AID: A0 00 00 00 62 03 01 0C 06 01 | CLA: 0x80
 */
public class SmartCampusApplet extends Applet {

    private final PinCryptoManager pinCryptoManager;
    private final StudentProfileStore profileStore;
    private final CampusServiceManager campusServiceManager;
    private final ActivityLogStore activityLogStore;
    private final byte[] transientBuffer;

    protected SmartCampusApplet() {
        pinCryptoManager = new PinCryptoManager();
        profileStore = new StudentProfileStore();
        campusServiceManager = new CampusServiceManager();
        activityLogStore = new ActivityLogStore();
        transientBuffer = JCSystem.makeTransientByteArray(
                ApduConstants.TRANSIENT_BUFFER_SIZE, JCSystem.CLEAR_ON_DESELECT);

        register();
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new SmartCampusApplet();
    }

    public boolean select() {
        return true;
    }

    public void deselect() {
        pinCryptoManager.resetPinSession();
    }

    public void process(APDU apdu) {
        byte[] buffer = apdu.getBuffer();

        if (selectingApplet()) {
            buffer[0] = pinCryptoManager.getRemainingTriesForSelect();
            buffer[1] = profileStore.isInitialized() ? (byte) 1 : (byte) 0;
            apdu.setOutgoingAndSend((short) 0, (short) 2);
            return;
        }

        if (buffer[ISO7816.OFFSET_CLA] != ApduConstants.CLA_SMART_STUDENT) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        byte ins = buffer[ISO7816.OFFSET_INS];
        switch (ins) {
            case ApduConstants.INS_VERIFY_PIN:
                pinCryptoManager.handleVerifyPin(apdu);
                break;
            case ApduConstants.INS_CHANGE_PIN:
                pinCryptoManager.requirePinValidated();
                pinCryptoManager.handleChangePin(apdu);
                break;
            case ApduConstants.INS_UNBLOCK_CARD_PUK:
                pinCryptoManager.handleUnblockByPuk(apdu);
                break;
            case ApduConstants.INS_SET_PUK:
                pinCryptoManager.handleSetPuk(apdu);
                break;
            case ApduConstants.INS_GET_PUBLIC_KEY:
                pinCryptoManager.handleGetOrGenPublicKey(apdu);
                break;
            case ApduConstants.INS_SIGN_CHALLENGE:
                pinCryptoManager.handleSignChallenge(apdu);
                break;
            case ApduConstants.INS_RSA_DECRYPT:
                pinCryptoManager.requirePinValidated();
                pinCryptoManager.handleRsaDecrypt(apdu, transientBuffer);
                break;
            case ApduConstants.INS_SET_STUDENT_INFO:
                pinCryptoManager.requirePinOrAdminSession();
                profileStore.handleSetStudentInfo(apdu, pinCryptoManager, transientBuffer);
                break;
            case ApduConstants.INS_GET_STUDENT_INFO:
                profileStore.handleGetStudentInfo(apdu, pinCryptoManager, transientBuffer);
                break;
            case ApduConstants.INS_UPLOAD_AVATAR_CHUNK:
                pinCryptoManager.requirePinOrAdminSession();
                profileStore.handleUploadAvatarChunk(apdu, pinCryptoManager, transientBuffer);
                break;
            case ApduConstants.INS_DOWNLOAD_AVATAR_CHUNK:
                pinCryptoManager.requirePinValidated();
                profileStore.handleDownloadAvatarChunk(apdu, pinCryptoManager, transientBuffer);
                break;
            case ApduConstants.INS_GET_ACADEMIC_LIBRARY_STATUS:
                pinCryptoManager.requirePinValidated();
                campusServiceManager.handleGetAcademicAndLibraryStatus(apdu);
                break;
            case ApduConstants.INS_BORROW_OR_ATTENDANCE:
                // Lending or returning a book needs only a usable card on the counter reader; attendance still needs the PIN
                if (buffer[ISO7816.OFFSET_P1] == ApduConstants.P1_ACTION_BORROW_BOOK) {
                    pinCryptoManager.requireCardUsable();
                } else {
                    pinCryptoManager.requirePinValidated();
                }
                campusServiceManager.handleBorrowOrAttendance(apdu, pinCryptoManager, activityLogStore);
                break;
            case ApduConstants.INS_RETURN_BOOK:
                pinCryptoManager.requireCardUsable();
                campusServiceManager.handleReturnBook(apdu, pinCryptoManager, activityLogStore);
                break;
            case ApduConstants.INS_GET_ACTIVITY_LOG:
                pinCryptoManager.requirePinValidated();
                activityLogStore.handleGetActivityLog(apdu);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
