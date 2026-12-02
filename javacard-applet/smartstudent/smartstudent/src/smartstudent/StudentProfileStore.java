package smartstudent;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Manages AES-128 CBC encrypted student profile storage and chunked WebP portrait
 * transfers inside persistent EEPROM buffers.
 */
class StudentProfileStore {

    private final byte[] encryptedStudentInfo;
    private short encryptedInfoLength;
    private short plainInfoLength;

    private final byte[] avatarBuffer;
    private short avatarLength;

    StudentProfileStore() {
        encryptedStudentInfo = new byte[ApduConstants.MAX_INFO_SIZE];
        encryptedInfoLength = (short) 0;
        plainInfoLength = (short) 0;

        avatarBuffer = new byte[ApduConstants.MAX_AVATAR_SIZE];
        avatarLength = (short) 0;
    }

    boolean isInitialized() {
        return plainInfoLength > (short) 0;
    }

    boolean hasEncryptedInfo() {
        return encryptedInfoLength > (short) 0;
    }

    void handleSetStudentInfo(APDU apdu, PinCryptoManager crypto, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();
        if (len <= (short) 0 || len > (short) (ApduConstants.MAX_INFO_SIZE - ApduConstants.AES_BLOCK_SIZE)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        short paddedLen = (short) (((short) (len + ApduConstants.AES_BLOCK_SIZE)
                / ApduConstants.AES_BLOCK_SIZE) * ApduConstants.AES_BLOCK_SIZE);
        byte padValue = (byte) (paddedLen - len);

        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, transientBuffer, (short) 0, len);
        Util.arrayFillNonAtomic(transientBuffer, len, padValue, padValue);

        JCSystem.beginTransaction();
        crypto.encryptAesCbc(transientBuffer, (short) 0, paddedLen, encryptedStudentInfo, (short) 0);
        encryptedInfoLength = paddedLen;
        plainInfoLength = len;
        JCSystem.commitTransaction();

        Util.arrayFillNonAtomic(transientBuffer, (short) 0, paddedLen, (byte) 0);
    }

    void handleGetStudentInfo(APDU apdu, PinCryptoManager crypto) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];

        if (encryptedInfoLength == (short) 0) {
            ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
        }

        if (p1 == ApduConstants.P1_INFO_RAW_CIPHERTEXT) {
            Util.arrayCopyNonAtomic(encryptedStudentInfo, (short) 0, buffer, (short) 0, encryptedInfoLength);
            apdu.setOutgoingAndSend((short) 0, encryptedInfoLength);
            return;
        }

        crypto.requirePinValidated();
        crypto.decryptAesCbc(encryptedStudentInfo, (short) 0, encryptedInfoLength, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, plainInfoLength);
    }

    void decryptToTransient(PinCryptoManager crypto, byte[] transientBuffer) {
        if (encryptedInfoLength > (short) 0) {
            crypto.decryptAesCbc(encryptedStudentInfo, (short) 0, encryptedInfoLength, transientBuffer, (short) 0);
        }
    }

    void reEncryptFromTransientInTransaction(PinCryptoManager crypto, byte[] transientBuffer) {
        if (encryptedInfoLength > (short) 0) {
            crypto.encryptAesCbc(transientBuffer, (short) 0, encryptedInfoLength, encryptedStudentInfo, (short) 0);
        }
    }

    void handleUploadAvatarChunk(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short chunkLen = apdu.setIncomingAndReceive();
        short offset = Util.getShort(buffer, ISO7816.OFFSET_P1);

        if (offset < (short) 0
                || chunkLen < (short) 0
                || (short) (offset + chunkLen) > ApduConstants.MAX_AVATAR_SIZE) {
            ISOException.throwIt(ISO7816.SW_FILE_FULL);
        }

        Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, avatarBuffer, offset, chunkLen);
        short newEnd = (short) (offset + chunkLen);
        if (newEnd > avatarLength || offset == (short) 0) {
            avatarLength = newEnd;
        }
    }

    void handleDownloadAvatarChunk(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short offset = Util.getShort(buffer, ISO7816.OFFSET_P1);
        if (offset < (short) 0 || offset >= avatarLength) {
            apdu.setOutgoingAndSend((short) 0, (short) 0);
            return;
        }

        short remaining = (short) (avatarLength - offset);
        short toSend = (remaining < ApduConstants.MAX_AVATAR_CHUNK_SIZE)
                ? remaining
                : ApduConstants.MAX_AVATAR_CHUNK_SIZE;

        apdu.setOutgoing();
        apdu.setOutgoingLength(toSend);
        apdu.sendBytesLong(avatarBuffer, offset, toSend);
    }
}
