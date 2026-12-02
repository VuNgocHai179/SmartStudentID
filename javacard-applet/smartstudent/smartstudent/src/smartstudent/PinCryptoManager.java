package smartstudent;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * Manages PIN/PUK authentication, PIN-derived AES-128 key management with atomic
 * re-encryption on PIN change or PUK unblock, and RSA-1024 key pair / signing.
 */
class PinCryptoManager {

    private final OwnerPIN pin;
    private final byte[] defaultPin;
    private final byte[] adminPuk;
    private final byte[] pinHash;
    private boolean adminLocked;
    private byte pukTriesRemaining;
    private final boolean[] adminSessionValidated;

    private final MessageDigest pinDigest;
    private final byte[] keyHashBuffer;
    private final AESKey aesKey;
    private final Cipher aesCipher;

    private final KeyPair rsaKeyPair;
    private RSAPrivateKey rsaPrivateKey;
    private RSAPublicKey rsaPublicKey;
    private final Signature rsaSigner;
    private final Cipher rsaCipher;

    PinCryptoManager() {
        defaultPin = new byte[]{'1', '2', '3', '4', '5', '6'};
        adminPuk = new byte[]{'8', '8', '8', '8', '8', '8', '8', '8'};
        adminLocked = false;
        pukTriesRemaining = ApduConstants.PUK_TRY_LIMIT;
        adminSessionValidated = JCSystem.makeTransientBooleanArray(
                (short) 1, JCSystem.CLEAR_ON_DESELECT);

        pin = new OwnerPIN(ApduConstants.PIN_TRY_LIMIT, ApduConstants.MAX_PIN_SIZE);
        pin.update(defaultPin, (short) 0, (byte) defaultPin.length);

        pinDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);
        pinHash = new byte[ApduConstants.SHA1_DIGEST_SIZE];
        keyHashBuffer = JCSystem.makeTransientByteArray(
                ApduConstants.SHA1_DIGEST_SIZE, JCSystem.CLEAR_ON_DESELECT);

        aesKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        aesCipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);

        derivePinHashToScratch(defaultPin, (short) 0, (short) defaultPin.length);
        Util.arrayCopyNonAtomic(keyHashBuffer, (short) 0, pinHash, (short) 0, ApduConstants.SHA1_DIGEST_SIZE);
        aesKey.setKey(keyHashBuffer, (short) 0);
        Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);

        rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_1024);
        rsaKeyPair.genKeyPair();
        rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
        rsaSigner = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
        rsaCipher = Cipher.getInstance(Cipher.ALG_RSA_PKCS1, false);
    }

    private void derivePinHashToScratch(byte[] pinBuf, short pinOff, short pinLen) {
        pinDigest.reset();
        pinDigest.doFinal(pinBuf, pinOff, pinLen, keyHashBuffer, (short) 0);
    }

    void resetPinSession() {
        pin.reset();
        adminSessionValidated[0] = false;
    }

    byte getRemainingTriesForSelect() {
        return adminLocked ? (byte) 0 : pin.getTriesRemaining();
    }

    void requirePinValidated() {
        if (adminLocked || !pin.isValidated()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    void requirePinOrAdminSession() {
        if ((!adminLocked && pin.isValidated()) || (!adminLocked && adminSessionValidated[0])) {
            return;
        }
        ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
    }

    void handleVerifyPin(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short len = apdu.setIncomingAndReceive();

        if (adminLocked || pin.getTriesRemaining() == (byte) 0) {
            ISOException.throwIt(ApduConstants.SW_AUTH_BLOCKED);
        }
        if (len < (short) ApduConstants.MIN_PIN_SIZE || len > (short) ApduConstants.MAX_PIN_SIZE) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        if (!pin.check(buffer, ISO7816.OFFSET_CDATA, (byte) len)) {
            byte triesLeft = pin.getTriesRemaining();
            if (triesLeft == (byte) 0) {
                ISOException.throwIt(ApduConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (ApduConstants.SW_PIN_TRIES_PREFIX | triesLeft));
        }
    }

    void handleChangePin(APDU apdu, StudentProfileStore profileStore, byte[] transientBuffer) {
        requirePinValidated();
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen < (short) 2) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        short offset = ISO7816.OFFSET_CDATA;
        short endOffset = (short) (ISO7816.OFFSET_CDATA + dataLen);

        byte oldPinLen = buffer[offset++];
        if (oldPinLen <= (byte) 0 || (short) (offset + oldPinLen) >= endOffset) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short oldPinOffset = offset;
        offset += oldPinLen;

        byte newPinLen = buffer[offset++];
        if (newPinLen < ApduConstants.MIN_PIN_SIZE
                || newPinLen > ApduConstants.MAX_PIN_SIZE
                || (short) (offset + newPinLen) > endOffset) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short newPinOffset = offset;

        if (!pin.check(buffer, oldPinOffset, oldPinLen)) {
            byte triesLeft = pin.getTriesRemaining();
            if (triesLeft == (byte) 0) {
                ISOException.throwIt(ApduConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (ApduConstants.SW_PIN_TRIES_PREFIX | triesLeft));
        }

        derivePinHashToScratch(buffer, newPinOffset, newPinLen);

        boolean hasProfile = profileStore.hasEncryptedInfo();
        if (hasProfile) {
            // Decrypt with the old PIN-derived AES key before mutating aesKey inside transaction
            profileStore.decryptToTransient(this, transientBuffer);
        }

        JCSystem.beginTransaction();
        pin.update(buffer, newPinOffset, newPinLen);
        Util.arrayCopy(keyHashBuffer, (short) 0, pinHash, (short) 0, ApduConstants.SHA1_DIGEST_SIZE);
        aesKey.setKey(keyHashBuffer, (short) 0);
        if (hasProfile) {
            profileStore.reEncryptFromTransientInTransaction(this, transientBuffer);
        }
        JCSystem.commitTransaction();

        Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);
        Util.arrayFillNonAtomic(transientBuffer, (short) 0, ApduConstants.TRANSIENT_BUFFER_SIZE, (byte) 0);

        pin.check(buffer, newPinOffset, newPinLen);
    }

    void handleUnblockByPuk(APDU apdu, StudentProfileStore profileStore, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 != ApduConstants.P1_PUK_UNBLOCK
                && p1 != ApduConstants.P1_PUK_LOCK
                && p1 != ApduConstants.P1_PUK_ADMIN_SESSION) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        short len = apdu.setIncomingAndReceive();

        if (pukTriesRemaining == (byte) 0) {
            adminSessionValidated[0] = false;
            ISOException.throwIt(ApduConstants.SW_PUK_BLOCKED);
        }

        if (len != ApduConstants.PUK_SIZE
                || Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, adminPuk, (short) 0, ApduConstants.PUK_SIZE) != 0) {
            adminSessionValidated[0] = false;
            if (pukTriesRemaining > (byte) 0) {
                pukTriesRemaining--;
            }
            if (pukTriesRemaining == (byte) 0) {
                ISOException.throwIt(ApduConstants.SW_PUK_BLOCKED);
            }
            ISOException.throwIt((short) (ApduConstants.SW_PIN_TRIES_PREFIX | pukTriesRemaining));
        }

        pukTriesRemaining = ApduConstants.PUK_TRY_LIMIT;

        if (p1 == ApduConstants.P1_PUK_ADMIN_SESSION) {
            adminSessionValidated[0] = true;
            return;
        }

        adminSessionValidated[0] = false;
        if (p1 == ApduConstants.P1_PUK_LOCK) {
            JCSystem.beginTransaction();
            adminLocked = true;
            pin.reset();
            JCSystem.commitTransaction();
            return;
        }

        try {
            derivePinHashToScratch(defaultPin, (short) 0, (short) defaultPin.length);

            boolean hasProfile = profileStore.hasEncryptedInfo();
            if (hasProfile) {
                // Decrypt using the previous PIN-derived AES key before restoring default PIN key
                profileStore.decryptToTransient(this, transientBuffer);
            }

            JCSystem.beginTransaction();
            adminLocked = false;
            pin.resetAndUnblock();
            pin.update(defaultPin, (short) 0, (byte) defaultPin.length);
            Util.arrayCopy(keyHashBuffer, (short) 0, pinHash, (short) 0, ApduConstants.SHA1_DIGEST_SIZE);
            aesKey.setKey(keyHashBuffer, (short) 0);
            if (hasProfile) {
                profileStore.reEncryptFromTransientInTransaction(this, transientBuffer);
            }
            JCSystem.commitTransaction();
        } finally {
            Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);
            Util.arrayFillNonAtomic(transientBuffer, (short) 0, ApduConstants.TRANSIENT_BUFFER_SIZE, (byte) 0);
        }
    }

    void encryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        aesCipher.init(aesKey, Cipher.MODE_ENCRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    void decryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        aesCipher.init(aesKey, Cipher.MODE_DECRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    void handleGetOrGenPublicKey(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];

        if (p1 == ApduConstants.P1_RSA_GEN_AND_GET_MOD) {
            rsaKeyPair.genKeyPair();
            rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
            rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
            short modLen = rsaPublicKey.getModulus(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, modLen);
        } else if (p1 == ApduConstants.P1_RSA_GET_MOD) {
            short modLen = rsaPublicKey.getModulus(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, modLen);
        } else if (p1 == ApduConstants.P1_RSA_GET_EXP) {
            short expLen = rsaPublicKey.getExponent(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, expLen);
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    void handleSignChallenge(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        short sigLen = signRsa(buffer, ISO7816.OFFSET_CDATA, dataLen, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }

    short signRsa(byte[] inBuf, short inOff, short inLen, byte[] outBuf, short outOff) {
        rsaSigner.init(rsaPrivateKey, Signature.MODE_SIGN);
        return rsaSigner.sign(inBuf, inOff, inLen, outBuf, outOff);
    }

    /**
     * Decrypts a 128-byte RSA-1024 PKCS#1 v1.5 ciphertext using the on-chip RSA Private Key.
     */
    void handleRsaDecrypt(APDU apdu, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen != ApduConstants.RSA_1024_BLOCK_SIZE) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        try {
            rsaCipher.init(rsaPrivateKey, Cipher.MODE_DECRYPT);
            short plainLen = rsaCipher.doFinal(buffer, ISO7816.OFFSET_CDATA, dataLen,
                    transientBuffer, (short) 0);
            Util.arrayCopyNonAtomic(transientBuffer, (short) 0, buffer, (short) 0, plainLen);
            apdu.setOutgoingAndSend((short) 0, plainLen);
        } catch (CryptoException e) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        } finally {
            Util.arrayFillNonAtomic(transientBuffer, (short) 0, ApduConstants.TRANSIENT_BUFFER_SIZE, (byte) 0);
        }
    }
}
