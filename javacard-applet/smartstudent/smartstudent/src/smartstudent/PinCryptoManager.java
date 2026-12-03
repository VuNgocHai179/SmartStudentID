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
import javacard.security.RandomData;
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
    private final byte[] pinSalt;
    private boolean adminLocked;
    private byte pukTriesRemaining;
    private final boolean[] adminSessionValidated;

    private final MessageDigest pinDigest;
    private final byte[] keyHashBuffer;
    private final AESKey aesKey;
    private final Cipher aesCipher;
    private final byte[] wrappedAvatarKey;
    private final byte[] avatarKeyScratch;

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

        // Per-card random salt: equal PINs on different cards yield different AES keys
        pinSalt = new byte[ApduConstants.PIN_SALT_SIZE];
        RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        rng.generateData(pinSalt, (short) 0, ApduConstants.PIN_SALT_SIZE);

        pinDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);
        pinHash = new byte[ApduConstants.SHA1_DIGEST_SIZE];
        keyHashBuffer = JCSystem.makeTransientByteArray(
                ApduConstants.SHA1_DIGEST_SIZE, JCSystem.CLEAR_ON_DESELECT);

        // RAM-only key, reloaded from pinHash before each use so it always follows transaction rollback
        aesKey = (AESKey) KeyBuilder.buildKey(
                KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
        aesCipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);

        derivePinHashToScratch(defaultPin, (short) 0, (short) defaultPin.length);
        Util.arrayCopyNonAtomic(keyHashBuffer, (short) 0, pinHash, (short) 0, ApduConstants.SHA1_DIGEST_SIZE);
        Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);

        wrappedAvatarKey = new byte[ApduConstants.AES_KEY_SIZE];
        avatarKeyScratch = JCSystem.makeTransientByteArray(
                ApduConstants.AES_KEY_SIZE, JCSystem.CLEAR_ON_DESELECT);
        rng.generateData(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE);
        encryptAesCbc(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, wrappedAvatarKey, (short) 0);
        Util.arrayFillNonAtomic(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, (byte) 0);

        rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_1024);
        rsaKeyPair.genKeyPair();
        rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
        rsaSigner = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
        rsaCipher = Cipher.getInstance(Cipher.ALG_RSA_PKCS1, false);
    }

    private void derivePinHashToScratch(byte[] pinBuf, short pinOff, short pinLen) {
        pinDigest.reset();
        pinDigest.update(pinSalt, (short) 0, ApduConstants.PIN_SALT_SIZE);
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

    /** Wipes PIN, PUK or profile data left in the APDU buffer once a command has been handled. */
    void clearApduData(byte[] buffer) {
        Util.arrayFillNonAtomic(buffer, ISO7816.OFFSET_CDATA,
                (short) (buffer.length - ISO7816.OFFSET_CDATA), (byte) 0);
    }

    void handleVerifyPin(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        try {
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
        } finally {
            clearApduData(buffer);
        }
    }

    void handleChangePin(APDU apdu, StudentProfileStore profileStore, byte[] transientBuffer) {
        requirePinValidated();
        byte[] buffer = apdu.getBuffer();
        try {
            short dataLen = apdu.setIncomingAndReceive();
            if (dataLen < (short) 2 || dataLen != apdu.getIncomingLength()) {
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
                    || (short) (offset + newPinLen) != endOffset) {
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

            replacePinAndReencryptProfile(buffer, newPinOffset, newPinLen, false, profileStore, transientBuffer);
            pin.check(buffer, newPinOffset, newPinLen);
        } finally {
            clearApduData(buffer);
        }
    }

    /**
     * Switches PIN, PIN hash (the AES key source) and profile ciphertext to the new PIN in one transaction.
     */
    private void replacePinAndReencryptProfile(byte[] source, short offset, byte length, boolean unblock,
                                               StudentProfileStore profileStore, byte[] transientBuffer) {
        try {
            boolean hasProfile = profileStore.hasEncryptedInfo();
            if (hasProfile) {
                // Decrypt while pinHash still holds the old PIN-derived key
                profileStore.decryptToTransient(this, transientBuffer);
            }
            decryptAesCbc(wrappedAvatarKey, (short) 0, ApduConstants.AES_KEY_SIZE, avatarKeyScratch, (short) 0);
            derivePinHashToScratch(source, offset, length);

            JCSystem.beginTransaction();
            try {
                if (unblock) {
                    adminLocked = false;
                    pin.resetAndUnblock();
                }
                pin.update(source, offset, length);
                Util.arrayCopy(keyHashBuffer, (short) 0, pinHash, (short) 0, ApduConstants.SHA1_DIGEST_SIZE);
                encryptAesCbc(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, avatarKeyScratch, (short) 0);
                Util.arrayCopy(avatarKeyScratch, (short) 0, wrappedAvatarKey, (short) 0, ApduConstants.AES_KEY_SIZE);
                if (hasProfile) {
                    profileStore.reEncryptFromTransientInTransaction(this, transientBuffer);
                }
                JCSystem.commitTransaction();
            } finally {
                if (JCSystem.getTransactionDepth() != (byte) 0) {
                    JCSystem.abortTransaction();
                }
            }
        } finally {
            Util.arrayFillNonAtomic(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, (byte) 0);
            Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);
            Util.arrayFillNonAtomic(transientBuffer, (short) 0, ApduConstants.TRANSIENT_BUFFER_SIZE, (byte) 0);
        }
    }

    void handleUnblockByPuk(APDU apdu, StudentProfileStore profileStore, byte[] transientBuffer) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 != ApduConstants.P1_PUK_UNBLOCK
                && p1 != ApduConstants.P1_PUK_LOCK
                && p1 != ApduConstants.P1_PUK_ADMIN_SESSION) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        try {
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

            replacePinAndReencryptProfile(defaultPin, (short) 0, (byte) defaultPin.length, true,
                    profileStore, transientBuffer);
        } finally {
            clearApduData(buffer);
        }
    }

    void encryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        aesKey.setKey(pinHash, (short) 0);
        aesCipher.init(aesKey, Cipher.MODE_ENCRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    void decryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        aesKey.setKey(pinHash, (short) 0);
        aesCipher.init(aesKey, Cipher.MODE_DECRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    /**
     * Encrypts or decrypts an avatar chunk using AES-128 CTR keyed by the PIN-wrapped avatar key.
     * Supports arbitrary chunk offsets without re-encrypting the 8 KB EEPROM buffer on PIN change.
     */
    void xorAvatarWithAesCtr(byte[] src, short srcOff, byte[] dst, short dstOff,
                             short avatarOffset, short len, byte[] scratch16, short scratchOff) {
        try {
            decryptAesCbc(wrappedAvatarKey, (short) 0, ApduConstants.AES_KEY_SIZE, avatarKeyScratch, (short) 0);
            aesKey.setKey(avatarKeyScratch, (short) 0);

            short currentBlock = (short) -1;
            for (short i = (short) 0; i < len; i++) {
                short pos = (short) (avatarOffset + i);
                short blockIdx = (short) ((pos >> 4) & (short) 0x0FFF);
                short byteInBlock = (short) (pos & (short) 0x0F);
                if (blockIdx != currentBlock) {
                    currentBlock = blockIdx;
                    Util.arrayFillNonAtomic(scratch16, scratchOff, ApduConstants.AES_BLOCK_SIZE, (byte) 0);
                    scratch16[scratchOff] = (byte) 0x41; // 'A'
                    scratch16[(short) (scratchOff + 1)] = (byte) 0x56; // 'V'
                    scratch16[(short) (scratchOff + 2)] = (byte) 0x41; // 'A'
                    scratch16[(short) (scratchOff + 3)] = (byte) 0x54; // 'T'
                    scratch16[(short) (scratchOff + 14)] = (byte) ((blockIdx >> 8) & 0xFF);
                    scratch16[(short) (scratchOff + 15)] = (byte) (blockIdx & 0xFF);
                    aesCipher.init(aesKey, Cipher.MODE_ENCRYPT);
                    aesCipher.doFinal(scratch16, scratchOff, ApduConstants.AES_BLOCK_SIZE, scratch16, scratchOff);
                }
                dst[(short) (dstOff + i)] = (byte) (src[(short) (srcOff + i)]
                        ^ scratch16[(short) (scratchOff + byteInBlock)]);
            }
        } finally {
            Util.arrayFillNonAtomic(avatarKeyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, (byte) 0);
            Util.arrayFillNonAtomic(scratch16, scratchOff, ApduConstants.AES_BLOCK_SIZE, (byte) 0);
        }
    }

    void handleGetOrGenPublicKey(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];

        if (p1 == ApduConstants.P1_RSA_GEN_AND_GET_MOD) {
            requirePinOrAdminSession();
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

    /**
     * Signs a login challenge of exactly 16 bytes without a PIN, and longer messages only with one.
     * Shorter data is refused: attendance (10 bytes) and library (6 bytes) receipts come only from INS 0x31/0x32.
     */
    void handleSignChallenge(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short dataLen = apdu.setIncomingAndReceive();
        if (dataLen < ApduConstants.LOGIN_CHALLENGE_SIZE) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (dataLen > ApduConstants.LOGIN_CHALLENGE_SIZE) {
            requirePinValidated();
        }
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
