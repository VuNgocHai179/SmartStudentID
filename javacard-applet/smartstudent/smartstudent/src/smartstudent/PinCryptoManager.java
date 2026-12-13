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
 * Manages PIN/PUK authentication, the profile data key (DEK) and RSA-1024 key pair / signing.
 *
 * The profile is encrypted with a random AES-128 data key generated on the card. The card keeps
 * that key only wrapped: once under a key derived from the PIN (SHA-1 of salt and PIN) and once
 * under a key derived from the card's own PUK. A correct VERIFY or PUK admin session unwraps it
 * into a RAM-only key that is cleared on deselect, so nothing stored next to the ciphertext is
 * enough to decrypt it. Changing the PIN only re-wraps the data key.
 */
class PinCryptoManager {

    private static final byte[] PUK_KEY_DOMAIN = new byte[]{'P', 'U', 'K'};
    private static final short SESSION_ADMIN = (short) 0;
    private static final short SESSION_DEK_LOADED = (short) 1;

    private final OwnerPIN pin;
    private final byte[] defaultPin;
    private final OwnerPIN puk;
    private boolean pukPersonalized;
    private final byte[] pinSalt;
    private final byte[] wrappedDekByPin;
    private final byte[] wrappedDekByPuk;
    private boolean adminLocked;
    private final boolean[] sessionFlags;

    private final MessageDigest pinDigest;
    private final RandomData rng;
    private final byte[] keyHashBuffer;
    private final byte[] keyScratch;
    private final AESKey dataKey;
    private final AESKey workKey;
    private final Cipher aesCipher;
    private final byte[] wrappedAvatarKey;

    private final KeyPair rsaKeyPair;
    private RSAPrivateKey rsaPrivateKey;
    private RSAPublicKey rsaPublicKey;
    private final Signature rsaSigner;
    private final Cipher rsaCipher;

    PinCryptoManager() {
        defaultPin = new byte[]{'1', '2', '3', '4', '5', '6'};
        adminLocked = false;
        sessionFlags = JCSystem.makeTransientBooleanArray((short) 2, JCSystem.CLEAR_ON_DESELECT);

        pin = new OwnerPIN(ApduConstants.PIN_TRY_LIMIT, ApduConstants.PIN_SIZE);
        pin.update(defaultPin, (short) 0, (byte) defaultPin.length);
        // No PUK works until the issuer personalises one with INS 0x16
        puk = new OwnerPIN(ApduConstants.PUK_TRY_LIMIT, ApduConstants.PUK_SIZE);
        pukPersonalized = false;

        // Per-card random salt: equal PINs on different cards yield different key-encryption keys
        pinSalt = new byte[ApduConstants.PIN_SALT_SIZE];
        rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        rng.generateData(pinSalt, (short) 0, ApduConstants.PIN_SALT_SIZE);

        pinDigest = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);
        keyHashBuffer = JCSystem.makeTransientByteArray(
                ApduConstants.SHA1_DIGEST_SIZE, JCSystem.CLEAR_ON_DESELECT);
        keyScratch = JCSystem.makeTransientByteArray(
                (short) (2 * ApduConstants.AES_KEY_SIZE), JCSystem.CLEAR_ON_DESELECT);

        dataKey = (AESKey) KeyBuilder.buildKey(
                KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
        workKey = (AESKey) KeyBuilder.buildKey(
                KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
        aesCipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);

        wrappedDekByPin = new byte[ApduConstants.AES_KEY_SIZE];
        wrappedDekByPuk = new byte[ApduConstants.AES_KEY_SIZE];
        wrappedAvatarKey = new byte[ApduConstants.AES_KEY_SIZE];

        // Random data key, wrapped under the default PIN
        rng.generateData(keyScratch, (short) 0, ApduConstants.AES_KEY_SIZE);
        dataKey.setKey(keyScratch, (short) 0);
        sessionFlags[SESSION_DEK_LOADED] = true;
        deriveKeyHash(null, defaultPin, (short) 0, (short) defaultPin.length);
        wrapDataKey(wrappedDekByPin);

        // Random avatar key, wrapped under the data key
        rng.generateData(keyScratch, (short) 0, ApduConstants.AES_KEY_SIZE);
        encryptAesCbc(keyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, wrappedAvatarKey, (short) 0);
        clearSecrets();
        dropDataKey();

        rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_1024);
        rsaKeyPair.genKeyPair();
        rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
        rsaSigner = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
        rsaCipher = Cipher.getInstance(Cipher.ALG_RSA_PKCS1, false);
    }

    /** keyHashBuffer = SHA-1(salt [|| domain] || secret); its first 16 bytes are a key-encryption key. */
    private void deriveKeyHash(byte[] domain, byte[] secret, short off, short len) {
        pinDigest.reset();
        pinDigest.update(pinSalt, (short) 0, ApduConstants.PIN_SALT_SIZE);
        if (domain != null) {
            pinDigest.update(domain, (short) 0, (short) domain.length);
        }
        pinDigest.doFinal(secret, off, len, keyHashBuffer, (short) 0);
    }

    /** Encrypts the loaded data key under the key in keyHashBuffer into keyScratch[16..31] and copies it to dest. */
    private void wrapDataKey(byte[] dest) {
        workKey.setKey(keyHashBuffer, (short) 0);
        dataKey.getKey(keyScratch, (short) 0);
        aesCipher.init(workKey, Cipher.MODE_ENCRYPT);
        aesCipher.doFinal(keyScratch, (short) 0, ApduConstants.AES_KEY_SIZE,
                keyScratch, ApduConstants.AES_KEY_SIZE);
        Util.arrayFillNonAtomic(keyScratch, (short) 0, ApduConstants.AES_KEY_SIZE, (byte) 0);
        if (dest != null) {
            Util.arrayCopyNonAtomic(keyScratch, ApduConstants.AES_KEY_SIZE, dest, (short) 0,
                    ApduConstants.AES_KEY_SIZE);
        }
    }

    /** Decrypts a wrapped data key with the key in keyHashBuffer and loads it into the RAM-only data key. */
    private void unwrapDataKey(byte[] wrapped) {
        workKey.setKey(keyHashBuffer, (short) 0);
        aesCipher.init(workKey, Cipher.MODE_DECRYPT);
        aesCipher.doFinal(wrapped, (short) 0, ApduConstants.AES_KEY_SIZE, keyScratch, (short) 0);
        dataKey.setKey(keyScratch, (short) 0);
        sessionFlags[SESSION_DEK_LOADED] = true;
        clearSecrets();
    }

    private void clearSecrets() {
        Util.arrayFillNonAtomic(keyScratch, (short) 0, (short) keyScratch.length, (byte) 0);
        Util.arrayFillNonAtomic(keyHashBuffer, (short) 0, ApduConstants.SHA1_DIGEST_SIZE, (byte) 0);
        workKey.clearKey();
    }

    private void dropDataKey() {
        sessionFlags[SESSION_DEK_LOADED] = false;
        dataKey.clearKey();
    }

    void resetPinSession() {
        pin.reset();
        sessionFlags[SESSION_ADMIN] = false;
        dropDataKey();
        clearSecrets();
    }

    void generateRandom(byte[] buf, short off, short len) {
        rng.generateData(buf, off, len);
    }

    byte getRemainingTriesForSelect() {
        return adminLocked ? (byte) 0 : pin.getTriesRemaining();
    }

    void requirePinValidated() {
        if (adminLocked || !pin.isValidated()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** For what the card does without its PIN: refused (6983) once the PIN or the counter has locked the card. */
    void requireCardUsable() {
        if (adminLocked || pin.getTriesRemaining() == (byte) 0) {
            ISOException.throwIt(ISO7816.SW_FILE_INVALID);
        }
    }

    void requirePinOrAdminSession() {
        if (!adminLocked && (pin.isValidated() || sessionFlags[SESSION_ADMIN])) {
            return;
        }
        ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
    }

    private void requireDataKey() {
        if (!sessionFlags[SESSION_DEK_LOADED]) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** A failed PIN check ends the session: the data key leaves RAM before the status word goes out. */
    private void throwWrongPin() {
        sessionFlags[SESSION_ADMIN] = false;
        dropDataKey();
        byte triesLeft = pin.getTriesRemaining();
        if (triesLeft == (byte) 0) {
            ISOException.throwIt(ApduConstants.SW_AUTH_BLOCKED);
        }
        ISOException.throwIt((short) (ApduConstants.SW_PIN_TRIES_PREFIX | triesLeft));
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
            if (len != (short) ApduConstants.PIN_SIZE) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }

            if (!pin.check(buffer, ISO7816.OFFSET_CDATA, (byte) len)) {
                throwWrongPin();
            }
            deriveKeyHash(null, buffer, ISO7816.OFFSET_CDATA, len);
            unwrapDataKey(wrappedDekByPin);
        } finally {
            clearSecrets();
            clearApduData(buffer);
        }
    }

    void handleChangePin(APDU apdu) {
        requirePinValidated();
        requireDataKey();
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
            if (newPinLen != ApduConstants.PIN_SIZE
                    || (short) (offset + newPinLen) != endOffset) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            short newPinOffset = offset;

            if (!pin.check(buffer, oldPinOffset, oldPinLen)) {
                throwWrongPin();
            }

            // Only the wrapped data key changes; the profile and avatar ciphertexts stay as they are
            deriveKeyHash(null, buffer, newPinOffset, newPinLen);
            wrapDataKey(null);
            JCSystem.beginTransaction();
            try {
                pin.update(buffer, newPinOffset, newPinLen);
                Util.arrayCopy(keyScratch, ApduConstants.AES_KEY_SIZE, wrappedDekByPin, (short) 0,
                        ApduConstants.AES_KEY_SIZE);
                JCSystem.commitTransaction();
            } finally {
                if (JCSystem.getTransactionDepth() != (byte) 0) {
                    JCSystem.abortTransaction();
                }
            }
            pin.check(buffer, newPinOffset, newPinLen);
        } finally {
            clearSecrets();
            clearApduData(buffer);
        }
    }

    /**
     * INS 0x16: stores the card's own 8-byte PUK once, after the PIN, and wraps the data key under it.
     * Until then every PUK command is refused, so no card works with a shared factory PUK.
     */
    void handleSetPuk(APDU apdu) {
        requirePinValidated();
        requireDataKey();
        byte[] buffer = apdu.getBuffer();
        try {
            if (pukPersonalized) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            short len = apdu.setIncomingAndReceive();
            if (len != ApduConstants.PUK_SIZE || len != apdu.getIncomingLength()) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            deriveKeyHash(PUK_KEY_DOMAIN, buffer, ISO7816.OFFSET_CDATA, len);
            wrapDataKey(null);
            JCSystem.beginTransaction();
            try {
                puk.update(buffer, ISO7816.OFFSET_CDATA, ApduConstants.PUK_SIZE);
                Util.arrayCopy(keyScratch, ApduConstants.AES_KEY_SIZE, wrappedDekByPuk, (short) 0,
                        ApduConstants.AES_KEY_SIZE);
                pukPersonalized = true;
                JCSystem.commitTransaction();
            } finally {
                if (JCSystem.getTransactionDepth() != (byte) 0) {
                    JCSystem.abortTransaction();
                }
            }
        } finally {
            clearSecrets();
            clearApduData(buffer);
        }
    }

    void handleUnblockByPuk(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 != ApduConstants.P1_PUK_UNBLOCK
                && p1 != ApduConstants.P1_PUK_LOCK
                && p1 != ApduConstants.P1_PUK_ADMIN_SESSION
                && p1 != ApduConstants.P1_PUK_RESET_PIN) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        try {
            short len = apdu.setIncomingAndReceive();
            sessionFlags[SESSION_ADMIN] = false;

            if (!pukPersonalized) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            if (puk.getTriesRemaining() == (byte) 0) {
                ISOException.throwIt(ApduConstants.SW_PUK_BLOCKED);
            }
            // A card the counter locked stays locked: only staff can lift it, the student cannot reset past it
            boolean resetPin = (p1 == ApduConstants.P1_PUK_RESET_PIN);
            if (resetPin && adminLocked) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }

            // A wrong length is checked as an empty PUK, so it costs a try like a wrong value
            short expectedLen = resetPin
                    ? (short) (ApduConstants.PUK_SIZE + ApduConstants.PIN_SIZE)
                    : (short) ApduConstants.PUK_SIZE;
            byte checkLen = (len == expectedLen) ? ApduConstants.PUK_SIZE : (byte) 0;
            if (!puk.check(buffer, ISO7816.OFFSET_CDATA, checkLen)) {
                byte triesLeft = puk.getTriesRemaining();
                if (triesLeft == (byte) 0) {
                    ISOException.throwIt(ApduConstants.SW_PUK_BLOCKED);
                }
                ISOException.throwIt((short) (ApduConstants.SW_PIN_TRIES_PREFIX | triesLeft));
            }
            puk.reset();

            if (p1 == ApduConstants.P1_PUK_LOCK) {
                dropDataKey();
                JCSystem.beginTransaction();
                adminLocked = true;
                pin.reset();
                JCSystem.commitTransaction();
                return;
            }

            if (p1 == ApduConstants.P1_PUK_UNBLOCK) {
                // Unblock keeps the student's own PIN: only the lock and the try counter are cleared
                JCSystem.beginTransaction();
                adminLocked = false;
                pin.resetAndUnblock();
                JCSystem.commitTransaction();
                return;
            }

            deriveKeyHash(PUK_KEY_DOMAIN, buffer, ISO7816.OFFSET_CDATA, ApduConstants.PUK_SIZE);
            unwrapDataKey(wrappedDekByPuk);

            if (p1 == ApduConstants.P1_PUK_ADMIN_SESSION) {
                sessionFlags[SESSION_ADMIN] = true;
                return;
            }

            // Reset PIN (forgotten PIN): the new PIN gets the same data key, so the profile stays readable
            short newPinOffset = (short) (ISO7816.OFFSET_CDATA + ApduConstants.PUK_SIZE);
            deriveKeyHash(null, buffer, newPinOffset, (short) ApduConstants.PIN_SIZE);
            wrapDataKey(null);
            JCSystem.beginTransaction();
            try {
                pin.resetAndUnblock();
                pin.update(buffer, newPinOffset, ApduConstants.PIN_SIZE);
                Util.arrayCopy(keyScratch, ApduConstants.AES_KEY_SIZE, wrappedDekByPin, (short) 0,
                        ApduConstants.AES_KEY_SIZE);
                JCSystem.commitTransaction();
            } finally {
                if (JCSystem.getTransactionDepth() != (byte) 0) {
                    JCSystem.abortTransaction();
                }
            }
            dropDataKey();
        } finally {
            clearSecrets();
            clearApduData(buffer);
        }
    }

    void encryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        requireDataKey();
        aesCipher.init(dataKey, Cipher.MODE_ENCRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    /**
     * Encrypts buf[off+16 .. off+16+len) in place under the data key, with a fresh random IV that is written to
     * buf[off .. off+16), so the same profile never gives the same ciphertext twice.
     */
    void encryptWithFreshIv(byte[] buf, short off, short len) {
        requireDataKey();
        rng.generateData(buf, off, ApduConstants.AES_BLOCK_SIZE);
        aesCipher.init(dataKey, Cipher.MODE_ENCRYPT, buf, off, ApduConstants.AES_BLOCK_SIZE);
        short dataOff = (short) (off + ApduConstants.AES_BLOCK_SIZE);
        aesCipher.doFinal(buf, dataOff, len, buf, dataOff);
    }

    /** Decrypts IV || ciphertext, totalLen bytes in all, from src into dst. */
    void decryptWithIv(byte[] src, short off, short totalLen, byte[] dst, short dstOff) {
        requireDataKey();
        aesCipher.init(dataKey, Cipher.MODE_DECRYPT, src, off, ApduConstants.AES_BLOCK_SIZE);
        aesCipher.doFinal(src, (short) (off + ApduConstants.AES_BLOCK_SIZE),
                (short) (totalLen - ApduConstants.AES_BLOCK_SIZE), dst, dstOff);
    }

    void decryptAesCbc(byte[] inBuf, short inOff, short len, byte[] outBuf, short outOff) {
        requireDataKey();
        aesCipher.init(dataKey, Cipher.MODE_DECRYPT);
        aesCipher.doFinal(inBuf, inOff, len, outBuf, outOff);
    }

    /**
     * Encrypts or decrypts an avatar chunk using AES-128 CTR keyed by the avatar key (wrapped under the data key).
     * The counter block is the 8-byte avatar nonce, which changes whenever a new avatar starts at offset 0,
     * followed by the 2-byte block index.
     */
    void xorAvatarWithAesCtr(byte[] src, short srcOff, byte[] dst, short dstOff,
                             short avatarOffset, short len, byte[] scratch16, short scratchOff,
                             byte[] nonce, short nonceOff) {
        try {
            decryptAesCbc(wrappedAvatarKey, (short) 0, ApduConstants.AES_KEY_SIZE, keyScratch, (short) 0);
            workKey.setKey(keyScratch, (short) 0);

            short currentBlock = (short) -1;
            for (short i = (short) 0; i < len; i++) {
                short pos = (short) (avatarOffset + i);
                short blockIdx = (short) ((pos >> 4) & (short) 0x0FFF);
                short byteInBlock = (short) (pos & (short) 0x0F);
                if (blockIdx != currentBlock) {
                    currentBlock = blockIdx;
                    Util.arrayFillNonAtomic(scratch16, scratchOff, ApduConstants.AES_BLOCK_SIZE, (byte) 0);
                    Util.arrayCopyNonAtomic(nonce, nonceOff, scratch16, scratchOff, ApduConstants.AVATAR_NONCE_SIZE);
                    scratch16[(short) (scratchOff + 14)] = (byte) ((blockIdx >> 8) & 0xFF);
                    scratch16[(short) (scratchOff + 15)] = (byte) (blockIdx & 0xFF);
                    aesCipher.init(workKey, Cipher.MODE_ENCRYPT);
                    aesCipher.doFinal(scratch16, scratchOff, ApduConstants.AES_BLOCK_SIZE, scratch16, scratchOff);
                }
                dst[(short) (dstOff + i)] = (byte) (src[(short) (srcOff + i)]
                        ^ scratch16[(short) (scratchOff + byteInBlock)]);
            }
        } finally {
            clearSecrets();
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
        if (adminLocked) {
            // A card the counter locked does not sign. A card locked by wrong PINs still proves that it is the
            // registered card, for the forgotten-PIN flow; the server refuses its login by the card status.
            ISOException.throwIt(ApduConstants.SW_AUTH_BLOCKED);
        }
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
     * Signs INS || P1 || payload of the command in the APDU buffer, so a receipt of one action (attendance,
     * borrow, return) never verifies as another action that carries the same payload.
     */
    short signReceipt(byte[] buffer, short dataLen) {
        rsaSigner.init(rsaPrivateKey, Signature.MODE_SIGN);
        rsaSigner.update(buffer, ISO7816.OFFSET_INS, (short) 2);
        return rsaSigner.sign(buffer, ISO7816.OFFSET_CDATA, dataLen, buffer, (short) 0);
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
