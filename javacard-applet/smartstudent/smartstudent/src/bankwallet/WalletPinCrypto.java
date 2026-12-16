package bankwallet;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.RandomData;
import javacard.security.Signature;

/**
 * Manages the independent banking OwnerPIN, the card's own PUK (lock/unlock), the dedicated RSA-1024
 * key pair for transaction receipts and the issuer public key that must sign every top-up.
 */
class WalletPinCrypto {

    private final OwnerPIN pin;
    private final byte[] defaultPin;
    private final OwnerPIN puk;
    private boolean pukPersonalized;
    private boolean adminLocked;
    /**
     * [0] true from a correct VERIFY until one top-up or payment uses it;
     * [1] true from GET_CREDIT_CHALLENGE until the next top-up attempt. RAM only, cleared on deselect.
     */
    private final boolean[] transactionAuthorized;
    private final byte[] creditChallenge;
    private final RandomData rng;

    /** Issuer (bridge server) RSA-1024 public key, set once at issuance; a top-up needs its signature. */
    private final RSAPublicKey issuerKey;
    private boolean issuerModulusSet;
    private boolean issuerExponentSet;
    private final Signature issuerVerifier;

    private final KeyPair rsaKeyPair;
    private RSAPrivateKey rsaPrivateKey;
    private RSAPublicKey rsaPublicKey;
    private final Signature rsaSigner;

    WalletPinCrypto() {
        defaultPin = new byte[]{'1', '2', '3', '4', '5', '6'};
        adminLocked = false;
        // No PUK works until the issuer personalises one with INS 0x16 P1=00
        puk = new OwnerPIN(WalletConstants.PUK_TRY_LIMIT, WalletConstants.PUK_SIZE);
        pukPersonalized = false;

        pin = new OwnerPIN(WalletConstants.PIN_TRY_LIMIT, WalletConstants.PIN_SIZE);
        pin.update(defaultPin, (short) 0, (byte) defaultPin.length);
        transactionAuthorized = JCSystem.makeTransientBooleanArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
        creditChallenge = JCSystem.makeTransientByteArray(
                WalletConstants.CREDIT_CHALLENGE_SIZE, JCSystem.CLEAR_ON_DESELECT);
        rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);

        issuerKey = (RSAPublicKey) KeyBuilder.buildKey(
                KeyBuilder.TYPE_RSA_PUBLIC, KeyBuilder.LENGTH_RSA_1024, false);
        issuerModulusSet = false;
        issuerExponentSet = false;
        issuerVerifier = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);

        rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, KeyBuilder.LENGTH_RSA_1024);
        rsaKeyPair.genKeyPair();
        rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
        rsaSigner = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
    }

    void resetPinSession() {
        pin.reset();
    }

    byte getRemainingTriesForSelect() {
        return adminLocked ? (byte) 0 : pin.getTriesRemaining();
    }

    boolean isAdminLocked() {
        return adminLocked;
    }

    void requirePinValidated() {
        if (adminLocked || !pin.isValidated()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** Each top-up or payment needs its own VERIFY; reading the balance or the log does not. */
    void requireTransactionAuthorized() {
        requirePinValidated();
        if (!transactionAuthorized[0]) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** Called just before the balance changes, so a refused amount does not use up the PIN entry. */
    void consumeTransactionAuthorization() {
        transactionAuthorized[0] = false;
    }

    /** Wipes PIN or PUK bytes left in the APDU buffer once a command has been handled. */
    void clearApduData(byte[] buffer) {
        Util.arrayFillNonAtomic(buffer, ISO7816.OFFSET_CDATA,
                (short) (buffer.length - ISO7816.OFFSET_CDATA), (byte) 0);
    }

    /** Receives the whole command body, also when the reader hands it over in several pieces. */
    static short receiveAll(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        short expected = apdu.getIncomingLength();
        while (received < expected) {
            short n = apdu.receiveBytes((short) (ISO7816.OFFSET_CDATA + received));
            if (n <= (short) 0) {
                break;
            }
            received += n;
        }
        return received;
    }

    void handleVerifyPin(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        try {
            short len = apdu.setIncomingAndReceive();

            if (adminLocked || pin.getTriesRemaining() == (byte) 0) {
                ISOException.throwIt(WalletConstants.SW_AUTH_BLOCKED);
            }
            if (len != (short) WalletConstants.PIN_SIZE) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }

            if (!pin.check(buffer, ISO7816.OFFSET_CDATA, (byte) len)) {
                byte triesLeft = pin.getTriesRemaining();
                if (triesLeft == (byte) 0) {
                    ISOException.throwIt(WalletConstants.SW_AUTH_BLOCKED);
                }
                ISOException.throwIt((short) (WalletConstants.SW_PIN_TRIES_PREFIX | triesLeft));
            }
            transactionAuthorized[0] = true;
        } finally {
            clearApduData(buffer);
        }
    }

    void handleChangePin(APDU apdu) {
        requirePinValidated();
        byte[] buffer = apdu.getBuffer();
        try {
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
            if (newPinLen != WalletConstants.PIN_SIZE
                    || (short) (offset + newPinLen) != endOffset) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            short newPinOffset = offset;

            if (!pin.check(buffer, oldPinOffset, oldPinLen)) {
                byte triesLeft = pin.getTriesRemaining();
                if (triesLeft == (byte) 0) {
                    ISOException.throwIt(WalletConstants.SW_AUTH_BLOCKED);
                }
                ISOException.throwIt((short) (WalletConstants.SW_PIN_TRIES_PREFIX | triesLeft));
            }

            JCSystem.beginTransaction();
            pin.update(buffer, newPinOffset, newPinLen);
            JCSystem.commitTransaction();

            pin.check(buffer, newPinOffset, newPinLen);
        } finally {
            clearApduData(buffer);
        }
    }

    void handleUnblockByPuk(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 != WalletConstants.P1_PUK_UNBLOCK && p1 != WalletConstants.P1_PUK_LOCK
                && p1 != WalletConstants.P1_PUK_RESET_PIN) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        try {
            short len = apdu.setIncomingAndReceive();

            if (!pukPersonalized) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            if (puk.getTriesRemaining() == (byte) 0) {
                ISOException.throwIt(WalletConstants.SW_PUK_BLOCKED);
            }
            // A wallet the counter locked stays locked: only staff can lift it
            boolean resetPin = (p1 == WalletConstants.P1_PUK_RESET_PIN);
            if (resetPin && adminLocked) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }

            // A wrong length is checked as an empty PUK, so it costs a try like a wrong value
            short expectedLen = resetPin
                    ? (short) (WalletConstants.PUK_SIZE + WalletConstants.PIN_SIZE)
                    : (short) WalletConstants.PUK_SIZE;
            byte checkLen = (len == expectedLen) ? WalletConstants.PUK_SIZE : (byte) 0;
            if (!puk.check(buffer, ISO7816.OFFSET_CDATA, checkLen)) {
                byte triesLeft = puk.getTriesRemaining();
                if (triesLeft == (byte) 0) {
                    ISOException.throwIt(WalletConstants.SW_PUK_BLOCKED);
                }
                ISOException.throwIt((short) (WalletConstants.SW_PIN_TRIES_PREFIX | triesLeft));
            }
            puk.reset();

            JCSystem.beginTransaction();
            if (p1 == WalletConstants.P1_PUK_LOCK) {
                adminLocked = true;
                pin.reset();
            } else if (resetPin) {
                pin.resetAndUnblock();
                pin.update(buffer, (short) (ISO7816.OFFSET_CDATA + WalletConstants.PUK_SIZE),
                        WalletConstants.PIN_SIZE);
            } else {
                // Unblock keeps the student's own wallet PIN
                adminLocked = false;
                pin.resetAndUnblock();
            }
            JCSystem.commitTransaction();
        } finally {
            clearApduData(buffer);
        }
    }

    /**
     * INS 0x16, one-time issuance after the PIN: P1=00 stores the card's own 8-byte PUK,
     * P1=01 the issuer RSA-1024 modulus (128 bytes), P1=02 the issuer public exponent.
     * Each part can be written once; a later write is refused with 6985.
     */
    void handlePersonalize(APDU apdu) {
        requirePinValidated();
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        try {
            short len = receiveAll(apdu);
            if (len != apdu.getIncomingLength()) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            if (p1 == WalletConstants.P1_SET_PUK) {
                if (pukPersonalized) {
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
                if (len != WalletConstants.PUK_SIZE) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                JCSystem.beginTransaction();
                puk.update(buffer, ISO7816.OFFSET_CDATA, WalletConstants.PUK_SIZE);
                pukPersonalized = true;
                JCSystem.commitTransaction();
            } else if (p1 == WalletConstants.P1_SET_ISSUER_MODULUS) {
                if (issuerModulusSet) {
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
                if (len != WalletConstants.RSA_1024_BLOCK_SIZE) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                issuerKey.setModulus(buffer, ISO7816.OFFSET_CDATA, len);
                issuerModulusSet = true;
            } else if (p1 == WalletConstants.P1_SET_ISSUER_EXPONENT) {
                if (issuerExponentSet) {
                    ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                }
                if (len <= (short) 0 || len > (short) 4) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                issuerKey.setExponent(buffer, ISO7816.OFFSET_CDATA, len);
                issuerExponentSet = true;
            } else {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
        } finally {
            clearApduData(buffer);
        }
    }

    /** INS 0x43: a fresh 8-byte challenge the issuer must sign together with the top-up amount. */
    void handleGetCreditChallenge(APDU apdu) {
        requirePinValidated();
        if (!issuerModulusSet || !issuerExponentSet) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        byte[] buffer = apdu.getBuffer();
        rng.generateData(creditChallenge, (short) 0, WalletConstants.CREDIT_CHALLENGE_SIZE);
        transactionAuthorized[1] = true;
        Util.arrayCopyNonAtomic(creditChallenge, (short) 0, buffer, (short) 0, WalletConstants.CREDIT_CHALLENGE_SIZE);
        apdu.setOutgoingAndSend((short) 0, WalletConstants.CREDIT_CHALLENGE_SIZE);
    }

    /**
     * Checks the issuer's SHA1withRSA signature over challenge(8) || amount(4) || timestamp(4).
     * The challenge is used up by every attempt, right or wrong, so a signature works only once.
     */
    void requireIssuerCreditSignature(byte[] apduBuffer, short amountOff, short sigOff,
                                      byte[] scratch, short scratchOff) {
        if (!transactionAuthorized[1] || !issuerModulusSet || !issuerExponentSet) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        transactionAuthorized[1] = false;
        Util.arrayCopyNonAtomic(creditChallenge, (short) 0, scratch, scratchOff, WalletConstants.CREDIT_CHALLENGE_SIZE);
        Util.arrayFillNonAtomic(creditChallenge, (short) 0, WalletConstants.CREDIT_CHALLENGE_SIZE, (byte) 0);
        Util.arrayCopyNonAtomic(apduBuffer, amountOff, scratch,
                (short) (scratchOff + WalletConstants.CREDIT_CHALLENGE_SIZE), (short) 8);
        issuerVerifier.init(issuerKey, Signature.MODE_VERIFY);
        boolean ok = issuerVerifier.verify(scratch, scratchOff, (short) (WalletConstants.CREDIT_CHALLENGE_SIZE + 8),
                apduBuffer, sigOff, WalletConstants.RSA_1024_BLOCK_SIZE);
        Util.arrayFillNonAtomic(scratch, scratchOff, (short) (WalletConstants.CREDIT_CHALLENGE_SIZE + 8), (byte) 0);
        if (!ok) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    void handleGetOrGenPublicKey(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];

        if (p1 == WalletConstants.P1_RSA_GEN_AND_GET_MOD) {
            requirePinValidated();
            rsaKeyPair.genKeyPair();
            rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
            rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
            short modLen = rsaPublicKey.getModulus(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, modLen);
        } else if (p1 == WalletConstants.P1_RSA_GET_MOD) {
            short modLen = rsaPublicKey.getModulus(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, modLen);
        } else if (p1 == WalletConstants.P1_RSA_GET_EXP) {
            short expLen = rsaPublicKey.getExponent(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, expLen);
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    short signRsa(byte[] inBuf, short inOff, short inLen, byte[] outBuf, short outOff) {
        rsaSigner.init(rsaPrivateKey, Signature.MODE_SIGN);
        return rsaSigner.sign(inBuf, inOff, inLen, outBuf, outOff);
    }
}
