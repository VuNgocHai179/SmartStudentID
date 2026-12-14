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
import javacard.security.Signature;

/**
 * Manages the independent banking OwnerPIN, the card's own PUK (lock/unlock), the dedicated RSA-1024
 * key pair that signs payment approvals.
 */
class WalletPinCrypto {

    private final OwnerPIN pin;
    private final byte[] defaultPin;
    private final OwnerPIN puk;
    private boolean pukPersonalized;
    private boolean adminLocked;
    /** [0] true from a correct VERIFY until one payment approval uses it. RAM only, cleared on deselect. */
    private final boolean[] transactionAuthorized;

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
        transactionAuthorized = JCSystem.makeTransientBooleanArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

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

    /** Each payment approval needs its own VERIFY; reading the log does not. */
    void requireTransactionAuthorized() {
        requirePinValidated();
        if (!transactionAuthorized[0]) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    /** Called once the command is valid, so a refused amount does not use up the PIN entry. */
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

    /** INS 0x16 P1=00, one-time issuance after the PIN: stores the card's own 8-byte PUK. A later write gets 6985. */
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
            } else {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
        } finally {
            clearApduData(buffer);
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
