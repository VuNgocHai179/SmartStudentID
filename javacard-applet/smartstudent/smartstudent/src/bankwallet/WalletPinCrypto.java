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
 * Manages the independent banking OwnerPIN, Admin PUK lock/unlock,
 * and dedicated RSA-1024 key pair for BankWalletApplet transaction receipts.
 */
class WalletPinCrypto {

    private final OwnerPIN pin;
    private final byte[] defaultPin;
    private final byte[] adminPuk;
    private boolean adminLocked;
    private byte pukTriesRemaining;
    /** True from a correct VERIFY until one top-up or payment uses it; RAM only, cleared on deselect. */
    private final boolean[] transactionAuthorized;

    private final KeyPair rsaKeyPair;
    private RSAPrivateKey rsaPrivateKey;
    private RSAPublicKey rsaPublicKey;
    private final Signature rsaSigner;

    WalletPinCrypto() {
        defaultPin = new byte[]{'1', '2', '3', '4', '5', '6'};
        adminPuk = new byte[]{'8', '8', '8', '8', '8', '8', '8', '8'};
        adminLocked = false;
        pukTriesRemaining = WalletConstants.PUK_TRY_LIMIT;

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

    void handleVerifyPin(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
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
    }

    void handleChangePin(APDU apdu) {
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
    }

    void handleUnblockByPuk(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 != WalletConstants.P1_PUK_UNBLOCK && p1 != WalletConstants.P1_PUK_LOCK) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        short len = apdu.setIncomingAndReceive();

        if (pukTriesRemaining == (byte) 0) {
            ISOException.throwIt(WalletConstants.SW_PUK_BLOCKED);
        }

        if (len != WalletConstants.PUK_SIZE
                || Util.arrayCompare(buffer, ISO7816.OFFSET_CDATA, adminPuk, (short) 0, WalletConstants.PUK_SIZE) != 0) {
            if (pukTriesRemaining > (byte) 0) {
                pukTriesRemaining--;
            }
            if (pukTriesRemaining == (byte) 0) {
                ISOException.throwIt(WalletConstants.SW_PUK_BLOCKED);
            }
            ISOException.throwIt((short) (WalletConstants.SW_PIN_TRIES_PREFIX | pukTriesRemaining));
        }

        pukTriesRemaining = WalletConstants.PUK_TRY_LIMIT;

        JCSystem.beginTransaction();
        if (p1 == WalletConstants.P1_PUK_LOCK) {
            adminLocked = true;
            pin.reset();
        } else {
            adminLocked = false;
            pin.resetAndUnblock();
            pin.update(defaultPin, (short) 0, (byte) defaultPin.length);
        }
        JCSystem.commitTransaction();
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
