package cryptoprobe;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.TransactionException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

public final class CryptoRuntimeProbe extends Applet {
    private static final byte CLA = (byte) 0x80;
    private static final short BLOCK = 16;
    private static final short PROFILE_SIZE = 256;
    private static final short SW_CRYPTO_BASE = (short) 0x6F10;
    private static final short SW_TRANSACTION_BASE = (short) 0x6F20;
    private static final short SW_MISMATCH = (short) 0x6F30;
    private static final byte[] ABC = {0x61, 0x62, 0x63};

    private final byte[] scratch;
    private final byte[] profile;
    private final OwnerPIN pin;
    private AESKey key;
    private short encryptedLength;
    private short plainLength;

    private CryptoRuntimeProbe() {
        scratch = JCSystem.makeTransientByteArray(PROFILE_SIZE, JCSystem.CLEAR_ON_DESELECT);
        profile = new byte[PROFILE_SIZE];
        pin = new OwnerPIN((byte) 3, (byte) 8);
        register();
    }

    public static void install(byte[] data, short offset, byte length) {
        new CryptoRuntimeProbe();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_CLA] != CLA) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        byte p1 = buffer[ISO7816.OFFSET_P1];
        byte ins = buffer[ISO7816.OFFSET_INS];
        if (buffer[ISO7816.OFFSET_P2] != 0
                || (ins == 0x22 ? (p1 < 0 || p1 > 3)
                : (ins == 0x24 ? (p1 != 0 && p1 != 1) : p1 != 0))) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        try {
            switch (ins) {
                case 0x10:
                    digest(apdu, MessageDigest.ALG_SHA_256);
                    return;
                case 0x11:
                    digest(apdu, MessageDigest.ALG_SHA);
                    return;
                case 0x12:
                    RandomData.getInstance(RandomData.ALG_SECURE_RANDOM)
                            .generateData(buffer, (short) 0, BLOCK);
                    apdu.setOutgoingAndSend((short) 0, BLOCK);
                    return;
                case 0x20:
                    initializeFixture();
                    return;
                case 0x21:
                    verifyCbc(apdu);
                    return;
                case 0x22:
                    testTransaction(apdu, p1);
                    return;
                case 0x23:
                    Util.setShort(buffer, (short) 0, JCSystem.getMaxCommitCapacity());
                    Util.setShort(buffer, (short) 2, JCSystem.getUnusedCommitCapacity());
                    apdu.setOutgoingAndSend((short) 0, (short) 4);
                    return;
                case 0x24:
                    verifyProfile(p1 == 1);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (CryptoException failure) {
            ISOException.throwIt((short) (SW_CRYPTO_BASE | failure.getReason()));
        } catch (TransactionException failure) {
            ISOException.throwIt((short) (SW_TRANSACTION_BASE | failure.getReason()));
        }
    }

    private void digest(APDU apdu, byte algorithm) {
        MessageDigest digest = MessageDigest.getInstance(algorithm, false);
        short size = digest.doFinal(ABC, (short) 0, (short) ABC.length,
                apdu.getBuffer(), (short) 0);
        apdu.setOutgoingAndSend((short) 0, size);
    }

    private void initializeFixture() {
        if (key == null) {
            key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        }
        Util.arrayFillNonAtomic(scratch, (short) 0, PROFILE_SIZE, (byte) 0);
        key.setKey(scratch, (short) 0);
        Util.arrayCopyNonAtomic(scratch, (short) 0, profile, (short) 0, PROFILE_SIZE);
        setProfileMetadata(false);
    }

    private void requireKey() {
        if (key == null || !key.isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    private void verifyCbc(APDU apdu) {
        requireKey();
        Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        byte[] buffer = apdu.getBuffer();
        Util.arrayFillNonAtomic(scratch, (short) 0, BLOCK, (byte) 0);
        cipher.init(key, Cipher.MODE_ENCRYPT);
        short encrypted = cipher.doFinal(scratch, (short) 0, BLOCK, buffer, (short) 0);
        cipher.init(key, Cipher.MODE_DECRYPT);
        short decrypted = cipher.doFinal(buffer, (short) 0, encrypted, scratch, BLOCK);
        if (encrypted != BLOCK || decrypted != BLOCK
                || Util.arrayCompare(scratch, (short) 0, scratch, BLOCK, BLOCK) != 0) {
            ISOException.throwIt(SW_MISMATCH);
        }
        apdu.setOutgoingAndSend((short) 0, BLOCK);
    }

    private void testTransaction(APDU apdu, byte mode) {
        requireKey();
        boolean includeProfile = mode >= 2;
        boolean commit = (mode & 1) != 0;
        Util.arrayFillNonAtomic(scratch, (short) 0, PROFILE_SIZE, (byte) 0x5A);

        JCSystem.beginTransaction();
        short remaining;
        try {
            // All-FF key B is disjoint from the 0x5A profile fixture.
            Util.arrayFillNonAtomic(scratch, (short) 0, BLOCK, (byte) 0xFF);
            key.setKey(scratch, (short) 0);
            if (includeProfile) {
                Util.arrayFillNonAtomic(scratch, (short) 0, BLOCK, (byte) 0x5A);
                Util.arrayCopy(scratch, (short) 0, profile, (short) 0, PROFILE_SIZE);
                setProfileMetadata(true);
            }
            remaining = JCSystem.getUnusedCommitCapacity();
            if (commit) {
                JCSystem.commitTransaction();
            } else {
                JCSystem.abortTransaction();
            }
        } finally {
            if (JCSystem.getTransactionDepth() != 0) {
                JCSystem.abortTransaction();
            }
        }
        Util.setShort(apdu.getBuffer(), (short) 0, remaining);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    private void setProfileMetadata(boolean updated) {
        encryptedLength = updated ? PROFILE_SIZE : (short) 16;
        plainLength = updated ? (short) 240 : (short) 15;
        // Use eight bytes to exercise the maximum PIN-update workload.
        Util.arrayFillNonAtomic(scratch, (short) 0, (short) 8, pinByte(updated));
        pin.update(scratch, (short) 0, (byte) 8);
    }

    private byte pinByte(boolean updated) {
        return updated ? (byte) 0x32 : (byte) 0x31;
    }

    private void verifyProfile(boolean updated) {
        byte expected = updated ? (byte) 0x5A : (byte) 0;
        for (short i = 0; i < PROFILE_SIZE; i++) {
            if (profile[i] != expected) {
                ISOException.throwIt(SW_MISMATCH);
            }
        }
        if (encryptedLength != (updated ? PROFILE_SIZE : (short) 16)
                || plainLength != (updated ? (short) 240 : (short) 15)) {
            ISOException.throwIt(SW_MISMATCH);
        }
        Util.arrayFillNonAtomic(scratch, (short) 0, (short) 8, pinByte(updated));
        if (!pin.check(scratch, (short) 0, (byte) 8)) {
            ISOException.throwIt(SW_MISMATCH);
        }
    }
}
