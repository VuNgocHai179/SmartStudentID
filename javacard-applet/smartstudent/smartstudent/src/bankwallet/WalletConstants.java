package bankwallet;

/**
 * ISO 7816-4 APDU constants and sizing parameters for the independent
 * BankWalletApplet (AID: A0 00 00 00 62 03 01 0C 07 01).
 */
final class WalletConstants {

    private WalletConstants() {
    }

    static final byte CLA_WALLET = (byte) 0x80;

    static final byte INS_VERIFY_PIN = (byte) 0x10;
    static final byte INS_CHANGE_PIN = (byte) 0x11;
    static final byte INS_UNBLOCK_PUK = (byte) 0x12;
    static final byte INS_GET_PUBLIC_KEY = (byte) 0x13;
    static final byte INS_PERSONALIZE = (byte) 0x16;
    static final byte INS_GET_TX_LOG = (byte) 0x33;

    static final byte INS_WALLET_CREDIT = (byte) 0x40;
    static final byte INS_WALLET_DEBIT = (byte) 0x41;
    static final byte INS_WALLET_GET_BALANCE = (byte) 0x42;
    static final byte INS_GET_CREDIT_CHALLENGE = (byte) 0x43;

    static final byte P1_PUK_UNBLOCK = (byte) 0x00;
    static final byte P1_PUK_LOCK = (byte) 0x01;
    /** INS 0x12 P1=03: data = PUK(8) || new PIN(6); refused with 6985 while the wallet is admin-locked. */
    static final byte P1_PUK_RESET_PIN = (byte) 0x03;

    static final byte P1_SET_PUK = (byte) 0x00;
    static final byte P1_SET_ISSUER_MODULUS = (byte) 0x01;
    static final byte P1_SET_ISSUER_EXPONENT = (byte) 0x02;

    static final byte P1_RSA_GEN_AND_GET_MOD = (byte) 0x00;
    static final byte P1_RSA_GET_MOD = (byte) 0x01;
    static final byte P1_RSA_GET_EXP = (byte) 0x02;

    static final byte LOG_TYPE_CREDIT = (byte) 0x05;
    static final byte LOG_TYPE_DEBIT = (byte) 0x06;
    static final byte MAX_LOG_ENTRIES = (byte) 10;
    static final byte LOG_ENTRY_SIZE = (byte) 7;

    static final byte PIN_TRY_LIMIT = (byte) 3;
    static final byte PUK_TRY_LIMIT = (byte) 5;
    static final byte PIN_SIZE = (byte) 6;
    static final byte PUK_SIZE = (byte) 8;
    static final short RSA_1024_BLOCK_SIZE = (short) 128;
    static final short CREDIT_CHALLENGE_SIZE = (short) 8;

    static final short TRANSIENT_BUFFER_SIZE = (short) 64;

    static final short SW_PIN_TRIES_PREFIX = (short) 0x63C0;
    static final short SW_WRONG_PUK = (short) 0x6300;
    static final short SW_AUTH_BLOCKED = (short) 0x6983;
    static final short SW_PUK_BLOCKED = (short) 0x6984;
}
