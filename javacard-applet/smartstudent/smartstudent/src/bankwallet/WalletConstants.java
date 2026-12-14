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

    /**
     * The balance lives on the server. The chip only approves a payment: after a fresh VERIFY it signs
     * [0x44] || amount(4) || timestamp(4) || server nonce(16) || merchant code(1..16) with its RSA key.
     */
    static final byte INS_AUTHORIZE_PAYMENT = (byte) 0x44;

    static final byte P1_PUK_UNBLOCK = (byte) 0x00;
    static final byte P1_PUK_LOCK = (byte) 0x01;
    /** INS 0x12 P1=03: data = PUK(8) || new PIN(6); refused with 6985 while the wallet is admin-locked. */
    static final byte P1_PUK_RESET_PIN = (byte) 0x03;

    static final byte P1_SET_PUK = (byte) 0x00;

    static final byte P1_RSA_GEN_AND_GET_MOD = (byte) 0x00;
    static final byte P1_RSA_GET_MOD = (byte) 0x01;
    static final byte P1_RSA_GET_EXP = (byte) 0x02;

    /** Log entry: [type 1][amount 4][timestamp 4]. */
    static final byte LOG_TYPE_PAYMENT = (byte) 0x07;
    static final byte MAX_LOG_ENTRIES = (byte) 10;
    static final byte LOG_ENTRY_SIZE = (byte) 9;

    static final byte PIN_TRY_LIMIT = (byte) 3;
    static final byte PUK_TRY_LIMIT = (byte) 5;
    static final byte PIN_SIZE = (byte) 6;
    static final byte PUK_SIZE = (byte) 8;
    static final short RSA_1024_BLOCK_SIZE = (short) 128;
    static final short PAYMENT_NONCE_SIZE = (short) 16;
    static final short MERCHANT_CODE_MAX = (short) 16;
    /** amount(4) + timestamp(4) + nonce(16): the fixed part of an INS 0x44 command. */
    static final short PAYMENT_FIXED_SIZE = (short) 24;

    static final short TRANSIENT_BUFFER_SIZE = (short) 64;

    static final short SW_PIN_TRIES_PREFIX = (short) 0x63C0;
    static final short SW_WRONG_PUK = (short) 0x6300;
    static final short SW_AUTH_BLOCKED = (short) 0x6983;
    static final short SW_PUK_BLOCKED = (short) 0x6984;
}
