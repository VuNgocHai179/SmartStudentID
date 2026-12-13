package smartstudent;

/**
 * ISO 7816-4 APDU constants, instruction codes, status words, and memory sizing
 * for the Smart Student ID Java Card applet.
 */
final class ApduConstants {

    private ApduConstants() {
    }

    // Standard CLA
    static final byte CLA_SMART_STUDENT = (byte) 0x80;

    // Group 1: PIN & PUK authentication
    static final byte INS_VERIFY_PIN = (byte) 0x10;
    static final byte INS_CHANGE_PIN = (byte) 0x11;
    static final byte INS_UNBLOCK_CARD_PUK = (byte) 0x12;

    // Group 2: RSA-1024 asymmetric cryptography
    static final byte INS_GET_PUBLIC_KEY = (byte) 0x13;
    static final byte INS_SIGN_CHALLENGE = (byte) 0x14;
    static final byte INS_RSA_DECRYPT = (byte) 0x15;
    /** One-time issuer personalisation of the card's own PUK (needs the PIN). */
    static final byte INS_SET_PUK = (byte) 0x16;

    // Group 3: Encrypted student profile & WebP avatar
    static final byte INS_SET_STUDENT_INFO = (byte) 0x20;
    static final byte INS_GET_STUDENT_INFO = (byte) 0x21;
    static final byte INS_UPLOAD_AVATAR_CHUNK = (byte) 0x22;
    static final byte INS_DOWNLOAD_AVATAR_CHUNK = (byte) 0x23;

    // Group 4: Academic, attendance & library
    static final byte INS_GET_ACADEMIC_LIBRARY_STATUS = (byte) 0x30;
    static final byte INS_BORROW_OR_ATTENDANCE = (byte) 0x31;
    static final byte INS_RETURN_BOOK = (byte) 0x32;
    static final byte INS_GET_ACTIVITY_LOG = (byte) 0x33;

    // P1 sub-commands
    static final byte P1_PUK_UNBLOCK = (byte) 0x00;
    static final byte P1_PUK_LOCK = (byte) 0x01;
    static final byte P1_PUK_ADMIN_SESSION = (byte) 0x02;
    /** INS 0x12 P1=03: data = PUK(8) || new PIN(6); refused with 6985 while the card is admin-locked. */
    static final byte P1_PUK_RESET_PIN = (byte) 0x03;

    static final byte P1_RSA_GEN_AND_GET_MOD = (byte) 0x00;
    static final byte P1_RSA_GET_MOD = (byte) 0x01;
    static final byte P1_RSA_GET_EXP = (byte) 0x02;

    static final byte P1_INFO_DECRYPTED = (byte) 0x00;
    static final byte P1_INFO_RAW_CIPHERTEXT = (byte) 0x01;

    static final byte P1_ACTION_ATTENDANCE = (byte) 0x01;
    static final byte P1_ACTION_BORROW_BOOK = (byte) 0x02;

    static final byte P1_ACTION_RETURN_BOOK = (byte) 0x01;

    // On-card circular log action types
    static final byte LOG_TYPE_ATTENDANCE = (byte) 0x01;
    static final byte LOG_TYPE_BORROW_BOOK = (byte) 0x02;
    static final byte LOG_TYPE_RETURN_BOOK = (byte) 0x03;

    // PIN, PUK & cryptographic sizing
    static final byte PIN_TRY_LIMIT = (byte) 3;
    static final byte PUK_TRY_LIMIT = (byte) 5;
    static final byte PIN_SIZE = (byte) 6;
    static final byte PUK_SIZE = (byte) 8;

    static final short AES_BLOCK_SIZE = (short) 16;
    static final short AES_KEY_SIZE = (short) 16;
    static final short SHA1_DIGEST_SIZE = (short) 20;
    static final short PIN_SALT_SIZE = (short) 16;
    static final short RSA_1024_BLOCK_SIZE = (short) 128;
    static final short LOGIN_CHALLENGE_SIZE = (short) 16;
    static final short AVATAR_NONCE_SIZE = (short) 8;

    // EEPROM & transient RAM buffer sizing
    static final short MAX_INFO_SIZE = (short) 256;
    static final short MAX_AVATAR_SIZE = (short) 8192;
    static final short MAX_AVATAR_CHUNK_SIZE = (short) 240;
    static final byte MAX_BORROWED_BOOKS = (byte) 5;
    static final byte MAX_LOG_ENTRIES = (byte) 10;
    static final byte LOG_ENTRY_SIZE = (byte) 7;
    static final short TRANSIENT_BUFFER_SIZE = (short) 256;

    // Custom Status Words
    static final short SW_PIN_TRIES_PREFIX = (short) 0x63C0;
    static final short SW_WRONG_PUK = (short) 0x6300;
    static final short SW_AUTH_BLOCKED = (short) 0x6983;
    static final short SW_PUK_BLOCKED = (short) 0x6984;
}
