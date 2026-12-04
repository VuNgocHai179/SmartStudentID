package com.example.smartstudentid.apdu;

/**
 * Encapsulates the response of an APDU command execution.
 */
public class CardResponse {
    public static final String NO_CARD_MESSAGE = "Chưa có thẻ trên đầu đọc. Hãy đặt thẻ lên rồi thử lại.";
    public static final String NO_READER_MESSAGE = "Mất kết nối đầu đọc. Hãy kiểm tra máy chủ trên PC rồi thử lại.";

    private final byte[] data;
    private final int sw;
    private final long executionTimeMs;
    private final String rawCommandHex;
    private final String rawResponseHex;

    public CardResponse(byte[] data, int sw, long executionTimeMs, String rawCommandHex, String rawResponseHex) {
        this.data = data != null ? data : new byte[0];
        this.sw = sw;
        this.executionTimeMs = executionTimeMs;
        this.rawCommandHex = rawCommandHex;
        this.rawResponseHex = rawResponseHex;
    }

    public byte[] getData() {
        return data;
    }

    public int getSw() {
        return sw;
    }

    public boolean isSuccess() {
        return sw == ApduCommands.SW_NO_ERROR;
    }

    /** True when the card may or may not have run the command (no answer, or the bridge lost the reader). */
    public boolean isResultUnknown() {
        return sw == ApduCommands.SW_NO_RESPONSE || sw == ApduCommands.SW_UNKNOWN_ERROR;
    }

    /** What to tell the user when the card gave no answer of its own, or null when it did answer. */
    public String connectionError() {
        switch (sw) {
            case ApduCommands.SW_NO_CARD:
                return NO_CARD_MESSAGE;
            case ApduCommands.SW_NO_READER:
                return NO_READER_MESSAGE;
            case ApduCommands.SW_NO_RESPONSE:
                return "Mất kết nối đầu đọc nên chưa biết kết quả. Hãy kiểm tra lại trước khi thao tác lần nữa.";
            case ApduCommands.SW_UNKNOWN_ERROR:
                return "Thẻ không trả lời. Hãy đặt lại thẻ và kiểm tra kết quả trước khi thao tác lần nữa.";
            default:
                return null;
        }
    }

    /** The connection error when there is one, else the caller's own message. */
    public String failureMessage(String cardRefusedMessage) {
        String error = connectionError();
        return error != null ? error : cardRefusedMessage;
    }

    public boolean isCardLocked() {
        return sw == ApduCommands.SW_AUTHENTICATION_METHOD_BLOCKED;
    }

    /**
     * Returns the number of remaining PIN attempts if the status word matches 63CX, or -1 otherwise.
     */
    public int getRemainingPinTries() {
        if ((sw & 0xFFF0) == ApduCommands.SW_PIN_TRIES_PREFIX) {
            return sw & 0x000F;
        }
        if (isCardLocked()) {
            return 0;
        }
        return -1;
    }

    public long getExecutionTimeMs() {
        return executionTimeMs;
    }

    public String getRawCommandHex() {
        return rawCommandHex;
    }

    public String getRawResponseHex() {
        return rawResponseHex;
    }

    public String getSwHex() {
        return String.format("%04X", sw & 0xFFFF);
    }
}
