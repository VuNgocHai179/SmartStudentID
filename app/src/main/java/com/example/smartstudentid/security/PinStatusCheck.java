package com.example.smartstudentid.security;

import com.example.smartstudentid.apdu.ApduClient;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * What the bridge says about a card right after its PIN was accepted. Login goes on only with a readable answer:
 * without one the app cannot know that the card still has the default PIN or was revoked.
 */
public final class PinStatusCheck {

    static final String UNREADABLE = "Chưa kiểm tra được trạng thái thẻ trên máy chủ nên chưa thể đăng nhập. "
            + "Hãy kiểm tra kết nối rồi thử lại.";

    /** Set when the status could not be read: show it and do not log in. */
    public final String error;
    public final boolean mustChangePin;
    /** REVOKED, EXPIRED or PIN_LOCKED, otherwise null. */
    public final String blockedStatus;

    private PinStatusCheck(String error, boolean mustChangePin, String blockedStatus) {
        this.error = error;
        this.mustChangePin = mustChangePin;
        this.blockedStatus = blockedStatus;
    }

    /** typedPin is the PIN the card just accepted: the default one must be changed whatever the bridge says. */
    public static PinStatusCheck of(ApduClient.HttpJsonResult response, String typedPin) {
        if (response == null || !response.isOk()) return new PinStatusCheck(UNREADABLE, false, null);
        try {
            JsonObject body = JsonParser.parseString(response.body).getAsJsonObject();
            String status = body.get("cardStatus").getAsString().toUpperCase(java.util.Locale.ROOT);
            boolean blocked = "REVOKED".equals(status) || "EXPIRED".equals(status) || "PIN_LOCKED".equals(status);
            return new PinStatusCheck(null,
                    CardPin.DEFAULT_PIN.equals(typedPin) || body.get("mustChangePin").getAsBoolean(),
                    blocked ? status : null);
        } catch (RuntimeException e) {
            // Not JSON, or without the two fields
            return new PinStatusCheck(UNREADABLE, false, null);
        }
    }
}
