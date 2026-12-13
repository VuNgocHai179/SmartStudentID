package com.example.smartstudentid.security;

import java.util.Locale;

/** Checks the email-change form before it is sent: the new address with the card PIN, then the emailed code. */
public final class EmailChangeForm {

    public static final int MAX_LENGTH = 120;
    public static final String EMAIL_ERROR = "Email không hợp lệ. Hãy nhập dạng ten@gmail.com.";
    public static final String SAME_ERROR = "Đây đã là email nhận mã của bạn.";
    public static final String OTP_ERROR = "Nhập mã xác minh 6 số trong email mới.";

    private EmailChangeForm() {
    }

    /** The address as the bridge stores it: trimmed and lower case. */
    public static String normalize(String email) {
        return email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
    }

    /** Same rule as the bridge: a plain name@domain.tld, no spaces or display name. */
    public static boolean isValidEmail(String email) {
        String clean = normalize(email);
        return clean.length() <= MAX_LENGTH
                && clean.matches("[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\\.[a-z]{2,24}");
    }

    /** Message for step 1 (new email + current card PIN), or null when it can be sent. */
    public static String startError(String newEmail, String currentEmail, String pin) {
        if (!isValidEmail(newEmail)) return EMAIL_ERROR;
        if (normalize(newEmail).equals(normalize(currentEmail))) return SAME_ERROR;
        if (!CardPin.isValid(pin)) return CardPin.FORMAT_ERROR;
        return null;
    }

    /** Message for step 2 (the code sent to the new email), or null when it can be sent. */
    public static String confirmError(String otp) {
        return otp != null && otp.matches("[0-9]{" + PinResetForm.OTP_LENGTH + "}") ? null : OTP_ERROR;
    }
}
