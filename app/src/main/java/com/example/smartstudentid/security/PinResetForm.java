package com.example.smartstudentid.security;

/** Checks the forgotten-PIN form before it is sent: the code from the email and the new PIN typed twice. */
public final class PinResetForm {

    public static final int OTP_LENGTH = 6;

    private PinResetForm() {
    }

    /** The message to show, or null when the form can be sent. */
    public static String error(String otp, String newPin, String confirmPin) {
        if (otp == null || !otp.matches("[0-9]{" + OTP_LENGTH + "}")) {
            return "Nhập mã xác minh 6 số trong email.";
        }
        if (!CardPin.isValid(newPin)) {
            return CardPin.FORMAT_ERROR;
        }
        if ("123456".equals(newPin)) {
            return "Không dùng lại mã PIN mặc định 123456. Hãy chọn mã PIN khác.";
        }
        if (!newPin.equals(confirmPin)) {
            return "Hai lần nhập mã PIN mới không khớp.";
        }
        return null;
    }
}
