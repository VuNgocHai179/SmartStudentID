package com.example.smartstudentid.security;

import android.text.InputFilter;
import android.text.InputType;
import android.widget.EditText;

/** The PIN format people type for the student card and the wallet: exactly 6 digits. */
public final class CardPin {

    public static final int LENGTH = 6;
    public static final String FORMAT_ERROR = "Mã PIN phải gồm đúng 6 chữ số!";

    /** The PIN every card and wallet is issued with. */
    public static final String DEFAULT_PIN = "123456";
    public static final String DEFAULT_PIN_ERROR = "Không dùng lại mã PIN mặc định 123456. Hãy chọn mã PIN khác.";

    private CardPin() {
    }

    /** Why this PIN change cannot be sent to the card, or null when it can. */
    public static String changeError(String oldPin, String newPin, String confirmPin) {
        if (!isValid(oldPin) || !isValid(newPin)) return FORMAT_ERROR;
        if (DEFAULT_PIN.equals(newPin)) return DEFAULT_PIN_ERROR;
        if (!newPin.equals(confirmPin)) return "Hai lần nhập mã PIN mới không khớp!";
        if (newPin.equals(oldPin)) return "Mã PIN mới phải khác mã PIN hiện tại!";
        return null;
    }

    public static boolean isValid(String pin) {
        return pin != null && pin.matches("[0-9]{" + LENGTH + "}");
    }

    /** Makes the field a hidden numeric input that stops at {@link #LENGTH} digits. */
    public static void configure(EditText input) {
        input.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(LENGTH)});
    }
}
