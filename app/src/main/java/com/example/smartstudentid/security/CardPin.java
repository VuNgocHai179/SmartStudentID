package com.example.smartstudentid.security;

import android.text.InputFilter;
import android.text.InputType;
import android.widget.EditText;

/** The PIN format people type for the student card and the wallet: exactly 6 digits. */
public final class CardPin {

    public static final int LENGTH = 6;
    public static final String FORMAT_ERROR = "Mã PIN phải gồm đúng 6 chữ số!";

    private CardPin() {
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
