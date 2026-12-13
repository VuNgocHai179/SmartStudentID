package com.example.smartstudentid.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class PinResetFormTest {

    @Test
    public void aSixDigitCodeAndTheSameNewPinTwiceCanBeSent() {
        assertNull(PinResetForm.error("004215", "975310", "975310"));
    }

    @Test
    public void eachWrongFieldGetsItsOwnMessage() {
        assertEquals("Nhập mã xác minh 6 số trong email.", PinResetForm.error("12345", "975310", "975310"));
        assertEquals("Nhập mã xác minh 6 số trong email.", PinResetForm.error(null, "975310", "975310"));
        assertEquals(CardPin.FORMAT_ERROR, PinResetForm.error("004215", "97531a", "97531a"));
        assertEquals("Không dùng lại mã PIN mặc định 123456. Hãy chọn mã PIN khác.",
                PinResetForm.error("004215", "123456", "123456"));
        assertEquals("Hai lần nhập mã PIN mới không khớp.", PinResetForm.error("004215", "975310", "975311"));
    }

    @Test
    public void edgeACodeWithSpacesOrSevenDigitsIsRefused() {
        assertEquals("Nhập mã xác minh 6 số trong email.", PinResetForm.error("004 215", "975310", "975310"));
        assertEquals("Nhập mã xác minh 6 số trong email.", PinResetForm.error("0042150", "975310", "975310"));
    }
}
