package com.example.smartstudentid.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CardPinTest {

    @Test
    public void acceptsExactlySixDigits() {
        assertTrue(CardPin.isValid("123456"));
        assertTrue(CardPin.isValid("000000"));
    }

    @Test
    public void rejectsOtherLengthsAndCharacters() {
        for (String pin : new String[]{null, "", "1234", "12345", "1234567", "12345678", "12345a", "12 456", "١٢٣٤٥٦"}) {
            assertFalse("accepted " + pin, CardPin.isValid(pin));
        }
    }
}
