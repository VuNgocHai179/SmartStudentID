package com.example.smartstudentid.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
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

    @Test
    public void aPinCannotBeChangedBackToTheDefault() {
        assertEquals(CardPin.DEFAULT_PIN_ERROR, CardPin.changeError("246810", "123456", "123456"));
        assertNull(CardPin.changeError("123456", "246810", "246810"));
        assertEquals(CardPin.FORMAT_ERROR, CardPin.changeError("246810", "1234", "1234"));
        assertNotNull("typed differently", CardPin.changeError("246810", "135790", "135791"));
        assertNotNull("same PIN", CardPin.changeError("246810", "246810", "246810"));
    }
}
