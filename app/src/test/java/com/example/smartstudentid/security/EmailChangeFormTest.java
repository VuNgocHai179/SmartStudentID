package com.example.smartstudentid.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class EmailChangeFormTest {

    @Test
    public void aNewValidEmailWithTheCardPinCanBeSent() {
        assertNull(EmailChangeForm.startError("ten.moi@gmail.com", "cu@gmail.com", "975310"));
        assertNull(EmailChangeForm.startError("ten.moi@gmail.com", "", "975310"));
        assertNull(EmailChangeForm.confirmError("004215"));
    }

    @Test
    public void eachWrongFieldGetsItsOwnMessage() {
        assertEquals(EmailChangeForm.EMAIL_ERROR, EmailChangeForm.startError("khong-hop-le", "", "975310"));
        assertEquals(EmailChangeForm.EMAIL_ERROR, EmailChangeForm.startError("Ten <a@gmail.com>", "", "975310"));
        assertEquals(EmailChangeForm.SAME_ERROR, EmailChangeForm.startError(" CU@Gmail.com ", "cu@gmail.com", "975310"));
        assertEquals(CardPin.FORMAT_ERROR, EmailChangeForm.startError("moi@gmail.com", "cu@gmail.com", "97531"));
        assertEquals(EmailChangeForm.OTP_ERROR, EmailChangeForm.confirmError("12345"));
        assertEquals(EmailChangeForm.OTP_ERROR, EmailChangeForm.confirmError(null));
    }

    @Test
    public void edgeAddressIsStoredTrimmedInLowerCaseAndTooLongIsRefused() {
        assertEquals("moi@gmail.com", EmailChangeForm.normalize("  Moi@Gmail.COM "));
        StringBuilder longName = new StringBuilder();
        for (int i = 0; i < 60; i++) longName.append('a');
        String tooLong = longName + "@" + longName + ".com";
        assertEquals(EmailChangeForm.EMAIL_ERROR, EmailChangeForm.startError(tooLong, "", "975310"));
    }
}
