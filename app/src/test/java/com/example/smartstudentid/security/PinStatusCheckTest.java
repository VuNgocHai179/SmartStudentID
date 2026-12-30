package com.example.smartstudentid.security;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.smartstudentid.apdu.ApduClient;

import org.junit.Test;

public class PinStatusCheckTest {

    private static PinStatusCheck check(int http, String body, String pin) {
        return PinStatusCheck.of(new ApduClient.HttpJsonResult(http, body), pin);
    }

    private static String body(boolean mustChange, String status) {
        return "{\"studentId\":\"CT070318\",\"mustChangePin\":" + mustChange + ",\"cardStatus\":\"" + status + "\"}";
    }

    @Test
    public void loginStopsWhenTheStatusCannotBeRead() {
        assertNotNull("no answer", PinStatusCheck.of(null, "246810").error);
        assertNotNull("no network", check(0, "", "246810").error);
        assertNotNull("server error", check(500, "{}", "246810").error);
        assertNotNull("other card on the reader", check(403, "{\"error\":\"FORBIDDEN\"}", "246810").error);
        assertNotNull("not JSON", check(200, "<html>", "246810").error);
        assertNotNull("empty body", check(200, "", "246810").error);
        assertNotNull("a field is missing", check(200, "{\"cardStatus\":\"ACTIVE\"}", "246810").error);
    }

    @Test
    public void theDefaultPinMustBeChangedWhateverTheServerSays() {
        assertTrue(check(200, body(false, "ACTIVE"), "123456").mustChangePin);
        assertTrue(check(200, body(true, "ACTIVE"), "246810").mustChangePin);
    }

    @Test
    public void anActiveCardWithItsOwnPinLogsIn() {
        PinStatusCheck ok = check(200, body(false, "ACTIVE"), "246810");
        assertNull(ok.error);
        assertFalse(ok.mustChangePin);
        assertNull(ok.blockedStatus);
    }

    @Test
    public void aCardLockedAtTheCounterIsSentThereAndNotToThePinReset() {
        String locked = "{\"cardStatus\":\"PIN_LOCKED\",\"mustChangePin\":false,\"lockedAtCounter\":";
        String counter = PinStatusCheck.lockedMessage(new ApduClient.HttpJsonResult(200, locked + "true}"));
        assertTrue(counter, counter.contains("quầy") && !counter.contains("Quên mã PIN"));
        assertEquals(PinStatusCheck.PIN_LOCKED_MESSAGE,
                PinStatusCheck.lockedMessage(new ApduClient.HttpJsonResult(200, locked + "false}")));
        // Edge: an older bridge, no network or an unreadable answer
        assertEquals(PinStatusCheck.PIN_LOCKED_MESSAGE,
                PinStatusCheck.lockedMessage(new ApduClient.HttpJsonResult(200, body(false, "PIN_LOCKED"))));
        assertEquals(PinStatusCheck.PIN_LOCKED_MESSAGE, PinStatusCheck.lockedMessage(null));
        assertEquals(PinStatusCheck.PIN_LOCKED_MESSAGE,
                PinStatusCheck.lockedMessage(new ApduClient.HttpJsonResult(200, "<html>")));
    }

    @Test
    public void blockedCardsAreReported() {
        for (String status : new String[]{"REVOKED", "EXPIRED", "PIN_LOCKED"}) {
            assertEquals(status, check(200, body(false, status), "246810").blockedStatus);
        }
    }
}
