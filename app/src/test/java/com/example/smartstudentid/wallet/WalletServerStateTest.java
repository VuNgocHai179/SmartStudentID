package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WalletServerStateTest {

    @Test
    public void parsesTheBridgeAnswer() {
        WalletServerState s = WalletServerState.parse("{\"studentId\":\"CT070318\",\"balance\":475000,\"lastTxId\":42}");
        assertNotNull(s);
        assertEquals("CT070318", s.studentId);
        assertEquals(475000, s.balance);
        assertEquals(42L, s.lastTxId);
    }

    @Test
    public void refusesMissingOrBrokenAnswers() {
        assertNull(WalletServerState.parse(null));
        assertNull(WalletServerState.parse(""));
        assertNull(WalletServerState.parse("[]"));
        assertNull(WalletServerState.parse("<html>"));
        assertNull(WalletServerState.parse("{\"studentId\":\"CT070318\",\"balance\":1000}"));
        assertNull(WalletServerState.parse("{\"studentId\":\"CT070318\",\"balance\":-5,\"lastTxId\":1}"));
    }

    @Test
    public void aPosPaymentShowsTheNewBalanceAndReloadsTheHistory() {
        WalletServerState s = new WalletServerState("CT070318", 475000, 43);
        WalletServerState.Decision d = s.decide("CT070318", 42, 500000, 0);
        assertTrue(d.adoptBalance);
        assertTrue(d.reloadHistory);
    }

    @Test
    public void theFirstAnswerFixesTheBalanceWithoutReloadingTheHistory() {
        WalletServerState.Decision d = new WalletServerState("CT070318", 475000, 43).decide("CT070318", -1, 500000, 0);
        assertTrue(d.adoptBalance);
        assertFalse(d.reloadHistory);
    }

    @Test
    public void nothingChangedDoesNothing() {
        WalletServerState.Decision d = new WalletServerState("CT070318", 475000, 43).decide("ct070318", 43, 475000, 0);
        assertFalse(d.adoptBalance);
        assertFalse(d.reloadHistory);
    }

    @Test
    public void aReceiptStillWaitingForTheBridgeKeepsTheCardBalance() {
        // The phone paid by QR, the card holds 450000 but the bridge has not got the receipt yet
        WalletServerState.Decision d = new WalletServerState("CT070318", 475000, 43).decide("CT070318", 43, 450000, 1);
        assertFalse(d.adoptBalance);
    }

    @Test
    public void anotherStudentsStateIsIgnored() {
        WalletServerState.Decision d = new WalletServerState("OTHER01", 1000, 99).decide("CT070318", 43, 475000, 0);
        assertFalse(d.adoptBalance);
        assertFalse(d.reloadHistory);
    }
}
