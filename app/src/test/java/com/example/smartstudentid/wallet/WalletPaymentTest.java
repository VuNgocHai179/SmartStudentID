package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WalletPaymentTest {

    @Test
    public void aSignedPaymentGivesTheBalanceTheServerLeft() {
        WalletPayment.Result r = WalletPayment.parse("{\"ok\":true,\"studentId\":\"CT1\",\"amount\":25000,"
                + "\"merchant\":\"Căng-tin Học viện Khu A\",\"balanceBefore\":100000,\"balanceAfter\":75000,"
                + "\"txRef\":\"FT123\",\"message\":\"Đã thanh toán 25.000 đ.\"}");
        assertNotNull(r);
        assertTrue(r.ok);
        assertEquals(75_000, r.balanceAfter);
        assertEquals("FT123", r.txRef);
        assertEquals("Căng-tin Học viện Khu A", r.merchant);
    }

    @Test
    public void aWrongPinKeepsTheKeypadButALockedWalletDoesNot() {
        WalletPayment.Result wrong = WalletPayment.parse(
                "{\"ok\":false,\"errorCode\":\"WALLET_PIN_WRONG\",\"message\":\"PIN ví không đúng, còn 2 lần thử.\"}");
        assertFalse(wrong.ok);
        assertTrue(wrong.isWrongPin());
        assertEquals("PIN ví không đúng, còn 2 lần thử.", wrong.message);
        assertFalse(WalletPayment.parse("{\"ok\":false,\"errorCode\":\"WALLET_LOCKED\"}").isWrongPin());
    }

    @Test
    public void aBodyWithoutABalanceIsNotASuccess() {
        assertNull(WalletPayment.parse("<html>"));
        assertNull(WalletPayment.parse(""));
        assertFalse(WalletPayment.parse("{\"ok\":true}").ok);
    }

    @Test
    public void theAccountBalanceIsReadOrMinusOne() {
        assertEquals(150_000, WalletPayment.parseBalance(
                "{\"studentId\":\"CT1\",\"balance\":150000,\"maxBalance\":50000000,\"cardStatus\":\"ACTIVE\"}"));
        // Edge: zero is a balance, a missing or negative one is not
        assertEquals(0, WalletPayment.parseBalance("{\"balance\":0}"));
        assertEquals(-1, WalletPayment.parseBalance("{\"errorCode\":\"CARD_NOT_FOUND\"}"));
        assertEquals(-1, WalletPayment.parseBalance("{\"balance\":-5}"));
        assertEquals(-1, WalletPayment.parseBalance("not json"));
    }

    @Test
    public void openRequestsAreListedAndBrokenOnesSkipped() {
        java.util.List<WalletPayment.PaymentRequest> list = WalletPayment.parseRequests("{\"requests\":["
                + "{\"requestId\":\"PRAB23CD45EF\",\"studentId\":\"CT1\",\"merchantCode\":\"PARKING\","
                + "\"merchantName\":\"Trạm Gửi xe\",\"amount\":5000,\"note\":\"Gui xe\",\"status\":\"PENDING\","
                + "\"createdAt\":100,\"expiresAt\":1000},"
                + "{\"requestId\":\"bad id\",\"merchantCode\":\"PARKING\",\"amount\":5000,\"status\":\"PENDING\"},"
                + "{\"requestId\":\"PRPAID000001\",\"merchantCode\":\"PARKING\",\"amount\":5000,\"status\":\"PAID\"},"
                + "{\"requestId\":\"PRZERO000001\",\"merchantCode\":\"PARKING\",\"amount\":0,\"status\":\"PENDING\"}]}");
        assertNotNull(list);
        assertEquals(1, list.size());
        WalletPayment.PaymentRequest r = list.get(0);
        assertEquals("PRAB23CD45EF", r.requestId);
        assertEquals(1000L, r.expiresAt);
        MerchantPaymentQr qr = r.toPayment();
        assertEquals("PARKING", qr.merchantCode);
        assertEquals(5000, qr.amount);
        assertEquals("PRAB23CD45EF", qr.requestId);
    }

    @Test
    public void aFailedPollIsNotAnEmptyList() {
        assertNull(WalletPayment.parseRequests("<html>"));
        assertNull(WalletPayment.parseRequests("{\"errorCode\":\"UNAUTHORIZED\"}"));
        assertEquals(0, WalletPayment.parseRequests("{\"requests\":[]}").size());
    }
}
