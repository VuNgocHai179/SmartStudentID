package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class OnlineTopUpTest {

    @Test
    public void amountLimitsMatchTheBridge() {
        assertNull(OnlineTopUp.validateAmount(10_000));
        assertNull(OnlineTopUp.validateAmount(5_000_000));
        assertNotNull(OnlineTopUp.validateAmount(9_000));
        assertNotNull(OnlineTopUp.validateAmount(5_001_000));
        assertNotNull(OnlineTopUp.validateAmount(10_500));
        assertNotNull(OnlineTopUp.validateAmount(-100_000));
    }

    @Test
    public void paymentPageIsBuiltFromTheBridgeAddressNotFromTheResponse() {
        assertEquals("http://192.168.1.5:8080/sandbox-bank/pay?order=ABCDEFGH2345",
                OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080/", "ABCDEFGH2345"));
        // An id that could change the URL is refused
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "ABCDEFGH2345&x=1"));
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "@evil.example/"));
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "abcdefgh2345"));
        assertNull(OnlineTopUp.paymentPageUrl("", "ABCDEFGH2345"));
    }

    @Test
    public void listingKeepsWellFormedOrdersAndPendingFields() {
        OnlineTopUp.Listing l = OnlineTopUp.parseListing("{\"orders\":["
                + "{\"orderId\":\"ABCDEFGH2345\",\"amount\":100000,\"status\":\"PAID\",\"payUrl\":\"\"},"
                + "{\"orderId\":\"KLMNPQRS6789\",\"amount\":50000,\"status\":\"AWAITING_PAYMENT\","
                + "\"payUrl\":\"/sandbox-bank/pay?order=KLMNPQRS6789\"},"
                + "{\"orderId\":\"bad id\",\"amount\":50000,\"status\":\"PAID\"}],"
                + "\"pendingAmount\":100000,\"unknownCount\":0,\"sandbox\":true}");
        assertEquals(2, l.orders.size());
        assertEquals(100_000, l.pendingAmount);
        assertTrue(l.hasPaidNotCredited());
        assertTrue(l.sandbox);
        assertFalse(l.orders.get(0).canOpenPaymentPage());
        assertTrue(l.orders.get(1).canOpenPaymentPage());
        assertEquals("Đã thanh toán – chờ vào ví (ví gần hạn mức)", OnlineTopUp.statusLabel(l.orders.get(0).status));
        assertEquals("Đã vào ví", OnlineTopUp.statusLabel(OnlineTopUp.APPLIED));
    }

    @Test
    public void nothingIsWaitingWhenEveryPaidOrderIsInTheAccount() {
        OnlineTopUp.Listing l = OnlineTopUp.parseListing("{\"orders\":[],\"pendingAmount\":0,\"unknownCount\":1}");
        assertFalse(l.hasPaidNotCredited());
    }

    @Test
    public void malformedBodiesGiveNothingToActOn() {
        assertTrue(OnlineTopUp.parseListing("<html>").orders.isEmpty());
        assertFalse(OnlineTopUp.parseListing("").hasPaidNotCredited());
        assertFalse(OnlineTopUp.parseListing("{\"pendingAmount\":-5}").hasPaidNotCredited());
        assertNull(OnlineTopUp.parseCreatedOrder("{\"ok\":false,\"errorCode\":\"INVALID_AMOUNT\"}"));
        assertNull(OnlineTopUp.parseCreatedOrder("{\"ok\":true,\"order\":{\"orderId\":\"x\"}}"));
    }
}
