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
                OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080/", "ABCDEFGH2345", false));
        assertEquals("http://192.168.1.5:8080/bank/pay?order=ABCDEFGH2345",
                OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080/", "ABCDEFGH2345", true));
        // An id that could change the URL is refused
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "ABCDEFGH2345&x=1", true));
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "@evil.example/", true));
        assertNull(OnlineTopUp.paymentPageUrl("http://192.168.1.5:8080", "abcdefgh2345", true));
        assertNull(OnlineTopUp.paymentPageUrl("", "ABCDEFGH2345", true));
    }

    @Test
    public void onlyABankOrderCountsAsRealMoney() {
        String order = "{\"ok\":true,\"order\":{\"orderId\":\"ABCDEFGH2345\",\"amount\":50000,"
                + "\"status\":\"AWAITING_PAYMENT\",\"payUrl\":\"%s?order=ABCDEFGH2345\"}}";
        OnlineTopUp.Order bank = OnlineTopUp.parseCreatedOrder(String.format(order, "/bank/pay"));
        assertTrue(bank.isRealBank() && bank.canOpenPaymentPage());
        assertFalse(OnlineTopUp.parseCreatedOrder(String.format(order, "/sandbox-bank/pay")).isRealBank());
        assertFalse(OnlineTopUp.parseCreatedOrder(String.format(order, "https://evil.example/bank/pay")).isRealBank());
        assertFalse(new OnlineTopUp.Order().isRealBank());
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
        assertTrue(l.needsClaim());
        assertTrue(l.sandbox);
        assertFalse(l.orders.get(0).canOpenPaymentPage());
        assertTrue(l.orders.get(1).canOpenPaymentPage());
        assertEquals("Đã thanh toán – chờ nạp vào thẻ", OnlineTopUp.statusLabel(l.orders.get(0).status));
    }

    @Test
    public void unknownOrdersAloneStillNeedAClaim() {
        OnlineTopUp.Listing l = OnlineTopUp.parseListing("{\"orders\":[],\"pendingAmount\":0,\"unknownCount\":1}");
        assertTrue(l.needsClaim());
    }

    @Test
    public void malformedBodiesGiveNothingToActOn() {
        assertTrue(OnlineTopUp.parseListing("<html>").orders.isEmpty());
        assertFalse(OnlineTopUp.parseListing("").needsClaim());
        assertFalse(OnlineTopUp.parseListing("{\"pendingAmount\":-5}").needsClaim());
        assertNull(OnlineTopUp.parseClaim("not json"));
        assertNull(OnlineTopUp.parseCreatedOrder("{\"ok\":false,\"errorCode\":\"INVALID_AMOUNT\"}"));
        assertNull(OnlineTopUp.parseCreatedOrder("{\"ok\":true,\"order\":{\"orderId\":\"x\"}}"));
    }

    @Test
    public void claimResultSumsTheAppliedOrders() {
        OnlineTopUp.ClaimResult r = OnlineTopUp.parseClaim("{\"ok\":true,\"errorCode\":\"\",\"message\":\"\","
                + "\"applied\":[{\"orderId\":\"ABCDEFGH2345\",\"amount\":100000,\"txRef\":\"FT1\",\"reconciled\":false},"
                + "{\"orderId\":\"KLMNPQRS6789\",\"amount\":50000,\"txRef\":\"FT2\",\"reconciled\":true}],"
                + "\"balanceAfter\":150000,\"pendingAmount\":0,\"unknownCount\":0}");
        assertNotNull(r);
        assertTrue(r.ok);
        assertEquals(150_000, r.appliedTotal());
        assertEquals(150_000, r.balanceAfter);

        OnlineTopUp.ClaimResult wrong = OnlineTopUp.parseClaim(
                "{\"ok\":false,\"errorCode\":\"WALLET_PIN_WRONG\",\"message\":\"Sai PIN\",\"applied\":[]}");
        assertTrue(wrong.isWrongPin());
        assertEquals(0, wrong.appliedTotal());
    }

    @Test
    public void aRefundIsNamedAndIsNoLongerMoneyToClaim() {
        assertEquals("Đang hoàn tiền", OnlineTopUp.statusLabel("REFUNDING"));
        assertEquals("Đã hoàn tiền về ngân hàng", OnlineTopUp.statusLabel("REFUNDED"));
        assertFalse(OnlineTopUp.parseListing("{\"orders\":[{\"orderId\":\"ABCDEFGH2345\",\"amount\":20000,"
                + "\"status\":\"REFUNDING\"}],\"pendingAmount\":0,\"unknownCount\":0}").needsClaim());
    }
}
