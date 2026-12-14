package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class MerchantPaymentQrTest {

    @Test
    public void readsAFixedAmountPaymentQr() {
        MerchantPaymentQr qr = MerchantPaymentQr.parse("SSPAY|1|CANTEEN_A|Căng-tin Học viện Khu A|35000|Cơm trưa");
        assertNotNull(qr);
        assertEquals("CANTEEN_A", qr.merchantCode);
        assertEquals("Căng-tin Học viện Khu A", qr.merchantName);
        assertEquals(35000, qr.amount);
        assertTrue(qr.hasFixedAmount());
        assertEquals("Cơm trưa", qr.note);
    }

    @Test
    public void anEmptyAmountLetsThePayerTypeIt() {
        MerchantPaymentQr qr = MerchantPaymentQr.parse("SSPAY|1|PARKING|Trạm Gửi xe Học viện KMA||");
        assertNotNull(qr);
        assertFalse(qr.hasFixedAmount());
        assertEquals("", qr.note);
    }

    @Test
    public void acceptsTheLimitsAndRejectsJustOutsideThem() {
        assertNotNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000|"));
        assertNotNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|10000000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|0|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|10001000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1500|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|-5000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|99999999999|"));
    }

    @Test
    public void rejectsOtherQrCodesAndBrokenPayloads() {
        assertNull(MerchantPaymentQr.parse(null));
        assertNull(MerchantPaymentQr.parse("ATT|S1|123456"));
        assertNull(MerchantPaymentQr.parse("SSID2|CT070318|abc"));
        assertNull(MerchantPaymentQr.parse("SSPAY|2|SHOP|Shop|1000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||extra"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|shop lower|Shop|1000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP| |1000|"));
    }

    @Test
    public void refusesAPaymentToTheTopUpCounter() {
        assertNull(MerchantPaymentQr.parse("SSPAY|1|FIN|Quầy Tài vụ|50000|"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|FIN|Phòng TÀI VỤ|50000|"));
    }

    @Test
    public void aRequestQrCarriesItsIdAndAFixedAmount() {
        MerchantPaymentQr qr = MerchantPaymentQr.parse("SSPAY|1|LIBRARY_PRINT|Trung tâm Thư viện - In ấn|25000|In tai lieu|PRAB23CD45EF");
        assertNotNull(qr);
        assertTrue(qr.isRequest());
        assertEquals("PRAB23CD45EF", qr.requestId);
        assertEquals(25000, qr.amount);
        // A shared QR has no request
        assertFalse(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000|").isRequest());
        assertEquals("", MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000|").requestId);
    }

    @Test
    public void aRequestQrWithABadIdOrNoAmountIsRefused() {
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||PR1"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||PR12345678901234567890123"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||PR'1;--X"));
        assertNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop||note|PRAB23CD45EF"));
        assertNotNull(MerchantPaymentQr.parse("SSPAY|1|SHOP|Shop|1000||PRAB23"));
    }
}
