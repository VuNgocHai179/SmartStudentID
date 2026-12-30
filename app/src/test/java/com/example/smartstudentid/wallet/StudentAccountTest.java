package com.example.smartstudentid.wallet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;

public class StudentAccountTest {

    @Test
    public void readsTheAccountAndDropsBrokenEntries() {
        StudentAccount.State s = StudentAccount.parseState("{\"balance\":75000,\"pinReady\":true,\"sandbox\":false,\"entries\":["
                + "{\"amount\":-25000,\"counterparty\":\"Căng-tin\",\"txRef\":\"TK1\",\"at\":9},null,{\"amount\":0}]}");
        assertEquals(75000, s.balance);
        assertTrue(s.pinReady);
        assertEquals(1, s.entries.size());
        assertEquals(-25000, s.entries.get(0).amount);
    }

    @Test
    public void anErrorIsNotAnEmptyAccount() {
        assertNull(StudentAccount.parseState("{\"errorCode\":\"DB_ERROR\"}"));
        assertNull(StudentAccount.parseState("<html>"));
        assertNull(StudentAccount.parseState(null));
        assertNull(StudentAccount.parseInvoices("{\"errorCode\":\"DB_ERROR\"}"));
    }

    @Test
    public void anInvoiceSaysWhenItIsDueOrHowItWasPaid() {
        List<StudentAccount.Invoice> l = StudentAccount.parseInvoices("{\"invoices\":["
                + "{\"id\":1,\"title\":\"Học phí\",\"amount\":12500000,\"dueDate\":\"2027-01-30\",\"status\":\"OPEN\"},"
                + "{\"id\":2,\"amount\":5000,\"dueDate\":\"2026-01-02\",\"status\":\"OPEN\",\"overdue\":true},"
                + "{\"id\":3,\"amount\":5000,\"status\":\"PAID\",\"method\":\"BANK\"},{\"id\":0,\"amount\":5}]}");
        assertEquals(3, l.size());
        assertEquals("Hạn 30/01/2027", l.get(0).statusLine());
        assertEquals("Quá hạn 02/01/2026", l.get(1).statusLine());
        assertEquals("Đã nộp bằng chuyển khoản", l.get(2).statusLine());
        assertFalse(l.get(2).isOpen());
    }

    @Test
    public void anAnswerThatCannotBeReadIsNotAFailedPayment() {
        assertNull(StudentAccount.parsePayment("{\"message\":\"Máy chủ không trả lời\"}"));
        assertTrue(StudentAccount.parsePayment("{\"ok\":true,\"balanceAfter\":0}").ok);
        assertTrue(StudentAccount.parsePayment("{\"ok\":false,\"errorCode\":\"ACCOUNT_PIN_NOT_SET\"}").needsCard());
        assertTrue(StudentAccount.parsePayment("{\"ok\":false,\"errorCode\":\"WALLET_PIN_WRONG\"}").isWrongPin());
    }

    @Test
    public void movesToTheCardOnlyWhatTheAccountHolds() {
        assertNull(StudentAccount.toCardError(50_000, 50_000));
        assertNotNull(StudentAccount.toCardError(51_000, 50_000));
        assertNotNull(StudentAccount.toCardError(9_000, 50_000));
        assertNotNull(StudentAccount.toCardError(10_500, 50_000));
        assertNotNull(StudentAccount.toCardError(10_001_000, 50_000_000));
    }
}
