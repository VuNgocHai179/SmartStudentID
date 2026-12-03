package com.example.smartstudentid.ui.admin;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.smartstudentid.model.StudentCardRecord;

import org.junit.Test;

import java.util.Arrays;
import java.util.Calendar;
import java.util.Collections;

public class AdminPresentationTest {

    private static StudentCardRecord card(String status, boolean locked) {
        StudentCardRecord card = new StudentCardRecord("CT070301", "Nguyễn Minh Quân", "01/01/2004",
                "CT7C", "An toàn thông tin", "", locked, 85, 0);
        card.setCardStatus(status);
        return card;
    }

    @Test
    public void statusFollowsServerCodeThenLockFlag() {
        assertEquals(AdminCardStatus.ACTIVE, AdminCardStatus.of(card("ACTIVE", false)));
        assertEquals(AdminCardStatus.PIN_LOCKED, AdminCardStatus.of(card("", true)));
        assertEquals(AdminCardStatus.PIN_LOCKED, AdminCardStatus.of(card("ACTIVE", true)));
        assertEquals(AdminCardStatus.REVOKED, AdminCardStatus.of(card("revoked", true)));
        assertEquals(AdminCardStatus.EXPIRED, AdminCardStatus.of(card("EXPIRED", false)));
    }

    @Test
    public void countsCoverEveryCardOnce() {
        assertArrayEquals(new int[]{2, 1, 1, 0}, AdminCardStatus.count(Arrays.asList(
                card("ACTIVE", false), card("ACTIVE", false), card("ACTIVE", true), card("REVOKED", true))));
        assertArrayEquals(new int[4], AdminCardStatus.count(Collections.emptyList()));
    }

    @Test
    public void moneyUsesDotSeparators() {
        assertEquals("0 đ", AdminLabels.money(0));
        assertEquals("50.000.000 đ", AdminLabels.money(50_000_000));
    }

    @Test
    public void auditNeverShowsRawCodes() {
        assertEquals("Thu hồi thẻ", AdminLabels.auditAction("REVOKE_CARD"));
        assertEquals("Đăng nhập thẻ thất bại", AdminLabels.auditAction("RSA_AUTH_FAILED"));
        assertEquals("Điểm danh", AdminLabels.auditAction("ATTENDANCE_CT070301"));
        assertEquals("Hoạt động khác", AdminLabels.auditAction("SOMETHING_NEW"));
        assertEquals("Hoạt động khác", AdminLabels.auditAction(""));
    }

    @Test
    public void technicalAuditRowsAreHiddenButFailuresStay() {
        for (String code : new String[]{"RSA_AUTH_SUCCESS", "ISSUE_OR_SYNC_CARD", "APDU_ATTENDANCE",
                "APDU_BORROW_BOOK", "APDU_RETURN_BOOK", "ACTIVATE_CARD", "LOAD_SCR"}) {
            assertTrue(code, AdminLabels.isTechnicalAudit(code));
        }
        assertFalse(AdminLabels.isTechnicalAudit("RSA_AUTH_FAILED"));
        assertFalse(AdminLabels.isTechnicalAudit("ISSUE_CARD"));
        assertFalse(AdminLabels.isTechnicalAudit("SOMETHING_NEW"));
        assertFalse(AdminLabels.isTechnicalAudit(""));
    }

    @Test
    public void unknownRolesAndStatusesStayVisible() {
        assertEquals("AUDITOR", AdminLabels.role("AUDITOR"));
        assertEquals("INVALID_SIGNATURE", AdminCardStatus.labelOf("INVALID_SIGNATURE"));
    }

    @Test
    public void dayHeadingSwitchesAtMidnight() {
        Calendar now = Calendar.getInstance();
        now.set(2026, Calendar.MARCH, 1, 0, 5, 0);
        long nowMs = now.getTimeInMillis();
        long sec = nowMs / 1000L;
        assertEquals("Hôm nay", AdminLabels.day(sec, nowMs));
        assertEquals("Hôm qua", AdminLabels.day(sec - 600, nowMs));
        assertEquals("27/02/2026", AdminLabels.day(sec - 600 - 24 * 3600, nowMs));
        assertEquals("Không rõ ngày", AdminLabels.day(0, nowMs));
    }

    @Test
    public void initialsHandleShortAndMissingNames() {
        assertEquals("VH", AdminUi.initials("  vũ ngọc hải "));
        assertEquals("AN", AdminUi.initials("An"));
        assertEquals("A", AdminUi.initials(" A"));
        assertEquals("SV", AdminUi.initials(null));
    }

    @Test
    public void noticeToneFollowsMessagePrefix() {
        assertEquals(AdminUi.Tone.BLUE, AdminUi.noticeTone("Đang thu hồi thẻ..."));
        assertEquals(AdminUi.Tone.GREEN, AdminUi.noticeTone("✓ Đã thu hồi"));
        assertEquals(AdminUi.Tone.RED, AdminUi.noticeTone("❌ Sai PUK"));
    }
}
