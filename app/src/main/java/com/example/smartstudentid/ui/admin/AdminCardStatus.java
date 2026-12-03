package com.example.smartstudentid.ui.admin;

import androidx.annotation.ColorRes;
import androidx.annotation.DrawableRes;

import com.example.smartstudentid.R;
import com.example.smartstudentid.model.StudentCardRecord;

import java.util.List;

/**
 * Card status as shown on the admin screens. The overview counts, the list filter and the status
 * pills all use {@link #of}, so they cannot disagree.
 */
enum AdminCardStatus {
    ACTIVE("Hoạt động", R.color.emerald_500, R.color.emerald_700, R.drawable.bg_pill_green),
    PIN_LOCKED("Khóa PIN", R.color.amber_500, R.color.amber_600, R.drawable.bg_pill_amber),
    REVOKED("Thu hồi", R.color.red_600, R.color.red_600, R.drawable.bg_pill_red),
    EXPIRED("Hết hạn", R.color.slate_400, R.color.slate_600, R.drawable.bg_pill_slate);

    final String label;
    /** Solid marks: the strip, the dot and the overview bar. */
    @ColorRes final int markColor;
    @ColorRes final int textColor;
    @DrawableRes final int pillBackground;

    AdminCardStatus(String label, int markColor, int textColor, int pillBackground) {
        this.label = label;
        this.markColor = markColor;
        this.textColor = textColor;
        this.pillBackground = pillBackground;
    }

    static AdminCardStatus of(StudentCardRecord card) {
        String status = card.getEffectiveStatus();
        if ("REVOKED".equals(status)) return REVOKED;
        if ("EXPIRED".equals(status)) return EXPIRED;
        if ("PIN_LOCKED".equals(status) || card.isCardLocked()) return PIN_LOCKED;
        return ACTIVE;
    }

    /** Label for a status code from the server; other codes are returned unchanged. */
    static String labelOf(String code) {
        for (AdminCardStatus status : values()) {
            if (status.name().equals(code)) return status.label;
        }
        return code;
    }

    /** Number of cards per status, indexed by {@link #ordinal()}. */
    static int[] count(List<StudentCardRecord> cards) {
        int[] counts = new int[values().length];
        for (StudentCardRecord card : cards) {
            counts[of(card).ordinal()]++;
        }
        return counts;
    }
}
