package com.example.smartstudentid.model;

import java.util.Locale;

/**
 * Represents one of the 10 latest entries stored in the smart card's on-chip circular buffer (INS 0x33).
 */
public class OnCardActivityLog {
    private final int actionType;
    private final int itemCode;
    private final long timestampSeconds;

    public OnCardActivityLog(int actionType, int itemCode, long timestampSeconds) {
        this.actionType = actionType;
        this.itemCode = itemCode;
        this.timestampSeconds = timestampSeconds;
    }

    public int getActionType() {
        return actionType;
    }

    public int getItemCode() {
        return itemCode;
    }

    public String getItemCodeHex() {
        return String.format(Locale.US, "0x%04X", itemCode);
    }

    public long getTimestampSeconds() {
        return timestampSeconds;
    }

    public String getActionTitle() {
        switch (actionType) {
            case 1:
                return "Điểm danh lớp học";
            case 2:
                return "Mượn sách thư viện";
            case 3:
                return "Trả sách thư viện";
            case 4:
                return "Xác thực thẻ khuôn viên";
            case 5:
                return "Nạp tiền ví điện tử";
            case 6:
                return "Thanh toán ví điện tử";
            default:
                return "Giao dịch thẻ";
        }
    }
}
