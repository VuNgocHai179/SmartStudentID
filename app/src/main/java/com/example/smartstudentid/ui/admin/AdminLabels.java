package com.example.smartstudentid.ui.admin;

import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;

/**
 * Vietnamese wording for the codes the server returns. Unknown roles are shown unchanged; unknown
 * log codes get a generic label because the entry's description already says what happened.
 */
final class AdminLabels {

    private AdminLabels() {}

    static String money(long amount) {
        return String.format(Locale.US, "%,d", amount).replace(',', '.') + " đ";
    }

    static String role(String role) {
        if (role == null) return "";
        switch (role) {
            case "SUPER_ADMIN": return "Quản trị hệ thống";
            case "CARD_ADMIN": return "Quản lý thẻ";
            case "LECTURER": return "Giảng viên";
            case "LIBRARIAN": return "Thủ thư";
            default: return role;
        }
    }

    static String auditAction(String action) {
        if (action == null || action.isEmpty()) return "Hoạt động khác";
        switch (action) {
            case "ADMIN_LOGIN": return "Đăng nhập quản trị";
            case "ADMIN_LOGOUT": return "Đăng xuất quản trị";
            case "CHANGE_ADMIN_PASSWORD": return "Đổi mật khẩu quản trị";
            case "CREATE_ADMIN_ACCOUNT": return "Tạo tài khoản cán bộ";
            case "ISSUE_CARD": return "Phát hành thẻ";
            case "UPDATE_CARD":
            case "UPSERT_CARD": return "Cập nhật thông tin thẻ";
            case "RSA_AUTH_FAILED": return "Đăng nhập thẻ thất bại";
            case "REISSUE_CARD": return "Cấp lại thẻ";
            case "REVOKE_CARD": return "Thu hồi thẻ";
            case "LOCK_BY_PUK": return "Khóa thẻ bằng PUK";
            case "UNBLOCK_BY_PUK": return "Mở khóa bằng PUK";
            case "STUDENT_PIN_CHANGED": return "Sinh viên đổi PIN";
            case "VERIFY_IDENTITY_QR": return "Xác thực QR định danh";
            case "ADMIN_TOPUP": return "Nạp tiền tại quầy";
            case "WALLET_CREDIT": return "Nạp tiền vào ví";
            case "WALLET_DEBIT": return "Thanh toán bằng ví";
            case "BORROW_BOOK": return "Mượn sách";
            case "RETURN_BOOK": return "Trả sách";
            case "OPEN_ATT_SESSION": return "Mở phiên điểm danh";
            case "CLOSE_ATT_SESSION": return "Đóng phiên điểm danh";
            default: return action.startsWith("ATTENDANCE_") ? "Điểm danh" : "Hoạt động khác";
        }
    }

    /** Internal protocol steps that older servers wrote to the log; not something a person did. */
    static boolean isTechnicalAudit(String action) {
        switch (action) {
            case "RSA_AUTH_SUCCESS":
            case "ISSUE_OR_SYNC_CARD":
            case "ACTIVATE_CARD":
            case "LOAD_SCR":
            case "APDU_ATTENDANCE":
            case "APDU_BORROW_BOOK":
            case "APDU_RETURN_BOOK":
                return true;
            default:
                return false;
        }
    }

    static String dateTime(long seconds) {
        return seconds <= 0 ? "--" : format("dd/MM/yyyy HH:mm", seconds);
    }

    static String time(long seconds) {
        return seconds <= 0 ? "--" : format("HH:mm", seconds);
    }

    /** Heading for a group of log entries of the same day. */
    static String day(long seconds, long nowMillis) {
        if (seconds <= 0) return "Không rõ ngày";
        Calendar day = Calendar.getInstance();
        day.setTimeInMillis(nowMillis);
        String date = format("dd/MM/yyyy", seconds);
        if (date.equals(format("dd/MM/yyyy", day.getTimeInMillis() / 1000L))) return "Hôm nay";
        day.add(Calendar.DAY_OF_YEAR, -1);
        if (date.equals(format("dd/MM/yyyy", day.getTimeInMillis() / 1000L))) return "Hôm qua";
        return date;
    }

    private static String format(String pattern, long seconds) {
        return new SimpleDateFormat(pattern, Locale.US).format(new Date(seconds * 1000L));
    }
}
