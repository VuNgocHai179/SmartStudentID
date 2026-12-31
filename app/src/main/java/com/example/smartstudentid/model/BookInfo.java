package com.example.smartstudentid.model;

import java.util.Locale;

/** What the app shows about a title besides its loan state: which cover art it has, its topic and a short summary. */
public enum BookInfo {
    JAVA_CARD("java card technology", "Lập trình thẻ thông minh",
            "Cách viết ứng dụng chạy ngay trên chip thẻ: vòng đời applet, lệnh APDU, bộ nhớ của thẻ và giao dịch "
                    + "nguyên tử. Hợp với bạn muốn hiểu thẻ sinh viên này hoạt động ra sao."),
    MOBILE_SECURITY("owasp mobile", "Bảo mật di động",
            "Hướng dẫn kiểm thử bảo mật ứng dụng Android và iOS: lưu trữ dữ liệu, kết nối mạng, xác thực và chống "
                    + "dịch ngược. Dùng để tra cứu khi tự kiểm tra ứng dụng của mình."),
    PERFORMANCE("high performance android", "Tối ưu ứng dụng Android",
            "Làm ứng dụng Android chạy mượt và ít tốn pin: đo và sửa lỗi giật hình, bộ nhớ, CPU và lượng dữ liệu "
                    + "tải qua mạng."),
    CRYPTOGRAPHY("applied cryptography", "Mật mã ứng dụng",
            "Mật mã dùng trong thực tế: mã hoá đối xứng, khoá công khai, chữ ký số, chứng thư và cách ghép chúng "
                    + "thành một giao thức an toàn."),
    NETWORK_SECURITY("cryptography and network security", "Mật mã và an toàn mạng",
            "Giáo trình nền tảng: AES, RSA, hàm băm, chữ ký số, rồi tới các giao thức bảo vệ mạng như TLS và IPsec."),
    CARD_HANDBOOK("smart card handbook", "Thẻ thông minh",
            "Sách tra cứu về thẻ thông minh: cấu tạo chip, hệ điều hành thẻ, chuẩn ISO/IEC 7816, bảo mật và các ứng "
                    + "dụng như thẻ ngân hàng, thẻ SIM."),
    /** A title the app does not know, such as one the library added later. */
    GENERIC("", "", "");

    private final String titleStart;
    private final String topic;
    private final String summary;

    BookInfo(String titleStart, String topic, String summary) {
        this.titleStart = titleStart;
        this.topic = topic;
        this.summary = summary;
    }

    /** Never null: an unknown or missing title is GENERIC. */
    public static BookInfo of(String bookTitle) {
        String title = bookTitle == null ? "" : bookTitle.trim().toLowerCase(Locale.ROOT);
        for (BookInfo info : values()) {
            if (info != GENERIC && title.startsWith(info.titleStart)) return info;
        }
        return GENERIC;
    }

    public String getTopic() {
        return topic;
    }

    /** Empty when the app has nothing to say about the title. */
    public String getSummary() {
        return summary;
    }
}
