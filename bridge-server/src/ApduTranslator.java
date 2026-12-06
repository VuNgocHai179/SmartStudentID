import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/**
 * Turns APDU commands, responses and status words into Vietnamese text. Used by the web APDU monitor and by
 * the JCIDE viewer. PIN and PUK values never appear in the text.
 */
final class ApduTranslator {

    private ApduTranslator() {
    }

    static boolean isSelect(byte[] cmdBytes) {
        return cmdBytes != null && cmdBytes.length >= 4 && cmdBytes[0] == 0x00 && cmdBytes[1] == (byte) 0xA4;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02X", b & 0xFF));
        return sb.toString();
    }

    static String[] describeApdu(byte[] cmdBytes) {
        if (cmdBytes == null || cmdBytes.length < 4) {
            return new String[]{"RAW APDU", "OTHER"};
        }
        int cla = cmdBytes[0] & 0xFF;
        int ins = cmdBytes[1] & 0xFF;
        int p1 = cmdBytes[2] & 0xFF;
        if (cla == 0x00 && ins == 0xA4) {
            String cmdHex = bytesToHex(cmdBytes);
            if (cmdHex.contains(BridgeServer.VirtualSmartCardEmulator.WALLET_AID_HEX)) {
                return new String[]{"SELECT BankWalletApplet (...07 01)", "SELECT"};
            }
            if (cmdHex.contains(BridgeServer.VirtualSmartCardEmulator.CAMPUS_AID_HEX)) {
                return new String[]{"SELECT SmartCampusApplet (...06 01)", "SELECT"};
            }
            return new String[]{"SELECT Applet (0xA4)", "SELECT"};
        }
        switch (ins) {
            case 0x10:
                return new String[]{"VERIFY_PIN (0x10)", "PIN"};
            case 0x11:
                return new String[]{"CHANGE_PIN (0x11)", "PIN"};
            case 0x12:
                return new String[]{p1 == 1 ? "PUK_LOCK (0x12 P1=01)" : (p1 == 2 ? "PUK_ADMIN_SESSION (0x12 P1=02)" : "UNBLOCK_PIN_PUK (0x12 P1=00)"), "PIN"};
            case 0x13:
                return new String[]{p1 == 0 ? "GEN_RSA_KEYPAIR (0x13 P1=00)" : (p1 == 1 ? "GET_RSA_MODULUS (0x13 P1=01)" : "GET_RSA_EXPONENT (0x13 P1=02)"), "RSA"};
            case 0x14:
                return new String[]{"SIGN_CHALLENGE RSA-1024 (0x14)", "RSA"};
            case 0x15:
                return new String[]{"RSA_DECRYPT K_priv (0x15)", "RSA"};
            case 0x20:
                return new String[]{"SET_STUDENT_INFO AES-128 (0x20)", "DATA"};
            case 0x21:
                return new String[]{p1 == 1 ? "GET_RAW_AES_CIPHERTEXT (0x21 P1=01)" : "GET_DECRYPTED_PROFILE (0x21 P1=00)", "DATA"};
            case 0x22:
                return new String[]{"UPLOAD_AVATAR_CHUNK AES-CTR (0x22)", "DATA"};
            case 0x23:
                return new String[]{"DOWNLOAD_AVATAR_CHUNK AES-CTR (0x23)", "DATA"};
            case 0x30:
                return new String[]{"GET_ACADEMIC_LIBRARY_STATUS (0x30)", "CAMPUS"};
            case 0x31:
                return new String[]{p1 == 2 ? "BORROW_BOOK + RSA (0x31 P1=02)" : "ATTENDANCE_SIGN + RSA (0x31 P1=01)", "CAMPUS"};
            case 0x32:
                return new String[]{p1 == 1 ? "RETURN_BOOK + RSA (0x32 P1=01)" : "UNSUPPORTED (0x32)", "CAMPUS"};
            case 0x33:
                return new String[]{"GET_ACTIVITY_LOG (0x33)", "CAMPUS"};
            case 0x40:
                return new String[]{"WALLET_CREDIT + RSA (0x40)", "WALLET"};
            case 0x41:
                return new String[]{"WALLET_DEBIT + RSA (0x41)", "WALLET"};
            case 0x42:
                return new String[]{"WALLET_GET_BALANCE (0x42)", "WALLET"};
            default:
                return new String[]{String.format("APDU INS=0x%02X P1=0x%02X", ins, p1), "OTHER"};
        }
    }

    static String explainSw(int sw) {
        int code = sw & 0xFFFF;
        if (code == 0x9000) return "Thành công";
        if ((code & 0xFFF0) == 0x63C0) {
            int tries = code & 0x0F;
            return "Sai PIN/PUK — còn " + tries + " lần thử";
        }
        switch (code) {
            case 0x6982: return "Chưa xác thực PIN hoặc không đủ quyền bảo mật";
            case 0x6983: return "Thẻ bị khóa do nhập sai PIN quá số lần";
            case 0x6984: return "Dữ liệu không hợp lệ hoặc đã khóa PUK";
            case 0x6985: return "Không thỏa điều kiện thực hiện";
            case 0x6A82: return "Không tìm thấy ứng dụng hoặc tệp trên thẻ";
            case 0x6A83: return "Không tìm thấy dữ liệu hoặc sách";
            case 0x6A84: return "Vượt giới hạn bộ nhớ hoặc hạn mức";
            case 0x6A86: return "Sai tham số P1/P2";
            case 0x6700: return "Sai độ dài gói lệnh APDU";
            case 0x6D00: return "Lệnh INS không được hỗ trợ";
            case 0x6E00: return "Lớp lệnh CLA không được hỗ trợ";
            case 0x6F00: return "Lỗi nội bộ đầu đọc hoặc thẻ";
            default: return String.format("Mã trạng thái 0x%04X", code);
        }
    }

    private static String formatVnd(long amount) {
        return String.format(Locale.US, "%,d đ", amount).replace(',', '.');
    }

    static String formatUnixTimestamp(long tsSec) {
        if (tsSec <= 0) return "";
        try {
            return java.time.Instant.ofEpochSecond(tsSec)
                    .atZone(java.time.ZoneId.systemDefault())
                    .format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss"));
        } catch (Exception e) {
            return String.valueOf(tsSec);
        }
    }

    private static String formatProfileUtf8(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "(trống)";
        String utf8 = new String(bytes, StandardCharsets.UTF_8).replace("\0", "").trim();
        String[] parts = utf8.split("\\|", -1);
        if (parts.length >= 5) {
            return "MSSV: " + parts[0]
                    + " • Họ tên: " + parts[1]
                    + " • Ngày sinh: " + parts[2]
                    + " • Lớp: " + parts[3]
                    + " • Khoa: " + parts[4];
        }
        return utf8;
    }

    static String explainApduCommand(byte[] cmdBytes) {
        if (cmdBytes == null || cmdBytes.length < 4) return "Gói lệnh APDU thô không hợp lệ";
        int cla = cmdBytes[0] & 0xFF;
        int ins = cmdBytes[1] & 0xFF;
        int p1 = cmdBytes[2] & 0xFF;
        int p2 = cmdBytes[3] & 0xFF;
        int lc = 0;
        byte[] cdata = new byte[0];
        if (cmdBytes.length > 5) {
            lc = cmdBytes[4] & 0xFF;
            if (cmdBytes.length >= 5 + lc && lc > 0) {
                cdata = Arrays.copyOfRange(cmdBytes, 5, 5 + lc);
            }
        }
        int le = (cmdBytes.length == 5) ? (cmdBytes[4] & 0xFF) : 0;

        if (cla == 0x00 && ins == 0xA4) {
            String aidHex = bytesToHex(cdata);
            if (aidHex.contains(BridgeServer.VirtualSmartCardEmulator.WALLET_AID_HEX)) {
                return "Chọn applet Ví điện tử BankWalletApplet (AID ...07 01)";
            }
            if (aidHex.contains(BridgeServer.VirtualSmartCardEmulator.CAMPUS_AID_HEX)) {
                return "Chọn applet Thẻ Sinh Viên SmartCampusApplet (AID ...06 01)";
            }
            return "Chọn ứng dụng (Applet) có AID " + aidHex;
        }

        switch (ins) {
            case 0x10:
                return "Xác thực mã PIN (" + lc + " ký tự, đã ẩn giá trị)";
            case 0x11: {
                int oldLen = cdata.length >= 1 ? (cdata[0] & 0xFF) : 0;
                int newLen = (cdata.length >= 2 + oldLen) ? (cdata[1 + oldLen] & 0xFF) : 0;
                if (oldLen > 0 && newLen > 0) {
                    return "Đổi mã PIN (" + oldLen + " ký tự cũ → " + newLen + " ký tự mới, đã ẩn), bọc lại khóa dữ liệu";
                }
                return "Đổi mã PIN (đã ẩn), bọc lại khóa dữ liệu";
            }
            case 0x12:
                if (p1 == 1) return "Khóa thẻ bằng mã PUK quản trị (" + lc + " ký tự, đã ẩn)";
                if (p1 == 2) return "Mở phiên quản trị bằng mã PUK (" + lc + " ký tự, đã ẩn)";
                return "Mở khóa thẻ bằng PUK & đặt lại PIN mặc định 123456";
            case 0x13:
                if (p1 == 0) return "Sinh cặp khóa RSA-1024 mới trên chip & xuất Modulus N";
                if (p1 == 1) return "Đọc Modulus N của khóa công khai RSA-1024 trên chip";
                return "Đọc số mũ công khai E của khóa RSA-1024 trên chip";
            case 0x14:
                return "Ký số SHA1withRSA bằng Private Key trên chip lên "
                        + (lc == 16 ? "Challenge đăng nhập (16 byte)" : ("dữ liệu xác thực (" + lc + " byte)"));
            case 0x15:
                return "Giải mã RSA-1024 khối dữ liệu " + lc + " byte bằng Private Key trên chip";
            case 0x20:
                return "Ghi & mã hóa AES-128 hồ sơ: " + formatProfileUtf8(cdata);
            case 0x21:
                return p1 == 1
                        ? "Đọc bản mã AES-128 CBC thô đang lưu trong EEPROM thẻ"
                        : "Đọc & giải mã AES-128 hồ sơ sinh viên trên thẻ";
            case 0x22: {
                int offset = (p1 << 8) | p2;
                return String.format(Locale.US, "Ghi mảnh ảnh chân dung vào EEPROM (offset=%dB [0x%02X%02X], %d byte)",
                        offset, p1, p2, lc);
            }
            case 0x23: {
                int offset = (p1 << 8) | p2;
                int reqLen = (lc == 1 && cdata.length >= 1) ? (cdata[0] & 0xFF) : le;
                return String.format(Locale.US, "Đọc mảnh ảnh chân dung từ EEPROM (offset=%dB [0x%02X%02X], tối đa %d byte)",
                        offset, p1, p2, reqLen > 0 ? reqLen : 240);
            }
            case 0x30:
                return "Đọc điểm rèn luyện, điểm danh và danh sách sách đang mượn";
            case 0x31:
            case 0x32: {
                if (cdata.length >= 6) {
                    int itemCode = ((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF);
                    long ts = ((long) (cdata[2] & 0xFF) << 24)
                            | ((long) (cdata[3] & 0xFF) << 16)
                            | ((long) (cdata[4] & 0xFF) << 8)
                            | (cdata[5] & 0xFF);
                    String action = (ins == 0x31 && p1 == 1) ? "Điểm danh lớp học"
                            : (ins == 0x31 && p1 == 2) ? "Mượn sách thư viện"
                            : (ins == 0x32 && p1 == 1) ? "Trả sách thư viện"
                            : "Thao tác không hỗ trợ";
                    String timeStr = formatUnixTimestamp(ts);
                    return String.format(Locale.US, "%s (mã 0x%04X%s) & ký RSA-1024",
                            action, itemCode, timeStr.isEmpty() ? "" : (" • " + timeStr));
                }
                return "Giao dịch học vụ/thư viện & ký RSA-1024";
            }
            case 0x33:
                return "Đọc tối đa 10 hoạt động gần nhất từ bộ nhớ vòng (Circular Buffer) trên chip";
            case 0x40:
            case 0x41: {
                String verb = (ins == 0x40) ? "Nạp tiền vào ví trên chip: +" : "Thanh toán trừ tiền ví trên chip: -";
                if (cdata.length >= 8) {
                    long amount = ((long) (cdata[0] & 0xFF) << 24)
                            | ((long) (cdata[1] & 0xFF) << 16)
                            | ((long) (cdata[2] & 0xFF) << 8)
                            | (cdata[3] & 0xFF);
                    long ts = ((long) (cdata[4] & 0xFF) << 24)
                            | ((long) (cdata[5] & 0xFF) << 16)
                            | ((long) (cdata[6] & 0xFF) << 8)
                            | (cdata[7] & 0xFF);
                    String timeStr = formatUnixTimestamp(ts);
                    return verb + formatVnd(amount) + (timeStr.isEmpty() ? "" : (" (" + timeStr + ")"));
                }
                return verb + "giao dịch ví (" + lc + " byte)";
            }
            case 0x42:
                return "Đọc số dư ví điện tử hiện tại trên BankWalletApplet";
            default:
                return String.format(Locale.US, "Lệnh APDU CLA=0x%02X INS=0x%02X P1=0x%02X P2=0x%02X (%d byte)",
                        cla, ins, p1, p2, lc);
        }
    }

    static String explainApduResponse(byte[] cmdBytes, byte[] dataBytes, int sw) {
        int code = sw & 0xFFFF;
        int len = dataBytes != null ? dataBytes.length : 0;
        if (code != 0x9000) {
            if (isSelect(cmdBytes) && (code == 0x6A82 || code == 0x6D00 || code == 0x6E00)) {
                // A failed SELECT goes to the applet selected before, which answers 6D00 or 6E00.
                return "Không chọn được applet — applet này chưa được cài trên thẻ";
            }
            return explainSw(sw) + (len > 0 ? (" (" + len + " byte)") : "");
        }
        if (cmdBytes == null || cmdBytes.length < 4) {
            return "Thành công (" + len + " byte)";
        }
        int cla = cmdBytes[0] & 0xFF;
        int ins = cmdBytes[1] & 0xFF;
        int p1 = cmdBytes[2] & 0xFF;
        int p2 = cmdBytes[3] & 0xFF;
        int lc = (cmdBytes.length > 5) ? (cmdBytes[4] & 0xFF) : 0;

        if (cla == 0x00 && ins == 0xA4) {
            if (len >= 2) {
                int tries = dataBytes[0] & 0xFF;
                int flag = dataBytes[1] & 0xFF;
                String pinState = tries == 0 ? "Thẻ đang khóa PIN" : ("Còn " + tries + " lần thử PIN");
                String aidHex = (cmdBytes.length >= 5 + lc && lc > 0)
                        ? bytesToHex(Arrays.copyOfRange(cmdBytes, 5, 5 + lc))
                        : "";
                String flagText = aidHex.contains(BridgeServer.VirtualSmartCardEmulator.WALLET_AID_HEX)
                        ? (flag == 1 ? "Ví sẵn sàng" : "Ví đang khóa")
                        : (flag == 1 ? "Đã có hồ sơ" : "Chưa có hồ sơ");
                return "Chọn Applet thành công — " + pinState + " • " + flagText;
            }
            return "Chọn Applet thành công";
        }

        switch (ins) {
            case 0x10:
                return "PIN hợp lệ — phiên làm việc trên chip đã mở";
            case 0x11:
                return "Đổi PIN thành công; hồ sơ giữ nguyên bản mã, chỉ khóa dữ liệu được bọc lại";
            case 0x12:
                if (p1 == 1) return "Đã khóa thẻ bằng PUK";
                if (p1 == 2) return "Phiên quản trị PUK đã mở";
                return "Đã mở khóa thẻ và đặt lại PIN mặc định 123456";
            case 0x13:
                if (p1 == 2 && len > 0) {
                    return "Số mũ công khai RSA E = " + new BigInteger(1, dataBytes);
                }
                return "Modulus N của khóa công khai RSA-1024 (" + len + " byte = " + (len * 8) + " bit)";
            case 0x14:
                return "Chữ ký số RSA-1024 (" + len + " byte) để máy chủ kiểm chứng bằng Public Key";
            case 0x15: {
                if (len > 0) {
                    String s = new String(dataBytes, StandardCharsets.UTF_8);
                    boolean printable = true;
                    for (int i = 0; i < s.length(); i++) {
                        char c = s.charAt(i);
                        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
                            printable = false;
                            break;
                        }
                    }
                    if (printable) return "Bản rõ sau giải mã RSA: " + s;
                }
                return "Đã giải mã RSA (" + len + " byte)";
            }
            case 0x20:
                return "Đã mã hóa AES-128 CBC và lưu hồ sơ vào EEPROM";
            case 0x21:
                if (p1 == 1) {
                    return "Bản mã AES-128 CBC thô (" + len + " byte = " + (len / 16)
                            + " khối 16B — không đọc được bản rõ nếu không có khóa AES từ PIN)";
                }
                return "Bản rõ hồ sơ: " + formatProfileUtf8(dataBytes);
            case 0x22:
                return "Đã ghi " + lc + " byte mảnh ảnh vào EEPROM";
            case 0x23: {
                int offset = (p1 << 8) | p2;
                if (len == 0) return "Hết dữ liệu ảnh (0 byte)";
                String extra = "";
                if (offset == 0 && len >= 4 && dataBytes[0] == 'R' && dataBytes[1] == 'I'
                        && dataBytes[2] == 'F' && dataBytes[3] == 'F') {
                    extra = " • đầu ảnh WebP (RIFF)";
                } else if (len < 240) {
                    extra = " • mảnh cuối";
                }
                return String.format(Locale.US, "Nhận %d byte dữ liệu nhị phân ảnh WebP (byte %d–%d%s)",
                        len, offset, offset + len, extra);
            }
            case 0x30: {
                if (len >= 6) {
                    int score = ((dataBytes[0] & 0xFF) << 8) | (dataBytes[1] & 0xFF);
                    int att = ((dataBytes[2] & 0xFF) << 8) | (dataBytes[3] & 0xFF);
                    int books = dataBytes[5] & 0xFF;
                    StringBuilder codes = new StringBuilder();
                    for (int i = 0; i < books && (6 + i * 2 + 1) < len; i++) {
                        int bc = ((dataBytes[6 + i * 2] & 0xFF) << 8) | (dataBytes[6 + i * 2 + 1] & 0xFF);
                        if (i > 0) codes.append(", ");
                        codes.append(String.format(Locale.US, "0x%04X", bc));
                    }
                    return "Điểm RL: " + score + " • Điểm danh: " + att + " buổi • Sách đang mượn: " + books
                            + (codes.length() > 0 ? (" (" + codes + ")") : "");
                }
                return "Trạng thái học vụ & thư viện (" + len + " byte)";
            }
            case 0x31:
            case 0x32:
                return "Đã cập nhật giao dịch nguyên tử & chữ ký số RSA-1024 (" + len + " byte)";
            case 0x33: {
                if (len >= 1) {
                    int cnt = dataBytes[0] & 0xFF;
                    return "Số bản ghi nhật ký trên chip: " + cnt + " (" + len + " byte)";
                }
                return "Nhật ký hoạt động trên chip (" + len + " byte)";
            }
            case 0x40:
            case 0x41:
                return "Đã cập nhật số dư ví nguyên tử & chữ ký biên lai RSA-1024 (" + len + " byte)";
            case 0x42:
                if (len >= 4) {
                    long bal = ((long) (dataBytes[0] & 0xFF) << 24)
                            | ((long) (dataBytes[1] & 0xFF) << 16)
                            | ((long) (dataBytes[2] & 0xFF) << 8)
                            | (dataBytes[3] & 0xFF);
                    return "Số dư ví trên chip: " + formatVnd(bal);
                }
                return "Số dư ví (" + len + " byte)";
            default:
                return "Thành công (" + len + " byte dữ liệu trả về)";
        }
    }
}
