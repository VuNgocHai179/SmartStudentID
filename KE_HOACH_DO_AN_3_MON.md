# Kế Hoạch Đồ Án Tích Hợp 3 Môn (Master Plan)

Đề tài: Hệ thống Quản lý và Ứng dụng Thẻ Sinh Viên Thông Minh Đa Năng (`SmartStudentID`)
Kiến trúc hiện thực: Ứng dụng Android cho Sinh viên (Java) kết nối PC Bridge & Admin Web Console (Java HTTP + SQLite) và 2 Applet Java Card cô lập (`SmartCampusApplet`, `BankWalletApplet`).

---

## 1. Kiến trúc tổng thể hệ thống (System Architecture)

Hệ thống tách biệt rõ máy khách di động cho sinh viên và bảng điều khiển quản trị trên máy tính. Ứng dụng Android chỉ đóng vai trò Client của chủ thẻ gồm 4 màn hình chức năng chính (`Thẻ SV`, `Điểm danh`, `Thư viện`, `Ví điện tử`), không tích hợp chức năng quản trị và không lưu CSDL dùng chung. Toàn bộ nghiệp vụ phát hành, nạp tiền, mở khóa PUK, quản lý ca điểm danh, kiểm tra QR định danh, Kiosk thư viện và quản trị SQLite 10 bảng đặt trên PC Bridge Web Console (`http://localhost:8080`).

```mermaid
flowchart TB
    subgraph Android ["Ứng dụng Android Sinh viên (Java)"]
        AUTH["Đăng nhập Thẻ & PIN\n- RSA-1024 Challenge-Response\n- Phiên PBKDF2 + EncryptedSharedPreferences\n- Ép đổi PIN mặc định 123456"]
        TAB1["Tab 1: Thẻ SV (Chỉ đọc)\n- Mặt thẻ, ảnh WebP, điểm rèn luyện\n- QR định danh động 30s (SSID2)\n- Đổi PIN thẻ + ký bằng chứng"]
        TAB2["Tab 2: Điểm danh\n- Quét QR HMAC (CameraX)\n- Nhập OTP 6 số / Đầu đọc\n- Ký biên lai RSA (INS 0x31)"]
        TAB3["Tab 3: Thư viện (Chỉ xem)\n- Đồng bộ sách mượn từ máy chủ\n- Đọc trạng thái & 10 nhật ký vòng trên chip"]
        TAB4["Tab 4: Ví điện tử\n- Thanh toán (INS 0x41) + PIN ví riêng\n- Kiểm tra biên lai 13B & sao kê"]
    end

    subgraph PC_Server ["PC Bridge & Admin Web Console (Java, cổng 8080)"]
        CONSOLE["Web Console Quản trị + API Bridge\n- Phát hành, sửa hồ sơ, nạp tiền, mở khóa PUK\n- Mở ca điểm danh, xác minh QR SSID2, Kiosk thư viện\n- APDU Monitor, Chip Inspector, SQL Explorer"]
        DB[("SQLite (bridge-server/data/smartcard.db)\n10 bảng: cards, attendance_logs, book_loans,\ncard_audit_logs, admin_accounts, wallet_transactions,\ncourses, enrollments, attendance_sessions, admin_audit_logs")]
        CONSOLE <--> DB
    end

    subgraph SmartCard ["Java Card (JCIDE / PC/SC hoặc Thẻ ảo)"]
        CAMPUS["SmartCampusApplet (AID ...06 01)\n- OwnerPIN + DEK AES-128 bọc theo PIN/PUK\n- Hồ sơ AES-CBC (IV ngẫu nhiên) + Ảnh AES-CTR\n- RSA-1024, Điểm danh, Sách, Nhật ký vòng"]
        WALLET["BankWalletApplet (AID ...07 01)\n- Cô lập theo Java Card Applet Firewall\n- OwnerPIN riêng + PUK riêng + RSA-1024 riêng\n- Nạp tiền ký phát hành (0x43/0x40), Thanh toán (0x41)"]
    end

    AUTH <-->|"HTTP/JSON + APDU"| CONSOLE
    TAB1 <-->|"HTTP/JSON + APDU"| CONSOLE
    TAB2 <-->|"HTTP/JSON + APDU"| CONSOLE
    TAB3 <-->|"HTTP/JSON + APDU"| CONSOLE
    TAB4 <-->|"HTTP/JSON + APDU"| CONSOLE
    CONSOLE <-->|"PC/SC (javax.smartcardio)\nhoặc VirtualSmartCardEmulator"| CAMPUS
    CONSOLE <-->|"PC/SC / Thẻ ảo"| WALLET
```

---

## 2. Chi tiết 7 Phân hệ chức năng theo mã nguồn thực tế

### 2.1. Phân hệ Quản trị Thẻ trên PC Web Console (`BridgeServer` cổng 8080)

1. Phát hành và quản lý thẻ (`Issue / Update / Revoke / Reissue / Mount`): tạo hồ sơ sinh viên, sinh PUK 8 chữ số riêng cho từng thẻ (`INS 0x16`), ghi hồ sơ và ảnh WebP, thu thập khóa công khai RSA-1024 của cả hai applet lưu vào bảng `cards`. Hỗ trợ gắn thẻ ảo vào đầu đọc để kiểm thử nhiều sinh viên.
2. Mở khóa hoặc khóa thẻ bằng PUK (`INS 0x12`), nạp tiền tại quầy cho sinh viên (`POST /api/cards/topup`), tạo ca điểm danh và phát mã QR HMAC động cho giảng viên, quét kiểm tra QR định danh `SSID2`, vận hành Kiosk mượn/trả sách.
3. Giám sát kỹ thuật phục vụ bảo vệ đồ án: APDU Monitor che bí mật PIN/PUK, Chip Inspector đối chiếu bản rõ và bản mã AES, nạp kịch bản `.scr` trong `javacard-applet/scripts`, và SQL Explorer chỉ đọc (`PRAGMA query_only = ON`).

### 2.2. Phân hệ Xác thực PIN/PUK & Mô hình Envelope Encryption trên chip

1. Cơ chế xác thực `OwnerPIN` trên chip giới hạn tối đa 3 lần nhập sai (`0x63C2`, `0x63C1`, `0x6983`). PUK 8 chữ số cho phép 5 lần thử (`0x6984`) và bắt buộc cá nhân hóa qua `INS 0x16` trước khi sử dụng.
2. Mã hóa dữ liệu bằng khóa dữ liệu ngẫu nhiên (DEK) trong `PinCryptoManager`: thay vì mã hóa trực tiếp hồ sơ bằng khóa dẫn xuất từ PIN, chip sinh khóa DEK AES-128 ngẫu nhiên lúc cài đặt applet. Chip lưu DEK dưới hai dạng đã bọc: bọc bởi khóa `SHA-1(salt || PIN)` và bọc bởi khóa `SHA-1(salt || "PUK" || PUK)`. Khi xác thực đúng PIN hoặc phiên quản trị PUK, DEK được giải bọc vào khóa tạm `CLEAR_ON_DESELECT` trên RAM.
3. Đổi mã PIN nguyên tử (`INS 0x11`): kiểm tra PIN cũ, dẫn xuất khóa KEK từ PIN mới rồi bọc lại chính DEK đó bên trong giao dịch `JCSystem.beginTransaction()` / `commitTransaction()`. Bản mã hồ sơ và ảnh trên EEPROM giữ nguyên, không phải giải mã hàng trăm byte dữ liệu cá nhân.
4. Quản lý phiên trên Android (`PinSessionManager` & `EncryptedCacheManager`): lần đầu quét thẻ xác thực RSA Challenge-Response 16 byte đối chiếu khóa công khai trong DB kèm nhập PIN. Phiên cục bộ băm PIN bằng `PBKDF2WithHmacSHA256` (10.000 vòng, salt 16 byte) trong `EncryptedSharedPreferences`; sai 3 lần tự động xóa sạch phiên (`Auto-Wipe`).

### 2.3. Phân hệ Hồ sơ Thẻ Sinh Viên (Tab 1 trên Android: `CardProfileFragment`)

1. Hiển thị mặt thẻ sinh viên ở chế độ chỉ đọc: ảnh chân dung WebP, MSSV, họ tên, ngày sinh, lớp, khoa, điểm rèn luyện, số buổi điểm danh và số dư ví. Nút tự sửa hồ sơ và đổi ảnh trên điện thoại đã được ẩn để đồng bộ dữ liệu tập trung từ Phòng Đào tạo.
2. Lưu trữ bảo mật trên chip: lệnh `INS 0x20` đệm PKCS#7, sinh IV ngẫu nhiên 16 byte mới cho mỗi lần ghi và mã hóa AES-128-CBC bằng DEK (tối đa 239 byte đầu vào). Ảnh chân dung WebP (khoảng 3,5 KB) truyền qua các gói 240 byte và mã hóa AES-128-CTR với nonce ngẫu nhiên 8 byte (`INS 0x22` / `0x23`).
3. QR định danh động 30 giây (`SSID2`): tạo chuỗi `SSID2|MSSV|Timestamp|Nonce4B|SigB64Url` ký bằng RSA-1024 (`INS 0x14`) bên trong hộp thoại và kiểm tra lại qua `POST /api/identity/verify-qr`.
4. Đổi mã PIN thẻ trên điện thoại (`INS 0x11`) kèm gửi bằng chứng ký số RSA tới `POST /api/cards/pin-changed` để máy chủ tắt cờ bắt buộc đổi PIN mặc định.

### 2.4. Phân hệ Ví Điện Tử cô lập theo Applet Firewall (Tab 4 trên Android: `SecurityOptLabFragment`)

1. Tách riêng sang `BankWalletApplet` (`AID A00000006203010C0701`) với mã PIN 6 chữ số riêng, PUK riêng, cặp khóa RSA-1024 riêng và nhật ký tài chính vòng 10 mục.
2. Quy trình Thanh toán trên Android (`INS 0x41`): bắt buộc nhập PIN ví riêng cho từng giao dịch (`transactionAuthorized[0]`), kiểm tra đủ số dư trong khối giao dịch nguyên tử, cập nhật số dư 4 byte (trần 50.000.000 VNĐ) và ký biên lai chuẩn 13 byte `[INS 1B][Số tiền 4B][Số dư mới 4B][Timestamp 4B]`.
3. Quy trình Nạp tiền (`INS 0x40`): ứng dụng Android chặn thao tác nạp tiền trực tiếp và hướng dẫn thực hiện tại quầy quản trị. Trên thẻ vật lý, nạp tiền yêu cầu lấy thử thách 8 byte một lần (`INS 0x43`) và đính kèm chữ ký RSA-1024 của đơn vị phát hành phủ lên `challenge || amount || timestamp`.

### 2.5. Phân hệ Điểm danh Lớp học (Tab 2 trên Android: `DynamicQrFragment` & `QrScannerActivity`)

1. Tự động lấy danh sách buổi điểm danh đang mở của các học phần sinh viên có đăng ký (`GET /api/attendance/active-sessions`).
2. Hỗ trợ ba cách ghi nhận có mặt: quét mã QR xoay vòng HMAC-SHA256 của giảng viên bằng CameraX (`ATT|...`), nhập mã OTP 6 số dự phòng theo khung thời gian, hoặc bấm điểm danh trực tiếp từ thẻ trên đầu đọc.
3. Thẻ ký số RSA-1024 (`INS 0x31 P1=0x01`) lên gói 10 byte `[SessionId 2B][Timestamp 4B][TimeSlot 4B]` (chữ ký phủ cả `INS || P1`) để máy chủ xác minh trước khi ghi bảng `attendance_logs`.

### 2.6. Phân hệ Thư viện & Nhật ký hoạt động trên chip (Tab 3 trên Android: `LibraryLabFragment`)

1. Trên ứng dụng Android, tab Thư viện hoạt động ở chế độ chỉ xem để theo dõi sách đang mượn qua `/api/books` (dữ liệu của sinh viên khác được ẩn bớt thông tin định danh).
2. Mượn và trả sách thực hiện tại Kiosk thư viện trên PC (`POST /api/library/kiosk-transact`), gọi `INS 0x31 P1=0x02` (tối đa 5 cuốn) hoặc `INS 0x32 P1=0x01` trong giao dịch nguyên tử, ký biên lai RSA và lưu CSDL kèm kiểm tra chống phát lại (`STALE_RECEIPT`, `REPLAYED_RECEIPT`).
3. Đọc 10 hoạt động gần nhất từ bộ nhớ vòng trên chip qua `INS 0x33`.

### 2.7. Phân hệ Kiểm chứng Bảo mật & Đánh giá hiệu năng

1. Giao diện Benchmark và Security Lab trong ứng dụng Android đã được gỡ để nhường chỗ cho Tab Ví điện tử; logic đo kiểm trong `LocalCacheManager.runBenchmarkSuite()` giữ lại ở tầng mã nguồn không gọi từ giao diện.
2. Việc kiểm chứng thực tế thực hiện bằng bộ công cụ tập trung: `APDU Monitor` và `Chip Inspector` trên Web Console, bộ kiểm thử tự động `SecurityHardeningTest`, `CardPinTest`, `BridgeRegressionTest`, và báo cáo kiểm thử xâm nhập OWASP MASTG tại `security-pentest/reports/latest-report.html`.

---

## 3. Danh sách Tập lệnh APDU Chuẩn hóa (`CLA = 0x80`)

### 3.1. `SmartCampusApplet` (`AID: A0 00 00 00 62 03 01 0C 06 01`)

| INS | Tên lệnh | Tham số `P1` / `P2` | Dữ liệu gửi (`CDATA`) | Dữ liệu nhận và Xử lý trên Thẻ |
| :---: | :--- | :--- | :--- | :--- |
| `0x10` | `INS_VERIFY_PIN` | `0x00`, `0x00` | Mã PIN (6 bytes) | Kiểm tra `OwnerPIN` (tối đa 3 lần sai), giải bọc DEK vào RAM. Trả `9000`, `63CX` hoặc `6983`. |
| `0x11` | `INS_CHANGE_PIN` | `0x00`, `0x00` | `[LenOld][OldPIN][LenNew][NewPIN]` | Kiểm tra PIN cũ, bọc lại DEK theo KEK từ PIN mới trong giao dịch nguyên tử. |
| `0x12` | `INS_UNBLOCK_CARD_PUK` | `P1=00`: Mở khóa về PIN mặc định<br>`P1=01`: Khóa thẻ<br>`P1=02`: Phiên quản trị | Mã PUK riêng của thẻ (8 bytes) | Yêu cầu đã nạp PUK (`0x16`). Mở khóa/khóa thẻ hoặc mở phiên quản trị PUK (tối đa 5 lần sai). |
| `0x13` | `INS_GET_PUBLIC_KEY` | `P1=00`: Sinh mới + Lấy N<br>`P1=01`: Lấy Modulus N<br>`P1=02`: Lấy Exponent E | Rỗng | Sinh cặp khóa `RSA-1024` (cần PIN hoặc phiên quản trị) hoặc đọc `(N, E)`. |
| `0x14` | `INS_SIGN_CHALLENGE` | `0x00`, `0x00` | Dữ liệu từ 16 bytes trở lên | Ký `SHA1withRSA`. Đúng 16B không cần PIN (từ chối nếu khóa thẻ); dài hơn 16B bắt buộc đã nhập PIN. |
| `0x15` | `INS_RSA_DECRYPT` | `0x00`, `0x00` | Bản mã RSA 128 bytes | Yêu cầu đã xác thực PIN. Giải mã bằng `Private Key` RSA-1024 trên chip. |
| `0x16` | `INS_SET_PUK` | `0x00`, `0x00` | Mã PUK riêng (8 bytes) | Yêu cầu đã xác thực PIN, chỉ ghi một lần. Nạp PUK và bọc DEK theo PUK. |
| `0x20` | `INS_SET_STUDENT_INFO` | `0x00`, `0x00` | Chuỗi UTF-8 (1 đến 239 bytes) | Cần PIN hoặc phiên quản trị. Sinh IV 16B ngẫu nhiên, đệm `PKCS#7`, mã hóa `AES-128-CBC` bằng DEK. |
| `0x21` | `INS_GET_STUDENT_INFO` | `P1=00`: Bản rõ<br>`P1=01`: IV + Bản mã | Rỗng | `P1=00` cần PIN để giải mã trả UTF-8; `P1=01` cần PIN hoặc phiên quản trị để đọc `IV || ciphertext`. |
| `0x22` | `INS_UPLOAD_AVATAR_CHUNK` | `P1-P2`: Offset (2 bytes) | Mảnh WebP tối đa 240 bytes | Cần PIN hoặc phiên quản trị. Sinh nonce 8B khi `offset=0` và mã hóa `AES-128-CTR`. |
| `0x23` | `INS_DOWNLOAD_AVATAR_CHUNK` | `P1-P2`: Offset (2 bytes) | Rỗng | Yêu cầu đã xác thực PIN. Giải mã `AES-128-CTR` và trả tối đa 240 bytes/gói. |
| `0x30` | `INS_GET_ACADEMIC_LIBRARY_STATUS` | `0x00`, `0x00` | Rỗng | Trả Điểm rèn luyện (2B), Số buổi điểm danh (2B), 1B dự trữ, Số sách (1B) và danh sách mã sách. |
| `0x31` | `INS_BORROW_OR_ATTENDANCE` | `P1=01`: Điểm danh<br>`P1=02`: Mượn sách | Điểm danh: 10B<br>Mượn sách: 6B | Cập nhật trạng thái trong giao dịch nguyên tử và ký RSA-1024 trên `INS || P1 || payload`. |
| `0x32` | `INS_RETURN_BOOK` | `P1=01`: Trả sách | `[Mã sách 2B][Timestamp 4B]` | Xóa sách khỏi danh sách mượn trong giao dịch nguyên tử và ký RSA-1024 trên `INS || P1 || payload`. |
| `0x33` | `INS_GET_ACTIVITY_LOG` | `0x00`, `0x00` | Rỗng | Đọc tối đa 10 hoạt động gần nhất (mỗi mục 7B) từ mảng vòng trên EEPROM. |

### 3.2. `BankWalletApplet` (`AID: A0 00 00 00 62 03 01 0C 07 01`)

| INS | Tên lệnh | Tham số `P1` / `P2` | Dữ liệu gửi (`CDATA`) | Dữ liệu nhận và Xử lý trên Thẻ |
| :---: | :--- | :--- | :--- | :--- |
| `0x10` | `INS_VERIFY_PIN` | `0x00`, `0x00` | PIN ví (6 bytes) | Kiểm tra `OwnerPIN` ví (3 lần sai) và mở cờ `transactionAuthorized[0]` cho 1 giao dịch. |
| `0x11` | `INS_CHANGE_PIN` | `0x00`, `0x00` | `[LenOld][OldPIN][LenNew][NewPIN]` | Đổi PIN ví trong giao dịch nguyên tử. |
| `0x12` | `INS_UNBLOCK_PUK` | `P1=00`: Mở khóa<br>`P1=01`: Khóa ví | PUK ví (8 bytes) | Yêu cầu đã nạp PUK qua `0x16`. Mở khóa về `123456` hoặc khóa ví. |
| `0x13` | `INS_GET_PUBLIC_KEY` | `P1=00/01/02` | Rỗng | Sinh cặp khóa RSA-1024 cho ví (`P1=00`, cần PIN) hoặc đọc `(N, E)`. |
| `0x16` | `INS_PERSONALIZE` | `P1=00`: PUK (8B)<br>`P1=01`: Mod N phát hành (128B)<br>`P1=02`: Exp E phát hành | Theo `P1` | Yêu cầu PIN ví, mỗi thành phần chỉ ghi một lần (`6985` nếu ghi đè). |
| `0x33` | `INS_GET_TX_LOG` | `0x00`, `0x00` | Rỗng | Đọc 10 giao dịch tài chính gần nhất (loại `0x05` nạp, `0x06` thanh toán). |
| `0x43` | `INS_GET_CREDIT_CHALLENGE` | `0x00`, `0x00` | Rỗng | Yêu cầu PIN ví và đã nạp khóa phát hành. Trả thử thách ngẫu nhiên 8B dùng một lần. |
| `0x40` | `INS_WALLET_CREDIT` | `0x00`, `0x00` | `[Số tiền 4B][Timestamp 4B][Chữ ký phát hành 128B]` | Kiểm tra PIN mới cho giao dịch và xác minh chữ ký phát hành trên `challenge || amount || ts`, cộng tiền (trần 50 triệu) và ký biên lai 13B. |
| `0x41` | `INS_WALLET_DEBIT` | `0x00`, `0x00` | `[Số tiền 4B][Timestamp 4B]` | Kiểm tra PIN mới cho giao dịch và đủ số dư, trừ tiền nguyên tử và ký biên lai 13B. |
| `0x42` | `INS_WALLET_GET_BALANCE` | `0x00`, `0x00` | Rỗng | Yêu cầu đã xác thực PIN ví. Trả về số dư hiện tại (4 bytes big-endian). |

---

## 4. Lộ trình Thực hiện theo 3 Mốc Báo Cáo (2026)

### Mốc 1 (30/11/2026): Giao diện Máy tính, Ý tưởng, Mã PIN & Lưu thông tin cơ bản
- [x] Mô tả chi tiết kiến trúc và nghiệp vụ hệ thống.
- [x] Tạo mã PIN, kiểm tra và đổi PIN, giới hạn 3 lần sai + mở khóa bằng PUK riêng từng thẻ (`INS 0x16`).
- [x] Triển khai lưu hồ sơ mã hóa + ảnh WebP lên thẻ.
- [x] Hoàn thiện PC Web Console (`http://localhost:8080`) cho quản trị và demo trực tiếp bên cạnh App Android.

### Mốc 2 (14/12/2026): Mã hóa AES, Xác thực RSA & Nạp tiền/Thanh toán
- [x] Nâng cấp bảo mật AES trên chip theo mô hình DEK ngẫu nhiên bọc bằng khóa dẫn xuất từ PIN/PUK, IV ngẫu nhiên 16 byte cho hồ sơ và AES-128-CTR cho ảnh.
- [x] Tạo cặp khóa `RSA-1024` cho cả hai applet và xác thực Challenge-Response đối chiếu khóa công khai trong SQLite.
- [x] Hoàn thiện nghiệp vụ Nạp tiền (`INS 0x43` + `0x40` có chữ ký phát hành trên thẻ vật lý) và Thanh toán (`INS 0x41`) với PIN ví độc lập và biên lai RSA 13 byte.

### Mốc 3 (Dự kiến 28/12/2026): Hoàn thiện CSDL, Báo cáo Cuối kỳ & Vấn đáp
- [x] Hoàn thiện CSDL SQLite tập trung (`bridge-server/data/smartcard.db`) gồm 10 bảng quan hệ.
- [ ] Hoàn thiện Hồ sơ nộp bản mềm trước ngày báo cáo 2 ngày: đặt tên file theo mẫu `Tên lớp tín chỉ_Tên nhóm_Tên đề tài`, báo cáo Word tối thiểu 30 trang A4 (2 chương theo yêu cầu môn Smart Card, kèm tài liệu phân tích thiết kế riêng cho môn An toàn và bảo mật phần mềm di động), Slide PowerPoint và Video Demo.

---

## 5. Checklist Đối chiếu Thang điểm Chấm Đồ án (10 Điểm)

1. Báo cáo bản Word (0,5 điểm): đủ tối thiểu 30 trang A4, đúng cấu trúc, đặt tên file đúng chuẩn.
2. Khả năng thuyết trình (0,5 điểm): Slide rõ ràng, luồng demo mạch lạc.
3. Nội dung Project (5,0 điểm):
   - [x] Giao diện hiện đại trên Android (4 tab sinh viên) và PC Web Console quản trị.
   - [x] Khởi tạo thẻ: hồ sơ, ảnh WebP, PIN mặc định, PUK riêng, số dư, sinh hai cặp khóa RSA-1024.
   - [x] Cập nhật thông tin cá nhân và ảnh chân dung qua Admin Web Console; sinh viên đổi PIN trên Android.
   - [x] Mã hóa thông tin trên thẻ bằng AES-128-CBC (hồ sơ) và AES-128-CTR (ảnh) với DEK bọc từ khóa dẫn xuất PIN/PUK.
   - [x] Đổi mã PIN và bọc lại DEK nguyên tử trên chip (`INS 0x11`), đồng bộ bằng chứng ký số về máy chủ.
   - [x] Sinh cặp khóa `RSA-1024` ngay trên chip và lưu khóa công khai vào SQLite.
   - [x] Xác thực PIN + ký số RSA cho đăng nhập, thanh toán, nạp tiền (có chữ ký nhà phát hành), điểm danh và mượn/trả sách.
   - [x] CSDL SQLite tập trung trên `BridgeServer` lưu hồ sơ, khóa công khai và nhật ký giao dịch.
   - [x] Demo đầy đủ trên JCIDE Simulator / thẻ ảo + PC + Android.
4. Trả lời câu hỏi Vấn đáp (4,0 điểm):
   - Trình bày cấu trúc gói `Command APDU` và `Response APDU`.
   - Giải thích mô hình Envelope Encryption (DEK bọc bằng KEK từ PIN và PUK) cùng cơ chế đổi PIN không cần giải mã lại toàn bộ hồ sơ.
   - Giải thích cơ chế xác thực Challenge-Response, chữ ký biên lai `INS || P1 || payload`, thử thách nạp tiền `INS 0x43` và kiểm soát chống phát lại.
   - Giải thích cách phân mảnh 240 byte qua offset `(P1, P2)` khi truyền ảnh WebP và các kiểm chứng An toàn/Bảo mật trên Android.
