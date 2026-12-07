# Nội dung 17 Slide Báo cáo An toàn và Bảo mật Phần mềm Di động (`SmartStudentID`)

Bộ nội dung này thiết kế cho khung thời lượng 15 đến 20 phút (thời lượng nói dự kiến 18 phút) với 17 trang chính và 2 trang phụ lục ẩn phục vụ vấn đáp. Mỗi trang chỉ giữ tối đa một biểu đồ hoặc một bảng, cỡ chữ khuyến nghị khi dựng trên PowerPoint từ 16pt trở lên cho nội dung và từ 14pt trở lên cho nhãn sơ đồ. Các biểu đồ số 1, 3, 4, 5 và 8 dùng lại trực tiếp mã Mermaid tại `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`; bốn biểu đồ số 2, 7, 9 và 10 được cung cấp mã Mermaid đầy đủ ngay trong tài liệu này.

---

## Phần 1: Bối cảnh, Biên giới tin cậy và Mô hình hóa mối đe dọa (4 phút 30 giây)

### Slide 1: Trang bìa

Thời lượng: 30 giây. Bố cục 16:9: bên trái đặt khối tiêu đề và thông tin nhóm, bên phải ghép ảnh chụp màn hình ứng dụng Android (`docs/ui/screen_1_login_pin.png`, `docs/ui/screen_3_student_card.png`) và giao diện Web Console trên PC.

#### Chữ trên slide

Tiêu đề chính: Phân tích và Thiết kế An toàn, Bảo mật Hệ thống Thẻ Sinh Viên Thông Minh (`SmartStudentID`)
Môn học: An toàn và Bảo mật Phần mềm Di động
Thành phần hệ thống: Ứng dụng Android Sinh viên (Java) + PC Bridge & SQLite Server + Thẻ kép Java Card (`SmartCampusApplet` và `BankWalletApplet`)
Thông tin nhóm: Tên lớp tín chỉ, Danh sách thành viên, Giảng viên hướng dẫn, Ngày báo cáo

#### Lời thoại gợi ý

Em chào thầy và các bạn. Hôm nay nhóm em trình bày báo cáo phân tích và thiết kế an toàn, bảo mật cho hệ thống thẻ sinh viên thông minh `SmartStudentID`. Bài trình bày đi qua bốn phần trong 18 phút: khoanh vùng tài sản và mối đe dọa, thiết kế các lớp phòng vệ từ Android xuống chip thẻ, đối chiếu kết quả kiểm thử thực tế theo OWASP MASTG và demo trực tiếp các cơ chế bảo mật.

---

### Slide 2: Phạm vi hệ thống, Tài sản và Mô hình kẻ tấn công

Thời lượng: 1 phút. Bố cục 16:9: 1 dòng chốt phạm vi ở đầu trang, phía dưới chia bảng 2 cột (Tài sản cần bảo vệ và 4 Nhóm kẻ tấn công).

#### Chữ trên slide

Phạm vi ứng dụng di động: Android chỉ giữ vai trò máy khách cho sinh viên với 4 tab (`Thẻ SV`, `Điểm danh`, `Thư viện`, `Ví điện tử`). Toàn bộ chức năng quản trị thẻ được tách hẳn sang PC Web Console cổng 8080 nhằm thu hẹp bề mặt tấn công trên điện thoại.

| Tài sản cần bảo vệ (Assets) | Mô hình kẻ tấn công (Attacker Model) |
| :--- | :--- |
| Bí mật xác thực: PIN thẻ 6 số, PIN ví 6 số, PUK riêng 8 số (`INS 0x16`), mật khẩu Admin | Kẻ nhặt được điện thoại đang mở màn hình hoặc truy cập ADB khi máy mất |
| Khóa mật mã: khóa dữ liệu `DEK` AES-128, khóa ảnh WebP, 2 cặp khóa RSA-1024 trên chip, khóa phát hành `issuer-rsa.properties` | Kẻ tấn công trên đường truyền (MITM) nghe lén HTTP hoặc giả mạo máy chủ API |
| Dữ liệu phiên và nghiệp vụ: `studentToken` (TTL 2h), token Admin (TTL 8h trượt), `session_secret`, hồ sơ cá nhân, số dư ví, biên lai ký số | Kẻ chạy ứng dụng trên thiết bị root, gắn debugger, công cụ hook Frida hoặc trích xuất RAM `.hprof` |
| Dữ liệu nghiệp vụ trên máy chủ: bảng tài khoản, hồ sơ thẻ và CSDL SQLite `smartcard.db` | Sinh viên cố tình điểm danh hộ, phát lại biên lai cũ hoặc gửi lệnh APDU vượt quyền |

#### Lời thoại gợi ý

Trước khi thiết kế cơ chế bảo vệ, nhóm xác định rõ phạm vi ứng dụng Android hiện tại chỉ phục vụ sinh viên, không còn chứa chức năng quản trị hay CSDL chung của toàn trường trên điện thoại. Từ phạm vi này, nhóm phân loại bốn nhóm tài sản trọng yếu gồm mã PIN và PUK, các khóa AES và RSA, token phiên cùng số dư ví. Đối tượng tấn công cũng chia thành bốn nhóm thực tế: kẻ chiếm quyền vật lý điện thoại, kẻ nghe lén hoặc giả mạo máy chủ trên đường truyền mạng, kẻ phân tích động trên máy root hoặc dump RAM, và chính sinh viên tìm cách gian lận điểm danh hoặc phát lại giao dịch.

---

### Slide 3: Kiến trúc triển khai 3 tầng và 4 Biên giới tin cậy

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 1 ở 75% diện tích bên trái, cột phải ghi 3 gạch đầu dòng tóm tắt.

#### Chữ trên slide

1. Biên giới 1 (Thiết bị Android): môi trường không tin cậy, chỉ giữ cache mã hóa của một sinh viên đang đăng nhập.
2. Biên giới 2 (Kênh truyền mạng Client và Server): giao tiếp HTTP/JSON hiện tại, là vùng cần mã hóa TLS và xác thực chứng chỉ máy chủ.
3. Biên giới 3 và 4 (Máy chủ `BridgeServer` và Chip Java Card): SQLite 10 bảng tập trung kết hợp tường lửa applet tách gói `smartstudent` (`...06 01`) và `bankwallet` (`...07 01`).

#### Biểu đồ trên slide

Sử dụng Biểu đồ 1 (Kiến trúc 3 tầng và 4 Vùng tin cậy) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/bo-10-bieu-do-bao-mat.md`.

#### Lời thoại gợi ý

Đây là bức tranh triển khai ba tầng với bốn biên giới tin cậy. Tầng ngoài cùng là ứng dụng Android với bốn Activity và bốn Fragment sinh viên. Đi qua biên giới thứ hai là kênh truyền HTTP nối sang `BridgeServer` và CSDL SQLite 10 bảng tại biên giới thứ ba. Ở tầng sâu nhất, biên giới thứ tư là chip Java Card chạy hai applet độc lập qua tường lửa gói: `SmartCampusApplet` lưu hồ sơ và điểm danh, `BankWalletApplet` giữ tiền và lịch sử tài chính. Cách phân tầng này giúp dữ liệu dùng chung không nằm trên máy người dùng và lỗi ở phân hệ thẻ không chạm trực tiếp vào phân hệ ví.

---

### Slide 4: Phân tích mối đe dọa theo mô hình STRIDE

Thời lượng: 1 phút. Bố cục 16:9: toàn bộ phần giữa trang là Biểu đồ 2 (DFD cấp 1 gắn nhãn STRIDE), phía dưới đặt 1 thanh tóm tắt 6 chữ cái STRIDE ánh xạ về mã lỗi thực tế.

#### Chữ trên slide

Định vị các mối đe dọa trọng yếu cắt qua biên giới tin cậy:
1. `[S]` Giả mạo thẻ vật lý khi đăng nhập, hoặc giả mạo máy chủ API trên đường truyền mạng.
2. `[T]` Sửa gói tin trên kênh truyền thiếu TLS, gửi lệnh ghi hồ sơ hoặc điểm danh vượt quyền.
3. `[R]` Điểm danh hộ hoặc phát lại biên lai mượn sách, biên lai nạp ví và QR định danh `SSID2`.
4. `[I]` Lộ PIN dạng `String` trong RAM (`.hprof`), chụp lén màn hình khi tắt `FLAG_SECURE`, lộ PUK rõ trong SQLite.
5. `[D]` Khóa tạm tài khoản Admin theo `username|IP` (5 lần sai), làm tràn bản đồ `pendingAuthChallenges`.
6. `[E]` Gửi lệnh APDU đặc quyền (`0x12`, `0x16`, `0x20`, `0x40`, `0x43`) hoặc SQL ghi từ client.

#### Biểu đồ trên slide (Biểu đồ 2: Luồng dữ liệu và 6 nhóm mối đe dọa STRIDE)

```mermaid
flowchart LR
    SV["Sinh viên\n(Ứng dụng Android)"] -->|"[S][I] Gửi PIN, Token\n(Nguy cơ nghe lén, giả mạo)"| AUTH["Cổng xác thực\nvà kiểm soát truy cập"]
    ADM["Quản trị viên\n(Cổng Web)"] -->|"[D][E] Đăng nhập quản trị\n(Nguy cơ thử sai, chiếm quyền)"| AUTH
    ATK["Kẻ tấn công trên đường truyền (MITM)"] -.->|"[S] Giả mạo máy chủ\nhoặc đánh chặn kết nối"| SV

    AUTH -->|"[T][R] Yêu cầu nghiệp vụ\n(Nguy cơ sửa dữ liệu, phát lại)"| BIZ["Xử lý nghiệp vụ\n(Điểm danh, Sách, Ví, QR)"]
    AUTH <-->|"[I][E] Truyền lệnh thẻ\n(Nguy cơ lộ PIN, gửi lệnh đặc quyền)"| CARD["Giao tiếp Chip thẻ"]

    BIZ <-->|"[T] Đọc ghi dữ liệu\n(Nguy cơ sai lệch, ghi trùng)"| DB[("CSDL Trường học")]
    SV <-->|"[I] Lưu phiên và nhập PIN\n(Nguy cơ chụp màn hình, đọc RAM)"| CACHE[("Kho mã hóa trên điện thoại")]
    CARD <-->|"[T] Ghi bộ nhớ chip\n(Nguy cơ ngắt thẻ giữa chừng)"| CHIP[("Bộ nhớ Chip thẻ")]
```

#### Lời thoại gợi ý

Áp dụng mô hình STRIDE lên sơ đồ luồng dữ liệu cấp 1, nhóm xác định chính xác từng điểm phát sinh rủi ro. Trên đường truyền giữa Android và máy chủ phát sinh nguy cơ nghe lén hoặc giả mạo máy chủ khi chưa bật TLS. Tại cổng xử lý nghiệp vụ phát sinh nguy cơ phát lại biên lai hoặc lợi dụng lệnh ghi hồ sơ và phương thức điểm danh không cần QR. Trên bản thân thiết bị Android, kho cục bộ và RAM đối diện nguy cơ trích xuất chuỗi PIN từ heap `.hprof` và chụp màn hình hộp thoại.

---

### Slide 5: Ánh xạ chuẩn OWASP MASVS v2

Thời lượng: 1 phút. Bố cục 16:9: bảng 6 dòng trải ngang toàn trang, đánh dấu rõ trạng thái kiểm soát theo đúng mã nguồn.

#### Chữ trên slide

| Miền OWASP MASVS v2 | Cơ chế đã cài đặt trong dự án | Điểm còn hở cần xử lý |
| :--- | :--- | :--- |
| `MASVS-STORAGE` | `EncryptedSharedPreferences` (`AES-256-SIV/GCM`) + `AndroidKeyStore`, fallback `InMemorySharedPreferences`, không gọi `android.util.Log`, `allowBackup="false"` | Lộ bản sao PIN dạng `String` trong RAM (`ATK-02`); `data_extraction_rules.xml` còn rỗng |
| `MASVS-CRYPTO` | `PBKDF2WithHmacSHA256` + `MessageDigest.isEqual` trên Android; Envelope `DEK` + IV 16B ngẫu nhiên + `AES-128-CTR` trên thẻ | PBKDF2 cục bộ 10.000 vòng; xác minh biên lai ví phía Android đọc `K_pub` từ thẻ |
| `MASVS-AUTH` | RSA Challenge-Response 16B dùng `K_pub` trong DB; ép đổi `123456`; `Auto-Wipe` 3 lần sai; hủy token khi đăng xuất | `POST /api/attendance/checkin` và `POST /api/wallet` thiếu `studentToken`; cho phép `INS 0x20` từ điện thoại |
| `MASVS-NETWORK` | Không gửi header CORS; `BridgeFinder` dùng `Proxy.NO_PROXY`, tắt redirect và bỏ qua mạng di động/VPN | Cho phép HTTP cleartext (`network_security_config.xml`) và chưa gắn chứng chỉ TLS máy chủ |
| `MASVS-PLATFORM` | `BaseSecureActivity` bật `FLAG_SECURE` mặc định; mọi Activity nội bộ và `FileProvider` đặt `exported="false"` | Các `Dialog` nhập PIN và QR không gắn `FLAG_SECURE`; công tắc tắt không tự bật lại |
| `MASVS-RESILIENCE` | Bản release bật R8 làm rối mã, rút gọn tài nguyên, lược `Log.d/v/i` và chặn máy root hoặc debugger | Kiểm tra root/debugger chỉ chạy một lần lúc khởi tạo tiến trình (`environmentChecked`) |

#### Lời thoại gợi ý

Từ danh sách mối đe dọa STRIDE, nhóm đối chiếu sáu miền của chuẩn OWASP MASVS phiên bản 2. Các miền lưu trữ đĩa, mật mã trên chip và cấu hình chống dịch ngược đã có lớp bảo vệ rõ ràng. Bảng này cũng chỉ ra thẳng các khoảng trống thực tế đang tồn tại ở tầng mạng HTTP, xác thực hai endpoint ghi trên cầu nối và xử lý `FLAG_SECURE` trên hộp thoại để tập trung phân tích ở các slide sau.

---

## Phần 2: Thiết kế An toàn và Bảo mật chi tiết theo tầng (8 phút)

### Slide 6: Bảo mật Lưu trữ và Vệ sinh bộ nhớ RAM trên Android

Thời lượng: 1 phút. Bố cục 16:9: bên trái đặt bảng/luồng cơ chế của `EncryptedCacheManager`, bên phải tóm tắt xử lý RAM của `CryptoManager` và `PinSessionManager`, dưới cùng là 2 dòng chốt An toàn và Bảo mật.

#### Chữ trên slide

Lưu trữ cục bộ đơn người dùng (`EncryptedCacheManager.java`):
1. Chỉ lưu phiên của một sinh viên đang đăng nhập (`student_profile_session`, `avatar_webp_base64`, `session_pin_hash_b64`), không lưu CSDL dùng chung.
2. Mã hóa hai lớp: khóa `AES-256-SIV` và giá trị `AES-256-GCM` với `MasterKey` nằm trong phần cứng `AndroidKeyStore`.
3. Xử lý lỗi Keystore (`openSecurePrefs`): lỗi lần 1 sẽ xóa tệp XML hỏng và thử mở lại đúng một lần; lỗi lần 2 chuyển sang `InMemorySharedPreferences` nằm trên RAM.

Vệ sinh bộ nhớ RAM (`CryptoManager.java`, `PinSessionManager.java`):
1. `deriveKeyFromPin` xóa sạch `PBEKeySpec`, mảng `pinChars` và `rawKey` trong khối `finally`.
2. `transientVerifiedPin` và `transientWalletPin` lưu dưới dạng `char[]` và ghi đè `\0` khi đăng xuất.
3. Mã nguồn Android không có lệnh `android.util.Log`.

Chốt An toàn: lỗi Keystore không làm sập ứng dụng và tuyệt đối không hạ cấp ra tệp XML bản rõ.
Chốt Bảo mật: dữ liệu trên đĩa mã hóa AES-256-GCM gắn thẻ xác thực toàn vẹn 128-bit và khóa nằm trong TEE/Keystore.

#### Hình minh họa trên slide

Vẽ sơ đồ nhánh nhỏ 3 bước của hàm `openSecurePrefs`: Mở `EncryptedSharedPreferences` -> Nếu lỗi, gọi `deleteSharedPreferences` thử lại 1 lần -> Nếu vẫn lỗi, trả về `InMemorySharedPreferences` (không ghi file thường).

#### Lời thoại gợi ý

Ở tầng lưu trữ Android, nguyên tắc đầu tiên là máy điện thoại không chứa dữ liệu của sinh viên khác. Hồ sơ phiên hiện tại được mã hóa kép bằng `AES-256-SIV` cho tên khóa và `AES-256-GCM` cho giá trị thông qua `MasterKey` trong `AndroidKeyStore`. Điểm quan trọng về tính an toàn nằm ở hàm `openSecurePrefs`: khi `AndroidKeyStore` bị hỏng sau khôi phục máy, ứng dụng thử xóa và tạo lại kho một lần, nếu vẫn thất bại thì chuyển phiên sang `InMemorySharedPreferences` hoàn toàn trên RAM, không bao giờ hạ cấp ghi ra tệp XML thường. Về vệ sinh bộ nhớ, các khóa tạm và mảng PIN trong `CryptoManager` và `PinSessionManager` được điền đè ký tự không sau khi sử dụng.

---

### Slide 7: Phòng vệ Nền tảng và Chống dịch ngược Android

Thời lượng: 1 phút. Bố cục 16:9: bảng 4 lớp phòng vệ tầng ứng dụng + 2 dòng chốt An toàn và Bảo mật ở chân trang.

#### Chữ trên slide

| Lớp phòng vệ | Cấu hình / Thành phần thực thi | Cơ chế kỹ thuật áp dụng |
| :--- | :--- | :--- |
| Manifest & Thành phần | `AndroidManifest.xml` | Đặt `android:allowBackup="false"`, `android:exported="false"` cho `LoginPinActivity`, `StudentMainActivity`, `QrScannerActivity` và `FileProvider`; chỉ xin quyền tối thiểu (`INTERNET`, `ACCESS_NETWORK_STATE`, `CAMERA`) |
| Giao diện màn hình | `BaseSecureActivity.java` | Bật mặc định `WindowManager.LayoutParams.FLAG_SECURE` trên `onCreate` để chặn chụp ảnh, quay phim màn hình và ẩn ảnh xem trước trong Recent Apps |
| Làm rối mã Release | `build.gradle.kts`, `proguard-rules.pro` | Bật `isMinifyEnabled = true`, `isShrinkResources = true` với R8; dùng `-assumenosideeffects` lược bỏ toàn bộ `Log.d`, `Log.v`, `Log.i` ở bản phát hành |
| Kiểm tra môi trường | `SecurityEnvironmentChecker.java` | Quét dấu hiệu root (`su`, `magisk`, `test-keys`), debugger (`Debug.isDebuggerConnected()`) và emulator; hàm `assess` trả `BLOCK` (thoát app) ở bản release nếu phát hiện root hoặc debugger |

Chốt An toàn: bản debug và máy ảo chỉ cảnh báo để đảm bảo quá trình phát triển, kiểm thử và chấm bài không bị khóa nhầm.
Chốt Bảo mật: bản phát hành chặn sao lưu qua ADB, chặn gọi Activity nội bộ từ ứng dụng ngoài và buộc đóng tiến trình khi phát hiện môi trường phân tích động.

#### Lời thoại gợi ý

Trên tầng nền tảng, `AndroidManifest.xml` khóa `allowBackup="false"` để chặn trích xuất dữ liệu qua lệnh ADB backup và đặt `exported="false"` cho mọi Activity nội bộ cũng như `FileProvider`. Lớp cha `BaseSecureActivity` áp đặt mặc định cờ `FLAG_SECURE` và gọi `SecurityEnvironmentChecker` kiểm tra dấu hiệu root, debugger hoặc máy ảo. Để giữ tính an toàn vận hành khi lập trình hoặc chạy máy ảo lab, bản debug chỉ cảnh báo, trong khi bản release chuyển sang trạng thái `BLOCK` buộc thoát ứng dụng nếu gặp máy root hoặc có gắn debugger, đồng thời bật R8 để làm rối mã và xóa sạch log.

---

### Slide 8: Phân cấp khóa và Mô hình Envelope Encryption trên chip

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 3 (Key Hierarchy Diagram) chiếm 80% không gian chính giữa, bên dưới là 2 dòng chốt An toàn và Bảo mật.

#### Chữ trên slide

Chốt An toàn: khi đổi PIN (`INS 0x11`), chip chỉ bọc lại khóa dữ liệu `DEK` trong giao dịch `JCSystem.beginTransaction()`, giữ nguyên bản mã hồ sơ trên EEPROM nên không có nguy cơ hỏng dữ liệu cá nhân.
Chốt Bảo mật: khóa `DEK` ngẫu nhiên không nằm ở dạng rõ cạnh bản mã trên thẻ thật; mỗi thẻ có `pinSalt` 16 byte riêng nên hai thẻ cùng mã PIN vẫn có khóa bọc khác nhau; mỗi lần ghi hồ sơ (`INS 0x20`) sinh IV ngẫu nhiên 16 byte mới và ảnh dùng nonce 8 byte mới (`AES-128-CTR`).

#### Biểu đồ trên slide

Sử dụng Biểu đồ 3 (Phân cấp khóa và Envelope Encryption) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Lời thoại gợi ý

Trên chip `SmartCampusApplet`, nhóm thiết kế mô hình Envelope Encryption trong `PinCryptoManager` thay vì mã hóa trực tiếp hồ sơ bằng PIN. Khi cài applet, thẻ sinh một khóa dữ liệu ngẫu nhiên `DEK` 128-bit cùng một `pinSalt` ngẫu nhiên 16 byte. Khóa `DEK` chỉ lưu trên EEPROM dưới hai dạng đã bọc: bọc bởi khóa dẫn xuất từ PIN và bọc bởi khóa dẫn xuất từ PUK riêng của thẻ. Chỉ khi xác thực đúng PIN hoặc phiên quản trị, `DEK` mới được giải bọc vào đối tượng khóa tạm `CLEAR_ON_DESELECT` trên RAM. Thiết kế này mang lại hai lợi ích rõ ràng: đổi PIN chỉ cần bọc lại đúng 16 byte khóa `DEK` trong giao dịch nguyên tử thay vì giải mã toàn bộ hồ sơ, và mỗi lần ghi hồ sơ mới đều kèm IV ngẫu nhiên 16 byte nên hai lần ghi cùng nội dung luôn tạo bản mã khác nhau.

---

### Slide 9: Luồng Đăng nhập 2 yếu tố và Ép đổi PIN mặc định

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 5 (Tuần tự Đăng nhập 2 yếu tố) ở trung tâm, phía dưới đặt 2 dòng chốt An toàn và Bảo mật.

#### Chữ trên slide

Chốt An toàn: nếu không liên lạc được máy chủ hoặc đầu đọc khi mở lại ứng dụng, phiên cũ không bị xóa nhầm; quá trình đổi PIN mặc định chỉ xác nhận hoàn tất khi cả chip (`INS 0x11`) và máy chủ (`/api/cards/pin-changed`) cùng thành công.
Chốt Bảo mật: chống giả mạo thẻ bằng thử thách RSA 16 byte dùng một lần (`POST /api/auth/challenge`) kiểm tra với `K_pub` lưu sẵn trong bảng `cards` (không tin khóa do thẻ tự khai); chặn dùng PIN mặc định `123456` kèm bằng chứng ký số chống phát lại; gọi `/api/auth/student-logout` hủy ngay `studentToken` khi thoát.

#### Biểu đồ trên slide

Sử dụng Biểu đồ 5 (Tuần tự Đăng nhập 2 yếu tố, Ép đổi PIN mặc định và Đăng xuất) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Lời thoại gợi ý

Luồng đăng nhập kết hợp hai yếu tố sở hữu và tri thức. Trước tiên `RsaCardVerifier` xin một thử thách 16 byte ngẫu nhiên từ máy chủ, gửi xuống thẻ ký bằng lệnh `INS 0x14`, rồi gửi chữ ký về `/api/auth/verify-challenge`. Máy chủ chỉ xác minh chữ ký này bằng khóa công khai đã đăng ký từ lúc phát hành trong bảng `cards`, tuyệt đối không đọc khóa công khai tự khai của thẻ vật lý đang cắm, và trả về `studentToken` có hạn 2 giờ. Tiếp theo là bước kiểm tra PIN trên `OwnerPIN` để mở khóa `DEK`. Nếu phát hiện thẻ vẫn dùng PIN mặc định `123456`, ứng dụng buộc sinh viên đổi PIN ngay và gửi kèm chữ ký RSA chứng thực về `/api/cards/pin-changed` trước khi vào màn hình chính.

---

### Slide 10: Vòng đời phiên cục bộ và Cơ chế Auto-Wipe

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 4 (Máy trạng thái vòng đời phiên) bên trái 65%, bên phải ghi 4 quy tắc chuyển trạng thái, chân trang là 2 dòng chốt.

#### Chữ trên slide

Quy tắc bảo vệ vòng đời phiên (`PinSessionManager.java`, `LoginPinActivity.java`):
1. Mở khóa lần sau kiểm tra cục bộ qua `PBKDF2WithHmacSHA256` (10.000 vòng, salt 16B) bằng `MessageDigest.isEqual`, sau đó vẫn chạy xác minh RSA và PIN trực tiếp với thẻ.
2. Nhập sai PIN cục bộ 3 lần liên tiếp kích hoạt `Auto-Wipe`: xóa toàn bộ hash PIN, hồ sơ, ảnh cache và gọi hủy `studentToken`.
3. Sai PIN trên chip 3 lần trả `6983`, chặn cả lệnh ký thử thách `INS 0x14`.
4. Chạm thẻ mới (`tapEventId` thay đổi) tự động xóa sạch phiên của thẻ trước.

Chốt An toàn: nhánh lỗi kết nối mạng/thẻ tạm thời giữ phiên hợp lệ; nhánh lỗi Keystore chuyển an toàn sang `InMemorySharedPreferences`.
Chốt Bảo mật: chống dò PIN ngoại tuyến lặp lại không giới hạn trên điện thoại và tránh rò rỉ dữ liệu giữa hai sinh viên dùng chung máy hoặc thay thẻ mới.

#### Biểu đồ trên slide

Sử dụng Biểu đồ 4 (Máy trạng thái Vòng đời phiên xác thực và Tự hủy) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Lời thoại gợi ý

Sau lần đăng nhập đầu tiên, `PinSessionManager` tạo bộ băm xác thực cục bộ bằng `PBKDF2WithHmacSHA256` kèm salt ngẫu nhiên 16 byte. Khi mở lại ứng dụng, người dùng không bị mất thao tác ngay vì sai cục bộ một lần, nhưng nếu nhập sai ba lần liên tiếp, cơ chế `Auto-Wipe` tự xóa sạch phiên và tệp cache mã hóa. Nếu người dùng quẹt một thẻ khác lên đầu đọc, sự kiện `tapEventId` thay đổi cũng buộc ứng dụng dọn sạch toàn bộ dữ liệu cũ của thẻ trước. Khi người dùng bấm đăng xuất, ứng dụng vừa ghi đè `\0` lên mảng PIN trong RAM vừa gửi `/api/auth/student-logout` để vô hiệu hóa token phía máy chủ ngay lập tức.

---

### Slide 11: Bảo mật Điểm danh lớp học 5 lớp

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 7 (Tuần tự Điểm danh 5 lớp) làm trung tâm, dưới cùng đặt 2 dòng chốt An toàn và Bảo mật kèm 1 dòng cảnh báo trung thực về nhánh `CARD_READER`.

#### Chữ trên slide

Chốt An toàn: bước `/api/attendance/precheck` kiểm tra ca học còn mở và sinh viên có đăng ký học phần trước khi ghi EEPROM trên thẻ; SQLite dùng `UNIQUE INDEX (session_id, student_id)` ngăn ghi trùng điểm danh.
Chốt Bảo mật: 5 lớp xác thực gồm `studentToken` (ở bước precheck), đăng ký học phần, mã QR `HMAC-SHA256` (3 khung giờ) hoặc OTP RFC 4226 6 số (2 khung giờ), cửa sổ lệch thời gian ±300 giây, và chữ ký RSA-1024 phủ `0x31 || 0x01 || sessionId(2B) || ts(4B) || timeSlot(4B)` chống dùng chéo biên lai.
Lưu ý kiểm toán: `/api/attendance/checkin` cần bổ sung `requireViewer` và khóa nhánh `CARD_READER` chỉ dành cho phiên Kiosk/Admin.

#### Biểu đồ trên slide (Biểu đồ 7: Tuần tự Điểm danh 5 lớp bảo vệ)

```mermaid
sequenceDiagram
    autonumber
    actor GV as Giảng viên (Web Console)
    actor SV as Sinh viên (DynamicQrFragment)
    participant CAM as QrScannerActivity (CameraX)
    participant BRG as BridgeServer & SQLite
    participant CARD as SmartCampusApplet

    GV->>BRG: GET /api/attendance/session-qr [Admin]
    BRG-->>GV: SVG QR xoay vòng ("ATT|sessionId|course|slot|HMAC8B") + OTP 6 số
    SV->>BRG: GET /api/attendance/active-sessions [Bearer studentToken]
    BRG-->>SV: Danh sách ca mở thuộc học phần đã đăng ký
    SV->>CAM: Quét QR HMAC hoặc nhập OTP 6 số
    SV->>BRG: POST /api/attendance/precheck [Bearer studentToken]
    BRG->>BRG: Kiểm tra ca OPEN, enrollment, trạng thái thẻ, HMAC/OTP (cửa sổ slot)
    BRG-->>SV: ok=true, serverNowSec, resolvedTimeSlot

    SV->>BRG: POST /api/apdu (SELECT + 0x10 PIN + 0x31 P1=01 [10B payload])
    BRG->>CARD: Tăng attendanceCount (Transaction) + ký RSA (0x31||0x01||10B)
    CARD-->>BRG: Chữ ký 128B (90 00)
    BRG-->>SV: signatureHex
    SV->>BRG: POST /api/attendance/checkin (sessionId, ts, timeSlot, signatureHex)
    BRG->>BRG: Kiểm tra |now - ts| <= 300s, xác minh RSA theo K_pub DB, UNIQUE INDEX
    BRG-->>SV: Điểm danh thành công
```

#### Lời thoại gợi ý

Ở tab Điểm danh, dữ liệu đi qua năm lớp kiểm tra liên hoàn. Sinh viên quét mã QR `HMAC-SHA256` xoay vòng trên máy chiếu bằng CameraX hoặc nhập OTP 6 số. Trước khi gửi lệnh xuống chip, ứng dụng gọi `/api/attendance/precheck` để kiểm tra ca học còn mở, sinh viên có thuộc lớp học phần và mã QR/OTP còn trong cửa sổ thời gian hợp lệ. Sau đó thẻ ký RSA lên gói 10 byte ghép thêm hai byte đầu `0x31 0x01` để biên lai điểm danh không bao giờ dùng thay thế được cho biên lai mượn sách. Tuy nhiên khi kiểm toán mã nguồn thật, nhóm cũng phát hiện `/api/attendance/checkin` chưa gọi `requireViewer` và còn mở nhánh `CARD_READER` không cần QR/OTP, đây là lỗ hổng mức Cao sẽ nêu cách vá ở Slide 16.

---

### Slide 12: QR Định danh động `SSID2` và Thư viện chống phát lại

Thời lượng: 1 phút. Bố cục 16:9: bên trái 60% đặt Biểu đồ 9 (QR định danh động `SSID2`), bên phải 40% tóm tắt luồng Thư viện chỉ xem + Kiosk, dưới cùng là 2 dòng chốt.

#### Chữ trên slide

Thư viện chống phát lại (`LibraryLabFragment.java`, `BridgeServer.java`):
1. Trên Android chỉ đọc `/api/books` (ẩn tên người mượn khác) và đọc `INS 0x30`/`0x33` (10 nhật ký vòng gần nhất).
2. Mượn và trả sách thực hiện tại Kiosk PC (`/api/library/kiosk-transact`), cập nhật tối đa 5 cuốn trong giao dịch nguyên tử và ký RSA phủ `INS || P1 || bookCode(2B) || ts(4B)`.
3. Máy chủ chặn phát lại biên lai tại `POST /api/books` với độ lệch tối đa ±300s (`409 STALE_RECEIPT`) và mốc thời gian phải mới hơn giao dịch cũ (`409 REPLAYED_RECEIPT`).

Chốt An toàn: mượn trả nguyên tử tránh mất đồng bộ giữa số sách trên chip và kho SQLite.
Chốt Bảo mật: QR định danh `SSID2` đổi mỗi 30 giây, hạn xác minh 120 giây kèm bộ nhớ nonce một lần `consumedIdentityQrNonces` chống dùng lại ảnh chụp QR.

#### Biểu đồ trên slide (Biểu đồ 9: Tuần tự QR định danh động 30 giây `SSID2`)

```mermaid
sequenceDiagram
    autonumber
    actor SV as Sinh viên (CardProfileFragment)
    participant CARD as SmartCampusApplet
    actor ADM as Cán bộ kiểm tra (Web Console)
    participant BRG as BridgeServer

    Note over SV,CARD: Làm mới tự động mỗi 30 giây (windowEpoch = nowSec / 30)
    SV->>BRG: Kiểm tra thẻ trên đầu đọc khớp studentId + chọn Applet
    SV->>SV: Sinh 4 byte nonce ngẫu nhiên (SecureRandom)
    SV->>BRG: POST /api/apdu (INS 0x14 ký "SSID2|sid|nowSec|nonceHex")
    BRG->>CARD: Ký RSA-1024 bằng Private Key trên chip
    CARD-->>BRG: Chữ ký 128 byte
    BRG-->>SV: signatureBytes -> Base64URL
    SV->>SV: Hiển thị QR "SSID2|sid|nowSec|nonceHex|sigB64Url"

    ADM->>BRG: POST /api/identity/verify-qr [Bearer adminToken]
    BRG->>BRG: Kiểm tra ts trong [-120s, +15s] & thẻ ACTIVE
    BRG->>BRG: Xác minh chữ ký RSA bằng K_pub trong bảng cards
    BRG->>BRG: putIfAbsent(sid + "|" + nonce) vào consumedIdentityQrNonces
    alt Nonce đã từng dùng
        BRG-->>ADM: 409 QR_REPLAYED (từ chối)
    else Hợp lệ lần đầu
        BRG-->>ADM: 200 Xác thực sinh viên thành công
    end
```

#### Lời thoại gợi ý

Slide này trình bày cơ chế chống phát lại cho hai nghiệp vụ xác minh danh tính và thư viện. Với mã QR định danh `SSID2`, ứng dụng kết hợp `SecureRandom` tạo nonce 4 byte và gửi xuống thẻ ký RSA mỗi 30 giây. Khi cán bộ quét kiểm tra tại `/api/identity/verify-qr`, máy chủ kiểm tra trạng thái thẻ còn `ACTIVE`, kiểm tra chữ ký RSA với hạn tối đa 120 giây, rồi nạp nonce vào bộ nhớ `consumedIdentityQrNonces` để mọi lần quét lại bức ảnh QR chụp trộm đều bị trả mã `QR_REPLAYED`. Tương tự ở phân hệ Thư viện, Android chỉ đọc chỉ xem còn việc mượn trả qua Kiosk hoặc `/api/books` đều kiểm tra cửa sổ 300 giây và so sánh tăng dần thời điểm biên lai để chặn phát lại.

---

### Slide 13: Cô lập Ví điện tử theo Java Card Applet Firewall

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 8 (Tuần tự Ví điện tử) chiếm phần chính, phía dưới là 2 dòng chốt An toàn và Bảo mật.

#### Chữ trên slide

Chốt An toàn: `WalletLedgerStore` kiểm tra số tiền dương, chặn tràn số 32-bit và chặn vượt trần 50.000.000 VNĐ; cập nhật số dư và nhật ký tài chính nằm trong `JCSystem.beginTransaction()`; Android hiển thị nhãn "Chưa đồng bộ máy chủ" khi mất kết nối thay vì bỏ qua âm thầm.
Chốt Bảo mật: `BankWalletApplet` (`...07 01`) tách khỏi `SmartCampusApplet` (`...06 01`) qua Java Card Applet Firewall với PIN ví và RSA riêng; cờ `transactionAuthorized[0]` ép nhập lại PIN ví cho từng giao dịch (`INS 0x41`, `0x40`); Android chặn hoàn toàn nút nạp tiền; nạp tiền trên thẻ vật lý bắt buộc có chữ ký nhà phát hành phủ thử thách ngẫu nhiên 8 byte một lần (`INS 0x43`) và ký biên lai chuẩn 13 byte.

#### Biểu đồ trên slide

Sử dụng Biểu đồ 8 (Tuần tự Ví điện tử cô lập theo Applet Firewall: Thanh toán và Nạp tiền ký phát hành) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Lời thoại gợi ý

Để bảo vệ tài sản tiền tệ khỏi lỗi hoặc tấn công sang phân hệ điểm danh, nhóm tách ví sang `BankWalletApplet` độc lập nhờ cơ chế Java Card Applet Firewall. Ví có `OwnerPIN` riêng, PUK riêng và cặp khóa RSA riêng. Khác với thẻ sinh viên vốn dùng session, mọi lệnh trừ tiền `INS 0x41` trên ví đều xóa cờ `transactionAuthorized[0]` ngay khi thực hiện nên sinh viên phải nhập lại PIN ví cho từng lần thanh toán. Đặc biệt với luồng nạp tiền `INS 0x40`, ứng dụng Android khóa hoàn toàn thao tác từ phía người dùng; trên thẻ vật lý tại quầy quản trị, thẻ tự sinh thử thách 8 byte một lần qua `INS 0x43` và chỉ cộng tiền khi xác minh đúng chữ ký `SHA1withRSA` của đơn vị phát hành phủ lên thử thách, số tiền và thời điểm.

---

## Phần 3: Kiểm chứng thực nghiệm, Rủi ro tồn đọng và Khắc phục (3 phút)

### Slide 14: Bằng chứng Kiểm thử Tự động (Unit Test và Regression Test)

Thời lượng: 1 phút. Bố cục 16:9: bảng 6 dòng nối từ Yêu cầu An toàn/Bảo mật sang Lớp cài đặt và Tên ca kiểm thử đã viết sẵn trong repo.

#### Chữ trên slide

| Thuộc tính kiểm chứng | Thành phần mã nguồn | Ca kiểm thử xác nhận trong repo |
| :--- | :--- | :--- |
| Không hạ cấp kho mã hóa ra file thường khi lỗi Keystore | `EncryptedCacheManager.openSecurePrefs` | `SecurityHardeningTest`: `encryptedStoreThatCannotOpenIsNeverReplacedByAPlainFile`, `encryptedStoreIsWipedAndOpenedAgainOnce` |
| Chặn máy root và debugger ở bản release | `SecurityEnvironmentChecker.assess` | `SecurityHardeningTest`: `releaseBuildStopsOnARootedDeviceOrWithADebugger` |
| Xóa sạch `char[]` PIN tạm và mảng tạm PBKDF2 | `PinSessionManager`, `CryptoManager` | `SecurityHardeningTest`: `logoutOverwritesThePinHeldInMemory`, `keyFromThePinIsUnchangedByWipingTheTemporaryArrays` |
| Chuẩn PIN 6 số và che bí mật trên APDU Monitor | `CardPin`, `BridgeServer.traceCommandHex` | `CardPinTest`, `BridgeRegressionTest` (test `DebugShellLog` giấu PIN thành `**` và `••`) |
| Chống giả mạo danh tính và từ chối khóa lạ | `BridgeServer.verifyIdentityQrSignature` | `BridgeRegressionTest` (ca `VICTIM` sửa hồ sơ qua `INS 20` và ca khóa ngoài DB đều bị từ chối chữ ký) |
| Bền vững EEPROM và bộ đếm thử PIN/PUK | `PinCryptoManager`, `StudentProfileStore` | `BridgeRegressionTest` (khởi động lại giữ nguyên hồ sơ đã sửa và số lần thử PIN/PUK còn lại) |

#### Lời thoại gợi ý

Nhóm kiểm chứng các cơ chế vừa thiết kế bằng hai tầng kiểm thử tự động trong dự án. Trên Android, `SecurityHardeningTest` và `CardPinTest` kiểm tra chính xác trường hợp `EncryptedSharedPreferences` không mở được phải chuyển về bộ nhớ tạm mà không tạo file thường, chính sách chặn root và debugger ở bản release, cùng việc ghi đè ký tự không lên `char[]` khi đăng xuất. Trên máy chủ và trình mô phỏng thẻ, `BridgeRegressionTest` xác nhận bộ đếm sai PIN/PUK không bị reset sau khởi động lại, log APDU không làm lộ byte PIN và chữ ký của khóa không khớp DB luôn bị từ chối.

---

### Slide 15: Kiểm thử Xâm nhập OWASP MASTG trên thiết bị thật

Thời lượng: 1 phút. Bố cục 16:9: bên trái đặt bảng kết quả 5 bài tấn công từ `security-pentest/reports/latest-report.html`, bên phải chèn ảnh chụp trích xuất từ báo cáo (`stolen_screen.png` ở `ATK-03` và log `ATK-02`).

#### Chữ trên slide

Kết quả thực nghiệm trên thiết bị thật SM-A366B (Android 17, PID 4763, PIN thử nghiệm `222333`): đạt 3/5 bài kiểm thử đã chặn, lộ 2/5 điểm yếu thực tế.

| Mã bài đo | Miền OWASP MASTG | Kết quả thực đo | Dữ liệu ghi nhận được |
| :--- | :--- | :--- | :--- |
| `ATK-01` | `MASVS-STORAGE` (`/shared_prefs`) | Đã chặn (`BLOCKED`) | `smart_student_secure_cache.xml` mã hóa `AES-256-GCM/SIV`; `insecure_plaintext_leak.xml` rỗng 0 B |
| `ATK-02` | `MASVS-CRYPTO / RAM` (`.hprof`) | Bị khai thác (`EXPLOITED`) | Dump 46,2 MB RAM trong 297 ms, tìm thấy 2 vị trí chứa PIN ở UTF-8 và UTF-16LE |
| `ATK-03` | `MASVS-PLATFORM` (`screencap`) | Bị khai thác (`EXPLOITED`) | Cờ `FLAG_SECURE=False` tại thời điểm đo; chụp lén trọn khung hình 1080x2340 (215 KB) |
| `ATK-04` | `MASVS-STORAGE / LOG` (`logcat`) | Đã chặn (`BLOCKED`) | Quét 302 dòng log của tiến trình PID 4763, ghi nhận 0 dòng lộ PIN hay khóa |
| `ATK-05` | `MASVS-RESILIENCE / CODE` | Đã chặn (`BLOCKED`) | `allowBackup=false`, R8 và Shrink bật cho bản release, kiểm tra SHA-256 APK (9956 KB) |

#### Lời thoại gợi ý

Khi đưa ứng dụng lên thiết bị thật SM-A366B để chạy năm kịch bản kiểm thử xâm nhập theo chuẩn OWASP MASTG trong `latest-report.html`, hệ thống chặn được ba trên năm hướng tấn công: tệp `shared_prefs` trên đĩa đã mã hóa AES-256-GCM, 302 dòng `logcat` không chứa bí mật nào và bản release đã khóa ADB backup kèm bật R8. Tuy nhiên công cụ khai thác thành công hai điểm yếu rất đáng chú ý: quét 46,2 MB RAM từ tệp `.hprof` tìm ra hai chuỗi PIN còn sót lại, và công cụ `screencap` chụp được toàn bộ màn hình ứng dụng khi công tắc demo tắt `FLAG_SECURE`. Hai kết quả thật này dẫn thẳng sang phần đánh giá lỗ hổng tồn đọng.

---

### Slide 16: Đánh giá trung thực Rủi ro tồn đọng và Thiết kế khắc phục

Thời lượng: 1 phút. Bố cục 16:9: bên trái đặt Biểu đồ 10 (Phòng thủ nhiều lớp & điểm vá), bên phải đặt bảng 6 rủi ro chính (`R01` đến `R06`) và giải pháp mục tiêu.

#### Chữ trên slide

| Mã | Mức độ | Lỗ hổng kiểm toán từ mã nguồn và pentest | Thiết kế khắc phục mục tiêu |
| :---: | :---: | :--- | :--- |
| `R01` | Cao | Kết nối HTTP chưa mã hóa (`network_security_config.xml`) và chưa xác thực chứng chỉ máy chủ | Đặt reverse proxy HTTPS/TLS kèm Certificate Pinning, khóa `cleartextTrafficPermitted="false"` ở bản phát hành |
| `R02` | Cao (Đã vá) | Bỏ qua `requireViewer` và mở `CARD_READER` trên điểm danh | Đã bổ sung `requireViewer`, khóa `CARD_READER` ngoài phiên Admin (`403 CARD_READER_ADMIN_ONLY`) và gỡ nút đầu đọc trên Android |
| `R03` | Cao (Đã vá) | `/api/apdu` không chặn `INS 0x20`, `0x22`, `0x13 P1=00` | Đã đưa các lệnh này vào `isIssuerOnlyApdu` (`403 ISSUER_ONLY`) và bỏ tự tải ảnh từ Android |
| `R04` | Cao (Đã vá) | `Dialog` nhập PIN/QR thiếu `FLAG_SECURE` và công tắc tắt không khôi phục (`ATK-03`) | Đã gắn `FLAG_SECURE` cho mọi `Dialog`, khóa công tắc ở bản release và tự bật lại khi đóng hộp thoại |
| `R05` | Trung bình (Đã vá phần lớn) | `StringBuilder` và chuỗi hex APDU để lại `String` PIN trong RAM (`ATK-02`) | Đã đổi sang `char[]` xóa `\0`, tạo JSON APDU trên `byte[]` và che `**` trong `rawCommandHex` |
| `R06` | Trung bình | `POST /api/wallet` thiếu `requireViewer` và hạn thời gian; `POST /api/books` thiếu kiểm tra chủ sở hữu sách | Bổ sung `requireViewer`, kiểm tra cửa sổ thời gian và kiểm tra tồn tại/sở hữu sách trước khi cập nhật DB |

#### Biểu đồ trên slide (Biểu đồ 10: Mô hình Phòng thủ 4 lớp)

```mermaid
flowchart TB
    L1["Lớp 1: Mạng truyền thông\nCơ chế bảo vệ: Không mở CORS, tắt chuyển hướng tự động\nHướng mở rộng: Bật HTTPS/TLS kèm ghim chứng chỉ máy chủ"]
    L2["Lớp 2: Ứng dụng Android (38/38 ca kiểm thử đạt)\nCơ chế bảo vệ: Kho AES-256, chống sao lưu Android 12+, làm rối mã R8, chặn root/gỡ lỗi,\nchống chụp mọi hộp thoại và bản release, nhập PIN bằng mảng ký tự xóa 0\nHướng mở rộng: Bỏ hẳn chuỗi tạm ở màn đổi PIN và kiểm tra gỡ lỗi định kỳ"]
    L3["Lớp 3: Máy chủ Cầu nối và CSDL (115/115 ca kiểm thử đạt)\nCơ chế bảo vệ: Xác thực RSA theo CSDL, băm Admin 120k vòng, che PIN trên log, SQL chỉ đọc,\nToken cho điểm danh, khóa đầu đọc và chặn ghi hồ sơ từ điện thoại\nHướng mở rộng: Thêm Token cho ghi sao kê ví, kiểm tra sở hữu sách, mã hóa PUK"]
    L4["Lớp 4: Chip Thẻ thông minh (Nền tin cậy cuối)\nCơ chế bảo vệ: Tường lửa tách thẻ và ví, bọc khóa hai lớp, giao dịch nguyên tử, ký duyệt nạp tiền\nHướng mở rộng: Nâng cấp khóa RSA lên 2048-bit trên chip thế hệ mới"]

    L1 --> L2 --> L3 --> L4
```

#### Lời thoại gợi ý

Tổng hợp từ báo cáo pentest và kiểm toán mã nguồn, nhóm đưa ra sáu nhóm rủi ro và giải pháp mục tiêu tương ứng. Ở mức Cao, bốn lỗ hổng logic API, quyền gửi lệnh ghi thẻ, `FLAG_SECURE` trên hộp thoại và mảng ký tự PIN đã có cơ chế xử lý trực tiếp trên mã nguồn. Phần còn lại là thiết lập HTTPS kèm Certificate Pinning cho kênh truyền mạng, bổ sung xác thực token cho `POST /api/wallet` và kiểm tra sở hữu sách tại `POST /api/books` khi triển khai trên hạ tầng máy chủ chính thức.

---

## Phần 4: Kịch bản Demo trực tiếp và Phụ lục vấn đáp (2 phút 30 giây)

### Slide 17: Kịch bản Demo trực tiếp (3 tình huống bảo mật)

Thời lượng: 2 phút 30 giây. Bố cục 16:9: chia 3 cột thao tác tương ứng 3 cửa sổ cần bật sẵn (App Android, Web Console `http://localhost:8080`, trình duyệt mở `security-pentest/reports/latest-report.html`).

#### Chữ trên slide

Tình huống 1 (Xác thực 2 yếu tố và Che bí mật đường truyền):
Chạm thẻ trên đầu đọc giả lập -> Android chạy RSA Challenge (`INS 0x14`) và xác thực PIN (`INS 0x10`) -> Chiếu tab APDU Monitor trên Web Console chứng minh byte PIN bị che thành `**`.

Tình huống 2 (Cô lập Ví điện tử và Chặn nạp tiền trái phép):
Vào Tab `Ví điện tử` trên Android -> Bấm `Nạp tiền` để thấy ứng dụng chặn trực tiếp -> Thực hiện thanh toán (`INS 0x41`), hệ thống bắt buộc nhập PIN ví riêng tách biệt với phiên đăng nhập thẻ.

Tình huống 3 (Kiểm chứng IV ngẫu nhiên và Đối chiếu Pentest):
Ghi lại cùng một hồ sơ qua Console và đọc `INS 0x21 P1=01` trên Chip Inspector để thấy bản mã AES thay đổi hoàn toàn nhờ IV 16 byte mới -> Mở báo cáo `latest-report.html` trình bày 5 bài đo `ATK-01` đến `ATK-05`.

#### Lời thoại gợi ý

Sau đây nhóm xin trình diễn nhanh ba tình huống bảo mật trọng tâm. Ở tình huống đầu tiên, khi quẹt thẻ và nhập PIN trên điện thoại, thầy có thể quan sát trên APDU Monitor của máy chủ toàn bộ chuỗi hex đi qua lệnh `80 10` đều bị che thành dấu sao. Ở tình huống thứ hai, khi sang tab Ví điện tử, nút nạp tiền trên điện thoại bị khóa hoàn toàn để đẩy về quầy phát hành, còn khi thanh toán hệ thống buộc nhập lại PIN riêng của `BankWalletApplet`. Cuối cùng, nhóm mở Chip Inspector chứng minh hai lần ghi cùng một hồ sơ cho hai bản mã khác nhau nhờ IV ngẫu nhiên, và mở trực tiếp tệp báo cáo pentest `latest-report.html` minh họa kết quả kiểm thử trên máy thật. Em xin kết thúc phần trình bày và mời thầy đặt câu hỏi.

---

### Phụ lục A (Ẩn sau Slide 17): Bảng tóm tắt Tập lệnh APDU (`CLA = 0x80`)

Dùng để bật ngay khi giảng viên hỏi sâu về giao thức APDU hoặc các mã trạng thái lỗi.

| Applet | Lệnh (`INS`) | Tham số / Dữ liệu chính | Điều kiện xác thực & Bảo mật | Mã lỗi đặc trưng |
| :--- | :--- | :--- | :--- | :--- |
| Campus | `0x10`, `0x11` | `VERIFY_PIN` (6B), `CHANGE_PIN` | `OwnerPIN` 3 lần sai; đổi PIN bọc lại `DEK` nguyên tử | `63Cx`, `6983` |
| Campus | `0x12`, `0x16` | `UNBLOCK/LOCK/ADMIN_SESSION`, `SET_PUK` (8B) | PUK riêng từng thẻ nạp một lần qua `0x16` | `6984`, `6985` |
| Campus | `0x13`, `0x14` | `GET_PUBKEY`, `SIGN_CHALLENGE` (>=16B) | `0x14` đúng 16B không cần PIN nhưng từ chối nếu thẻ khóa | `6982`, `6983` |
| Campus | `0x20`, `0x21` | `SET/GET_STUDENT_INFO` (tối đa 239B) | `IV 16B \|\| AES-128-CBC`; `P1=01` cần phiên PIN hoặc PUK | `6982`, `6A83` |
| Campus | `0x22`, `0x23` | `UPLOAD/DOWNLOAD_AVATAR_CHUNK` (240B) | `AES-128-CTR` với nonce 8B mới khi offset `0` | `6982`, `6A84` |
| Campus | `0x30`..`0x33` | Điểm danh (`31 01`), Sách (`31 02`, `32 01`), Log (`33`) | Ký RSA phủ `INS \|\| P1 \|\| payload` trong Transaction | `6985`, `6A84` |
| Wallet | `0x10`..`0x16` | PIN ví, PUK ví, Khóa phát hành RSA-1024 | Tách biệt hoàn toàn bởi Java Card Firewall; `0x16` ghi 1 lần | `6983`, `6985` |
| Wallet | `0x43`, `0x40`, `0x41`, `0x42` | Thử thách 8B (`43`), Nạp (`40`), Chi (`41`), Số dư (`42`) | Mỗi giao dịch đòi PIN mới; `40` cần chữ ký phát hành 128B; biên lai 13B | `6982`, `6985`, `6A84` |

---

### Phụ lục B (Ẩn sau Slide 17): Lỗ hổng mức Trung bình và Thấp (`R07` đến `R10`)

Dùng khi giảng viên hỏi chi tiết về lưu trữ máy chủ và trình mô phỏng thẻ ảo.

| Mã | Mức độ | Mô tả chi tiết trong mã nguồn | Hướng xử lý |
| :---: | :---: | :--- | :--- |
| `R07` | Trung bình | Cột `cards.puk`, `cards.default_pin`, `attendance_sessions.session_secret` trong SQLite và khóa phát hành `issuer-rsa.properties` lưu dạng rõ | Mã hóa cột `puk` bằng khóa ứng dụng hoặc chuyển quy trình cấp lại thẻ; nạp khóa phát hành qua Windows KeyStore/HSM |
| `R08` | Trung bình | `CryptoManager` dùng 10.000 vòng PBKDF2 cho PIN 6 số; `/api/cards/pin-status` fail-open khi mất mạng; ví xác minh biên lai bằng `K_pub` từ thẻ và bỏ qua khi `false` | Tăng lên 120.000 vòng PBKDF2; xử lý fail-closed khi không kiểm tra được `pin-status`; dùng `K_pub` từ DB để xác minh biên lai |
| `R09` | Trung bình | Trình giả lập thẻ ảo lưu khóa phục vụ kiểm thử trên tệp cấu hình; nạp tiền trên thẻ ảo bỏ qua chữ ký nhà phát hành | Khi triển khai chính thức bắt buộc dùng thẻ Java Card vật lý có chip bảo mật phần cứng |
| `R10` | Thấp | `data_extraction_rules.xml` còn rỗng; `file_paths.xml` mở toàn bộ cache; `BaseSecureActivity` chỉ kiểm tra root/debugger 1 lần; `/api/chip/dump` lộ băm SHA-256 PIN/PUK trên thẻ ảo | Điền rule chặn `<device-transfer>` và `<cloud-backup>`; kiểm tra debugger ở `onResume()`; che các khóa băm khi dump chip ảo |

---

## 5 câu hỏi vấn đáp phổ biến và Gợi ý trả lời ngắn gọn

1. Tại sao không mã hóa thẳng hồ sơ bằng khóa dẫn xuất từ PIN mà phải dùng thêm `DEK`?
   Trả lời: Nếu mã hóa thẳng hồ sơ (tối đa 239 byte) bằng khóa từ PIN, mỗi lần đổi PIN chip phải giải mã toàn bộ hồ sơ ra RAM rồi mã lại trên EEPROM, vừa chậm vừa có rủi ro hỏng dữ liệu nếu rút thẻ giữa chừng. Dùng `DEK` giúp đổi PIN chỉ cần bọc lại đúng 16 byte khóa trong một giao dịch nguyên tử, đồng thời `DEK` vẫn không bao giờ nằm dạng rõ trên EEPROM của chip thật.
2. Tại sao `ATK-02` vẫn quét thấy PIN trong RAM dù nhóm đã dùng `char[]` ở `PinSessionManager`?
   Trả lời: Vì lớp giao diện nhập PIN (`LoginPinActivity` và `SecurityOptLabFragment`) vẫn gom chữ số vào `StringBuilder` và `EditText` trước khi chuyển thành `String` bất biến; `StringBuilder.setLength(0)` không xóa bộ đệm ký tự bên trong, còn bộ dọn rác GC chưa thu hồi ngay các `String` đó nên tệp `.hprof` quét được 2 vị trí. Cách sửa triệt để là dùng bàn phím tự vẽ ghi thẳng từng chữ số vào mảng `char[]` và điền `\0` ngay sau khi chuyển xuống cầu nối.
3. Tại sao `BaseSecureActivity` đã bật `FLAG_SECURE` mà `ATK-03` vẫn chụp được màn hình?
   Trả lời: Có hai nguyên nhân trong mã nguồn. Thứ nhất, tại thời điểm chạy bài đo `ATK-03`, công tắc demo `swIdentityFlagSecure` trong hộp thoại QR định danh đã tắt `FLAG_SECURE` trên `StudentMainActivity` và không tự bật lại khi đóng hộp thoại. Thứ hai, trên Android, cửa sổ `Dialog` tạo một Surface riêng nên không tự thừa kế `FLAG_SECURE` từ Activity; cần gọi riêng `dialog.getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)` cho mọi hộp thoại PIN và QR.
4. Tại sao bản demo chạy HTTP trực tiếp và cần nâng cấp gì khi triển khai thực tế?
   Trả lời: Khi bảo vệ đồ án trên lớp, máy chủ `BridgeServer` chạy trực tiếp cùng mạng thử nghiệm để tiện demo nhanh với đầu đọc thẻ mà không cần thuê tên miền hay công cụ trung gian. Khi đưa hệ thống ra môi trường thực tế, kiến trúc yêu cầu tắt `cleartextTrafficPermitted`, đặt máy chủ API phía sau reverse proxy HTTPS/TLS có chứng chỉ số hợp lệ và cấu hình Certificate Pinning trên Android để chống tấn công nghe lén và giả mạo máy chủ trên đường truyền.
5. `BankWalletApplet` ngăn nạp tiền giả mạo từ ứng dụng hoặc phát lại gói tin nạp tiền như thế nào?
   Trả lời: Thứ nhất, cổng `/api/apdu` chặn các lệnh `0x40` và `0x43` đối với điện thoại, đồng thời nút nạp tiền trên Android cũng bị khóa. Thứ hai, khi nạp tiền tại quầy trên thẻ vật lý, thẻ tự sinh thử thách ngẫu nhiên 8 byte dùng một lần qua `INS 0x43` (lưu trong `CLEAR_ON_DESELECT` RAM và xóa ngay sau một lần kiểm tra). Lệnh `INS 0x40` chỉ chấp nhận cộng số dư khi kèm chữ ký `SHA1withRSA` 128 byte của khóa phát hành phủ lên thử thách đó ghép với số tiền và thời điểm.
