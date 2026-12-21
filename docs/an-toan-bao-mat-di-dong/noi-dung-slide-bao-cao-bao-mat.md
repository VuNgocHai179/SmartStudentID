# Nội dung 19 Slide Báo cáo An toàn và Bảo mật Phần mềm Di động (`SmartStudentID`)

Bộ nội dung này thiết kế cho khung thời lượng 15 đến 20 phút (thời lượng nói dự kiến 19 phút) với 18 trang chính và 5 trang phụ lục ẩn phục vụ vấn đáp. Mỗi trang chỉ giữ tối đa một biểu đồ hoặc một bảng, cỡ chữ khuyến nghị khi dựng trên PowerPoint từ 16pt trở lên cho nội dung và từ 14pt trở lên cho nhãn sơ đồ. Các biểu đồ số 1, 3, 4, 5 và 8 dùng lại trực tiếp mã Mermaid tại `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`; bốn biểu đồ số 2, 7, 9 và 10 được cung cấp mã Mermaid đầy đủ ngay trong tài liệu này.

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

Em chào thầy và các bạn. Hôm nay nhóm em trình bày báo cáo phân tích và thiết kế an toàn, bảo mật cho hệ thống thẻ sinh viên thông minh `SmartStudentID`. Bài trình bày đi qua bốn phần trong 19 phút: khoanh vùng tài sản và mối đe dọa, thiết kế các lớp phòng vệ từ Android xuống chip thẻ, đối chiếu kết quả kiểm thử thực tế theo OWASP MASTG và demo trực tiếp các cơ chế bảo mật.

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
2. Biên giới 2 (Kênh truyền mạng Client và Server): giao tiếp JSON qua HTTPS cổng 8443, ứng dụng ghim chứng chỉ của máy chủ.
3. Biên giới 3 và 4 (Máy chủ `BridgeServer` và Chip Java Card): SQLite 10 bảng tập trung kết hợp tường lửa applet tách gói `smartstudent` (`...06 01`) và `bankwallet` (`...07 01`).

#### Biểu đồ trên slide

Sử dụng Biểu đồ 1 (Kiến trúc 3 tầng và 4 Vùng tin cậy) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/bo-10-bieu-do-bao-mat.md`.

#### Lời thoại gợi ý

Đây là bức tranh triển khai ba tầng với bốn biên giới tin cậy. Tầng ngoài cùng là ứng dụng Android với bốn Activity và bốn Fragment sinh viên. Đi qua biên giới thứ hai là kênh truyền HTTPS ghim chứng chỉ nối sang `BridgeServer` và CSDL SQLite 10 bảng tại biên giới thứ ba. Ở tầng sâu nhất, biên giới thứ tư là chip Java Card chạy hai applet độc lập qua tường lửa gói: `SmartCampusApplet` lưu hồ sơ và điểm danh, `BankWalletApplet` giữ tiền và lịch sử tài chính. Cách phân tầng này giúp dữ liệu dùng chung không nằm trên máy người dùng và lỗi ở phân hệ thẻ không chạm trực tiếp vào phân hệ ví.

---

### Slide 4: Phân tích mối đe dọa theo mô hình STRIDE

Thời lượng: 1 phút. Bố cục 16:9: toàn bộ phần giữa trang là Biểu đồ 2 (DFD cấp 1 gắn nhãn STRIDE), phía dưới đặt 1 thanh tóm tắt 6 chữ cái STRIDE ánh xạ về mã lỗi thực tế.

#### Chữ trên slide

Định vị các mối đe dọa trọng yếu cắt qua biên giới tin cậy:
1. `[S]` Giả mạo thẻ vật lý khi đăng nhập, hoặc giả mạo máy chủ API trên đường truyền mạng.
2. `[T]` Sửa gói tin trên kênh truyền (đã chặn bằng HTTPS ghim chứng chỉ), gửi lệnh ghi hồ sơ hoặc điểm danh vượt quyền.
3. `[R]` Điểm danh hộ hoặc phát lại biên lai mượn sách, biên lai nạp ví và QR định danh `SSID2`.
4. `[I]` Lộ PIN dạng `String` trong RAM (`.hprof`), chụp lén màn hình khi tắt `FLAG_SECURE`, lộ PUK rõ trong SQLite.
5. `[D]` Khóa tạm tài khoản Admin theo `username|IP` (5 lần sai), làm tràn bản đồ `pendingAuthChallenges`.
6. `[E]` Gửi lệnh APDU đặc quyền (`0x12`, `0x16`, `0x20`, `0x40`, `0x43`) hoặc SQL ghi từ client.

#### Biểu đồ trên slide (Biểu đồ 2: Luồng dữ liệu và 6 nhóm mối đe dọa STRIDE)

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart LR
    classDef actorNode fill:#f8fafc,stroke:#475569,color:#0f172a
    classDef threatNode fill:#fef2f2,stroke:#dc2626,color:#7f1d1d
    classDef procNode fill:#eff6ff,stroke:#0284c7,color:#0c4a6e
    classDef storeNode fill:#ecfdf5,stroke:#059669,color:#064e3b

    SV["Sinh viên\n(Ứng dụng Android)"]:::actorNode -->|"[S][I] Gửi PIN, Token\n(Nguy cơ nghe lén, giả mạo)"| AUTH["Cổng xác thực\nvà kiểm soát truy cập"]:::procNode
    ADM["Quản trị viên\n(Cổng Web)"]:::actorNode -->|"[D][E] Đăng nhập quản trị\n(Nguy cơ thử sai, chiếm quyền)"| AUTH
    ATK["Kẻ tấn công trên đường truyền (MITM)"]:::threatNode -.->|"[S] Giả mạo máy chủ\nhoặc đánh chặn kết nối"| SV

    AUTH -->|"[T][R] Yêu cầu nghiệp vụ\n(Nguy cơ sửa dữ liệu, phát lại)"| BIZ["Xử lý nghiệp vụ\n(Điểm danh, Sách, Ví, QR)"]:::procNode
    AUTH <-->|"[I][E] Truyền lệnh thẻ\n(Nguy cơ lộ PIN, gửi lệnh đặc quyền)"| CARD["Giao tiếp Chip thẻ"]:::procNode

    BIZ <-->|"[T] Đọc ghi dữ liệu\n(Nguy cơ sai lệch, ghi trùng)"| DB[("CSDL Trường học")]:::storeNode
    SV <-->|"[I] Lưu phiên và nhập PIN\n(Nguy cơ chụp màn hình, đọc RAM)"| CACHE[("Kho mã hóa trên điện thoại")]:::storeNode
    CARD <-->|"[T] Ghi bộ nhớ chip\n(Nguy cơ ngắt thẻ giữa chừng)"| CHIP[("Bộ nhớ Chip thẻ")]:::storeNode
```

#### Lời thoại gợi ý

Áp dụng mô hình STRIDE lên sơ đồ luồng dữ liệu cấp 1, nhóm xác định chính xác từng điểm phát sinh rủi ro. Trên đường truyền giữa Android và máy chủ nguy cơ nghe lén hoặc giả mạo máy chủ đã được chặn bằng HTTPS ghim chứng chỉ. Tại cổng xử lý nghiệp vụ phát sinh nguy cơ phát lại biên lai hoặc lợi dụng lệnh ghi hồ sơ và phương thức điểm danh không cần QR. Trên bản thân thiết bị Android, kho cục bộ và RAM đối diện nguy cơ trích xuất chuỗi PIN từ heap `.hprof` và chụp màn hình hộp thoại.

---

### Slide 5: Ánh xạ chuẩn OWASP MASVS v2

Thời lượng: 1 phút. Bố cục 16:9: bảng 6 dòng trải ngang toàn trang, đánh dấu rõ trạng thái kiểm soát theo đúng mã nguồn.

#### Chữ trên slide

| Miền OWASP MASVS v2 | Cơ chế đã cài đặt trong dự án | Điểm còn hở cần xử lý |
| :--- | :--- | :--- |
| `MASVS-STORAGE` | `EncryptedSharedPreferences` (`AES-256-SIV/GCM`) + `AndroidKeyStore`, fallback `InMemorySharedPreferences`, không gọi `android.util.Log`, `allowBackup="false"`, `data_extraction_rules.xml` chặn `cloud-backup` và `device-transfer` | Còn bản sao PIN dạng `String` ngắn hạn tạo từ `EditText` (`ATK-02`) |
| `MASVS-CRYPTO` | `PBKDF2WithHmacSHA256` + `MessageDigest.isEqual` trên Android; Envelope `DEK`: hồ sơ `AES-128-CBC` + IV 16B ngẫu nhiên, ảnh `AES-128-CTR` + nonce 8B | PBKDF2 cục bộ 10.000 vòng; RSA-1024 + `SHA1withRSA` dưới mức khuyến nghị (≥ 2048 bit, SHA-256) |
| `MASVS-AUTH` | RSA Challenge-Response 16B dùng `K_pub` trong DB; ép đổi `123456`; `Auto-Wipe` 3 lần sai; PUK khóa sau 5 lần; mật khẩu Admin `PBKDF2WithHmacSHA256` 120.000 vòng, khóa 5 phút sau 5 lần sai | `POST /api/wallet` chưa kiểm `studentToken`; trả sách không đối chiếu người mượn; chỉ một vai trò `ADMIN` toàn quyền |
| `MASVS-NETWORK` | Không gửi header CORS; `BridgeFinder` dùng `Proxy.NO_PROXY`, tắt redirect và bỏ qua mạng di động/VPN | Đã chặn HTTP cleartext và ghim chứng chỉ máy chủ; đổi chứng chỉ phải build lại ứng dụng |
| `MASVS-PLATFORM` | `FLAG_SECURE` cho mọi Activity và `Dialog` PIN/QR (bắt buộc ở release qua `resolveFlagSecure`); Activity nội bộ và `FileProvider` đặt `exported="false"` | `FileProvider` chia sẻ toàn bộ thư mục cache (`file_paths.xml`) |
| `MASVS-RESILIENCE` | Bản release bật R8 làm rối mã, rút gọn tài nguyên, lược `Log.d/v/i` và chặn máy root hoặc debugger | Kiểm tra root/debugger chỉ chạy một lần lúc khởi tạo tiến trình (`environmentChecked`) |

#### Lời thoại gợi ý

Từ danh sách mối đe dọa STRIDE, nhóm đối chiếu sáu miền của chuẩn OWASP MASVS phiên bản 2. Các miền lưu trữ đĩa, mật mã trên chip và cấu hình chống dịch ngược đã có lớp bảo vệ rõ ràng. Bảng này cũng chỉ ra thẳng các khoảng trống thực tế đang tồn tại ở xác thực hai endpoint ghi trên cầu nối và xử lý `FLAG_SECURE` trên hộp thoại để tập trung phân tích ở các slide sau.

---

## Phần 2: Thiết kế An toàn và Bảo mật chi tiết theo tầng (9 phút)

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
Chốt Bảo mật: khóa `DEK` ngẫu nhiên không nằm ở dạng rõ cạnh bản mã trên thẻ thật; mỗi thẻ có `pinSalt` 16 byte riêng nên hai thẻ cùng mã PIN vẫn có khóa bọc khác nhau; mỗi lần ghi hồ sơ (`INS 0x20`) sinh IV ngẫu nhiên 16 byte mới (`AES-128-CBC`) và ảnh dùng nonce 8 byte mới (`AES-128-CTR`).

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
Đã vá `R02`: `/api/attendance/checkin` gọi `requireViewer(exchange, studentId)`, nhánh `CARD_READER` chỉ dành cho phiên Admin (`403 CARD_READER_ADMIN_ONLY`), mỗi lượt điểm danh ghi vào `card_audit_logs`.

#### Biểu đồ trên slide (Biểu đồ 7: Luồng Bảo mật Điểm danh 5 lớp)

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Ứng dụng Sinh viên
    participant SRV as Máy chủ Cầu nối & CSDL
    participant CHIP as Phân hệ Thẻ SV (Chip)

    Note over SV,CHIP: Lớp 1 và 2: Kiểm tra quyền phiên và bằng chứng có mặt tại lớp
    SV->>SV: Quét QR động xoay vòng hoặc nhập OTP 6 số (Chặn chụp màn hình)
    SV->>SRV: Gửi yêu cầu kiểm tra điều kiện điểm danh (Kèm Token phiên)
    SRV->>SRV: Kiểm tra Token, ca đang mở, đúng lớp học phần, trạng thái thẻ
    alt Dùng chế độ đầu đọc từ điện thoại hoặc QR/OTP sai, quá hạn
        SRV-->>SV: Từ chối ngay, không cho phép ký biên lai điểm danh
    else Hợp lệ
        SRV-->>SV: Trả mốc thời gian chuẩn và khung giờ xác nhận
    end

    Note over SV,CHIP: Lớp 3: Ký số gắn loại nghiệp vụ trên chip thẻ
    SV->>CHIP: Gửi mã ca học, mốc thời gian và khung giờ để ký
    CHIP->>CHIP: Cập nhật bộ đếm nguyên tử và ký RSA gắn mã loại "Điểm danh"
    CHIP-->>SV: Trả chữ ký số chống dùng chéo sang nghiệp vụ khác

    Note over SV,CHIP: Lớp 4 và 5: Xác minh chữ ký, hạn thời gian và chống ghi trùng
    SV->>SRV: Nộp biên lai điểm danh (Kèm Token phiên chính chủ)
    SRV->>SRV: Kiểm tra Token, độ lệch giờ (tối đa 5 phút) và xác minh chữ ký RSA theo CSDL
    alt Chữ ký không khớp hoặc sinh viên đã điểm danh buổi này
        SRV-->>SV: Từ chối ghi nhận, giữ nguyên trạng thái CSDL
    else Đạt đủ 5 lớp bảo vệ
        SRV->>SRV: Ghi nhận điểm danh với khóa duy nhất chống trùng
        SRV-->>SV: Xác nhận điểm danh thành công
    end
```

#### Lời thoại gợi ý

Ở tab Điểm danh, dữ liệu đi qua năm lớp kiểm tra liên hoàn. Sinh viên quét mã QR `HMAC-SHA256` xoay vòng trên máy chiếu bằng CameraX hoặc nhập OTP 6 số. Trước khi gửi lệnh xuống chip, ứng dụng gọi `/api/attendance/precheck` để kiểm tra ca học còn mở, sinh viên có thuộc lớp học phần và mã QR/OTP còn trong cửa sổ thời gian hợp lệ. Sau đó thẻ ký RSA lên gói 10 byte ghép thêm hai byte đầu `0x31 0x01` để biên lai điểm danh không bao giờ dùng thay thế được cho biên lai mượn sách. Khi kiểm toán mã nguồn, nhóm từng phát hiện `/api/attendance/checkin` chưa gọi `requireViewer` và còn mở nhánh `CARD_READER` không cần QR/OTP; lỗ hổng mức Cao này (`R02`) đã được vá: endpoint nay kiểm tra `studentToken`, nhánh `CARD_READER` chỉ dành cho phiên Admin và mỗi lượt điểm danh được ghi vào `card_audit_logs`.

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

#### Biểu đồ trên slide (Biểu đồ 9: Luồng Chống phát lại cho QR Định danh 30 giây và Biên lai Thư viện)

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Ứng dụng Sinh viên
    participant CHIP as Phân hệ Thẻ SV (Chip)
    actor CB as Cán bộ kiểm tra / Kiosk
    participant SRV as Máy chủ & CSDL

    Note over SV,SRV: Luồng 1: Chống dùng lại ảnh chụp QR định danh 30 giây
    SV->>SV: Bật cờ chống chụp trên hộp thoại và kiểm tra khớp chủ thẻ
    SV->>CHIP: Sinh số ngẫu nhiên 4 byte mới mỗi 30 giây và yêu cầu ký RSA
    CHIP-->>SV: Trả chữ ký số đính kèm vào mã QR động
    CB->>SRV: Quét mã QR gửi máy chủ xác minh (Phiên Quản trị)
    SRV->>SRV: Kiểm tra hạn dùng (120 giây), trạng thái thẻ, chữ ký RSA và số ngẫu nhiên
    alt Quá hạn, thẻ bị khóa hoặc số ngẫu nhiên đã từng quét
        SRV-->>CB: Từ chối ngay vì phát hiện phát lại hoặc hết hạn
    else Hợp lệ lần đầu
        SRV-->>CB: Đánh dấu số ngẫu nhiên đã dùng và xác nhận hợp lệ
    end

    Note over SV,SRV: Luồng 2: Chống phát lại và chống giả mạo biên lai Thư viện
    CB->>CHIP: Mượn hoặc trả sách trong giao dịch nguyên tử (tối đa 5 cuốn)
    CHIP-->>CB: Ký RSA gắn riêng mã loại "Mượn" hoặc "Trả"
    CB->>SRV: Nộp biên lai cập nhật kho sách
    alt Biên lai quá 5 phút, cũ hơn giao dịch trước hoặc sai mã loại
        SRV-->>CB: Từ chối biên lai cũ hoặc phát lại
    else Hợp lệ
        SRV-->>CB: Cập nhật trạng thái sách an toàn vào CSDL
    end
```

#### Lời thoại gợi ý

Slide này trình bày cơ chế chống phát lại cho hai nghiệp vụ xác minh danh tính và thư viện. Với mã QR định danh `SSID2`, ứng dụng kết hợp `SecureRandom` tạo nonce 4 byte và gửi xuống thẻ ký RSA mỗi 30 giây. Khi cán bộ quét kiểm tra tại `/api/identity/verify-qr`, máy chủ kiểm tra trạng thái thẻ còn `ACTIVE`, kiểm tra chữ ký RSA với hạn tối đa 120 giây, rồi nạp nonce vào bộ nhớ `consumedIdentityQrNonces` để mọi lần quét lại bức ảnh QR chụp trộm đều bị trả mã `QR_REPLAYED`. Tương tự ở phân hệ Thư viện, Android chỉ đọc chỉ xem còn việc mượn trả qua Kiosk hoặc `/api/books` đều kiểm tra cửa sổ 300 giây và so sánh tăng dần thời điểm biên lai để chặn phát lại.

---

### Slide 13: Cô lập Ví điện tử theo Java Card Applet Firewall

Thời lượng: 1 phút. Bố cục 16:9: đặt Biểu đồ 8 (Tuần tự Ví điện tử) chiếm phần chính, phía dưới là 2 dòng chốt An toàn và Bảo mật.

#### Chữ trên slide

Chốt An toàn: `WalletLedgerStore` kiểm tra số tiền dương, chặn tràn số 32-bit và chặn vượt trần 50.000.000 VNĐ; cập nhật số dư và nhật ký tài chính nằm trong `JCSystem.beginTransaction()`; Android hiển thị nhãn "Chưa đồng bộ máy chủ" khi mất kết nối thay vì bỏ qua âm thầm.
Chốt Bảo mật: `BankWalletApplet` (`...07 01`) tách khỏi `SmartCampusApplet` (`...06 01`) qua Java Card Applet Firewall với PIN ví và RSA riêng; cờ `transactionAuthorized[0]` ép nhập lại PIN ví cho từng giao dịch (`INS 0x41`, `0x40`); điện thoại không gửi được lệnh nạp `INS 0x40`/`0x43` (`403 ISSUER_ONLY`); nạp online chỉ ghi vào chip sau khi cổng thanh toán gửi thông báo ký `HMAC-SHA256`, đúng một lần cho mỗi lệnh và đúng thẻ của chủ lệnh; mọi lần nạp trên thẻ vật lý (tại quầy hay online) bắt buộc có chữ ký nhà phát hành phủ thử thách ngẫu nhiên 8 byte một lần (`INS 0x43`) và ký biên lai chuẩn 13 byte; PIN ví đổi riêng qua `INS 0x11` trên `BankWalletApplet`, PUK ví khóa sau 5 lần sai.

#### Biểu đồ trên slide

Sử dụng Biểu đồ 8 (Tuần tự Ví điện tử cô lập theo Applet Firewall: Thanh toán và Nạp tiền ký phát hành) từ mã Mermaid trong `docs/an-toan-bao-mat-di-dong/ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Lời thoại gợi ý

Để bảo vệ tài sản tiền tệ khỏi lỗi hoặc tấn công sang phân hệ điểm danh, nhóm tách ví sang `BankWalletApplet` độc lập nhờ cơ chế Java Card Applet Firewall. Ví có `OwnerPIN` riêng, PUK riêng và cặp khóa RSA riêng. Khác với thẻ sinh viên vốn dùng session, mọi lệnh trừ tiền `INS 0x41` trên ví đều xóa cờ `transactionAuthorized[0]` ngay khi thực hiện nên sinh viên phải nhập lại PIN ví cho từng lần thanh toán. Đặc biệt với luồng nạp tiền `INS 0x40`, điện thoại không bao giờ tự gửi được lệnh này. Khi sinh viên nạp online, ứng dụng chỉ tạo lệnh nạp; cổng thanh toán báo về máy chủ bằng thông báo có chữ ký HMAC, rồi chính máy chủ ghi tiền lên đúng thẻ của sinh viên đang đặt trên đầu đọc sau khi sinh viên nhập PIN ví. Dù nạp online hay nạp tại quầy, thẻ tự sinh thử thách 8 byte một lần qua `INS 0x43` và chỉ cộng tiền khi xác minh đúng chữ ký `SHA1withRSA` của đơn vị phát hành phủ lên thử thách, số tiền và thời điểm.

---

## Phần 3: Kiểm chứng thực nghiệm, Rủi ro tồn đọng và Khắc phục (4 phút)

### Slide 14: Nhật ký kiểm toán và Vòng đời thẻ

Thời lượng: 1 phút. Bố cục 16:9: bên trái bảng trạng thái vòng đời thẻ, bên phải 2 khối chốt An toàn, Bảo mật và 1 khối "Còn hở".

#### Chữ trên slide

| Trạng thái | Điều kiện / Cơ chế | Hệ quả bảo mật |
| :--- | :--- | :--- |
| `ACTIVE` | Phát hành: PUK 8 số riêng (`INS 0x16`), PIN mặc định `123456`, `must_change_pin=1` | Ép đổi PIN ở lần đăng nhập đầu |
| `PIN_LOCKED` | Sai PIN 3 lần (`OwnerPIN`); PUK sai 5 lần thì khóa PUK vĩnh viễn | Chỉ mở bằng PUK tại quầy (`UNBLOCK_BY_PUK`) |
| `REVOKED` | Thu hồi mềm, giữ nguyên lịch sử giao dịch | Không kích hoạt lại; app chặn đăng nhập |
| `EXPIRED` | Suy ra từ `expires_at` | Từ chối nạp tiền, giao dịch ví, thư viện |
| Cấp lại | `reissueCard`: đặt lại PIN mặc định, bật ép đổi PIN | Ghi `REISSUE_CARD` vào nhật ký |

Chốt An toàn: thu hồi là thu hồi mềm nên không mất lịch sử; thẻ `REVOKED`/`EXPIRED` bị từ chối ở nạp tiền (`CARD_REVOKED`, `CARD_EXPIRED`), giao dịch ví và mượn sách (`DatabaseManager.java:1261-1379, 1568-1575`).
Chốt Bảo mật: `admin_audit_logs` ghi người thao tác, vai trò, thẻ đích cho `ADMIN_LOGIN`/`ADMIN_LOGOUT`, `CHANGE_ADMIN_PASSWORD`, `ISSUE_CARD`, `UPDATE_CARD`, `ADMIN_TOPUP`, `REVOKE_CARD`, `REISSUE_CARD`, `LOCK_BY_PUK`, `UNBLOCK_BY_PUK`, `OPEN_ATT_SESSION`/`CLOSE_ATT_SESSION`, `VERIFY_IDENTITY_QR`; `card_audit_logs` ghi `ATTENDANCE_*`, `WALLET_*`, `BORROW_BOOK`/`RETURN_BOOK`, `STUDENT_PIN_CHANGED` kèm `rsa_signature_hex` để chống chối bỏ (`DatabaseManager.java:107,186`).
Còn hở: chỉ một vai trò `ADMIN` toàn quyền; nhật ký nằm chung SQLite, chưa có chuỗi băm chống sửa (`R12`).

#### Lời thoại gợi ý

Ngoài bảo vệ dữ liệu, hệ thống còn phải trả lời được câu hỏi ai đã làm gì với thẻ nào. Thẻ đi qua các trạng thái ACTIVE, PIN_LOCKED, REVOKED và EXPIRED. Khi phát hành, mỗi thẻ có PUK 8 số riêng và PIN mặc định 123456 kèm cờ ép đổi PIN. Sai PIN 3 lần thì khóa và chỉ mở bằng PUK tại quầy; sai PUK 5 lần thì khóa PUK vĩnh viễn. Thu hồi là thu hồi mềm nên lịch sử giao dịch vẫn còn, và thẻ đã thu hồi hoặc hết hạn bị từ chối ở nạp tiền, giao dịch ví và thư viện. Mọi thao tác quản trị, từ đăng nhập, phát hành, sửa thẻ, nạp tiền, thu hồi, cấp lại, khóa và mở bằng PUK đến mở, đóng phiên điểm danh và tra cứu QR định danh, đều ghi vào bảng admin_audit_logs kèm người thao tác; các sự kiện của sinh viên như điểm danh, giao dịch ví, mượn trả sách, đổi PIN ghi vào card_audit_logs kèm chữ ký RSA để chống chối bỏ. Điểm còn hở nhóm thừa nhận: chỉ có một vai trò ADMIN toàn quyền, và nhật ký nằm chung SQLite nên chưa chống sửa.

---

### Slide 15: Bằng chứng Kiểm thử Tự động (Unit Test và Regression Test)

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

### Slide 16: Kiểm thử Xâm nhập OWASP MASTG trên thiết bị thật

Thời lượng: 1 phút. Bố cục 16:9: bên trái đặt bảng kết quả 5 bài tấn công từ `security-pentest/reports/latest-report.html`, bên phải chèn ảnh chụp trích xuất từ báo cáo (`stolen_screen.png` ở `ATK-03` và log `ATK-02`).

#### Chữ trên slide

Kết quả thực nghiệm trên thiết bị thật SM-A366B (Android 17, PID 4763, PIN thử nghiệm `222333`): đạt 3/5 bài kiểm thử đã chặn, lộ 2/5 điểm yếu thực tế. Lưu ý: bộ pentest chạy trước các commit vá `0a02e59` và `37a2d9a`, nên `ATK-02`/`ATK-03` là số đo trước khi vá; cần chạy lại để có báo cáo "Sau khắc phục".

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

### Slide 17: Yêu cầu Bảo mật và Thang chấm Rủi ro

Thời lượng: 1 phút. Bố cục 16:9: bên trái bảng 12 yêu cầu bảo mật (`SR-01` đến `SR-12`), bên phải lưới 3×3 Khả năng × Tác động đặt các mã rủi ro `R01` đến `R12` vào đúng ô. Bảng đầy đủ (kèm STRIDE và tên ca kiểm thử) nằm ở Mục 1.4 và 4.1 của `ke-hoach-phan-tich-thiet-ke-bao-mat.md`.

#### Chữ trên slide

| Mã | Yêu cầu bảo mật | Cơ chế chính | Rủi ro |
| :---: | :--- | :--- | :--- |
| SR-01 | Hồ sơ, ảnh trên chip luôn mã hóa | `DEK` AES-128 CBC/CTR, IV/nonce mới mỗi lần ghi | `R11` |
| SR-02 | Không lưu PIN, hồ sơ dạng rõ trên máy | `EncryptedSharedPreferences`, `char[]` xóa sau dùng | `R05` `R08` `R10` |
| SR-03 | Kênh truyền bí mật, xác thực máy chủ | Đã có: HTTPS cổng 8443 + ghim chứng chỉ (`BridgeTrust`) | `R01` |
| SR-04 | Xác thực 2 yếu tố: thẻ + PIN | RSA Challenge-Response + `OwnerPIN` | `R08` `R11` |
| SR-05 | API chỉ nhận phiên của đúng sinh viên | `requireViewer` + `studentToken` | `R02` (vá) `R06` |
| SR-06 | Lệnh ghi chỉ nhà phát hành gửi được | `isIssuerOnlyApdu` (`403`) | `R03` (vá) |
| SR-07 | Biên lai không giả mạo, không phát lại | Ký `INS \|\| P1 \|\| payload`, cửa sổ 300 giây | `R06` `R11` |
| SR-08 | Ví chỉ đổi khi có ủy quyền hợp lệ | `INS 0x43` ký phát hành, PIN mỗi giao dịch | `R07` `R09` |
| SR-09 | Truy vết thao tác | `admin_audit_logs`, `card_audit_logs` | `R12` |
| SR-10 | Giới hạn dò bí mật | PIN 3, PUK 5, Admin 5 lần/5 phút | `R08`, OTP |
| SR-11 | Chống chụp màn hình, root, sao lưu | `FLAG_SECURE`, `SecurityEnvironmentChecker` | `R04` (vá) `R10` |
| SR-12 | Thẻ thu hồi, hết hạn bị chặn | Kiểm `REVOKED`/`EXPIRED` ở ví, sách | `R12` |

Thang chấm: Mức rủi ro = Khả năng (K) × Tác động (T), mỗi trục 3 bậc. K1 cần root hoặc quyền máy chủ, K2 cùng LAN hoặc có tài khoản sinh viên, K3 ai trong mạng cũng làm được. T1 ảnh hưởng một sinh viên và không mất tiền, T2 lộ PIN hoặc sửa dữ liệu một sinh viên, T3 mất tiền hoặc giả mạo hàng loạt. Điểm 6 đến 9 là Cao, 3 đến 4 là Trung bình, 1 đến 2 là Thấp; dấu `*` là chấm theo trạng thái trước khi vá.

| | K1 | K2 | K3 |
| :---: | :---: | :---: | :---: |
| T3 | 3: `R05` `R07` `R09` `R11` | 6: `R01` `R03*` `R04*` | 9 |
| T2 | 2: `R10` `R12` | 4: `R06` `R08` | 6: `R02*` |
| T1 | 1 | 2 | 3 |

#### Lời thoại gợi ý

Trước khi đi vào rủi ro, nhóm chốt lại 12 yêu cầu bảo mật mà thiết kế phải đạt. Mỗi yêu cầu nối với cơ chế trong mã nguồn và ca kiểm thử chứng minh nó; cột cuối là mã rủi ro xảy ra khi yêu cầu chưa đạt. Chỉ có SR-03, bảo mật kênh truyền, là chưa có cơ chế nào, và đó chính là R01. Bên phải là cách nhóm chấm mức rủi ro: khả năng xảy ra nhân tác động, mỗi trục ba bậc theo phương pháp OWASP Risk Rating; từ 6 điểm trở lên là Cao. Ví dụ R01 chỉ cần ngồi cùng Wi-Fi nhưng lộ PIN của mọi người dùng nên được 6 điểm, còn R11 về RSA-1024 tác động lớn nhưng cần tài nguyên tính toán rất lớn nên chỉ 3 điểm. Các rủi ro đã vá được chấm theo trạng thái trước khi vá.

---

### Slide 18: Đánh giá trung thực Rủi ro tồn đọng và Thiết kế khắc phục

Thời lượng: 1 phút. Bố cục 16:9: bên trái đặt Biểu đồ 10 (Phòng thủ nhiều lớp & điểm vá), bên phải đặt bảng 6 rủi ro chính (`R01` đến `R06`) và giải pháp mục tiêu.

#### Chữ trên slide

| Mã | Mức độ | Lỗ hổng kiểm toán từ mã nguồn và pentest | Thiết kế khắc phục mục tiêu |
| :---: | :---: | :--- | :--- |
| `R01` | Cao → Đã xử lý | Trước đây kết nối HTTP chưa mã hóa và chưa xác thực chứng chỉ máy chủ | Đã bật HTTPS cổng 8443, ứng dụng chỉ tin chứng chỉ của đúng máy chủ, `cleartextTrafficPermitted="false"`; HTTP 8080 chỉ mở trên chính máy chủ |
| `R02` | Cao (Đã vá) | Bỏ qua `requireViewer` và mở `CARD_READER` trên điểm danh | Đã bổ sung `requireViewer`, khóa `CARD_READER` ngoài phiên Admin (`403 CARD_READER_ADMIN_ONLY`) và gỡ nút đầu đọc trên Android |
| `R03` | Cao (Đã vá) | `/api/apdu` không chặn `INS 0x20`, `0x22`, `0x13 P1=00` | Đã đưa các lệnh này vào `isIssuerOnlyApdu` (`403 ISSUER_ONLY`) và bỏ tự tải ảnh từ Android |
| `R04` | Cao (Đã vá) | `Dialog` nhập PIN/QR thiếu `FLAG_SECURE` và công tắc tắt không khôi phục (`ATK-03`) | Đã gắn `FLAG_SECURE` cho mọi `Dialog`, khóa công tắc ở bản release và tự bật lại khi đóng hộp thoại |
| `R05` | Trung bình (Đã vá phần lớn) | `StringBuilder` và chuỗi hex APDU để lại `String` PIN trong RAM (`ATK-02`) | Đã đổi sang `char[]` xóa `\0`, tạo JSON APDU trên `byte[]` và che `**` trong `rawCommandHex` |
| `R06` | Trung bình (Vá một phần) | `POST /api/wallet` chưa gọi `requireViewer`; trả sách không đối chiếu người đang mượn (`ON CONFLICT(book_code)` ghi đè `student_id`) | Đã có: `/api/books` kiểm `requireViewer`, trạng thái thẻ, chữ ký RSA `31 02`/`32 01` và `STALE/REPLAYED_RECEIPT`; ví xác minh chữ ký biên lai phía máy chủ và chặn điện thoại gửi lệnh nạp `0x40`/`0x43`; nạp online chỉ ghi chip sau thông báo thanh toán ký HMAC. Cần thêm `requireViewer` cho ví và so `book_loans.student_id` khi trả |

#### Biểu đồ trên slide (Biểu đồ 10: Kiến trúc Phòng thủ 4 lớp)

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart TB
    classDef threatNode fill:#fef2f2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
    classDef secNode fill:#ffffff,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef safeNode fill:#ffffff,stroke:#059669,stroke-width:1.5px,color:#064e3b
    classDef coreNode fill:#312e81,stroke:#1e1b4b,stroke-width:2px,color:#ffffff

    ATK["Tác nhân đe dọa & Sự cố vận hành\n(Nghe lén, thẻ giả, thiết bị root, lỗi kho khóa, rút thẻ đột ngột)"]:::threatNode

    subgraph L1 ["Lớp 1: Mạng truyền thông (Vòng bảo vệ ngoài cùng)"]
        L1_SEC["Bảo mật kênh truyền\nChặn CORS, tắt chuyển hướng tự động\nHTTPS/TLS ghim chứng chỉ"]:::secNode
        L1_SAFE["An toàn kết nối\nKhông tự gửi lại lệnh ghi khi đứt mạng\nTránh trùng lặp giao dịch"]:::safeNode

        subgraph L2 ["Lớp 2: Ứng dụng Android (38/38 ca kiểm thử đạt)"]
            L2_SEC["Bảo mật thiết bị & bộ nhớ\nChặn root/gỡ lỗi, chống chụp màn hình,\nR8, xóa 0 mảng PIN sau khi dùng"]:::secNode
            L2_SAFE["An toàn lưu trữ cục bộ\nKho mã hóa AES-256, chặn sao lưu,\nlỗi kho khóa chạy trên RAM không ghi file thường"]:::safeNode

            subgraph L3 ["Lớp 3: Máy chủ Cầu nối & CSDL (115/115 ca kiểm thử đạt)"]
                L3_SEC["Bảo mật xác thực & phân quyền\nXác thực RSA theo CSDL, băm 120k vòng,\nche PIN log, Token điểm danh, chặn ghi từ điện thoại"]:::secNode
                L3_SAFE["An toàn dữ liệu tập trung\nKhóa ngoại chặt, chống ghi trùng điểm danh,\nSQL chỉ đọc, sao lưu nhất quán"]:::safeNode

                subgraph L4 ["Lớp 4: Chip Thẻ thông minh (Nền tin cậy phần cứng)"]
                    L4_SEC["Bảo mật phần cứng\nTường lửa tách ví và thẻ, bọc khóa 2 lớp,\nIV/Nonce ngẫu nhiên mới, ký duyệt nạp tiền"]:::secNode
                    L4_SAFE["An toàn chịu lỗi trên chip\nGiao dịch nguyên tử tự hoàn tác khi rút thẻ,\ntrần ví 50 triệu, xóa RAM khi ngắt thẻ"]:::safeNode
                    CORE[("TÀI SẢN LÕI ĐƯỢC BẢO VỆ\nKhóa bí mật RSA • Hồ sơ sinh viên • Số dư Ví điện tử")]:::coreNode
                end
            end
        end
    end

    ATK -.->|"Tấn công & giả mạo"| L1_SEC
    ATK -.->|"Sự cố & mất kết nối"| L1_SAFE
    L1_SEC --> L2_SEC --> L3_SEC --> L4_SEC --> CORE
    L1_SAFE --> L2_SAFE --> L3_SAFE --> L4_SAFE --> CORE

    style L1 fill:#fffbeb,stroke:#d97706,stroke-width:2px,color:#78350f
    style L2 fill:#eff6ff,stroke:#0284c7,stroke-width:2px,color:#0c4a6e
    style L3 fill:#ecfdf5,stroke:#059669,stroke-width:2px,color:#064e3b
    style L4 fill:#f5f3ff,stroke:#7c3aed,stroke-width:2px,color:#4c1d95
```

#### Lời thoại gợi ý

Tổng hợp từ báo cáo pentest và kiểm toán mã nguồn, nhóm đưa ra sáu nhóm rủi ro và giải pháp mục tiêu tương ứng. Ở mức Cao, bốn lỗ hổng logic API, quyền gửi lệnh ghi thẻ, `FLAG_SECURE` trên hộp thoại và mảng ký tự PIN đã có cơ chế xử lý trực tiếp trên mã nguồn. Kênh truyền mạng đã chạy HTTPS kèm ghim chứng chỉ. Phần còn lại là bổ sung xác thực token cho `POST /api/wallet` và kiểm tra sở hữu sách tại `POST /api/books` khi triển khai trên hạ tầng máy chủ chính thức.

---

## Phần 4: Kịch bản Demo trực tiếp và Phụ lục vấn đáp (2 phút 30 giây)

### Slide 19: Kịch bản Demo trực tiếp (3 tình huống bảo mật)

Thời lượng: 2 phút 30 giây. Bố cục 16:9: chia 3 cột thao tác tương ứng 3 cửa sổ cần bật sẵn (App Android, Web Console `http://localhost:8080`, trình duyệt mở `security-pentest/reports/latest-report.html`).

#### Chữ trên slide

Tình huống 1 (Xác thực 2 yếu tố và Che bí mật đường truyền):
Chạm thẻ trên đầu đọc giả lập -> Android chạy RSA Challenge (`INS 0x14`) và xác thực PIN (`INS 0x10`) -> Chiếu tab APDU Monitor trên Web Console chứng minh byte PIN bị che thành `**`.

Tình huống 2 (Cô lập Ví điện tử và Nạp online an toàn):
Vào Tab `Ví điện tử` trên Android -> `Tạo lệnh nạp` 50.000 đ và thanh toán trên trang cổng thử nghiệm (băng đỏ "MÔI TRƯỜNG THỬ NGHIỆM") -> Đặt thẻ lên đầu đọc, bấm `Nạp vào thẻ` và nhập PIN ví -> Thực hiện thanh toán (`INS 0x41`), hệ thống bắt buộc nhập PIN ví riêng tách biệt với phiên đăng nhập thẻ.

Tình huống 3 (Kiểm chứng IV ngẫu nhiên và Đối chiếu Pentest):
Ghi lại cùng một hồ sơ qua Console và đọc `INS 0x21 P1=01` trên Chip Inspector để thấy bản mã AES thay đổi hoàn toàn nhờ IV 16 byte mới -> Mở báo cáo `latest-report.html` trình bày 5 bài đo `ATK-01` đến `ATK-05`.

#### Lời thoại gợi ý

Sau đây nhóm xin trình diễn nhanh ba tình huống bảo mật trọng tâm. Ở tình huống đầu tiên, khi quẹt thẻ và nhập PIN trên điện thoại, thầy có thể quan sát trên APDU Monitor của máy chủ toàn bộ chuỗi hex đi qua lệnh `80 10` đều bị che thành dấu sao. Ở tình huống thứ hai, khi sang tab Ví điện tử, sinh viên tạo lệnh nạp online và thanh toán trên cổng thử nghiệm; tiền chỉ vào thẻ khi máy chủ đã nhận thông báo thanh toán có chữ ký HMAC và sinh viên nhập PIN ví, còn nếu điện thoại gửi thẳng lệnh nạp `80 40` thì máy chủ trả `403 ISSUER_ONLY`. Khi thanh toán hệ thống buộc nhập lại PIN riêng của `BankWalletApplet`. Cuối cùng, nhóm mở Chip Inspector chứng minh hai lần ghi cùng một hồ sơ cho hai bản mã khác nhau nhờ IV ngẫu nhiên, và mở trực tiếp tệp báo cáo pentest `latest-report.html` minh họa kết quả kiểm thử trên máy thật. Em xin kết thúc phần trình bày và mời thầy đặt câu hỏi.

---

### Phụ lục A (Ẩn sau Slide 19): Bảng tóm tắt Tập lệnh APDU (`CLA = 0x80`)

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

### Phụ lục B (Ẩn sau Slide 19): Lỗ hổng mức Trung bình và Thấp (`R07` đến `R12`) và rủi ro triển khai `R13`

Dùng khi giảng viên hỏi chi tiết về lưu trữ máy chủ và trình mô phỏng thẻ ảo.

| Mã | Mức độ | Mô tả chi tiết trong mã nguồn | Hướng xử lý |
| :---: | :---: | :--- | :--- |
| `R07` | Trung bình | Cột `cards.default_pin`, `attendance_sessions.session_secret` và khóa phát hành `issuer-rsa.properties` lưu dạng rõ; cột `cards.puk` đã niêm phong AES-256-GCM nhưng khóa `card-secret.properties` nằm cạnh CSDL | Nạp khóa phát hành và khóa niêm phong PUK qua Windows KeyStore/HSM |
| `R08` | Trung bình (Vá một phần) | `CryptoManager` dùng 10.000 vòng PBKDF2 cho PIN 6 số; `/api/cards/pin-status` fail-open khi mất mạng (`LoginPinActivity.java:384-400`); ứng dụng xác minh biên lai ví bằng `K_pub` do thẻ tự khai. Máy chủ đã xác minh lại biên lai bằng khóa ví trong DB (`verifyWalletReceiptOnServer`, `BridgeServer.java:1665,5622`) | Tăng lên 120.000 vòng PBKDF2; xử lý fail-closed khi không kiểm tra được `pin-status`; ứng dụng lấy khóa ví từ máy chủ thay vì từ thẻ |
| `R09` | Trung bình | Trình giả lập thẻ ảo lưu khóa phục vụ kiểm thử trên tệp cấu hình; nạp tiền trên thẻ ảo bỏ qua chữ ký nhà phát hành | Khi triển khai chính thức bắt buộc dùng thẻ Java Card vật lý có chip bảo mật phần cứng |
| `R10` | Thấp (Vá một phần) | `file_paths.xml` mở toàn bộ cache; `BaseSecureActivity` chỉ kiểm tra root/debugger 1 lần; `/api/chip/dump` lộ băm SHA-256 PIN/PUK trên thẻ ảo (`data_extraction_rules.xml` đã chặn `<cloud-backup>` và `<device-transfer>`) | Thu hẹp `file_paths.xml`; kiểm tra debugger ở `onResume()`; che các khóa băm khi dump chip ảo |
| `R11` | Trung bình | RSA-1024 + `SHA1withRSA` (`ALG_RSA_SHA_PKCS1`) cho chữ ký thẻ, ví và khóa phát hành; khóa bọc `DEK` dẫn xuất từ PIN/PUK bằng `ALG_SHA` (SHA-1) | Chuyển RSA-2048 + SHA-256 (hoặc ECDSA P-256) nếu chip hỗ trợ; dẫn xuất khóa bằng KDF có salt và nhiều vòng |
| `R13` | Cao khi triển khai | Cổng thanh toán thử nghiệm `/sandbox-bank/pay` mặc định bật: ai biết mã lệnh cũng "thanh toán" bằng tiền giả; khóa HMAC `payment-gateway.properties` lưu dạng rõ | Đặt `sandbox.enabled=false`, nối cổng thật với khóa do cổng cấp trong KeyStore/HSM, nhận thông báo qua HTTPS và giới hạn IP nguồn |
| `R12` | Thấp | Chỉ một vai trò `ADMIN` toàn quyền nạp tiền, thu hồi, cấp lại (`DatabaseManager.java:29,551`); `admin_audit_logs` nằm chung SQLite nên sửa/xóa được | Tách vai trò (phát hành thẻ, quầy ví, quầy thư viện); nhật ký có chuỗi băm hoặc lưu ở kho chỉ-ghi-thêm |

---

### Phụ lục C (Ẩn sau Slide 19): Bảo vệ bộ nhớ chip khi ghi dữ liệu

Dùng Biểu đồ 6 khi giảng viên hỏi sâu về cách chip bảo vệ dữ liệu khi ghi hồ sơ, tải ảnh và đổi PIN: ghi trong `JCSystem.beginTransaction()`, lệnh ghi `INS 0x20`/`0x22` chỉ dành cho nhà phát hành, mỗi lần ghi sinh IV 16 byte mới (CBC), ảnh dùng nonce 8 byte mới (CTR).

---

### Phụ lục D (Ẩn sau Slide 19): Chức năng × Cơ chế (Quản trị và Sinh viên)

Dùng khi giảng viên hỏi một chức năng cụ thể được bảo vệ bằng cơ chế nào và còn rủi ro gì.

| Chức năng | Cơ chế An toàn / Bảo mật | Rủi ro |
| :--- | :--- | :--- |
| Đăng nhập Web Console (Admin) | `PBKDF2WithHmacSHA256` 120.000 vòng, `admin123` không bị ép đổi (đổi thủ công), `429` sau 5 lần sai; ghi `ADMIN_LOGIN`/`ADMIN_LOGOUT` | `R12` |
| Phát hành thẻ và PUK | PUK 8 số ghi một lần (`INS 0x16`), PIN `123456` + `must_change_pin`, cặp RSA sinh trên chip; ghi `ISSUE_CARD` | `R07` |
| Sửa hồ sơ, tải ảnh | `INS 0x20`/`0x22` chỉ nhà phát hành, IV/nonce mới mỗi lần ghi, giao dịch nguyên tử; ghi `UPDATE_CARD` | `R03` (đã vá) |
| Khóa và mở khóa thẻ | `OwnerPIN` 3 lần, PUK 5 lần rồi khóa vĩnh viễn; quản trị viên xác nhận lại mật khẩu, máy chủ tự gửi PUK riêng của thẻ (không hiển thị); ghi `LOCK_BY_PUK`/`UNBLOCK_BY_PUK`/`ADMIN_REAUTH_FAILED` | `R07` |
| Thu hồi và cấp lại thẻ | Thu hồi mềm giữ lịch sử; cấp lại đặt lại PIN và sinh khóa mới; ghi `REVOKE_CARD`/`REISSUE_CARD` | `R12` |
| Đồng bộ SQLite, SQL Explorer | `foreign_keys = ON`, `WAL`, `UNIQUE INDEX` chống trùng; SQL Explorer `query_only = ON` | `R07` |
| Đăng nhập sinh viên | RSA Challenge-Response với `K_pub` trong DB + `OwnerPIN`; PBKDF2 cục bộ, `Auto-Wipe` sau 3 lần sai | `R01`, `R08` |
| Xem hồ sơ, ảnh WebP | Giải mã trên chip sau PIN; cache `EncryptedSharedPreferences`; `FLAG_SECURE` | `R04` (đã vá), `R10` |
| Đổi PIN | Ép đổi PIN mặc định, máy chủ xác minh chữ ký đổi PIN, `char[]` xóa sau dùng; ghi `STUDENT_PIN_CHANGED` | `R05` |

---

### Phụ lục E (Ẩn sau Slide 19): Chức năng × Cơ chế (Điểm danh, Ví và Thư viện)

| Chức năng | Cơ chế An toàn / Bảo mật | Rủi ro |
| :--- | :--- | :--- |
| QR định danh `SSID2` | Ký RSA, hạn 120 giây, nonce một lần `consumedIdentityQrNonces`; ghi `VERIFY_IDENTITY_QR` | `R11` |
| Điểm danh QR / OTP / đầu đọc | QR `HMAC-SHA256`, OTP 6 số, `requireViewer`, `CARD_READER` chỉ ở máy Admin, `UNIQUE (session_id, student_id)` | `R02` (đã vá); OTP chưa giới hạn số lần sai |
| Tiến độ chuyên cần theo môn | `CourseAttendanceProgress` từ `/api/attendance/active-sessions`, chỉ trả cho phiên của đúng sinh viên | `R01` |
| Nạp tiền ví tại quầy | Chỉ quản trị viên (`COUNTER_ADMIN_ONLY`), thử thách `INS 0x43` ký bằng khóa phát hành, trần 50 triệu; ghi `ADMIN_TOPUP` | `R07`, `R09`, `R11` |
| Nạp tiền ví online (cổng thử nghiệm) | Lệnh nạp mã `SecureRandom`, hạn 15 phút; thông báo cổng ký `HMAC-SHA256`, lệch giờ ≤ 300 giây, `gateway_txn_id` không dùng lại; chỉ nạp vào thẻ của chủ lệnh trên đầu đọc sau PIN ví, ký phát hành `INS 0x43`/`0x40`, đối soát `INS 0x33` khi mất phản hồi; ghi `ONLINE_TOPUP_PAID`/`ONLINE_TOPUP_APPLIED` | `R13`, `R01` |
| Thanh toán ví | PIN ví mỗi giao dịch, giao dịch nguyên tử, biên lai 13 byte ký RSA, máy chủ xác minh lại bằng khóa ví trong DB | `R06`, `R08` |
| Đổi PIN ví | `INS 0x11` trên `BankWalletApplet`, PUK ví 5 lần, `autoWalletPinSyncBlocked` tránh khóa oan | `R05` |
| Sao kê có chữ ký | `card_audit_logs` kèm `rsa_signature_hex`; nhật ký giao dịch trên chip (`INS 0x33`) | `R12` |
| Mượn, trả sách, phiếu mượn | Biên lai `31 02`/`32 01` ký `INS \|\| P1 \|\| payload`, `requireViewer`, `STALE/REPLAYED_RECEIPT` | `R06` |
| Nhật ký hoạt động trên chip | Bộ đệm vòng 10 mục (`INS 0x33`), ghi trong giao dịch nguyên tử | Không có |

Ghi chú: OTP điểm danh hiện chưa giới hạn số lần nhập sai (`BridgeServer.java:6582-6595`); đề xuất khóa sau 5 lần sai mỗi sinh viên mỗi phiên.

---

## 5 câu hỏi vấn đáp phổ biến và Gợi ý trả lời ngắn gọn

1. Tại sao không mã hóa thẳng hồ sơ bằng khóa dẫn xuất từ PIN mà phải dùng thêm `DEK`?
   Trả lời: Nếu mã hóa thẳng hồ sơ (tối đa 239 byte) bằng khóa từ PIN, mỗi lần đổi PIN chip phải giải mã toàn bộ hồ sơ ra RAM rồi mã lại trên EEPROM, vừa chậm vừa có rủi ro hỏng dữ liệu nếu rút thẻ giữa chừng. Dùng `DEK` giúp đổi PIN chỉ cần bọc lại đúng 16 byte khóa trong một giao dịch nguyên tử, đồng thời `DEK` vẫn không bao giờ nằm dạng rõ trên EEPROM của chip thật.
2. Tại sao `ATK-02` vẫn quét thấy PIN trong RAM dù nhóm đã dùng `char[]` ở `PinSessionManager`?
   Trả lời: Vì lớp giao diện nhập PIN (`LoginPinActivity` và `SecurityOptLabFragment`) vẫn gom chữ số vào `StringBuilder` và `EditText` trước khi chuyển thành `String` bất biến; `StringBuilder.setLength(0)` không xóa bộ đệm ký tự bên trong, còn bộ dọn rác GC chưa thu hồi ngay các `String` đó nên tệp `.hprof` quét được 2 vị trí. Cách sửa triệt để là dùng bàn phím tự vẽ ghi thẳng từng chữ số vào mảng `char[]` và điền `\0` ngay sau khi chuyển xuống cầu nối.
3. Tại sao `BaseSecureActivity` đã bật `FLAG_SECURE` mà `ATK-03` vẫn chụp được màn hình?
   Trả lời: Có hai nguyên nhân trong mã nguồn. Thứ nhất, tại thời điểm chạy bài đo `ATK-03`, công tắc demo `swIdentityFlagSecure` trong hộp thoại QR định danh đã tắt `FLAG_SECURE` trên `StudentMainActivity` và không tự bật lại khi đóng hộp thoại. Thứ hai, trên Android, cửa sổ `Dialog` tạo một Surface riêng nên không tự thừa kế `FLAG_SECURE` từ Activity; cần gọi riêng `dialog.getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)` cho mọi hộp thoại PIN và QR.
4. Kênh truyền giữa điện thoại và máy chủ được bảo vệ thế nào, cần nâng cấp gì khi triển khai thực tế?
   Trả lời: Điện thoại chỉ kết nối `BridgeServer` qua HTTPS cổng 8443. Máy chủ dùng chứng chỉ tự tạo, ứng dụng nhúng sẵn chứng chỉ đó lúc build và từ chối mọi máy chủ khác, nên không cần thuê tên miền mà vẫn chống được nghe lén và giả mạo máy chủ. HTTP thuần bị tắt trên Android; cổng 8080 chỉ phục vụ Web Console trên chính máy tính. Khi triển khai thực tế cần chuyển khóa riêng vào KeyStore/HSM và có quy trình đổi chứng chỉ, vì hiện nay đổi chứng chỉ phải build lại ứng dụng.
5. `BankWalletApplet` ngăn nạp tiền giả mạo từ ứng dụng hoặc phát lại gói tin nạp tiền như thế nào?
   Trả lời: Thứ nhất, cổng `/api/apdu` chặn các lệnh `0x40` và `0x43` đối với điện thoại, còn nạp online thì ứng dụng chỉ được tạo lệnh và yêu cầu nạp: máy chủ chỉ ghi tiền khi đã nhận thông báo thanh toán có chữ ký `HMAC-SHA256` của cổng (thông báo lặp lại không làm gì thêm, mã giao dịch của cổng không dùng được cho lệnh khác) và chỉ vào đúng thẻ của chủ lệnh. Thứ hai, mỗi lần ghi tiền trên thẻ vật lý (tại quầy hay online), thẻ tự sinh thử thách ngẫu nhiên 8 byte dùng một lần qua `INS 0x43` (lưu trong `CLEAR_ON_DESELECT` RAM và xóa ngay sau một lần kiểm tra). Lệnh `INS 0x40` chỉ chấp nhận cộng số dư khi kèm chữ ký `SHA1withRSA` 128 byte của khóa phát hành phủ lên thử thách đó ghép với số tiền và thời điểm.
