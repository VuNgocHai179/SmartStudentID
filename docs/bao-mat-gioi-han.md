# Bảo mật: những gì đã làm và giới hạn còn lại

## Đã làm

### Trên chip thẻ Java Card

1. Khóa dữ liệu (DEK) AES-128 ngẫu nhiên không nằm cạnh bản mã trên EEPROM. `PinCryptoManager` bọc DEK bằng hai khóa riêng biệt dẫn xuất từ `SHA-1(salt || PIN)` và `SHA-1(salt || "PUK" || PUK)`, sau đó nạp DEK vào khóa tạm `CLEAR_ON_DESELECT` trên RAM khi xác thực thành công. Đổi PIN (`INS 0x11`) chỉ bọc lại DEK trong giao dịch nguyên tử.
2. Mỗi lần ghi hồ sơ (`INS 0x20`), cả applet thật và thẻ ảo đều sinh IV ngẫu nhiên 16 byte mới theo định dạng `IV || AES-128-CBC(hồ sơ || PKCS#7)`. Hai lần ghi cùng nội dung tạo ra hai bản mã khác nhau. Dung lượng hồ sơ tối đa là 239 byte để vừa vùng đệm 256 byte.
3. Ảnh đại diện trên thẻ thật được mã hóa AES-128-CTR với khóa ảnh riêng bọc dưới DEK và nonce 8 byte sinh mới mỗi lần ghi từ offset `0` (`INS 0x22`).
4. Mã PUK 8 chữ số được sinh riêng cho từng thẻ khi phát hành và nạp một lần qua `INS 0x16` (yêu cầu đã xác thực PIN). Thẻ chưa cá nhân hóa PUK trả lỗi `6985` cho mọi lệnh `INS 0x12`, không dùng PUK chung `88888888`.
5. `SmartCampusApplet` (`...06 01`) và `BankWalletApplet` (`...07 01`) tách biệt bằng tường lửa applet của Java Card với mã PIN, cặp khóa RSA-1024 và bộ đếm thử riêng. Lệnh thanh toán hoặc nạp tiền trên ví đều yêu cầu xác thực PIN mới cho từng giao dịch (`transactionAuthorized[0]`).
6. Lệnh nạp tiền trên thẻ vật lý (`INS 0x40`) chỉ chấp nhận dữ liệu khi kèm chữ ký `SHA1withRSA` của khóa phát hành phủ lên thử thách ngẫu nhiên 8 byte dùng một lần lấy từ `INS 0x43`, ghép với số tiền và thời điểm.
7. Biên lai `INS 0x31` và `INS 0x32` ký trên `INS || P1 || payload`, ngăn việc dùng chữ ký mượn sách làm giả chữ ký điểm danh hoặc trả sách.
8. Bản mã AES thô của hồ sơ (`INS 0x21 P1=0x01`) chỉ trả ra trong phiên PIN hoặc phiên quản trị PUK.
9. Mọi bộ đệm APDU chứa PIN, PUK hoặc dữ liệu nhạy cảm trên applet đều được xóa về `0` trong khối `finally`.

### Sau các bản vá bảo mật mới nhất (Đã kiểm chứng tự động)

1. `POST /api/attendance/checkin` yêu cầu `requireViewer` kiểm tra `studentToken`, đồng thời nhánh `method="CARD_READER"` ở cả `/api/attendance/precheck` và `/api/attendance/checkin` chỉ cho phép khi có phiên Admin hợp lệ (`403 CARD_READER_ADMIN_ONLY` cho sinh viên). Nút điểm danh trực tiếp từ đầu đọc đã được gỡ khỏi màn hình sinh viên trên Android (`DynamicQrFragment`).
2. `POST /api/apdu` chặn thêm các lệnh `INS 0x20` (ghi hồ sơ), `INS 0x22` (tải mảnh ảnh) và `INS 0x13 P1=00` (sinh lại cặp khóa RSA) trong `isIssuerOnlyApdu` (`403 ISSUER_ONLY`), ngăn sinh viên sửa chéo hồ sơ thẻ ảo trên SQLite. Android cũng bỏ thao tác tự tải ảnh dự phòng lên chip tại `CardProfileFragment`.
3. `BaseSecureActivity` áp đặt `FLAG_SECURE` cho mọi `Dialog` nhạy cảm (`showPinEntryPopup`, `showForceChangePinDialog`, `showChangePinDialog`, `showIdentityQrDialog`, `showOtpInputDialog`, `showBankConfirmationDialog`, `showWalletPinKeypadPopup`, `showChangeWalletPinDialog`), vô hiệu hóa công tắc tắt `FLAG_SECURE` trên bản release và tự động bật lại `FLAG_SECURE` khi đóng hộp thoại QR định danh.
4. `LoginPinActivity` và `SecurityOptLabFragment` thay `StringBuilder` bằng mảng `char[]` xóa bằng `\0`, `ApduClient` lắp chuỗi JSON lệnh APDU trực tiếp trên `byte[]` kèm xóa mảng sau khi gửi và che `**` trong `CardResponse.rawCommandHex` cho các lệnh mang PIN/PUK.
5. `data_extraction_rules.xml` và `backup_rules.xml` chặn tường minh ba miền `sharedpref`, `database` và `file` cho cả `<cloud-backup>` lẫn `<device-transfer>` trên Android 12+.

### Trên máy chủ cầu nối (BridgeServer & DatabaseManager)

1. Tài khoản quản trị băm mật khẩu bằng `PBKDF2WithHmacSHA256` (120.000 vòng, salt ngẫu nhiên 16 byte), đối chiếu bằng `MessageDigest.isEqual` và tự động nâng cấp từ SHA-256 cũ khi đăng nhập.
2. Trang đăng nhập quản trị không hiển thị mật khẩu mặc định. Đăng nhập bằng `admin123` bắt buộc đổi mật khẩu trước khi gọi mọi API quản trị khác (`403 PASSWORD_CHANGE_REQUIRED`), đồng thời chặn đặt lại mật khẩu là `admin123` hoặc trùng mật khẩu cũ. Sai 5 lần liên tiếp cho cùng tên đăng nhập và IP bị khóa 5 phút (`429 TOO_MANY_ATTEMPTS`).
3. Phiên sinh viên xác thực bằng thử thách RSA 16 byte một lần (`POST /api/auth/challenge` và `POST /api/auth/verify-challenge`). Máy chủ chỉ kiểm chữ ký bằng khóa công khai đã lưu trong bảng `cards` (hoặc khóa thẻ ảo đang nạp khi không có đầu đọc PC/SC), không tin khóa công khai do thẻ vật lý tự khai. Thẻ bị khóa PIN hoặc bị quản trị khóa trả về `6983` ở lệnh `INS 0x14`.
4. Các API đọc dữ liệu (`GET /api/attendance`, `GET /api/attendance/active-sessions`, `GET /api/books`, `GET /api/wallet`), `POST /api/attendance/precheck`, `POST /api/books` và các lệnh APDU sau đăng nhập trên `/api/apdu` yêu cầu `studentToken` (`requireViewer`) khớp đúng mã sinh viên.
5. `POST /api/apdu` chặn các lệnh đặc quyền (`INS 0x12`, `0x16`, `0x40`, `0x43`) đối với mọi yêu cầu gửi qua cổng APDU. Những lệnh ngoài nhóm trước đăng nhập bị từ chối bằng `403 CARD_NOT_ISSUED` khi thẻ trên đầu đọc là thẻ trắng chưa phát hành.
6. Chứng thực đổi PIN thẻ tại `POST /api/cards/pin-changed` yêu cầu chữ ký RSA của thẻ trên chuỗi `"PIN_CHANGED|" + studentId + "|" + tsSec` trong cửa sổ `[-120s, +15s]` kèm bộ nhớ chống phát lại `consumedPinChangeProofs`.
7. Xác minh QR định danh `SSID2` tại `POST /api/identity/verify-qr` chỉ cho phép quản trị viên gọi, kiểm tra trạng thái thẻ `ACTIVE`, giới hạn thời gian `120` giây và chặn phát lại qua `consumedIdentityQrNonces`.
8. Biên lai mượn và trả sách trên `POST /api/books` kiểm tra lệch giờ tối đa 300 giây so với máy chủ (`409 STALE_RECEIPT`) và đối chiếu mốc thời gian gần nhất của cuốn sách (`409 REPLAYED_RECEIPT`). `GET /api/books` ẩn thông tin sinh viên mượn khác khi người gọi là sinh viên; `GET /api/status` ẩn ngày sinh và lớp với phiên chưa đăng nhập quản trị.
9. APDU Monitor và trường `command` trong phản hồi JSON của `/api/apdu` che toàn bộ byte dữ liệu của các lệnh `0x10`, `0x11`, `0x12` và `0x16 P1=00` thành `**`.
10. `/api/load-scr` kiểm tra đường dẫn chuẩn hóa để chỉ đọc tệp trong thư mục `javacard-applet/scripts` (`400 BAD_SCRIPT_PATH`). SQL Explorer ở `/api/db/query` áp đặt `PRAGMA query_only = ON`, chỉ nhận một câu lệnh bắt đầu bằng `SELECT`, `WITH`, `PRAGMA` hoặc `EXPLAIN`, giới hạn 5 giây và 200 dòng. `BridgeServer` không gửi header CORS.

### Trên ứng dụng Android

1. Ứng dụng chỉ giữ vai trò máy khách cho sinh viên (chức năng quản trị tách hoàn toàn sang Web Console cổng 8080) và không lưu CSDL chung của các sinh viên khác.
2. `allowBackup="false"` được khai báo trong manifest, toàn bộ Activity nội bộ và `FileProvider` đặt `android:exported="false"`.
3. Màn hình chính bật `FLAG_SECURE` mặc định trong `BaseSecureActivity` để chặn chụp màn hình và ảnh xem trước ở Recent Apps.
4. `BaseSecureActivity` kiểm tra dấu hiệu root, debugger và emulator khi khởi chạy: bản release chặn thực thi khi phát hiện root hoặc debugger, bản debug và máy ảo hiện cảnh báo.
5. Hồ sơ phiên hiện tại và ảnh được lưu qua `EncryptedSharedPreferences` (AES-256-SIV cho khóa, AES-256-GCM cho giá trị) với khóa chính trong `AndroidKeyStore`. Khi kho mã hóa hỏng, `EncryptedCacheManager` xóa tệp hỏng để thử lại một lần, nếu vẫn lỗi thì giữ phiên trong `InMemorySharedPreferences` thay vì ghi ra tệp XML thường.
6. PIN xác thực phiên cục bộ băm bằng `PBKDF2WithHmacSHA256` kèm salt ngẫu nhiên 16 byte và đối chiếu bằng `MessageDigest.isEqual`. Nhập sai 3 lần tự động xóa sạch phiên và bộ nhớ đệm (`Auto-Wipe`).
7. `PinSessionManager` và `ApduClient` lưu bản sao PIN tạm bằng `char[]` và ghi đè bằng ký tự `\0` khi đăng xuất hoặc đổi thẻ; `CryptoManager` xóa `PBEKeySpec`, `pinChars` và `rawKey` trong khối `finally`. Khi đăng xuất, Android gọi `POST /api/auth/student-logout` để hủy token trên cầu nối.
8. Mã nguồn Android không chứa lệnh gọi `android.util.Log` và bật làm rối mã R8 kèm luật loại bỏ `Log.d/v/i` ở bản release. Giao dịch ví chưa gửi được lên máy chủ hiển thị trạng thái "Chưa đồng bộ máy chủ".

## Giới hạn còn lại

### Đường truyền và tự dò máy chủ cầu nối

1. Cầu nối `BridgeServer` lắng nghe trên `0.0.0.0:8080` bằng HTTP thuần và `network_security_config.xml` đặt `<base-config cleartextTrafficPermitted="true" />`. Toàn bộ PIN trong khung APDU hex, `studentToken` và dữ liệu hồ sơ có thể bị nghe lén hoặc chỉnh sửa trên mạng LAN.
2. `BridgeFinder` quét tối đa 254 địa chỉ IPv4 trong mạng LAN hoặc hotspot trên cổng 8080 và tự động kết nối tới bất kỳ máy chủ nào trả mã 200 kèm chuỗi `"SmartCampusApplet"` tại `/api/status` mà không xác thực danh tính máy chủ. Một máy tấn công cùng mạng Wi-Fi có thể giả làm cầu nối để thu PIN thẻ, PIN ví và `studentToken`.

### Lỗ hổng xác thực và phân quyền API trên BridgeServer

1. `POST /api/wallet` chưa kiểm tra `studentToken` và chưa kiểm tra cửa sổ thời gian của giao dịch, chỉ chặn chuỗi `"quầy"` hoặc `"tài vụ"` trong tên đối tác thay vì khóa hẳn `txType="CREDIT"` từ ngoài quầy.
2. `POST /api/books` chưa kiểm tra `bookCode` có tồn tại trong danh mục hoặc đang được sinh viên khác mượn hay chưa, cho phép ghi đè trạng thái mượn bằng `INSERT ... ON CONFLICT`.
3. `POST /api/auth/challenge` không yêu cầu xác thực nên cho phép thăm dò mã sinh viên tồn tại hoặc trạng thái khóa thẻ, đồng thời `pendingAuthChallenges` chưa giới hạn kích thước tối đa.
4. `POST /api/library/kiosk-transact` không chọn lại `SmartCampusApplet` ở khối `finally`, để lại phiên PIN đang mở trên đầu đọc sau khi kết thúc thao tác.
5. Chế độ chặn đăng nhập quản trị theo khóa `username|IP` có thể bị lợi dụng để khóa tạm tài khoản quản trị thật nếu dùng chung địa chỉ NAT.
6. Các truy vấn `student_id = ?` trong `DatabaseManager` phân biệt hoa thường không đồng nhất với `LOWER(student_id)` ở một số hàm điểm danh.

### Điểm yếu còn lại trên ứng dụng Android

1. Các lời gọi `getTransientVerifiedPin()`, `EditText`, và chuỗi `String pin` chuyển giữa UI và lớp mạng vẫn có thể tạo bản sao `String` trong heap cho tới khi GC thu hồi (cần chạy lại bộ đo `.hprof` để xác nhận mức độ giảm sau khi bỏ `StringBuilder` và `rawCommandHex` bản rõ).
2. `CryptoManager` dùng 10.000 vòng `PBKDF2WithHmacSHA256` cho mã PIN 6 chữ số (không gian 1 triệu giá trị) và trả về chuỗi rỗng nếu phát sinh ngoại lệ thay vì từ chối thất bại.
3. Các tab Điểm danh, Thư viện và Hồ sơ tự động gửi `INS 0x10` bằng `transientVerifiedPin` mà không hỏi lại PIN hoặc khóa phiên sau thời gian nhàn rỗi hoặc khi đưa ứng dụng ra nền.
4. Kiểm tra trạng thái `/api/cards/pin-status` lúc đăng nhập xử lý fail-open khi mất mạng (giữ `mustChangePin = false` nếu thẻ phản hồi được nhưng máy chủ không trả lời).
5. Xác minh biên lai ví trong `SecurityOptLabFragment` đọc khóa công khai `INS 0x13` trực tiếp từ thẻ thay vì từ máy chủ và không chặn giao dịch khi `rsaVerified` trả về `false`.
6. `BaseSecureActivity` chỉ kiểm tra root và debugger một lần duy nhất cho cả vòng đời tiến trình (`environmentChecked`), dễ bỏ qua debugger hoặc Frida gắn vào sau khi ứng dụng đã mở. Thư mục chia sẻ của `FileProvider` trong `file_paths.xml` còn mở toàn bộ `cache-path` cho chức năng chụp ảnh đã ẩn.
7. Màn đổi PIN ví không chặn đặt lại PIN mặc định `123456`.

### Lưu trữ khóa trên máy chủ và khác biệt của thẻ ảo

1. Mã PUK và `default_pin` lưu dạng rõ trong bảng `cards` của `smartcard.db`; `session_secret` lưu dạng rõ trong `attendance_sessions`; khóa phát hành lưu dạng tệp `bridge-server/data/issuer-rsa.properties` không qua HSM.
2. Tệp `.eeprom.properties` của thẻ ảo lưu rõ `campus.aesKey`, `campus.rsaPriv` và `wallet.rsaPriv`; ảnh thẻ ảo không mã hóa AES-CTR; `/api/chip/dump` vẫn xuất bản băm SHA-256 có muối của PIN 6 số và PUK 8 số; lệnh nạp tiền `/api/cards/topup` ở chế độ thẻ ảo bỏ qua `INS 0x43`, `INS 0x40`, chữ ký nhà phát hành và PIN ví.
3. Không gian PIN 6 chữ số trên chip vật lý cho phép thử ngoại tuyến toàn bộ 1.000.000 khả năng nếu kẻ tấn công đọc được trực tiếp bộ nhớ EEPROM vật lý mà không đi qua applet.
4. Token phiên sinh viên (`2` giờ) và phiên quản trị (`8` giờ trượt) chỉ lưu trên RAM của `BridgeServer` nên mất khi khởi động lại máy chủ.
