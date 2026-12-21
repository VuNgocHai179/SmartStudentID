# Kế hoạch Phân tích và Thiết kế Bảo mật Hệ thống SmartStudentID (Môn An toàn và Bảo mật Phần mềm Di động)

Tài liệu này lập kế hoạch chi tiết để biên soạn báo cáo Phân tích và Thiết kế cho môn An toàn và Bảo mật Phần mềm Di động, đối chiếu trực tiếp với mã nguồn hiện hành tại `app/src/main/java/com/example/smartstudentid/`, `bridge-server/src/` và `javacard-applet/smartstudent/smartstudent/src/`.

## 1. Mục tiêu chứng minh hai trụ cột: An toàn (Safety) và Bảo mật (Security)

Báo cáo môn học cần phân biệt rạch ròi hai thuộc tính kỹ thuật của hệ thống thẻ sinh viên thông minh: An toàn (không hỏng dữ liệu, không mất trạng thái, xử lý lỗi đóng an toàn) và Bảo mật (chống nghe lén, chống giả mạo, chống trích xuất bí mật, chống leo thang đặc quyền).

### 1.1. Chứng minh tính An toàn (Safety, Integrity và Fault Tolerance)

1. Nguyên tử hóa giao dịch trên bộ nhớ EEPROM của thẻ Java Card: `PinCryptoManager.handleChangePin`, `PinCryptoManager.handleSetPuk`, `PinCryptoManager.handleUnblockByPuk`, `StudentProfileStore.handleSetStudentInfo`, `StudentProfileStore.handleUploadAvatarChunk`, `CampusServiceManager.handleBorrowOrAttendance`, `CampusServiceManager.handleReturnBook`, `WalletLedgerStore.handleCredit` và `WalletLedgerStore.handleDebit` đều thực hiện ghi EEPROM bên trong khối `JCSystem.beginTransaction()` và `JCSystem.commitTransaction()`, kèm `JCSystem.abortTransaction()` khi có lỗi. Khi người dùng rút thẻ đột ngột giữa lệnh, toàn bộ mảng dữ liệu, nonce ảnh và nhật ký vòng quay về trạng thái nhất quán trước giao dịch.
2. Toàn vẹn số học và ranh giới nghiệp vụ tài chính: `WalletLedgerStore` kiểm tra số tiền dương khác 0 (`isNonPositiveAmount`), kiểm tra tràn bit dấu 32-bit và chặn vượt trần 50.000.000 VNĐ (`MAX_WALLET_BALANCE`). `SecurityOptLabFragment` giới hạn bước giá 1.000 VNĐ, nạp từ 10.000 đến 20.000.000 VNĐ, chi từ 1.000 đến 10.000.000 VNĐ. Trên máy chủ, `DatabaseManager` bật `PRAGMA foreign_keys = ON`, dùng chế độ `WAL`, thiết lập `UNIQUE INDEX` trên `(session_id, student_id)` để ngăn điểm danh trùng lặp và chặn giao dịch ví trùng khóa `(student_id, tx_type, amount, timestamp_seconds, balance_after)`.
3. Cơ chế hỏng an toàn (Fail-safe) trên Android: khi khóa trong `AndroidKeyStore` bị hỏng hoặc mất sau khi khôi phục máy, `EncryptedCacheManager.openSecurePrefs` xóa tệp hỏng để thử mở lại đúng một lần, nếu tiếp tục lỗi thì chuyển về `InMemorySharedPreferences` nằm hoàn toàn trên RAM thay vì hạ cấp xuống tệp XML bản rõ. `LocalCacheManager.keepCachedProfile` giữ nguyên hồ sơ hợp lệ cuối cùng khi đọc thẻ thất bại để không ghi đè bản ghi rỗng lên cache.
4. Phòng tránh lỗi trạng thái đồng bộ và khóa nhầm ví: `ApduClient` dùng `setFixedLengthStreamingMode` và biến cờ `changeSent` để không tự gửi lại yêu cầu thay đổi dữ liệu khi đổi URL cầu nối. `ApduClient.autoWalletPinSyncBlocked` ngừng tự thử PIN thẻ sang ví ngay sau lần thử sai đầu tiên (chỉ thử khi ví còn đủ 3 lượt), tránh khóa oan `BankWalletApplet`. Các giao dịch ví thanh toán khi mất kết nối máy chủ được gắn nhãn "Chưa đồng bộ máy chủ" thay vì im lặng bỏ qua.

### 1.2. Chứng minh tính Bảo mật (Security: Confidentiality, Authentication, Authorization, Non-repudiation, Anti-replay, Resilience)

1. Bí mật dữ liệu (Confidentiality): hồ sơ sinh viên trên thẻ không mã hóa trực tiếp bằng khóa dẫn xuất từ PIN mà mã hóa bằng khóa dữ liệu ngẫu nhiên AES-128 (`DEK`) kèm vector khởi tạo IV 16 byte sinh mới mỗi lần ghi (`IV || AES-128-CBC(profile || PKCS#7)`). Ảnh WebP mã hóa bằng khóa ảnh riêng bọc dưới `DEK` ở chế độ AES-128-CTR với nonce ngẫu nhiên 8 byte. Trên Android, hồ sơ và băm xác thực phiên lưu trong `EncryptedSharedPreferences` (khóa bằng AES-256-SIV, giá trị bằng AES-256-GCM với `MasterKey` đặt trong `AndroidKeyStore`). Toàn bộ bộ đệm khóa giải bọc trên chip dùng `CLEAR_ON_DESELECT`, mảng APDU chứa PIN/PUK bị xóa về `0` trong khối `finally`, APDU Monitor và phản hồi JSON của `/api/apdu` che dữ liệu bí mật thành `**`, và mã nguồn Android không chứa lệnh `android.util.Log` (`ATK-04`).
2. Xác thực mạnh (Authentication): đăng nhập lần đầu đòi hỏi 2 yếu tố độc lập gồm xác thực sở hữu thẻ thật bằng `RSA-1024 Challenge-Response` (thử thách 16 byte một lần từ `POST /api/auth/challenge`, kiểm tra bằng khóa công khai lưu sẵn trong SQLite tại `POST /api/auth/verify-challenge`) và xác thực tri thức bằng PIN 6 chữ số trên `OwnerPIN` (sai 3 lần khóa thẻ). Phiên cục bộ trên Android băm PIN bằng `PBKDF2WithHmacSHA256` kèm salt ngẫu nhiên 16 byte, đối chiếu bằng `MessageDigest.isEqual` và tự hủy sạch dữ liệu sau 3 lần sai (`Auto-Wipe`). Tài khoản mặc định `123456` bị ép đổi ngay khi đăng nhập và chỉ mở khi máy chủ xác minh được chữ ký chứng thực đổi PIN. Mã PUK 8 chữ số được sinh riêng từng thẻ và chỉ ghi một lần qua `INS 0x16`. Phía quản trị băm mật khẩu bằng `PBKDF2WithHmacSHA256` 120.000 vòng (mật khẩu mặc định `admin123` không bị ép đổi, xem `R12`) và khóa 5 phút sau 5 lần sai (`429 TOO_MANY_ATTEMPTS`).
3. Phân quyền và cô lập (Authorization và Isolation): tường lửa Java Card tách biệt hoàn toàn gói `smartstudent` (`SmartCampusApplet`) và gói `bankwallet` (`BankWalletApplet`) với PIN, PUK và cặp khóa RSA-1024 riêng biệt. Mọi giao dịch tiền trên ví đòi hỏi nhập lại PIN cho từng lệnh (`transactionAuthorized[0]`). Ứng dụng Android không còn vai trò Admin; các lệnh đặc quyền (`INS 0x12`, `0x16`, `0x40`, `0x43`) bị chặn hoàn toàn trên `/api/apdu`; thẻ trắng chưa phát hành bị chặn bằng `403 CARD_NOT_ISSUED`; các endpoint đọc/kiểm tra của sinh viên gắn `requireViewer` kiểm tra `studentToken`; cầu nối không phát header CORS; `/api/load-scr` kiểm tra đường dẫn chuẩn hóa chống path traversal; SQL Explorer bị khóa ở chế độ chỉ đọc `PRAGMA query_only = ON`.
4. Chống chối bỏ và chống phát lại (Non-repudiation và Anti-replay): `PinCryptoManager.signReceipt` ký RSA-1024 phủ lên `INS || P1 || payload` để biên lai mượn sách (`31 02`) không thể giả mạo biên lai điểm danh (`31 01`) hay trả sách (`32 01`). Biên lai ví ký trên cấu trúc 13 byte `[INS 1B][Số tiền 4B][Số dư mới 4B][Timestamp 4B]`. Nạp tiền trên thẻ vật lý bắt buộc có thử thách ngẫu nhiên 8 byte một lần (`INS 0x43`) được ký bởi khóa bí mật của đơn vị phát hành. Điểm danh kiểm tra QR `HMAC-SHA256` hoặc OTP RFC 4226 xoay vòng theo khung thời gian cùng cửa sổ lệch giờ 300 giây. QR định danh `SSID2` có thời hạn 120 giây và bộ nhớ nonce một lần `consumedIdentityQrNonces`. Biên lai sách kiểm tra cửa sổ 300 giây và mốc thời gian gần nhất (`STALE_RECEIPT`, `REPLAYED_RECEIPT`).
5. Phòng vệ nền tảng và chống dịch ngược (Platform và Resilience): manifest đặt `allowBackup="false"`, mọi Activity nội bộ và `FileProvider` đặt `android:exported="false"`, `BaseSecureActivity` bật `FLAG_SECURE` mặc định, bản release bật R8 obfuscation kèm rút gọn tài nguyên và lược bỏ `Log.d/v/i`, đồng thời `SecurityEnvironmentChecker.assess` trả về `BLOCK` buộc thoát ứng dụng khi chạy trên máy đã root hoặc có gắn debugger ở bản release.
6. Truy vết và vòng đời thẻ (Accountability): bảng `admin_audit_logs` ghi người thao tác, vai trò và thẻ đích cho mọi thao tác của quầy: phiên quản trị (`ADMIN_LOGIN`, `ADMIN_LOGOUT`, `CHANGE_ADMIN_PASSWORD`), vòng đời thẻ (`ISSUE_CARD`, `UPDATE_CARD`, `REVOKE_CARD`, `REISSUE_CARD`, `LOCK_BY_PUK`, `UNBLOCK_BY_PUK`), tiền (`ADMIN_TOPUP`), phiên điểm danh (`OPEN_ATT_SESSION`, `CLOSE_ATT_SESSION`) và tra cứu định danh (`VERIFY_IDENTITY_QR`); bảng `card_audit_logs` ghi sự kiện của sinh viên `ATTENDANCE_*`, `WALLET_*`, `BORROW_BOOK`, `RETURN_BOOK`, `STUDENT_PIN_CHANGED` kèm `rsa_signature_hex` (`DatabaseManager.java:1248-2340`, `BridgeServer.java:523-3186`).

### 1.3. Giả định, phạm vi và ngoài phạm vi

1. Giả định: chip Java Card vật lý chống đọc trực tiếp EEPROM; máy chủ cầu nối đặt trong phòng quản trị và chỉ quản trị viên có quyền hệ điều hành trên máy đó; điện thoại sinh viên chạy bản release chưa root (bản release tự thoát khi phát hiện root hoặc debugger); đồng hồ máy chủ chuẩn để cửa sổ thời gian 300 giây có nghĩa.
2. Trong phạm vi: ứng dụng Android, `BridgeServer` cùng CSDL SQLite 10 bảng, hai applet `SmartCampusApplet` và `BankWalletApplet`, kênh HTTPS giữa điện thoại và cầu nối, kênh PC/SC giữa cầu nối và đầu đọc.
3. Ngoài phạm vi: tấn công kênh kề và tấn công vật lý vào chip (phân tích công suất, gây lỗi), hạ tầng mạng của trường, quy trình nhân sự cấp tài khoản quản trị. Thẻ ảo chỉ phục vụ phòng lab và được ghi nhận riêng là rủi ro `R09`.

### 1.4. Bảng Yêu cầu An toàn Bảo mật (Security Requirements)

Mỗi yêu cầu nối tới mối đe dọa STRIDE, cơ chế thiết kế, bằng chứng kiểm chứng và mã rủi ro tại Mục 4 khi yêu cầu chưa đạt hoặc mới đạt một phần.

| Mã | Yêu cầu | STRIDE | Cơ chế thiết kế | Bằng chứng kiểm chứng | Rủi ro khi vi phạm |
| :---: | :--- | :---: | :--- | :--- | :---: |
| SR-01 | Hồ sơ và ảnh trên chip luôn ở dạng mã hóa; mỗi lần ghi dùng IV/nonce mới | I | `DEK` AES-128-CBC (hồ sơ), AES-128-CTR (ảnh), bộ đệm `CLEAR_ON_DESELECT` | `BridgeRegressionTest`: "each profile write on the virtual card gets a new IV", "changing or unblocking the virtual card PIN keeps the profile ciphertext" | `R11` |
| SR-02 | Điện thoại không lưu PIN hay hồ sơ dạng rõ; PIN trong RAM bị xóa sau khi dùng | I | `EncryptedSharedPreferences`, `char[]` xóa `\0`, không có `android.util.Log` | `SecurityHardeningTest` (3 ca kho mã hóa và xóa PIN), `ATK-01`, `ATK-04` | `R05`, `R08`, `R10` |
| SR-03 | Kênh điện thoại ↔ cầu nối giữ bí mật và xác thực được máy chủ | I, S | Đã có: HTTPS cổng 8443, ứng dụng ghim chứng chỉ của máy chủ (`BridgeTls`, `BridgeTrust`) | `BridgeTrustTest` (4 ca), `BridgeRegressionTest` (2 ca HTTPS) | `R01` |
| SR-04 | Chủ thẻ xác thực 2 yếu tố: sở hữu thẻ và biết PIN | S | RSA Challenge-Response 16 byte kiểm bằng `K_pub` lưu trong DB; `OwnerPIN` khóa sau 3 lần sai | `BridgeRegressionTest`: "a chip on the reader cannot vouch for itself with the key it reports", "a PIN-locked virtual card does not sign a login challenge" | `R08`, `R11` |
| SR-05 | Mọi API đọc/ghi dữ liệu sinh viên chỉ nhận phiên của đúng sinh viên đó | S, E | `requireViewer` kiểm `studentToken`; hủy phiên khi đăng xuất | `BridgeRegressionTest`: "attendance checkin requires a student session and rejects CARD_READER from students", "a phone sends card commands only with the session of the card's student", "logging out ends the student session on the bridge at once" | `R02` (đã vá), `R06` (ví chưa kiểm) |
| SR-06 | Lệnh ghi đặc quyền chỉ nhà phát hành được gửi | T, E | `isIssuerOnlyApdu` trả `403 ISSUER_ONLY`; thẻ trắng trả `403 CARD_NOT_ISSUED` | `BridgeRegressionTest`: "a student cannot send INS 20 over /api/apdu to overwrite another student's profile", "a student session cannot write to a blank card on the reader" | `R03` |
| SR-07 | Biên lai không giả mạo, không phát lại, không dùng sai mục đích | R, T | RSA ký `INS \|\| P1 \|\| payload`, cửa sổ 300 giây, `STALE_RECEIPT`, `REPLAYED_RECEIPT`, nonce QR một lần | `BridgeRegressionTest`: "a borrow receipt cannot record the book as returned", "an old return receipt cannot clear a later loan of the same book" | `R06`, `R11` |
| SR-08 | Số dư ví chỉ đổi khi có ủy quyền hợp lệ, không âm, không tràn | T, E | Thử thách `INS 0x43` ký bởi khóa phát hành, PIN ví cho từng giao dịch, trần 50.000.000 VNĐ, giao dịch nguyên tử | Demo tình huống 2; `BridgeRegressionTest` (bền vững EEPROM qua khởi động lại) | `R07`, `R09` |
| SR-09 | Thao tác quản trị và sự kiện của sinh viên truy vết được | R | `admin_audit_logs`, `card_audit_logs` kèm `rsa_signature_hex` | Kiểm tra thủ công trên Web Console; chưa có ca tự động cho bảng nhật ký | `R12` |
| SR-10 | Giới hạn số lần dò bí mật | S, D | PIN thẻ và PIN ví 3 lần, PUK 5 lần, mật khẩu Admin 5 lần rồi chờ 5 phút | `BridgeRegressionTest`: "admin login waits 5 minutes after 5 wrong passwords in a row", "a restart keeps the edited profile, the used PIN try and the used PUK try" | `R08`; OTP điểm danh chưa giới hạn (Mục 1.8) |
| SR-11 | Ứng dụng chống chụp màn hình, chạy trên máy root/debug và sao lưu | I, T | `FLAG_SECURE` cả trên `Dialog`, `SecurityEnvironmentChecker`, `allowBackup="false"`, `data_extraction_rules.xml`, R8 | `SecurityHardeningTest`: `releaseBuildStopsOnARootedDeviceOrWithADebugger`, `releaseBuildCannotDisableFlagSecureAndApduRedactsSecretData`; `ATK-05` | `R04`, `R10` |
| SR-12 | Thẻ đã thu hồi hoặc hết hạn không dùng được cho tiền và thư viện | E | Kiểm `REVOKED`/`EXPIRED` tại nạp tiền, ví và `/api/books`; cấp lại thẻ sinh khóa mới | `BridgeRegressionTest`: "the web console reissues a virtual card with new keys and refuses an unknown student" | `R12` |
| SR-13 | Tiền nạp online chỉ vào ví khi cổng thanh toán xác nhận có chữ ký, mỗi khoản đúng một lần, đúng thẻ của chủ lệnh | S, T, R, E | Lệnh nạp do máy chủ tạo với mã `SecureRandom`; thông báo cổng ký `HMAC-SHA256`, lệch giờ ≤ 300 giây, `gateway_txn_id` `UNIQUE`; ghi chip qua `INS 0x43`/`0x40` ký phát hành + PIN ví; mất phản hồi thì đối soát bằng `INS 0x33` | `BridgeRegressionTest`: "online top-up orders need a student session, valid amounts and stay with their owner", "the gateway notice needs a valid HMAC, a fresh time and the order amount, and a repeat changes nothing", "a paid order goes onto the student's own card once, with the PIN and a chip receipt", "a paid order waits until the student's own card is on the reader"; `OnlineTopUpTest` | `R13`, `R01` |

### 1.5. Ma trận Chức năng × Cơ chế An toàn Bảo mật

Mỗi chức năng nghiệp vụ được nối với cơ chế bảo vệ đang chạy trong mã nguồn và rủi ro còn lại liên quan.

| Nhóm | Chức năng | Cơ chế An toàn / Bảo mật | Rủi ro liên quan |
| :--- | :--- | :--- | :---: |
| Quản trị | Đăng nhập Web Console | `PBKDF2WithHmacSHA256` 120.000 vòng, `admin123` không bị ép đổi (đổi thủ công), `429 TOO_MANY_ATTEMPTS` sau 5 lần sai, ghi `ADMIN_LOGIN`/`ADMIN_LOGOUT` | `R12` |
| Quản trị | Phát hành thẻ và PUK | PUK 8 số riêng ghi một lần (`INS 0x16`), PIN mặc định `123456` + `must_change_pin`, cặp RSA sinh trên chip, ghi `ISSUE_CARD` | `R07` |
| Quản trị | Sửa hồ sơ, tải ảnh | `INS 0x20`/`0x22` chỉ nhà phát hành, IV/nonce mới mỗi lần ghi, `JCSystem.beginTransaction()`, ghi `UPDATE_CARD` | `R03` (đã vá) |
| Quản trị | Khóa và mở khóa thẻ | `OwnerPIN` 3 lần, PUK 5 lần rồi khóa vĩnh viễn; quản trị viên xác nhận lại mật khẩu, máy chủ tự gửi PUK riêng của thẻ (không hiển thị), mật khẩu sai không chạm tới chip; ghi `LOCK_BY_PUK`/`UNBLOCK_BY_PUK`/`ADMIN_REAUTH_FAILED` | `R07` |
| Quản trị | Thu hồi và cấp lại thẻ | Thu hồi mềm giữ lịch sử, cấp lại đặt lại PIN và sinh khóa mới, ghi `REVOKE_CARD`/`REISSUE_CARD` | `R12` |
| Quản trị | Đồng bộ SQLite, SQL Explorer | `PRAGMA foreign_keys = ON`, `WAL`, `UNIQUE INDEX` chống trùng, SQL Explorer `PRAGMA query_only = ON` | `R07` |
| Sinh viên | Đăng nhập thẻ + PIN | RSA Challenge-Response với `K_pub` trong DB, `OwnerPIN`, PBKDF2 cục bộ + `Auto-Wipe` 3 lần | `R01`, `R08` |
| Sinh viên | Xem hồ sơ và ảnh WebP | Giải mã trên chip sau PIN, cache `EncryptedSharedPreferences`, `FLAG_SECURE` | `R04` (đã vá), `R10` |
| Sinh viên | Đổi PIN | Ép đổi PIN mặc định, máy chủ xác minh chữ ký chứng thực đổi PIN, `char[]` xóa sau dùng, ghi `STUDENT_PIN_CHANGED` | `R05` |
| Sinh viên | QR định danh `SSID2` | Ký RSA, hạn 120 giây, nonce một lần `consumedIdentityQrNonces`, ghi `VERIFY_IDENTITY_QR` | `R11` |
| Sinh viên | Điểm danh QR / OTP / đầu đọc | QR `HMAC-SHA256`, OTP 6 số theo khung thời gian, `requireViewer`, `CARD_READER` chỉ ở máy Admin, `UNIQUE (session_id, student_id)` | `R02` (đã vá); OTP chưa giới hạn số lần sai |
| Sinh viên | Tiến độ chuyên cần theo môn | `CourseAttendanceProgress` lấy từ `/api/attendance/active-sessions`, chỉ trả cho phiên của đúng sinh viên | `R01` |
| Ví | Nạp tiền tại quầy | Chỉ quản trị viên (`COUNTER_ADMIN_ONLY`), thử thách `INS 0x43` ký bằng khóa phát hành, trần 50.000.000 VNĐ, ghi `ADMIN_TOPUP` | `R07`, `R09`, `R11` |
| Ví | Nạp tiền online (cổng thử nghiệm) | Điện thoại chỉ tạo lệnh và yêu cầu nạp; máy chủ nhận thông báo thanh toán ký `HMAC-SHA256`, chống trùng `gateway_txn_id`, chỉ nạp vào thẻ của chủ lệnh trên đầu đọc sau PIN ví, ký phát hành `INS 0x43`/`0x40`, đối soát `INS 0x33` khi mất phản hồi; ghi `ONLINE_TOPUP_PAID`/`ONLINE_TOPUP_APPLIED` | `R13`, `R01` |
| Ví | Thanh toán | PIN ví cho từng giao dịch, giao dịch nguyên tử, biên lai 13 byte ký RSA, máy chủ xác minh lại bằng khóa ví trong DB | `R06`, `R08` |
| Ví | Đổi PIN ví | `INS 0x11` trên `BankWalletApplet`, PUK ví 5 lần, `autoWalletPinSyncBlocked` tránh khóa oan | `R05` |
| Ví | Sao kê có chữ ký | `card_audit_logs` kèm `rsa_signature_hex`, nhật ký giao dịch trên chip `INS 0x33` | `R12` |
| Thư viện | Mượn, trả sách và phiếu mượn | Biên lai `31 02`/`32 01` ký `INS \|\| P1 \|\| payload`, `requireViewer`, `STALE_RECEIPT`, `REPLAYED_RECEIPT`, ghi `BORROW_BOOK`/`RETURN_BOOK` | `R06` |
| Thư viện | Nhật ký hoạt động trên chip | Bộ đệm vòng 10 mục (`INS 0x33`), ghi trong giao dịch nguyên tử | Không có |

### 1.6. Vòng đời khóa

| Khóa | Sinh | Lưu trữ | Sử dụng | Thay thế / Hủy |
| :--- | :--- | :--- | :--- | :--- |
| `DEK` AES-128 | Ngẫu nhiên trên chip khi phát hành | EEPROM, bọc dưới khóa dẫn xuất từ PIN và từ PUK | Giải bọc vào bộ đệm `CLEAR_ON_DESELECT` sau khi xác thực | Đổi PIN hoặc mở bằng PUK chỉ bọc lại `DEK`, bản mã hồ sơ giữ nguyên |
| Khóa ảnh | Ngẫu nhiên trên chip | EEPROM, bọc dưới `DEK` | AES-128-CTR, nonce 8 byte mới mỗi lần tải ảnh | Theo vòng đời `DEK` |
| Cặp RSA-1024 của thẻ | `genKeyPair()` trên chip (`PinCryptoManager.java:463`) | Khóa riêng không rời chip; `public_key_modulus_hex` trong `cards` | Ký thử thách đăng nhập, biên lai, QR `SSID2` | Cấp lại thẻ sinh cặp khóa mới |
| Cặp RSA-1024 của ví | `genKeyPair()` trên chip (`WalletPinCrypto.java:328`) | Khóa riêng không rời chip; `wallet_public_key_modulus_hex` | Ký biên lai ví 13 byte | Cấp lại thẻ sinh cặp khóa mới |
| Khóa phát hành RSA-1024 | `KeyPairGenerator` lần đầu chạy máy chủ | `issuer-rsa.properties` dạng rõ (`R07`), không đưa lên git (`.gitignore`) | Ký thử thách nạp tiền `INS 0x43` (nạp tại quầy và nạp online) | Chưa có quy trình xoay vòng; đề xuất KeyStore/HSM và xoay theo năm học |
| Khóa HMAC cổng thanh toán | `SecureRandom` 32 byte lần đầu dùng | `payment-gateway.properties` dạng rõ (`R13`), không đưa lên git (`.gitignore`) | Ký và kiểm thông báo thanh toán `HMAC-SHA256` | Chưa có quy trình xoay vòng; khi nối cổng thật dùng khóa do cổng cấp, lưu trong KeyStore/HSM |
| `session_secret` điểm danh | Ngẫu nhiên khi mở phiên | `attendance_sessions` dạng rõ (`R07`) | HMAC cho QR và OTP 6 số | Hết hiệu lực khi đóng phiên |
| `MasterKey` Android | `AndroidKeyStore` | Phần cứng/TEE của máy | AES-256-GCM/SIV cho `EncryptedSharedPreferences` | Hỏng thì xóa kho và mở lại đúng một lần |
| Salt PBKDF2 16 byte và `studentToken` | Ngẫu nhiên khi đăng nhập | Kho mã hóa trên máy / bộ nhớ máy chủ | Đối chiếu PIN cục bộ / xác thực API | Xóa khi `Auto-Wipe` hoặc đăng xuất |

### 1.7. Bảo vệ dữ liệu cá nhân (Nghị định 13/2023/NĐ-CP)

1. Phân loại: họ tên, mã sinh viên và ảnh chân dung là dữ liệu cá nhân cơ bản; lịch sử điểm danh, mượn sách và giao dịch ví phản ánh hành vi và tài chính nên cần bảo vệ ở mức cao hơn.
2. Đã có: mã hóa hồ sơ trên chip và trên điện thoại, `FLAG_SECURE`, QR định danh hạn 120 giây, nhật ký có người thao tác.
3. Chưa có trong mã nguồn (đề xuất): chính sách thời hạn lưu `card_audit_logs` và `book_loans` (ví dụ ẩn danh sau khi sinh viên ra trường), thông báo và lấy đồng ý khi phát hành thẻ, quy trình cho sinh viên xem và yêu cầu xóa dữ liệu, mã hóa các cột nhạy cảm trong SQLite (`R07`).

### 1.8. Phân tích chống dò và từ chối dịch vụ

| Điểm vào | Không gian khóa | Giới hạn hiện có trong mã | Đánh giá |
| :--- | :--- | :--- | :--- |
| PIN thẻ, PIN ví (6 số) | 10^6 | `OwnerPIN` khóa sau 3 lần sai trên chip | Đủ |
| PUK thẻ, PUK ví (8 số) | 10^8 | Khóa vĩnh viễn sau 5 lần sai | Đủ |
| Mật khẩu Admin | Tùy độ dài | 5 lần sai thì chờ 5 phút (`BridgeServer.java:1812`) | Đủ |
| PIN cache trên Android | 10^6 | `Auto-Wipe` 3 lần trong ứng dụng; dò ngoại tuyến nếu lấy được tệp (`R08`) | Một phần |
| OTP điểm danh 6 số | 10^6, chấp nhận mã khung hiện tại và khung trước | Cần `studentToken`; không giới hạn số lần nhập sai (`BridgeServer.java:6582-6595`) | Thiếu: đề xuất khóa sau 5 lần sai mỗi sinh viên mỗi phiên |
| `/api/auth/challenge` và các API khác | Không áp dụng | Chỉ đăng nhập Admin có giới hạn tần suất; cầu nối lắng nghe HTTPS `0.0.0.0:8443`, HTTP 8080 chỉ trên `127.0.0.1` | Thiếu: đề xuất giới hạn theo IP ở reverse proxy |
 Thẻ đi qua các trạng thái `ACTIVE`, `PIN_LOCKED`, `REVOKED` (thu hồi mềm, giữ lịch sử, không kích hoạt lại), `EXPIRED` (theo `expires_at`); cấp lại thẻ (`reissueCard`) đặt lại PIN mặc định và bật `must_change_pin`. Thẻ `REVOKED`/`EXPIRED` bị từ chối khi nạp tiền, giao dịch ví và mượn sách. PIN ví đổi riêng qua `INS 0x11` trên `BankWalletApplet`; PUK thẻ và PUK ví đều khóa sau 5 lần sai.

---

## 2. Đề cương cấu trúc báo cáo Phân tích và Thiết kế (6 Chương)

### Chương 1: Tổng quan hệ thống, Tài sản cần bảo vệ và Mô hình Kẻ tấn công

1. Mô tả kiến trúc 3 tầng theo mã nguồn hiện tại: Android Client (chỉ có 4 Activity và 4 Fragment cho sinh viên), PC Bridge & Admin Web Console (`BridgeServer.java` cổng 8080 kèm SQLite `smartcard.db` 10 bảng) và thẻ Java Card kép (`SmartCampusApplet`, `BankWalletApplet`). Nêu rõ việc đã tách toàn bộ chức năng Admin ra khỏi điện thoại để giảm bề mặt tấn công trên thiết bị di động.
2. Phân loại tài sản nhạy cảm (Assets): định danh 12 tài sản trọng yếu gồm PIN thẻ, PIN ví, PUK riêng từng thẻ, khóa `DEK` AES-128, khóa ảnh WebP, 2 cặp khóa RSA-1024 trên chip, khóa phát hành `issuer-rsa.properties`, `studentToken` (TTL 2 giờ), token admin (TTL 8 giờ trượt), `session_secret` của buổi học, hồ sơ/ảnh sinh viên và biên lai giao dịch.
3. Xác định 4 Biên giới tin cậy (Trust Boundaries) và 4 nhóm Kẻ tấn công: người nhặt được điện thoại đang mở màn hình, kẻ nghe lén hoặc dựng máy chủ giả mạo trên cùng mạng Wi-Fi, kẻ dùng thiết bị root/Frida/hprof dump, và sinh viên gian lận điểm danh hộ hoặc phát lại gói tin.

### Chương 2: Mô hình hóa Mối đe dọa (STRIDE) và Ánh xạ OWASP MASVS v2

1. Lập bảng phân tích STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) cho các luồng đi qua 4 biên giới tin cậy.
2. Lập bảng đối chiếu 6 miền của chuẩn OWASP MASVS v2 (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-AUTH`, `MASVS-NETWORK`, `MASVS-PLATFORM`, `MASVS-RESILIENCE`) với cơ chế phòng vệ thực tế trong `app/src/main/java/com/example/smartstudentid/security/` và các cấu hình trong `AndroidManifest.xml`, `build.gradle.kts`, `proguard-rules.pro`.

### Chương 3: Thiết kế Kiến trúc An toàn và Bảo mật 3 Tầng

1. Thiết kế tầng ứng dụng Android: kiến trúc tách biệt dữ liệu (chỉ lưu phiên một sinh viên hiện tại), thiết kế lớp nền `BaseSecureActivity` (`FLAG_SECURE` và `SecurityEnvironmentChecker`), thiết kế lớp lưu trữ `EncryptedCacheManager` + `InMemorySharedPreferences` và lớp mật mã `CryptoManager`.
2. Thiết kế tầng cầu nối và máy chủ: mô hình quản lý phiên (`studentSessions`, `activeAdminSessions`), bộ lọc cổng APDU (`/api/apdu` với danh sách `isIssuerOnlyApdu` và `isPreLoginApdu`), bộ che log bí mật (`carriesSecret`, `traceCommandHex`) và cơ chế ràng buộc giao dịch SQLite.
3. Thiết kế tầng chip Java Card: mô hình cô lập tường lửa hai applet (`SmartCampusApplet` và `BankWalletApplet`), cơ chế Envelope Encryption (`PinCryptoManager`) và bộ nhớ tạm `CLEAR_ON_DESELECT`.

### Chương 4: Thiết kế chi tiết Các cơ chế Bảo vệ và 6 Luồng Nghiệp vụ Trọng yếu

1. Thiết kế lưu trữ, phân cấp khóa và dọn dẹp bộ nhớ RAM (giải thích cả cách xóa `char[]` và nguyên nhân rò rỉ `String` từ `EditText`/`StringBuilder`).
2. Thiết kế vòng đời phiên xác thực và Auto-Wipe (`LoginPinActivity`, `PinSessionManager`, ép đổi PIN mặc định, hủy token khi đăng xuất).
3. Đặc tả 6 luồng nghiệp vụ đầu cuối kèm điểm kiểm soát An toàn và Bảo mật ở từng bước:
   - Luồng 1: Đăng nhập 2 yếu tố RSA Challenge-Response, mở khóa phiên cũ và ép đổi PIN mặc định.
   - Luồng 2: Ghi/đọc hồ sơ AES-CBC với IV ngẫu nhiên, tải ảnh AES-CTR và đổi PIN bọc lại `DEK`.
   - Luồng 3: Tạo và xác minh QR định danh động 30 giây (`SSID2`).
   - Luồng 4: Điểm danh lớp học 5 lớp bảo vệ (`QR_SCAN`, `OTP_CODE`, và chỉ rõ điểm yếu của `CARD_READER`).
   - Luồng 5: Giao dịch Ví điện tử (Thanh toán `INS 0x41` trên Android, Nạp tiền ký phát hành `INS 0x43`/`0x40` tại quầy quản trị và Nạp online qua cổng thanh toán thử nghiệm có thông báo ký `HMAC-SHA256`).
   - Luồng 6: Đồng bộ thư viện chỉ xem trên Android, Kiosk thư viện và cơ chế chống phát lại biên lai sách.

### Chương 5: Đánh giá Lỗ hổng tồn đọng, Ma trận Rủi ro và Kiến trúc Khắc phục

1. Phân tích trung thực toàn bộ lỗ hổng đã phát hiện trong mã nguồn hiện tại và từ kiểm thử thực địa `latest-report.html` (`ATK-02`, `ATK-03`).
2. Lập Ma trận rủi ro phân loại theo mức Cao, Trung bình, Thấp (mã CWE, mã MASVS, vị trí dòng mã, kịch bản khai thác và phương án thiết kế khắc phục mục tiêu).

### Chương 6: Kiểm chứng An toàn Bảo mật và Ma trận Truy vết

1. Tổng hợp kết quả kiểm thử đơn vị bảo mật Android (`SecurityHardeningTest`, `CardPinTest`, `ApduClientTransportTest`, `BridgeFinderTest`).
2. Tổng hợp kết quả kiểm thử hồi quy máy chủ và thẻ (`BridgeRegressionTest`).
3. Tổng hợp kết quả kiểm thử xâm nhập OWASP MASTG trên thiết bị thật (`security-pentest/reports/latest-report.html`: 3/5 đã chặn, 2/5 cần khắc phục) và lập Ma trận truy vết yêu cầu sang bằng chứng.

---

## 3. Danh mục 10 Biểu đồ bắt buộc phải vẽ và Giá trị Chứng minh

Bảng dưới đây liệt kê đủ 10 biểu đồ cần có trong báo cáo (có thể vẽ lại bằng Draw.io hoặc dựng trực tiếp từ Mermaid), kèm vị trí đặt, thành phần bắt buộc và luận điểm chứng minh tính An toàn và Bảo mật.

| STT | Tên biểu đồ | Loại biểu đồ | Đặt tại | Thành phần bắt buộc trên hình | Chứng minh tính An toàn như thế nào | Chứng minh tính Bảo mật như thế nào |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Kiến trúc triển khai 3 tầng và 4 Biên giới tin cậy | Deployment & Trust Boundary Diagram | Chương 1 | Android (4 Tab), PC Bridge + SQLite (10 bảng), 2 Java Card Applet, 4 đường nét đứt Biên giới tin cậy | Thể hiện tách biệt dữ liệu: máy chủ giữ CSDL tập trung, điện thoại chỉ giữ cache tạm phiên, tránh xung đột dữ liệu nhiều sinh viên | Chỉ rõ nơi phải xác thực qua biên giới: chặn hàm Admin trên điện thoại, cô lập ví bằng tường lửa Java Card, kênh LAN chạy HTTPS ghim chứng chỉ |
| 2 | Sơ đồ luồng dữ liệu cấp 1 gắn nhãn STRIDE | DFD Level 1 + STRIDE Overlay | Chương 2 | Các thực thể ngoài (Sinh viên, Admin, Đầu đọc), các tiến trình (`Login`, `ApduGateway`, `Checkin`, `Wallet`), các kho dữ liệu (`EncryptedPrefs`, `smartcard.db`, `EEPROM`) và nhãn `[S][T][R][I][D][E]` trên từng luồng | Xác định rõ đường đi của lỗi mất kết nối, xung đột ghi đồng thời vào CSDL hoặc gián đoạn thẻ giữa chừng | Khoanh vùng chính xác điểm phát sinh mối đe dọa trên từng đường truyền (lộ PIN, giả mạo Bridge, phát lại biên lai, leo thang `INS 0x20`) |
| 3 | Sơ đồ phân cấp khóa và Envelope Encryption | Key Hierarchy Diagram | Chương 3 & 4 | `AndroidKeyStore MasterKey`, khóa `AES-256-SIV/GCM`, `PBKDF2` PIN local, `PIN/PUK` trên thẻ, `SHA-1(salt \|\| secret)`, `DEK`, `AvatarKey`, 2 cặp khóa `RSA-1024` và `Issuer RSA` | Chứng minh đổi PIN chỉ bọc lại `DEK` trong giao dịch nguyên tử, dữ liệu hồ sơ không bị giải mã rồi mã lại hàng loạt gây rủi ro hỏng dữ liệu | Chứng minh `DEK` không nằm ở dạng rõ cạnh bản mã trên thẻ vật lý, mất `EncryptedPrefs` không rò ra file thường, hai thẻ cùng PIN có khóa bọc khác nhau nhờ `salt` 16B |
| 4 | Máy trạng thái Vòng đời phiên xác thực và Tự hủy | State Diagram (`stateDiagram-v2`) | Chương 4 | `NoSession`, `ChallengePassed`, `ForceChangePin`, `ActiveSession`, `LockedByCard`, `AutoWiped`, nhánh `InMemoryFallback` | Minh họa mọi nhánh lỗi mạng/lỗi Keystore đều chuyển về trạng thái đóng an toàn hoặc bộ nhớ tạm, không treo màn hình hay giữ phiên hỏng | Chứng minh ép đổi PIN `123456`, giới hạn 3 lần sai cục bộ kích hoạt `Auto-Wipe` và 3 lần sai trên chip khóa `6983`, hủy token phía máy chủ khi đăng xuất |
| 5 | Luồng Đăng nhập 2 yếu tố RSA, Ép đổi PIN mặc định và Đăng xuất | Sequence Diagram | Chương 4 | `LoginPinActivity`, `RsaCardVerifier`, `PinSessionManager`, `BridgeServer`, `SmartCampusApplet` | Cho thấy khi thẻ/máy chủ không phản hồi, phiên cũ hợp lệ không bị xóa oan; đổi PIN lỗi không ghi nhận trạng thái mới | Chứng minh chống thẻ giả (ký thử thách 16B dùng một lần, chỉ kiểm bằng `K_pub` trong DB), chống dùng PIN mặc định, hủy ngay `studentToken` khi thoát |
| 6 | Luồng Lưu hồ sơ IV ngẫu nhiên, Ảnh AES-CTR và Đổi PIN | Sequence Diagram | Chương 4 | `BridgeServer`/Web Console, `SmartCampusApplet`, `PinCryptoManager`, `StudentProfileStore` | Minh họa `JCSystem.beginTransaction` cho cả ghi hồ sơ, ghi mảnh ảnh kèm nonce, và bọc lại `DEK` khi đổi PIN | Chứng minh tính ngẫu nhiên ngữ nghĩa (hai lần ghi cùng dữ liệu cho 2 bản mã khác nhau nhờ IV 16B và nonce 8B mới), xóa sạch `transientBuffer` và khóa RAM |
| 7 | Luồng Điểm danh 5 lớp bảo vệ | Sequence Diagram | Chương 4 | `DynamicQrFragment`, `QrScannerActivity`, `BridgeServer`, `SmartCampusApplet`, `DatabaseManager` | Kiểm tra trước điều kiện ca học mở và `UNIQUE INDEX` chống ghi trùng bản ghi điểm danh | Chứng minh chống điểm danh hộ (QR `HMAC-SHA256`/OTP theo khung giờ + cửa sổ ±300s + chữ ký RSA `INS \|\| P1 \|\| payload`), đồng thời khoanh đỏ lỗ hổng `CARD_READER` để đề xuất vá |
| 8 | Luồng Ví điện tử cô lập (Thanh toán và Nạp tiền ký phát hành) | Sequence Diagram | Chương 4 | `SecurityOptLabFragment`, `WebConsole/Admin`, `BridgeServer`, `BankWalletApplet` | Kiểm tra đủ số dư, chống tràn số 32-bit, trần 50 triệu, giao dịch nguyên tử, gắn cờ "Chưa đồng bộ máy chủ" khi ngoại tuyến | Chứng minh PIN ví tách riêng từng giao dịch (`transactionAuthorized[0]`), chặn lệnh nạp APDU từ Android, thẻ vật lý đòi chữ ký phát hành phủ thử thách 8B `INS 0x43`, biên lai 13B; nạp online chỉ ghi chip sau thông báo thanh toán ký HMAC và đúng một lần |
| 9 | Luồng QR định danh động 30 giây `SSID2` và chống phát lại | Sequence Diagram | Chương 4 | `CardProfileFragment`, `SmartCampusApplet`, `Admin Scanner`, `BridgeServer` | Kiểm tra đối chiếu đúng chủ thẻ trên đầu đọc trước khi cấp mã QR, tự làm mới mỗi 30 giây | Chứng minh chống chụp màn hình tái sử dụng QR cũ nhờ ký RSA kèm `Timestamp` (hạn 120s) và `Nonce` 4 byte kiểm tra trong `consumedIdentityQrNonces` |
| 10 | Kiến trúc Phòng thủ nhiều lớp và Đối chiếu khắc phục Trước/Sau | Layered Defense Flowchart | Chương 5 & 6 | 4 lớp phòng thủ (Mạng, Ứng dụng Android, Máy chủ API, Chip Java Card) kèm trạng thái Đã chặn và Điểm cần vá (`ATK-02`, `ATK-03`, API Auth) | Tổng hợp khả năng chịu lỗi đa tầng khi một lớp gặp sự cố (ví dụ mất mạng, hỏng Keystore, lỗi ghi EEPROM) | Chứng minh hệ thống đạt chiều sâu phòng thủ (Defense-in-Depth) theo OWASP MASVS và lộ trình nâng điểm pentest từ 3/5 lên 5/5 |

### Mã nguồn Mermaid mẫu cho 5 biểu đồ cốt lõi

Nhóm có thể dán trực tiếp 5 đoạn mã dưới đây vào Mermaid Live Editor (`https://mermaid.live`) để xuất ảnh SVG/PNG độ phân giải cao chèn vào báo cáo Word, rồi dựa theo cấu trúc tương tự để vẽ 5 biểu đồ còn lại.

#### Mẫu Biểu đồ 1: Kiến trúc triển khai 3 tầng và 4 Biên giới tin cậy

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart TB
    subgraph TB1 ["Biên giới 1: Thiết bị Android (Không tin cậy - Root/RAM/Screen)"]
        UI["4 Activity + 4 Fragment Sinh viên\nBaseSecureActivity (FLAG_SECURE + EnvCheck)"]
        SEC["PinSessionManager + CryptoManager\nPBKDF2 (10k) + char[] + Auto-Wipe 3 lần"]
        CACHE["EncryptedCacheManager\nAES-256-SIV/GCM + AndroidKeyStore\nFallback InMemorySharedPreferences"]
        NET["ApduClient + BridgeFinder\nHTTPS Client, ghim chứng chỉ + Bearer studentToken"]
        UI --> SEC --> CACHE
        UI --> NET
    end

    subgraph TB2 ["Biên giới 2: Kênh truyền USB / Wi-Fi LAN (HTTPS - ghim chứng chỉ máy chủ)"]
        CHAN["TCP 8443 (TLS): /api/auth/*, /api/apdu,\n/api/attendance/*, /api/books, /api/wallet"]
    end

    subgraph TB3 ["Biên giới 3: PC Bridge & Admin Web Console (Vùng tin cậy Máy chủ)"]
        GW["BridgeServer (HTTPS 0.0.0.0:8443, HTTP 127.0.0.1:8080)\nAdmin Console + API Gateway\nChặn INS 0x12, 0x16, 0x40, 0x43 từ Phone"]
        AUTHZ["Auth & Anti-Replay Engine\nAdmin PBKDF2 120k + Lockout 5 phút\nRSA Verify, Nonce & Timestamp Window"]
        DB[("SQLite smartcard.db (10 bảng)\nPRAGMA foreign_keys=ON, WAL\nissuer-rsa.properties")]
        GW --> AUTHZ --> DB
    end

    subgraph TB4 ["Biên giới 4: Chip Java Card (Java Card Applet Firewall)"]
        CAMPUS["SmartCampusApplet (AID ...06 01)\nOwnerPIN (3 lần) + PUK riêng (0x16)\nDEK AES-128 + IV 16B + CBC (hồ sơ), CTR (ảnh) + RSA-1024"]
        WALLET["BankWalletApplet (AID ...07 01)\nOwnerPIN riêng + PUK riêng + RSA-1024 riêng\nTop-up Challenge (0x43) + Debit (0x41)"]
    end

    NET <-->|"JSON + Hex APDU"| CHAN
    CHAN <--> GW
    GW <-->|"PC/SC (javax.smartcardio)\nhoặc VirtualSmartCardEmulator"| CAMPUS
    GW <-->|"PC/SC / Thẻ ảo"| WALLET
```

#### Mẫu Biểu đồ 3: Phân cấp khóa và Envelope Encryption

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart LR
    subgraph AND ["Tầng Android (MASVS-STORAGE & CRYPTO)"]
        TEE["AndroidKeyStore\nMasterKey AES256_GCM"] -->|"Bọc khóa tệp XML"| ESP["EncryptedSharedPreferences\nKey: AES-256-SIV\nValue: AES-256-GCM"]
        UPIN["PIN nhập từ người dùng"] -->|"PBKDF2WithHmacSHA256\n10.000 vòng + Salt 16B"| PV["SHA-256 Verifier Hash"]
        PV -->|"Lưu cục bộ để mở khóa lại"| ESP
    end

    subgraph CARD ["Tầng Chip SmartCampusApplet (Envelope Encryption)"]
        SALT["pinSalt 16B ngẫu nhiên\n(sinh khi cài Applet)"]
        PINC["PIN thẻ (OwnerPIN, 3 lần)"] -->|"SHA-1(pinSalt || PIN)"| KEK1["KEK_PIN (16B đầu)"]
        PUKC["PUK riêng (INS 0x16, 5 lần)"] -->|"SHA-1(pinSalt || 'PUK' || PUK)"| KEK2["KEK_PUK (16B đầu)"]
        DEK["DEK ngẫu nhiên 16B\n(Nạp vào RAM CLEAR_ON_DESELECT)"]
        KEK1 -->|"Bọc / Giải bọc AES-128"| WDEK1["wrappedDekByPin (EEPROM)"]
        KEK2 -->|"Bọc / Giải bọc AES-128"| WDEK2["wrappedDekByPuk (EEPROM)"]
        DEK -->|"AES-128-CBC + IV 16B mới"| PROF["encryptedStudentInfo (EEPROM)"]
        DEK -->|"Bọc khóa ảnh"| AVK["wrappedAvatarKey (EEPROM)"]
        AVK -->|"AES-128-CTR + Nonce 8B"| AVT["avatarBuffer (EEPROM)"]
    end

    subgraph WALT ["Tầng Ví & Nhà phát hành"]
        IPK["Issuer Private Key\n(issuer-rsa.properties)"] -->|"Ký SHA1withRSA\n(challenge || amount || ts)"| WSIGN["Xác minh trên chip\nbằng Issuer Public Key (0x16)"]
        WRSA["Wallet RSA-1024 Private Key"] -->|"Ký biên lai 13 byte"| WLOG["Xác thực trên BridgeServer"]
    end
```

#### Mẫu Biểu đồ 4: Máy trạng thái Vòng đời phiên xác thực và Tự hủy

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
stateDiagram-v2
    [*] --> NoSession: Mở ứng dụng (chưa có phiên)
    NoSession --> ChallengePassed: Quét thẻ + RSA Challenge (0x14) hợp lệ
    ChallengePassed --> NoSession: Sai PIN trên chip 3 lần (6983 khóa thẻ)
    ChallengePassed --> ForceChangePin: PIN đúng + mustChangePin == true
    ChallengePassed --> ActiveSession: PIN đúng + mustChangePin == false
    ForceChangePin --> ActiveSession: INS 0x11 đổi PIN + /api/cards/pin-changed thành công

    ActiveSession --> LockedLocal: Mở lại ứng dụng
    LockedLocal --> ActiveSession: Đúng PIN PBKDF2 + RSA thẻ khớp + còn hiệu lực
    LockedLocal --> AutoWiped: Sai PIN cục bộ 3 lần liên tiếp
    LockedLocal --> AutoWiped: Thẻ báo REVOKED / EXPIRED / 6983
    ActiveSession --> AutoWiped: Bấm Đăng xuất (/api/auth/student-logout)
    ActiveSession --> AutoWiped: Chạm thẻ mới (tapEventId thay đổi)
    AutoWiped --> NoSession: Xóa transientVerifiedPin, EncryptedPrefs và studentToken

    state KeystoreFallback {
        [*] --> OpenEncryptedPrefs
        OpenEncryptedPrefs --> WipeAndRetry: Lỗi Keystore lần 1
        WipeAndRetry --> InMemoryMode: Lỗi lần 2 (không ghi file thường)
    }
```

#### Mẫu Biểu đồ 5: Tuần tự Đăng nhập 2 yếu tố, Ép đổi PIN mặc định và Đăng xuất

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Sinh viên
    participant APP as LoginPinActivity & RsaCardVerifier
    participant SEC as PinSessionManager & EncryptedCache
    participant BRG as BridgeServer
    participant CARD as SmartCampusApplet

    SV->>APP: Chạm thẻ / nhập 6 số PIN
    APP->>BRG: POST /api/auth/challenge {studentId}
    BRG-->>APP: challengeId, challengeHex (16B, TTL 60s)
    APP->>BRG: POST /api/apdu (SELECT + INS 0x14 ký 16B)
    BRG->>CARD: 00 A4 04 00 ... & 80 14 00 00 10 [16B]
    CARD-->>BRG: Chữ ký RSA 128B (hoặc 6983 nếu khóa)
    BRG-->>APP: signatureHex
    APP->>BRG: POST /api/auth/verify-challenge (đối chiếu K_pub trong DB)
    BRG-->>APP: verified=true, studentToken (TTL 2h)

    APP->>BRG: POST /api/apdu (INS 0x10 PIN) [Bearer studentToken]
    BRG->>CARD: 80 10 00 00 06 [PIN] (che thành ** trên log)
    CARD-->>BRG: 90 00 (giải bọc DEK vào RAM)
    APP->>BRG: GET /api/cards/pin-status?studentId=...
    alt mustChangePin == true
        BRG-->>APP: mustChangePin=true
        APP->>SV: Hiện hộp thoại bắt buộc đổi PIN (chặn 123456)
        SV->>APP: Nhập PIN mới
        APP->>BRG: INS 0x11 đổi PIN + INS 0x14 ký "PIN_CHANGED|sid|ts"
        APP->>BRG: POST /api/cards/pin-changed
    end
    APP->>SEC: Lưu PBKDF2 hash + hồ sơ AES-256-GCM
    SV->>APP: Bấm Đăng xuất
    APP->>SEC: Xóa char[] PIN + xóa EncryptedPrefs
    APP->>BRG: POST /api/auth/student-logout [Bearer studentToken]
```

#### Mẫu Biểu đồ 8: Tuần tự Ví điện tử cô lập (Thanh toán và Nạp tiền ký phát hành)

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Sinh viên
    participant TAB4 as SecurityOptLabFragment (Android)
    participant ADM as Web Console (Admin PC)
    participant GW as Cổng thanh toán (sandbox)
    participant BRG as BridgeServer & SQLite
    participant WAL as BankWalletApplet (AID ...07 01)

    Note over TAB4,WAL: Nhánh 1: Thanh toán trên Android (INS 0x41)
    SV->>TAB4: Nhập số tiền + xác nhận + nhập PIN ví riêng
    TAB4->>BRG: POST /api/apdu (SELECT Wallet + INS 0x10 PIN ví)
    BRG->>WAL: 80 10 00 00 06 [PIN] (mở transactionAuthorized[0])
    WAL-->>BRG: 90 00
    TAB4->>BRG: POST /api/apdu (INS 0x41 [Amount 4B][Ts 4B])
    BRG->>WAL: Kiểm tra đủ số dư -> Trừ tiền nguyên tử -> Ký 13B biên lai
    WAL-->>BRG: Chữ ký RSA 128B (90 00)
    TAB4->>BRG: POST /api/wallet (lưu sao kê vào wallet_transactions)

    Note over ADM,WAL: Nhánh 2: Nạp tiền tại quầy Admin trên thẻ vật lý (INS 0x43 + 0x40)
    ADM->>BRG: POST /api/cards/topup [Bearer adminToken]
    BRG->>WAL: SELECT Wallet + INS 0x10 PIN ví
    BRG->>WAL: INS 0x43 GET_CREDIT_CHALLENGE
    WAL-->>BRG: challenge 8B ngẫu nhiên (dùng 1 lần)
    BRG->>BRG: Ký RSA bằng issuer-rsa.properties trên (challenge||amount||ts)
    BRG->>WAL: INS 0x40 [Amount 4B][Ts 4B][IssuerSig 128B]
    WAL->>WAL: Xác minh chữ ký phát hành -> Cộng tiền (<=50M) -> Ký biên lai 13B
    WAL-->>BRG: Chữ ký ví 128B (90 00)
    BRG->>BRG: Xác minh chữ ký ví & cập nhật SQLite

    Note over TAB4,WAL: Nhánh 3: Nạp online qua cổng thanh toán thử nghiệm
    TAB4->>BRG: POST /api/wallet/topup-orders (amount) [Bearer studentToken]
    BRG-->>TAB4: orderId 12 ký tự SecureRandom, hạn 900 giây
    SV->>GW: Thanh toán tại /sandbox-bank/pay?order=ID
    GW->>BRG: POST /api/payment-gateway/webhook [X-Gateway-Signature = HMAC-SHA256(ts.body)]
    BRG->>BRG: So chữ ký (MessageDigest.isEqual), lệch giờ <= 300s, đúng số tiền, gateway_txn_id UNIQUE -> PAID
    TAB4->>BRG: POST /api/wallet/topup-orders/claim (walletPin)
    BRG->>WAL: Thẻ của chủ lệnh: INS 0x10 PIN ví + INS 0x43 + INS 0x40 [Amount][Ts][IssuerSig]
    WAL-->>BRG: Biên lai 13B ký RSA ví (90 00)
    BRG->>BRG: Biên lai hợp lệ -> APPLIED, mất phản hồi -> UNKNOWN rồi đối soát bằng INS 0x33
```

---

## 4. Bảng Ma trận Rủi ro và Lỗ hổng thực tế cần trình bày trong Chương 5

Các lỗ hổng dưới đây đều đã được kiểm chứng trực tiếp trong mã nguồn hoặc qua bộ công cụ pentest tại `security-pentest/reports/latest-report.html`. Báo cáo cần trình bày thẳng thắn hiện trạng và đề xuất thiết kế khắc phục tương ứng.

### 4.1. Phương pháp chấm mức rủi ro

Mức rủi ro = Khả năng xảy ra (K) × Tác động (T), mỗi trục 3 bậc, theo cách chấm định tính của OWASP Risk Rating Methodology.

| Bậc | Khả năng xảy ra (K) | Tác động (T) |
| :---: | :--- | :--- |
| 1 | Cần truy cập vật lý, quyền quản trị máy chủ, máy đã root hoặc tài nguyên tính toán lớn | Ảnh hưởng một sinh viên, không mất tiền, hoặc chỉ mất dấu vết |
| 2 | Cần ở cùng mạng LAN/Wi-Fi hoặc có tài khoản sinh viên hợp lệ | Lộ PIN hoặc sửa dữ liệu của một sinh viên |
| 3 | Bất kỳ ai trong mạng, không cần tài khoản | Mất tiền, giả mạo hàng loạt hoặc lộ khóa dùng chung |

Điểm 6 đến 9 là Cao, 3 đến 4 là Trung bình, 1 đến 2 là Thấp. Các rủi ro đã vá được chấm theo trạng thái trước khi vá.

| Mã | K | T | Điểm | Lý do |
| :---: | :---: | :---: | :---: | :--- |
| R01 | 2 | 3 | 6 (Cao) | Chỉ cần cùng Wi-Fi; lộ PIN thẻ và PIN ví của mọi người dùng kết nối vào cầu nối giả |
| R02 | 3 | 2 | 6 (Cao) | Trước vá không cần token; điểm danh hộ hàng loạt |
| R03 | 2 | 3 | 6 (Cao) | Chỉ cần tài khoản sinh viên; ghi đè hồ sơ của sinh viên bất kỳ |
| R04 | 2 | 3 | 6 (Cao) | Cần ứng dụng chụp màn hình hoặc ADB; PIN lộ ra cũng mở được ví |
| R05 | 1 | 3 | 3 (Trung bình) | Cần dump bộ nhớ tiến trình (root/debug); PIN lộ ra mở được ví |
| R06 | 2 | 2 | 4 (Trung bình) | Cần tài khoản sinh viên; trả sách hộ hoặc gọi API ví không token, nhưng chữ ký RSA vẫn được kiểm |
| R07 | 1 | 3 | 3 (Trung bình) | Cần đọc tệp trên máy chủ; lộ toàn bộ PUK và khóa phát hành |
| R08 | 2 | 2 | 4 (Trung bình) | Ngắt mạng để bỏ qua ép đổi PIN; dò PIN ngoại tuyến trên cache của một máy |
| R09 | 1 | 3 | 3 (Trung bình) | Cần đọc tệp thẻ ảo trên máy chủ; lấy khóa riêng và nạp tiền không chữ ký |
| R10 | 1 | 2 | 2 (Thấp) | Cần root hoặc quyền ứng dụng khác; lộ tệp cache hoặc băm PIN thẻ ảo |
| R11 | 1 | 3 | 3 (Trung bình) | Cần tài nguyên tính toán lớn; giả mạo chữ ký biên lai hoặc khóa phát hành |
| R12 | 1 | 2 | 2 (Thấp) | Cần tài khoản Admin bị lộ hoặc quyền ghi SQLite; hậu quả thêm là mất dấu vết |
| R13 | 2 | 3 | 6 (Cao khi triển khai) | Chỉ cần để quên `sandbox.enabled=true` hoặc đọc được tệp khóa HMAC; nạp tiền giả vào ví thật. Trong phòng lab đây là chủ đích của môi trường thử nghiệm |

### 4.2. Bảng rủi ro chi tiết

| Mã | Mức độ | Tên lỗ hổng & Mã tham chiếu | Vị trí chính xác trong mã nguồn | Tác động nếu bị khai thác | Thiết kế khắc phục đề xuất |
| :---: | :---: | :--- | :--- | :--- | :--- |
| R01 | Cao → Đã xử lý | Truyền HTTP bản rõ và tự kết nối Bridge giả mạo (`CWE-319`, `CWE-295`, `MASVS-NETWORK`) | `BridgeTls.java`, `BridgeTrust.java`, `network_security_config.xml`, `BridgeServer.createServers` | Trước đây kẻ cùng mạng Wi-Fi nghe lén được PIN/token hoặc dựng máy chủ giả để thu PIN. Còn lại: khóa riêng nằm trong tệp `bridge-tls.p12`, đổi chứng chỉ phải build lại ứng dụng | Đã bật HTTPS cổng 8443, `cleartextTrafficPermitted="false"`, ứng dụng chỉ tin chứng chỉ của đúng máy chủ. Khi triển khai: chuyển khóa vào KeyStore/HSM và có quy trình đổi chứng chỉ |
| R02 | Cao (Đã vá) | Bỏ qua xác thực token và QR/OTP khi điểm danh (`CWE-306`, `CWE-287`, `MASVS-AUTH`) | `BridgeServer.java:1210-1290, 6510-6600`, `DynamicQrFragment.java` | Trước khi vá, `POST /api/attendance/checkin` không gọi `requireViewer` và nhận `method="CARD_READER"` bỏ qua QR/OTP | Đã bổ sung `requireViewer(exchange, studentId)` tại `/api/attendance/checkin`, chặn `CARD_READER` ngoài phiên Admin (`403 CARD_READER_ADMIN_ONLY`) và gỡ nút đầu đọc trên Android |
| R03 | Cao (Đã vá) | Ghi đè hồ sơ sinh viên khác qua `/api/apdu` (`CWE-639`, `MASVS-AUTH`) | `BridgeServer.java:291, 5403-5411`, `CardProfileFragment.java` | Trước khi vá, sinh viên gửi `INS 0x20` kèm mã sinh viên khác làm đổi `activeCardId` trên thẻ ảo và ghi đè SQLite | Đã đưa `0x20`, `0x22`, `0x13 P1=00` vào `isIssuerOnlyApdu` (`403 ISSUER_ONLY`) và gỡ thao tác tự tải ảnh từ Android |
| R04 | Cao (Đã vá) | Hộp thoại nhập PIN/QR thiếu `FLAG_SECURE` và công tắc tắt không khôi phục (`ATK-03`, `MASVS-PLATFORM`) | `BaseSecureActivity.java`, `LoginPinActivity.java`, `CardProfileFragment.java`, `SecurityOptLabFragment.java`, `DynamicQrFragment.java` | Báo cáo cũ `ATK-03` chụp được khung hình 215 KB khi tắt cờ và bề mặt `Dialog` không thừa kế `FLAG_SECURE` | Đã gắn `FLAG_SECURE` cho mọi `Dialog` PIN/QR/OTP/Ví, khóa không cho tắt ở bản release (`resolveFlagSecure`) và tự bật lại khi đóng hộp thoại QR |
| R05 | Trung bình (Đã vá phần lớn) | Rò rỉ bản sao PIN dạng `String` trong RAM (`ATK-02`, `CWE-316`, `MASVS-STORAGE`) | `LoginPinActivity.java`, `SecurityOptLabFragment.java`, `ApduClient.java` | Báo cáo cũ `ATK-02` tìm thấy 2 chuỗi PIN khi dump 46,2 MB `.hprof` | Đã thay `StringBuilder` bằng `char[]` xóa `\0`, lắp JSON APDU trực tiếp trên `byte[]`, che `**` trong `CardResponse.rawCommandHex`; còn dư `String` ngắn hạn khi truyền qua `EditText` |
| R06 | Trung bình (Vá một phần) | `POST /api/wallet` chưa kiểm tra `studentToken`; trả sách không đối chiếu người đang mượn (`CWE-306`, `CWE-639`) | `BridgeServer.java:1300-1360, 1624-1690`, `DatabaseManager.java:2094-2104` | Sinh viên B dùng thẻ của mình ký biên lai trả (`32 01`) cho cuốn sách A đang mượn; `ON CONFLICT(book_code)` ghi đè `student_id` và đánh dấu đã trả | Đã có: `/api/books` gọi `requireViewer`, kiểm tra thẻ `REVOKED/EXPIRED`, chữ ký RSA và `STALE/REPLAYED_RECEIPT`; ví xác minh chữ ký biên lai trên máy chủ, chặn nạp tại quầy ngoài Admin (`COUNTER_ADMIN_ONLY`). Cần thêm `requireViewer` cho `POST /api/wallet` và chỉ nhận biên lai trả khi `book_loans.student_id` trùng người ký |
| R07 | Trung bình | PUK, PIN mặc định, `session_secret` và `issuer-rsa.properties` lưu rõ trên máy chủ (`CWE-312`, `CWE-522`) | `DatabaseManager.java:68,262`, `BridgeServer.java:2873-2923` | Lộ tệp SQLite hoặc tệp cấu hình máy chủ làm lộ toàn bộ PUK thẻ và khóa phát hành tiền | Mã hóa cột `puk` bằng khóa ứng dụng hoặc chuyển sang quy trình tái phát hành thay vì giữ PUK rõ; đưa khóa phát hành vào Windows KeyStore/HSM |
| R08 | Trung bình (Vá một phần) | PBKDF2 cục bộ 10.000 vòng, fail-open `pin-status`, ứng dụng xác minh biên lai ví bằng `K_pub` do thẻ tự khai (`MASVS-CRYPTO`, `MASVS-AUTH`) | `CryptoManager.java:23,72`, `LoginPinActivity.java:384-400,517`, `SecurityOptLabFragment.java:721-749`, `BridgeServer.java:1665,5622` | Dễ dò ngoại tuyến PIN 6 số trên cache, bỏ qua ép đổi PIN khi mất mạng; ứng dụng có thể hiển thị biên lai ví giả là hợp lệ. Phía máy chủ đã xác minh lại biên lai bằng khóa ví trong DB (`verifyWalletReceiptOnServer`) nên số liệu lưu trên máy chủ không bị ảnh hưởng | Tăng vòng PBKDF2 lên tối thiểu 120.000, xử lý fail-closed khi lỗi băm, trả về thất bại nếu `pin-status` không xác nhận được; ứng dụng lấy khóa ví từ máy chủ thay vì từ thẻ |
| R09 | Trung bình | Thẻ ảo lưu rõ `aesKey`, `rsaPriv` và bỏ qua chữ ký phát hành khi nạp tiền (`CWE-312`) | `BridgeServer.java:669-674, 6842-6850` | Đọc tệp `.eeprom.properties` lấy được khóa bí mật RSA và khóa AES của thẻ ảo | Ghi rõ trong báo cáo đây là giới hạn của trình mô phỏng phục vụ lab; khi triển khai thật bắt buộc dùng chip Java Card vật lý |
| R10 | Thấp (Đã vá một phần) | `FileProvider` mở rộng, root/debug kiểm tra một lần, lộ băm PIN/PUK trên `/api/chip/dump` | `file_paths.xml`, `BaseSecureActivity.java:43-48`, `BridgeServer.java:6101-6105`, `data_extraction_rules.xml` | `data_extraction_rules.xml` đã chặn `<cloud-backup>` và `<device-transfer>`; các mục còn lại vẫn mở | Thu hẹp `file_paths.xml`, kiểm tra `isDebuggerAttached()` trong `onResume()`, và ẩn `pinHash`/`pukRecord` trong `/api/chip/dump` |
| R11 | Trung bình | RSA-1024 và `SHA1withRSA` cho chữ ký thẻ, ví và khóa phát hành; khóa bọc `DEK` dẫn xuất bằng SHA-1 (`CWE-326`, `CWE-328`, `MASVS-CRYPTO`) | `PinCryptoManager.java:76,109`, `WalletPinCrypto.java:64,70`, `BridgeServer.java:2956,6295` | RSA-1024 và SHA-1 dưới mức khuyến nghị NIST SP 800-131A; kẻ có tài nguyên lớn có thể giả mạo chữ ký biên lai hoặc khóa phát hành | Chuyển RSA-2048 + SHA-256 (hoặc ECDSA P-256) nếu chip hỗ trợ; dẫn xuất khóa bọc bằng KDF có salt và nhiều vòng |
| R12 | Thấp | Chỉ một vai trò `ADMIN` toàn quyền và nhật ký kiểm toán không chống sửa (`CWE-269`) | `DatabaseManager.java:29,186,551` | Một tài khoản Admin bị lộ có toàn quyền nạp tiền, thu hồi, cấp lại; người có quyền ghi SQLite xóa được dấu vết trong `admin_audit_logs` | Tách vai trò (phát hành thẻ, quầy ví, quầy thư viện); nhật ký có chuỗi băm hoặc lưu ở kho chỉ-ghi-thêm |
| R13 | Cao khi triển khai (Trong lab: chấp nhận) | Cổng thanh toán thử nghiệm còn bật và khóa HMAC lưu dạng rõ (`CWE-312`, `CWE-489`) | `BridgeServer.java:2655-2723` (ký/kiểm thông báo), `BridgeServer.java:1797-1830, 2956` (trang `/sandbox-bank/pay`), `bridge-server/data/payment-gateway.properties` | Khi cổng thử nghiệm còn bật, ai biết mã lệnh cũng "thanh toán" bằng tiền giả và tiền đó được ghi lên chip; người đọc được tệp khóa giả được thông báo "đã thanh toán" | Đặt `sandbox.enabled=false` khi triển khai, nối cổng thật với khóa do cổng cấp lưu trong KeyStore/HSM, chạy thông báo qua HTTPS và giới hạn IP nguồn của cổng |

---

## 5. Ma trận Truy vết Bằng chứng Kiểm chứng (Traceability Matrix)

| Yêu cầu An toàn / Bảo mật | Thành phần cài đặt chính | Bằng chứng kiểm thử tự động / thực địa |
| :--- | :--- | :--- |
| Không hạ cấp kho mã hóa ra file thường khi lỗi Keystore | `EncryptedCacheManager.openSecurePrefs` | `SecurityHardeningTest.encryptedStoreThatCannotOpenIsNeverReplacedByAPlainFile`, `encryptedStoreIsWipedAndOpenedAgainOnce`, `ATK-01` (Blocked) |
| Chặn máy root và debugger ở bản release | `SecurityEnvironmentChecker.assess`, `BaseSecureActivity` | `SecurityHardeningTest.releaseBuildStopsOnARootedDeviceOrWithADebugger` |
| Xóa sạch `char[]` PIN tạm và mảng tạm PBKDF2 | `PinSessionManager.wipeTransientVerifiedPin`, `CryptoManager.deriveKeyFromPin` | `SecurityHardeningTest.logoutOverwritesThePinHeldInMemory`, `keyFromThePinIsUnchangedByWipingTheTemporaryArrays` |
| Kiểm tra định dạng PIN 6 chữ số và che PIN trên APDU/Logcat | `CardPin.isValid`, `BridgeServer.traceCommandHex`, `proguard-rules.pro` | `CardPinTest`, `BridgeRegressionTest` (test `DebugShellLog` và `carriesSecret`), `ATK-04` (0 dòng lộ trên 302 dòng log), `ATK-05` (`allowBackup=false`, R8 bật) |
| Chống giả mạo danh tính thẻ khi sửa hồ sơ và kiểm tra khóa DB | `BridgeServer.verifyIdentityQrSignature`, `BridgeServer.isPreLoginApdu` | `BridgeRegressionTest` (các ca `storeForeignKey`, `VICTIM`, `a key that belongs to neither the card nor the DB is rejected`) |
| Bền vững EEPROM qua khởi động lại và giữ bộ đếm sai PIN/PUK | `PinCryptoManager`, `StudentProfileStore`, `WalletLedgerStore` | `BridgeRegressionTest` (ca `a restart keeps the edited profile, the used PIN try and the used PUK try`) |
| Nạp online chỉ khi cổng xác nhận có chữ ký, đúng một lần, đúng thẻ chủ lệnh (`SR-13`, `R13`) | `BridgeServer.handleGatewayWebhook`, `BridgeServer.claimTopUpOrders`, `DatabaseManager.markTopUpOrderPaid`, `OnlineTopUp.paymentPageUrl` | `BridgeRegressionTest`: "online top-up orders need a student session, valid amounts and stay with their owner", "the gateway notice needs a valid HMAC, a fresh time and the order amount, and a repeat changes nothing", "a paid order goes onto the student's own card once, with the PIN and a chip receipt", "a paid order waits until the student's own card is on the reader"; `OnlineTopUpTest` (8 ca bridge mới, gồm cả đối soát khi mất phản hồi và trang cổng thử nghiệm); kiểm tra đột biến: tắt so chữ ký HMAC hoặc đối soát nhật ký chip làm test thất bại (trường hợp nạp đôi lên 180.000 đ) |
| Trả sách chỉ khi người ký biên lai là người đang mượn (`R06`, `SR-07`) | `DatabaseManager.java:2094-2104` (`ON CONFLICT(book_code)`) | Chưa có ca kiểm thử. Đề xuất ca "a return receipt signed by another student does not close the loan": sinh viên B ký `32 01` cho sách A đang mượn và máy chủ phải từ chối; mã hiện tại chưa chặn nên ca này sẽ thất bại cho tới khi vá |
| Chụp lén màn hình và quét RAM tiến trình (trước và sau vá `R04`/`R05`) | `BaseSecureActivity.applyDialogFlagSecure`, `LoginPinActivity.currentPinInput`, `ApduClient.safeCommandHex` | `security-pentest/reports/latest-report.html` (ghi nhận `ATK-02` và `ATK-03` trước vá); `SecurityHardeningTest.releaseBuildCannotDisableFlagSecureAndApduRedactsSecretData` |

---

## 6. Lộ trình thực hiện theo từng bước cho nhóm

1. Bước 1 (Đã hoàn tất bản vá `R02`, `R03`, `R04`, `R05` và `data_extraction_rules.xml`): đã vá trong mã nguồn và xác nhận bằng kiểm thử tự động (`bridge-server/run-tests.bat` chạy lại ngày 07/12/2026 sau commit `37a2d9a`: `BridgeRegressionTest` 115/115 ca đạt). Có thể chạy lại bộ `security-pentest` trên thiết bị thật để lấy báo cáo "Sau khắc phục" bổ sung vào Chương 6.
2. Bước 2: Dùng 5 đoạn mã Mermaid ở Mục 3 xuất ảnh và vẽ nốt 5 biểu đồ còn lại (Biểu đồ 2, 6, 7, 9, 10) bằng Draw.io theo đúng bảng quy chuẩn.
3. Bước 3: Biên soạn chi tiết Chương 1 đến Chương 6 dựa trên đúng tên lớp, mã lệnh APDU và trích đoạn kiểm thử đã kiểm tra trong mã nguồn (tập trung chứng minh đồng thời An toàn và Bảo mật tại mỗi biểu đồ).
4. Bước 4: Rà soát slide thuyết trình và chuẩn bị câu trả lời vấn đáp cho các điểm kỹ thuật sâu: tại sao chọn Envelope Encryption (`DEK` + `KEK`), tại sao phải ký `INS || P1 || payload`, cách ngăn `BankWalletApplet` bị nạp tiền giả mạo qua `INS 0x43`, và giải thích trung thực lý do `ATK-02`/`ATK-03` xảy ra cùng phương án khắc phục.
