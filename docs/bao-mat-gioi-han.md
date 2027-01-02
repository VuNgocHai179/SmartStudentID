# Bảo mật: những gì đã làm và giới hạn còn lại

## Đã làm

### Trên chip thẻ Java Card

1. Khóa dữ liệu (DEK) AES-128 ngẫu nhiên không nằm cạnh bản mã trên EEPROM. `PinCryptoManager` bọc DEK bằng hai khóa riêng biệt dẫn xuất từ `SHA-1(salt || PIN)` và `SHA-1(salt || "PUK" || PUK)`, sau đó nạp DEK vào khóa tạm `CLEAR_ON_DESELECT` trên RAM khi xác thực thành công. Đổi PIN (`INS 0x11`) chỉ bọc lại DEK trong giao dịch nguyên tử.
2. Mỗi lần ghi hồ sơ (`INS 0x20`), cả applet thật và thẻ ảo đều sinh IV ngẫu nhiên 16 byte mới theo định dạng `IV || AES-128-CBC(hồ sơ || PKCS#7)`. Hai lần ghi cùng nội dung tạo ra hai bản mã khác nhau. Dung lượng hồ sơ tối đa là 239 byte để vừa vùng đệm 256 byte.
3. Ảnh đại diện trên thẻ thật được mã hóa AES-128-CTR với khóa ảnh riêng bọc dưới DEK và nonce 8 byte sinh mới mỗi lần ghi từ offset `0` (`INS 0x22`).
4. Mã PUK 8 chữ số được sinh riêng cho từng thẻ khi phát hành và nạp một lần qua `INS 0x16` (yêu cầu đã xác thực PIN). Thẻ chưa cá nhân hóa PUK trả lỗi `6985` cho mọi lệnh `INS 0x12`, không dùng PUK chung `88888888`. Trên Web Console, quản trị viên không nhập PUK: khi khóa, mở khóa hay sửa hồ sơ thẻ, họ nhập lại mật khẩu quản trị của mình, máy chủ tự lấy PUK riêng của thẻ gửi xuống chip; PUK không còn trả ra trong JSON danh sách và chi tiết thẻ, mật khẩu sai bị từ chối trước khi chạm chip (không tiêu lượt thử PUK) và ghi `ADMIN_REAUTH_FAILED`.
5. `SmartCampusApplet` (`...06 01`) và `BankWalletApplet` (`...07 01`) tách biệt bằng tường lửa applet của Java Card với mã PIN, cặp khóa RSA-1024 và bộ đếm thử riêng. Lệnh thanh toán hoặc nạp tiền trên ví đều yêu cầu xác thực PIN mới cho từng giao dịch (`transactionAuthorized[0]`).
6. Lệnh nạp tiền trên thẻ vật lý (`INS 0x40`) chỉ chấp nhận dữ liệu khi kèm chữ ký `SHA1withRSA` của khóa phát hành phủ lên thử thách ngẫu nhiên 8 byte dùng một lần lấy từ `INS 0x43`, ghép với số tiền và thời điểm.
7. Biên lai `INS 0x31` và `INS 0x32` ký trên `INS || P1 || payload`, ngăn việc dùng chữ ký mượn sách làm giả chữ ký điểm danh hoặc trả sách.
8. Bản mã AES thô của hồ sơ (`INS 0x21 P1=0x01`) chỉ trả ra trong phiên PIN hoặc phiên quản trị PUK.
9. Mọi bộ đệm APDU chứa PIN, PUK hoặc dữ liệu nhạy cảm trên applet đều được xóa về `0` trong khối `finally`.

### Sau các bản vá bảo mật mới nhất (Đã kiểm chứng tự động)

1. `POST /api/attendance/checkin` yêu cầu `requireViewer` kiểm tra `studentToken`, đồng thời nhánh `method="CARD_READER"` ở cả `/api/attendance/precheck` và `/api/attendance/checkin` chỉ cho phép khi có phiên Admin hợp lệ (`403 CARD_READER_ADMIN_ONLY` cho sinh viên). Nút điểm danh trực tiếp từ đầu đọc đã được gỡ khỏi màn hình sinh viên trên Android (`DynamicQrFragment`).
2. `POST /api/apdu` chặn thêm các lệnh `INS 0x20` (ghi hồ sơ), `INS 0x22` (tải mảnh ảnh) và `INS 0x13 P1=00` (sinh lại cặp khóa RSA) trong `isIssuerOnlyApdu` (`403 ISSUER_ONLY`), ngăn sinh viên sửa chéo hồ sơ thẻ ảo trên SQLite. Android cũng bỏ thao tác tự tải ảnh dự phòng lên chip tại `CardProfileFragment`.
3. `BaseSecureActivity` áp đặt `FLAG_SECURE` cho mọi `Dialog` nhạy cảm (`showPinEntryPopup`, `showForceChangePinDialog`, `showChangePinDialog`, `showOtpInputDialog`, `showBankConfirmationDialog`, `showWalletPinKeypadPopup`, `showChangeWalletPinDialog`), vô hiệu hóa công tắc tắt `FLAG_SECURE` trên bản release.
4. `LoginPinActivity` và `SecurityOptLabFragment` thay `StringBuilder` bằng mảng `char[]` xóa bằng `\0`, `ApduClient` lắp chuỗi JSON lệnh APDU trực tiếp trên `byte[]` kèm xóa mảng sau khi gửi và che `**` trong `CardResponse.rawCommandHex` cho các lệnh mang PIN/PUK.
5. `data_extraction_rules.xml` và `backup_rules.xml` chặn tường minh ba miền `sharedpref`, `database` và `file` cho cả `<cloud-backup>` lẫn `<device-transfer>` trên Android 12+.
6. `POST /api/books` chỉ nhận sách có trong danh mục: từ chối sách người khác đang mượn hoặc đang giữ cho yêu cầu khác, và chỉ người đang đứng tên mới trả được (`BOOK_NOT_FOUND`, `BOOK_ON_LOAN`, `BOOK_HELD`, `NOT_BORROWER`).
7. `POST /api/wallet` yêu cầu `studentToken` của đúng sinh viên. Tên đơn vị phải nằm trong danh mục của máy chủ, tên lạ bị thay bằng nhãn chung; mã giao dịch do máy chủ tạo.
8. `POST /api/auth/challenge` trả lời giống nhau cho mọi mã sinh viên, trạng thái thẻ chỉ lộ sau khi thẻ ký đúng. Mỗi IP tối đa 30 lần/phút (`429 TOO_MANY_REQUESTS`), tối đa 2.000 thử thách chờ (`503 SERVER_BUSY`).
9. Không đặt lại được PIN `123456` cho cả thẻ và ví: ứng dụng báo lỗi ngay trên biểu mẫu, máy chủ từ chối lệnh `INS 0x11` (`400 WEAK_PIN`) trước khi chạm chip.
10. Đăng nhập dừng lại khi không đọc được `/api/cards/pin-status` (`PinStatusCheck`), nên ngắt mạng không còn bỏ qua được bước ép đổi PIN. PIN vừa nhập là `123456` thì luôn phải đổi.
11. Khoản nạp đã nhận tiền mà thẻ bị thu hồi, hết hạn hoặc xóa được hoàn qua Web Console (`/api/admin/refunds`, vai trò Quản trị hoặc Tài vụ, cần nhập lại mật khẩu của chính mình): giữ khoản, chuyển trả, ghi mã giao dịch. Khoản đang hoàn không nạp được vào thẻ mới, một mã chuyển trả chỉ dùng cho một lệnh, mỗi bước ghi `TOPUP_REFUND_STARTED`, `TOPUP_REFUNDED` hoặc `TOPUP_REFUND_CANCELLED`.

### Trên máy chủ cầu nối (BridgeServer & DatabaseManager)

1. Tài khoản quản trị băm mật khẩu bằng `PBKDF2WithHmacSHA256` (120.000 vòng, salt ngẫu nhiên 16 byte), đối chiếu bằng `MessageDigest.isEqual` và tự động nâng cấp từ SHA-256 cũ khi đăng nhập.
2. Trang đăng nhập quản trị không hiển thị mật khẩu mặc định. Đăng nhập bằng `admin123` không còn bị ép đổi mật khẩu (đã bỏ theo yêu cầu để thuận tiện demo); quản trị viên tự đổi qua nút đổi mật khẩu, và khi đổi thì máy chủ chặn đặt lại là `admin123` hoặc trùng mật khẩu cũ. Sai 5 lần liên tiếp cho cùng tên đăng nhập và IP bị khóa 5 phút (`429 TOO_MANY_ATTEMPTS`).
3. Phiên sinh viên xác thực bằng thử thách RSA 16 byte một lần (`POST /api/auth/challenge` và `POST /api/auth/verify-challenge`). Máy chủ chỉ kiểm chữ ký bằng khóa công khai đã lưu trong bảng `cards` (hoặc khóa thẻ ảo đang nạp khi không có đầu đọc PC/SC), không tin khóa công khai do thẻ vật lý tự khai. Thẻ bị khóa PIN hoặc bị quản trị khóa trả về `6983` ở lệnh `INS 0x14`. Mọi APDU đều đi qua `transmitApdu` của máy chủ, nên máy chủ theo dõi phiên thẻ (`trackCardSession`) và chỉ chuyển lệnh ký `INS 0x14` của điện thoại tới thẻ khi PIN campus vừa được thẻ xác nhận `9000` sau lần SELECT gần nhất trên cùng thẻ, và lệnh ký kèm đúng mã phiên PIN (`pinSession`, 32 byte ngẫu nhiên, gửi lại trong header `X-Pin-Session`) mà máy chủ chỉ trả cho thiết bị đã nhập PIN đó (`403 PIN_REQUIRED`); máy khác trong mạng không dùng nhờ được phiên PIN đang mở. Dữ liệu ký khác 16 byte bị từ chối (`403 SIGN_REFUSED`). Vì vậy không thể đăng nhập bằng thẻ mà không biết PIN, kể cả khi dùng client tự viết. Bản thân applet vẫn ký 16 byte không cần PIN (dùng cho luồng quên PIN và nút AUTH của quầy, chạy bên trong máy chủ), nên giới hạn này chỉ đúng khi thẻ được đọc qua máy chủ cầu nối.
4. Các API đọc dữ liệu (`GET /api/attendance`, `GET /api/attendance/active-sessions`, `GET /api/books`, `GET /api/wallet`), `POST /api/attendance/precheck`, `POST /api/books` và các lệnh APDU sau đăng nhập trên `/api/apdu` yêu cầu `studentToken` (`requireViewer`) khớp đúng mã sinh viên.
5. `POST /api/apdu` trả `400 BAD_APDU` cho APDU sai định dạng (ví dụ dư byte sau lệnh, từng dùng để lách bộ lọc PIN yếu) và chặn các lệnh đặc quyền (`INS 0x12`, `0x16`, `0x40`, `0x43`) đối với mọi yêu cầu gửi qua cổng APDU. Những lệnh ngoài nhóm trước đăng nhập bị từ chối bằng `403 CARD_NOT_ISSUED` khi thẻ trên đầu đọc là thẻ trắng chưa phát hành.
6. Cờ bắt đổi PIN thẻ (`mustChangePin`) chỉ được xóa khi máy chủ tự thấy thẻ trả `9000` cho lệnh đổi PIN campus (`80 11`) đi qua `/api/apdu`. `POST /api/cards/pin-changed` không còn nhận chữ ký: trong phiên PIN thẻ ký mọi dữ liệu, nên chữ ký `PIN_CHANGED|…` có thể bị làm giả mà không đổi PIN. Endpoint này chỉ báo lại trạng thái cho đúng sinh viên (`requireViewer`): `409 PIN_CHANGE_NOT_SEEN` khi chưa thấy lần đổi PIN nào.
7. QR định danh `SSID2` (và `POST /api/identity/verify-qr`) đã được gỡ (13/12/2026): định danh sinh viên chỉ làm bằng thẻ trên đầu đọc, máy chủ gửi thử thách ngẫu nhiên và kiểm tra chữ ký RSA của thẻ (`verifyCardSignature`), nên không còn mã QR hiển thị trên màn hình có thể bị chụp lại.
8. Biên lai mượn và trả sách trên `POST /api/books` kiểm tra lệch giờ tối đa 300 giây so với máy chủ (`409 STALE_RECEIPT`) và đối chiếu mốc thời gian gần nhất của cuốn sách (`409 REPLAYED_RECEIPT`). `GET /api/books` ẩn thông tin sinh viên mượn khác khi người gọi là sinh viên; `GET /api/status` ẩn ngày sinh và lớp với phiên chưa đăng nhập quản trị.
9. APDU Monitor và trường `command` trong phản hồi JSON của `/api/apdu` che toàn bộ byte dữ liệu của các lệnh `0x10`, `0x11`, `0x12` và `0x16 P1=00` thành `**`.
10. `/api/load-scr` kiểm tra đường dẫn chuẩn hóa để chỉ đọc tệp trong thư mục `javacard-applet/scripts` (`400 BAD_SCRIPT_PATH`). SQL Explorer ở `/api/db/query` áp đặt `PRAGMA query_only = ON`, chỉ nhận một câu lệnh bắt đầu bằng `SELECT`, `WITH`, `PRAGMA` hoặc `EXPLAIN`, giới hạn 5 giây và 200 dòng. Cột `cards.puk` chỉ chứa PUK đã niêm phong AES-256-GCM (tiền tố `enc1:`, dữ liệu kèm là MSSV) bằng khóa trong `bridge-server/data/card-secret.properties` (không đưa vào git), nên SQL Explorer, `/api/db/download` hay bản sao `smartcard.db` không lộ PUK; PUK dạng rõ của bản cũ được niêm phong khi máy chủ khởi động. `BridgeServer` không gửi header CORS. Mọi phần thân yêu cầu HTTP được đọc tối đa 64 KB (`MAX_BODY_BYTES`); quá giới hạn trả `413 BODY_TOO_LARGE` mà không đọc hết vào bộ nhớ.

### Phân quyền cán bộ trên Web Console

Mỗi cán bộ một tài khoản, mỗi tài khoản một vai trò. Máy chủ kiểm tra vai trò ở từng API (`403 FORBIDDEN`); menu chỉ ẩn bớt mục cho gọn, không phải lớp bảo vệ. Ứng dụng Android không có chức năng cán bộ nào.

| Chức năng | Quản trị (`ADMIN`) | Giảng viên (`LECTURER`) | Thủ thư (`LIBRARIAN`) | Tài vụ (`FINANCE`) | Kỹ thuật (`DEV`) |
|---|---|---|---|---|---|
| Phát hành, khóa, thu hồi thẻ, đặt lại PIN | Có | – | – | – | – |
| Tài khoản cán bộ, phân công học phần, nhật ký | Có | – | – | – | – |
| Phiên điểm danh, mã QR, danh sách lớp | Có | Học phần được giao | – | – | – |
| Mượn trả, yêu cầu mượn, bản sách | Có | – | Có | – | – |
| Giao dịch ngân hàng, hoàn tiền, QR thu tiền, đơn thu theo sinh viên | Có | – | – | Có | – |
| APDU, đọc EEPROM | – | – | – | – | Có |
| Truy vấn CSDL | – | – | – | – | Có |

1. Quản trị viên tạo, khóa, mở khóa, đổi vai trò và đặt lại mật khẩu tài khoản ở Hệ thống, Tài khoản cán bộ (`/api/admin/accounts`), mỗi thao tác phải nhập lại mật khẩu của mình. Máy chủ sinh mật khẩu tạm, chỉ hiện một lần và bắt đổi ở lần đăng nhập đầu.
2. Khóa, đổi vai trò hoặc đặt lại mật khẩu thì các phiên đang mở của tài khoản đó kết thúc ngay. Không ai thao tác được trên tài khoản của chính mình; quản trị viên cuối cùng còn hoạt động không bị khóa hay hạ vai trò. Tài khoản không bị xóa để nhật ký giữ đúng người làm.
3. Giảng viên chỉ mở, đóng, xem phiên và danh sách lớp của học phần được giao (`403 NOT_YOUR_COURSE`). Máy chủ đọc phân công từ CSDL ở mỗi yêu cầu nên bỏ phân công có hiệu lực ngay. Điểm danh bằng đầu đọc thẻ (`CARD_READER`) vẫn chỉ dành cho quản trị viên.

### Trên ứng dụng Android

1. Ứng dụng chỉ giữ vai trò máy khách cho sinh viên (chức năng quản trị tách hoàn toàn sang Web Console cổng 8080) và không lưu CSDL chung của các sinh viên khác.
2. `allowBackup="false"` được khai báo trong manifest, toàn bộ Activity nội bộ và `FileProvider` đặt `android:exported="false"`.
3. Màn hình chính bật `FLAG_SECURE` mặc định trong `BaseSecureActivity` để chặn chụp màn hình và ảnh xem trước ở Recent Apps.
4. `BaseSecureActivity` kiểm tra dấu hiệu root, debugger và emulator khi khởi chạy: bản release chặn thực thi khi phát hiện root hoặc debugger, bản debug và máy ảo hiện cảnh báo.
5. Hồ sơ phiên hiện tại và ảnh được lưu qua `EncryptedSharedPreferences` (AES-256-SIV cho khóa, AES-256-GCM cho giá trị) với khóa chính trong `AndroidKeyStore`. Khi kho mã hóa hỏng, `EncryptedCacheManager` xóa tệp hỏng để thử lại một lần, nếu vẫn lỗi thì giữ phiên trong `InMemorySharedPreferences` thay vì ghi ra tệp XML thường.
6. PIN xác thực phiên cục bộ băm bằng `PBKDF2WithHmacSHA256` kèm salt ngẫu nhiên 16 byte và đối chiếu bằng `MessageDigest.isEqual`. Nhập sai 3 lần tự động xóa sạch phiên và bộ nhớ đệm (`Auto-Wipe`).
7. `PinSessionManager` và `ApduClient` lưu bản sao PIN tạm bằng `char[]` và ghi đè bằng ký tự `\0` khi đăng xuất hoặc đổi thẻ; `CryptoManager` xóa `PBEKeySpec`, `pinChars` và `rawKey` trong khối `finally`. Khi đăng xuất, Android gọi `POST /api/auth/student-logout` để hủy token trên cầu nối.
8. Mã nguồn Android không chứa lệnh gọi `android.util.Log` và bật làm rối mã R8 kèm luật loại bỏ `Log.d/v/i` ở bản release. Giao dịch ví chưa gửi được lên máy chủ hiển thị trạng thái "Chưa đồng bộ máy chủ".

### Nạp tiền và thanh toán bằng tài khoản ngân hàng thật

Cách bật: đăng ký SePay (https://my.sepay.vn), liên kết tài khoản ngân hàng nhận tiền, tạo API token (API v2), điền `bridge-server/data/bank.properties` (máy chủ tự tạo tệp mẫu ở lần chạy đầu) rồi khởi động lại máy chủ. Khi tệp này hợp lệ, cổng thử nghiệm luôn tắt.

1. Điện thoại không bao giờ tự ghi tiền lên chip: `POST /api/apdu` vẫn chặn `INS 0x40`/`0x43`. Ứng dụng chỉ tạo lệnh nạp (`POST /api/wallet/topup-orders`, tiền vào số dư tài khoản) và yêu cầu máy chủ chuyển từ số dư tài khoản sang thẻ (`POST /api/wallet/account/to-card`). Cả hai đường dẫn đều cần `studentToken` của chính sinh viên; phiên quản trị bị từ chối (`403 STUDENT_ONLY`).
2. Lệnh nạp do máy chủ tạo, có mã 12 ký tự sinh bằng `SecureRandom` (không đoán được), số tiền 10.000 – 5.000.000 đ theo bước 1.000 đ, hạn 15 phút. Mỗi sinh viên có tối đa 3 lệnh đang chờ thanh toán (`429 TOO_MANY_OPEN_ORDERS`). Thẻ bị thu hồi, hết hạn hoặc khóa không tạo được lệnh (`403 CARD_NOT_ACTIVE`).
3. Chỉ máy chủ quyết định lệnh đã thanh toán. Với ngân hàng thật, `BankGateway` đọc sao kê qua SePay API v2 (HTTPS, chỉ đọc) và chỉ nhận giao dịch tiền vào đúng `bank.accountNumber`, có mã lệnh trong nội dung và đúng số tiền. Tiền về trong 24 giờ vẫn được ghi nhận dù lệnh đã hết hạn. Sai số tiền hoặc chuyển lần hai được ghi một lần vào `bank_transfers` và nhật ký `BANK_TRANSFER_REVIEW`; cán bộ xem và đóng từng khoản trong mục Tài vụ, Giao dịch ngân hàng (`/api/admin/bank-transactions`, cần mật khẩu của chính cán bộ, mỗi khoản đóng một lần, một mã chuyển trả chỉ dùng cho một khoản). Cổng thử nghiệm (nếu bật tay) dùng `POST /api/payment-gateway/webhook`: thông báo phải có chữ ký `HMAC-SHA256(timestamp + "." + body)` đúng với khóa bí mật của cổng (so sánh bằng `MessageDigest.isEqual`), thời điểm lệch không quá 300 giây, thân JSON đúng định dạng chặt và đúng số tiền của lệnh. Lệnh hết hạn bị từ chối (`410 ORDER_EXPIRED`).
4. Chống ghi nhận trùng: cổng gửi lại cùng giao dịch thì máy chủ trả "trùng" và không đổi gì; một mã giao dịch của cổng (`gateway_txn_id` `UNIQUE`) không dùng được cho lệnh khác (`409 TXN_ALREADY_USED`); lệnh đã thanh toán không nhận giao dịch thứ hai (`409 ALREADY_PAID`).
5. Khi chuyển sang thẻ, ghi lên chip vẫn theo đúng đường của nhà phát hành: máy chủ chỉ nạp vào thẻ của chính chủ lệnh đang nằm trên đầu đọc (`409 CARD_NOT_ON_READER`), xác thực PIN ví do sinh viên nhập, xin thử thách một lần `INS 0x43`, gửi `INS 0x40` kèm chữ ký phát hành và chỉ đánh dấu lệnh "Đã nạp" khi biên lai 13 byte của chip hợp lệ. Lệnh làm số dư vượt 50.000.000 đ giữ nguyên trạng thái "Đã thanh toán".
6. Mất phản hồi giữa chừng không gây nạp đôi: lệnh chuyển sang "Đang đối soát"; lần nạp sau máy chủ đọc nhật ký giao dịch trên chip (`INS 0x33`) để xác định tiền đã vào thẻ hay chưa rồi mới nạp lại.
7. Mỗi bước có nhật ký kiểm toán trong `admin_audit_logs`: `ONLINE_TOPUP_PAID`, `ONLINE_TOPUP_APPLIED`, `ONLINE_TOPUP_RECONCILED`, `BANK_PAYMENT_PAID`. Sao kê ví ghi đối tác "Nạp từ tài khoản ngân hàng" (hoặc "Nạp online (cổng thử nghiệm)" với tiền giả) kèm mã giao dịch `FT…`.
8. Trang chuyển khoản `/bank/pay` hiện mã VietQR và thông tin tài khoản nhận, dùng cùng các header bảo vệ dưới đây. Trang cổng thử nghiệm `/sandbox-bank/pay` hiện băng đỏ "MÔI TRƯỜNG THỬ NGHIỆM – không chuyển tiền thật", thoát ký tự HTML mọi dữ liệu hiển thị, gửi header `Content-Security-Policy`, `X-Frame-Options: DENY`, `nosniff`, `no-store`, `no-referrer`, và cũng chỉ thanh toán qua đúng đường thông báo có chữ ký ở mục 3.
9. Trên Android, ứng dụng tự dựng đường dẫn tới cổng thanh toán từ địa chỉ máy chủ đang dùng và mã lệnh đã kiểm tra định dạng (`OnlineTopUp.paymentPageUrl`), không mở URL lấy từ phản hồi. Trang này mở ngay trong ứng dụng (`PaymentPageActivity`), chỉ tải từ đúng máy chủ có chứng chỉ đã ghim; máy chủ khác bị chặn kèm cảnh báo "Đừng chuyển tiền". Bàn phím PIN ví khi nạp vào thẻ dùng `char[]` xóa `\0` và bật `FLAG_SECURE`.
10. Khóa bí mật HMAC nằm trong `bridge-server/data/payment-gateway.properties` (sinh ngẫu nhiên 32 byte lần đầu dùng) và đã được đưa vào `.gitignore` cùng `issuer-rsa.properties` và `bank.properties`.
11. Thanh toán QR đơn vị có thêm lựa chọn chuyển khoản (`POST /api/wallet/bank-payments`): tiền đi thẳng từ ngân hàng của sinh viên tới tài khoản đã cấu hình, không qua ví trên thẻ. Tên đơn vị lấy từ danh mục của máy chủ, không lấy từ mã QR.

### Số dư tài khoản và đơn thu theo sinh viên

Mỗi sinh viên có hai số dư. Số dư tài khoản nằm trên máy chủ: tiền nạp từ ngân hàng vào đây, quét QR và nộp đơn thu trừ ở đây. Số dư trên thẻ nằm trong chip, dùng ở máy POS, và chỉ tăng khi sinh viên chuyển từ tài khoản sang.

1. Số dư tài khoản không lưu thành một con số riêng mà tính từ các lệnh nạp đã thanh toán trừ các khoản chi (`account_debits`). Tiền thật và tiền của cổng thử nghiệm tính riêng, không trả lẫn cho nhau.
2. Trả từ số dư tài khoản cần `studentToken` của chính sinh viên và PIN Ví, không cần thẻ. Thẻ bị khóa, thu hồi hoặc hết hạn thì không trả được.
3. PIN Ví phải được thẻ xác nhận một lần (`/api/wallet/account/pin`). Sau đó máy chủ giữ bản băm PBKDF2 của PIN đã trộn khóa HMAC không nằm trong CSDL. Sai 5 lần thì phải xác nhận lại bằng thẻ. Đổi PIN Ví, đặt lại PIN Ví qua OTP hoặc phát hành lại thẻ thì bản băm cũ bị xóa.
4. Mỗi lần trả kèm `requestId`: gửi lại do mất mạng không trừ tiền hai lần, dùng lại mã cho khoản khác thì bị từ chối (`REQUEST_ID_USED`).
5. Đơn thu (`/api/admin/invoices`) chỉ `ADMIN` và `FINANCE` tạo, xem và hủy được. Danh sách có một dòng sai thì không tạo đơn nào. Sinh viên chỉ thấy và trả được đơn của mình; số tiền lấy từ máy chủ.
6. Đơn trả bằng chuyển khoản tự đóng khi ngân hàng báo đủ tiền. Tiền về cho đơn đã hủy hoặc đã nộp được đưa vào danh sách cần cán bộ xử lý.

Giới hạn: PIN Ví có 6 số nên ai lấy được cả CSDL lẫn khóa trên máy chủ thì dò được. Khi thẻ đã bị hủy mà lệnh nạp đã tiêu một phần, ứng dụng chưa hoàn được phần còn lại.

### Thanh toán bằng thẻ tại máy POS

Cán bộ Tài vụ hoặc Quản trị đặt một khoản thu lên máy POS trên Web Console ("Thu bằng thẻ (POS)"). Sinh viên đặt thẻ lên máy POS (ô "Máy POS" trên trang ví thẻ ảo, hoặc đầu đọc PC/SC) rồi tự nhập PIN Ví trên bàn phím của máy.

1. Chỉ cán bộ `ADMIN` và `FINANCE` đặt hoặc hủy được khoản thu (`/api/wallet/pos-charge`); không có phiên thì `401`, Thủ thư, Giảng viên và DEV thì `403`. Đơn vị thu lấy từ danh mục của máy chủ (`400 INVALID_MERCHANT`), số tiền 1.000 – 10.000.000 đ theo bước 1.000 đ (`400 INVALID_AMOUNT`), nội dung bị bỏ ký tự điều khiển và ký tự HTML, tối đa 120 ký tự.
2. Mỗi lúc máy POS chỉ có một khoản thu (`409 POS_BUSY`). Khoản thu có mã ngẫu nhiên 12 ký tự hex (`SecureRandom`), dùng một lần và hết hạn sau 2 phút. Ứng dụng điện thoại không mở được lượt chờ thẻ ở máy POS (`403 POS_WAIT_BY_CHARGE`).
3. PIN Ví chỉ đi qua `POST /api/simulator/pos-pay`: chỉ nhận từ máy chủ (loopback), chỉ nhận thân `application/json` nên trang web khác không gửi thay được. PIN đi kèm mã khoản thu đang hiện trên máy; khoản thu vừa đổi thì bị từ chối (`409 CHARGE_CHANGED`). Trang của cán bộ không bao giờ thấy PIN; trang máy POS không thấy số dư. Mảng byte PIN được xóa sau mỗi lần dùng, trang máy POS cũng xóa PIN đã gõ khi gửi, khi đổi khoản thu hoặc khi thẻ rời máy.
4. Thẻ phải đang nằm trên máy POS (`409 CARD_NOT_ON_POS`); thẻ áp vào điện thoại không trả được. Thẻ bị thu hồi hoặc hết hạn bị từ chối (`403 CARD_NOT_ACTIVE`).
5. Máy chủ tự trừ tiền trên chip: chọn applet ví, xác thực PIN Ví trên thẻ, đọc số dư (`409 INSUFFICIENT_FUNDS` nếu không đủ), gửi `INS 0x41` với thời điểm chip tăng dần, và chỉ ghi nhận khi biên lai RSA 13 byte khớp khóa ví đã đăng ký của chính sinh viên. Biên lai sai khóa thì khoản thu bị từ chối, không ghi giao dịch, ghi nhật ký `POS_RECEIPT_INVALID`.
6. Sai PIN Ví 3 lần, hoặc ví trên thẻ bị khóa, thì khoản thu đóng lại (`REJECTED`) và không thử tiếp được.
7. Trả xong, thẻ được rút khỏi máy POS: cùng một lần đặt thẻ không trả được khoản thu sau, và gửi lại yêu cầu cũ thì bị từ chối (`409 NO_POS_CHARGE`).
8. Mất phản hồi sau khi đã gửi lệnh trừ tiền: khoản thu chuyển sang `UNKNOWN`, không ghi nhận thanh toán và không cho trả lại. Máy chủ cố ý không đối soát qua nhật ký chip (`INS 0x33`) vì nhật ký không có chữ ký, thẻ giả có thể dựng ra để được tính là "đã trả".
9. Nhật ký kiểm toán: `POS_CHARGE_STARTED`, `POS_CHARGE_CANCELLED`, `POS_CHARGE_PAID`, `POS_CHARGE_REJECTED`, `POS_RECEIPT_INVALID`, `POS_CHARGE_UNKNOWN`. Sao kê ví ghi đối tác là tên đơn vị thu và mã giao dịch.

## Giới hạn còn lại

### Đường truyền và tự dò máy chủ cầu nối

1. Điện thoại chỉ nói chuyện với `BridgeServer` qua HTTPS cổng 8443. Máy chủ tự tạo chứng chỉ (`bridge-server/data/bridge-tls.p12`, RSA 2048), bản build ứng dụng nhúng đúng chứng chỉ đó và `BridgeTrust` từ chối mọi chứng chỉ khác, nên nghe lén hoặc giả làm cầu nối trên Wi-Fi không lấy được PIN hay `studentToken`. HTTP thuần bị chặn trong `network_security_config.xml`; cổng 8080 chỉ mở cho Web Console trên chính máy chủ (`127.0.0.1`).
2. Khóa riêng của chứng chỉ nằm trong tệp `bridge-tls.p12`. Mật khẩu tệp sinh ngẫu nhiên, lưu trong `bridge-tls.pass` sau khi được Windows mã hóa (DPAPI) theo tài khoản đang đăng nhập, nên chép thư mục `bridge-server/data` sang máy hoặc tài khoản khác không mở được khóa. Phần mềm chạy bằng chính tài khoản đó, hoặc quản trị viên của máy, vẫn lấy được khóa và giả được máy chủ. Máy chủ và lệnh build ứng dụng phải chạy cùng một tài khoản Windows. Chưa có cơ chế đổi chứng chỉ từ xa: mất khóa mà không có bản dự phòng thì phải build và cài lại ứng dụng. Tạo bản dự phòng bằng `java bridge-server/src/BridgeTls.java export <tệp .p12>`, khôi phục trên máy khác bằng `import` thay cho `export`, đều chạy từ thư mục gốc của dự án. Tệp `bridge-tls.p12` tạo trước khi có `bridge-tls.pass` dùng mật khẩu cũ `smartstudent-bridge`; đổi một lần bằng `java bridge-server/src/BridgeTls.java import bridge-server/data/bridge-tls.p12`, chứng chỉ giữ nguyên.
3. `BridgeFinder` vẫn quét tối đa 254 địa chỉ IPv4 trong mạng LAN (cổng 8443), nhưng chỉ nhận máy chủ có đúng chứng chỉ đã ghim. API vẫn mở cho mọi máy trong mạng LAN qua HTTPS, nên các giới hạn phân quyền bên dưới vẫn còn. Mở Web Console từ máy tính khác thì trình duyệt cảnh báo chứng chỉ tự ký.
4. Điện thoại ở mạng khác (4G, Wi-Fi khác) vào máy chủ qua Tailscale: bản build nhúng địa chỉ cố định của PC từ dòng `bridge.remoteHost` trong `local.properties`, vẫn dùng HTTPS cổng 8443 và chứng chỉ đã ghim. Không mở cổng ra Internet, nhưng mọi thiết bị trong mạng Tailscale đều gọi được API như máy trong mạng LAN. Riêng điểm danh thì không nhận đường này: `/api/attendance/precheck` và `/api/attendance/checkin` trả `403 NOT_ON_CLASS_NETWORK` khi điện thoại không cùng mạng con IPv4 nội bộ với PC chạy máy chủ (`classNetworkOnly`), kể cả khi mã QR hoặc mã 6 số đúng. Nếu đang ngồi trong lớp mà ứng dụng còn nối qua Tailscale, ứng dụng tự tìm máy chủ trên Wi-Fi rồi gửi lại. Cách này chứng tỏ điện thoại ở trong mạng của lớp, chưa chứng tỏ ở trong phòng: Wi-Fi phủ rộng hơn phòng học, và người trong lớp vẫn có thể chuyển tiếp kết nối hoặc điểm danh thay nếu giữ thẻ và PIN của bạn. VPN cấp địa chỉ nội bộ theo dạng mạng con (như ZeroTier) cài trên PC cũng được coi là cùng mạng. Nếu Wi-Fi chia sinh viên và PC vào hai mạng con khác nhau thì sinh viên trong lớp bị từ chối; khi đó dùng điểm phát Wi-Fi từ PC của giảng viên.

### Lỗ hổng xác thực và phân quyền API trên BridgeServer

1. `POST /api/wallet` chưa kiểm tra cửa sổ thời gian của giao dịch. Chip chỉ ký số tiền, số dư và thời điểm, không ký tên đơn vị, nên sinh viên vẫn có thể khai một đơn vị khác nằm trong danh mục cho khoản chi của chính mình.
2. Giới hạn số yêu cầu của `POST /api/auth/challenge` tính theo địa chỉ IP và chỉ nằm trên RAM: nhiều điện thoại sau cùng một NAT dùng chung hạn mức 30 lần/phút, và khởi động lại máy chủ thì đếm lại từ đầu.
3. Quy tắc cấm đặt lại PIN `123456` nằm ở ứng dụng và máy chủ, applet không tự kiểm. Ai cắm thẻ vào đầu đọc riêng và biết PIN vẫn đặt lại được `123456`; muốn chặn trên chip phải nạp CAP mới.
4. `POST /api/library/kiosk-transact` không chọn lại `SmartCampusApplet` ở khối `finally`, để lại phiên PIN đang mở trên đầu đọc sau khi kết thúc thao tác.
5. Chế độ chặn đăng nhập quản trị theo khóa `username|IP` có thể bị lợi dụng để khóa tạm tài khoản quản trị thật nếu dùng chung địa chỉ NAT.
6. Các truy vấn `student_id = ?` trong `DatabaseManager` phân biệt hoa thường không đồng nhất với `LOWER(student_id)` ở một số hàm điểm danh.

### Điểm yếu còn lại trên ứng dụng Android

1. Các lời gọi `getTransientVerifiedPin()`, `EditText`, và chuỗi `String pin` chuyển giữa UI và lớp mạng vẫn có thể tạo bản sao `String` trong heap cho tới khi GC thu hồi (cần chạy lại bộ đo `.hprof` để xác nhận mức độ giảm sau khi bỏ `StringBuilder` và `rawCommandHex` bản rõ).
2. `CryptoManager` dùng 10.000 vòng `PBKDF2WithHmacSHA256` cho mã PIN 6 chữ số (không gian 1 triệu giá trị) và trả về chuỗi rỗng nếu phát sinh ngoại lệ thay vì từ chối thất bại.
3. Các tab Điểm danh, Thư viện và Hồ sơ tự động gửi `INS 0x10` bằng `transientVerifiedPin` mà không hỏi lại PIN hoặc khóa phiên sau thời gian nhàn rỗi hoặc khi đưa ứng dụng ra nền.
4. Xác minh biên lai ví trong `SecurityOptLabFragment` đọc khóa công khai `INS 0x13` trực tiếp từ thẻ thay vì từ máy chủ và không chặn giao dịch khi `rsaVerified` trả về `false`.
5. `BaseSecureActivity` chỉ kiểm tra root và debugger một lần duy nhất cho cả vòng đời tiến trình (`environmentChecked`), dễ bỏ qua debugger hoặc Frida gắn vào sau khi ứng dụng đã mở. Thư mục chia sẻ của `FileProvider` trong `file_paths.xml` còn mở toàn bộ `cache-path` cho chức năng chụp ảnh đã ẩn.

### Mật khẩu quản trị mặc định

1. Tài khoản `admin` / `admin123` dùng được ngay mà không bị ép đổi. Khi triển khai phải đổi mật khẩu này trước khi đưa máy chủ vào mạng, vì ai biết mật khẩu mặc định cũng vào được Web Console với toàn quyền.
2. Tài khoản `dev` / `dev123` cũng dùng được ngay và xem được cấu trúc và nhật ký kỹ thuật của CSDL (PUK, ngày sinh, email, ảnh và khóa QR hiện dạng đã mã hóa; họ tên, lớp, khoa, số dư, giao dịch, điểm danh, mượn sách hiện `***`). Phải đổi mật khẩu hoặc khóa tài khoản này khi triển khai.
3. Vai trò Quản trị vẫn làm được mọi việc của cán bộ khác. Nhật ký kiểm toán nằm chung SQLite, chưa chống sửa.

### Nạp tiền online

1. Cổng thử nghiệm mặc định tắt. Nếu bật tay `sandbox.enabled=true` khi chưa cấu hình ngân hàng, ai biết mã lệnh cũng "thanh toán" được bằng tiền giả và tiền đó vào ví. Khoản tiền giả chưa nạp vào thẻ không nạp được nữa sau khi tắt cổng; số dư đã có trên thẻ từ trước không có tiền thật đảm bảo.
2. Khóa HMAC lưu dạng rõ trong `payment-gateway.properties`, chưa có KeyStore/HSM và chưa có quy trình xoay vòng; người đọc được tệp này giả được thông báo "đã thanh toán".
3. Người chuyển vẫn nên đối chiếu tên chủ tài khoản hiện trong ứng dụng ngân hàng trước khi xác nhận. API token SePay lưu dạng rõ trong `bank.properties`. Mọi đơn vị thu dùng chung một tài khoản nhận.
4. Hoàn tiền làm thủ công: máy chủ chỉ đọc được sao kê nên cán bộ tự chuyển trả rồi nhập mã giao dịch, máy chủ không kiểm được tiền đã chuyển thật hay chưa. Lệnh "Đang đối soát" không hoàn được vì tiền có thể đã nằm trên chip. Sinh viên có thẻ đã thu hồi không đăng nhập được nên chỉ xem được trạng thái hoàn tiền sau khi cấp lại thẻ.
5. Đối soát dựa trên nhật ký chip 10 mục và thời điểm tăng dần. Nếu lệnh "Đang đối soát" đã trôi khỏi nhật ký, lệnh giữ nguyên trạng thái chờ quầy xử lý. Bản ghi đối soát trên đầu đọc PC/SC không có số dư và biên lai (`verified_by_server = 0`).

### Máy POS

1. Khoản thu `UNKNOWN` (mất kết nối khi đang trừ tiền) phải xử lý tay: Tài vụ xem lịch sử ví và nhật ký `POS_CHARGE_UNKNOWN` trước khi thu lại. Nếu chip đã trừ tiền, sao kê trên máy chủ chưa có dòng đó cho tới khi đối soát.
2. Trạng thái máy POS chỉ nằm trên RAM, mất khi khởi động lại máy chủ; chỉ có một máy POS cho cả hệ thống.
3. Máy POS giả lập nằm trên trang ví thẻ ảo của chính máy chủ; ai ngồi trước máy chủ đều nhập PIN được như sinh viên. Máy POS thật cần thiết bị có bàn phím PIN riêng.

### Lưu trữ khóa trên máy chủ và khác biệt của thẻ ảo

1. `smartcard.db` không mã hóa cả tệp: PUK, ngày sinh, email, ảnh và khóa QR điểm danh được niêm phong bằng AES-256-GCM, còn họ tên, lớp, số dư và giao dịch là dạng rõ trong tệp, chỉ được che bằng `***` ở SQL Explorer và bản tải về từ `/api/db/download`. CSDL không lưu PIN của thẻ. Khóa niêm phong nằm cạnh CSDL trong `card-secret.properties`, nên ai đọc được cả thư mục `bridge-server/data` vẫn mở được các dữ liệu này, và mất tệp này thì mọi PUK, ngày sinh, email, ảnh đã lưu không mở được nữa; khóa phát hành lưu dạng tệp `bridge-server/data/issuer-rsa.properties` không qua HSM.
2. Tệp `.eeprom.properties` của thẻ ảo lưu rõ `campus.aesKey`, `campus.rsaPriv` và `wallet.rsaPriv`; ảnh thẻ ảo không mã hóa AES-CTR; `/api/chip/dump` vẫn xuất bản băm SHA-256 có muối của PIN 6 số và PUK 8 số.
3. Không gian PIN 6 chữ số trên chip vật lý cho phép thử ngoại tuyến toàn bộ 1.000.000 khả năng nếu kẻ tấn công đọc được trực tiếp bộ nhớ EEPROM vật lý mà không đi qua applet.
4. Token phiên sinh viên (`2` giờ) và phiên quản trị (`8` giờ trượt) chỉ lưu trên RAM của `BridgeServer` nên mất khi khởi động lại máy chủ.
