# Bảo mật: những gì đã làm và giới hạn còn lại

## Đã làm
- **Khóa AES không nằm cạnh dữ liệu:** hồ sơ được mã bằng khóa dữ liệu (DEK) ngẫu nhiên. DEK được lưu dưới dạng bọc bằng khóa dẫn xuất từ PIN và bằng khóa dẫn xuất từ PUK, nên đổi PIN không phải mã lại hồ sơ.
- **PUK riêng cho từng thẻ:** PUK có 8 chữ số, sinh khi phát hành và nạp vào thẻ bằng INS 0x16 (chỉ nạp được một lần, cần PIN). Thẻ chưa có PUK trả 6985 cho lệnh 0x12. PUK chung 88888888 không còn dùng.
- **Nạp tiền cần chữ ký của đơn vị phát hành:** ví cấp một thử thách 8 byte (INS 0x43). Lệnh nạp INS 0x40 phải mang chữ ký SHA1withRSA của khóa phát hành trên thử thách‖số tiền‖thời điểm. Mỗi thử thách chỉ dùng được một lần.
- **API có xác thực:**
  - Sau thử thách RSA, thẻ sinh viên nhận token phiên; dữ liệu điểm danh, ví và thư viện chỉ xem được bằng token đó và chỉ của chính sinh viên ấy.
  - Điện thoại không được gửi các lệnh 0x12, 0x16, 0x40, 0x43.
  - Bản mã AES thô chỉ trả ra trong phiên PIN hoặc phiên PUK.
  - `/api/apdu` chỉ cho gửi không cần token các lệnh trước đăng nhập: SELECT, đọc khóa công khai (0x13 P1=01/02) và ký thử thách đúng 16 byte (0x14). Mọi lệnh khác cần token của chính sinh viên có thẻ đang cắm.
  - `/api/attendance/active-sessions` và `/api/attendance/precheck` cũng cần token của chính sinh viên.
  - Bridge không gửi header CORS, nên trang web lạ không gọi được API bằng trình duyệt của người dùng.
- **Biên nhận có gắn loại:** chữ ký INS 31/32 phủ INS‖P1‖payload (31 01 điểm danh, 31 02 mượn sách, 32 01 trả sách). Chữ ký mượn không dùng được để báo trả.
- **Không tin khóa thẻ tự khai:** đăng nhập chỉ kiểm chữ ký bằng khóa công khai đã đăng ký trong DB, không dùng khóa đọc từ chính thẻ đang cắm. Thẻ bị khóa PIN hoặc bị admin khóa trả 6983 cho lệnh ký thử thách 0x14.
- **APDU Monitor không hiện PIN/PUK:** dữ liệu các lệnh 0x10, 0x11, 0x12 và 0x16 P1=00 hiện thành `**`, chỉ còn độ dài.
- **Tài khoản admin:**
  - Trang đăng nhập không hiện mật khẩu mặc định.
  - Đăng nhập bằng admin123 phải đổi mật khẩu trước khi dùng console (API trả 403 PASSWORD_CHANGE_REQUIRED); mật khẩu mới không được là admin123.
  - Sai 5 lần liên tiếp cho cùng tên đăng nhập và IP thì bị chặn 5 phút (429).
- **IV ngẫu nhiên cho hồ sơ:** mỗi lần ghi hồ sơ (INS 0x20), applet và thẻ ảo sinh IV 16 byte mới. Dữ liệu raw là IV‖AES-CBC(hồ sơ‖padding), nên hai lần ghi cùng nội dung cho hai bản mã khác nhau. Hồ sơ dài tối đa 239 byte (trước là 240), vì IV và dữ liệu đã padding phải vừa 256 byte. Thẻ ảo đọc được file EEPROM cũ không có IV và giữ nguyên bản mã khi gắn lại cùng thẻ.
- **Biên nhận sách không phát lại được:** `POST /api/books` cần token của chính sinh viên. Thời điểm trong biên nhận phải lệch không quá 300 giây so với giờ máy chủ và mới hơn bản ghi đang có của cuốn sách đó; nếu không, API trả 409 `STALE_RECEIPT` hoặc `REPLAYED_RECEIPT`.
- **Thẻ trắng trên đầu đọc:** khi thẻ đang cắm chưa được cấp cho sinh viên nào, `/api/apdu` từ chối mọi lệnh ngoài nhóm trước đăng nhập (403 `CARD_NOT_ISSUED`), trừ phiên admin.
- **Phản hồi `/api/apdu` không lặp lại PIN:** trường `command` trả về đã che dữ liệu bí mật giống APDU Monitor.
- **`/api/load-scr`** chỉ đọc file nằm trong thư mục scripts; đường dẫn có `..` hoặc đường dẫn tuyệt đối trả 400 `BAD_SCRIPT_PATH`.
- **Đăng xuất hủy token trên bridge:** app gọi `POST /api/auth/student-logout` khi đăng xuất, nên token bị sao chép cũng hết hiệu lực ngay.
- **Android:**
  - FLAG_SECURE bật mặc định (chặn chụp, quay màn hình và ảnh xem trước ở Recent Apps). Màn hồ sơ vẫn có công tắc tắt khi cần chiếu demo.
  - PIN giữ trong bộ nhớ dạng `char[]` và bị ghi đè bằng 0 khi đăng xuất hoặc đổi thẻ. `CryptoManager` xóa mảng PIN, `PBEKeySpec` và khóa thô sau khi dẫn xuất.
  - Kiểm tra môi trường lúc mở app: bản release thoát khi máy đã root hoặc có debugger gắn vào; bản debug và máy ảo chỉ hiện cảnh báo.
  - Khi không mở được kho EncryptedSharedPreferences, app xóa file và thử lại một lần. Nếu vẫn lỗi thì phiên chỉ nằm trong bộ nhớ, không ghi hash PIN hay hồ sơ ra file thường.
  - Giao dịch ví mà máy chủ chưa ghi nhận được báo "Chưa đồng bộ máy chủ" thay vì im lặng.

## Giới hạn còn lại
- **Không có TLS:**
  - Bridge (cổng 8080) dùng HTTP thường trong mạng LAN của phòng học.
  - Token, PIN gửi tới thẻ và dữ liệu hồ sơ có thể bị nghe lén hoặc sửa trên đường truyền.
  - Muốn dùng ngoài phòng lab cần đặt bridge sau HTTPS (reverse proxy có chứng chỉ) và cho app pin chứng chỉ.
- **PIN 6 chữ số:** ai dump được EEPROM của chip có thể thử offline cả 10⁶ PIN để mở DEK. Bộ đếm sai PIN chỉ bảo vệ khi đi qua applet.
- **PUK trong DB:** lưu dạng rõ, chỉ admin xem được, để in cho sinh viên. Lộ DB đồng nghĩa với lộ PUK.
- **Khóa phát hành:** lưu ở `bridge-server/data/issuer-rsa.properties` dạng rõ, không có HSM. Thẻ cũ được nạp khóa công khai này ở lần nạp tiền đầu tiên.
- **Token sinh viên chỉ nằm trong bộ nhớ của bridge** (hết hạn sau 2 giờ). Khởi động lại bridge thì phải xác thực thẻ lại. Đăng xuất chỉ hủy được token khi app gửi được lệnh tới bridge; nếu mất mạng lúc đó, token sống tới khi hết hạn.
- **PIN trên Android vẫn có bản String:** các màn hình nhận PIN từ `EditText` và `getTransientVerifiedPin()` dưới dạng String. Những bản này chỉ biến mất khi bộ dọn rác thu hồi, nên ai dump được bộ nhớ tiến trình vẫn có thể thấy PIN.
- **Phát hiện root và debugger dễ vượt qua** (Magisk ẩn root, hook bằng Frida). Đây chỉ là lớp cản thêm. Bản debug cố ý không chặn.
- **Kho mã hóa trên Android hỏng thì mất phiên:** khi chạy bằng bộ nhớ tạm, đóng app là phải quét thẻ lại.
- **Thẻ ảo:** có DEK ngẫu nhiên giống thẻ thật (đổi PIN không mã lại hồ sơ), nhưng trình giả lập lưu DEK dạng rõ trong file EEPROM của nó. PUK của thẻ ảo lấy từ DB.
- **Ký thử thách trước đăng nhập:** khi thẻ đang cắm và chưa khóa, máy trong LAN vẫn xin được chữ ký trên một thử thách 16 byte tùy chọn. Thử thách đăng nhập do bridge cấp và chỉ dùng một lần, nên chữ ký này không mở được phiên khác; nó chỉ chứng minh thẻ đang có mặt.
- **Bridge nghe trên 0.0.0.0** để điện thoại trong LAN kết nối; kết hợp với không có TLS ở trên.
- **Chặn đăng nhập theo tên + IP:** kẻ tấn công đổi IP vẫn thử tiếp được; kẻ cố ý sai 5 lần có thể chặn tạm admin thật từ cùng IP đó.
