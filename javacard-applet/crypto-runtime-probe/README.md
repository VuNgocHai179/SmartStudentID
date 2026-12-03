# Java Card Crypto Runtime Probe

Probe độc lập cho JCIDE Simulator. Chỉ dùng dữ liệu giả lập. Mở một solution kiểm thử riêng để giữ phiên baseline hiện có.

- Package Java: cryptoprobe
- Lớp cài đặt: cryptoprobe.CryptoRuntimeProbe
- Package AID: F0 43 52 59 50 54 4F
- Applet AID và instance AID: F0 43 52 59 50 54 4F 01
- Package version: 1.0

## Tạo project và chạy trong JCIDE

1. Tạo solution/project Java Card mới, ví dụ CryptoRuntimeProbe, trong thư mục riêng. Chọn chip pack JAVACOS, system JCRE java_card_kit-2_2_2 và converter FTSAFE/ft222.
2. Chép src/cryptoprobe/CryptoRuntimeProbe.java vào source root của project, giữ nguyên thư mục cryptoprobe. Nếu wizard tạo sẵn một applet mẫu, loại lớp mẫu khỏi cấu hình build của project kiểm thử. Trong cấu hình package và applet, nhập tên lớp, hai AID và phiên bản ở trên.
3. Build tạo CAP. Chọn đúng model simulator đã dùng cho baseline và ghi lại tên model. Bắt đầu phiên debug riêng và để JCIDE nạp/cài CAP. Nếu cài thủ công qua công cụ CAP của JCIDE, dùng đúng Applet AID làm instance AID và để trống install parameters.
4. Mở Debug Shell và gửi từng APDU trong probe.scr theo thứ tự. Có thể chạy theo từng nhóm nếu runner dừng khi gặp SW khác 9000. Với lệnh chỉ có header, nhập bốn byte. Với lệnh có Le, nhập đúng byte cuối của lệnh.
5. Sau nhóm D, reset thẻ giả lập theo chế độ giữ persistent state, SELECT lại rồi chạy CBC và kiểm tra profile như bên dưới. Tránh lệnh Restart tạo thẻ mới hoặc tự cài lại CAP. Nếu không có reset giữ bộ nhớ, ghi kết quả deselect/reselect riêng và để kiểm tra qua reset ở trạng thái chưa xác minh.

## APDU và kết quả mong đợi

Các phản hồi thành công có SW 9000. Các số dung lượng trả về là short big-endian, hiển thị theo byte hex. Hai vector AES dùng plaintext 16 byte 00, IV 16 byte 00 và CBC NoPad. Lệnh CBC cũng giải mã lại và so sánh với plaintext gốc.

| APDU | Kết quả mong đợi |
|---|---|
| 00 A4 04 00 08 F0 43 52 59 50 54 4F 01 00 | SELECT probe, SW 9000 |
| 80 10 00 00 20 | SHA-256 của ASCII abc (61 62 63), 32 byte, BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD |
| 80 11 00 00 14 | SHA-1 của ASCII abc, 20 byte, A9993E364706816ABA3E25717850C26C9CD0D89D |
| 80 12 00 00 10 | 16 byte mỗi lần. Gọi hai lần và đối chiếu. Hai mẫu khác nhau là kiểm tra vận hành cơ bản, chưa chứng minh entropy. |
| 80 23 00 00 04 | 4 byte, dung lượng commit tối đa rồi dung lượng còn lại ngoài transaction. Ghi cả hai giá trị thực tế. |
| 80 20 00 00 | Khởi tạo fixture A. Khóa 16 byte 00, vùng hồ sơ 256 byte 00, độ dài 16 và 15, PIN 11111111. |
| 80 21 00 00 10 | Với khóa A trả 66E94BD4EF8A2C3B884CFA59CA342B2E. Với khóa B gồm 16 byte FF trả A1F6258C877D5FCD8964484538BFC92C. |
| 80 22 00 00 02 | setKey(B) rồi abort. Trả 2 byte dung lượng còn lại đo trước abort. Lệnh CBC kế tiếp phải trả vector A. |
| 80 22 01 00 02 | setKey(B) rồi commit. Trả 2 byte dung lượng còn lại đo trước commit. CBC kế tiếp phải trả vector B. |
| 80 22 02 00 02 | Cập nhật khóa, chép 256 byte bằng Util.arrayCopy, cập nhật OwnerPIN và hai độ dài rồi abort. Trả 2 byte dung lượng còn lại đo trước abort. CBC kế tiếp phải trả vector A và 80 24 00 00 phải trả 9000. |
| 80 22 03 00 02 | Cùng workload 256 byte, theo nhánh commit. Trả 2 byte dung lượng còn lại đo trước commit. CBC kế tiếp phải trả vector B và 80 24 01 00 phải trả 9000. |
| 80 24 00 00 | Xác minh đủ 256 byte, hai độ dài và PIN của fixture A. |
| 80 24 01 00 | Xác minh đủ 256 byte 5A, độ dài ciphertext 256, độ dài plaintext 240, và PIN 22222222 của fixture B. |

Sau nhóm D, reset giữ bộ nhớ và gửi lần lượt SELECT, 80 21 00 00 10 và 80 24 01 00. Kết quả phải là 9000, vector B kèm 9000, và 9000. Không gửi 80 20 giữa reset và kiểm tra vì lệnh đó ghi lại khóa.

## Đọc lỗi và quyết định cho Task 1

SmartCampusApplet hiện dẫn khóa AES bằng SHA-1(salt || PIN) lấy 16 byte đầu, nên cần lệnh 80 11 (SHA-1) và 80 12 (ALG_SECURE_RANDOM) đạt. Nếu 80 12 trả 6F13 thì applet chính không cài được trên runtime đó. SHA-256 chỉ cần khi muốn nâng cấp hàm dẫn khóa.

- 6F13 trên lệnh SHA-256 là CryptoException.NO_SUCH_ALGORITHM. Ghi lại model và SW, kiểm tra đúng AID và đúng runtime, rồi xác minh trên model hoặc thẻ đích có SHA-256. Kết quả SHA-1 được ghi độc lập. Giữ việc triển khai KDF SHA-256 ở trạng thái chờ nếu runtime bắt buộc chưa hỗ trợ.
- 6F1x là CryptoException, với x là reason. 6F2x là TransactionException, trong đó 6F23 là BUFFER_FULL. 6F30 là dữ liệu kiểm tra không khớp. 6985 trước CBC hoặc transaction báo khóa fixture chưa sẵn sàng.
- Dung lượng tối đa theo API chỉ là số tham khảo. Tiêu chí cho thiết kế cập nhật trực tiếp là cả commit và abort workload 256 byte thành công, khóa đổi đúng, và PIN/metadata/toàn bộ vùng 256 byte nhất quán sau mỗi nhánh. Vùng 5A là dữ liệu đại diện cho kích thước ciphertext; CBC được kiểm tra riêng. Khi áp dụng vào applet chính, đo lại với các trường thực tế cần commit.
- Nếu abort giữ khóa B, kiểm tra khóa riêng đã thất bại dù vùng hồ sơ có rollback đúng. Nếu nhận BUFFER_FULL hoặc có trạng thái lệch, thiết kế cập nhật trực tiếp chưa đạt. Xem xét hai slot persistent và commit chuyển slot trong Task 1.
- Abort chủ động và reset sau commit chưa kiểm chứng mất nguồn giữa transaction. Ghi kết quả này riêng khi có phương tiện mô phỏng tear.

## Trạng thái chạy

Đã biên dịch source với API 2.2.2 và chuyển đổi bằng ft222, 0 lỗi và 0 cảnh báo từ converter. Ngày 2026-12-03, toàn bộ probe.scr và bước kiểm tra sau reset đạt trên simulator `jcvm_Default.exe` (JCVM:Standard 3.0.5), giao thức T=1. Dung lượng commit tối đa là 4096 byte (`1000`), workload 256 byte còn lại 3753 byte (`0EA9`), tức dùng 343 byte. Model khác và thẻ thật cần chạy lại.
