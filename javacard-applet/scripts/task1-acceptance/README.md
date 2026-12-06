# Acceptance bổ sung — Task 1 PIN-derived AES

## Chạy trên JCIDE

Dùng CAP của package smartstudent và simulator kiểm thử riêng; script 08 cần cài thêm CAP bankwallet. Mở từng file .scr trong Debug Shell hoặc dán các lệnh theo thứ tự. Dòng bắt đầu bằng // là kết quả mong đợi. Nếu runner dừng ở status word khác 9000, tiếp tục từng lệnh sau khi đã đối chiếu lỗi dự kiến. Ghi model simulator, chế độ transport, bản CAP và log đầy đủ. Ngày 2026-12-04, 01–05 và 08 đạt trên simulator `jcvm_Default.exe` (JCVM:Standard 3.0.5) của JCIDE, giao thức T=1, với hai CAP build từ mã nguồn chỉ nhận PIN đúng 6 byte. Nếu CAP đang nạp trong JCIDE được build trước ngày này, cần build và nạp lại. Sau lần chạy đó, bankwallet đổi sang yêu cầu PIN cho từng giao dịch (08 có thêm hai lệnh) và smartstudent bỏ chức năng cửa lab: INS 32 chỉ còn trả sách, P1=02 trả 6A86, byte thứ 5 của INS 30 luôn là 00. Cùng ngày, 01–05 và 08 đạt lại với hai CAP mới, gửi lệnh thẳng tới jcvm_Default.exe. Cần build và nạp lại cả hai CAP trong JCIDE; chưa chạy qua giao diện JCIDE. 06 và 07 chưa chạy với gián đoạn nguồn thật. Chưa có kết quả trên thẻ thật. Ngày 2026-12-06, smartstudent chuyển sang IV ngẫu nhiên cho hồ sơ (raw = IV 16 byte‖ciphertext, hồ sơ tối đa 239 byte) và các script 02–07 cùng task1-pin-aes.scr đã được sửa theo. Các script này chưa chạy lại trên JCIDE với CAP mới; kết quả ngày 2026-12-04 ở trên không còn áp dụng cho 02–05.

| Script | Trạng thái đầu | Điều kiện đạt |
|---|---|---|
| 01-empty-profile.scr | Instance mới, PIN 123456, chưa có hồ sơ | Lệnh đổi PIN thừa một byte, PIN mới 4 số hoặc 8 số đều trả 6700 và giữ PIN cũ. VERIFY 4 số hoặc 8 số trả 6700 và không mất lượt thử. Đổi sang 012345 thành công. Cả hai chế độ đọc hồ sơ trống trả 6A83. PIN cũ trả 63C2, PIN mới đọc được hồ sơ abc sau lần ghi đầu tiên. |
| 02-padding-max-puk.scr | Instance mới, PIN 123456 | So từng byte plaintext. Dữ liệu raw là IV 16 byte ngẫu nhiên rồi tới ciphertext, nên các cặp plaintext/raw là 15/32, 16/48, 17/48, 239/256. SET 240 và 241 byte trả 6700, giữ nguyên plaintext và raw. Đổi PIN giữ nguyên 239 byte plaintext và cả ciphertext, vì khóa dữ liệu (DEK) chỉ được bọc lại bằng khóa dẫn xuất từ PIN mới. |
| 02-padding-max-puk.scr, phần PUK | Tiếp tục ngay trong script với PIN 012345; PUK của thẻ được đặt một lần bằng INS 0x16 sau VERIFY (thẻ chưa có PUK trả 6985 cho 0x12) | Ngay sau PUK sai trong phiên đã xác thực, raw vẫn bằng C1 và plaintext đọc được. Khi đã khóa, PUK sai trả 63C4 (còn 4/5 lần), giữ nguyên C1 và plaintext trả 6982. PUK đúng yêu cầu VERIFY lại. Sau VERIFY với PIN mặc định, đọc toàn bộ plaintext cũ và raw trùng C0. |
| 03-salt-instance.scr | Hai lần cài độc lập A và B, cùng CAP, cùng AID trên hai môi trường giả lập riêng hoặc hai lần cấp mới | Cùng PIN 123456 và plaintext abc. Hai lần GET raw trong mỗi instance giống nhau. Ciphertext giữa A và B khác nhau. Nếu quan sát trực tiếp được pinSalt bằng debugger, có thể đối chiếu hai mảng 16 byte trên fixture kiểm thử. Khi chỉ chạy APDU, đây là kiểm tra hiệu ứng của salt; vì mỗi lần SET có IV ngẫu nhiên, raw giữa A và B cũng khác nhau ngay cả khi không có salt. |
| 04-persistent-before.scr rồi 05-persistent-after.scr | 04 chạy trên instance mới. 05 chạy trên chính instance đó sau reset giữ NVM | Lưu PRE là toàn bộ 256 byte raw (IV và ciphertext) từ 04. Sau reset, 6982 trước xác thực, PIN 123456 thất bại, PIN 012345 thành công, plaintext giữ nguyên và ciphertext khớp PRE. |
| 04 rồi 06-rollback-trigger.scr và 07-rollback-after.scr | Một instance thử mới và có phương tiện tạo gián đoạn trước commit | Trigger đổi 012345 sang 654321. Sau gián đoạn và reset giữ NVM, chỉ PIN 012345 xác thực được và hồ sơ giữ đúng plaintext cùng PRE. Xem điều kiện bên dưới. |
| 08-business-regression.scr | Instance mới dùng riêng cho hồi quy | Trên SmartCampusApplet kiểm tra INS 13, 14, 22, 23, 30, 31, 32, 33 và INS 42 bị từ chối 6D00. Trên BankWalletApplet kiểm tra INS 13, 33, 40, 41, 42. Mỗi lần nạp hoặc thanh toán cần một lần VERIFY PIN ví riêng: lệnh thanh toán ngay sau lần nạp trả 6982, VERIFY lại rồi mới trả 9000. INS 32 với P1=02 trả 6A86 và không ghi log. Giao dịch bị từ chối 6985 không dùng mất lần VERIFY. Đối chiếu dữ liệu trả về, quyền, số dư, mã sách, chữ ký và log. Trước khi xác thực PIN, INS 13 P1=00 trả 6982, INS 14 dưới 16 byte trả 6700 và trên 16 byte trả 6982. Script tạo RSA key mới và thay đổi dữ liệu demo. |

Trong 02, 04, 05 và 07, plaintext dài 239 byte là dãy hex từ 00 đến EE (dài nhất thẻ nhận, vì IV 16 byte cộng hồ sơ đã padding phải vừa 256 byte). GET raw dùng Le=00 để yêu cầu tối đa 256 byte với short APDU. Khi đối chiếu C0, C1 và PRE, so toàn bộ dữ liệu phản hồi, bỏ hai byte status word. Reset giữ NVM phải giữ nguyên instance đã cài. Deselect/reselect chỉ kiểm tra kết thúc phiên. Nếu JCIDE Restart tạo mới thẻ hoặc tự cài lại CAP, ghi trạng thái reset persistent là chưa kiểm chứng.

## Rollback trên applet chính

Chỉ chạy 06 khi debugger, simulator hoặc thẻ thử cho phép gây tear/abort thực sự trên chính CAP đang kiểm thử và bảo toàn NVM. Điểm kiểm tra nằm sau các lần cập nhật persistent, ngay trước JCSystem.commitTransaction() trong replacePinAndReencryptProfile. Với breakpoint, cần xác nhận transaction đang mở và dùng cơ chế gián đoạn có khả năng phục hồi transaction. Tạm dừng debugger hay terminate phiên rồi cài lại CAP chưa đủ chứng minh rollback.

Lưu vị trí gián đoạn và log reset trước khi chạy 07. Nếu 06 trả 9000 hoặc xác định commit đã hoàn tất, lần chạy đó chỉ là đối chứng commit. Nếu thiếu phương tiện gián đoạn hoặc không xác định được commit đã xảy ra hay chưa, ghi chưa kiểm chứng rollback. Payload sai hoặc PUK sai dừng trước transaction, nên chỉ kiểm tra bảo toàn dữ liệu lúc từ chối lệnh.

## Đối chiếu hồi quy nghiệp vụ

INS 33 trả số mục ở byte đầu, tiếp theo là các mục 7 byte theo thứ tự mới nhất trước. Mỗi applet có log riêng.

SmartCampusApplet, 22 byte:

```text
03
03 02 05 67 21 00 20
02 02 05 67 21 00 10
01 01 01 67 21 00 00
```

BankWalletApplet, 15 byte:

```text
02
06 00 41 67 21 00 50
05 00 40 67 21 00 40
```

Với INS 14, 31 và 32, kiểm tra chữ ký RSA-1024 SHA-1/PKCS#1 v1.5 bằng modulus N và exponent E do INS 13 của SmartCampusApplet trả. Với INS 14, dữ liệu ký là chính payload lệnh. Với INS 31 và 32, dữ liệu ký là INS || P1 || payload (ví dụ 31 02 || payload khi mượn sách, 32 01 || payload khi trả sách), để chữ ký của loại này không dùng được cho loại khác. Với INS 40 và 41, dùng modulus W của BankWalletApplet; dữ liệu ký là INS || amount[4] || newBalance[4] || timestamp[4], theo big-endian. Hai thông điệp ký của fixture:

```text
40 00 00 03 E8 00 07 A5 08 67 21 00 40
41 00 00 01 90 00 07 A3 78 67 21 00 50
```

## Chẩn đoán nếu ca lớn lỗi

Nếu SET 239 byte trả 6700 trên transport nhận nhiều khối, kiểm tra số byte đợt đầu của setIncomingAndReceive() so với getIncomingLength(). Applet hiện chỉ nhận một đợt. Cách sửa đề xuất là gom đủ payload hợp lệ qua receiveBytes() vào scratch trước khi padding. Nếu SET và GET plaintext thành công nhưng GET raw 256 byte lỗi trên runtime có buffer APDU nhỏ, kiểm tra nhánh raw đang chép cả ciphertext vào buffer. Cách sửa đề xuất là gửi mảng ciphertext qua sendBytesLong() và giữ Le/payload/SW hiện hành. Chỉ áp dụng sau khi tái hiện nguyên nhân trên runtime.

