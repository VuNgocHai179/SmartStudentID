# Bộ 10 Biểu đồ Phân tích và Thiết kế Bảo mật `SmartStudentID` (Bản tinh gọn cho Slide và Word)

Tài liệu này cung cấp bộ 10 sơ đồ phân tích và thiết kế theo ngôn ngữ kiến trúc và bảo mật phổ thông, lược bỏ tên hàm, mã lệnh thô và đường dẫn kỹ thuật để người đọc theo dõi trực tiếp luồng dữ liệu, vùng tin cậy và cơ chế phòng vệ. Để tải ảnh SVG hoặc PNG độ nét cao chèn vào Word và PowerPoint, mở tệp `docs/an-toan-bao-mat-di-dong/xem-10-bieu-do.html` trên trình duyệt.

## Danh mục tổng hợp 10 biểu đồ

| Số hình | Tên biểu đồ | Loại Mermaid | Đặt ở Slide | Đặt ở Chương Word |
| :---: | :--- | :--- | :---: | :---: |
| Hình 1 | Kiến trúc 3 tầng và 4 Vùng tin cậy | `flowchart TB` | Slide 3 | Chương 1 |
| Hình 2 | Luồng dữ liệu và 6 nhóm mối đe dọa STRIDE | `flowchart LR` | Slide 4 | Chương 2 |
| Hình 3 | Sơ đồ Phân cấp khóa và Mã hóa hai lớp | `flowchart LR` | Slide 8 | Chương 3 và 4 |
| Hình 4 | Vòng đời phiên đăng nhập và Cơ chế tự bảo vệ | `stateDiagram-v2` | Slide 10 | Chương 4 |
| Hình 5 | Luồng Đăng nhập 2 yếu tố, Đổi PIN mặc định và Đăng xuất | `sequenceDiagram` | Slide 9 | Chương 4 |
| Hình 6 | Luồng Lưu hồ sơ bảo mật, Tải ảnh và Đổi PIN an toàn | `sequenceDiagram` | Phụ lục | Chương 4 |
| Hình 7 | Luồng Điểm danh lớp học 5 lớp kiểm tra | `sequenceDiagram` | Slide 11 | Chương 4 |
| Hình 8 | Luồng Ví điện tử cô lập | `sequenceDiagram` | Slide 13 | Chương 4 |
| Hình 9 | Luồng QR Định danh động 30 giây và Chống dùng lại ảnh chụp | `sequenceDiagram` | Slide 12 | Chương 4 |
| Hình 10 | Mô hình Phòng thủ 4 lớp | `flowchart TB` | Slide 16 | Chương 5 và 6 |

---

## Hình 1: Kiến trúc 3 tầng và 4 Vùng tin cậy

Vị trí sử dụng: Slide 3, Chương 1.
Chú thích dưới hình: Hình 1. Kiến trúc triển khai 3 tầng và 4 vùng tin cậy của hệ thống `SmartStudentID`.

An toàn: tách CSDL tập trung về máy chủ nhà trường và chỉ lưu tạm phiên của một sinh viên trên điện thoại, kèm chế độ bộ nhớ tạm khi kho khóa phần cứng gặp lỗi để ứng dụng không bị gián đoạn.
Bảo mật: gỡ hoàn toàn quyền quản trị khỏi điện thoại, áp đặt chống chụp màn hình trên toàn bộ màn hình và hộp thoại, chặn lệnh quản trị gửi từ điện thoại và cô lập ví tiền trên chip bằng tường lửa.

```mermaid
flowchart TB
    subgraph TB1 ["Vùng 1: Thiết bị di động của sinh viên (Không tin cậy)"]
        UI["Ứng dụng Android (4 tab sinh viên)\nChống chụp màn hình, kiểm tra root và gỡ lỗi"]
        CACHE["Kho mã hóa trên điện thoại\nLưu phiên AES-256, băm PIN, dự phòng RAM"]
        UI --> CACHE
    end

    subgraph TB2 ["Vùng 2: Mạng truyền thông (Mạng trường / Internet)"]
        CHAN["Kênh truyền mạng giữa ứng dụng và máy chủ\nChuẩn triển khai: HTTPS/TLS kèm ghim chứng chỉ"]
    end

    subgraph TB3 ["Vùng 3: Máy chủ và Cổng quản trị nhà trường (Tin cậy)"]
        GW["Máy chủ Cầu nối và Cổng Quản trị Web\nXác thực Token, chống phát lại, chặn lệnh đặc quyền"]
        DB[("CSDL Trường học tập trung\nHồ sơ, khóa công khai RSA, nhật ký giao dịch")]
        GW <--> DB
    end

    subgraph TB4 ["Vùng 4: Chip Thẻ thông minh (Tường lửa tách ứng dụng trên chip)"]
        CAMPUS["Phân hệ Thẻ SV (Chip)\nPIN & PUK riêng, hồ sơ AES-128, khóa ký RSA"]
        WALLET["Phân hệ Ví điện tử (Chip)\nPIN ví riêng, số dư nguyên tử, khóa ký RSA riêng"]
    end

    UI <-->|"Dữ liệu phiên và lệnh thẻ"| CHAN
    CHAN <--> GW
    GW <-->|"Đầu đọc thẻ thông minh"| CAMPUS
    GW <-->|"Đầu đọc thẻ thông minh"| WALLET
```

---

## Hình 2: Luồng dữ liệu và 6 nhóm mối đe dọa STRIDE

Vị trí sử dụng: Slide 4, Chương 2.
Chú thích dưới hình: Hình 2. Sơ đồ luồng dữ liệu cấp 1 gắn nhãn 6 nhóm mối đe dọa STRIDE.

An toàn: khoanh vùng vị trí dễ phát sinh lỗi ghi trùng trên CSDL hoặc ngắt kết nối giữa chừng khi ghi bộ nhớ thẻ để đặt giao dịch nguyên tử.
Bảo mật: xác định đủ sáu nhóm đe dọa `[S]` Giả mạo, `[T]` Sửa đổi, `[R]` Chối bỏ, `[I]` Tiết lộ thông tin, `[D]` Từ chối dịch vụ và `[E]` Leo thang đặc quyền trên từng luồng dữ liệu làm đầu vào cho thiết kế bảo mật.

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

---

## Hình 3: Sơ đồ Phân cấp khóa và Mã hóa hai lớp

Vị trí sử dụng: Slide 8, Chương 3 và Chương 4.
Chú thích dưới hình: Hình 3. Sơ đồ phân cấp khóa và cơ chế bọc khóa dữ liệu hai lớp trên điện thoại và chip thẻ.

An toàn: khi sinh viên đổi PIN, chip chỉ bọc lại khóa dữ liệu ngẫu nhiên trong một giao dịch nguyên tử mà không phải giải mã hay ghi đè lại toàn bộ hồ sơ cá nhân.
Bảo mật: khóa dữ liệu không nằm ở dạng rõ cạnh bản mã trên thẻ thật; mỗi thẻ có muối ngẫu nhiên riêng nên hai thẻ cùng PIN vẫn sinh ra hai khóa bọc khác nhau.

```mermaid
flowchart LR
    subgraph AND ["Trên điện thoại Android"]
        HW["Chip bảo mật phần cứng máy\n(Lưu khóa chủ)"] -->|"Bảo vệ tệp phiên"| ESP["Kho mã hóa AES-256\n(Lưu hồ sơ phiên và băm PIN)"]
        UPIN["PIN 6 số sinh viên nhập"] -->|"Băm chậm 10.000 vòng\nkèm muối ngẫu nhiên"| ESP
    end

    subgraph CARD ["Trên Phân hệ Thẻ SV (Chip)"]
        SALT["Muối ngẫu nhiên riêng của thẻ"]
        PINC["PIN thẻ (tối đa 3 lần sai)"] -->|"Sinh khóa bọc từ PIN"| KEK1["Khóa bọc theo PIN"]
        PUKC["PUK riêng của thẻ (tối đa 5 lần sai)"] -->|"Sinh khóa bọc từ PUK"| KEK2["Khóa bọc theo PUK"]
        DEK["Khóa dữ liệu ngẫu nhiên AES-128\n(Chỉ mở trên RAM khi đúng PIN)"]
        KEK1 -->|"Bọc và mở khóa"| DEK
        KEK2 -->|"Khôi phục khi quên PIN"| DEK
        DEK -->|"Mã hóa AES-128 kèm IV ngẫu nhiên mới"| PROF["Hồ sơ cá nhân trên chip"]
        DEK -->|"Bọc khóa ảnh riêng"| AVK["Ảnh chân dung mã hóa luồng"]
    end

    subgraph WALT ["Trên Ví điện tử và Nhà phát hành"]
        IPK["Khóa ký của Nhà phát hành\n(Lưu trên máy chủ)"] -->|"Duyệt lệnh nạp tiền"| WSIGN["Xác minh trên Chip Ví\nbằng khóa công khai phát hành"]
        WRSA["Khóa ký riêng của Chip Ví"] -->|"Ký biên lai 13 byte"| WLOG["Kiểm tra trên Máy chủ"]
    end
```

---

## Hình 4: Vòng đời phiên đăng nhập và Cơ chế tự bảo vệ

Vị trí sử dụng: Slide 10, Chương 4.
Chú thích dưới hình: Hình 4. Biểu đồ trạng thái vòng đời phiên đăng nhập, ép đổi PIN mặc định và tự xóa phiên an toàn.

An toàn: lỗi mất kết nối tạm thời giữ nguyên phiên hợp lệ cho sinh viên; lỗi kho khóa phần cứng tự chuyển sang vùng nhớ RAM tạm mà không làm sập ứng dụng hay ghi file bản rõ.
Bảo mật: thẻ mới bắt buộc đổi PIN mặc định trước khi sử dụng; nhập sai cục bộ 3 lần tự động xóa sạch dữ liệu phiên và hủy quyền truy cập từ máy chủ.

```mermaid
stateDiagram-v2
    [*] --> ChuaDangNhap: Mở ứng dụng lần đầu
    ChuaDangNhap --> DaXacThucThe: Chạm thẻ và xác thực chữ ký RSA thành công
    DaXacThucThe --> ChuaDangNhap: Sai PIN trên chip 3 lần (Khóa thẻ)
    DaXacThucThe --> BatBuocDoiPinMacDinh: Đúng PIN nhưng đang dùng PIN mặc định
    DaXacThucThe --> DangHoatDong: Đúng PIN và đã đổi PIN riêng
    BatBuocDoiPinMacDinh --> DangHoatDong: Đổi PIN trên chip và báo máy chủ thành công

    DangHoatDong --> MoKhoaCucBo: Mở lại ứng dụng ở lần sau
    MoKhoaCucBo --> DangHoatDong: Đúng PIN cục bộ và thẻ vẫn hợp lệ
    MoKhoaCucBo --> TuDongXoaPhien: Sai PIN cục bộ 3 lần liên tiếp
    MoKhoaCucBo --> TuDongXoaPhien: Thẻ bị khóa hoặc thu hồi trên máy chủ
    DangHoatDong --> TuDongXoaPhien: Sinh viên đăng xuất hoặc chạm thẻ khác
    TuDongXoaPhien --> ChuaDangNhap: Xóa bộ nhớ PIN, xóa kho đệm và hủy Token phiên

    state DuPhongKhoKhoa {
        [*] --> MoKhoMaHoa
        MoKhoMaHoa --> ThuMoLai: Lỗi khóa phần cứng lần 1
        ThuMoLai --> ChayTrenRAM: Lỗi lần 2 (Không lưu file thường)
    }
```

---

## Hình 5: Luồng Đăng nhập 2 yếu tố, Đổi PIN mặc định và Đăng xuất

Vị trí sử dụng: Slide 9, Chương 4.
Chú thích dưới hình: Hình 5. Tuần tự xác thực hai yếu tố giữa thẻ và PIN, ép đổi PIN mặc định và hủy phiên khi đăng xuất.

An toàn: chỉ chuyển sang màn hình chính khi thao tác đổi PIN mặc định hoàn tất đồng bộ trên cả chip thẻ lẫn máy chủ nhà trường.
Bảo mật: máy chủ chỉ kiểm tra chữ ký thử thách bằng khóa công khai đã lưu sẵn trong CSDL, không tin khóa do thẻ tự khai báo; dữ liệu PIN nhập vào được xóa khỏi bộ nhớ sau khi gửi và hủy ngay Token phiên lúc đăng xuất.

```mermaid
sequenceDiagram
    autonumber
    actor SV as Sinh viên
    participant APP as Ứng dụng Android
    participant SRV as Máy chủ Cầu nối & CSDL
    participant CHIP as Phân hệ Thẻ SV (Chip)

    SV->>APP: Chạm thẻ và nhập 6 số PIN (Hộp thoại chống chụp)
    APP->>SRV: Xin chuỗi thử thách ngẫu nhiên (1 lần)
    SRV-->>APP: Trả thử thách 16 byte (hiệu lực 60 giây)
    APP->>CHIP: Gửi thử thách xuống thẻ yêu cầu ký số
    CHIP-->>APP: Trả chữ ký số RSA (Từ chối nếu thẻ đang khóa)
    APP->>SRV: Gửi chữ ký đối chiếu khóa công khai trong CSDL
    SRV-->>APP: Xác nhận thẻ thật và cấp Token phiên (2 giờ)

    APP->>CHIP: Gửi mã PIN xác thực (Che giá trị trên log cầu nối)
    CHIP-->>APP: Mở khóa dữ liệu trên RAM và trả kết quả
    APP->>SRV: Kiểm tra trạng thái PIN mặc định của thẻ
    alt Đang dùng PIN mặc định
        SRV-->>APP: Yêu cầu bắt buộc đổi PIN mới
        APP->>SV: Hiện hộp thoại ép đổi PIN (Chặn 123456)
        SV->>APP: Nhập PIN mới
        APP->>CHIP: Cập nhật PIN mới và ký bằng chứng đổi PIN
        APP->>SRV: Gửi bằng chứng xác nhận hoàn tất đổi PIN
    end
    APP->>APP: Lưu hồ sơ vào kho mã hóa và xóa mảng PIN tạm
    SV->>APP: Bấm Đăng xuất
    APP->>APP: Xóa kho đệm trên điện thoại
    APP->>SRV: Gửi yêu cầu hủy Token phiên ngay lập tức
```

---

## Hình 6: Luồng Lưu hồ sơ bảo mật, Tải ảnh và Đổi PIN an toàn

Vị trí sử dụng: Phụ lục kỹ thuật và Chương 4.
Chú thích dưới hình: Hình 6. Quy trình ghi hồ sơ bằng vector khởi tạo ngẫu nhiên, tải ảnh phân mảnh mã hóa và đổi PIN bọc lại khóa dữ liệu.

An toàn: mọi cập nhật dữ liệu hồ sơ, ảnh chân dung và khóa bọc trên bộ nhớ chip đều nằm trong giao dịch nguyên tử, tự khôi phục trạng thái cũ nếu rút thẻ đột ngột.
Bảo mật: chặn hoàn toàn quyền ghi hồ sơ và tải ảnh từ điện thoại; mỗi lần ghi hồ sơ hoặc ảnh mới đều tạo vector ngẫu nhiên mới để chống lộ mẫu dữ liệu giống nhau.

```mermaid
sequenceDiagram
    autonumber
    actor USER as Quản trị viên / Sinh viên
    participant SRV as Máy chủ Cầu nối
    participant CHIP as Phân hệ Thẻ SV (Chip)

    Note over USER,CHIP: Nhánh 1: Quản trị viên ghi hồ sơ (Bị chặn nếu gọi từ điện thoại)
    USER->>SRV: Gửi hồ sơ sinh viên (Phiên Quản trị)
    SRV->>CHIP: Truyền chuỗi hồ sơ xuống chip thẻ
    CHIP->>CHIP: Sinh vector ngẫu nhiên 16 byte mới và mã hóa AES-128
    CHIP->>CHIP: Ghi nguyên tử vào bộ nhớ chip và xóa vùng đệm RAM
    CHIP-->>USER: Hoàn tất ghi hồ sơ

    Note over USER,CHIP: Nhánh 2: Quản trị viên nạp ảnh chân dung nén WebP theo từng mảnh
    loop Từng mảnh 240 byte cho đến hết ảnh
        USER->>SRV: Gửi mảnh ảnh kế tiếp
        SRV->>CHIP: Truyền mảnh ảnh theo vị trí byte
        CHIP->>CHIP: Sinh khóa luồng ngẫu nhiên mới (ở mảnh đầu) và mã hóa
        CHIP->>CHIP: Ghi nguyên tử và xóa vùng đệm tạm
    end

    Note over USER,CHIP: Nhánh 3: Sinh viên đổi mã PIN trên ứng dụng Android
    USER->>SRV: Gửi yêu cầu đổi PIN kèm Token phiên sinh viên
    SRV->>CHIP: Kiểm tra PIN cũ và dẫn xuất khóa bọc từ PIN mới
    CHIP->>CHIP: Bọc lại khóa dữ liệu ngẫu nhiên trong giao dịch nguyên tử
    Note right of CHIP: Toàn bộ bản mã hồ sơ và ảnh cũ giữ nguyên
    CHIP-->>USER: Đổi PIN thành công
```

---

## Hình 7: Luồng Điểm danh lớp học 5 lớp kiểm tra

Vị trí sử dụng: Slide 11, Chương 4.
Chú thích dưới hình: Hình 7. Luồng điểm danh 5 lớp kiểm tra chống điểm danh hộ.

An toàn: kiểm tra ca học còn mở và sinh viên có đăng ký học phần trước khi ghi nhận trên thẻ, đồng thời ràng buộc khóa duy nhất trên CSDL để không ghi trùng hai lần một buổi học.
Bảo mật: mọi bước kiểm tra và xác nhận đều yêu cầu Token phiên hợp lệ của sinh viên, bắt buộc có QR động hoặc OTP 6 số (từ chối chế độ đầu đọc từ điện thoại), giới hạn độ lệch thời gian và xác minh chữ ký số theo từng loại nghiệp vụ.

```mermaid
sequenceDiagram
    autonumber
    actor GV as Giảng viên (Web Console)
    actor SV as Ứng dụng Sinh viên
    participant SRV as Máy chủ Cầu nối & CSDL
    participant CHIP as Phân hệ Thẻ SV (Chip)

    GV->>SRV: Mở ca và hiển thị QR động (hoặc OTP 6 số) trên máy chiếu
    SV->>SRV: Lấy danh sách buổi học đang mở (Kèm Token phiên)
    SRV-->>SV: Trả các ca đã đăng ký (Chỉ mở Quét QR và Nhập OTP)
    SV->>SV: Quét QR động qua Camera hoặc nhập mã 6 số
    SV->>SRV: Gửi yêu cầu kiểm tra điều kiện điểm danh (Kèm Token)
    SRV->>SRV: Kiểm tra ca mở, đăng ký môn, trạng thái thẻ và mã QR/OTP
    Note right of SRV: Từ chối nếu điện thoại gửi chế độ đầu đọc thẻ
    SRV-->>SV: Xác nhận đủ điều kiện và trả mốc thời gian máy chủ

    SV->>CHIP: Gửi mã ca học và thời gian để thẻ ký số xác nhận
    CHIP-->>SV: Trả chữ ký số RSA gắn loại nghiệp vụ điểm danh
    SV->>SRV: Nộp biên lai đã ký số (Kèm Token phiên)
    SRV->>SRV: Kiểm tra hạn thời gian, xác minh chữ ký và ghi chống trùng
    SRV-->>SV: Xác nhận điểm danh thành công
```

---

## Hình 8: Luồng Ví điện tử cô lập

Vị trí sử dụng: Slide 13, Chương 4.
Chú thích dưới hình: Hình 8. Giao dịch thanh toán trên Android và nạp tiền có chữ ký nhà phát hành trên Phân hệ Ví điện tử.

An toàn: kiểm tra số tiền dương, chống tràn số học, giới hạn trần số dư 50 triệu đồng, cập nhật nguyên tử số dư kèm nhật ký và báo "Chưa đồng bộ máy chủ" nếu điện thoại mất mạng.
Bảo mật: tách biệt ví với thẻ sinh viên bằng tường lửa trên chip; mọi giao dịch trừ tiền đều đòi hỏi nhập lại PIN ví riêng; điện thoại không được phép nạp tiền và thẻ vật lý chỉ cộng tiền khi có chữ ký duyệt của nhà phát hành phủ lên thử thách một lần.

```mermaid
sequenceDiagram
    autonumber
    actor SV as Sinh viên (Android)
    actor ADM as Quản trị (Quầy nạp)
    participant SRV as Máy chủ & CSDL
    participant WAL as Phân hệ Ví điện tử (Chip)

    Note over SV,WAL: Nhánh 1: Thanh toán trên ứng dụng Android
    SV->>WAL: Xác thực PIN ví riêng (Cho phép duy nhất 1 giao dịch)
    WAL-->>SV: Cho phép thực hiện thanh toán
    SV->>WAL: Gửi số tiền cần thanh toán và thời gian
    WAL->>WAL: Kiểm tra đủ số dư, trừ tiền nguyên tử và ký biên lai 13 byte
    WAL-->>SV: Trả biên lai đã ký số
    SV->>SRV: Gửi biên lai thanh toán để cập nhật sao kê CSDL

    Note over ADM,WAL: Nhánh 2: Nạp tiền tại quầy Quản trị trên thẻ vật lý
    ADM->>WAL: Xác thực PIN ví và xin thử thách ngẫu nhiên một lần
    WAL-->>ADM: Trả thử thách 8 byte dùng một lần
    ADM->>SRV: Dùng khóa bí mật nhà phát hành ký duyệt thử thách và số tiền
    SRV-->>ADM: Trả chữ ký duyệt của nhà phát hành
    ADM->>WAL: Gửi số tiền kèm chữ ký duyệt xuống chip ví
    WAL->>WAL: Xác minh chữ ký nhà phát hành, kiểm tra trần 50 triệu và cộng tiền
    WAL-->>ADM: Trả biên lai nạp tiền đã ký số để ghi CSDL
```

---

## Hình 9: Luồng QR Định danh động 30 giây và Chống dùng lại ảnh chụp

Vị trí sử dụng: Slide 12, Chương 4.
Chú thích dưới hình: Hình 9. Cơ chế tạo mã QR định danh đổi mỗi 30 giây và kiểm soát chống phát lại mã trên máy chủ.

An toàn: đối chiếu thẻ đang đặt trên đầu đọc trùng khớp mã sinh viên của phiên đang mở trước khi cấp mã QR, tránh xuất nhầm danh tính giữa hai sinh viên.
Bảo mật: hộp thoại QR bật cờ chống chụp màn hình và tự khôi phục bảo vệ cho toàn ứng dụng khi đóng; mã QR đính kèm số ngẫu nhiên một lần và chữ ký số của thẻ, máy chủ lưu lại các mã đã quét để từ chối nếu ảnh chụp bị dùng lại.

```mermaid
sequenceDiagram
    autonumber
    actor SV as Ứng dụng Sinh viên
    participant CHIP as Phân hệ Thẻ SV (Chip)
    actor CB as Cán bộ kiểm tra (Web Console)
    participant SRV as Máy chủ & CSDL

    Note over SV,CHIP: Hộp thoại bật chống chụp màn hình, tự làm mới mỗi 30 giây
    SV->>SV: Kiểm tra thẻ khớp chủ phiên và sinh số ngẫu nhiên 4 byte
    SV->>CHIP: Ký số RSA lên mã sinh viên, thời gian và số ngẫu nhiên
    CHIP-->>SV: Trả chữ ký số
    SV->>SV: Kết xuất mã QR định danh động hiển thị trên màn hình

    CB->>SRV: Quét và gửi mã QR lên máy chủ xác minh (Phiên Quản trị)
    SRV->>SRV: Kiểm tra thời hạn (120 giây), trạng thái thẻ và chữ ký RSA
    SRV->>SRV: Kiểm tra số ngẫu nhiên trong danh sách đã sử dụng
    alt Mã đã từng được quét trước đó
        SRV-->>CB: Từ chối vì phát hiện mã bị phát lại
    else Hợp lệ lần đầu
        SRV-->>CB: Đánh dấu đã dùng và xác nhận đúng sinh viên
    end
```

---

## Hình 10: Mô hình Phòng thủ 4 lớp

Vị trí sử dụng: Slide 16, Chương 5 và Chương 6.
Chú thích dưới hình: Hình 10. Kiến trúc phòng thủ 4 lớp của hệ thống SmartStudentID và hướng hoàn thiện khi triển khai thực tế.

An toàn: thể hiện khả năng chịu lỗi nối tiếp giữa các tầng (mất mạng giữ phiên, lỗi kho khóa chuyển chạy trên RAM, gián đoạn thẻ hoàn tác giao dịch).
Bảo mật: chứng minh chiều sâu phòng thủ bốn lớp kết hợp các kiểm thử tự động đã đạt (115/115 ca cầu nối và 38/38 ca Android) cùng các hạng mục nâng cấp khi triển khai thực tế.

```mermaid
flowchart TB
    L1["Lớp 1: Mạng truyền thông\nCơ chế bảo vệ: Không mở CORS, tắt chuyển hướng tự động\nHướng mở rộng: Bật HTTPS/TLS kèm ghim chứng chỉ máy chủ"]
    L2["Lớp 2: Ứng dụng Android (38/38 ca kiểm thử đạt)\nCơ chế bảo vệ: Kho AES-256, chống sao lưu Android 12+, làm rối mã R8, chặn root/gỡ lỗi,\nchống chụp mọi hộp thoại và bản release, nhập PIN bằng mảng ký tự xóa 0\nHướng mở rộng: Bỏ hẳn chuỗi tạm ở màn đổi PIN và kiểm tra gỡ lỗi định kỳ"]
    L3["Lớp 3: Máy chủ Cầu nối và CSDL (115/115 ca kiểm thử đạt)\nCơ chế bảo vệ: Xác thực RSA theo CSDL, băm Admin 120k vòng, che PIN trên log, SQL chỉ đọc,\nToken cho điểm danh, khóa đầu đọc và chặn ghi hồ sơ từ điện thoại\nHướng mở rộng: Thêm Token cho ghi sao kê ví, kiểm tra sở hữu sách, mã hóa PUK"]
    L4["Lớp 4: Chip Thẻ thông minh (Nền tin cậy cuối)\nCơ chế bảo vệ: Tường lửa tách thẻ và ví, bọc khóa hai lớp, giao dịch nguyên tử, ký duyệt nạp tiền\nHướng mở rộng: Nâng cấp khóa RSA lên 2048-bit trên chip thế hệ mới"]

    L1 --> L2 --> L3 --> L4
```
