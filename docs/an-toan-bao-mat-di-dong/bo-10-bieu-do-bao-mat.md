# Bộ 10 Biểu đồ An toàn và Bảo mật Hệ thống `SmartStudentID`

Tài liệu này tổng hợp 10 biểu đồ tập trung trực diện vào các luồng kiểm soát An toàn (nguyên tử dữ liệu, hoàn tác khi sự cố, dự phòng khi hỏng kho khóa, chống ghi trùng) và Bảo mật (xác thực đa yếu tố, cô lập tường lửa, mã hóa hai lớp, chống phát lại và từ chối truy cập trái phép). Để xuất ảnh SVG hoặc PNG độ nét cao chèn vào Word và PowerPoint, mở tệp `docs/an-toan-bao-mat-di-dong/xem-10-bieu-do.html` trên trình duyệt.

## Danh mục tổng hợp 10 biểu đồ

| Số hình | Tên biểu đồ | Loại Mermaid | Đặt ở Slide | Đặt ở Chương Word |
| :---: | :--- | :--- | :---: | :---: |
| Hình 1 | Kiến trúc 3 tầng và các Cửa kiểm soát An toàn, Bảo mật qua 4 Vùng tin cậy | `flowchart TB` | Slide 3 | Chương 1 |
| Hình 2 | Sơ đồ luồng dữ liệu và 6 nhóm mối đe dọa STRIDE | `flowchart LR` | Slide 4 | Chương 2 |
| Hình 3 | Phân cấp khóa, Mã hóa hai lớp và Bảo toàn dữ liệu khi đổi PIN | `flowchart LR` | Slide 8 | Chương 3 và 4 |
| Hình 4 | Máy trạng thái An toàn và Bảo mật của Phiên đăng nhập | `stateDiagram-v2` | Slide 10 | Chương 4 |
| Hình 5 | Luồng Bảo mật Đăng nhập 2 yếu tố, Chặn thẻ giả và Xóa phiên an toàn | `sequenceDiagram` | Slide 9 | Chương 4 |
| Hình 6 | Luồng An toàn và Bảo mật Lưu dữ liệu, Tải ảnh và Đổi PIN trên Chip | `sequenceDiagram` | Phụ lục | Chương 4 |
| Hình 7 | Luồng Bảo mật Điểm danh 5 lớp (Chống điểm danh hộ và Chống ghi trùng) | `sequenceDiagram` | Slide 11 | Chương 4 |
| Hình 8 | Luồng An toàn Tài chính và Cô lập Ví điện tử trên Chip | `sequenceDiagram` | Slide 13 | Chương 4 |
| Hình 9 | Luồng Chống phát lại cho QR Định danh 30 giây và Biên lai Thư viện | `sequenceDiagram` | Slide 12 | Chương 4 |
| Hình 10 | Kiến trúc Phòng thủ 4 lớp (An toàn chịu lỗi và Bảo mật chiều sâu) | `flowchart TB` | Slide 16 | Chương 5 và 6 |

---

## Hình 1: Kiến trúc 3 tầng và các Cửa kiểm soát An toàn, Bảo mật qua 4 Vùng tin cậy

Vị trí sử dụng: Slide 3, Chương 1.
Chú thích dưới hình: Hình 1. Kiến trúc 3 tầng và các cửa kiểm soát an toàn, bảo mật qua 4 vùng tin cậy.

An toàn: tách CSDL tập trung về máy chủ, giữ trên điện thoại duy nhất phiên của một sinh viên kèm cơ chế chạy trên RAM khi kho khóa gặp lỗi, đảm bảo không mất dữ liệu hoặc xung đột nhiều người dùng.
Bảo mật: kiểm tra môi trường root/gỡ lỗi ngay khi mở ứng dụng, bật chống chụp màn hình mọi hộp thoại, chặn lệnh quản trị gửi từ điện thoại và cô lập hoàn toàn phân hệ ví với thẻ sinh viên bằng tường lửa trên chip.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart TB
    classDef safeNode fill:#ecfdf5,stroke:#059669,color:#064e3b
    classDef secNode fill:#eff6ff,stroke:#0284c7,color:#0c4a6e
    classDef warnNode fill:#fffbeb,stroke:#d97706,color:#78350f
    classDef chipNode fill:#f5f3ff,stroke:#7c3aed,color:#4c1d95

    subgraph TB1 ["Vùng 1: Thiết bị di động (Không tin cậy: nguy cơ root, chụp màn hình, đọc RAM)"]
        GATE_APP["Cửa kiểm soát 1: Kiểm tra môi trường\nChặn root/gỡ lỗi bản phát hành, chống chụp màn hình"]:::secNode
        CACHE["An toàn lưu trữ: Kho mã hóa AES-256\nChỉ giữ 1 phiên, dự phòng RAM nếu lỗi kho khóa"]:::safeNode
        GATE_APP --> CACHE
    end

    subgraph TB2 ["Vùng 2: Kênh truyền mạng Client và Server (Nguy cơ nghe lén MITM)"]
        CHAN["Kiểm soát truyền thông:\nTắt CORS, tắt chuyển hướng tự động\nChuẩn triển khai: HTTPS/TLS kèm ghim chứng chỉ"]:::warnNode
    end

    subgraph TB3 ["Vùng 3: Máy chủ và Cổng quản trị (Vùng tin cậy)"]
        GATE_SRV["Cửa kiểm soát 2: Cổng xác thực & phân quyền\nKiểm tra Token phiên, chữ ký RSA, chống phát lại,\nchặn lệnh quản trị và ghi hồ sơ từ điện thoại"]:::secNode
        DB[("CSDL Trường học tập trung\nKhóa ngoại chặt, chỉ mục chống trùng")]:::safeNode
        GATE_SRV <--> DB
    end

    subgraph TB4 ["Vùng 4: Chip Thẻ thông minh (Tường lửa tách ứng dụng trên chip)"]
        CAMPUS["Phân hệ Thẻ SV (Chip)\nPIN & PUK riêng, khóa dữ liệu AES-128,\ngiao dịch nguyên tử, xóa RAM khi ngắt thẻ"]:::chipNode
        WALLET["Phân hệ Ví điện tử (Chip)\nPIN ví riêng từng giao dịch, khóa RSA riêng,\nchỉ nạp tiền khi có chữ ký duyệt của nhà phát hành"]:::chipNode
    end

    GATE_APP <-->|"Dữ liệu phiên đã xác thực"| CHAN
    CHAN <--> GATE_SRV
    GATE_SRV <-->|"Lệnh thẻ đã lọc quyền"| CAMPUS
    GATE_SRV <-->|"Lệnh ví đã lọc quyền"| WALLET
```

---

## Hình 2: Sơ đồ luồng dữ liệu và 6 nhóm mối đe dọa STRIDE

Vị trí sử dụng: Slide 4, Chương 2.
Chú thích dưới hình: Hình 2. Sơ đồ luồng dữ liệu cấp 1 gắn nhãn 6 nhóm mối đe dọa STRIDE.

An toàn: khoanh vùng hai điểm dễ hư hại dữ liệu nhất là thao tác ghi đồng thời vào CSDL và quá trình ghi bộ nhớ chip khi thẻ bị rút đột ngột.
Bảo mật: định vị đầy đủ sáu nhóm đe dọa `[S]` Giả mạo, `[T]` Sửa đổi, `[R]` Chối bỏ, `[I]` Tiết lộ thông tin, `[D]` Từ chối dịch vụ và `[E]` Leo thang đặc quyền trên toàn hệ thống.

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

---

## Hình 3: Phân cấp khóa, Mã hóa hai lớp và Bảo toàn dữ liệu khi đổi PIN

Vị trí sử dụng: Slide 8, Chương 3 và Chương 4.
Chú thích dưới hình: Hình 3. Sơ đồ phân cấp khóa, mã hóa hai lớp và cơ chế bảo toàn dữ liệu khi đổi PIN.

An toàn: khi đổi PIN, chip chỉ bọc lại khóa dữ liệu ngẫu nhiên trong một giao dịch nguyên tử; bản mã hồ sơ và ảnh giữ nguyên nên tránh rủi ro hỏng dữ liệu cá nhân, đồng thời hỗ trợ khôi phục qua mã PUK riêng nếu quên PIN.
Bảo mật: khóa dữ liệu chỉ giải bọc vào RAM tạm và tự xóa khi ngắt thẻ, không nằm dạng rõ cạnh bản mã trên chip thật; muối ngẫu nhiên riêng giúp hai thẻ trùng PIN vẫn có khóa bọc khác nhau.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart LR
    classDef hwNode fill:#eff6ff,stroke:#0284c7,color:#0c4a6e
    classDef safeNode fill:#ecfdf5,stroke:#059669,color:#064e3b
    classDef chipNode fill:#f5f3ff,stroke:#7c3aed,color:#4c1d95

    subgraph AND ["Bảo mật trên Điện thoại"]
        HW["Chip bảo mật phần cứng máy\n(Khóa chủ không xuất khỏi chip)"]:::hwNode -->|"Bọc tệp lưu trữ"| ESP["Kho mã hóa AES-256\n(Dự phòng RAM nếu hỏng khóa)"]:::safeNode
        UPIN["PIN 6 số sinh viên nhập\n(Xóa sạch sau khi băm)"]:::hwNode -->|"Băm chậm 10.000 vòng\nkèm muối ngẫu nhiên"| ESP
    end

    subgraph CARD ["Bảo mật và An toàn trên Chip Thẻ SV"]
        SALT["Muối ngẫu nhiên riêng từng thẻ"]:::chipNode
        PINC["PIN thẻ (Khóa sau 3 lần sai)"]:::hwNode -->|"Dẫn xuất khóa bọc"| KEK1["Khóa bọc theo PIN"]:::chipNode
        PUKC["PUK riêng từng thẻ (Khóa sau 5 lần sai)"]:::hwNode -->|"Dẫn xuất khóa bọc"| KEK2["Khóa bọc theo PUK"]:::chipNode
        DEK["Khóa dữ liệu ngẫu nhiên AES-128\n(Chỉ mở trên RAM, tự xóa khi ngắt thẻ)"]:::safeNode
        KEK1 -->|"Mở khóa khi dùng và bọc lại khi đổi PIN"| DEK
        KEK2 -->|"An toàn: Khôi phục khi quên PIN"| DEK
        DEK -->|"Mã hóa AES-128 + IV ngẫu nhiên mới"| PROF["Hồ sơ cá nhân\n(Giữ nguyên khi đổi PIN)"]:::safeNode
        DEK -->|"Bọc khóa ảnh + Nonce mới"| AVK["Ảnh chân dung mã hóa luồng"]:::safeNode
    end

    subgraph WALT ["Tách khóa Ví và Nhà phát hành"]
        IPK["Khóa bí mật Nhà phát hành\n(Chỉ nằm trên máy chủ)"]:::hwNode -->|"Ký duyệt từng lệnh nạp tiền"| WSIGN["Xác minh trên Chip Ví\nbằng khóa công khai phát hành"]:::chipNode
        WRSA["Khóa bí mật riêng của Chip Ví"]:::chipNode -->|"Ký biên lai 13 byte"| WLOG["Kiểm tra toàn vẹn trên Máy chủ"]:::safeNode
    end
```

---

## Hình 4: Máy trạng thái An toàn và Bảo mật của Phiên đăng nhập

Vị trí sử dụng: Slide 10, Chương 4.
Chú thích dưới hình: Hình 4. Máy trạng thái kiểm soát an toàn và bảo mật của vòng đời phiên đăng nhập.

An toàn: lỗi mất kết nối tạm thời giữ nguyên phiên hợp lệ, còn lỗi kho khóa phần cứng tự chuyển sang vùng nhớ RAM tạm để ứng dụng không sập và không ghi tệp bản rõ.
Bảo mật: kiểm tra root và gỡ lỗi ở bản phát hành trước khi mở giao diện, ép đổi PIN mặc định trước khi sử dụng, tự xóa sạch dữ liệu sau 3 lần nhập sai cục bộ, khóa thẻ sau 3 lần sai trên chip và hủy ngay Token khi đổi thẻ hoặc đăng xuất.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
stateDiagram-v2
    state "Kiểm tra môi trường" as S_ENV
    state "Chặn khởi chạy" as S_BLOCK
    state "Chưa đăng nhập" as S_IDLE
    state "Đã xác thực thẻ" as S_CARD
    state "Bắt buộc đổi PIN mặc định" as S_FORCE
    state "Đang hoạt động" as S_ACTIVE
    state "Mở khóa cục bộ" as S_LOCK
    state "Tự động xóa phiên" as S_WIPE

    state C_ENV <<choice>>
    state C_PIN <<choice>>
    state C_LOCK <<choice>>

    [*] --> S_ENV: Khởi chạy ứng dụng
    S_ENV --> C_ENV: Đánh giá môi trường
    C_ENV --> S_BLOCK: Phát hiện root hoặc gỡ lỗi ở bản phát hành
    C_ENV --> S_IDLE: Môi trường an toàn (hoặc cảnh báo ở bản thử nghiệm)

    S_IDLE --> S_CARD: Chạm thẻ và xác thực chữ ký RSA thành công
    S_CARD --> C_PIN: Nhập PIN xác thực trên chip
    C_PIN --> S_IDLE: Sai PIN trên chip 3 lần (Khóa thẻ)
    C_PIN --> S_FORCE: Đúng PIN nhưng đang dùng PIN mặc định
    C_PIN --> S_ACTIVE: Đúng PIN và đã có PIN riêng
    S_FORCE --> S_ACTIVE: Đổi PIN đồng bộ trên chip và máy chủ

    S_ACTIVE --> S_LOCK: Mở lại ứng dụng ở lần sau
    S_LOCK --> C_LOCK: Nhập PIN cục bộ và kiểm tra trạng thái thẻ
    C_LOCK --> S_ACTIVE: Đúng PIN cục bộ và thẻ vẫn hợp lệ
    C_LOCK --> S_ACTIVE: Mất kết nối tạm thời (An toàn: giữ phiên hợp lệ)
    C_LOCK --> S_WIPE: Sai PIN cục bộ 3 lần liên tiếp
    C_LOCK --> S_WIPE: Thẻ bị khóa hoặc thu hồi trên máy chủ
    S_ACTIVE --> S_WIPE: Đăng xuất hoặc chạm thẻ sinh viên khác
    S_WIPE --> S_IDLE: Ghi đè 0 mảng PIN, xóa kho đệm và hủy Token phiên

    state "Dự phòng khi lỗi kho khóa" as S_FALLBACK {
        state "Mở kho mã hóa" as F_OPEN
        state "Xóa tệp hỏng và thử lại" as F_RETRY
        state "Chạy tạm trên RAM (Không ghi file thường)" as F_RAM
        [*] --> F_OPEN
        F_OPEN --> F_RETRY: Lỗi kho khóa phần cứng lần 1
        F_RETRY --> F_RAM: Lỗi lần 2 (An toàn: không hạ cấp ra file thường)
    }
```

---

## Hình 5: Luồng Bảo mật Đăng nhập 2 yếu tố, Chặn thẻ giả và Xóa phiên an toàn

Vị trí sử dụng: Slide 9, Chương 4.
Chú thích dưới hình: Hình 5. Luồng xác thực hai yếu tố, chặn thẻ giả, ép đổi PIN mặc định và xóa sạch phiên khi đăng xuất.

An toàn: ép đổi PIN mặc định chỉ mở khóa vào màn hình chính khi cả chip thẻ lẫn máy chủ cùng xác nhận thành công, tránh lệch trạng thái giữa thiết bị và hệ thống.
Bảo mật: chống thẻ giả bằng thử thách 16 byte một lần đối chiếu khóa công khai lưu trong CSDL (không tin khóa do thẻ tự khai), chống nghe lén log bằng che giá trị PIN, bảo vệ hộp thoại chống chụp màn hình và hủy ngay Token cùng xóa mảng PIN về `0` khi đăng xuất.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Sinh viên
    participant APP as Ứng dụng Android (Chống chụp màn hình)
    participant SRV as Máy chủ Cầu nối & CSDL
    participant CHIP as Phân hệ Thẻ SV (Chip)

    Note over SV,CHIP: Giai đoạn 1: Xác thực sở hữu thẻ thật (Chống làm giả thẻ)
    SV->>APP: Chạm thẻ và nhập 6 số PIN vào mảng ký tự tạm
    APP->>SRV: Xin chuỗi thử thách ngẫu nhiên (1 lần, hạn 60 giây)
    SRV-->>APP: Trả thử thách 16 byte
    APP->>CHIP: Yêu cầu ký số RSA lên thử thách
    CHIP-->>APP: Trả chữ ký số (Từ chối ngay nếu thẻ bị khóa)
    APP->>SRV: Gửi chữ ký đối chiếu khóa công khai lưu sẵn trong CSDL
    alt Chữ ký sai hoặc thẻ bị khóa/thu hồi
        SRV-->>APP: Từ chối đăng nhập, không cấp Token phiên
    else Thẻ hợp lệ
        SRV-->>APP: Cấp Token phiên (hiệu lực 2 giờ)
    end

    Note over SV,CHIP: Giai đoạn 2: Xác thực PIN và chống dò mã
    APP->>CHIP: Gửi mã PIN (Che giá trị PIN trên toàn bộ log cầu nối)
    alt Sai PIN đủ 3 lần
        CHIP-->>APP: Khóa thẻ vĩnh viễn cho tới khi mở bằng PUK
    else Đúng PIN
        CHIP-->>APP: Giải bọc khóa dữ liệu vào RAM tạm
        APP->>SRV: Kiểm tra trạng thái PIN mặc định
        alt Vẫn dùng PIN mặc định
            SRV-->>APP: Yêu cầu bắt buộc đổi PIN mới
            APP->>SV: Hộp thoại chống chụp ép đổi PIN (Chặn 123456)
            SV->>APP: Nhập PIN mới
            APP->>CHIP: Đổi PIN nguyên tử và ký bằng chứng đổi PIN
            APP->>SRV: Gửi bằng chứng xác nhận hoàn tất cả hai phía
        end
        APP->>APP: Lưu phiên mã hóa AES-256 và xóa sạch mảng PIN tạm
    end

    Note over SV,CHIP: Giai đoạn 3: Đăng xuất và tự hủy an toàn
    SV->>APP: Bấm Đăng xuất
    APP->>APP: Ghi đè 0 mảng PIN, xóa sạch kho đệm trên điện thoại
    APP->>SRV: Yêu cầu hủy ngay Token phiên hiện tại
```

---

## Hình 6: Luồng An toàn và Bảo mật Lưu dữ liệu, Tải ảnh và Đổi PIN trên Chip

Vị trí sử dụng: Phụ lục kỹ thuật và Chương 4.
Chú thích dưới hình: Hình 6. Cơ chế chặn ghi trái phép, mã hóa ngẫu nhiên mới và giao dịch nguyên tử bảo vệ bộ nhớ chip.

An toàn: toàn bộ thao tác ghi hồ sơ, ghi mảnh ảnh kèm nonce và bọc lại khóa dữ liệu khi đổi PIN đều nằm trong giao dịch nguyên tử, tự động hoàn tác về trạng thái cũ nếu thẻ mất nguồn hoặc bị rút giữa chừng.
Bảo mật: chặn hoàn toàn lệnh ghi hồ sơ và tải ảnh gửi từ điện thoại, tạo vector/nonce ngẫu nhiên mới ở mỗi lần ghi để chống phân tích mẫu dữ liệu, xóa sạch bộ đệm RAM tạm sau khi xử lý.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor USER as Người gửi yêu cầu (Điện thoại / Quản trị)
    participant SRV as Cổng kiểm soát trên Máy chủ
    participant CHIP as Phân hệ Thẻ SV (Chip)

    Note over USER,CHIP: Kiểm soát quyền ghi hồ sơ và ảnh chân dung
    USER->>SRV: Gửi yêu cầu ghi hồ sơ hoặc tải ảnh lên thẻ
    alt Yêu cầu đến từ phiên Sinh viên trên điện thoại
        SRV-->>USER: Chặn ngay (Chỉ Quản trị viên mới được ghi hồ sơ và ảnh)
    else Yêu cầu đến từ phiên Quản trị viên hợp lệ
        SRV->>CHIP: Truyền dữ liệu xuống chip thẻ
        CHIP->>CHIP: Sinh vector hoặc nonce ngẫu nhiên mới và mã hóa AES-128
        CHIP->>CHIP: Mở giao dịch nguyên tử ghi vào bộ nhớ chip
        alt Thẻ bị rút hoặc mất nguồn giữa chừng
            CHIP-->>SRV: Tự động hoàn tác, giữ nguyên dữ liệu hợp lệ trước đó
        else Ghi hoàn tất
            CHIP->>CHIP: Xóa sạch khóa tạm và vùng đệm RAM
            CHIP-->>USER: Xác nhận ghi thành công
        end
    end

    Note over USER,CHIP: Đổi PIN an toàn và bảo toàn hồ sơ cũ
    USER->>SRV: Yêu cầu đổi PIN (Phiên Sinh viên hợp lệ)
    SRV->>CHIP: Kiểm tra PIN cũ trên chip
    alt Sai PIN cũ
        CHIP-->>USER: Trừ lượt thử và khóa khóa tạm trên RAM
    else Đúng PIN cũ
        CHIP->>CHIP: Bọc lại duy nhất khóa dữ liệu theo PIN mới trong giao dịch nguyên tử
        Note right of CHIP: Bản mã hồ sơ và ảnh cũ giữ nguyên, không có nguy cơ hỏng dữ liệu
        CHIP->>CHIP: Xóa khóa tạm và vùng đệm APDU
        CHIP-->>USER: Đổi PIN an toàn thành công
    end
```

---

## Hình 7: Luồng Bảo mật Điểm danh 5 lớp (Chống điểm danh hộ và Chống ghi trùng)

Vị trí sử dụng: Slide 11, Chương 4.
Chú thích dưới hình: Hình 7. Quy trình kiểm soát điểm danh 5 lớp ngăn điểm danh hộ, dùng chéo biên lai và ghi trùng dữ liệu.

An toàn: kiểm tra ca mở và danh sách đăng ký học phần trước khi ghi bộ đếm trên thẻ, kết hợp khóa duy nhất trên CSDL để bảo đảm mỗi sinh viên chỉ ghi nhận đúng một lần cho một buổi học.
Bảo mật: kiểm tra Token phiên ở cả bước kiểm tra trước lẫn bước nộp biên lai, bắt buộc có QR động hoặc OTP 6 số (từ chối chế độ đầu đọc gửi từ điện thoại), giới hạn độ lệch thời gian tối đa 5 phút và xác minh chữ ký RSA gắn riêng loại nghiệp vụ điểm danh.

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

---

## Hình 8: Luồng An toàn Tài chính và Cô lập Ví điện tử trên Chip

Vị trí sử dụng: Slide 13, Chương 4.
Chú thích dưới hình: Hình 8. Kiểm soát an toàn số dư, cô lập tường lửa và xác thực chữ ký hai chiều trên Phân hệ Ví điện tử.

An toàn: chặn số tiền bằng 0 hoặc âm, chống tràn số học, giữ trần số dư 50 triệu đồng, trừ/cộng tiền trong giao dịch nguyên tử và gắn cảnh báo "Chưa đồng bộ máy chủ" khi điện thoại mất mạng.
Bảo mật: tách biệt hoàn toàn khỏi thẻ sinh viên bằng tường lửa trên chip; mọi giao dịch trừ tiền đều đòi hỏi nhập lại PIN ví riêng; chặn mọi lệnh nạp tiền điện thoại gửi thẳng xuống chip; nạp online chỉ ghi vào chip khi cổng thanh toán đã gửi thông báo có chữ ký HMAC, đúng một lần và đúng thẻ của chủ lệnh; thẻ vật lý chỉ nạp khi có chữ ký nhà phát hành phủ lên thử thách một lần.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Sinh viên (Android)
    actor ADM as Quản trị (Quầy nạp)
    participant GW as Cổng thanh toán (thử nghiệm)
    participant SRV as Máy chủ & CSDL
    participant WAL as Phân hệ Ví điện tử (Chip)

    Note over SV,WAL: Luồng 1: Thanh toán an toàn và bảo mật trên điện thoại
    SV->>WAL: Xác thực PIN ví riêng (Cờ cho phép dùng đúng 1 giao dịch)
    alt Sai PIN đủ 3 lần
        WAL-->>SV: Khóa ví, không thực hiện trừ tiền
    else Đúng PIN ví
        SV->>WAL: Gửi số tiền thanh toán và thời gian
        WAL->>WAL: Xóa cờ cho phép ngay, kiểm tra số dương và đủ số dư
        alt Số dư không đủ hoặc số tiền không hợp lệ
            WAL-->>SV: Từ chối, số dư giữ nguyên hoàn toàn
        else Hợp lệ
            WAL->>WAL: Trừ tiền nguyên tử và ký biên lai chuẩn 13 byte
            WAL-->>SV: Trả biên lai đã ký số
            SV->>SRV: Gửi biên lai lưu sao kê CSDL
            alt Điện thoại mất kết nối máy chủ
                SV->>SV: Báo nhãn "Chưa đồng bộ máy chủ", không trừ tiền lần hai
            end
        end
    end

    Note over ADM,WAL: Luồng 2: Chặn lệnh nạp từ điện thoại và Nạp tại quầy có chữ ký Nhà phát hành
    alt Điện thoại gửi thẳng lệnh nạp xuống chip
        SRV-->>SV: Chặn tại cổng kiểm soát máy chủ (chỉ nhà phát hành được ghi tiền)
    else Nạp tiền tại quầy Quản trị trên thẻ vật lý
        ADM->>WAL: Xác thực PIN ví và xin thử thách ngẫu nhiên một lần
        WAL-->>ADM: Trả thử thách 8 byte (Tự xóa sau 1 lần kiểm tra)
        ADM->>SRV: Ký duyệt bằng khóa bí mật nhà phát hành trên thử thách và số tiền
        SRV-->>ADM: Trả chữ ký duyệt phát hành
        ADM->>WAL: Nạp tiền kèm chữ ký duyệt xuống chip ví
        alt Chữ ký duyệt giả hoặc vượt trần 50 triệu
            WAL-->>ADM: Từ chối và hủy thử thách một lần
        else Hợp lệ
            WAL->>WAL: Cộng tiền nguyên tử và ký biên lai nạp tiền lưu CSDL
        end
    end

    Note over SV,WAL: Luồng 3: Nạp online qua cổng thanh toán thử nghiệm
    SV->>SRV: Tạo lệnh nạp bằng phiên sinh viên (số tiền hợp lệ, tối đa 3 lệnh chờ)
    SRV-->>SV: Mã lệnh ngẫu nhiên 12 ký tự, hạn 15 phút
    SV->>GW: Thanh toán trên trang cổng thử nghiệm
    GW->>SRV: Thông báo đã thanh toán kèm chữ ký HMAC và thời điểm
    alt Chữ ký sai, quá hạn, sai số tiền hoặc trùng mã giao dịch
        SRV-->>GW: Từ chối, lệnh giữ nguyên trạng thái
    else Hợp lệ
        SRV->>SRV: Ghi lệnh Đã thanh toán và nhật ký kiểm toán
    end
    SV->>SRV: Đặt đúng thẻ của mình lên đầu đọc, nhập PIN ví, bấm Nạp vào thẻ
    SRV->>WAL: PIN ví, thử thách một lần và lệnh nạp kèm chữ ký nhà phát hành
    alt Mất phản hồi giữa chừng
        SRV->>WAL: Lần sau đọc nhật ký chip để đối soát, không nạp đôi
    else Biên lai hợp lệ
        WAL-->>SRV: Biên lai 13 byte đã ký số
        SRV->>SRV: Đánh dấu Đã nạp và ghi sao kê
    end
```

---

## Hình 9: Luồng Chống phát lại cho QR Định danh 30 giây và Biên lai Thư viện

Vị trí sử dụng: Slide 12, Chương 4.
Chú thích dưới hình: Hình 9. Cơ chế chống phát lại ảnh chụp QR định danh và chống dùng lại biên lai thư viện.

An toàn: đối chiếu đúng chủ thẻ đang đặt trên đầu đọc trước khi cấp mã QR để tránh cấp nhầm danh tính; cập nhật sách trên chip trong giao dịch nguyên tử giới hạn tối đa 5 cuốn.
Bảo mật: hộp thoại QR bật cờ chống chụp màn hình và tự khôi phục bảo vệ cho toàn ứng dụng khi đóng; mã QR đính kèm số ngẫu nhiên một lần có hạn 120 giây, còn biên lai thư viện kiểm tra độ lệch giờ và thứ tự thời gian để từ chối mọi gói tin cũ hoặc dùng chéo loại.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
sequenceDiagram
    autonumber
    actor SV as Ứng dụng Sinh viên
    participant CHIP as Phân hệ Thẻ SV (Chip)
    actor ADM as Quản trị viên (Cổng Web)
    participant SRV as Máy chủ & CSDL

    Note over SV,SRV: Luồng 1: Chống dùng lại ảnh chụp QR định danh 30 giây
    SV->>SV: Bật cờ chống chụp trên hộp thoại và kiểm tra khớp chủ thẻ
    SV->>CHIP: Sinh số ngẫu nhiên 4 byte mới mỗi 30 giây và yêu cầu ký RSA
    CHIP-->>SV: Trả chữ ký số đính kèm vào mã QR động
    ADM->>SRV: Quét mã QR và gửi xác minh qua phiên Quản trị
    SRV->>SRV: Kiểm tra hạn dùng (120 giây), trạng thái thẻ, chữ ký RSA và số ngẫu nhiên
    alt Quá hạn, thẻ bị khóa hoặc số ngẫu nhiên đã từng quét
        SRV-->>ADM: Từ chối ngay vì phát hiện phát lại hoặc hết hạn
    else Hợp lệ lần đầu
        SRV-->>ADM: Đánh dấu số ngẫu nhiên đã dùng và xác nhận hợp lệ
    end

    Note over SV,SRV: Luồng 2: Chống phát lại và chống giả mạo biên lai Thư viện
    ADM->>CHIP: Mượn hoặc trả sách trên Cổng Web Kiosk (giao dịch nguyên tử, tối đa 5 cuốn)
    CHIP-->>ADM: Ký RSA gắn riêng mã loại "Mượn" hoặc "Trả"
    ADM->>SRV: Nộp biên lai cập nhật kho sách
    alt Biên lai quá 5 phút, cũ hơn giao dịch trước hoặc sai mã loại
        SRV-->>ADM: Từ chối biên lai cũ hoặc phát lại
    else Hợp lệ
        SRV-->>ADM: Cập nhật trạng thái sách an toàn vào CSDL
    end
```

---

## Hình 10: Kiến trúc Phòng thủ 4 lớp (An toàn chịu lỗi và Bảo mật chiều sâu)

Vị trí sử dụng: Slide 16, Chương 5 và Chương 6.
Chú thích dưới hình: Hình 10. Kiến trúc phòng thủ 4 lớp phân tách rõ cơ chế An toàn chịu lỗi và Bảo mật chiều sâu.

An toàn: minh họa khả năng giữ toàn vẹn và khôi phục an toàn ở từng lớp khi gặp sự cố mạng, lỗi kho khóa hoặc ngắt kết nối thẻ vật lý.
Bảo mật: chứng minh chiều sâu phòng thủ bốn lớp phối hợp cùng kết quả kiểm thử tự động đã vượt qua (115/115 ca cầu nối và 38/38 ca Android) và định hướng nâng cấp khi triển khai thực tế.

```mermaid
%%{init: {"fontFamily": "'Times New Roman', Times, serif", "themeVariables": {"fontFamily": "'Times New Roman', Times, serif"}, "sequence": {"actorFontFamily": "'Times New Roman', Times, serif", "noteFontFamily": "'Times New Roman', Times, serif", "messageFontFamily": "'Times New Roman', Times, serif"}}}%%
flowchart TB
    classDef threatNode fill:#fef2f2,stroke:#dc2626,stroke-width:2px,color:#7f1d1d
    classDef secNode fill:#ffffff,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef safeNode fill:#ffffff,stroke:#059669,stroke-width:1.5px,color:#064e3b
    classDef coreNode fill:#312e81,stroke:#1e1b4b,stroke-width:2px,color:#ffffff

    ATK["Tác nhân đe dọa & Sự cố vận hành\n(Nghe lén, thẻ giả, thiết bị root, lỗi kho khóa, rút thẻ đột ngột)"]:::threatNode

    subgraph L1 ["Lớp 1: Mạng truyền thông (Vòng bảo vệ ngoài cùng)"]
        L1_SEC["Bảo mật kênh truyền\nChặn CORS, tắt chuyển hướng tự động\nNâng cấp thực tế: HTTPS/TLS ghim chứng chỉ"]:::secNode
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
