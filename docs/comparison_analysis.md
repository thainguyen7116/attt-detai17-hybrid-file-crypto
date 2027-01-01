# Phân tích so sánh hai phương án bọc khóa: X25519+HKDF và RSA-3072-OAEP

Tài liệu này tổng hợp và phân tích kết quả đo thực nghiệm giữa 2 chế độ bọc khóa `DEK` trong hệ mã lai `.hfc`:
- **Chế độ 1 (`x25519`):** Thỏa thuận khóa `X25519 (ECDH)` + dẫn xuất khóa `HKDF-SHA256` + bọc `DEK` bằng `AES-256-GCM`.
- **Chế độ 2 (`rsa`):** Bọc trực tiếp `DEK` bằng `RSA-3072-OAEP-SHA256` (cùng mức an toàn tương đương ~128-bit với `X25519`).

Mọi số liệu dưới đây được trích xuất trực tiếp từ bộ đo thực nghiệm trong thư mục `benchmarks/`:
- Cấu hình máy đo (`benchmarks/env_info.json`): Windows 10 (8 luồng CPU Intel), `Python 3.14.7`, `cryptography==51.0.1`, `OpenSSL 3.5.7`.
- Dữ liệu đo gốc: `benchmarks/results_by_size.csv` (6 cỡ tệp từ `1 KB` đến `100 MB`, lặp 10 lần/mức) và `benchmarks/results_by_recipients.csv` (5 mốc số người nhận `1, 5, 10, 25, 50`, lặp 10 lần/mức).

---

## 1. Bảng so sánh tổng quan theo 4 tiêu chí

| Tiêu chí so sánh | Chế độ 1: `X25519 + HKDF-SHA256` | Chế độ 2: `RSA-3072-OAEP-SHA256` | Nhận xét chính |
| :--- | :--- | :--- | :--- |
| **1. Tốc độ sinh khóa (`keygen`)** | Trung vị **`0,043 ms`** (20 lần đo) | Trung vị **`190,67 ms`**, TB `214,93 ms` (10 lần đo) | `X25519` tạo khóa nhanh hơn **~4.400 lần** vì không phải tìm 2 số nguyên tố lớn 1536-bit như RSA. |
| **2. Tốc độ bọc & mở khóa `DEK`** | - Bọc 50 người: TB **`3,30 ms`**<br>- Mở khóa (1 người): trung vị **`0,072 ms`** | - Bọc 50 người: TB **`3,44 ms`**<br>- Mở khóa (1 người): trung vị **`1,74 – 2,20 ms`** | Tốc độ **bọc** gần ngang nhau (RSA dùng số mũ công khai nhỏ `e = 65537`), nhưng tốc độ **mở khóa** của `X25519` nhanh hơn **~24 – 30 lần**. |
| **3. Kích thước khóa & độ phình gói `.hfc`** | - Khóa công khai: `32 B` (raw)<br>- `enc_dek` / người: **`48 B`**<br>- Overhead 1 người: **`540 B`**<br>- Overhead 50 người: **`10.478 B` (~10,2 KB)** | - Khóa công khai: `384 B` (modulus)<br>- `enc_dek` / người: **`384 B`** (gấp 8 lần)<br>- Overhead 1 người: **`932 B`**<br>- Overhead 50 người: **`32.136 B` (~31,4 KB)** | `X25519` gọn hơn rõ rệt; khi gửi cho 50 người, phần đầu gói `.hfc` của `RSA-3072` nặng hơn **gấp 3,07 lần**. |
| **4. Cách quản lý khóa & tương thích** | Cần sinh thêm 1 cặp khóa tạm (`eph_priv`/`eph_pub`) cho mỗi gói tin và dẫn xuất `KEK` qua `HKDF-SHA256`; chỉ hỗ trợ trên các thư viện/hệ thống hiện đại. | Không cần khóa tạm và không cần `wrap_nonce`; tương thích rộng rãi với các hệ thống PKI/chứng thư doanh nghiệp truyền thống và kiểm tra chéo trực tiếp bằng `openssl pkeyutl`. | `X25519` tối ưu cho hệ thống mới và gửi nhóm đông; `RSA-3072` phù hợp khi cần tương thích ngược với hạ tầng cũ. |

---

## 2. Phân tích chi tiết từng nhóm số liệu thực nghiệm

### 2.1. Tốc độ theo kích thước tệp (`1 KB` → `100 MB`, 1 người nhận)

Trích từ `benchmarks/results_by_size.csv` (mỗi mức lặp 10 lần):

| Cỡ tệp | Chế độ | Bọc khóa & Header (ms) | AES-GCM + Ký Ed25519 (ms) | Đọc/Ghi đĩa I/O (ms) | Tổng thời gian TB (ms) | Overhead (byte) |
| :--- | :--- | :-: | :-: | :-: | :-: | :-: |
| `1 KB` | `x25519` | 0,37 | 0,22 | 1,29 | 1,92 | **541** |
| `1 KB` | `rsa` | 0,20 | 0,10 | 0,37 | 0,68 | **933** |
| `1 MB` | `x25519` | 0,38 | 4,41 | 2,71 | 7,56 | **544** |
| `1 MB` | `rsa` | 0,29 | 4,64 | 1,78 | 6,75 | **936** |
| `10 MB` | `x25519` | 0,44 | 59,87 | 13,05 | 73,41 | **546** |
| `10 MB` | `rsa` | 0,24 | 57,16 | 12,40 | 69,85 | **938** |
| `100 MB` | `x25519` | 0,31 | 568,20 | 2.001,62 | 2.570,17 | **548** |
| `100 MB` | `rsa` | 0,30 | 527,17 | 2.111,68 | 2.639,19 | **940** |

**Nhận xét kỹ thuật (đối chiếu `chart_1_speed_by_size.png` và `chart_2_bottleneck_breakdown.png`):**
- **Điểm nghẽn thực sự nằm ở Disk I/O và AES-GCM, không nằm ở lớp bọc khóa:** Ở cỡ tệp `100 MB`, bước bọc khóa + đóng Header chỉ tốn **`~0,3 ms`** (chưa tới **0,02%** tổng thời gian), trong khi mã hóa `AES-256-GCM` + ký `Ed25519` tốn **`~527 – 568 ms`** (~21%) và đọc/ghi ổ đĩa tốn **`~2.000 – 2.111 ms`** (~78%).
- Điều này chứng minh thiết kế **hệ mã lai (Hybrid)** hoạt động đúng mục tiêu: nhờ chỉ mã hóa nội dung bằng `AES-256-GCM` đúng 1 lần, tổng thời gian xử lý tệp lớn giữa 2 chế độ gần như tương đương nhau (~`2,57 – 2,64 giây` cho tệp `100 MB`).
- Ở cỡ tệp rất nhỏ (`1 KB`, `100 KB`), giá trị trung bình có độ lệch chuẩn cao hơn do biến động bộ nhớ đệm đĩa (OS page cache) ở lần chạy đầu tiên; khi xét giá trị trung vị (`median`), cả hai chế độ đều hoàn tất chỉ trong `0,66 – 3,36 ms`.

---

### 2.2. Tốc độ bọc/mở khóa & độ phình gói tin theo số người nhận (`1` → `50` người)

Trích từ `benchmarks/results_by_recipients.csv` (lặp 10 lần/mức):

| Số người nhận | Bọc `X25519` (ms) | Bọc `RSA-3072` (ms) | Mở khóa 1 người `X25519` (median, ms) | Mở khóa 1 người `RSA-3072` (median, ms) | Overhead `X25519` (byte) | Overhead `RSA-3072` (byte) |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **1** | 0,14 | 0,15 | 0,057 | 1,691 | 540 | 932 |
| **5** | 0,51 | 0,43 | 0,103 | 2,142 | 1.348 | 3.476 |
| **10** | 1,84 | 0,82 | 0,107 | 2,074 | 2.358 | 6.656 |
| **25** | 2,32 | 2,28 | 0,075 | 2,201 | 5.403 | 16.211 |
| **50** | 3,30 | 3,44 | 0,072 | 1,738 | **10.478 (~10,2 KB)** | **32.136 (~31,4 KB)** |

**Nhận xét kỹ thuật (đối chiếu `chart_3_by_recipients.png` và `chart_4_overhead.png`):**
- **Về thời gian bọc khóa (`wrap`):** Cả hai chế độ đều tăng tuyến tính theo số người nhận và đạt mức rất nhanh (~`3,3 – 3,4 ms` cho 50 người). `RSA-3072` bọc khá nhanh vì phép mã hóa công khai dùng số mũ nhỏ `e = 65537`.
- **Về thời gian mở khóa (`unwrap` phía người nhận):** Đây là nơi sự chênh lệch thể hiện rõ nhất. Phép giải mã `RSA-3072` phải lũy thừa với số mũ bí mật `d` dài 3072-bit nên tốn trung vị **`1,69 – 2,20 ms`**, chậm hơn **`X25519`** (`0,057 – 0,107 ms`) từ **20 đến 30 lần**.
- **Về độ phình gói tin (`overhead_bytes`):** Mỗi người nhận thêm vào mảng `recipients` làm Header tăng khoảng **`~202 byte`** với `X25519` (chủ yếu là `enc_dek` 64 ký tự base64 + `wrap_nonce` + `rec_fpr`) nhưng tăng tới **`~637 byte`** với `RSA-3072` (do `enc_dek` 384 byte đổi sang base64 lên tới 512 ký tự). Khi gửi cho 50 người, gói `.hfc` dùng `RSA-3072` phình thêm **`31,4 KB`**, lớn hơn **gấp 3 lần** so với `X25519` (`10,2 KB`).

---

## 3. Kết luận & Khuyến nghị lựa chọn trong thực tế

1. **Nên chọn `X25519 + HKDF-SHA256` làm chế độ mặc định** cho hệ thống trao đổi tệp mới, đặc biệt khi cần tạo khóa thường xuyên, chạy trên thiết bị cấu hình yếu hoặc gửi cho nhóm đông người nhận (vì sinh khóa nhanh hơn ~4.400 lần, mở khóa nhanh hơn ~25–30 lần và overhead nhỏ hơn ~3 lần ở mức 50 người nhận).
2. **Chỉ chọn `RSA-3072-OAEP-SHA256`** khi cần tương thích với hạ tầng khóa/chứng thư RSA sẵn có của cơ quan, doanh nghiệp cũ hoặc cần công cụ truyền thống như `openssl pkeyutl` đọc và giải mã trực tiếp mà không phải triển khai thêm bước dẫn xuất khóa `HKDF`.
3. **Hướng tối ưu tiếp theo:** Vì với tệp lớn (`>= 50 MB`) điểm nghẽn chính nằm ở `Disk I/O` (~78%) và đọc toàn bộ tệp vào RAM, nếu mở rộng cho tệp nhiều GB trong tương lai thì cần chuyển sang cơ chế mã hóa phân mảnh theo luồng (streaming/chunked AEAD).
