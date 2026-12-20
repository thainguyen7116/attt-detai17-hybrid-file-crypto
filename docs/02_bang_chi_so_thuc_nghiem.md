# BẢNG CHỈ SỐ THỰC NGHIỆM VÀ KẾ HOẠCH ĐO LƯỜNG (TUẦN 1)

Tài liệu này quy định các thông số cần đo, cấu hình chạy lặp và định dạng dữ liệu đầu ra (`CSV`) cho Đề tài 17 — *Thiết kế hệ mã lai cho trao đổi tệp có xác thực*.

---

## 1. Danh mục chỉ số thực nghiệm (Metrics)

| Nhóm | Mã chỉ số | Tên chỉ số | Đơn vị | Cách đo / Công thức | Mục đích đánh giá |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Hiệu năng thời gian** | `M1` | Thời gian mã hóa tổng (`enc_total_ms`) | ms | `time.perf_counter()` từ lúc đọc file đến lúc ghi xong `.hfc` | Đánh giá tốc độ tổng thể phía người gửi |
| | `M2` | Thời gian giải mã tổng (`dec_total_ms`) | ms | `time.perf_counter()` từ lúc đọc `.hfc` đến lúc ghi xong file giải mã | Đánh giá tốc độ tổng thể phía người nhận |
| | `M3` | Thời gian bọc/mở khóa (`key_wrap_ms` / `key_unwrap_ms`) | ms | Đo tách riêng bước `X25519+HKDF` hoặc `RSA-OAEP` | So sánh trực tiếp chi phí lớp bất đối xứng giữa 2 phương án |
| | `M4` | Thời gian mã hóa/giải mã AEAD (`aead_ms`) | ms | Đo tách riêng hàm `AESGCM.encrypt()` / `decrypt()` | Tách bạch chi phí mã hóa dữ liệu khỏi bước trao đổi khóa |
| | `M5` | Thời gian đọc/ghi đĩa (`io_ms`) | ms | Đo tổng thời gian đọc tệp đầu vào và ghi tệp đầu ra | Xác định điểm nghẽn I/O khi tệp lớn (50–100 MB) |
| | `M6` | Thông lượng hiệu dụng (`throughput_mbps`) | MB/s | `(file_size_bytes / 1048576) / (total_ms / 1000)` | Đánh giá tốc độ xử lý theo kích thước tệp |
| **Kích thước & Overhead** | `M7` | Kích thước gói mã hóa (`packet_bytes`) | bytes | Kích thước tệp `.hfc` đầu ra | So sánh độ phình dữ liệu |
| | `M8` | Chi phí phụ trội (`overhead_bytes`, `overhead_pct`) | bytes, % | `packet_bytes - orig_bytes` và `(overhead_bytes / orig_bytes) * 100` | Đánh giá mức tăng kích thước khi tăng số người nhận (1→50) |
| **An toàn & Độ tin cậy** | `M9` | Tỷ lệ giải mã đúng (`pos_pass_rate`) | % | `(Số ca dương khớp SHA-256 / Tổng ca dương) * 100` | Yêu cầu đạt **100%** |
| | `M10` | Tỷ lệ chặn lỗi/tấn công (`neg_block_rate`) | % | `(Số ca âm bị từ chối đúng mã lỗi / Tổng ca âm) * 100` | Yêu cầu đạt **100%** trên cả 5 kịch bản lỗi bắt buộc |
| | `M11` | Tỷ lệ rò rỉ bí mật trong log (`secret_leak_count`) | số lần | Quét tự động file log xem có xuất hiện chuỗi hex của `DEK` hoặc private key hay không | Yêu cầu đạt **0** |

---

## 2. Hai kịch bản Benchmark chính

### Kịch bản 1: Thay đổi kích thước tệp (cố định 1 người nhận)
- **Phương án so sánh:** `x25519` (X25519 + HKDF-SHA256) vs. `rsa` (RSA-3072 OAEP-SHA256).
- **Kích thước tệp mẫu (sinh bằng `seed=202617`):** `1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB`.
- **Số lần lặp:**
  - Tệp `1 KB`, `100 KB`, `1 MB`: **20 lần lặp** (bỏ 2 lần warm-up đầu).
  - Tệp `10 MB`, `50 MB`, `100 MB`: **10 lần lặp** (bỏ 1 lần warm-up đầu).
- **Tệp đầu ra:** `benchmarks/results_by_size.csv`.

### Kịch bản 2: Thay đổi số lượng người nhận (cố định tệp 1 MB và tệp 10 KB)
- **Phương án so sánh:** `x25519` vs. `rsa`.
- **Số người nhận:** `1`, `5`, `10`, `25`, `50` người nhận.
- **Số lần lặp:** **15 lần lặp** cho mỗi cấu hình (bỏ 2 lần warm-up).
- **Tệp đầu ra:** `benchmarks/results_by_recipients.csv`.

---

## 3. Cấu trúc chuẩn tệp CSV kết quả

Mọi số liệu đều phải lưu ở dạng thô (từng lần chạy) và dạng tổng hợp (`mean`, `median`, `std`, `min`, `max`):

```csv
scenario,mode,file_size_bytes,recipients,run_idx,enc_total_ms,key_wrap_ms,aead_enc_ms,io_enc_ms,dec_total_ms,key_unwrap_ms,aead_dec_ms,io_dec_ms,packet_bytes,overhead_bytes,sha256_match
```

---

## 4. Thông tin môi trường Baseline bắt buộc ghi nhận khi đo

Khi chạy benchmark ở Tuần 5, script phải tự động xuất kèm tệp `benchmarks/env_info.json` ghi rõ:
- Hệ điều hành & phiên bản (Windows / Linux).
- CPU (tên chip, số nhân, xung nhịp, có hỗ trợ tập lệnh AES-NI hay không).
- Dung lượng RAM và loại ổ cứng (SSD/HDD).
- Phiên bản Python, phiên bản thư viện `cryptography` và phiên bản OpenSSL nền tảng.
- Thời điểm chạy đo và trạng thái máy (đóng ứng dụng nặng, cắm nguồn điện ổn định).
