# Kế hoạch kiểm thử (Test Plan) — Đề tài 17

## 1. Mục tiêu & Phạm vi
Kiểm chứng tự động bằng `pytest` toàn bộ luồng hoạt động đúng (Positive) và các kịch bản tấn công/lỗi bắt buộc (Negative) cho cả 2 chế độ bọc khóa **X25519+HKDF-SHA256** và **RSA-3072-OAEP-SHA256**.

## 2. Danh sách Test Case Dương (`tests/test_positive.py`)

| Mã TC | Mô tả | Chế độ | Kết quả mong đợi |
|---|---|---|---|
| `TC-POS-01` | Mã hóa & giải mã tệp mẫu với 1 người nhận | X25519+HKDF | Thành công, SHA-256 tệp giải mã khớp tệp gốc |
| `TC-POS-02` | Mã hóa & giải mã tệp mẫu với 1 người nhận | RSA-3072-OAEP | Thành công, SHA-256 tệp giải mã khớp tệp gốc |
| `TC-POS-03` | Mã hóa & giải mã cho 5 người nhận cùng lúc (`r1..r5`) | X25519+HKDF | Cả 5 người đều giải mã đúng, khớp SHA-256 |
| `TC-POS-04` | Mã hóa & giải mã cho 5 người nhận cùng lúc (`r1..r5`) | RSA-3072-OAEP | Cả 5 người đều giải mã đúng, khớp SHA-256 |

## 3. Danh sách Test Case Âm (`tests/test_negative.py`)

| Mã TC | Kịch bản lỗi / tấn công | Mã lỗi mong đợi | Kiểm tra phụ |
|---|---|---|---|
| `TC-NEG-01` | Giải mã bằng **sai khóa riêng tư** | `ERR_WRONG_KEY` | Không tạo tệp đích / xóa `.tmp` |
| `TC-NEG-02` | **Sửa 1 bit ciphertext** trong gói `.hfc` | `ERR_AUTH_TAG_OR_AAD` | Không tạo tệp đích |
| `TC-NEG-03` | **Sửa Header / AAD** sau khi mã hóa | `ERR_AUTH_TAG_OR_AAD` hoặc `ERR_SIGNATURE_INVALID` | Không tạo tệp đích |
| `TC-NEG-04` | **Phát lại gói tin cũ** (cùng `sender_id`, `msg_id`) | `ERR_REPLAY_DETECTED` | Lần 1 thành công, lần 2 bị chặn |
| `TC-NEG-05` | **Cắt cụt đuôi gói** `.hfc` | `ERR_TRUNCATED_PACKET` | Chặn ngay ở bước `unpack_packet()` |
| `TC-NEG-06` | **Giả mạo chữ ký Ed25519** (sai 1 bit hoặc sai khóa xác minh) | `ERR_SIGNATURE_INVALID` | Chặn trước khi mở khóa DEK |
| `TC-NEG-07` | Kiểm tra **log không lộ khóa** (`logs/app.log`) | Pass | Không chứa `PRIVATE KEY`, `dek`, hoặc bản rõ |

## 4. Cấu hình máy đo baseline (Benchmark)
- **Hệ điều hành:** Windows / Linux (ghi chi tiết tự động vào `benchmarks/env_info.json`).
- **Môi trường:** Python 3.14.7 (`.venv`), `cryptography==51.0.1`, `pytest==9.2.0`, `pandas==3.1.2`, `matplotlib==3.11.2`.
- **Dữ liệu mẫu:** 6 tệp sinh từ `samples/generate_samples.py` (`seed=202617`), từ 1 KB đến 100 MB; đối chiếu bằng `samples/hashes.txt`.
- **Số lần lặp đo:** 10–20 lần/cỡ tệp và theo số lượng người nhận (1 → 50), xuất `mean`, `median`, `std` ra CSV.
