# Mô hình đe dọa (Threat Model) — Đề tài 17: Hệ mã lai có xác thực

## 1. Phạm vi & Giả định tin cậy
- **Mục tiêu bảo vệ:** Đảm bảo tính bí mật, toàn vẹn, xác thực người gửi và chống phát lại khi trao đổi tệp `.hfc` qua kênh mạng không tin cậy.
- **Giả định tin cậy:**
  - Thiết bị của người gửi/nhận không bị nhiễm mã độc (khóa riêng tư `.pem` được giữ bí mật cục bộ).
  - Khóa công khai của người gửi được xác minh ngoại băng thông qua dấu vân tay SHA-256 (`fingerprint`).
  - Các thư viện mật mã chuẩn (`cryptography==51.0.1`, OpenSSL 3.5.7) hoạt động đúng theo chuẩn RFC/NIST.

## 2. Phân tích 7 nguy cơ tấn công & biện pháp phòng chống

| STT | Nguy cơ tấn công | Mô tả | Biện pháp phòng chống | Mã lỗi / Mã test |
|---|---|---|---|---|
| 1 | **Nghe lén (Eavesdropping)** | Kẻ tấn công thu thập gói `.hfc` trên đường truyền để đọc nội dung tệp gốc. | Mã hóa nội dung bằng **AES-256-GCM** với khóa DEK 32 byte ngẫu nhiên (`os.urandom()`). | Không có khóa → `ERR_WRONG_KEY` |
| 2 | **Sửa đổi bản mã (Ciphertext Tampering)** | Kẻ tấn công sửa 1 bit bất kỳ trong phần `CIPHERTEXT` hoặc `GCM_TAG`. | **AES-256-GCM** xác thực tag 16 byte; sai tag lập tức hủy bỏ tệp tạm `.tmp` và báo lỗi. | `ERR_AUTH_TAG_OR_AAD` / `TC-NEG-02` |
| 3 | **Sửa đổi siêu dữ liệu (AAD / Header Tampering)** | Sửa `sender_id`, `msg_id`, `orig_filename`, `eph_pub` hoặc danh sách `recipients[]` trong Header. | Toàn bộ `HEADER_JSON` được đưa vào **AAD** của AES-256-GCM và nằm trong phạm vi ký số **Ed25519**. | `ERR_AUTH_TAG_OR_AAD` hoặc `ERR_SIGNATURE_INVALID` / `TC-NEG-03` |
| 4 | **Giả mạo người gửi (Spoofing / Forgery)** | Kẻ tấn công tự tạo gói tin giả mạo `sender_id` của người gửi hợp lệ. | Ký số **Ed25519** (64 byte cuối gói) lên `SHA-256(Header \|\| Ciphertext \|\| GCM_Tag)`; xác minh trước khi giải mã. | `ERR_SIGNATURE_INVALID` / `TC-NEG-06` |
| 5 | **Phát lại gói cũ (Replay Attack)** | Kẻ tấn công gửi lại một gói `.hfc` hợp lệ đã từng được nhận trước đó. | `ReplayStore` lưu cặp `(sender_id, msg_id)` trong `replay_cache.json` và chặn trùng trước khi ghi tệp đầu ra. | `ERR_REPLAY_DETECTED` / `TC-NEG-04` |
| 6 | **Cắt cụt / hỏng gói tin (Truncation & Malformed Packet)** | Gói tin bị cắt mất đuôi chữ ký/tag, sai `MAGIC` (`HFC1`), hoặc sai `VERSION`. | `unpack_packet()` kiểm tra `MAGIC`, `VERSION` và độ dài tối thiểu trước khi xử lý mật mã. | `ERR_TRUNCATED_PACKET`, `ERR_INVALID_FORMAT`, `ERR_UNSUPPORTED_VERSION` / `TC-NEG-05` |
| 7 | **Dùng sai khóa / Rò rỉ khóa qua log** | Người nhận dùng nhầm khóa riêng tư hoặc kẻ khác xem file `logs/app.log`. | Bắt lỗi giải mã khóa trả về `ERR_WRONG_KEY`; `src/logger.py` lọc bỏ hoàn toàn `DEK`, private key và bản rõ trước khi ghi JSON-line. | `ERR_WRONG_KEY` / `TC-NEG-01`, `TC-NEG-07` |

## 3. Giới hạn & phần chưa giải quyết
- **Chưa có PKI / CA thật:** Việc tin cậy khóa công khai hiện dựa vào đối chiếu fingerprint ngoại băng.
- **Chưa hỗ trợ thu hồi khóa (CRL / OCSP):** Khi lộ khóa riêng tư, hệ thống chưa có cơ chế tự động thu hồi trên toàn mạng.
- **Chưa hỗ trợ streaming cho tệp nhiều GB:** Toàn bộ dữ liệu hiện được đọc/xử lý theo kích thước phù hợp môi trường lab (1 KB → 100 MB).
- **Anti-replay cục bộ:** `replay_cache.json` chỉ lưu trên máy người nhận, chưa đồng bộ phân tán nếu chạy nhiều thiết bị.
