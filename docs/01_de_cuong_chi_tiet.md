# ĐỀ CƯƠNG CHI TIẾT ĐỒ ÁN MÔN HỌC: AN TOÀN THÔNG TIN

- **Học phần:** An toàn thông tin (3 tín chỉ)
- **Giảng viên hướng dẫn:** TS. Lê Quốc Tuấn
- **Đề tài số 17:** Thiết kế hệ mã lai cho trao đổi tệp có xác thực *(Bám sát mục 4.3, 4.4, 4.5, 4.6 và 4.9 — Mức độ: Nâng cao)*
- **Thời lượng thực hiện:** 6 tuần
- **Quy mô:** Nhóm 3 sinh viên

| Ký hiệu | Họ và tên | MSSV | Vai trò chính |
| :--- | :--- | :--- | :--- |
| **TV1** | *(Điền họ tên)* | *(Điền MSSV)* | Thiết kế đặc tả gói tin, lõi mã hóa AEAD, kiểm tra tái tạo, tổng hợp báo cáo |
| **TV2** | *(Điền họ tên)* | *(Điền MSSV)* | Lớp khóa (X25519+HKDF, RSA-OAEP, Ed25519), công cụ CLI, kiểm tra chéo OpenSSL |
| **TV3** | *(Điền họ tên)* | *(Điền MSSV)* | Mô hình đe dọa, chống phát lại & log lỗi, bộ test dương/âm (`pytest`), benchmark & biểu đồ |

---

## 1. Đặt vấn đề và Câu hỏi nghiên cứu

Trong thực tế trao đổi tệp tin qua các kênh không an toàn (email, lưu trữ đám mây, thiết bị rời, mạng công cộng), dữ liệu đối mặt với nhiều rủi ro: bị nghe lén làm lộ nội dung, bị chỉnh sửa trái phép trên đường truyền, bị giả mạo danh tính người gửi, bị phát lại gói tin cũ (replay attack) hoặc bị cắt cụt do gián đoạn truyền. Nếu chỉ dùng mã hóa khóa công khai (như RSA) cho toàn bộ tệp sẽ gặp giới hạn kích thước dữ liệu và tốc độ rất chậm; ngược lại, nếu chỉ dùng mã hóa đối xứng (như AES) thì phát sinh bài toán phân phối khóa bí mật an toàn cho một hoặc nhiều người nhận.

Giải pháp tiêu chuẩn là **hệ mã lai (Hybrid Encryption)** kết hợp thỏa thuận/đóng gói khóa bất đối xứng, dẫn xuất khóa có ràng buộc ngữ cảnh và mã hóa có xác thực (AEAD). Đồ án này tập trung trả lời **3 câu hỏi nghiên cứu (Research Questions)**:

1. **RQ1 (Thiết kế giao thức & gói tin):** Làm thế nào để kết hợp cơ chế đóng gói/thỏa thuận khóa (`X25519 + HKDF-SHA256` và `RSA-OAEP-SHA256`), mã hóa có xác thực (`AES-256-GCM`) và xác thực danh tính (`Ed25519` + dấu vân tay khóa) vào một định dạng gói tin thống nhất có versioning, chống phát lại và hỗ trợ nhiều người nhận?
2. **RQ2 (Tính đúng đắn & khả năng phòng vệ):** Nguyên mẫu xây dựng có phát hiện và chặn được 100% các kịch bản lỗi và tấn công có kiểm soát (sai khóa, sửa 1 bit bản mã, sửa metadata/AAD, phát lại gói cũ, cắt cụt gói tin) theo nguyên tắc *fail-closed* (từ chối an toàn, không xuất tệp hỏng, không rò rỉ bí mật trong log) hay không?
3. **RQ3 (Hiệu năng & điểm nghẽn):** Hai phương án bọc khóa `X25519 + HKDF` và `RSA-OAEP` khác nhau như thế nào về thời gian thực thi, độ phình kích thước gói tin và cách quản lý khóa khi thay đổi kích thước tệp (1 KB đến 100 MB) và số lượng người nhận (1 đến 50 người)? Thành phần nào là điểm nghẽn (bottleneck) chính trong từng kịch bản?

---

## 2. Mục tiêu đề tài

1. Thiết kế đặc tả định dạng gói tin (`.hfc`), sơ đồ tuần tự và máy trạng thái gửi/nhận trước khi cài đặt mã nguồn.
2. Cài đặt hoàn chỉnh nguyên mẫu công cụ dòng lệnh (CLI) hỗ trợ **2 phương án mã lai**:
   - **Phương án A:** `X25519 ECDH + HKDF-SHA256` kết hợp `AES-256-GCM`.
   - **Phương án B:** `RSA-3072 OAEP-SHA256` kết hợp `AES-256-GCM`.
3. Ràng buộc danh tính người gửi/người nhận, ngữ cảnh giao thức và phiên bản vào quá trình dẫn xuất khóa (`HKDF info`), dữ liệu liên kết (`AAD`) và xác thực khóa công khai qua dấu vân tay (`SHA-256 fingerprint`) kèm chữ ký số `Ed25519`.
4. Xây dựng bộ kiểm thử tự động (`pytest`) bao phủ luồng đúng (1 và nhiều người nhận) và 5 kịch bản lỗi/tấn công bắt buộc.
5. Đo lường hiệu năng lặp lại có kiểm soát theo kích thước tệp và số lượng người nhận, xuất dữ liệu gốc dạng CSV, vẽ biểu đồ, so sánh hai phương án và phân tích điểm nghẽn.

---

## 3. Phạm vi đề tài, Giả định và Giới hạn

### 3.1. Trong phạm vi thực hiện
- Xây dựng công cụ dòng lệnh (CLI) bằng Python sử dụng API chuẩn của thư viện `cryptography` (tuyệt đối không tự cài đặt lõi thuật toán AES, RSA, X25519 hay SHA-256).
- Hỗ trợ mã hóa/giải mã tệp nhị phân bất kỳ (từ 1 KB đến 100 MB) cho 1 hoặc nhiều người nhận (tối đa thử nghiệm 50 người nhận).
- Hỗ trợ đối chiếu dấu vân tay khóa công khai (`SHA-256`) theo mô hình tin cậy ngoại băng (out-of-band verification).
- Kiểm tra tính toàn vẹn kép: xác thực thẻ `GCM Tag` (bao gồm `AAD`) trước khi ghi tệp, đồng thời đối chiếu mã băm `SHA-256` của tệp giải mã với tệp gốc trong bộ kiểm thử.
- Cơ chế chống phát lại cục bộ lưu trạng thái `(sender_id, msg_id)` tại máy người nhận (`replay_cache.json`).
- Ghi log lỗi đã chuẩn hóa, kiểm tra chéo định dạng khóa và kết quả mật mã chuẩn bằng `OpenSSL`.

### 3.2. Ngoài phạm vi (Các vấn đề chưa giải quyết — ghi nhận trong Mô hình đe dọa)
- **Không xây dựng hạ tầng khóa công khai (PKI/CA thật)** và chứng thư X.509 cấp phát tự động.
- **Không xử lý thu hồi khóa trực tuyến (Key Revocation / CRL / OCSP)** khi khóa bí mật bị lộ.
- **Không xây dựng hệ thống quản lý danh tính/đăng nhập người dùng** (SSO, LDAP, OAuth).
- **Không xây dựng giao thức truyền mạng trực tiếp** (socket/HTTPS); công cụ làm việc theo mô hình đóng gói/mở gói tệp (store-and-forward).
- **Chưa hỗ trợ streaming/chunked AEAD** cho tệp kích thước cực lớn (hàng GB): nguyên mẫu xử lý in-memory cho tệp ≤ 100 MB để đơn giản hóa kiểm chứng và phân tích rõ điểm nghẽn RAM/I/O.
- **Giới hạn an toàn và đạo đức:** Toàn bộ khóa, dữ liệu và phép thử chỉ sử dụng dữ liệu giả lập trong môi trường cục bộ/lab; nguyên mẫu chỉ phục vụ mục đích học tập, **không** tuyên bố tương đương giao thức đã chuẩn hóa (như OpenPGP/Age/HPKE sản xuất) và **không** sử dụng cho dữ liệu thật.

---

## 4. Kiến trúc và Quyết định kỹ thuật đã chốt

Để đảm bảo thống nhất tuyệt đối giữa 3 thành viên từ Tuần 1, nhóm chốt trước các thông số kiến trúc sau:

### 4.1. Ngăn xếp công nghệ (Tech Stack)
- **Ngôn ngữ:** Python 3.14 (cài đặt cô lập qua `.venv`).
- **Thư viện mật mã chính:** `cryptography` (API mức cao cho `AESGCM`, `X25519`, `HKDF`, `RSA-OAEP`, `Ed25519`, `SHA256`).
- **Kiểm thử & Benchmark:** `pytest`, `pandas`, `matplotlib`.
- **Kiểm tra chéo:** `OpenSSL 3.5.7` (kiểm tra đọc khóa PEM, SHA-256 và phép thử đối chiếu).
- **Quản lý mã nguồn:** Git & GitHub.

### 4.2. Lược đồ mật mã chốt cho 2 phương án
Cả hai phương án đều bảo vệ nội dung tệp theo cùng một lõi dữ liệu để đảm bảo so sánh công bằng:
- **Mã hóa tệp (Data Layer):**
  - Khóa dữ liệu `DEK`: 256-bit (32 bytes), sinh ngẫu nhiên mật mã (`os.urandom(32)`) riêng cho từng tệp.
  - Nonce tệp: 96-bit (12 bytes), sinh ngẫu nhiên mật mã (`os.urandom(12)`).
  - Thuật toán: `AES-256-GCM` với `AAD = raw_header_bytes` (toàn bộ phần header chứa magic, version, mode, sender_id, msg_id, timestamp, nonce, danh sách khóa bọc).
- **Phương án 1 (`mode = 0x01` — X25519 ECDH + HKDF-SHA256):**
  - Bên gửi tạo 1 cặp khóa tạm thời `eph_priv / eph_pub` (X25519, 32 bytes) cho mỗi gói tin.
  - Với mỗi người nhận $i$ có khóa công khai `rec_pub_i`:
    - `shared_secret_i = X25519(eph_priv, rec_pub_i)`
    - `KEK_i = HKDF-SHA256(ikm=shared_secret_i, salt=msg_id, info=b"HFC-v1|X25519|" + sender_id + b"|" + rec_id_i + b"|" + eph_pub, length=32)`
    - Bọc `DEK` bằng `AES-256-GCM(KEK_i, wrap_nonce_i, DEK, aad=b"DEK-WRAP|" + msg_id + b"|" + rec_id_i)`.
- **Phương án 2 (`mode = 0x02` — RSA-3072 OAEP-SHA256):**
  - Chọn độ dài khóa **RSA-3072** để có mức an toàn tương đương ~128-bit với X25519 (theo NIST SP 800-57).
  - Với mỗi người nhận $i$: `wrapped_dek_i = RSA_OAEP_SHA256_Encrypt(rec_rsa_pub_i, DEK)` (kích thước 384 bytes/người nhận).
- **Xác thực danh tính người gửi (Sender Authentication):**
  - Người gửi có thêm cặp khóa ký `Ed25519` (32-byte public key, 64-byte signature).
  - Sau khi tạo xong `header + ciphertext + gcm_tag`, người gửi ký `Ed25519` lên `SHA-256(header || ciphertext || gcm_tag)` và gắn 64 byte chữ ký vào cuối gói. Bên nhận xác minh chữ ký bằng khóa công khai người gửi đã đối chiếu fingerprint trước khi giải mã.

### 4.3. Định dạng gói tin `.hfc` (bản chốt cơ sở cho Tuần 2)
```text
+-------------------------------------------------------------------+
| MAGIC (4B: "HFC1") | VERSION (1B: 0x01) | MODE (1B: 0x01 / 0x02)  |
| FLAGS (2B)         | HEADER_LEN (4B, uint32 big-endian)           |
+-------------------------------------------------------------------+
| HEADER_PAYLOAD (JSON/Binary cố định thứ tự trường):               |
|  - sender_id (string)                                             |
|  - msg_id (UUIDv4, 16B hex - chống phát lại)                      |
|  - timestamp (uint64 UTC seconds)                                 |
|  - file_nonce (12B)                                               |
|  - orig_filename (string) & orig_size (uint64)                    |
|  - eph_pub (32B, chỉ có ở mode X25519)                            |
|  - recipients: danh sách [{rec_id, rec_fpr, wrap_nonce, enc_dek}] |
+-------------------------------------------------------------------+
| CIPHERTEXT (độ dài bằng tệp gốc)                                  |
+-------------------------------------------------------------------+
| GCM_TAG (16B - xác thực CIPHERTEXT với AAD = toàn bộ phần Header) |
+-------------------------------------------------------------------+
| SENDER_SIG (64B - chữ ký Ed25519 xác thực danh tính người gửi)    |
+-------------------------------------------------------------------+
```

### 4.4. Bộ mã lỗi chuẩn hóa (Error Codes)
| Mã lỗi | Ý nghĩa | Hành vi bắt buộc |
| :--- | :--- | :--- |
| `ERR_INVALID_FORMAT` | Sai magic bytes hoặc cấu trúc gói hỏng | Từ chối ngay, ghi log, thoát mã khác 0 |
| `ERR_UNSUPPORTED_VERSION` | Phiên bản gói khác `0x01` | Từ chối ngay |
| `ERR_TRUNCATED_PACKET` | Kích thước tệp nhỏ hơn độ dài tối thiểu hoặc thiếu tag/chữ ký | Từ chối ngay, không ghi tệp đầu ra |
| `ERR_SIGNATURE_INVALID` | Chữ ký Ed25519 của người gửi không hợp lệ | Từ chối trước khi giải mã |
| `ERR_REPLAY_DETECTED` | `(sender_id, msg_id)` đã tồn tại trong `replay_cache.json` | Chặn gói phát lại, không giải mã |
| `ERR_RECIPIENT_NOT_FOUND` | Không tìm thấy mục khóa của người nhận trong header | Từ chối |
| `ERR_WRONG_KEY` | Khóa bí mật không mở được `DEK` | Từ chối, không ghi tệp tạm |
| `ERR_AUTH_TAG_FAILED` | Sai thẻ GCM (do sửa bản mã, sửa AAD hoặc cắt cụt ciphertext) | Từ chối, xóa tệp tạm nếu có |
| `ERR_HASH_MISMATCH` | SHA-256 sau giải mã không khớp bảng đối chiếu (trong bước verify) | Cảnh báo lỗi toàn vẹn |

---

## 5. Tiêu chí chấp nhận (Acceptance Criteria)

1. **Chức năng:** Tool CLI chạy đủ 4 lệnh (`keygen`, `fingerprint`, `encrypt`, `decrypt`) cho cả 2 chế độ (`x25519` và `rsa`), hỗ trợ 1 và nhiều người nhận.
2. **Độ tin cậy dương:** 100% ca kiểm thử dương (đủ các cỡ tệp từ 1 KB đến 100 MB, 1 đến 50 người nhận) giải mã ra tệp có `SHA-256` trùng khớp 100% tệp gốc.
3. **Độ tin cậy âm:** 100% (5/5) kịch bản lỗi bắt buộc (khóa sai, sửa 1 bit bản mã, sửa header/AAD, gói phát lại, gói cắt cụt) đều bị chặn, trả đúng mã lỗi chuẩn hóa, không xuất tệp hỏng và **0 trường hợp rò rỉ khóa bí mật/DEK/bản rõ** trong log.
4. **Dữ liệu đo đạc:** Có tối thiểu 2 tệp CSV kết quả benchmark (theo kích thước tệp và theo số người nhận) với tối thiểu 10 lần lặp/cấu hình, kèm biểu đồ trực quan và phân tích điểm nghẽn.
5. **Khả năng tái tạo:** Toàn bộ quy trình cài đặt, sinh dữ liệu mẫu (theo `seed=202617`), chạy test và hoàn nguyên chạy thành công trên ít nhất 1 máy tính khác chỉ dựa vào `README.md`.

---

## 6. Dữ liệu và Môi trường thực nghiệm

- **Dữ liệu mô phỏng:** Sinh hoàn toàn tự động bằng script `samples/generate_samples.py` sử dụng bộ sinh giả ngẫu nhiên có `seed = 202617` cố định để đảm bảo mọi máy đều tạo ra bộ 6 tệp mẫu có mã băm `SHA-256` giống hệt nhau: `1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB`.
- **An toàn môi trường:** Toàn bộ phép thử thực hiện cục bộ trong thư mục dự án với cặp khóa thử nghiệm sinh mới; không sử dụng khóa cá nhân, chứng thư thật hoặc tài liệu nhạy cảm.

---

## 7. Kế hoạch thực hiện 6 tuần (Đã tối ưu cân bằng tải)

| Tuần | Mục tiêu chính | Phân công | Minh chứng bàn giao |
| :--- | :--- | :--- | :--- |
| **Tuần 1** | Chốt đề cương, chỉ số đo, chuẩn bị repo & môi trường Python | TV1 (đề cương), TV2 (repo + env), TV3 (chỉ số), Cả nhóm (tài liệu IEEE) | Đề cương duyệt, Repo GitHub, `requirements.txt`, Bảng chỉ số, Danh mục IEEE |
| **Tuần 2** | Đặc tả gói tin, 2 luồng khóa, 2 sơ đồ, Threat Model, Test Plan | TV1 (`packet_spec.md` + 2 sơ đồ), TV2 (thiết kế lớp khóa), TV3 (Threat Model + Test Plan) | Bộ tài liệu trong `docs/` |
| **Tuần 3** | Cài đặt lõi cho 2 phương án & tạo dữ liệu mẫu | TV1 (`packet.py`, `aead.py`), TV2 (`keys.py`, `key_exchange.py`), TV3 (`replay.py`, `logger.py`, `samples/`) | Mã nguồn trong `src/` + `samples/hashes.txt` |
| **Tuần 4** | Ghép CLI, kiểm tra chéo OpenSSL, viết & chạy `pytest` dương/âm | TV2 (CLI + OpenSSL check), TV3 (`test_positive.py`, `test_negative.py`), Cả nhóm (review & fix bug) | Tool CLI chạy đủ 2 chế độ + Log test + Log OpenSSL |
| **Tuần 5** | Chạy Benchmark lặp, xuất CSV, vẽ biểu đồ, kiểm tra tái tạo máy khác | TV3 (script benchmark + CSV + biểu đồ), TV2 (bảng so sánh 2 phương án), TV1 (test máy khác + `README.md`) | `benchmarks/*.csv`, biểu đồ PNG, `README.md` |
| **Tuần 6** | Hoàn thiện báo cáo 25–35 trang (IEEE), phụ lục minh chứng, slide & bảo vệ | TV1 (ghép & chuẩn hóa báo cáo), TV2 (slide + video demo), TV3 (bảng truy vết + bảng AI), Cả nhóm (chạy thử bảo vệ) | Hồ sơ nộp hoàn chỉnh |
