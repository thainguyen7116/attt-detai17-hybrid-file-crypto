# OUTLINE HOÀN CHỈNH & SỔ TAY CHIA VIỆC ĐỒ ÁN AN TOÀN THÔNG TIN

- **Đề tài 17:** Thiết kế hệ mã lai cho trao đổi tệp có xác thực *(Chương 4: mục 4.3, 4.4, 4.5, 4.6 và 4.9 — Mức độ: Nâng cao)*
- **Giảng viên hướng dẫn:** TS. Lê Quốc Tuấn  |  **Thời gian:** 6 tuần  |  **Quy mô:** 3 sinh viên
- **Kho mã nguồn GitHub (đã tạo sẵn):** https://github.com/thainguyen7116/attt-detai17-hybrid-file-crypto

---

## PHẦN 0: ĐỌC 1 PHÚT ĐỂ HIỂU CẢ NHÓM ĐANG LÀM CÁI GÌ

Tưởng tượng **An** muốn gửi một tệp mật (`hopdong.pdf`) cho **Bình** (hoặc gửi cùng lúc cho cả nhóm 10 người) qua email/Zalo/Google Drive mà sợ hacker đọc trộm, sửa nội dung hoặc giả mạo. Nhóm mình làm **1 công cụ dòng lệnh (CLI) bằng Python** để:

1. **Khóa nội dung tệp thật nhanh** bằng khóa đối xứng ngẫu nhiên `DEK` (`AES-256-GCM`) — có tem niêm phong `Tag` bảo vệ cả nội dung lẫn tiêu đề (`AAD`).
2. **Gửi chìa khóa `DEK` an toàn** bằng **2 phương án để so sánh**:
   - **Chế độ 1 (`x25519`):** Thỏa thuận khóa `X25519 (ECDH)` + dẫn xuất khóa `HKDF-SHA256` (gắn ngữ cảnh người gửi/nhận) rồi bọc `DEK`.
   - **Chế độ 2 (`rsa`):** Dùng `RSA-3072-OAEP-SHA256` (cùng mức an toàn ~128-bit với X25519) bọc thẳng `DEK`.
3. **Ký xác thực người gửi** bằng chữ ký số `Ed25519` để chắc chắn đúng An gửi (không ai giả mạo được), đồng thời có **dấu vân tay khóa (Fingerprint SHA-256)** để đối chiếu khóa công khai.
4. **Chống gửi lại gói cũ (Anti-Replay):** Máy người nhận lưu mã `msg_id` đã nhận vào `replay_cache.json`; ai gửi lặp lại gói cũ là chặn ngay.
5. **Chứng minh hệ thống chạy chuẩn:** Viết bộ test tự động (`pytest`) cho luồng đúng và **5 kịch bản tấn công bắt buộc**, kiểm tra chéo bằng `OpenSSL`, rồi chạy **đo tốc độ & kích thước (Benchmark)** xuất file `CSV` + vẽ biểu đồ so sánh 2 phương án.

> **LƯU Ý QUAN TRỌNG:** Không cần làm web, không cần làm chat mạng. Chỉ làm tool dòng lệnh đóng gói file `.hfc` và mở file `.hfc` trên máy cục bộ. Mọi thuật toán dùng thư viện chuẩn `cryptography` (tuyệt đối không tự viết lại AES/RSA/X25519).

---

## PHẦN 1: THÔNG SỐ KỸ THUẬT ĐÃ CHỐT CỨNG (KHÔNG HỌP LẠI)

| Hạng mục | Quyết định đã chốt cố định |
| :--- | :--- |
| **Môi trường chuẩn** | `Python 3.14.7`, `cryptography==51.0.1`, `pytest==9.2.0`, `pandas==3.1.2`, `matplotlib==3.11.2`, `OpenSSL 3.5.7` (đã ghi sẵn trong `requirements.txt`). |
| **Lớp bảo vệ nội dung** | `AES-256-GCM`, khóa `DEK` 32 byte & `Nonce` 12 byte sinh bằng `os.urandom()`, đưa toàn bộ phần Header vào `AAD`. Đối chiếu `SHA-256` bằng bảng `samples/hashes.txt` bên ngoài *(tuyệt đối KHÔNG đặt SHA-256 tệp gốc vào Header công khai để tránh lộ nhận diện tệp)*. |
| **2 phương án bọc khóa** | **(1)** `X25519 (ECDH)` + `HKDF-SHA256` (`salt=msg_id`, `info="HFC-v1|X25519|sender|rec|eph_pub"`) → bọc `DEK` bằng `AES-256-GCM`. **(2)** `RSA-3072-OAEP-SHA256` bọc trực tiếp `DEK`. Hỗ trợ 1 đến 50 người nhận trên cùng 1 gói. |
| **Xác thực danh tính** | Cặp khóa ký `Ed25519` ký lên `SHA-256(Header || Ciphertext || GCM_Tag)` (64 byte cuối gói) + tính dấu vân tay `SHA-256(public_key_der)` để đối chiếu khóa công khai. |
| **Định dạng gói `.hfc`** | `[MAGIC "HFC1" (4B) \| VERSION 0x01 (1B) \| MODE 0x01/0x02 (1B) \| FLAGS (2B) \| HEADER_LEN (4B)]` + `[HEADER_JSON (sort_keys=True, không có SHA-256 gốc)]` + `[CIPHERTEXT]` + `[GCM_TAG (16B)]` + `[ED25519_SIG (64B)]`. *(Toàn bộ phần từ MAGIC đến hết HEADER_JSON được dùng làm AAD).* |
| **4 lệnh CLI cố định** | `python -m src.cli keygen --user <id> --out <dir>`<br>`python -m src.cli fingerprint --pub <file.pem>`<br>`python -m src.cli encrypt --mode x25519\|rsa --sender <id> --sender-sign-key <pem> --recipients <id:pub.pem,...> --in <file> --out <file.hfc>`<br>`python -m src.cli decrypt --recipient <id> --priv-key <pem> --sender-verify-key <pem> --in <file.hfc> --out <file> [--replay-db replay_cache.json]` |
| **9 mã lỗi chuẩn hóa** | `ERR_INVALID_FORMAT`, `ERR_UNSUPPORTED_VERSION`, `ERR_TRUNCATED_PACKET`, `ERR_SIGNATURE_INVALID`, `ERR_REPLAY_DETECTED`, `ERR_RECIPIENT_NOT_FOUND`, `ERR_WRONG_KEY`, `ERR_AUTH_TAG_OR_AAD` *(lưu ý: AES-GCM ném chung `InvalidTag` cho cả sửa bản mã lẫn sửa AAD)*, `ERR_HASH_MISMATCH`. |
| **Dữ liệu mẫu tái tạo** | Script `samples/generate_samples.py` (`seed=202617`) sinh 6 tệp: `1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB` + `samples/hashes.txt`. **Không push file `.bin` lên GitHub** (đã có `.gitignore` chặn sẵn). |
| **Giới hạn đề tài** | Chỉ phục vụ học tập trên máy cá nhân/lab; chưa làm hạ tầng CA/PKI thật, chưa có thu hồi khóa (CRL/OCSP), chưa làm streaming/chunked cho tệp nhiều GB. |

---

## PHẦN 2: HỢP ĐỒNG GIAO TIẾP CODE (ĐỂ 3 NGƯỜI CODE KHỚP NHAU 100%)

Mọi thành viên **bắt buộc dùng đúng tên file, tên class/hàm và kiểu trả về** dưới đây để Tuần 4 TV2 ghép CLI là chạy ngay, không phải sửa qua sửa lại:

| File & Người phụ trách | Các hàm / lớp bắt buộc phải có | Đầu vào → Đầu ra |
| :--- | :--- | :--- |
| **`src/errors.py`** *(TV3 tạo đầu Tuần 3, cả nhóm import)* | `class CryptoError(Exception)` có thuộc tính `.code` và `.message`, cùng 9 hằng số mã lỗi chuẩn (`ERR_WRONG_KEY`, ...) | Dùng thống nhất khi báo lỗi ở mọi module |
| **`src/packet.py`** *(TV1)* | `build_header_bytes(mode, sender_id, msg_id, timestamp, file_nonce, orig_filename, orig_size, eph_pub_b64, recipients) -> bytes`<br>`pack_packet(header_bytes, ciphertext, gcm_tag, signature) -> bytes`<br>`unpack_packet(raw_bytes) -> dict` | `unpack_packet` kiểm tra `MAGIC`, `VERSION`, độ dài tối thiểu; trả về `{"header_bytes", "header", "ciphertext", "gcm_tag", "signature"}` hoặc ném `ERR_INVALID_FORMAT` / `ERR_UNSUPPORTED_VERSION` / `ERR_TRUNCATED_PACKET` |
| **`src/aead.py`** *(TV1)* | `generate_dek() -> bytes` (32B)<br>`generate_nonce() -> bytes` (12B)<br>`encrypt_payload(dek, nonce, plaintext, aad) -> tuple[bytes, bytes]` (`ciphertext, tag`)<br>`decrypt_payload(dek, nonce, ciphertext, tag, aad) -> bytes`<br>`sha256_file(path) -> str` | `decrypt_payload` nếu sai tag/AAD thì ném `CryptoError(ERR_AUTH_TAG_OR_AAD)` |
| **`src/keys.py`** *(TV2)* | `generate_user_keys(user_id, out_dir) -> dict` (sinh 3 cặp: X25519, RSA-3072, Ed25519 lưu PEM)<br>`load_private_key(path)` / `load_public_key(path)`<br>`get_fingerprint(pub_path) -> str` (SHA-256 hex) | Đọc/ghi chuẩn PEM (OpenSSL đọc được trực tiếp) |
| **`src/key_exchange.py`** *(TV2)* | `wrap_dek_x25519(dek, sender_id, msg_id, recipients) -> tuple[str, list[dict]]` (`eph_pub_b64, entries`)<br>`unwrap_dek_x25519(entry, eph_pub_b64, sender_id, msg_id, rec_id, rec_priv) -> bytes`<br>`wrap_dek_rsa(dek, recipients) -> list[dict]`<br>`unwrap_dek_rsa(entry, rec_priv) -> bytes`<br>`sign_packet(ed_priv, header_bytes, ciphertext, gcm_tag) -> bytes` (64B)<br>`verify_packet(ed_pub, header_bytes, ciphertext, gcm_tag, signature) -> None` | Nếu sai khóa bọc ném `ERR_WRONG_KEY`; nếu sai chữ ký ném `ERR_SIGNATURE_INVALID` |
| **`src/replay.py`** *(TV3)* | `class ReplayStore(db_path)`:<br>`check_and_record(sender_id, msg_id) -> None`<br>`is_replayed(sender_id, msg_id) -> bool`<br>`record(sender_id, msg_id) -> None` | Nếu `(sender_id, msg_id)` đã tồn tại thì ném `ERR_REPLAY_DETECTED`; **chỉ gọi `record()` sau khi giải mã thành công** |
| **`src/logger.py`** *(TV3)* | `get_logger(log_path="logs/app.log")`<br>`log_event(level, event, code, detail, **meta)` | Tự động lọc/ẩn bất kỳ chuỗi khóa hoặc từ khóa `dek`/`priv` trước khi ghi log JSON-line |
| **`src/cli.py`** *(TV2)* | Lệnh `keygen`, `fingerprint`, `encrypt`, `decrypt` | Luồng `decrypt`: đọc file → `unpack_packet` → `verify_packet` → `is_replayed` → tìm `rec_id` → `unwrap_dek` → `decrypt_payload` → ghi ra `<out>.tmp` rồi đổi tên thành `<out>` → `record` replay. Lỗi ở bất kỳ bước nào đều xóa `.tmp`, ghi log và thoát mã khác `0`. |

---

## PHẦN 3: SỔ TAY CÔNG VIỆC RIÊNG TỪNG THÀNH VIÊN (NHÌN ĐÚNG BẢNG CỦA MÌNH ĐỂ LÀM)

### BẢNG A — THÀNH VIÊN 1 (TV1): ............................................ | MSSV: ......................
**Vai trò cốt lõi:** Thiết kế cấu trúc gói tin `.hfc` + sơ đồ, code lõi đóng gói & mã hóa `AES-256-GCM`, kiểm tra chạy lại trên máy khác và ghép báo cáo hoàn chỉnh.

| Tuần | Việc cụ thể cần làm (làm đúng theo từng gạch đầu dòng) | Sản phẩm nộp (File) | Tiêu chí xong (Done) |
| :-: | :--- | :--- | :--- |
| **Tuần 1** | 1. Mở sẵn file `docs/DeCuong_va_PhanCong_DeTai17.docx` trên repo, điền Họ tên & MSSV của 3 bạn rồi nộp TS. Lê Quốc Tuấn duyệt.<br>2. Clone repo về máy, chạy `python -m venv .venv` và `pip install -r requirements.txt` kiểm tra cài thành công. | Đề cương đã nộp GV duyệt | Giảng viên duyệt phạm vi đề tài; máy TV1 chạy được Python trong `.venv`. |
| **Tuần 2** | 1. Viết `docs/packet_spec.md`: mô tả chi tiết từng trường trong gói `.hfc` (bám đúng Phần 1 & Phần 2, có bảng kích thước byte, ví dụ JSON Header mẫu và quy tắc tính AAD).<br>2. Vẽ 2 sơ đồ (dùng Mermaid trên mermaid.live hoặc Draw.io xuất ảnh rõ nét): **(a)** Sơ đồ tuần tự gửi/nhận file (Sequence Diagram), **(b)** Sơ đồ máy trạng thái xử lý luồng đúng & 9 mã lỗi (State Machine). | `docs/packet_spec.md`<br>`docs/diagrams/sequence.png`<br>`docs/diagrams/state_machine.png` | TV2 và TV3 đọc hiểu và bám theo để code được ngay. |
| **Tuần 3** | 1. Code `src/packet.py`: triển khai đủ `build_header_bytes`, `pack_packet`, `unpack_packet` (kiểm tra `MAGIC="HFC1"`, `VERSION=0x01`, kiểm tra cắt cụt trước khi đọc payload).<br>2. Code `src/aead.py`: triển khai `generate_dek`, `generate_nonce`, `encrypt_payload`, `decrypt_payload` bằng `cryptography.hazmat.primitives.ciphers.aead.AESGCM` và hàm `sha256_file`. | `src/packet.py`<br>`src/aead.py` | Chạy thử đóng gói/mở gói và mã hóa/giải mã 1 chuỗi mẫu thành công, tự ném đúng `CryptoError` khi sai tag/sai version. |
| **Tuần 4** | 1. Phối hợp với TV2 ghép `packet.py` và `aead.py` vào `cli.py`.<br>2. Chạy `pytest -v` của TV3; nếu lỗi ở `packet.py` hoặc `aead.py` thì sửa triệt để và push lên nhánh `main`. | Code `packet.py` & `aead.py` sạch lỗi | Toàn bộ test của TV3 chạy xanh 100%. |
| **Tuần 5** | 1. Clone sạch repo sang một máy tính khác (hoặc thư mục hoàn toàn mới), chạy đúng từng bước trong `README.md`: cài `.venv` → sinh mẫu → chạy CLI → chạy `pytest` → chạy lệnh hoàn nguyên.<br>2. Hoàn thiện `README.md` (cập nhật đúng lệnh CLI thật, phiên bản thư viện, cách hoàn nguyên) và lưu log chứng minh chạy được trên máy thứ 2. | `README.md` hoàn chỉnh<br>`docs/reproducibility_log.txt` | Máy thứ 2 cài và chạy `pytest` xanh 100% không cần chỉnh tay. |
| **Tuần 6** | 1. Viết phần báo cáo của mình: **Chương 1** (Đặt vấn đề, 3 câu hỏi nghiên cứu, phạm vi — 2–3 trang), **Chương 2.1–2.2** (Hệ mã lai, AES-GCM, AAD, lỗi lặp Nonce — 3 trang), **Chương 3.1** (Thiết kế gói `.hfc`, versioning, 2 sơ đồ — 4 trang), **Chương 5.2** (Giới hạn: chưa có PKI/thu hồi khóa/streaming & hướng cải tiến — 2 trang), **Chương 6** (Kết luận & ghép danh mục 11 tài liệu IEEE từ `docs/03_tai_lieu_tham_khao_ieee.md` — 2 trang).<br>2. Ghép bài TV2, TV3 vào file Word chuẩn 25–35 trang (không tính phụ lục), xuất PDF, kiểm tra đủ hồ sơ và nộp bài. | `BaoCao_DeTai17_ATTT.docx` & `.pdf` + Hồ sơ nộp hoàn chỉnh | Đúng 25–35 trang, đánh số hình/bảng chuẩn, trích dẫn IEEE khớp 100%. |

---

### BẢNG B — THÀNH VIÊN 2 (TV2): ............................................ | MSSV: ......................
**Vai trò cốt lõi:** Quản lý repo/môi trường, thiết kế & code toàn bộ lớp khóa (`X25519+HKDF`, `RSA-3072-OAEP`, `Ed25519`, Fingerprint), ghép công cụ CLI, kiểm tra chéo OpenSSL, làm Slide & Video demo.

| Tuần | Việc cụ thể cần làm (làm đúng theo từng gạch đầu dòng) | Sản phẩm nộp (File) | Tiêu chí xong (Done) |
| :-: | :--- | :--- | :--- |
| **Tuần 1** | 1. Clone repo đã tạo sẵn (`https://github.com/thainguyen7116/attt-detai17-hybrid-file-crypto`), kiểm tra đủ thư mục (`src`, `tests`, `benchmarks`, `samples`, `docs`, thêm `logs/.gitkeep` nếu cần).<br>2. Cài `.venv` từ `requirements.txt` và kiểm tra máy chạy được lệnh `openssl version`. | Môi trường TV2 sẵn sàng (Repo đã có sẵn trên GitHub) | Chạy `python -c "import cryptography"` và `openssl version` không lỗi. |
| **Tuần 2** | 1. Viết `docs/key_design.md`: trình bày chi tiết 2 luồng bọc khóa **(a)** `X25519 + HKDF-SHA256` (nêu rõ `salt=msg_id`, chuỗi ngữ cảnh `info` tách khóa, bọc `DEK` bằng `AES-256-GCM`) và **(b)** `RSA-3072-OAEP-SHA256` (nêu rõ lý do chọn 3072-bit tương đương 128-bit với X25519).<br>2. Mô tả cách tính dấu vân tay `SHA-256` khóa công khai và luồng ký/xác minh `Ed25519`. | `docs/key_design.md` | Có công thức/pseudocode rõ ràng để Tuần 3 code thẳng. |
| **Tuần 3** | 1. Code `src/keys.py`: sinh cặp khóa `X25519`, `RSA-3072`, `Ed25519`, lưu/đọc file `PEM`, tính `get_fingerprint()`.<br>2. Code `src/key_exchange.py`: cài đủ `wrap_dek_x25519`, `unwrap_dek_x25519`, `wrap_dek_rsa`, `unwrap_dek_rsa` (hỗ trợ danh sách 1..50 người nhận), `sign_packet`, `verify_packet`. | `src/keys.py`<br>`src/key_exchange.py` | Bọc và mở khóa DEK thành công cho cả 1 và 5 người nhận ở 2 chế độ; dùng sai khóa ném `ERR_WRONG_KEY`, sai chữ ký ném `ERR_SIGNATURE_INVALID`. |
| **Tuần 4** | 1. Code `src/cli.py` ghép toàn bộ module của TV1, TV2, TV3 thành đủ 4 lệnh (`keygen`, `fingerprint`, `encrypt`, `decrypt`). Đảm bảo **fail-closed**: ghi ra file `.tmp` trước, giải mã + xác thực thành công mới đổi tên, lỗi thì xóa ngay `.tmp` và ghi log qua `logger.py`.<br>2. Chạy kiểm tra chéo bằng **OpenSSL** (3 lệnh: `openssl pkey -pubin -in ... -text`, `openssl dgst -sha256 ...`, đối chiếu `openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep`) và lưu toàn bộ kết quả ra log. | `src/cli.py`<br>`docs/openssl_crosscheck.log` | Chạy trơn tru cả 4 lệnh CLI ở chế độ `x25519` & `rsa`; OpenSSL đọc được khóa PEM do tool sinh ra và khớp SHA-256. |
| **Tuần 5** | 1. Lấy 2 file CSV kết quả benchmark từ TV3.<br>2. Viết `docs/comparison_analysis.md`: lập bảng so sánh toàn diện `X25519+HKDF` và `RSA-3072-OAEP` theo 4 tiêu chí (tốc độ mã hóa/giải mã, kích thước khóa & độ phình gói tin khi tăng số người nhận, tốc độ sinh khóa, yêu cầu quản lý khóa) và phân tích kỹ thuật. | `docs/comparison_analysis.md` | Có bảng số liệu đối chiếu trực tiếp từ CSV của TV3, không suy diễn cảm tính. |
| **Tuần 6** | 1. Viết phần báo cáo của mình: **Chương 2.3–2.5** (X25519, HKDF & phân tách khóa, RSA-OAEP, Ed25519 & xác thực vân tay khóa — 3–4 trang), **Chương 4.1** (Môi trường, cài đặt 2 phương án, CLI và kết quả kiểm tra chéo OpenSSL — 4 trang) gửi TV1 ghép.<br>2. Làm **Slide thuyết trình** (12–15 slide, gọn, nhiều sơ đồ & biểu đồ) và quay sẵn **Video demo 3–5 phút** (chạy `keygen` → `fingerprint` → `encrypt` → `decrypt` → thử 1–2 ca tấn công bị chặn). | Bản thảo Chương 2.3–2.5 & 4.1<br>`Slide_DeTai17.pptx`<br>`demo_detai17.mp4` | Slide gọn đẹp, video rõ chữ terminal, dự phòng trường hợp bảo vệ trục trặc máy. |

---

### BẢNG C — THÀNH VIÊN 3 (TV3): ............................................ | MSSV: ......................
**Vai trò cốt lõi:** Mô hình đe dọa, module lỗi + chống phát lại + log, tạo tệp mẫu, viết toàn bộ test tự động (`pytest`), chạy Benchmark xuất CSV & vẽ biểu đồ, lập 2 bảng phụ lục bắt buộc.

| Tuần | Việc cụ thể cần làm (làm đúng theo từng gạch đầu dòng) | Sản phẩm nộp (File) | Tiêu chí xong (Done) |
| :-: | :--- | :--- | :--- |
| **Tuần 1** | 1. Clone repo, cài `.venv` từ `requirements.txt`.<br>2. Đọc lại `docs/02_bang_chi_so_thuc_nghiem.md` (đã soạn sẵn 11 chỉ số M1–M11) để nắm các cột CSV sẽ đo.<br>3. Chạy thử `python samples/generate_samples.py` để tạo bộ 6 tệp mẫu (`1 KB` → `100 MB`) với `seed=202617` và commit **duy nhất** file `samples/hashes.txt` lên GitHub *(không commit file `.bin`)*. | `samples/hashes.txt` trên GitHub | Tạo đủ 6 tệp mẫu và xuất chuẩn bảng `hashes.txt`. |
| **Tuần 2** | 1. Viết `docs/threat_model.md`: lập bảng Mô hình đe dọa cho 7 nguy cơ (nghe lén, sửa ciphertext, sửa Header/AAD, giả mạo người gửi, phát lại gói cũ, cắt cụt tệp, lộ khóa trong log) — chỉ rõ cơ chế chặn của hệ thống và liệt kê các rủi ro chưa giải quyết (thu hồi khóa, CA thật).<br>2. Viết `docs/test_plan.md`: liệt kê mã test `TC-POS-01..06`, `TC-NEG-01..06`, đầu vào, mã lỗi mong đợi và bảng cấu hình máy đo baseline (CPU, RAM, SSD, OS, Python). | `docs/threat_model.md`<br>`docs/test_plan.md` | Mỗi kịch bản tấn công gắn đúng 1 mã test và 1 mã lỗi chuẩn hóa. |
| **Tuần 3** | 1. Tạo `src/errors.py` (lớp `CryptoError` + 9 hằng số mã lỗi — **làm đầu tiên và push sớm** để TV1, TV2 import).<br>2. Code `src/replay.py` (`ReplayStore` lưu `(sender_id, msg_id)` vào `replay_cache.json`).<br>3. Code `src/logger.py` (ghi log lỗi JSON-line vào `logs/app.log`, tự động ẩn bí mật).<br>4. Tạo khung `tests/conftest.py` (fixture tạo thư mục tạm, khóa mẫu và tệp mẫu cho `pytest`). | `src/errors.py`<br>`src/replay.py`<br>`src/logger.py`<br>`tests/conftest.py` | TV1 và TV2 import được `src/errors.py`; `ReplayStore` phát hiện được `msg_id` trùng. |
| **Tuần 4** | 1. Code `tests/test_positive.py`: test mã hóa/giải mã đúng cho 1 người nhận và 5 người nhận ở cả 2 chế độ (`x25519`, `rsa`), xác nhận `SHA-256` khớp 100% tệp gốc.<br>2. Code `tests/test_negative.py`: test đủ **5 ca tấn công bắt buộc** + test giả mạo chữ ký: **(1)** sai khóa bí mật (`ERR_WRONG_KEY`), **(2)** đảo 1 bit ciphertext (`ERR_AUTH_TAG_OR_AAD`), **(3)** sửa 1 byte Header/AAD (`ERR_AUTH_TAG_OR_AAD`), **(4)** giải mã lặp gói đã nhận (`ERR_REPLAY_DETECTED`), **(5)** cắt bớt 10 byte cuối file (`ERR_TRUNCATED_PACKET`), **(6)** giả mạo người gửi (`ERR_SIGNATURE_INVALID`) + kiểm tra file log không chứa DEK/khóa bí mật. | `tests/test_positive.py`<br>`tests/test_negative.py`<br>`logs/test_negative.log` | `pytest -v` chạy pass 100% cả dương lẫn âm; có log lỗi chuẩn hóa lưu lại làm minh chứng. |
| **Tuần 5** | 1. Code & chạy `benchmarks/bench_size.py`: đo lặp 10–20 lần theo kích thước tệp (`1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB`) cho cả `x25519` và `rsa`, tách riêng `key_wrap_ms`, `aead_ms`, `io_ms` → xuất `benchmarks/results_by_size.csv` và `benchmarks/env_info.json`.<br>2. Code & chạy `benchmarks/bench_recipients.py`: đo lặp 15 lần theo số người nhận (`1, 5, 10, 25, 50` người) → xuất `benchmarks/results_by_recipients.csv`.<br>3. Code `benchmarks/plot_charts.py` vẽ 4 biểu đồ PNG rõ đẹp (thời gian theo kích thước, phân rã điểm nghẽn Key/AEAD/I/O, thời gian theo số người nhận, độ phình `overhead_bytes` theo số người nhận). | `benchmarks/results_by_size.csv`<br>`benchmarks/results_by_recipients.csv`<br>`benchmarks/env_info.json`<br>`benchmarks/charts/*.png` (4 ảnh) | File CSV đúng cấu trúc chuẩn, có đủ mean/median/std; biểu đồ có tiêu đề, đơn vị và chú thích rõ ràng. |
| **Tuần 6** | 1. Viết phần báo cáo của mình: **Chương 3.2** (Mô hình đe dọa, chống phát lại & xử lý lỗi — 3–4 trang), **Chương 4.2** (Kết quả test dương/âm & thiết lập benchmark — 4–5 trang), **Chương 5.1** (Phân tích số liệu benchmark & chỉ ra điểm nghẽn — 3 trang) gửi TV1 ghép.<br>2. Lập đủ **2 phụ lục bắt buộc**: **(a) Bảng truy vết minh chứng** (Mã MC, Phép thử, Kết quả mong đợi, Kết quả thực tế, Tệp/Log liên quan, Người làm) và **(b) Bảng công khai sử dụng AI** (Công cụ, Mục đích, Phần đã kiểm tra lại, Trách nhiệm nhóm). | Bản thảo Chương 3.2, 4.2, 5.1<br>2 bảng phụ lục hoàn chỉnh | Mọi số liệu trong Chương 5 khớp 100% với file CSV. |

---

## PHẦN 4: QUY TẮC LÀM VIỆC GIT NHANH (TRÁNH XUNG ĐỘT CODE)

1. Mỗi người chỉ sửa các file nằm trong cột **Sản phẩm nộp** của mình — **không sửa đè file của người khác** (nếu cần sửa thì nhắn nhóm trước).
2. Trước khi code mỗi ngày, chạy đúng 1 lệnh: `git pull origin main`.
3. Làm xong mỗi đầu việc thì commit gọn gàng và push:
   ```powershell
   git add <ten_file_cua_ban>
   git commit -m "TV2: implement keys.py and fingerprint"
   git push origin main
   ```
4. **Cả 3 thành viên đều phải có lịch sử commit rõ ràng trên GitHub** và đều phải đọc qua toàn bộ báo cáo trước ngày bảo vệ để trả lời được câu hỏi về kiến trúc chung (tiêu chí chấm 5 điểm của thầy).

---

## PHẦN 5: CHECKLIST HỒ SƠ NỘP CUỐI KỲ (KIỂM TRA ĐỦ 100% TRƯỚC KHI NỘP)

- [ ] **Báo cáo Word & PDF** (25–35 trang không tính phụ lục, trích dẫn chuẩn IEEE).
- [ ] **Phụ lục 1:** Bảng truy vết minh chứng (đủ mã minh chứng → kết quả → file/log → thành viên phụ trách).
- [ ] **Phụ lục 2:** Bảng công khai việc sử dụng AI.
- [ ] **Kho mã nguồn GitHub** chạy được cả 2 chế độ (`X25519+HKDF` và `RSA-3072-OAEP`) + chữ ký `Ed25519`, có `README.md` (phiên bản công cụ, lệnh cài, lệnh chạy, lệnh hoàn nguyên) và `requirements.txt`.
- [ ] **Bộ tài liệu thiết kế:** `packet_spec.md`, `key_design.md`, `threat_model.md`, `test_plan.md`, 2 ảnh sơ đồ (Sequence & State Machine).
- [ ] **Minh chứng kiểm thử:** Script tạo tệp mẫu (`seed=202617`) + `samples/hashes.txt`, bộ `pytest` dương & 5 ca âm + `logs/test_negative.log`, `docs/openssl_crosscheck.log`.
- [ ] **Dữ liệu đo gốc:** `results_by_size.csv`, `results_by_recipients.csv`, `env_info.json` + 4 biểu đồ PNG *(tuyệt đối không dùng ảnh chụp màn hình thay file CSV)*.
- [ ] **Slide thuyết trình** (12–15 slide) + **Video demo ngắn** (3–5 phút).
