# KẾ HOẠCH PHÂN CÔNG CÔNG VIỆC CHI TIẾT (ĐÃ CHỐT SẴN — LÀM THEO NGAY)

> **Nguyên tắc bản kế hoạch này:** Mọi quyết định kỹ thuật (ngôn ngữ, thư viện, định dạng gói tin, tên file, tên lệnh CLI, kịch bản test, cấu trúc CSV, mã lỗi) **đều đã được chốt sẵn**. Các thành viên không cần họp bàn lại — chỉ cần kéo repo về và thực hiện đúng danh sách đầu việc được giao theo từng tuần.

---

## 1. Bảng phân công mảng phụ trách (Đã cân bằng tải)

| Thành viên | Họ và tên / MSSV | Mảng phụ trách chính | Các file chịu trách nhiệm chính |
| :--- | :--- | :--- | :--- |
| **TV1** | *(Điền tên)* | Đề cương, Đặc tả gói tin `.hfc`, Sơ đồ tuần tự & máy trạng thái, Lõi gói tin & AEAD, Kiểm tra tái tạo máy khác, Tổng hợp báo cáo | `docs/01_de_cuong_chi_tiet.md`, `docs/packet_spec.md`, `src/packet.py`, `src/aead.py`, `README.md`, Báo cáo tổng hợp |
| **TV2** | *(Điền tên)* | Khởi tạo Repo & môi trường, Thiết kế & code lớp khóa (`X25519+HKDF`, `RSA-3072-OAEP`, `Ed25519`, Fingerprint), Ghép CLI, Kiểm tra chéo OpenSSL, Slide & Video demo | `requirements.txt`, `docs/key_design.md`, `src/keys.py`, `src/key_exchange.py`, `src/cli.py`, `docs/openssl_crosscheck.log`, Slide + Video |
| **TV3** | *(Điền tên)* | Bảng chỉ số, Threat Model, Test Plan, Chống phát lại & Log lỗi, Sinh tệp mẫu, Bộ test tự động `pytest` (dương + 5 ca âm), Benchmark CSV + biểu đồ, Bảng truy vết & Bảng AI | `docs/02_bang_chi_so_thuc_nghiem.md`, `docs/threat_model.md`, `docs/test_plan.md`, `src/replay.py`, `src/logger.py`, `samples/generate_samples.py`, `tests/*.py`, `benchmarks/*.py` |

*(Ghi chú: Đã chuyển `src/replay.py` và `src/logger.py` sang TV3 ở Tuần 3 để cân bằng khối lượng với TV1 và khớp trực tiếp với công việc viết test lỗi của TV3 ở Tuần 4.)*

---

## 2. Chi tiết công việc từng tuần (Checklist cụ thể, không cần họp chốt)

### Tuần 1: Hoàn thiện đề cương & môi trường (**ĐÃ CHUẨN BỊ SẴN TRONG REPO**)
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể | Trạng thái |
| :-: | :--- | :-: | :--- | :-: |
| 1 | Hoàn thiện bản đề cương chi tiết (3 câu hỏi nghiên cứu, phạm vi, phần chưa làm, kiến trúc chốt sẵn, tiêu chí chấp nhận) | TV1 | `docs/01_de_cuong_chi_tiet.md` & file `.docx` nộp thầy | Đã soạn sẵn (điền tên/MSSV để nộp) |
| 2 | Lập bảng 11 chỉ số đo (M1–M11), kịch bản chạy lặp và cấu trúc cột CSV | TV3 | `docs/02_bang_chi_so_thuc_nghiem.md` | Đã soạn sẵn |
| 3 | Tạo repo GitHub, phân chia thư mục `src/`, `tests/`, `benchmarks/`, `samples/`, `docs/`, ghi phiên bản vào `requirements.txt` | TV2 | Repo GitHub + `requirements.txt` | Đã khởi tạo sẵn |
| 4 | Tổng hợp 11 tài liệu gốc chuẩn IEEE (RFC 7748, 5869, 8017, 5116, 8032, 9180, NIST SP 800-38D, 800-57, FIPS 180-4) | Cả nhóm | `docs/03_tai_lieu_tham_khao_ieee.md` | Đã soạn sẵn |
| 5 | Điền Họ tên + MSSV 3 thành viên vào file Word đề cương và nộp giảng viên phê duyệt | TV1 | Phiếu duyệt đề cương | Cần điền tên & nộp |

### Tuần 2: Đặc tả kỹ thuật trước khi viết code
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể |
| :-: | :--- | :-: | :--- |
| 6 | Viết chi tiết byte-level cho định dạng gói `.hfc` dựa theo mục 4.3 của Đề cương (`MAGIC="HFC1"`, `VERSION=0x01`, `MODE=0x01/0x02`, header JSON chuẩn hóa thứ tự khóa `sort_keys=True`, `ciphertext`, `gcm_tag` 16B, `ed25519_sig` 64B) | TV1 | `docs/packet_spec.md` |
| 7 | Viết tài liệu thiết kế chi tiết 2 luồng bọc khóa (`X25519+HKDF-SHA256` với `salt=msg_id`, `info="HFC-v1|..."` và `RSA-3072-OAEP-SHA256`), cách tính fingerprint SHA-256 và luồng ký/xác minh `Ed25519` | TV2 | `docs/key_design.md` |
| 8 | Vẽ 2 sơ đồ bằng Draw.io (export PNG + giữ file `.drawio`): (1) Sơ đồ tuần tự gửi/nhận tệp và (2) Sơ đồ máy trạng thái xử lý luồng đúng + 9 mã lỗi chuẩn hóa | TV1 | `docs/diagrams/sequence.png`, `docs/diagrams/state_machine.png` |
| 9 | Viết bảng Mô hình đe dọa (Threat Model): phân tích các bề mặt tấn công (nghe lén, sửa ciphertext, sửa AAD/header, giả mạo người gửi, phát lại gói cũ, cắt cụt gói, lộ khóa) + biện pháp chặn + các vấn đề ngoài phạm vi (thu hồi khóa, CA thật) | TV3 | `docs/threat_model.md` |
| 10 | Viết Kế hoạch kiểm thử (Test Plan): liệt kê mã test `TC-POS-01..06` và `TC-NEG-01..05`, đầu vào, mã lỗi mong đợi và cấu hình máy đo baseline | TV3 | `docs/test_plan.md` |

### Tuần 3: Cài đặt mã nguồn lõi cho cả 2 phương án
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể |
| :-: | :--- | :-: | :--- |
| 11 | Code đóng gói/đọc gói tin `pack_packet()` / `unpack_packet()` kiểm tra `MAGIC`, `VERSION`, độ dài tối thiểu trước khi đọc payload | TV1 | `src/packet.py` |
| 12 | Code mã hóa/giải mã tệp `AES-256-GCM` (`encrypt_payload`, `decrypt_payload`), đưa toàn bộ raw header vào `AAD`, sinh `DEK` 32B & `nonce` 12B bằng `os.urandom()`, tính và đối chiếu `SHA-256` | TV1 | `src/aead.py` |
| 13 | Code sinh cặp khóa (`X25519`, `RSA-3072`, `Ed25519`), lưu/đọc định dạng `PEM`, tính chuỗi dấu vân tay `SHA-256` của khóa công khai | TV2 | `src/keys.py` |
| 14 | Code bọc/mở khóa `DEK` cho cả 2 chế độ (`wrap_dek_x25519` / `unwrap_dek_x25519` với `HKDF-SHA256` và `wrap_dek_rsa` / `unwrap_dek_rsa` với `RSA-OAEP-SHA256`), hỗ trợ danh sách 1..N người nhận, kèm hàm ký & xác minh `Ed25519` | TV2 | `src/key_exchange.py` |
| 15 | Code cơ chế chống phát lại (`ReplayStore` lưu `(sender_id, msg_id)` vào `replay_cache.json`) và bộ ghi log lỗi chuẩn hóa JSON/text (`logger.py` có bộ lọc đảm bảo không bao giờ in DEK/private key) | TV3 | `src/replay.py`, `src/logger.py` |
| 16 | Chạy `samples/generate_samples.py` tạo 6 tệp mẫu (`1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB`) theo `seed=202617` và lưu bảng mã băm gốc | TV3 | `samples/hashes.txt` (không commit file `.bin` nặng lên Git) |

### Tuần 4: Ghép CLI, kiểm tra chéo OpenSSL và chạy kiểm thử tự động
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể |
| :-: | :--- | :-: | :--- |
| 17 | Ghép tất cả module thành công cụ dòng lệnh `python -m src.cli` với 4 lệnh cố định: `keygen`, `fingerprint`, `encrypt --mode x25519\|rsa --recipients ...`, `decrypt` (xử lý ghi qua tệp `.tmp` rồi mới đổi tên; lỗi thì xóa ngay `.tmp`) | TV2 | `src/cli.py` |
| 18 | Chạy kiểm tra chéo bằng `OpenSSL`: xác minh khóa PEM đọc được bằng `openssl pkey -pubin -text`, đối chiếu `openssl dgst -sha256` và đối chiếu 1 mẫu `RSA-OAEP` | TV2 | `docs/openssl_crosscheck.log` |
| 19 | Viết test tự động luồng đúng (`pytest`): mã hóa/giải mã 1 người nhận và 5 người nhận ở cả 2 chế độ `x25519` và `rsa`, đối chiếu khớp `SHA-256` | TV3 | `tests/test_positive.py` |
| 20 | Viết test tự động cho đủ 5 ca tấn công bắt buộc: (1) sai khóa bí mật, (2) đảo 1 bit ciphertext, (3) sửa 1 byte header/AAD, (4) giải mã lặp cùng gói tin (replay), (5) cắt bớt 10 byte cuối file + kiểm tra log không lộ khóa | TV3 | `tests/test_negative.py` + `tests/negative_error.log` |
| 21 | Chạy toàn bộ `pytest -v`, sửa lỗi ngoại lệ, cập nhật lại `docs/packet_spec.md` nếu có chỉnh sửa nhỏ, merge nhánh ổn định về `main` | Cả nhóm | Nhánh `main` xanh 100% test |

### Tuần 5: Chạy Benchmark đo hiệu năng và kiểm tra tái tạo
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể |
| :-: | :--- | :-: | :--- |
| 22 | Chạy benchmark Kịch bản 1 (theo kích thước `1 KB → 100 MB`, 10–20 lần lặp) cho cả 2 chế độ, xuất CSV thô + tổng hợp + `env_info.json` | TV3 | `benchmarks/bench_size.py`, `benchmarks/results_by_size.csv` |
| 23 | Chạy benchmark Kịch bản 2 (theo số người nhận `1, 5, 10, 25, 50` người), đo tách riêng `key_wrap_ms`, `aead_ms`, `io_ms` và `overhead_bytes` | TV3 | `benchmarks/bench_recipients.py`, `benchmarks/results_by_recipients.csv` |
| 24 | Viết script `matplotlib` vẽ tối thiểu 4 biểu đồ rõ nét: (1) Thời gian mã hóa/giải mã theo kích thước tệp, (2) Phân rã thời gian Key Wrap / AEAD / I/O, (3) Thời gian theo số người nhận, (4) Độ phình kích thước gói tin (`overhead_bytes`) theo số người nhận | TV3 | `benchmarks/plot_charts.py`, `benchmarks/charts/*.png` |
| 25 | Lập bảng so sánh toàn diện 2 phương án (`X25519+HKDF` vs `RSA-3072-OAEP`) về tốc độ, kích thước gói, chi phí sinh khóa và cách quản lý khóa; chỉ ra điểm nghẽn chính | TV2 (TV3 cung cấp CSV) | `docs/comparison_analysis.md` |
| 26 | Kéo repo sang máy tính thứ 2 (hoặc thư mục sạch mới), làm theo đúng từng lệnh trong `README.md` để xác nhận tái tạo thành công 100%, viết rõ mục **Quy trình hoàn nguyên (Cleanup/Rollback)** | TV1 | `README.md` hoàn chỉnh + log xác nhận chạy máy khác |

### Tuần 6: Hoàn thiện báo cáo, minh chứng và bảo vệ
| STT | Công việc cụ thể | Người làm | Đầu ra cụ thể |
| :-: | :--- | :-: | :--- |
| 27 | Ghép bài báo cáo của 3 thành viên (25–35 trang không tính phụ lục), thống nhất định dạng, đánh số hình/bảng, kiểm tra trích dẫn chuẩn IEEE | TV1 | `BaoCao_DeTai17_ATTT.docx` & `.pdf` |
| 28 | Hoàn thiện 2 phụ lục bắt buộc: **Bảng truy vết minh chứng** (mã minh chứng, phép thử, mong đợi, thực tế, tệp/ảnh, người chịu trách nhiệm) và **Bảng công khai sử dụng AI** | TV3 (cả nhóm ký xác nhận) | 2 bảng phụ lục trong báo cáo |
| 29 | Làm slide thuyết trình (12–15 slide, tập trung kiến trúc, demo 5 lỗi & biểu đồ) và quay 1 video demo ngắn (~3 phút) chạy CLI + test lỗi dự phòng | TV2 | `Slide_DeTai17.pptx` + `demo_detai17.mp4` |
| 30 | Tổng duyệt hỏi đáp chéo 15 phút (mỗi người đều phải giải thích được luồng mã lai, vai trò HKDF/AAD/Nonce và đọc hiểu biểu đồ benchmark) | Cả nhóm | Sẵn sàng bảo vệ |
| 31 | Rà soát danh mục hồ sơ nộp theo trang 2–3 `detai.pdf` và nộp đúng hạn | TV1 | Hồ sơ nộp hoàn chỉnh |

---

## 3. Phân công viết báo cáo (25–35 trang, chuẩn IEEE)

| Chương | Nội dung chính | Số trang dự kiến | Người viết |
| :--- | :--- | :-: | :-: |
| **Chương 1** | Đặt vấn đề, câu hỏi nghiên cứu, mục tiêu, phạm vi và tiêu chí chấp nhận | 2–3 trang | TV1 |
| **Chương 2** | Cơ sở lý thuyết: Hệ mã lai, AEAD (AES-GCM, AAD, Nonce), X25519, HKDF & phân tách khóa, RSA-OAEP, Ed25519 & dấu vân tay khóa | 6–7 trang | TV1 (mục 2.1–2.2), TV2 (mục 2.3–2.5) |
| **Chương 3** | Thiết kế hệ thống: Đặc tả gói tin `.hfc`, versioning, chống phát lại, xử lý lỗi, sơ đồ tuần tự, máy trạng thái và Mô hình đe dọa | 7–8 trang | TV1 (gói tin, sơ đồ), TV3 (Threat Model, chống phát lại) |
| **Chương 4** | Triển khai & thực nghiệm: Môi trường/phiên bản công cụ, cài đặt 2 phương án, CLI, kiểm tra chéo OpenSSL, bộ test dương/âm và kịch bản benchmark | 8–9 trang | TV2 (cài đặt, CLI, OpenSSL), TV3 (test, benchmark) |
| **Chương 5** | Kết quả, thảo luận & giới hạn: So sánh X25519 với RSA-OAEP, phân tích điểm nghẽn, các vấn đề chưa giải quyết (thu hồi khóa, CA thật, streaming) và hướng cải tiến | 4–5 trang | TV3 (số liệu, điểm nghẽn), TV1 (giới hạn, cải tiến) |
| **Chương 6 & TLTK** | Kết luận và danh mục tài liệu tham khảo chuẩn IEEE | 2 trang | TV1 tổng hợp |
| **Phụ lục** | Bảng truy vết minh chứng, Bảng công khai dùng AI, trích dẫn log mẫu (không tính vào 25–35 trang) | Riêng | TV3 & TV1 |
