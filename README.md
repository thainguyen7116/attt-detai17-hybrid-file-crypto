# Đề tài 17 — Thiết kế hệ mã lai cho trao đổi tệp có xác thực

- **Học phần:** An toàn thông tin (3 tín chỉ — UTH)
- **Giảng viên hướng dẫn:** TS. Lê Quốc Tuấn
- **Nhóm thực hiện:** 3 sinh viên (6 tuần)
- **Giới hạn an toàn & đạo đức:** Nguyên mẫu này chỉ phục vụ mục đích học tập và thực nghiệm trong môi trường cục bộ; **không** tuyên bố tương đương các giao thức đã chuẩn hóa và **không** sử dụng để bảo vệ dữ liệu sản xuất thật.

---

## 1. Phiên bản công cụ & môi trường chuẩn

| Thành phần | Phiên bản đã kiểm chứng | Ghi chú |
| :--- | :--- | :--- |
| Python | `3.14.7` | Chạy trong môi trường ảo `.venv` |
| `cryptography` | `51.0.1` | AES-256-GCM, X25519, HKDF-SHA256, RSA-3072-OAEP, Ed25519 |
| `pytest` | `9.2.0` | Bộ kiểm thử tự động dương & âm (5 kịch bản lỗi) |
| `pandas` | `3.1.2` | Tổng hợp dữ liệu đo hiệu năng ra CSV |
| `matplotlib` | `3.11.2` | Vẽ biểu đồ so sánh tốc độ, overhead và điểm nghẽn |
| `OpenSSL` | `3.5.7` | Kiểm tra chéo khóa PEM, SHA-256 và phép thử chuẩn |

---

## 2. Cấu trúc thư mục dự án

```text
attt-detai17-hybrid-file-crypto/
├── src/                        # Mã nguồn chính (packet, aead, keys, key_exchange, replay, logger, cli)
├── tests/                      # Bộ test tự động pytest (test_positive.py, test_negative.py)
├── benchmarks/                 # Script benchmark, file CSV kết quả gốc và biểu đồ PNG
├── samples/                    # Script sinh tệp mẫu cố định (seed=202617) và hashes.txt
├── logs/                       # Log lỗi chuẩn hóa (app.log, test_negative.log)
├── docs/                       # Đề cương, bảng chỉ số, tài liệu IEEE, outline, đặc tả, sơ đồ, Threat Model
│   ├── OUTLINE_HOAN_CHINH_NHOM.md
│   ├── Outline_HoanChinh_ChiaViec_DeTai17.docx
│   ├── 01_de_cuong_chi_tiet.md
│   ├── 02_bang_chi_so_thuc_nghiem.md
│   ├── 03_tai_lieu_tham_khao_ieee.md
│   ├── 04_ke_hoach_phan_cong_chi_tiet.md
│   └── DeCuong_va_PhanCong_DeTai17.docx
├── requirements.txt            # Danh sách phiên bản thư viện cố định
├── .gitignore
└── README.md
```

---

## 3. Hướng dẫn cài đặt và chạy nhanh

### Bước 1: Clone kho mã nguồn và tạo môi trường ảo
```powershell
git clone https://github.com/thainguyen7116/attt-detai17-hybrid-file-crypto.git
cd attt-detai17-hybrid-file-crypto
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Bước 2: Sinh bộ dữ liệu mẫu cố định (`seed = 202617`)
```powershell
python samples/generate_samples.py
```
Lệnh trên tạo 6 tệp mẫu giả lập (`1 KB`, `100 KB`, `1 MB`, `10 MB`, `50 MB`, `100 MB`) trong thư mục `samples/` và xuất bảng đối chiếu `samples/hashes.txt`.

### Bước 3: Chạy kiểm thử & CLI (sẽ hoàn thiện từ Tuần 3–4)
```powershell
# Chạy toàn bộ test dương & âm
pytest -v

# Lệnh CLI dự kiến (Tuần 4)
python -m src.cli keygen --user alice --out keys/
python -m src.cli fingerprint --pub keys/alice_x25519_pub.pem
python -m src.cli encrypt --mode x25519 --in samples/sample_1MB.bin --out samples/sample_1MB.hfc ...
python -m src.cli decrypt --in samples/sample_1MB.hfc --out samples/sample_1MB.dec ...
```

---

## 4. Quy trình hoàn nguyên / dọn dẹp môi trường (Cleanup / Rollback)

Để đưa thư mục làm việc về trạng thái sạch ban đầu (xóa toàn bộ khóa thử nghiệm, tệp mẫu nhị phân, file mã hóa tạm và cache chống phát lại):

```powershell
Remove-Item -Force -ErrorAction SilentlyContinue samples\*.bin, samples\*.hfc, samples\*.dec, samples\*.tmp, replay_cache.json
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue keys, .pytest_cache
```

---

## 5. Tài liệu Tuần 1 & Outline cho cả nhóm (Đã soạn sẵn)
- **Outline hoàn chỉnh chia việc đọc là làm ngay (Markdown):** [docs/OUTLINE_HOAN_CHINH_NHOM.md](docs/OUTLINE_HOAN_CHINH_NHOM.md)
- **Outline hoàn chỉnh bản Word để gửi nhóm:** [docs/Outline_HoanChinh_ChiaViec_DeTai17.docx](docs/Outline_HoanChinh_ChiaViec_DeTai17.docx)
- Đề cương chi tiết: [docs/01_de_cuong_chi_tiet.md](docs/01_de_cuong_chi_tiet.md)
- Bảng chỉ số thực nghiệm: [docs/02_bang_chi_so_thuc_nghiem.md](docs/02_bang_chi_so_thuc_nghiem.md)
- Tài liệu tham khảo chuẩn IEEE: [docs/03_tai_lieu_tham_khao_ieee.md](docs/03_tai_lieu_tham_khao_ieee.md)
- Bản Word Đề cương nộp giảng viên duyệt: [docs/DeCuong_va_PhanCong_DeTai17.docx](docs/DeCuong_va_PhanCong_DeTai17.docx)
