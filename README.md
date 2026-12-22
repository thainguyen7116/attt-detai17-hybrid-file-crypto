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
├── src/                        # Mã nguồn chính (errors, packet, aead, keys, key_exchange, replay, logger, cli)
├── tests/                      # Bộ test tự động pytest (conftest, test_positive, test_negative)
├── benchmarks/                 # Script benchmark, file CSV kết quả gốc và biểu đồ PNG
├── samples/                    # Script sinh tệp mẫu cố định (seed=202617) và hashes.txt
├── logs/                       # Log lỗi chuẩn hóa (app.log, test_negative.log)
├── docs/                       # Tài liệu phân công công việc & đặc tả kỹ thuật
│   ├── OUTLINE_HOAN_CHINH_NHOM.md
│   ├── Outline_HoanChinh_ChiaViec_DeTai17.docx
│   └── packet_spec.md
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

### Bước 3: Chạy kiểm thử & CLI (hoàn thiện ở Tuần 3–4)
```powershell
# Chạy toàn bộ test dương & âm
pytest -v

# 4 lệnh CLI chuẩn
python -m src.cli keygen --user alice --out keys/
python -m src.cli fingerprint --pub keys/alice_x25519_pub.pem
python -m src.cli encrypt --mode x25519 --sender alice --sender-sign-key keys/alice_ed25519_priv.pem --recipients bob:keys/bob_x25519_pub.pem --in samples/sample_1MB.bin --out samples/sample_1MB.hfc
python -m src.cli decrypt --recipient bob --priv-key keys/bob_x25519_priv.pem --sender-verify-key keys/alice_ed25519_pub.pem --in samples/sample_1MB.hfc --out samples/sample_1MB.dec
```

---

## 4. Quy trình hoàn nguyên / dọn dẹp môi trường (Cleanup / Rollback)

```powershell
Remove-Item -Force -ErrorAction SilentlyContinue samples\*.bin, samples\*.hfc, samples\*.dec, samples\*.tmp, replay_cache.json
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue keys, .pytest_cache
```

---

## 5. Tài liệu phân chia công việc (Bản mới nhất)
- **Đọc trực tiếp trên GitHub:** [docs/OUTLINE_HOAN_CHINH_NHOM.md](docs/OUTLINE_HOAN_CHINH_NHOM.md)
- **Tải bản Word gửi nhóm:** [docs/Outline_HoanChinh_ChiaViec_DeTai17.docx](docs/Outline_HoanChinh_ChiaViec_DeTai17.docx)
