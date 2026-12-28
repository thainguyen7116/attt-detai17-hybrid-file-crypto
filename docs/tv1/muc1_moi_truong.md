# TV1, mục 1: Môi trường và tài liệu cần nắm

## 1. Cài môi trường (PowerShell, tại thư mục gốc repo)

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python docs/tv1/check_env.py
```

Lệnh cuối ghi kết quả vào `docs/tv1/muc1_env_log.txt`. **Đạt** khi dòng `Đang chạy trong .venv` là `có` và dòng mã hóa thử là `đạt`.

## 2. Phần 1–2 của bản phân công: những điểm quyết định

- Nội dung tệp được mã hóa bằng AES-256-GCM với DEK 32 byte và nonce 12 byte. Toàn bộ Header là AAD.
- DEK được bọc riêng cho từng người nhận (1 đến 50) bằng X25519 + HKDF-SHA256 hoặc RSA-3072-OAEP-SHA256.
- Người gửi ký Ed25519 lên SHA-256(header_bytes + ciphertext + tag).
- Gói `.hfc` = 12 byte đầu + Header JSON + ciphertext + tag 16 byte + chữ ký 64 byte.
- `packet.py` và `aead.py` phải đúng tên hàm và ném đúng mã lỗi trong `src/errors.py`.

## 3. Tài liệu gốc và chỗ áp dụng trong đề tài

| Tài liệu | Nên đọc | Điểm cần nắm | Chỗ dùng |
|---|---|---|---|
| [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) | Mục 5 và 6.1 | X25519: khóa 32 byte, hai bên tính ra cùng một bí mật chung | `key_exchange.py`, chế độ 1 |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | Mục 2 | HKDF gồm Extract (dùng salt) rồi Expand (dùng info) để dẫn xuất khóa | salt = msg_id, info gắn người gửi, người nhận, eph_pub |
| [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) | Mục 7.1 | RSAES-OAEP. Khóa 3072 bit cho bản mã 384 byte | `key_exchange.py`, chế độ 2 |
| [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | Mục 5 và 8 | GCM vừa mã hóa vừa xác thực cả AAD. Không được lặp nonce với cùng một khóa | `aead.py` |

## 4. Câu hỏi tự kiểm tra trước khi phản biện

1. Vì sao Header không mã hóa nhưng sửa vào vẫn bị phát hiện?
2. Lặp lại nonce với cùng một khóa trong GCM thì hỏng điều gì?
3. Đã có tag GCM, vì sao vẫn cần chữ ký Ed25519?
4. Vì sao phải kiểm tra chữ ký trước khi mở DEK?
5. Sửa 1 bit bản mã rồi chạy qua CLI thì gặp mã lỗi nào trước, vì sao?
