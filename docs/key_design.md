# Thiết kế lớp khóa (`keys.py` và `key_exchange.py`)

Tài liệu này mô tả cách tạo khóa, xác thực khóa công khai, bọc/mở khóa `DEK` theo 2 chế độ (`X25519+HKDF` và `RSA-3072-OAEP`) và ký xác thực người gửi bằng `Ed25519`. 

Logic bảo mật cốt lõi của lớp khóa gồm 3 ý:
* **Mã hóa khóa (`X25519+HKDF` / `RSA-3072-OAEP`):** bảo vệ khóa `DEK` để dù hacker chặn được file `.hfc` cũng không lấy được khóa giải mã nội dung.
* **Fingerprint (`SHA-256`):** giúp đối chiếu khóa công khai trước khi gửi, tránh bị hacker tráo khóa.
* **Chữ ký số (`Ed25519`):** xác minh đúng người gửi và phát hiện nếu gói tin bị sửa đổi.

---

## 1. Ba cặp khóa của mỗi người dùng (`src/keys.py`)

Mỗi người dùng không dùng chung 1 khóa cho mọi việc mà có riêng 3 cặp khóa theo đúng nhiệm vụ:

| Cặp khóa | Mục đích | Tên file lưu trong thư mục khóa (`--out <dir>`) |
| :--- | :--- | :--- |
| `X25519` | Trao đổi khóa ở Chế độ 1 (`MODE = 1`) | `<user>_x25519_priv.pem`, `<user>_x25519_pub.pem` |
| `RSA-3072` | Bọc trực tiếp khóa `DEK` ở Chế độ 2 (`MODE = 2`) | `<user>_rsa_priv.pem`, `<user>_rsa_pub.pem` |
| `Ed25519` | Ký và xác minh danh tính người gửi | `<user>_ed25519_priv.pem`, `<user>_ed25519_pub.pem` |

*(Ghi chú: chọn `RSA-3072` vì có mức an toàn ~128-bit tương đương với `X25519` 256-bit.)*

**Định dạng lưu file khóa:**
* Khóa bí mật lưu chuẩn `PEM (PKCS8)`, trong môi trường học tập/lab không đặt mật khẩu mã hóa file khóa (`NoEncryption`) để tiện chạy test tự động.
* Khóa công khai lưu chuẩn `PEM (SubjectPublicKeyInfo)` — nhờ dùng chuẩn này nên công cụ `OpenSSL` đọc và kiểm tra chéo trực tiếp được.

---

## 2. Dấu vân tay khóa — Fingerprint (`src/keys.py`)

Vì đồ án không xây dựng hạ tầng CA/PKI thật, hai bên xác thực khóa công khai của nhau bằng cách đối chiếu dấu vân tay qua kênh ngoài (gọi điện, gặp trực tiếp).

**Cách tính thống nhất:**
1. Đọc khóa công khai từ file `.pem`.
2. Xuất khóa công khai ra dạng nhị phân chuẩn `DER (SubjectPublicKeyInfo)`.
3. Băm mảng byte đó bằng `SHA-256` và lấy chuỗi **64 ký tự hex chữ thường**.

```python
der_bytes = pub_key.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)
fingerprint = hashlib.sha256(der_bytes).hexdigest()
```

Chuỗi `fingerprint` này dùng cho lệnh CLI `fingerprint` và ghi vào trường `rec_fpr` của từng người nhận trong Header JSON.

---

## 3. Hai chế độ bọc và mở khóa `DEK` (`src/key_exchange.py`)

Khi gửi file cho 1 đến 50 người nhận, nội dung file chỉ mã hóa **1 lần duy nhất** bằng khóa `DEK` (32 byte ngẫu nhiên). Sau đó `DEK` được bọc riêng cho từng người nhận để đưa vào mảng `recipients` (đúng 4 trường `rec_id`, `rec_fpr`, `wrap_nonce`, `enc_dek` như trong `packet_spec.md`).

### 3.1. Chế độ 1 (`MODE = 1`): X25519 + HKDF-SHA256

**Khi bọc khóa (`wrap_dek_x25519`):**
1. Sinh 1 cặp khóa tạm thời `eph_priv / eph_pub` (X25519, khóa công khai dài 32 byte dạng raw) dùng riêng cho gói tin này; đổi `eph_pub` sang `base64` để đưa vào Header.
2. Với từng người nhận (`rec_id`, `rec_x25519_pub`):
   * Tính bí mật chung 32 byte: `shared = eph_priv.exchange(rec_x25519_pub)`.
   * Không dùng trực tiếp `shared` làm khóa mà đưa qua `HKDF-SHA256` để dẫn xuất khóa bọc `KEK` (32 byte):
     * `salt = msg_id.encode("utf-8")`
     * `info = f"HFC-v1|X25519|{sender_id}|{rec_id}|{eph_pub_b64}".encode("utf-8")`
   * Sinh `wrap_nonce = os.urandom(12)` (đổi sang `base64` lưu vào trường `wrap_nonce`).
   * Bọc `DEK` bằng `AES-256-GCM`:
     ```python
     wrap_aad = f"DEK-WRAP|{msg_id}|{rec_id}".encode("utf-8")
     enc_dek_bytes = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)  # 48 byte (32B DEK + 16B tag)
     ```
   * Đổi `enc_dek_bytes` sang `base64` lưu vào `enc_dek`, lấy `rec_fpr` từ khóa công khai người nhận.
3. Hủy biến `eph_priv` ngay sau khi bọc xong danh sách người nhận.

**Khi mở khóa (`unwrap_dek_x25519`):**
1. Giải mã `base64` của `eph_pub` (từ Header) thành khóa công khai `X25519PublicKey`.
2. Tính lại `shared = rec_x25519_priv.exchange(eph_pub)` và chạy đúng công thức `HKDF-SHA256` (cùng `salt`, `info`) để lấy `KEK`.
3. Gọi `AESGCM(kek).decrypt(wrap_nonce, enc_dek_bytes, wrap_aad)` để lấy lại 32 byte `DEK`.
4. Nếu sai khóa bí mật hoặc `enc_dek` bị sửa → bắt ngoại lệ và ném `CryptoError(ERR_WRONG_KEY)`.

### 3.2. Chế độ 2 (`MODE = 2`): RSA-3072-OAEP-SHA256

**Khi bọc khóa (`wrap_dek_rsa`):**
* Trường `eph_pub` trong Header và `wrap_nonce` của từng người nhận đều để `null`.
* Với từng người nhận (`rec_id`, `rec_rsa_pub`), bọc thẳng 32 byte `DEK` bằng `RSA-OAEP`:
  ```python
  enc_dek_bytes = rec_rsa_pub.encrypt(
      dek,
      padding.OAEP(
          mgf=padding.MGF1(algorithm=hashes.SHA256()),
          algorithm=hashes.SHA256(),
          label=None,
      ),
  )  # luôn ra đúng 384 byte
  ```
* Đổi `enc_dek_bytes` sang `base64` lưu vào `enc_dek`, kèm `rec_id` và `rec_fpr`.

**Khi mở khóa (`unwrap_dek_rsa`):**
* Dùng `rec_rsa_priv.decrypt(enc_dek_bytes, padding.OAEP(...))` với cùng tham số `MGF1-SHA256` và `SHA256` để thu lại 32 byte `DEK`.
* Nếu dùng nhầm khóa riêng hoặc giải mã thất bại → ném `CryptoError(ERR_WRONG_KEY)`.

### 3.3. So sánh nhanh 2 chế độ về phần khóa

| Tiêu chí | Chế độ 1: X25519 + HKDF | Chế độ 2: RSA-3072-OAEP |
| :--- | :--- | :--- |
| Kích thước `enc_dek` / 1 người nhận | 48 byte (~64 ký tự base64) | 384 byte (~512 ký tự base64) |
| Tổng kích thước khóa cho 50 người nhận | ~2.4 KB (+ 32B `eph_pub`) | ~19.2 KB |
| Khóa tạm cho mỗi gói tin | Có (`eph_priv/eph_pub`) | Không |
| Thời gian sinh khóa & giải mã | Rất nhanh | Chậm hơn rõ rệt khi nhiều người nhận |

---

## 4. Ký và xác minh người gửi bằng `Ed25519` (`src/key_exchange.py`)

Bước này thực hiện khớp với Mục 2.3 trong `docs/packet_spec.md`:

* **Khi ký (`sign_packet`):**
  ```python
  digest = hashlib.sha256(header_bytes + ciphertext + tag).digest()
  signature = sender_ed25519_priv.sign(digest)  # luôn ra đúng 64 byte
  ```
* **Khi xác minh (`verify_packet`):**
  * Tính lại `digest = hashlib.sha256(header_bytes + ciphertext + tag).digest()`.
  * Gọi `sender_ed25519_pub.verify(signature, digest)`.
  * Nếu sai chữ ký, sai người gửi hoặc gói tin đã bị sửa → bắt `InvalidSignature` và ném `CryptoError(ERR_SIGNATURE_INVALID)`.

---

## 5. Danh sách hàm chốt để code (khớp với `packet_spec.md`)

### Trong `src/keys.py`
* `generate_user_keys(user_id: str, out_dir: str | Path) -> dict[str, Path]` — sinh đủ 6 file `.pem` (3 cặp khóa) và trả về đường dẫn từng file.
* `load_private_key(path: str | Path)` — đọc khóa riêng từ file PEM.
* `load_public_key(path: str | Path)` — đọc khóa công khai từ file PEM.
* `get_fingerprint(pub_path: str | Path) -> str` — trả về chuỗi SHA-256 hex 64 ký tự.
* `get_fingerprint_from_key(pub_key) -> str` — tính fingerprint trực tiếp từ đối tượng khóa đã đọc sẵn trong RAM.

### Trong `src/key_exchange.py`
* `wrap_dek_x25519(dek: bytes, sender_id: str, msg_id: str, recipients: list[tuple[str, X25519PublicKey]]) -> tuple[str, list[dict]]` — trả về `(eph_pub_b64, recipient_entries)`.
* `unwrap_dek_x25519(entry: dict, eph_pub_b64: str, sender_id: str, msg_id: str, rec_id: str, rec_priv: X25519PrivateKey) -> bytes` — trả về 32 byte `DEK` hoặc ném `ERR_WRONG_KEY`.
* `wrap_dek_rsa(dek: bytes, recipients: list[tuple[str, RSAPublicKey]]) -> list[dict]` — trả về `recipient_entries`.
* `unwrap_dek_rsa(entry: dict, rec_priv: RSAPrivateKey) -> bytes` — trả về 32 byte `DEK` hoặc ném `ERR_WRONG_KEY`.
* `sign_packet(ed_priv: Ed25519PrivateKey, header_bytes: bytes, ciphertext: bytes, tag: bytes) -> bytes` — trả về 64 byte chữ ký.
* `verify_packet(ed_pub: Ed25519PublicKey, header_bytes: bytes, ciphertext: bytes, tag: bytes, signature: bytes) -> None` — hợp lệ thì không trả về gì, sai thì ném `ERR_SIGNATURE_INVALID`.
