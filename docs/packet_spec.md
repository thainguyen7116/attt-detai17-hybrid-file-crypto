# Đặc tả định dạng gói tin `.hfc`

Tài liệu này quy định cấu trúc của file `.hfc` sau khi mã hóa, để cả 3 thành viên bám theo và code khớp với nhau.

File gốc có thể là bất kỳ loại nào (`.pdf`, `.docx`, `.png`...). Khi mã hóa xong sẽ tạo ra 1 file `.hfc`, còn khi giải mã sẽ khôi phục lại đúng file gốc ban đầu.

---

## 1. Bố cục tổng thể của 1 file `.hfc`

Một file `.hfc` gồm 5 phần nối liền nhau từ đầu đến cuối file:

```text
[ 12 byte đầu ] + [ Header JSON ] + [ Ciphertext ] + [ 16 byte GCM Tag ] + [ 64 byte Chữ ký Ed25519 ]
```

* **12 byte đầu:** ghi nhãn file, phiên bản, chế độ mã hóa và độ dài phần Header.
* **Header JSON:** ghi thông tin người gửi, người nhận, mã chống phát lại, số ngẫu nhiên Nonce và khóa đã bọc cho từng người nhận.
* **Ciphertext:** nội dung file gốc đã mã hóa bằng `AES-256-GCM` (dài đúng bằng file gốc).
* **16 byte GCM Tag:** tem kiểm tra toàn vẹn của `AES-256-GCM` cho cả phần Header lẫn Ciphertext.
* **64 byte Chữ ký Ed25519:** chữ ký số của người gửi nằm ở 64 byte cuối file.

---

## 2. Chi tiết từng phần

### 2.1. Phần 1: 12 byte đầu cố định

| Vị trí byte | Tên trường | Độ dài | Giá trị | Ý nghĩa |
| :-: | :--- | :-: | :--- | :--- |
| 0 – 3 | `MAGIC` | 4 byte | `"HFC1"` | Dấu hiệu nhận biết đúng file `.hfc`. Nếu người dùng đưa nhầm file khác vào sẽ chặn ngay. |
| 4 | `VERSION` | 1 byte | `1` (`0x01`) | Phiên bản định dạng gói. Sau này nâng cấp lên bản 2 thì bản cũ đọc thấy khác `1` sẽ báo lỗi. |
| 5 | `MODE` | 1 byte | `1` hoặc `2` | `1` = dùng X25519 + HKDF, `2` = dùng RSA-3072-OAEP. Bên nhận đọc ô này để gọi đúng hàm mở khóa. |
| 6 – 7 | `FLAGS` | 2 byte | `0` (`0x0000`) | Dự phòng mở rộng sau này (hiện tại luôn ghi `0`). |
| 8 – 11 | `HEADER_LEN` | 4 byte | Số nguyên dương | Ghi phần Header JSON phía sau dài bao nhiêu byte (vì gửi 1 người thì ngắn, gửi 50 người thì dài). |

Trong Python, TV1 đóng/mở 12 byte đầu bằng `struct` (chuẩn big-endian `>`):

```python
# Đóng gói
prefix = struct.pack(">4sBBHI", b"HFC1", 1, mode, 0, len(header_json_bytes))

# Tách ra khi đọc
magic, version, mode, flags, header_len = struct.unpack(">4sBBHI", raw[:12])
```

### 2.2. Phần 2: Header JSON

Phần này để dạng chữ JSON (UTF-8) để bên nhận đọc được thông tin cần thiết trước khi mở khóa. Tuy không mã hóa nhưng phần này sẽ được niêm phong bằng AAD nên nếu ai sửa dù chỉ 1 ký tự thì lúc giải mã sẽ bị chặn.

**Quy ước khi xuất JSON:** luôn sắp xếp khóa theo thứ tự A–Z và bỏ khoảng trắng thừa để mọi máy xuất ra chuỗi byte giống hệt nhau:

```python
header_json_bytes = json.dumps(
    header_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False
).encode("utf-8")
```

*(Lưu ý: không lưu mã băm SHA-256 của file gốc trong Header công khai để tránh lộ dấu hiệu nhận diện file. Việc kiểm tra SHA-256 sẽ so với bảng `samples/hashes.txt` bên ngoài.)*

**Ví dụ 1 Header JSON thực tế (chế độ X25519, gửi từ `alice` cho `bob`):**

```json
{
  "eph_pub": "chuoi_base64_cua_32_byte_khoa_tam",
  "file_nonce": "chuoi_base64_cua_12_byte_nonce",
  "msg_id": "550e8400-e29b-41d4-a716-446655440000",
  "orig_filename": "hopdong.pdf",
  "orig_size": 1048576,
  "recipients": [
    {
      "enc_dek": "chuoi_base64_cua_khoa_DEK_da_boc",
      "rec_fpr": "64_ky_tu_hex_van_tay_SHA256_khoa_bob",
      "rec_id": "bob",
      "wrap_nonce": "chuoi_base64_cua_12_byte_nonce_boc_khoa"
    }
  ],
  "sender_id": "alice",
  "timestamp": 1766370000
}
```

Giải thích các trường trong JSON:

* `sender_id`: tên người gửi (dùng để lấy đúng khóa công khai xác minh chữ ký và đưa vào ngữ cảnh HKDF).
* `msg_id`: chuỗi UUIDv4 sinh ngẫu nhiên mỗi lần gửi. Dùng làm mã chống gửi lại gói cũ (bên nhận lưu lại mã này) và làm `salt` cho HKDF.
* `timestamp`: thời điểm tạo gói (giây UTC) để ghi log.
* `file_nonce`: 12 byte ngẫu nhiên (`os.urandom(12)`) của AES-256-GCM, đổi sang chữ base64 để lưu được vào JSON. Mỗi lần mã hóa phải sinh số mới, không dùng lại.
* `orig_filename`, `orig_size`: tên file gốc (chỉ lấy tên file, bỏ đường dẫn thư mục) và kích thước gốc tính theo byte để kiểm tra file có bị cắt cụt không.
* `eph_pub`: khóa công khai tạm thời X25519 (32 byte dạng base64) tạo riêng cho lần gửi này. Nếu dùng chế độ **RSA (`MODE = 2`)** thì để `null`.
* `recipients`: danh sách người nhận (từ 1 đến 50 người), mỗi người gồm đúng 4 trường:
  * `rec_id`: tên người nhận để bên nhận tìm đúng mục của mình.
  * `rec_fpr`: dấu vân tay SHA-256 khóa công khai của người nhận.
  * `wrap_nonce`: 12 byte nonce riêng cho bước bọc khóa DEK ở chế độ X25519. Nếu dùng chế độ **RSA** thì để `null`.
  * `enc_dek`: khóa DEK (32 byte) sau khi đã bọc lại dạng base64. Ở chế độ X25519 có độ dài gốc 48 byte (32 byte DEK + 16 byte tag bọc); ở chế độ RSA-3072 có độ dài gốc 384 byte.

*(Ghi chú: vì khóa và nonce là dữ liệu nhị phân không ghi thẳng vào JSON được nên nhóm đổi sang chữ bằng `base64`.)*

### 2.3. Phần 3, 4 & 5: Ciphertext, GCM Tag (16 byte) và Chữ ký Ed25519 (64 byte)

* **Cách tính AAD:** ghép phần 12 byte đầu với phần Header JSON:
  ```text
  header_bytes = 12_byte_dau + header_json_bytes
  AAD = header_bytes
  ```
* **Mã hóa nội dung:** dùng `AES-256-GCM` với khóa `DEK` (32 byte ngẫu nhiên), `file_nonce` (12 byte) và `AAD = header_bytes`.
  * Trong thư viện Python `cryptography`, hàm `AESGCM(dek).encrypt(nonce, plaintext, aad)` trả về 1 chuỗi gồm `ciphertext` nối liền với `16 byte tag` ở cuối. Khi đóng gói ta tách 16 byte cuối làm `GCM_TAG`; khi giải mã thì ghép `ciphertext + gcm_tag` lại rồi truyền vào `AESGCM(dek).decrypt(...)`.
* **Chữ ký người gửi (`ED25519_SIG` — 64 byte cuối file):**
  ```text
  digest = SHA-256(header_bytes + ciphertext + gcm_tag)
  signature = Ed25519_Sign(sender_ed25519_priv, digest)
  ```
  Bước này đảm bảo chỉ đúng người gửi mới tạo được gói tin hợp lệ; nếu kẻ khác giả danh người gửi hoặc sửa bất kỳ chỗ nào trong file thì kiểm tra chữ ký sẽ trượt ngay.

---

## 3. Luồng xử lý khi gửi và khi nhận

### Khi gửi (`encrypt`)
1. Đọc file gốc, sinh ngẫu nhiên `DEK` (32 byte), `file_nonce` (12 byte) và `msg_id` (UUIDv4).
2. Bọc `DEK` cho từng người nhận theo chế độ đã chọn (`x25519` hoặc `rsa`). Nếu là `x25519`, tạo khóa tạm `eph_priv/eph_pub` rồi bỏ `eph_priv` ngay sau khi bọc xong.
3. Tạo `header_bytes` (12 byte đầu + Header JSON).
4. Mã hóa file gốc bằng `AES-256-GCM` với `AAD = header_bytes` → lấy `ciphertext` và `gcm_tag`.
5. Ký `Ed25519` lên `SHA-256(header_bytes + ciphertext + gcm_tag)` → ghép tất cả lại ghi ra file `.hfc`.

### Khi nhận (`decrypt`)
Kiểm tra lần lượt đúng 6 bước dưới đây. **Hễ lỗi ở bước nào là dừng ngay**, ghi log, xóa file `.tmp` (nếu có) và không xuất file giải mã ra:

1. **Kiểm tra cấu trúc gói (`src/packet.py`) — theo đúng thứ tự sau:**
   * File nhỏ hơn 12 byte (không đủ đọc phần đầu) → báo `ERR_TRUNCATED_PACKET`.
   * 4 byte đầu khác `"HFC1"` → báo `ERR_INVALID_FORMAT`.
   * `VERSION` khác `1` → báo `ERR_UNSUPPORTED_VERSION`.
   * `MODE` khác `1/2` hoặc `HEADER_LEN == 0` → báo `ERR_INVALID_FORMAT`.
   * Tổng độ dài file nhỏ hơn `12 + HEADER_LEN + 80` (thiếu phần Header hoặc 80 byte Tag + Chữ ký) → báo `ERR_TRUNCATED_PACKET`.
   * JSON bị lỗi cú pháp hoặc thiếu trường bắt buộc → báo `ERR_INVALID_FORMAT`.
   * Độ dài `ciphertext` khác `orig_size` → báo `ERR_TRUNCATED_PACKET`.
2. **Xác minh chữ ký người gửi (`src/key_exchange.py`):** kiểm tra 64 byte cuối bằng khóa công khai `Ed25519` của người gửi. Sai → báo `ERR_SIGNATURE_INVALID`.
3. **Kiểm tra chống phát lại (`src/replay.py`):** kiểm tra `(sender_id, msg_id)` đã có trong `replay_cache.json` chưa. Có rồi → báo `ERR_REPLAY_DETECTED`.
4. **Tìm người nhận & mở khóa `DEK` (`src/cli.py`, `src/key_exchange.py`):** tìm đúng `rec_id` trong `recipients` (không thấy → `ERR_RECIPIENT_NOT_FOUND`), rồi dùng khóa riêng mở `enc_dek` (sai khóa → `ERR_WRONG_KEY`).
5. **Giải mã & kiểm tra thẻ GCM (`src/aead.py`):** gọi `AES-256-GCM` với `AAD = header_bytes`. Nếu sai tag hoặc Header bị sửa → báo `ERR_AUTH_TAG_OR_AAD`.
6. **Ghi file & cập nhật chống phát lại:** ghi nội dung giải mã ra `<out>.tmp`, thành công mới đổi tên thành `<out>`, sau đó mới lưu `(sender_id, msg_id)` vào `replay_cache.json`.

---

## 4. Bảng 9 mã lỗi dùng chung (`src/errors.py`)

| Mã lỗi | Khi nào xảy ra | Module xử lý |
| :--- | :--- | :--- |
| `ERR_INVALID_FORMAT` | Sai nhãn `"HFC1"`, sai mode hoặc hỏng JSON | `src/packet.py` |
| `ERR_UNSUPPORTED_VERSION` | Phiên bản gói khác `1` | `src/packet.py` |
| `ERR_TRUNCATED_PACKET` | File bị cắt cụt, thiếu byte ở bất kỳ phần nào | `src/packet.py` |
| `ERR_SIGNATURE_INVALID` | Chữ ký Ed25519 không hợp lệ | `src/key_exchange.py` |
| `ERR_REPLAY_DETECTED` | Gói tin có `(sender_id, msg_id)` đã từng nhận trước đó | `src/replay.py` |
| `ERR_RECIPIENT_NOT_FOUND` | Không có tên người nhận trong danh sách `recipients` | `src/cli.py` |
| `ERR_WRONG_KEY` | Khóa bí mật sai, không mở được `enc_dek` | `src/key_exchange.py` |
| `ERR_AUTH_TAG_OR_AAD` | Sai thẻ GCM (do sửa bản mã hoặc sửa Header/AAD) | `src/aead.py` |
| `ERR_HASH_MISMATCH` | SHA-256 file sau giải mã không khớp file gốc (bước đối chiếu) | `src/aead.py` / `tests` |

*(Ghi chú cho bước kiểm thử: Trong AES-GCM, sửa bản mã hay sửa Header/AAD đều gây ra cùng một lỗi `InvalidTag`, nên nhóm gộp chung mã `ERR_AUTH_TAG_OR_AAD`. Ngoài ra, vì `decrypt` kiểm tra chữ ký Ed25519 ở Bước 2 trước AES-GCM ở Bước 5, nếu sửa bản mã/Header rồi chạy thẳng qua CLI sẽ gặp `ERR_SIGNATURE_INVALID` trước; để kiểm thử riêng `ERR_AUTH_TAG_OR_AAD`, TV3 gọi trực tiếp `aead.decrypt_payload()` hoặc ký lại gói sau khi sửa trong kịch bản test.)*

---

## 5. Điểm chốt để 3 thành viên bám theo khi code

* **TV1 (`packet.py`, `aead.py`):** đọc/ghi đúng bố cục 5 phần ở Mục 2, xuất JSON với `sort_keys=True`, kiểm tra cắt cụt theo đúng thứ tự Bước 1 và dùng `header_bytes` làm `AAD` cho AES-256-GCM. Hàm `unpack_packet(raw_bytes)` trả về `dict` gồm đúng 8 key sau để TV2 và TV3 gọi khớp:

```python
{
    "version": int,
    "mode": int,
    "flags": int,
    "header_bytes": bytes,   # 12 byte đầu + header_json_bytes (truyền thẳng vào AAD)
    "header": dict,          # dữ liệu Header JSON đã parse
    "ciphertext": bytes,
    "tag": bytes,            # 16 byte GCM_TAG
    "signature": bytes       # 64 byte ED25519_SIG
}
```

* **TV2 (`keys.py`, `key_exchange.py`, `cli.py`):** trả ra mảng `recipients` đúng tên 4 trường (`rec_id`, `rec_fpr`, `wrap_nonce`, `enc_dek`), ký đúng công thức ở Mục 2.3 và ghép lệnh `decrypt` đúng thứ tự 6 bước ở Mục 3.
* **TV3 (`errors.py`, `replay.py`, `logger.py`, `tests/`):** tạo `src/errors.py` đủ 9 mã lỗi ở Mục 4, chặn trùng theo `(sender_id, msg_id)`, và dựa vào vị trí 5 phần ở Mục 1–2 để viết test tấn công (sửa Header, lật 1 bit bản mã, cắt đuôi file, sửa chữ ký).

---

## 6. Ràng buộc kiểm tra trên Header (`src/packet.py`)

`build_header_bytes` và `unpack_packet` cùng áp dụng các ràng buộc sau. Vi phạm → `ERR_INVALID_FORMAT`.

| Trường | Ràng buộc |
| :--- | :--- |
| Header JSON | Là một object và có đủ 8 trường ở Mục 2.2 |
| `sender_id`, `msg_id`, `orig_filename` | Chuỗi khác rỗng |
| `timestamp`, `orig_size` | Số nguyên không âm |
| `file_nonce` | base64 của đúng 12 byte |
| `eph_pub` | `MODE = 1`: base64 của đúng 32 byte; `MODE = 2`: `null` |
| `recipients` | Từ 1 đến 50 mục, mỗi mục có đúng 4 trường, `rec_id` không trùng nhau |
| `rec_fpr` | 64 ký tự hex chữ thường |
| `enc_dek` | base64 của 48 byte (`MODE = 1`) hoặc 384 byte (`MODE = 2`) |
| `wrap_nonce` | `MODE = 1`: base64 của 12 byte; `MODE = 2`: `null` |

## 7. Sơ đồ

Sơ đồ tuần tự gửi/nhận và máy trạng thái: [diagrams/README.md](diagrams/README.md).
