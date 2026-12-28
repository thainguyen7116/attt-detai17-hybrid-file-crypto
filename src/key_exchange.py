"""
src/key_exchange.py — "Đóng phong bì gửi chìa khóa DEK & đóng dấu chữ ký"
Nhiệm vụ của file này:
1. Bọc và mở khóa DEK (chìa khóa khóa nội dung file) cho 1 đến 50 người nhận theo 2 cách:
   - Cách 1 (X25519 + HKDF-SHA256 + AES-GCM): nhanh, phong bì nhỏ gọn.
   - Cách 2 (RSA-3072-OAEP-SHA256): bọc trực tiếp bằng khóa công khai RSA, dùng để so sánh.
2. Ký tên người gửi (Ed25519) lên toàn bộ gói tin và kiểm tra chữ ký khi nhận.
"""

import base64
import hashlib
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.errors import CryptoError, ERR_SIGNATURE_INVALID, ERR_WRONG_KEY
from src.keys import get_fingerprint_from_key


# -----------------------------------------------------------------------------
# HÀM PHỤ: DẪN XUẤT KHÓA BỌC KEK TỪ BÍ MẬT CHUNG X25519
# -----------------------------------------------------------------------------
def _derive_kek_x25519(
    shared_secret: bytes,
    sender_id: str,
    rec_id: str,
    msg_id: str,
    eph_pub_b64: str,
) -> bytes:
    """
    Không dùng trực tiếp bí mật chung X25519 làm khóa mà "trộn" thêm ngữ cảnh
    (người gửi, người nhận, mã gói hàng msg_id, khóa tạm eph_pub) qua HKDF-SHA256
    để tạo ra khóa bọc KEK dài 32 byte riêng biệt cho đúng người nhận đó.
    """
    info = f"HFC-v1|X25519|{sender_id}|{rec_id}|{eph_pub_b64}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=msg_id.encode("utf-8"),
        info=info,
    )
    return hkdf.derive(shared_secret)


# =============================================================================
# PHẦN 1: CHẾ ĐỘ 1 — BỌC VÀ MỞ KHÓA DEK BẰNG X25519 + HKDF-SHA256
# =============================================================================
def wrap_dek_x25519(
    dek: bytes,
    sender_id: str,
    msg_id: str,
    recipients: list[tuple[str, x25519.X25519PublicKey]],
) -> tuple[str, list[dict]]:
    """
    Lúc GỬI (Cách 1): Bỏ chìa khóa DEK vào từng phong bì riêng cho từng người nhận.
    Trả về:
    - eph_pub_b64: phần công khai của chìa khóa tạm (để dán lên Header cho người nhận tính lại mật mã)
    - entries    : danh sách phong bì khóa của từng người nhận (đưa vào mảng recipients trong Header)
    """
    if not recipients:
        raise ValueError("Danh sách người nhận không được rỗng")

    # Bước 1: Tạo 1 cặp khóa tạm dùng 1 lần duy nhất cho chuyến hàng này
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    eph_pub_b64 = base64.b64encode(eph_pub_raw).decode("ascii")

    # Bước 2: Lần lượt làm 1 phong bì khóa riêng cho từng người nhận
    entries = []
    for rec_id, rec_pub in recipients:
        if not isinstance(rec_pub, x25519.X25519PublicKey):
            raise CryptoError(ERR_WRONG_KEY, f"Khóa công khai của {rec_id} không phải X25519")

        # Ghép khóa tạm với khóa công khai của người nhận -> tạo bí mật chung chỉ 2 người biết
        shared = eph_priv.exchange(rec_pub)
        # Đưa qua HKDF để lấy khóa bọc phong bì (KEK 32 byte)
        kek = _derive_kek_x25519(shared, sender_id, rec_id, msg_id, eph_pub_b64)

        # Sinh số ngẫu nhiên 12 byte (wrap_nonce) và khóa chìa DEK bằng AES-256-GCM
        wrap_nonce = os.urandom(12)
        wrap_aad = f"DEK-WRAP|{msg_id}|{rec_id}".encode("utf-8")
        enc_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)

        # Đóng gói thành 1 mục đúng 4 trường theo đặc tả packet_spec.md
        entries.append(
            {
                "rec_id": rec_id,
                "rec_fpr": get_fingerprint_from_key(rec_pub),
                "wrap_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
                "enc_dek": base64.b64encode(enc_dek).decode("ascii"),
            }
        )

    # Bước 3: Bọc xong cho tất cả mọi người thì hủy luôn khóa tạm trong RAM
    del eph_priv
    return eph_pub_b64, entries


def unwrap_dek_x25519(
    entry: dict,
    eph_pub_b64: str,
    sender_id: str,
    msg_id: str,
    rec_id: str,
    rec_priv: x25519.X25519PrivateKey,
) -> bytes:
    """
    Lúc NHẬN (Cách 1): Người nhận dùng khóa bí mật X25519 trong túi mình để mở phong bì lấy lại DEK.
    Nếu dùng nhầm khóa hoặc phong bì bị sửa -> báo lỗi ERR_WRONG_KEY ngay.
    """
    if not isinstance(rec_priv, x25519.X25519PrivateKey):
        raise CryptoError(ERR_WRONG_KEY, "Khóa bí mật không phải loại X25519")

    try:
        # Đọc lại khóa tạm eph_pub, wrap_nonce và enc_dek từ dạng chữ base64 về byte
        eph_pub_raw = base64.b64decode(eph_pub_b64)
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
        wrap_nonce = base64.b64decode(entry["wrap_nonce"])
        enc_dek = base64.b64decode(entry["enc_dek"])

        # Tính lại đúng bí mật chung và khóa bọc KEK giống hệt lúc người gửi bọc
        shared = rec_priv.exchange(eph_pub)
        kek = _derive_kek_x25519(shared, sender_id, rec_id, msg_id, eph_pub_b64)
        wrap_aad = f"DEK-WRAP|{msg_id}|{rec_id}".encode("utf-8")

        # Mở phong bì lấy lại 32 byte khóa DEK gốc
        return AESGCM(kek).decrypt(wrap_nonce, enc_dek, wrap_aad)
    except (InvalidTag, ValueError, KeyError, TypeError) as exc:
        raise CryptoError(ERR_WRONG_KEY, "Không mở được khóa DEK (sai khóa bí mật hoặc gói bọc bị sửa)") from exc


# =============================================================================
# PHẦN 2: CHẾ ĐỘ 2 — BỌC VÀ MỞ KHÓA DEK BẰNG RSA-3072-OAEP-SHA256
# =============================================================================
def wrap_dek_rsa(
    dek: bytes,
    recipients: list[tuple[str, rsa.RSAPublicKey]],
) -> list[dict]:
    """
    Lúc GỬI (Cách 2): Lấy thẳng khóa công khai RSA-3072 của từng người nhận để khóa chìa DEK.
    Cách này không cần khóa tạm và không cần wrap_nonce (để None), nhưng mỗi phong bì nặng 384 byte.
    """
    if not recipients:
        raise ValueError("Danh sách người nhận không được rỗng")

    entries = []
    for rec_id, rec_pub in recipients:
        if not isinstance(rec_pub, rsa.RSAPublicKey):
            raise CryptoError(ERR_WRONG_KEY, f"Khóa công khai của {rec_id} không phải RSA")

        # Khóa trực tiếp 32 byte DEK bằng chuẩn đệm an toàn OAEP-SHA256
        enc_dek = rec_pub.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        entries.append(
            {
                "rec_id": rec_id,
                "rec_fpr": get_fingerprint_from_key(rec_pub),
                "wrap_nonce": None,
                "enc_dek": base64.b64encode(enc_dek).decode("ascii"),
            }
        )

    return entries


def unwrap_dek_rsa(entry: dict, rec_priv: rsa.RSAPrivateKey) -> bytes:
    """Lúc NHẬN (Cách 2): Dùng khóa bí mật RSA-3072 của người nhận mở phong bì lấy lại DEK."""
    if not isinstance(rec_priv, rsa.RSAPrivateKey):
        raise CryptoError(ERR_WRONG_KEY, "Khóa bí mật không phải loại RSA")

    try:
        enc_dek = base64.b64decode(entry["enc_dek"])
        return rec_priv.decrypt(
            enc_dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise CryptoError(ERR_WRONG_KEY, "Không mở được khóa DEK bằng khóa bí mật RSA") from exc


# =============================================================================
# PHẦN 3: CHỮ KÝ SỐ ED25519 — ĐÓNG DẤU NGƯỜI GỬI & KIỂM TRA TOÀN VẸN
# =============================================================================
def sign_packet(
    ed_priv: ed25519.Ed25519PrivateKey,
    header_bytes: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """
    Lúc GỬI: Gom toàn bộ gói hàng (Nhãn hộp + Nội dung đã khóa + Tem niêm phong GCM),
    băm gọn bằng SHA-256 rồi dùng khóa bí mật Ed25519 của người gửi đóng dấu (luôn ra 64 byte).
    """
    if not isinstance(ed_priv, ed25519.Ed25519PrivateKey):
        raise CryptoError(ERR_WRONG_KEY, "Khóa ký không phải loại Ed25519")

    digest = hashlib.sha256(header_bytes + ciphertext + tag).digest()
    return ed_priv.sign(digest)


def verify_packet(
    ed_pub: ed25519.Ed25519PublicKey,
    header_bytes: bytes,
    ciphertext: bytes,
    tag: bytes,
    signature: bytes,
) -> None:
    """
    Lúc NHẬN: Băm lại gói hàng rồi dùng khóa công khai Ed25519 của người gửi để soi chữ ký.
    Nếu có kẻ giả mạo người gửi hoặc sửa dù chỉ 1 byte trong gói -> ném ERR_SIGNATURE_INVALID ngay.
    """
    if not isinstance(ed_pub, ed25519.Ed25519PublicKey):
        raise CryptoError(ERR_SIGNATURE_INVALID, "Khóa xác minh không phải loại Ed25519")

    digest = hashlib.sha256(header_bytes + ciphertext + tag).digest()
    try:
        ed_pub.verify(signature, digest)
    except InvalidSignature as exc:
        raise CryptoError(ERR_SIGNATURE_INVALID, "Chữ ký số không hợp lệ hoặc gói tin đã bị chỉnh sửa") from exc
