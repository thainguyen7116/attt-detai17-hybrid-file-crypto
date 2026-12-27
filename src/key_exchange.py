"""
src/key_exchange.py
Xử lý bọc/mở khóa DEK cho 1..50 người nhận theo 2 chế độ (X25519+HKDF và RSA-3072-OAEP)
và ký/xác minh gói tin bằng chữ ký số Ed25519.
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


def _derive_kek_x25519(
    shared_secret: bytes,
    sender_id: str,
    rec_id: str,
    msg_id: str,
    eph_pub_b64: str,
) -> bytes:
    """Dẫn xuất khóa bọc KEK (32 byte) từ bí mật chung X25519 bằng HKDF-SHA256."""
    info = f"HFC-v1|X25519|{sender_id}|{rec_id}|{eph_pub_b64}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=msg_id.encode("utf-8"),
        info=info,
    )
    return hkdf.derive(shared_secret)

# CHẾ ĐỘ 1: X25519 (ECDH) + HKDF-SHA256 + AES-256-GCM
def wrap_dek_x25519(
    dek: bytes,
    sender_id: str,
    msg_id: str,
    recipients: list[tuple[str, x25519.X25519PublicKey]],
) -> tuple[str, list[dict]]:
    """
    Bọc khóa DEK cho danh sách người nhận bằng Chế độ 1 (X25519 + HKDF-SHA256).
    Trả về: (eph_pub_b64, danh sách entry đưa vào trường recipients của Header JSON).
    """
    if not recipients:
        raise ValueError("Danh sách người nhận không được rỗng")

    # Sinh 1 cặp khóa tạm thời dùng riêng cho gói tin này
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    eph_pub_b64 = base64.b64encode(eph_pub_raw).decode("ascii")

    entries = []
    for rec_id, rec_pub in recipients:
        if not isinstance(rec_pub, x25519.X25519PublicKey):
            raise CryptoError(ERR_WRONG_KEY, f"Khóa công khai của {rec_id} không phải X25519")

        shared = eph_priv.exchange(rec_pub)
        kek = _derive_kek_x25519(shared, sender_id, rec_id, msg_id, eph_pub_b64)

        wrap_nonce = os.urandom(12)
        wrap_aad = f"DEK-WRAP|{msg_id}|{rec_id}".encode("utf-8")
        enc_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)

        entries.append(
            {
                "rec_id": rec_id,
                "rec_fpr": get_fingerprint_from_key(rec_pub),
                "wrap_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
                "enc_dek": base64.b64encode(enc_dek).decode("ascii"),
            }
        )

    # Xóa tham chiếu khóa tạm sau khi bọc xong cho tất cả người nhận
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
    """Mở khóa DEK ở Chế độ 1 bằng khóa bí mật X25519 của người nhận."""
    if not isinstance(rec_priv, x25519.X25519PrivateKey):
        raise CryptoError(ERR_WRONG_KEY, "Khóa bí mật không phải loại X25519")

    try:
        eph_pub_raw = base64.b64decode(eph_pub_b64)
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_raw)
        wrap_nonce = base64.b64decode(entry["wrap_nonce"])
        enc_dek = base64.b64decode(entry["enc_dek"])

        shared = rec_priv.exchange(eph_pub)
        kek = _derive_kek_x25519(shared, sender_id, rec_id, msg_id, eph_pub_b64)
        wrap_aad = f"DEK-WRAP|{msg_id}|{rec_id}".encode("utf-8")

        return AESGCM(kek).decrypt(wrap_nonce, enc_dek, wrap_aad)
    except (InvalidTag, ValueError, KeyError, TypeError) as exc:
        raise CryptoError(ERR_WRONG_KEY, "Không mở được khóa DEK (sai khóa bí mật hoặc gói bọc bị sửa)") from exc


# CHẾ ĐỘ 2: RSA-3072-OAEP-SHA256
def wrap_dek_rsa(
    dek: bytes,
    recipients: list[tuple[str, rsa.RSAPublicKey]],
) -> list[dict]:
    """Bọc trực tiếp khóa DEK cho danh sách người nhận bằng RSA-3072-OAEP-SHA256."""
    if not recipients:
        raise ValueError("Danh sách người nhận không được rỗng")

    entries = []
    for rec_id, rec_pub in recipients:
        if not isinstance(rec_pub, rsa.RSAPublicKey):
            raise CryptoError(ERR_WRONG_KEY, f"Khóa công khai của {rec_id} không phải RSA")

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
    """Mở khóa DEK ở Chế độ 2 bằng khóa bí mật RSA-3072 của người nhận."""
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


# CHỮ KÝ SỐ ED25519 (XÁC THỰC NGƯỜI GỬI & TOÀN VẸN GÓI TIN)
def sign_packet(
    ed_priv: ed25519.Ed25519PrivateKey,
    header_bytes: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """Ký lên SHA-256(header_bytes || ciphertext || tag), trả về 64 byte chữ ký Ed25519."""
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
    """Kiểm tra chữ ký Ed25519 của người gửi; sai chữ ký sẽ ném ERR_SIGNATURE_INVALID."""
    if not isinstance(ed_pub, ed25519.Ed25519PublicKey):
        raise CryptoError(ERR_SIGNATURE_INVALID, "Khóa xác minh không phải loại Ed25519")

    digest = hashlib.sha256(header_bytes + ciphertext + tag).digest()
    try:
        ed_pub.verify(signature, digest)
    except InvalidSignature as exc:
        raise CryptoError(ERR_SIGNATURE_INVALID, "Chữ ký số không hợp lệ hoặc gói tin đã bị chỉnh sửa") from exc
