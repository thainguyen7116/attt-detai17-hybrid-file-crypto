"""
src/keys.py
Quản lý khóa cho người dùng:
- Sinh đủ 3 cặp khóa (X25519, RSA-3072, Ed25519) và lưu ra file PEM
- Đọc khóa bí mật / khóa công khai từ file PEM
- Tính dấu vân tay (Fingerprint SHA-256) cho khóa công khai
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519

from src.errors import CryptoError, ERR_INVALID_FORMAT


def _save_private_pem(priv_key, path: Path) -> None:
    """Lưu khóa bí mật ra file chuẩn PEM (PKCS8, không đặt mật khẩu trong môi trường lab)."""
    pem_bytes = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem_bytes)


def _save_public_pem(pub_key, path: Path) -> None:
    """Lưu khóa công khai ra file chuẩn PEM (SubjectPublicKeyInfo - OpenSSL đọc trực tiếp được)."""
    pem_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem_bytes)


def generate_user_keys(user_id: str, out_dir: str | Path) -> dict[str, Path]:
    """
    Sinh 3 cặp khóa cho 1 người dùng và lưu thành 6 file .pem trong out_dir:
    - <user_id>_x25519_priv.pem / _pub.pem  (dùng trao đổi khóa Chế độ 1)
    - <user_id>_rsa_priv.pem    / _pub.pem  (dùng bọc DEK Chế độ 2 - RSA-3072)
    - <user_id>_ed25519_priv.pem/ _pub.pem  (dùng ký và xác minh người gửi)
    """
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # 1. Cặp khóa X25519
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    # 2. Cặp khóa RSA-3072 (mức an toàn ~128-bit tương đương X25519)
    r_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    r_pub = r_priv.public_key()

    # 3. Cặp khóa chữ ký số Ed25519
    e_priv = ed25519.Ed25519PrivateKey.generate()
    e_pub = e_priv.public_key()

    paths = {
        "x25519_priv": out_path / f"{user_id}_x25519_priv.pem",
        "x25519_pub": out_path / f"{user_id}_x25519_pub.pem",
        "rsa_priv": out_path / f"{user_id}_rsa_priv.pem",
        "rsa_pub": out_path / f"{user_id}_rsa_pub.pem",
        "ed25519_priv": out_path / f"{user_id}_ed25519_priv.pem",
        "ed25519_pub": out_path / f"{user_id}_ed25519_pub.pem",
    }

    _save_private_pem(x_priv, paths["x25519_priv"])
    _save_public_pem(x_pub, paths["x25519_pub"])
    _save_private_pem(r_priv, paths["rsa_priv"])
    _save_public_pem(r_pub, paths["rsa_pub"])
    _save_private_pem(e_priv, paths["ed25519_priv"])
    _save_public_pem(e_pub, paths["ed25519_pub"])

    return paths


def load_private_key(path: str | Path):
    """Đọc khóa bí mật từ file PEM."""
    try:
        raw = Path(path).read_bytes()
        return serialization.load_pem_private_key(raw, password=None)
    except Exception as exc:
        raise CryptoError(ERR_INVALID_FORMAT, f"Không đọc được khóa bí mật từ {path}") from exc


def load_public_key(path: str | Path):
    """Đọc khóa công khai từ file PEM."""
    try:
        raw = Path(path).read_bytes()
        return serialization.load_pem_public_key(raw)
    except Exception as exc:
        raise CryptoError(ERR_INVALID_FORMAT, f"Không đọc được khóa công khai từ {path}") from exc


def get_fingerprint_from_key(pub_key) -> str:
    """Tính dấu vân tay SHA-256 (64 ký tự hex) từ đối tượng khóa công khai đã nạp sẵn."""
    der_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der_bytes).hexdigest()


def get_fingerprint(pub_path: str | Path) -> str:
    """Đọc file khóa công khai PEM và trả về dấu vân tay SHA-256 hex."""
    pub_key = load_public_key(pub_path)
    return get_fingerprint_from_key(pub_key)
