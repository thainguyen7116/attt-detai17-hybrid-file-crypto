"""
src/keys.py — "Tiệm làm chìa khóa & cấp dấu vân tay khóa"
Nhiệm vụ của file này:
1. Tạo 3 bộ khóa riêng cho mỗi người dùng và lưu thành 6 file .pem:
   - X25519  : dùng để gửi chìa khóa DEK theo Cách 1 (nhanh, gọn)
   - RSA-3072: dùng để gửi chìa khóa DEK theo Cách 2 (truyền thống, để so sánh)
   - Ed25519 : dùng làm con dấu chữ ký xác nhận đúng người gửi
2. Mở file .pem lên để đọc khóa bí mật (chìa giữ trong túi) và khóa công khai (ổ khóa đưa cho người khác).
3. Tạo mã "vân tay khóa" (Fingerprint SHA-256) để 2 bên đối chiếu trước khi gửi, tránh bị hacker tráo khóa giả.
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519

from src.errors import CryptoError, ERR_INVALID_FORMAT


# -----------------------------------------------------------------------------
# PHẦN 1: HÀM PHỤ ĐỂ LƯU KHÓA RA FILE .PEM
# -----------------------------------------------------------------------------
def _save_private_pem(priv_key, path: Path) -> None:
    """
    Chuyển khóa bí mật (đang nằm trong RAM) thành văn bản chuẩn PEM rồi lưu ra file.
    - PKCS8: chuẩn lưu khóa bí mật phổ biến để Python và OpenSSL đều đọc được.
    - NoEncryption: không đặt mật khẩu khóa file (cho tiện chạy test tự động trong môi trường lab).
    """
    pem_bytes = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem_bytes)


def _save_public_pem(pub_key, path: Path) -> None:
    """
    Chuyển khóa công khai thành văn bản chuẩn PEM (SubjectPublicKeyInfo) rồi lưu ra file.
    Nhờ lưu đúng chuẩn này nên công cụ OpenSSL đọc trực tiếp được để kiểm tra chéo.
    """
    pem_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem_bytes)


# -----------------------------------------------------------------------------
# PHẦN 2: SINH ĐỦ 3 CẶP KHÓA CHO 1 NGƯỜI DÙNG
# -----------------------------------------------------------------------------
def generate_user_keys(user_id: str, out_dir: str | Path) -> dict[str, Path]:
    """
    Sinh 3 cặp khóa (6 file .pem) cho 1 người dùng (vd: alice hoặc bob) vào thư mục out_dir.
    Trả về 1 bảng (dict) chứa đường dẫn của cả 6 file vừa tạo.
    """
    # Tạo thư mục chứa khóa nếu chưa có sẵn
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Bước 1: Tạo cặp khóa X25519 (dùng cho Chế độ 1: trao đổi khóa nhanh)
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    # Bước 2: Tạo cặp khóa RSA-3072 (dùng cho Chế độ 2: bọc thẳng DEK; 3072-bit có độ mạnh ~128-bit ngang X25519)
    r_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    r_pub = r_priv.public_key()

    # Bước 3: Tạo cặp khóa Ed25519 (dùng để ký xác thực người gửi và chống sửa gói tin)
    e_priv = ed25519.Ed25519PrivateKey.generate()
    e_pub = e_priv.public_key()

    # Đặt tên cố định cho 6 file để các lệnh CLI và bài test tìm đúng file
    paths = {
        "x25519_priv": out_path / f"{user_id}_x25519_priv.pem",
        "x25519_pub": out_path / f"{user_id}_x25519_pub.pem",
        "rsa_priv": out_path / f"{user_id}_rsa_priv.pem",
        "rsa_pub": out_path / f"{user_id}_rsa_pub.pem",
        "ed25519_priv": out_path / f"{user_id}_ed25519_priv.pem",
        "ed25519_pub": out_path / f"{user_id}_ed25519_pub.pem",
    }

    # Lưu lần lượt 6 khóa xuống ổ đĩa
    _save_private_pem(x_priv, paths["x25519_priv"])
    _save_public_pem(x_pub, paths["x25519_pub"])
    _save_private_pem(r_priv, paths["rsa_priv"])
    _save_public_pem(r_pub, paths["rsa_pub"])
    _save_private_pem(e_priv, paths["ed25519_priv"])
    _save_public_pem(e_pub, paths["ed25519_pub"])

    return paths


# -----------------------------------------------------------------------------
# PHẦN 3: ĐỌC KHÓA TỪ FILE .PEM LÊN ĐỂ SỬ DỤNG
# -----------------------------------------------------------------------------
def load_private_key(path: str | Path):
    """Đọc file khóa bí mật (.pem). Nếu file hỏng hoặc không đúng định dạng thì báo ERR_INVALID_FORMAT."""
    try:
        raw = Path(path).read_bytes()
        return serialization.load_pem_private_key(raw, password=None)
    except Exception as exc:
        raise CryptoError(ERR_INVALID_FORMAT, f"Không đọc được khóa bí mật từ {path}") from exc


def load_public_key(path: str | Path):
    """Đọc file khóa công khai (.pem). Nếu file hỏng hoặc không đúng định dạng thì báo ERR_INVALID_FORMAT."""
    try:
        raw = Path(path).read_bytes()
        return serialization.load_pem_public_key(raw)
    except Exception as exc:
        raise CryptoError(ERR_INVALID_FORMAT, f"Không đọc được khóa công khai từ {path}") from exc


# -----------------------------------------------------------------------------
# PHẦN 4: TÍNH DẤU VÂN TAY KHÓA (FINGERPRINT SHA-256)
# -----------------------------------------------------------------------------
def get_fingerprint_from_key(pub_key) -> str:
    """
    Tạo chuỗi vân tay dài 64 ký tự (hex) đại diện duy nhất cho 1 khóa công khai:
    - Xuất khóa công khai ra dạng nhị phân chuẩn DER.
    - Băm mảng byte đó bằng SHA-256 -> chỉ cần đổi 1 bit khóa là vân tay đổi hoàn toàn.
    """
    der_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der_bytes).hexdigest()


def get_fingerprint(pub_path: str | Path) -> str:
    """Đọc khóa công khai từ file .pem rồi gọi hàm trên để lấy chuỗi vân tay 64 ký tự."""
    pub_key = load_public_key(pub_path)
    return get_fingerprint_from_key(pub_key)
