"""
src/packet.py
Đóng gói và mở gói định dạng .hfc theo docs/packet_spec.md.

Bố cục: [12 byte đầu] + [Header JSON] + [Ciphertext] + [GCM Tag 16B] + [Chữ ký Ed25519 64B]

Module này chỉ xử lý cấu trúc byte, không kiểm tra chữ ký hay giải mã.
"""

import base64
import json
import re
import struct
from typing import Any, Optional

from src.errors import (
    CryptoError,
    ERR_INVALID_FORMAT,
    ERR_TRUNCATED_PACKET,
    ERR_UNSUPPORTED_VERSION,
)

MAGIC = b"HFC1"
VERSION = 1
FLAGS = 0
MODE_X25519 = 1
MODE_RSA = 2

_PREFIX = struct.Struct(">4sBBHI")  # MAGIC, VERSION, MODE, FLAGS, HEADER_LEN
PREFIX_LEN = _PREFIX.size  # 12
TAG_LEN = 16
SIGNATURE_LEN = 64
NONCE_LEN = 12
EPH_PUB_LEN = 32
MAX_RECIPIENTS = 50
_ENC_DEK_LEN = {MODE_X25519: 48, MODE_RSA: 384}

_HEADER_FIELDS = (
    "sender_id",
    "msg_id",
    "timestamp",
    "file_nonce",
    "orig_filename",
    "orig_size",
    "eph_pub",
    "recipients",
)
_RECIPIENT_FIELDS = {"rec_id", "rec_fpr", "wrap_nonce", "enc_dek"}
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")


def _invalid(message: str) -> CryptoError:
    return CryptoError(ERR_INVALID_FORMAT, message)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise _invalid(message)


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _is_count(value: Any) -> bool:
    # bool là lớp con của int nên phải loại riêng
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _check_b64(value: Any, length: int, name: str) -> None:
    _require(isinstance(value, str), f"Trường '{name}' phải là chuỗi base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise _invalid(f"Trường '{name}' không phải base64 hợp lệ") from None
    _require(len(raw) == length, f"Trường '{name}' phải dài {length} byte")


def _validate_header(header: Any, mode: int) -> None:
    """Kiểm tra Header đủ trường, đúng kiểu và đúng kích thước theo MODE."""
    _require(isinstance(header, dict), "Header JSON phải là một object")
    missing = [name for name in _HEADER_FIELDS if name not in header]
    _require(not missing, f"Header thiếu trường: {', '.join(missing)}")

    _require(_is_text(header["sender_id"]), "sender_id phải là chuỗi khác rỗng")
    _require(_is_text(header["msg_id"]), "msg_id phải là chuỗi khác rỗng")
    _require(_is_count(header["timestamp"]), "timestamp phải là số nguyên không âm")
    _require(_is_text(header["orig_filename"]), "orig_filename phải là chuỗi khác rỗng")
    _require(_is_count(header["orig_size"]), "orig_size phải là số nguyên không âm")
    _check_b64(header["file_nonce"], NONCE_LEN, "file_nonce")

    if mode == MODE_X25519:
        _check_b64(header["eph_pub"], EPH_PUB_LEN, "eph_pub")
    else:
        _require(header["eph_pub"] is None, "eph_pub phải là null ở chế độ RSA")

    recipients = header["recipients"]
    _require(
        isinstance(recipients, list) and 1 <= len(recipients) <= MAX_RECIPIENTS,
        f"recipients phải có từ 1 đến {MAX_RECIPIENTS} người nhận",
    )
    for entry in recipients:
        _require(
            isinstance(entry, dict) and set(entry) == _RECIPIENT_FIELDS,
            "Mỗi người nhận phải có đúng 4 trường rec_id, rec_fpr, wrap_nonce, enc_dek",
        )
        _require(_is_text(entry["rec_id"]), "rec_id phải là chuỗi khác rỗng")
        _require(
            isinstance(entry["rec_fpr"], str)
            and _FINGERPRINT_RE.fullmatch(entry["rec_fpr"]) is not None,
            "rec_fpr phải gồm 64 ký tự hex chữ thường",
        )
        _check_b64(entry["enc_dek"], _ENC_DEK_LEN[mode], "enc_dek")
        if mode == MODE_X25519:
            _check_b64(entry["wrap_nonce"], NONCE_LEN, "wrap_nonce")
        else:
            _require(entry["wrap_nonce"] is None, "wrap_nonce phải là null ở chế độ RSA")

    rec_ids = [entry["rec_id"] for entry in recipients]
    _require(len(rec_ids) == len(set(rec_ids)), "rec_id bị trùng trong recipients")


def build_header_bytes(
    mode: int,
    sender_id: str,
    msg_id: str,
    timestamp: int,
    file_nonce: bytes,
    orig_filename: str,
    orig_size: int,
    eph_pub_b64: Optional[str],
    recipients: list,
) -> bytes:
    """
    Tạo header_bytes = 12 byte đầu + Header JSON (dùng làm AAD và đưa vào chữ ký).

    file_nonce truyền vào dạng 12 byte thô, hàm tự đổi sang base64.
    orig_filename được cắt bỏ phần đường dẫn thư mục.
    """
    _require(mode in (MODE_X25519, MODE_RSA), "mode phải là 1 (X25519) hoặc 2 (RSA)")
    _require(
        isinstance(file_nonce, bytes) and len(file_nonce) == NONCE_LEN,
        f"file_nonce phải là {NONCE_LEN} byte",
    )
    header = {
        "sender_id": sender_id,
        "msg_id": msg_id,
        "timestamp": timestamp,
        "file_nonce": base64.b64encode(file_nonce).decode("ascii"),
        "orig_filename": str(orig_filename).replace("\\", "/").rsplit("/", 1)[-1],
        "orig_size": orig_size,
        "eph_pub": eph_pub_b64,
        "recipients": recipients,
    }
    _validate_header(header, mode)

    try:
        header_json = json.dumps(
            header, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except UnicodeEncodeError:
        raise _invalid("Header chứa ký tự không mã hóa được bằng UTF-8") from None

    return _PREFIX.pack(MAGIC, VERSION, mode, FLAGS, len(header_json)) + header_json


def pack_packet(header_bytes: bytes, ciphertext: bytes, tag: bytes, signature: bytes) -> bytes:
    """Nối 5 phần thành nội dung file .hfc."""
    _require(len(tag) == TAG_LEN, f"tag phải dài {TAG_LEN} byte")
    _require(len(signature) == SIGNATURE_LEN, f"signature phải dài {SIGNATURE_LEN} byte")
    return b"".join((header_bytes, ciphertext, tag, signature))


def unpack_packet(raw_bytes: bytes) -> dict:
    """
    Tách file .hfc thành dict gồm 8 key:
    version, mode, flags, header_bytes, header, ciphertext, tag, signature.

    Thứ tự kiểm tra bám đúng Bước 1 trong packet_spec.md.
    Dữ liệu trả về CHƯA được xác thực: phải xác minh chữ ký trước khi dùng.
    """
    raw = bytes(raw_bytes)

    if len(raw) < PREFIX_LEN:
        raise CryptoError(ERR_TRUNCATED_PACKET, "File ngắn hơn 12 byte đầu")

    magic, version, mode, flags, header_len = _PREFIX.unpack_from(raw)
    if magic != MAGIC:
        raise _invalid("Sai nhãn file, không phải gói .hfc")
    if version != VERSION:
        raise CryptoError(ERR_UNSUPPORTED_VERSION, f"Không hỗ trợ phiên bản {version}")
    _require(mode in (MODE_X25519, MODE_RSA), f"MODE không hợp lệ: {mode}")
    _require(header_len > 0, "HEADER_LEN bằng 0")

    header_end = PREFIX_LEN + header_len
    trailer_len = TAG_LEN + SIGNATURE_LEN
    if len(raw) < header_end + trailer_len:
        raise CryptoError(ERR_TRUNCATED_PACKET, "Thiếu Header hoặc 80 byte Tag + chữ ký")

    try:
        header = json.loads(raw[PREFIX_LEN:header_end].decode("utf-8"))
    except (ValueError, RecursionError):
        raise _invalid("Header JSON bị lỗi") from None
    _validate_header(header, mode)

    ciphertext = raw[header_end:-trailer_len]
    if len(ciphertext) != header["orig_size"]:
        raise CryptoError(ERR_TRUNCATED_PACKET, "Độ dài ciphertext khác orig_size")

    return {
        "version": version,
        "mode": mode,
        "flags": flags,
        "header_bytes": raw[:header_end],
        "header": header,
        "ciphertext": ciphertext,
        "tag": raw[-trailer_len:-SIGNATURE_LEN],
        "signature": raw[-SIGNATURE_LEN:],
    }
