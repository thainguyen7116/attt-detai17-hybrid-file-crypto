"""
src/aead.py
Mã hóa nội dung tệp bằng AES-256-GCM (AEAD) theo docs/packet_spec.md.
AAD là header_bytes (12 byte đầu + Header JSON).
"""

import hashlib
import os
from pathlib import Path
from typing import Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.errors import CryptoError, ERR_AUTH_TAG_OR_AAD

DEK_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16


def generate_dek() -> bytes:
    """Sinh khóa DEK ngẫu nhiên 32 byte."""
    return os.urandom(DEK_LEN)


def generate_nonce() -> bytes:
    """Sinh nonce ngẫu nhiên 12 byte. Không dùng lại nonce với cùng một khóa."""
    return os.urandom(NONCE_LEN)


def _check_sizes(dek: bytes, nonce: bytes) -> None:
    # AESGCM chấp nhận cả khóa 16/24 byte nên phải tự ép đúng AES-256
    if len(dek) != DEK_LEN:
        raise ValueError(f"DEK phải dài {DEK_LEN} byte")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Nonce phải dài {NONCE_LEN} byte")


def encrypt_payload(dek: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Mã hóa và trả về (ciphertext, tag)."""
    _check_sizes(dek, nonce)
    sealed = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return sealed[:-TAG_LEN], sealed[-TAG_LEN:]


def decrypt_payload(dek: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Giải mã. Sai tag, ciphertext, AAD, khóa hoặc nonce đều ném ERR_AUTH_TAG_OR_AAD."""
    _check_sizes(dek, nonce)
    if len(tag) != TAG_LEN:
        raise CryptoError(ERR_AUTH_TAG_OR_AAD, f"Tag phải dài {TAG_LEN} byte")
    try:
        return AESGCM(dek).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag:
        raise CryptoError(
            ERR_AUTH_TAG_OR_AAD, "Xác thực GCM thất bại (bản mã, tag hoặc Header bị sửa)"
        ) from None


def sha256_file(path: Union[str, Path]) -> str:
    """Trả về SHA-256 (hex) của một tệp, đọc theo từng khối."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
