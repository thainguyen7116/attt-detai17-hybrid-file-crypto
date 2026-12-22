"""
src/errors.py
Định nghĩa 9 mã lỗi chuẩn hóa và ngoại lệ CryptoError dùng chung cho toàn dự án.
"""

# 9 mã lỗi chuẩn hóa theo đặc tả nhóm
ERR_INVALID_FORMAT = "ERR_INVALID_FORMAT"
ERR_UNSUPPORTED_VERSION = "ERR_UNSUPPORTED_VERSION"
ERR_TRUNCATED_PACKET = "ERR_TRUNCATED_PACKET"
ERR_SIGNATURE_INVALID = "ERR_SIGNATURE_INVALID"
ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
ERR_RECIPIENT_NOT_FOUND = "ERR_RECIPIENT_NOT_FOUND"
ERR_WRONG_KEY = "ERR_WRONG_KEY"
ERR_AUTH_TAG_OR_AAD = "ERR_AUTH_TAG_OR_AAD"
ERR_HASH_MISMATCH = "ERR_HASH_MISMATCH"

ALL_ERROR_CODES = (
    ERR_INVALID_FORMAT,
    ERR_UNSUPPORTED_VERSION,
    ERR_TRUNCATED_PACKET,
    ERR_SIGNATURE_INVALID,
    ERR_REPLAY_DETECTED,
    ERR_RECIPIENT_NOT_FOUND,
    ERR_WRONG_KEY,
    ERR_AUTH_TAG_OR_AAD,
    ERR_HASH_MISMATCH,
)


class CryptoError(Exception):
    """Ngoại lệ chuẩn hóa dùng chung giữa các module trong src/."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"[{self.code}] {self.message}")
