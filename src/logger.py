"""
src/logger.py
Ghi log chuẩn hóa dạng JSON-line và lọc bỏ hoàn toàn thông tin nhạy cảm
(DEK, private key, bản rõ) trước khi ghi xuống đĩa.
"""

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SENSITIVE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"(?i)(dek|priv_key|private_key|secret|plaintext|password)\s*[:=]\s*['\"]?[^\s,'\"]+['\"]?"),
]

_DEFAULT_LOGGER_NAME = "hfc_app"


def _sanitize(value: Any) -> Any:
    """Lọc bỏ dữ liệu nhạy cảm khỏi chuỗi hoặc dict trước khi ghi log."""
    if isinstance(value, str):
        cleaned = value
        for pattern in _SENSITIVE_PATTERNS:
            cleaned = pattern.sub("[REDACTED]", cleaned)
        return cleaned
    if isinstance(value, dict):
        sensitive_keys = {"dek", "priv_key", "private_key", "secret", "plaintext", "password"}
        return {
            k: ("[REDACTED]" if str(k).lower() in sensitive_keys else _sanitize(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return value


def get_logger(log_path: str = "logs/app.log") -> logging.Logger:
    """Khởi tạo và trả về logger ghi JSON-line ra log_path."""
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(_DEFAULT_LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    resolved = str(path.resolve())
    has_handler = any(
        isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", None) == resolved
        for h in logger.handlers
    )
    if not has_handler:
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)

    return logger


def log_event(
    level: str,
    event: str,
    code: str = "",
    detail: Any = "",
    log_path: str = "logs/app.log",
) -> None:
    """Ghi một sự kiện dạng JSON-line vào log_path."""
    logger = get_logger(log_path)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": str(level).upper(),
        "event": str(event),
        "code": str(code),
        "detail": _sanitize(detail),
    }
    line = json.dumps(entry, ensure_ascii=False)

    lvl = str(level).upper()
    if lvl == "ERROR":
        logger.error(line)
    elif lvl == "WARNING":
        logger.warning(line)
    elif lvl == "DEBUG":
        logger.debug(line)
    else:
        logger.info(line)
