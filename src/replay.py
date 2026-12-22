"""
src/replay.py
Chống phát lại gói tin (Anti-Replay) bằng cách lưu cặp (sender_id, msg_id)
vào tệp JSON cục bộ (mặc định: replay_cache.json).
"""

import json
import os
from pathlib import Path
from typing import Set, Tuple

from src.errors import CryptoError, ERR_REPLAY_DETECTED


class ReplayStore:
    """Lưu trữ và kiểm tra trùng lặp (sender_id, msg_id)."""

    def __init__(self, db_path: str = "replay_cache.json"):
        self.db_path = Path(db_path)
        self._seen: Set[Tuple[str, str]] = self._load()

    def _load(self) -> Set[Tuple[str, str]]:
        if not self.db_path.exists():
            return set()
        try:
            with self.db_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            return {(item[0], item[1]) for item in data if isinstance(item, list) and len(item) == 2}
        except (json.JSONDecodeError, OSError):
            return set()

    def _save(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.db_path.with_suffix(".json.tmp")
        with tmp_path.open("w", encoding="utf-8") as f:
            json.dump(sorted([list(pair) for pair in self._seen]), f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, self.db_path)

    def is_replayed(self, sender_id: str, msg_id: str) -> bool:
        """Trả về True nếu cặp (sender_id, msg_id) đã từng được ghi nhận."""
        return (sender_id, msg_id) in self._seen

    def check(self, sender_id: str, msg_id: str) -> None:
        """Kiểm tra và ném CryptoError(ERR_REPLAY_DETECTED) nếu bị phát lại."""
        if self.is_replayed(sender_id, msg_id):
            raise CryptoError(
                ERR_REPLAY_DETECTED,
                f"Phát hiện gói tin phát lại từ sender='{sender_id}', msg_id='{msg_id}'",
            )

    def record(self, sender_id: str, msg_id: str) -> None:
        """Ghi nhận cặp (sender_id, msg_id) sau khi giải mã thành công."""
        if self.is_replayed(sender_id, msg_id):
            raise CryptoError(
                ERR_REPLAY_DETECTED,
                f"Phát hiện gói tin phát lại từ sender='{sender_id}', msg_id='{msg_id}'",
            )
        self._seen.add((sender_id, msg_id))
        self._save()
