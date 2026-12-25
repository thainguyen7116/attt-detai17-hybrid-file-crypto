"""
tests/conftest.py
Các pytest fixture dùng chung cho bộ test dương/âm của TV3:
- Thư mục tạm cho khóa, tệp mẫu, replay_cache.json và log
- Dữ liệu mẫu cố định để kiểm thử nhanh
- Tự động sinh cặp khóa cho sender (alice) và recipients (bob, r1..r5)
  khi TV2 hoàn thành src/keys.py
"""

from pathlib import Path
import pytest


@pytest.fixture
def tmp_workdir(tmp_path: Path):
    """Tạo cấu trúc thư mục tạm cho mỗi lần chạy test."""
    dirs = {
        "root": tmp_path,
        "keys": tmp_path / "keys",
        "data": tmp_path / "data",
        "out": tmp_path / "out",
        "logs": tmp_path / "logs",
        "replay_db": tmp_path / "replay_cache.json",
        "log_file": tmp_path / "logs" / "app.log",
    }
    for key in ("keys", "data", "out", "logs"):
        dirs[key].mkdir(parents=True, exist_ok=True)
    return dirs


@pytest.fixture
def sample_file(tmp_workdir) -> Path:
    """Tạo tệp dữ liệu mẫu nhỏ (1 KB) để chạy test nhanh."""
    f = tmp_workdir["data"] / "sample_1kb.bin"
    f.write_bytes(b"HFC-TEST-DATA-" * 74)
    return f


@pytest.fixture
def key_pair_users(tmp_workdir):
    """
    Sinh khóa mẫu cho alice (người gửi) và bob (người nhận).
    Tự động bỏ qua (skip) nếu src/keys.py của TV2 chưa được đẩy lên.
    """
    keys_mod = pytest.importorskip("src.keys", reason="Đang chờ TV2 đẩy src/keys.py")
    keys_dir = tmp_workdir["keys"]

    alice = keys_mod.generate_user_keys("alice", str(keys_dir / "alice"))
    bob = keys_mod.generate_user_keys("bob", str(keys_dir / "bob"))
    return {"alice": alice, "bob": bob, "dir": keys_dir}


@pytest.fixture
def multi_recipients(tmp_workdir):
    """
    Sinh khóa cho 5 người nhận (r1..r5) để test chế độ multi-recipient.
    Tự động bỏ qua (skip) nếu src/keys.py của TV2 chưa được đẩy lên.
    """
    keys_mod = pytest.importorskip("src.keys", reason="Đang chờ TV2 đẩy src/keys.py")
    keys_dir = tmp_workdir["keys"]

    recipients = {}
    for i in range(1, 6):
        uid = f"r{i}"
        recipients[uid] = keys_mod.generate_user_keys(uid, str(keys_dir / uid))
    return recipients
