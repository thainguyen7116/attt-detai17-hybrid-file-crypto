"""
docs/tv1/check_env.py (TV1, mục 1)
Kiểm tra môi trường và ghi kết quả ra docs/tv1/muc1_env_log.txt.
Chạy từ thư mục gốc repo, sau khi đã kích hoạt .venv:  python docs/tv1/check_env.py
"""

import platform
import sys
from datetime import datetime
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOG = Path(__file__).resolve().parent / "muc1_env_log.txt"
EXPECTED = {"Python": "3.14.7", "cryptography": "51.0.1", "pytest": "9.2.0"}


def version_of(package: str) -> str:
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return "CHƯA CÀI"


def main() -> int:
    actual = {
        "Python": platform.python_version(),
        "cryptography": version_of("cryptography"),
        "pytest": version_of("pytest"),
    }
    lines = [
        f"Thời điểm: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Hệ điều hành: {platform.system()} {platform.release()}",
        f"Đang chạy trong .venv: {'có' if sys.prefix != sys.base_prefix else 'KHÔNG'}",
    ]
    for name, want in EXPECTED.items():
        status = "khớp" if actual[name] == want else f"LỆCH, nhóm chốt {want}"
        lines.append(f"{name}: {actual[name]} ({status})")

    ok = True
    try:
        sys.path.insert(0, str(ROOT))
        import cryptography  # noqa: F401
        from src import aead, packet  # noqa: F401

        key, nonce = aead.generate_dek(), aead.generate_nonce()
        ciphertext, tag = aead.encrypt_payload(key, nonce, b"test", b"aad")
        ok = aead.decrypt_payload(key, nonce, ciphertext, tag, b"aad") == b"test"
        lines.append(f"Import và mã hóa thử AES-256-GCM: {'đạt' if ok else 'SAI'}")
    except Exception as exc:  # ghi lại lỗi để xem trong log
        ok = False
        lines.append(f"Import và mã hóa thử: LỖI {type(exc).__name__}: {exc}")

    text = "\n".join(lines) + "\n"
    LOG.write_text(text, encoding="utf-8")
    print(text)
    print(f"Đã ghi {LOG.relative_to(ROOT)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
