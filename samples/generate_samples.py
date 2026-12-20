"""Generate deterministic sample files for Hybrid File Crypto experiments.

Uses a fixed seed (202617) so any machine reproduces identical sample files
and identical SHA-256 hashes without committing large binaries to Git.
"""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

SEED = 202617
CHUNK_SIZE = 1024 * 1024  # 1 MiB

SAMPLE_SPECS: list[tuple[str, int]] = [
    ("sample_1KB.bin", 1 * 1024),
    ("sample_100KB.bin", 100 * 1024),
    ("sample_1MB.bin", 1 * 1024 * 1024),
    ("sample_10MB.bin", 10 * 1024 * 1024),
    ("sample_50MB.bin", 50 * 1024 * 1024),
    ("sample_100MB.bin", 100 * 1024 * 1024),
]


def generate_samples(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    hash_lines: list[str] = [
        f"# Deterministic sample files (seed={SEED})",
        "# Format: <sha256>  <filename>  <size_bytes>",
    ]

    for filename, total_bytes in SAMPLE_SPECS:
        file_path = out_dir / filename
        sha256 = hashlib.sha256()
        remaining = total_bytes

        with file_path.open("wb") as fh:
            while remaining > 0:
                to_write = min(CHUNK_SIZE, remaining)
                block = rng.randbytes(to_write)
                fh.write(block)
                sha256.update(block)
                remaining -= to_write

        digest = sha256.hexdigest()
        hash_lines.append(f"{digest}  {filename}  {total_bytes}")
        print(f"Generated {filename:>16} ({total_bytes:>10} bytes) SHA-256={digest[:16]}...")

    hashes_file = out_dir / "hashes.txt"
    hashes_file.write_text("\n".join(hash_lines) + "\n", encoding="utf-8")
    print(f"Saved checksum manifest to {hashes_file}")


if __name__ == "__main__":
    generate_samples(Path(__file__).resolve().parent)
