"""
tests/test_positive.py
Kiểm thử các luồng đúng (TC-POS-01 đến TC-POS-04) theo docs/test_plan.md:
- 1 người nhận & 5 người nhận
- Cả 2 chế độ: X25519+HKDF-SHA256 và RSA-3072-OAEP-SHA256
- Đối chiếu SHA-256 tệp giải mã khớp tệp gốc
"""

import hashlib
from pathlib import Path
import subprocess
import sys
import pytest


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _run_cli(args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _ensure_cli_ready():
    pytest.importorskip("src.cli", reason="Đang chờ TV2 đẩy src/cli.py")
    pytest.importorskip("src.keys", reason="Đang chờ TV2 đẩy src/keys.py")


@pytest.mark.parametrize("mode", ["x25519", "rsa"])
def test_single_recipient_roundtrip(tmp_workdir, sample_file, mode):
    """TC-POS-01 (x25519) & TC-POS-02 (rsa): Mã hóa & giải mã 1 người nhận."""
    _ensure_cli_ready()
    keys_dir = tmp_workdir["keys"]
    out_hfc = tmp_workdir["out"] / f"single_{mode}.hfc"
    out_dec = tmp_workdir["out"] / f"single_{mode}.bin"

    assert _run_cli(["keygen", "--user", "alice", "--out", str(keys_dir)]).returncode == 0
    assert _run_cli(["keygen", "--user", "bob", "--out", str(keys_dir)]).returncode == 0

    pub_suffix = "x25519_pub.pem" if mode == "x25519" else "rsa_pub.pem"
    priv_suffix = "x25519_priv.pem" if mode == "x25519" else "rsa_priv.pem"

    enc = _run_cli([
        "encrypt",
        "--mode", mode,
        "--sender", "alice",
        "--sender-sign-key", str(keys_dir / "alice_ed25519_priv.pem"),
        "--recipients", f"bob:{keys_dir / f'bob_{pub_suffix}'}",
        "--in", str(sample_file),
        "--out", str(out_hfc),
    ])
    assert enc.returncode == 0, f"encrypt failed: {enc.stderr}"

    dec = _run_cli([
        "decrypt",
        "--recipient", "bob",
        "--priv-key", str(keys_dir / f"bob_{priv_suffix}"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(out_hfc),
        "--out", str(out_dec),
    ])
    assert dec.returncode == 0, f"decrypt failed: {dec.stderr}"
    assert _sha256(out_dec) == _sha256(sample_file)


@pytest.mark.parametrize("mode", ["x25519", "rsa"])
def test_multi_recipient_roundtrip(tmp_workdir, sample_file, mode):
    """TC-POS-03 (x25519) & TC-POS-04 (rsa): Mã hóa & giải mã 5 người nhận (r1..r5)."""
    _ensure_cli_ready()
    keys_dir = tmp_workdir["keys"]
    out_hfc = tmp_workdir["out"] / f"multi_{mode}.hfc"

    assert _run_cli(["keygen", "--user", "alice", "--out", str(keys_dir)]).returncode == 0
    pub_suffix = "x25519_pub.pem" if mode == "x25519" else "rsa_pub.pem"
    priv_suffix = "x25519_priv.pem" if mode == "x25519" else "rsa_priv.pem"

    rec_list = []
    for i in range(1, 6):
        uid = f"r{i}"
        assert _run_cli(["keygen", "--user", uid, "--out", str(keys_dir)]).returncode == 0
        rec_list.append(f"{uid}:{keys_dir / f'{uid}_{pub_suffix}'}")

    enc = _run_cli([
        "encrypt",
        "--mode", mode,
        "--sender", "alice",
        "--sender-sign-key", str(keys_dir / "alice_ed25519_priv.pem"),
        "--recipients", ",".join(rec_list),
        "--in", str(sample_file),
        "--out", str(out_hfc),
    ])
    assert enc.returncode == 0, f"encrypt failed: {enc.stderr}"

    orig_hash = _sha256(sample_file)
    for i in range(1, 6):
        uid = f"r{i}"
        out_dec = tmp_workdir["out"] / f"multi_{mode}_{uid}.bin"
        dec = _run_cli([
            "decrypt",
            "--recipient", uid,
            "--priv-key", str(keys_dir / f"{uid}_{priv_suffix}"),
            "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
            "--in", str(out_hfc),
            "--out", str(out_dec),
        ])
        assert dec.returncode == 0, f"decrypt failed for {uid}: {dec.stderr}"
        assert _sha256(out_dec) == orig_hash
