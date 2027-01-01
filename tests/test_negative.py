"""
tests/test_negative.py
Kiểm thử đầy đủ các kịch bản lỗi & tấn công bắt buộc (TC-NEG-01 đến TC-NEG-07):
- TC-NEG-01: Giải mã bằng sai khóa bí mật -> ERR_WRONG_KEY (qua CLI, fail-closed)
- TC-NEG-02: Sửa 1 bit bản mã (ciphertext) -> ERR_AUTH_TAG_OR_AAD
- TC-NEG-03: Sửa Header / AAD -> ERR_AUTH_TAG_OR_AAD
- TC-NEG-04: Phát lại gói tin cũ (Replay) -> ERR_REPLAY_DETECTED (qua CLI)
- TC-NEG-05: Cắt cụt gói .hfc -> ERR_TRUNCATED_PACKET (qua CLI)
- TC-NEG-06: Giả mạo chữ ký Ed25519 / sai khóa xác minh -> ERR_SIGNATURE_INVALID (qua CLI)
- TC-NEG-07: Đảm bảo logs/app.log lọc sạch DEK, private key và bản rõ
"""

import json
import subprocess
import sys
from pathlib import Path
import pytest

from src.errors import (
    CryptoError,
    ERR_AUTH_TAG_OR_AAD,
    ERR_REPLAY_DETECTED,
    ERR_SIGNATURE_INVALID,
    ERR_TRUNCATED_PACKET,
    ERR_WRONG_KEY,
)
from src.logger import log_event
from src.replay import ReplayStore


def _run_cli(args):
    return subprocess.run(
        [sys.executable, "-m", "src.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _make_encrypted_packet(tmp_workdir, sample_file, mode="x25519"):
    keys_dir = tmp_workdir["keys"]
    out_hfc = tmp_workdir["out"] / f"neg_{mode}.hfc"
    assert _run_cli(["keygen", "--user", "alice", "--out", str(keys_dir)]).returncode == 0
    assert _run_cli(["keygen", "--user", "bob", "--out", str(keys_dir)]).returncode == 0
    assert _run_cli(["keygen", "--user", "eve", "--out", str(keys_dir)]).returncode == 0

    pub_s = "x25519_pub.pem" if mode == "x25519" else "rsa_pub.pem"
    enc = _run_cli([
        "encrypt",
        "--mode", mode,
        "--sender", "alice",
        "--sender-sign-key", str(keys_dir / "alice_ed25519_priv.pem"),
        "--recipients", f"bob:{keys_dir / f'bob_{pub_s}'}",
        "--in", str(sample_file),
        "--out", str(out_hfc),
    ])
    assert enc.returncode == 0, enc.stderr
    return keys_dir, out_hfc


def test_wrong_key_rejected_cli(tmp_workdir, sample_file):
    """TC-NEG-01: Giải mã bằng sai khóa riêng tư phải báo ERR_WRONG_KEY và không tạo file đích."""
    keys_dir, out_hfc = _make_encrypted_packet(tmp_workdir, sample_file, mode="x25519")
    out_dec = tmp_workdir["out"] / "should_not_exist_wrong_key.bin"

    res = _run_cli([
        "decrypt",
        "--recipient", "bob",
        "--priv-key", str(keys_dir / "eve_x25519_priv.pem"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(out_hfc),
        "--out", str(out_dec),
    ])
    assert res.returncode != 0
    assert ERR_WRONG_KEY in res.stderr
    assert not out_dec.exists()


def test_ciphertext_tamper_rejected():
    """TC-NEG-02: Sửa 1 bit bản mã phải báo ERR_AUTH_TAG_OR_AAD."""
    aead_mod = pytest.importorskip("src.aead")
    dek = aead_mod.generate_dek()
    nonce = aead_mod.generate_nonce()
    aad = b'{"sender_id":"alice","msg_id":"1"}'
    ct, tag = aead_mod.encrypt_payload(dek, nonce, b"hello hybrid crypto", aad)

    tampered_ct = bytes([ct[0] ^ 0x01]) + ct[1:]
    with pytest.raises(CryptoError) as exc_info:
        aead_mod.decrypt_payload(dek, nonce, tampered_ct, tag, aad)
    assert exc_info.value.code == ERR_AUTH_TAG_OR_AAD


def test_aad_tamper_rejected():
    """TC-NEG-03: Sửa Header/AAD sau khi mã hóa phải báo ERR_AUTH_TAG_OR_AAD."""
    aead_mod = pytest.importorskip("src.aead")
    dek = aead_mod.generate_dek()
    nonce = aead_mod.generate_nonce()
    aad = b'{"sender_id":"alice","msg_id":"1"}'
    ct, tag = aead_mod.encrypt_payload(dek, nonce, b"hello hybrid crypto", aad)

    tampered_aad = b'{"sender_id":"eve","msg_id":"1"}'
    with pytest.raises(CryptoError) as exc_info:
        aead_mod.decrypt_payload(dek, nonce, ct, tag, tampered_aad)
    assert exc_info.value.code == ERR_AUTH_TAG_OR_AAD


def test_replay_attack_detected(tmp_workdir, sample_file):
    """TC-NEG-04: Chặn phát lại gói tin cũ qua cả ReplayStore lẫn CLI."""
    store = ReplayStore(str(tmp_workdir["replay_db"]))
    assert store.is_replayed("alice", "msg-001") is False
    store.record("alice", "msg-001")
    with pytest.raises(CryptoError) as exc_info:
        store.record("alice", "msg-001")
    assert exc_info.value.code == ERR_REPLAY_DETECTED

    # Kiểm thử trực tiếp qua CLI: lần 1 thành công, lần 2 bị chặn ERR_REPLAY_DETECTED
    keys_dir, out_hfc = _make_encrypted_packet(tmp_workdir, sample_file, mode="x25519")
    replay_db = tmp_workdir["root"] / "cli_replay.json"
    out1 = tmp_workdir["out"] / "replay_1.bin"
    out2 = tmp_workdir["out"] / "replay_2.bin"

    r1 = _run_cli([
        "decrypt", "--recipient", "bob",
        "--priv-key", str(keys_dir / "bob_x25519_priv.pem"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(out_hfc), "--out", str(out1), "--replay-db", str(replay_db),
    ])
    assert r1.returncode == 0
    r2 = _run_cli([
        "decrypt", "--recipient", "bob",
        "--priv-key", str(keys_dir / "bob_x25519_priv.pem"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(out_hfc), "--out", str(out2), "--replay-db", str(replay_db),
    ])
    assert r2.returncode != 0
    assert ERR_REPLAY_DETECTED in r2.stderr
    assert not out2.exists()


def test_truncated_packet_rejected(tmp_workdir, sample_file):
    """TC-NEG-05: Cắt cụt 10 byte cuối gói .hfc phải báo ERR_TRUNCATED_PACKET qua CLI."""
    keys_dir, out_hfc = _make_encrypted_packet(tmp_workdir, sample_file, mode="x25519")
    trunc_hfc = tmp_workdir["out"] / "truncated.hfc"
    trunc_hfc.write_bytes(out_hfc.read_bytes()[:-10])
    out_dec = tmp_workdir["out"] / "should_not_exist_trunc.bin"

    res = _run_cli([
        "decrypt", "--recipient", "bob",
        "--priv-key", str(keys_dir / "bob_x25519_priv.pem"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(trunc_hfc), "--out", str(out_dec),
    ])
    assert res.returncode != 0
    assert ERR_TRUNCATED_PACKET in res.stderr
    assert not out_dec.exists()


def test_forged_signature_rejected_cli(tmp_workdir, sample_file):
    """TC-NEG-06: Đảo 1 bit chữ ký Ed25519 phải báo ERR_SIGNATURE_INVALID và không tạo file đích."""
    keys_dir, out_hfc = _make_encrypted_packet(tmp_workdir, sample_file, mode="x25519")
    raw = bytearray(out_hfc.read_bytes())
    raw[-1] ^= 0x01  # Sửa 1 bit ở byte cuối của chữ ký Ed25519
    forged_hfc = tmp_workdir["out"] / "forged_sig.hfc"
    forged_hfc.write_bytes(bytes(raw))
    out_dec = tmp_workdir["out"] / "should_not_exist_sig.bin"

    res = _run_cli([
        "decrypt", "--recipient", "bob",
        "--priv-key", str(keys_dir / "bob_x25519_priv.pem"),
        "--sender-verify-key", str(keys_dir / "alice_ed25519_pub.pem"),
        "--in", str(forged_hfc), "--out", str(out_dec),
    ])
    assert res.returncode != 0
    assert ERR_SIGNATURE_INVALID in res.stderr
    assert not out_dec.exists()


def test_logger_sanitizes_sensitive_data(tmp_workdir):
    """TC-NEG-07: Đảm bảo logs/app.log không lộ DEK, private key hoặc bản rõ."""
    log_file = tmp_workdir["log_file"]
    fake_priv = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----"
    log_event(
        level="ERROR",
        event="decrypt_failed",
        code=ERR_WRONG_KEY,
        detail={
            "dek": "super_secret_dek_hex",
            "private_key": fake_priv,
            "plaintext": "noi_dung_bi_mat",
            "info": "wrong key used",
        },
        log_path=str(log_file),
    )

    raw_text = log_file.read_text(encoding="utf-8")
    assert "super_secret_dek_hex" not in raw_text
    assert "MIIEvQIBADANBgkqhkiG9w0" not in raw_text
    assert "noi_dung_bi_mat" not in raw_text

    entry = json.loads(raw_text.strip().splitlines()[-1])
    assert entry["code"] == ERR_WRONG_KEY
    assert entry["detail"]["dek"] == "[REDACTED]"
    assert entry["detail"]["private_key"] == "[REDACTED]"
    assert entry["detail"]["plaintext"] == "[REDACTED]"
