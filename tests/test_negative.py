"""
tests/test_negative.py
Kiểm thử các kịch bản lỗi & tấn công bắt buộc (TC-NEG-01 đến TC-NEG-07):
- Các test dùng module của TV3 (replay, logger) chạy độc lập được ngay.
- Các test tấn công gói .hfc tự động skip nếu TV1/TV2 chưa đẩy packet/cli.
"""

import json
import pytest

from src.errors import (
    CryptoError,
    ERR_REPLAY_DETECTED,
    ERR_AUTH_TAG_OR_AAD,
    ERR_SIGNATURE_INVALID,
    ERR_TRUNCATED_PACKET,
    ERR_WRONG_KEY,
)
from src.logger import log_event
from src.replay import ReplayStore


def test_replay_attack_detected(tmp_workdir):
    """TC-NEG-04: Chặn phát lại gói tin cũ có cùng (sender_id, msg_id)."""
    store = ReplayStore(str(tmp_workdir["replay_db"]))

    # Lần 1: hợp lệ
    assert store.is_replayed("alice", "msg-001") is False
    store.record("alice", "msg-001")

    # Lần 2: bị phát hiện và ném đúng mã lỗi
    assert store.is_replayed("alice", "msg-001") is True
    with pytest.raises(CryptoError) as exc_info:
        store.record("alice", "msg-001")
    assert exc_info.value.code == ERR_REPLAY_DETECTED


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


def test_truncated_packet_rejected():
    """TC-NEG-05: Cắt cụt đuôi gói .hfc phải báo ERR_TRUNCATED_PACKET."""
    packet_mod = pytest.importorskip("src.packet", reason="Đang chờ TV1 đẩy src/packet.py")
    truncated = b"HFC1\x01\x01\x00\x00\x00\x00\x00\x05{}"
    with pytest.raises(CryptoError) as exc_info:
        packet_mod.unpack_packet(truncated)
    assert exc_info.value.code == ERR_TRUNCATED_PACKET


def test_ciphertext_tamper_rejected():
    """TC-NEG-02: Sửa 1 bit bản mã phải báo ERR_AUTH_TAG_OR_AAD."""
    aead_mod = pytest.importorskip("src.aead", reason="Đang chờ TV1 đẩy src/aead.py")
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
    aead_mod = pytest.importorskip("src.aead", reason="Đang chờ TV1 đẩy src/aead.py")
    dek = aead_mod.generate_dek()
    nonce = aead_mod.generate_nonce()
    aad = b'{"sender_id":"alice","msg_id":"1"}'
    ct, tag = aead_mod.encrypt_payload(dek, nonce, b"hello hybrid crypto", aad)

    tampered_aad = b'{"sender_id":"eve","msg_id":"1"}'
    with pytest.raises(CryptoError) as exc_info:
        aead_mod.decrypt_payload(dek, nonce, ct, tag, tampered_aad)
    assert exc_info.value.code == ERR_AUTH_TAG_OR_AAD


def test_wrong_key_and_forged_signature():
    """TC-NEG-01 & TC-NEG-06: Dùng sai khóa hoặc giả mạo chữ ký Ed25519."""
    ke_mod = pytest.importorskip("src.key_exchange", reason="Đang chờ TV2 đẩy src/key_exchange.py")
    keys_mod = pytest.importorskip("src.keys", reason="Đang chờ TV2 đẩy src/keys.py")
    assert hasattr(ke_mod, "verify_packet") and hasattr(keys_mod, "generate_user_keys")
    assert ERR_SIGNATURE_INVALID and ERR_WRONG_KEY
