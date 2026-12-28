"""
tests/test_packet_aead.py (TV1)
Kiểm tra src/packet.py, src/aead.py và việc ghép với src/keys.py, src/key_exchange.py.
"""

import base64
import hashlib
import json
import os
import struct
import uuid

import pytest

from src import aead, packet
from src import key_exchange as kx
from src.errors import (
    CryptoError,
    ERR_AUTH_TAG_OR_AAD,
    ERR_INVALID_FORMAT,
    ERR_SIGNATURE_INVALID,
    ERR_TRUNCATED_PACKET,
    ERR_UNSUPPORTED_VERSION,
    ERR_WRONG_KEY,
)
from src.keys import generate_user_keys, load_private_key, load_public_key

MODES = [
    pytest.param(packet.MODE_X25519, id="x25519"),
    pytest.param(packet.MODE_RSA, id="rsa"),
]
RECIPIENTS = ["r1", "r2", "r3", "r4", "r5"]


@pytest.fixture(scope="module")
def users(tmp_path_factory):
    """Sinh khóa một lần cho cả file test (sinh RSA-3072 khá chậm)."""
    key_dir = tmp_path_factory.mktemp("keys")
    result = {}
    for uid in ["alice", "mallory", *RECIPIENTS]:
        paths = generate_user_keys(uid, key_dir)
        result[uid] = {
            name: (load_private_key if name.endswith("priv") else load_public_key)(path)
            for name, path in paths.items()
        }
    return result


def seal(users, mode, rec_ids, plaintext):
    """Luồng gửi, đúng thứ tự trong docs/packet_spec.md."""
    dek, nonce = aead.generate_dek(), aead.generate_nonce()
    msg_id = str(uuid.uuid4())
    if mode == packet.MODE_X25519:
        pubs = [(r, users[r]["x25519_pub"]) for r in rec_ids]
        eph_pub, entries = kx.wrap_dek_x25519(dek, "alice", msg_id, pubs)
    else:
        pubs = [(r, users[r]["rsa_pub"]) for r in rec_ids]
        eph_pub, entries = None, kx.wrap_dek_rsa(dek, pubs)
    header_bytes = packet.build_header_bytes(
        mode, "alice", msg_id, 1766370000, nonce, "hopdong.pdf", len(plaintext), eph_pub, entries
    )
    ciphertext, tag = aead.encrypt_payload(dek, nonce, plaintext, header_bytes)
    signature = kx.sign_packet(users["alice"]["ed25519_priv"], header_bytes, ciphertext, tag)
    return packet.pack_packet(header_bytes, ciphertext, tag, signature)


def open_packet(users, raw, rec_id, key_owner=None):
    """Luồng nhận (chưa gồm chống phát lại, phần đó nằm trong cli.py)."""
    p = packet.unpack_packet(raw)
    kx.verify_packet(
        users["alice"]["ed25519_pub"], p["header_bytes"], p["ciphertext"], p["tag"], p["signature"]
    )
    header = p["header"]
    entry = next(e for e in header["recipients"] if e["rec_id"] == rec_id)
    keys = users[key_owner or rec_id]
    if p["mode"] == packet.MODE_X25519:
        dek = kx.unwrap_dek_x25519(
            entry, header["eph_pub"], header["sender_id"], header["msg_id"], rec_id,
            keys["x25519_priv"],
        )
    else:
        dek = kx.unwrap_dek_rsa(entry, keys["rsa_priv"])
    nonce = base64.b64decode(header["file_nonce"])
    return aead.decrypt_payload(dek, nonce, p["ciphertext"], p["tag"], p["header_bytes"])


def assert_code(code, func, *args):
    with pytest.raises(CryptoError) as exc_info:
        func(*args)
    assert exc_info.value.code == code


def flip(data, index):
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("count", [1, 5])
def test_roundtrip(users, mode, count):
    plaintext = os.urandom(4096)
    raw = seal(users, mode, RECIPIENTS[:count], plaintext)
    for rec_id in RECIPIENTS[:count]:
        assert open_packet(users, raw, rec_id) == plaintext


@pytest.mark.parametrize("mode", MODES)
def test_empty_file(users, mode):
    assert open_packet(users, seal(users, mode, ["r1"], b""), "r1") == b""


@pytest.mark.parametrize("mode", MODES)
def test_wrong_private_key(users, mode):
    raw = seal(users, mode, ["r1"], b"noi dung")
    assert_code(ERR_WRONG_KEY, open_packet, users, raw, "r1", "mallory")


@pytest.mark.parametrize("mode", MODES)
def test_tampered_packet_fails_signature(users, mode):
    raw = seal(users, mode, ["r1"], b"noi dung")
    for index in (len(raw) - 1, len(raw) - 65, len(raw) - 81):  # chữ ký, tag, ciphertext
        assert_code(ERR_SIGNATURE_INVALID, open_packet, users, flip(raw, index), "r1")


@pytest.mark.parametrize(
    "change, code",
    [
        (lambda raw: raw[:11], ERR_TRUNCATED_PACKET),
        (lambda raw: b"XXXX" + raw[4:], ERR_INVALID_FORMAT),
        (lambda raw: raw[:4] + b"\x02" + raw[5:], ERR_UNSUPPORTED_VERSION),
        (lambda raw: raw[:5] + b"\x03" + raw[6:], ERR_INVALID_FORMAT),
        (lambda raw: raw[:8] + b"\x00" * 4 + raw[12:], ERR_INVALID_FORMAT),
        (lambda raw: raw[:12] + b"[" + raw[13:], ERR_INVALID_FORMAT),
        (lambda raw: raw[:-10], ERR_TRUNCATED_PACKET),
        (lambda raw: raw + b"x", ERR_TRUNCATED_PACKET),
    ],
    ids=["ngan", "magic", "version", "mode", "header_len_0", "json_hong", "cat_cut", "thua_byte"],
)
def test_unpack_error_codes(users, change, code):
    raw = seal(users, packet.MODE_X25519, ["r1"], b"noi dung")
    assert_code(code, packet.unpack_packet, change(raw))


@pytest.mark.parametrize("case", ["thieu_truong", "trung_rec_id", "qua_50_nguoi"])
def test_bad_header_rejected(users, case):
    raw = seal(users, packet.MODE_X25519, ["r1"], b"noi dung")
    header_len = struct.unpack(">I", raw[8:12])[0]
    header = json.loads(raw[12 : 12 + header_len])
    first = header["recipients"][0]
    if case == "thieu_truong":
        del header["msg_id"]
    elif case == "trung_rec_id":
        header["recipients"] = [first, first]
    else:
        header["recipients"] = [{**first, "rec_id": str(i)} for i in range(51)]
    body = json.dumps(header).encode("utf-8")
    bad = raw[:8] + struct.pack(">I", len(body)) + body + raw[12 + header_len :]
    assert_code(ERR_INVALID_FORMAT, packet.unpack_packet, bad)


@pytest.mark.parametrize("target", ["ciphertext", "tag", "aad", "dek"])
def test_gcm_detects_change(target):
    values = {"dek": aead.generate_dek(), "nonce": aead.generate_nonce(), "aad": b"header"}
    values["ciphertext"], values["tag"] = aead.encrypt_payload(
        values["dek"], values["nonce"], b"noi dung", values["aad"]
    )
    values[target] = flip(values[target], 0)
    assert_code(
        ERR_AUTH_TAG_OR_AAD,
        aead.decrypt_payload,
        *(values[k] for k in ("dek", "nonce", "ciphertext", "tag", "aad")),
    )


def test_sha256_file(tmp_path):
    data = os.urandom(3 * 1024 * 1024 + 7)
    path = tmp_path / "data.bin"
    path.write_bytes(data)
    assert aead.sha256_file(path) == hashlib.sha256(data).hexdigest()
