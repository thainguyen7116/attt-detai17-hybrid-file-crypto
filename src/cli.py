"""
src/cli.py — "Công cụ dòng lệnh chính (ghép code của cả 3 thành viên lại chạy)"
Gồm 4 lệnh người dùng gõ trên terminal:
1. keygen      : tạo 3 cặp khóa cho 1 người dùng
2. fingerprint : xem mã vân tay SHA-256 của 1 khóa công khai
3. encrypt     : khóa file gốc -> gói .hfc (có bọc DEK cho 1..50 người và ký tên Ed25519)
4. decrypt     : kiểm tra chữ ký, chống gửi lại gói cũ, mở khóa DEK và giải mã ra file gốc (fail-closed)
"""

import argparse
import base64
import os
import sys
import time
import uuid
from pathlib import Path

from src.aead import decrypt_payload, encrypt_payload, generate_dek, generate_nonce
from src.errors import CryptoError, ERR_INVALID_FORMAT, ERR_RECIPIENT_NOT_FOUND
from src.key_exchange import (
    sign_packet,
    unwrap_dek_rsa,
    unwrap_dek_x25519,
    verify_packet,
    wrap_dek_rsa,
    wrap_dek_x25519,
)
from src.keys import (
    generate_user_keys,
    get_fingerprint,
    load_private_key,
    load_public_key,
)
from src.logger import log_event
from src.packet import (
    MODE_RSA,
    MODE_X25519,
    build_header_bytes,
    pack_packet,
    unpack_packet,
)
from src.replay import ReplayStore


# -----------------------------------------------------------------------------
# HÀM PHỤ: TÁCH DANH SÁCH NGƯỜI NHẬN TỪ CHUỖI LỆNH --recipients
# -----------------------------------------------------------------------------
def _parse_recipients(raw_recipients: str) -> list[tuple[str, Path]]:
    """
    Chuyển chuỗi '--recipients bob:keys/bob_pub.pem,charlie:keys/charlie_pub.pem'
    thành danh sách từng cặp (tên người nhận, đường dẫn file khóa công khai).
    Chỉ tách theo dấu ':' đầu tiên để không bị cắt nhầm ổ đĩa 'C:\\...' trên Windows.
    """
    items = [item.strip() for item in raw_recipients.split(",") if item.strip()]
    if not items:
        raise CryptoError(ERR_INVALID_FORMAT, "Danh sách --recipients không được rỗng")

    parsed = []
    for item in items:
        if ":" not in item:
            raise CryptoError(
                ERR_INVALID_FORMAT,
                f"Sai định dạng người nhận '{item}', cần dạng <user_id>:<pub_key.pem>",
            )
        rec_id, pub_path = item.split(":", 1)
        rec_id = rec_id.strip()
        pub_path = pub_path.strip()
        if not rec_id or not pub_path:
            raise CryptoError(ERR_INVALID_FORMAT, f"Thiếu user_id hoặc đường dẫn trong '{item}'")
        parsed.append((rec_id, Path(pub_path)))
    return parsed


# -----------------------------------------------------------------------------
# LỆNH 1 & 2: TẠO KHÓA (keygen) VÀ XEM VÂN TAY KHÓA (fingerprint)
# -----------------------------------------------------------------------------
def cmd_keygen(args: argparse.Namespace) -> int:
    """Gọi hàm trong keys.py để sinh 3 cặp khóa (6 file .pem) và ghi log sự kiện."""
    paths = generate_user_keys(args.user, args.out)
    log_event("INFO", "keygen", detail={"user": args.user, "out_dir": str(args.out)})
    print(f"Đã tạo 3 cặp khóa cho '{args.user}' tại: {Path(args.out).resolve()}")
    for name, path in paths.items():
        print(f"  - {name}: {path.name}")
    return 0


def cmd_fingerprint(args: argparse.Namespace) -> int:
    """Đọc file khóa công khai và in ra chuỗi vân tay SHA-256 (64 ký tự) để 2 bên đối chiếu."""
    fpr = get_fingerprint(args.pub)
    print(fpr)
    return 0


# -----------------------------------------------------------------------------
# LỆNH 3: KHÓA FILE VÀ KÝ GÓI TIN (encrypt)
# -----------------------------------------------------------------------------
def cmd_encrypt(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_path = Path(args.output)
    if not in_path.is_file():
        raise CryptoError(ERR_INVALID_FORMAT, f"Không tìm thấy tệp đầu vào: {in_path}")

    # Bước 1: Đọc nội dung file gốc và sinh khóa DEK (32B), số ngẫu nhiên Nonce (12B), mã gói hàng msg_id
    plaintext = in_path.read_bytes()
    dek = generate_dek()
    file_nonce = generate_nonce()
    msg_id = str(uuid.uuid4())
    timestamp = int(time.time())

    # Bước 2: Đọc khóa ký Ed25519 của người gửi và khóa công khai của từng người nhận
    sender_sign_priv = load_private_key(args.sender_sign_key)
    rec_specs = _parse_recipients(args.recipients)
    rec_keys = [(rec_id, load_public_key(pub_path)) for rec_id, pub_path in rec_specs]

    # Bước 3: Bọc chìa khóa DEK vào phong bì cho từng người nhận theo chế độ đã chọn (x25519 hoặc rsa)
    if args.mode == "x25519":
        mode_code = MODE_X25519
        eph_pub_b64, rec_entries = wrap_dek_x25519(dek, args.sender, msg_id, rec_keys)
    else:
        mode_code = MODE_RSA
        eph_pub_b64 = None
        rec_entries = wrap_dek_rsa(dek, rec_keys)

    # Bước 4: Tạo Nhãn hộp (Header JSON + 12 byte đầu) — phần này cũng được dùng làm AAD để chống sửa nhãn
    header_bytes = build_header_bytes(
        mode=mode_code,
        sender_id=args.sender,
        msg_id=msg_id,
        timestamp=timestamp,
        file_nonce=file_nonce,
        orig_filename=in_path.name,
        orig_size=len(plaintext),
        eph_pub_b64=eph_pub_b64,
        recipients=rec_entries,
    )

    # Bước 5: Khóa nội dung file bằng AES-256-GCM (trả về bản mã + Tem niêm phong Tag 16B)
    ciphertext, tag = encrypt_payload(dek, file_nonce, plaintext, header_bytes)

    # Bước 6: Đóng dấu chữ ký Ed25519 lên toàn bộ gói hàng rồi ghép thành file .hfc hoàn chỉnh
    signature = sign_packet(sender_sign_priv, header_bytes, ciphertext, tag)
    packet_bytes = pack_packet(header_bytes, ciphertext, tag, signature)

    # Bước 7: Ghi ra file tạm (.tmp) trước, ghi trọn vẹn rồi mới đổi tên thành file đích (tránh file lỗi nửa chừng)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    try:
        tmp_path.write_bytes(packet_bytes)
        os.replace(tmp_path, out_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    log_event(
        "INFO",
        "encrypt_ok",
        detail={
            "mode": args.mode,
            "sender": args.sender,
            "msg_id": msg_id,
            "recipients": len(rec_entries),
            "orig_size": len(plaintext),
            "packet_size": len(packet_bytes),
        },
    )
    print(f"Mã hóa thành công ({args.mode}, {len(rec_entries)} người nhận) -> {out_path}")
    return 0


# -----------------------------------------------------------------------------
# LỆNH 4: KIỂM TRA VÀ MỞ FILE (decrypt) — FAIL-CLOSED (SAI LÀ DỪNG & XÓA TẠM)
# -----------------------------------------------------------------------------
def cmd_decrypt(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_path = Path(args.output)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")

    if not in_path.is_file():
        raise CryptoError(ERR_INVALID_FORMAT, f"Không tìm thấy tệp gói tin: {in_path}")

    try:
        # Bước 1: Kiểm tra vỏ gói .hfc có hợp lệ và đủ độ dài không, tách ra từng phần
        pkt = unpack_packet(in_path.read_bytes())
        header = pkt["header"]
        header_bytes = pkt["header_bytes"]
        ciphertext = pkt["ciphertext"]
        tag = pkt["tag"]
        signature = pkt["signature"]

        # Bước 2: Soi chữ ký Ed25519 của người gửi TRƯỚC TIÊN (giả mạo hoặc sửa gói là chặn ngay)
        sender_verify_pub = load_public_key(args.sender_verify_key)
        verify_packet(sender_verify_pub, header_bytes, ciphertext, tag, signature)

        # Bước 3: Kiểm tra sổ chống phát lại (chưa ghi vào sổ vội, giải mã xong mới ghi)
        sender_id = header["sender_id"]
        msg_id = header["msg_id"]
        replay_store = None
        if args.replay_db:
            replay_store = ReplayStore(args.replay_db)
            replay_store.check(sender_id, msg_id)

        # Bước 4: Tìm đúng phong bì ghi tên mình trong danh sách recipients
        rec_entry = next(
            (item for item in header["recipients"] if item["rec_id"] == args.recipient),
            None,
        )
        if rec_entry is None:
            raise CryptoError(
                ERR_RECIPIENT_NOT_FOUND,
                f"Không tìm thấy người nhận '{args.recipient}' trong danh sách gói tin",
            )

        # Bước 5: Dùng khóa bí mật của mình mở phong bì để lấy lại chìa khóa DEK
        rec_priv = load_private_key(args.priv_key)
        if pkt["mode"] == MODE_X25519:
            dek = unwrap_dek_x25519(
                entry=rec_entry,
                eph_pub_b64=header["eph_pub"],
                sender_id=sender_id,
                msg_id=msg_id,
                rec_id=args.recipient,
                rec_priv=rec_priv,
            )
        else:
            dek = unwrap_dek_rsa(rec_entry, rec_priv)

        # Bước 6: Dùng DEK giải mã nội dung file và kiểm tra Tem niêm phong GCM + Nhãn hộp AAD
        file_nonce = base64.b64decode(header["file_nonce"])
        plaintext = decrypt_payload(dek, file_nonce, ciphertext, tag, header_bytes)

        # Bước 7: Ghi file tạm xong mới đổi tên thành file đích, rồi mới đánh dấu msg_id đã dùng vào sổ replay
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path.write_bytes(plaintext)
        os.replace(tmp_path, out_path)

        if replay_store is not None:
            replay_store.record(sender_id, msg_id)

        log_event(
            "INFO",
            "decrypt_ok",
            detail={
                "recipient": args.recipient,
                "sender": sender_id,
                "msg_id": msg_id,
                "size": len(plaintext),
            },
        )
        print(f"Giải mã và xác thực thành công -> {out_path}")
        return 0

    except Exception:
        # Nguyên tắc fail-closed: lỗi ở bất kỳ bước nào đều xóa sạch file tạm, không để rác
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


# -----------------------------------------------------------------------------
# PHẦN 5: KHAI BÁO THAM SỐ DÒNG LỆNH (argparse) & ĐIỂM VÀO CHƯƠNG TRÌNH (main)
# -----------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    """Định nghĩa cú pháp 4 lệnh CLI cố định của nhóm."""
    parser = argparse.ArgumentParser(
        prog="python -m src.cli",
        description="Hệ mã lai trao đổi tệp có xác thực (.hfc)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Lệnh keygen
    p_kg = sub.add_parser("keygen", help="Sinh 3 cặp khóa PEM cho người dùng")
    p_kg.add_argument("--user", required=True, help="Mã định danh người dùng (vd: alice)")
    p_kg.add_argument("--out", required=True, help="Thư mục lưu khóa PEM")
    p_kg.set_defaults(func=cmd_keygen)

    # Lệnh fingerprint
    p_fp = sub.add_parser("fingerprint", help="Tính dấu vân tay SHA-256 của khóa công khai")
    p_fp.add_argument("--pub", required=True, help="Đường dẫn file khóa công khai (.pem)")
    p_fp.set_defaults(func=cmd_fingerprint)

    # Lệnh encrypt
    p_enc = sub.add_parser("encrypt", help="Mã hóa và ký tệp sang gói .hfc")
    p_enc.add_argument("--mode", required=True, choices=["x25519", "rsa"], help="Chế độ bọc khóa")
    p_enc.add_argument("--sender", required=True, help="Mã người gửi")
    p_enc.add_argument("--sender-sign-key", required=True, help="Khóa bí mật Ed25519 để ký")
    p_enc.add_argument("--recipients", required=True, help="Danh sách id:pub.pem ngăn cách bởi dấu phẩy")
    p_enc.add_argument("--in", dest="input", required=True, help="Tệp gốc cần mã hóa")
    p_enc.add_argument("--out", dest="output", required=True, help="Tệp gói tin .hfc đầu ra")
    p_enc.set_defaults(func=cmd_encrypt)

    # Lệnh decrypt
    p_dec = sub.add_parser("decrypt", help="Xác minh và giải mã gói .hfc")
    p_dec.add_argument("--recipient", required=True, help="Mã người nhận")
    p_dec.add_argument("--priv-key", required=True, help="Khóa bí mật X25519 hoặc RSA của người nhận")
    p_dec.add_argument("--sender-verify-key", required=True, help="Khóa công khai Ed25519 của người gửi")
    p_dec.add_argument("--in", dest="input", required=True, help="Tệp .hfc đầu vào")
    p_dec.add_argument("--out", dest="output", required=True, help="Tệp giải mã đầu ra")
    p_dec.add_argument(
        "--replay-db",
        default="",
        help="Đường dẫn file JSON chống phát lại (vd: replay_cache.json)",
    )
    p_dec.set_defaults(func=cmd_decrypt)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Chạy lệnh tương ứng; nếu gặp CryptoError thì ghi log an toàn, in mã lỗi chuẩn và thoát mã 1."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CryptoError as err:
        log_event("ERROR", f"{args.command}_failed", code=err.code, detail=err.message)
        print(f"[{err.code}] {err.message}", file=sys.stderr)
        return 1
    except Exception as exc:
        log_event("ERROR", f"{args.command}_unexpected_error", code="ERR_INTERNAL", detail=str(exc))
        print(f"[ERR_INTERNAL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
