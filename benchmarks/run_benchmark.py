"""
benchmarks/run_benchmark.py
Script đo hiệu năng hệ mã lai (X25519+HKDF-SHA256 vs RSA-3072-OAEP-SHA256)
sử dụng đúng cấu trúc gói tin .hfc thật (packet.py + aead.py + key_exchange.py).

Xuất:
- benchmarks/env_info.json
- benchmarks/results_by_size.csv
- benchmarks/results_by_recipients.csv
- 4 biểu đồ PNG trong benchmarks/
"""

import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import aead, key_exchange, keys, packet  # noqa: E402

BENCH_DIR = ROOT / "benchmarks"
BENCH_DIR.mkdir(parents=True, exist_ok=True)


def save_env_info() -> dict:
    """Lưu thông tin cấu hình máy đo baseline (OS, CPU, Python, OpenSSL)."""
    openssl_bin = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    openssl_ver = "unknown"
    try:
        openssl_ver = subprocess.check_output(
            [openssl_bin, "version"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        pass

    info = {
        "os": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "openssl_version": openssl_ver,
    }
    (BENCH_DIR / "env_info.json").write_text(
        json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print("Da luu benchmarks/env_info.json")
    return info


def measure_stats(values_ms: list[float]) -> dict[str, float]:
    return {
        "mean_ms": round(statistics.mean(values_ms), 4),
        "median_ms": round(statistics.median(values_ms), 4),
        "std_ms": round(statistics.stdev(values_ms), 4) if len(values_ms) > 1 else 0.0,
    }


def run_by_size(tmp_dir: Path, repeats: int = 10) -> pd.DataFrame:
    """Đo tốc độ và kích thước gói .hfc thật theo cỡ tệp (1 KB -> 100 MB, 1 người nhận)."""
    sizes = [
        ("1KB", 1024),
        ("100KB", 100 * 1024),
        ("1MB", 1024 * 1024),
        ("10MB", 10 * 1024 * 1024),
        ("50MB", 50 * 1024 * 1024),
        ("100MB", 100 * 1024 * 1024),
    ]

    sender_dir = tmp_dir / "alice"
    rec_dir = tmp_dir / "bob"
    keys.generate_user_keys("alice", str(sender_dir))
    keys.generate_user_keys("bob", str(rec_dir))

    alice_sign_priv = keys.load_private_key(str(sender_dir / "alice_ed25519_priv.pem"))
    bob_pub_x = keys.load_public_key(str(rec_dir / "bob_x25519_pub.pem"))
    bob_pub_r = keys.load_public_key(str(rec_dir / "bob_rsa_pub.pem"))

    rows = []
    for label, nbytes in sizes:
        sample_path = tmp_dir / f"sample_{label}.bin"
        out_hfc = tmp_dir / f"out_{label}.hfc"
        sample_path.write_bytes(os.urandom(nbytes))

        for mode in ("x25519", "rsa"):
            wrap_times, aead_times, io_times, total_times = [], [], [], []
            packet_sizes = []

            for _ in range(repeats):
                t0 = time.perf_counter()
                data = sample_path.read_bytes()
                t1 = time.perf_counter()

                dek = aead.generate_dek()
                nonce = aead.generate_nonce()
                msg_id = str(uuid.uuid4())
                ts = int(time.time())

                t_wrap0 = time.perf_counter()
                if mode == "x25519":
                    mode_code = packet.MODE_X25519
                    eph_pub_b64, rec_entries = key_exchange.wrap_dek_x25519(
                        dek, "alice", msg_id, [("bob", bob_pub_x)]
                    )
                else:
                    mode_code = packet.MODE_RSA
                    eph_pub_b64 = None
                    rec_entries = key_exchange.wrap_dek_rsa(dek, [("bob", bob_pub_r)])
                header_bytes = packet.build_header_bytes(
                    mode=mode_code,
                    sender_id="alice",
                    msg_id=msg_id,
                    timestamp=ts,
                    file_nonce=nonce,
                    orig_filename=sample_path.name,
                    orig_size=nbytes,
                    eph_pub_b64=eph_pub_b64,
                    recipients=rec_entries,
                )
                t_wrap1 = time.perf_counter()

                t_aead0 = time.perf_counter()
                ct, tag = aead.encrypt_payload(dek, nonce, data, header_bytes)
                sig = key_exchange.sign_packet(alice_sign_priv, header_bytes, ct, tag)
                pkt_bytes = packet.pack_packet(header_bytes, ct, tag, sig)
                t_aead1 = time.perf_counter()

                t_io0 = time.perf_counter()
                out_hfc.write_bytes(pkt_bytes)
                t_io1 = time.perf_counter()

                io_times.append(((t1 - t0) + (t_io1 - t_io0)) * 1000)
                wrap_times.append((t_wrap1 - t_wrap0) * 1000)
                aead_times.append((t_aead1 - t_aead0) * 1000)
                total_times.append((t_io1 - t0) * 1000)
                packet_sizes.append(len(pkt_bytes))

            s_wrap = measure_stats(wrap_times)
            s_aead = measure_stats(aead_times)
            s_io = measure_stats(io_times)
            s_total = measure_stats(total_times)
            avg_pkt = int(statistics.mean(packet_sizes))

            rows.append({
                "mode": mode,
                "size_label": label,
                "size_bytes": nbytes,
                "repeats": repeats,
                "key_wrap_mean_ms": s_wrap["mean_ms"],
                "key_wrap_median_ms": s_wrap["median_ms"],
                "key_wrap_std_ms": s_wrap["std_ms"],
                "aead_mean_ms": s_aead["mean_ms"],
                "io_mean_ms": s_io["mean_ms"],
                "total_mean_ms": s_total["mean_ms"],
                "total_median_ms": s_total["median_ms"],
                "total_std_ms": s_total["std_ms"],
                "packet_bytes": avg_pkt,
                "overhead_bytes": avg_pkt - nbytes,
            })

    df = pd.DataFrame(rows)
    out_csv = BENCH_DIR / "results_by_size.csv"
    df.to_csv(out_csv, index=False)
    print(f"Da luu {out_csv}")
    return df


def run_by_recipients(tmp_dir: Path, repeats: int = 10) -> pd.DataFrame:
    """Đo bọc khóa (wrap), mở khóa (unwrap) và độ phình overhead_bytes theo số người nhận 1 -> 50."""
    counts = [1, 5, 10, 25, 50]
    rec_x_pub, rec_x_priv = [], []
    rec_r_pub, rec_r_priv = [], []

    for i in range(max(counts)):
        rdir = tmp_dir / f"rec_{i}"
        keys.generate_user_keys(f"r{i}", str(rdir))
        rec_x_pub.append((f"r{i}", keys.load_public_key(str(rdir / f"r{i}_x25519_pub.pem"))))
        rec_x_priv.append(keys.load_private_key(str(rdir / f"r{i}_x25519_priv.pem")))
        rec_r_pub.append((f"r{i}", keys.load_public_key(str(rdir / f"r{i}_rsa_pub.pem"))))
        rec_r_priv.append(keys.load_private_key(str(rdir / f"r{i}_rsa_priv.pem")))

    dek = aead.generate_dek()
    nonce = aead.generate_nonce()
    payload_size = 1024  # 1 KB chuẩn để tính chính xác overhead gói .hfc thật
    rows = []

    for n in counts:
        for mode in ("x25519", "rsa"):
            wrap_times, unwrap_times = [], []
            overhead_b = 0

            for _ in range(repeats):
                msg_id = str(uuid.uuid4())
                t0 = time.perf_counter()
                if mode == "x25519":
                    eph_pub_b64, entries = key_exchange.wrap_dek_x25519(dek, "alice", msg_id, rec_x_pub[:n])
                else:
                    eph_pub_b64 = None
                    entries = key_exchange.wrap_dek_rsa(dek, rec_r_pub[:n])
                t1 = time.perf_counter()
                wrap_times.append((t1 - t0) * 1000)

                # Đo thời gian mở khóa DEK của 1 người nhận (lấy người nhận đầu tiên)
                tu0 = time.perf_counter()
                if mode == "x25519":
                    _ = key_exchange.unwrap_dek_x25519(entries[0], eph_pub_b64, "alice", msg_id, "r0", rec_x_priv[0])
                else:
                    _ = key_exchange.unwrap_dek_rsa(entries[0], rec_r_priv[0])
                tu1 = time.perf_counter()
                unwrap_times.append((tu1 - tu0) * 1000)

                if overhead_b == 0:
                    hdr = packet.build_header_bytes(
                        mode=packet.MODE_X25519 if mode == "x25519" else packet.MODE_RSA,
                        sender_id="alice",
                        msg_id=msg_id,
                        timestamp=int(time.time()),
                        file_nonce=nonce,
                        orig_filename="sample_1kb.bin",
                        orig_size=payload_size,
                        eph_pub_b64=eph_pub_b64,
                        recipients=entries,
                    )
                    # Overhead = Header + 16B GCM Tag + 64B Ed25519 Signature
                    overhead_b = len(hdr) + packet.TAG_LEN + packet.SIGNATURE_LEN

            sw = measure_stats(wrap_times)
            su = measure_stats(unwrap_times)
            rows.append({
                "mode": mode,
                "recipients": n,
                "repeats": repeats,
                "key_wrap_mean_ms": sw["mean_ms"],
                "key_wrap_median_ms": sw["median_ms"],
                "key_wrap_std_ms": sw["std_ms"],
                "key_unwrap_1rec_mean_ms": su["mean_ms"],
                "key_unwrap_1rec_median_ms": su["median_ms"],
                "overhead_bytes": overhead_b,
            })

    df = pd.DataFrame(rows)
    out_csv = BENCH_DIR / "results_by_recipients.csv"
    df.to_csv(out_csv, index=False)
    print(f"Da luu {out_csv}")
    return df


def plot_charts(df_size: pd.DataFrame, df_rec: pd.DataFrame) -> None:
    """Vẽ 4 biểu đồ PNG rõ nét chuẩn UTF-8 tiếng Việt."""
    plt.rcParams["font.family"] = "DejaVu Sans"

    # 1. Tổng thời gian mã hóa theo cỡ tệp
    plt.figure(figsize=(8.2, 5))
    for mode, label in (("x25519", "X25519 + HKDF"), ("rsa", "RSA-3072-OAEP")):
        sub = df_size[df_size["mode"] == mode]
        plt.plot(sub["size_label"], sub["total_mean_ms"], marker="o", linewidth=2, label=label)
    plt.title("Tổng thời gian mã hóa gói .hfc theo kích thước tệp (1 người nhận)")
    plt.xlabel("Kích thước tệp gốc")
    plt.ylabel("Thời gian trung bình (ms)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_1_speed_by_size.png", dpi=150)
    plt.close()

    # 2. Phân rã điểm nghẽn (Key Wrap / AEAD+Sign / Disk I/O) cho X25519
    sub_x = df_size[df_size["mode"] == "x25519"]
    plt.figure(figsize=(8.2, 5))
    plt.bar(sub_x["size_label"], sub_x["key_wrap_mean_ms"], label="Bọc khóa & Header")
    plt.bar(
        sub_x["size_label"],
        sub_x["aead_mean_ms"],
        bottom=sub_x["key_wrap_mean_ms"],
        label="Mã hóa AES-256-GCM & Ký Ed25519",
    )
    plt.bar(
        sub_x["size_label"],
        sub_x["io_mean_ms"],
        bottom=sub_x["key_wrap_mean_ms"] + sub_x["aead_mean_ms"],
        label="Đọc/Ghi đĩa (Disk I/O)",
    )
    plt.title("Phân rã điểm nghẽn thời gian xử lý theo cỡ tệp (X25519 + HKDF)")
    plt.xlabel("Kích thước tệp gốc")
    plt.ylabel("Thời gian trung bình (ms)")
    plt.legend()
    plt.grid(True, axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_2_bottleneck_breakdown.png", dpi=150)
    plt.close()

    # 3. Thời gian bọc khóa DEK theo số lượng người nhận (1 -> 50)
    plt.figure(figsize=(8.2, 5))
    for mode, label in (("x25519", "X25519 + HKDF (Bọc)"), ("rsa", "RSA-3072-OAEP (Bọc)")):
        sub = df_rec[df_rec["mode"] == mode]
        plt.plot(sub["recipients"], sub["key_wrap_mean_ms"], marker="s", linewidth=2, label=label)
    plt.title("Thời gian bọc khóa DEK theo số lượng người nhận (1 – 50 người)")
    plt.xlabel("Số lượng người nhận")
    plt.ylabel("Thời gian trung bình (ms)")
    plt.xticks([1, 5, 10, 25, 50])
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_3_by_recipients.png", dpi=150)
    plt.close()

    # 4. Độ phình dung lượng gói .hfc (overhead_bytes) theo số lượng người nhận (1 -> 50)
    plt.figure(figsize=(8.2, 5))
    for mode, label in (("x25519", "X25519 + HKDF"), ("rsa", "RSA-3072-OAEP")):
        sub = df_rec[df_rec["mode"] == mode]
        plt.plot(sub["recipients"], sub["overhead_bytes"] / 1024.0, marker="^", linewidth=2, label=label)
    plt.title("Độ phình dung lượng gói .hfc (Overhead) theo số người nhận (1 – 50)")
    plt.xlabel("Số lượng người nhận")
    plt.ylabel("Overhead gói tin (KB)")
    plt.xticks([1, 5, 10, 25, 50])
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_4_overhead.png", dpi=150)
    plt.close()

    print("Da ve xong 4 bieu do PNG chuan UTF-8 trong benchmarks/")


def main():
    save_env_info()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        df_size = run_by_size(tmp_dir, repeats=10)
        df_rec = run_by_recipients(tmp_dir, repeats=10)
        plot_charts(df_size, df_rec)


if __name__ == "__main__":
    main()
