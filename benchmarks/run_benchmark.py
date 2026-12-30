"""
benchmarks/run_benchmark.py
Script Ä‘o hiá»‡u nÄƒng há»‡ mÃ£ lai (X25519+HKDF-SHA256 vs RSA-3072-OAEP-SHA256)
Xuáº¥t:
- benchmarks/env_info.json
- benchmarks/results_by_size.csv
- benchmarks/results_by_recipients.csv
- 4 biá»ƒu Ä‘á»“ PNG trong benchmarks/
"""

import json
import os
import platform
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

from src import aead, key_exchange, keys  # noqa: E402

BENCH_DIR = ROOT / "benchmarks"
BENCH_DIR.mkdir(parents=True, exist_ok=True)


def save_env_info():
    """LÆ°u thÃ´ng tin cáº¥u hÃ¬nh mÃ¡y Ä‘o baseline."""
    openssl_ver = "unknown"
    try:
        openssl_ver = subprocess.check_output(
            ["openssl", "version"], text=True, stderr=subprocess.DEVNULL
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


def measure_stats(values_ms):
    return {
        "mean_ms": round(statistics.mean(values_ms), 4),
        "median_ms": round(statistics.median(values_ms), 4),
        "std_ms": round(statistics.stdev(values_ms), 4) if len(values_ms) > 1 else 0.0,
    }


def run_by_size(tmp_dir: Path, repeats: int = 10):
    """Äo theo cá»¡ tá»‡p (1 KB -> 100 MB)."""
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
                aad = json.dumps(
                    {"sender_id": "alice", "msg_id": msg_id, "size": nbytes}
                ).encode("utf-8")

                t2 = time.perf_counter()
                ct, tag = aead.encrypt_payload(dek, nonce, data, aad)
                t3 = time.perf_counter()

                t4 = time.perf_counter()
                if mode == "x25519":
                    _ = key_exchange.wrap_dek_x25519(
                        dek, "alice", msg_id, [("bob", bob_pub_x)]
                    )
                else:
                    _ = key_exchange.wrap_dek_rsa(dek, [("bob", bob_pub_r)])
                t5 = time.perf_counter()

                out_hfc.write_bytes(ct + tag)
                t6 = time.perf_counter()

                io_times.append(((t1 - t0) + (t6 - t5)) * 1000)
                aead_times.append((t3 - t2) * 1000)
                wrap_times.append((t5 - t4) * 1000)
                total_times.append((t6 - t0) * 1000)
                packet_sizes.append(len(aad) + len(ct) + len(tag) + 64 + 12)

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


def run_by_recipients(tmp_dir: Path, repeats: int = 10):
    """Äo theo sá»‘ lÆ°á»£ng ngÆ°á»i nháº­n tá»« 1 -> 50."""
    counts = [1, 5, 10, 25, 50]
    rec_x = []
    rec_r = []

    for i in range(max(counts)):
        rdir = tmp_dir / f"rec_{i}"
        keys.generate_user_keys(f"r{i}", str(rdir))
        rec_x.append(
            (f"r{i}", keys.load_public_key(str(rdir / f"r{i}_x25519_pub.pem")))
        )
        rec_r.append(
            (f"r{i}", keys.load_public_key(str(rdir / f"r{i}_rsa_pub.pem")))
        )

    dek = aead.generate_dek()
    rows = []

    for n in counts:
        for mode in ("x25519", "rsa"):
            wrap_times = []
            for _ in range(repeats):
                msg_id = str(uuid.uuid4())
                t0 = time.perf_counter()
                if mode == "x25519":
                    key_exchange.wrap_dek_x25519(dek, "alice", msg_id, rec_x[:n])
                else:
                    key_exchange.wrap_dek_rsa(dek, rec_r[:n])
                t1 = time.perf_counter()
                wrap_times.append((t1 - t0) * 1000)

            s = measure_stats(wrap_times)
            rows.append({
                "mode": mode,
                "recipients": n,
                "repeats": repeats,
                "key_wrap_mean_ms": s["mean_ms"],
                "key_wrap_median_ms": s["median_ms"],
                "key_wrap_std_ms": s["std_ms"],
            })

    df = pd.DataFrame(rows)
    out_csv = BENCH_DIR / "results_by_recipients.csv"
    df.to_csv(out_csv, index=False)
    print(f"Da luu {out_csv}")
    return df


def plot_charts(df_size: pd.DataFrame, df_rec: pd.DataFrame):
    """Váº½ 4 biá»ƒu Ä‘á»“ PNG báº±ng matplotlib."""
    # 1. Tá»‘c Ä‘á»™ tá»•ng theo cá»¡ tá»‡p
    plt.figure(figsize=(8, 5))
    for mode in ("x25519", "rsa"):
        sub = df_size[df_size["mode"] == mode]
        plt.plot(sub["size_label"], sub["total_mean_ms"], marker="o", label=mode.upper())
    plt.title("Tá»•ng thá»i gian mÃ£ hÃ³a theo cá»¡ tá»‡p")
    plt.xlabel("KÃ­ch thÆ°á»›c tá»‡p")
    plt.ylabel("Thá»i gian trung bÃ¬nh (ms)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_1_speed_by_size.png", dpi=150)
    plt.close()

    # 2. PhÃ¢n rÃ£ Ä‘iá»ƒm ngháº½n (key_wrap / AEAD / I/O) cho X25519
    sub_x = df_size[df_size["mode"] == "x25519"]
    plt.figure(figsize=(8, 5))
    plt.bar(sub_x["size_label"], sub_x["key_wrap_mean_ms"], label="Key Wrap")
    plt.bar(
        sub_x["size_label"],
        sub_x["aead_mean_ms"],
        bottom=sub_x["key_wrap_mean_ms"],
        label="AEAD (AES-GCM)",
    )
    plt.bar(
        sub_x["size_label"],
        sub_x["io_mean_ms"],
        bottom=sub_x["key_wrap_mean_ms"] + sub_x["aead_mean_ms"],
        label="Disk I/O",
    )
    plt.title("PhÃ¢n rÃ£ thá»i gian xá»­ lÃ½ (X25519+HKDF)")
    plt.xlabel("KÃ­ch thÆ°á»›c tá»‡p")
    plt.ylabel("Thá»i gian (ms)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_2_bottleneck_breakdown.png", dpi=150)
    plt.close()

    # 3. Thá»i gian bá»c khÃ³a theo sá»‘ lÆ°á»£ng ngÆ°á»i nháº­n (1 -> 50)
    plt.figure(figsize=(8, 5))
    for mode in ("x25519", "rsa"):
        sub = df_rec[df_rec["mode"] == mode]
        plt.plot(sub["recipients"], sub["key_wrap_mean_ms"], marker="s", label=mode.upper())
    plt.title("Thá»i gian bá»c DEK theo sá»‘ ngÆ°á»i nháº­n (1-50)")
    plt.xlabel("Sá»‘ ngÆ°á»i nháº­n")
    plt.ylabel("Thá»i gian trung bÃ¬nh (ms)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_3_by_recipients.png", dpi=150)
    plt.close()

    # 4. Overhead kÃ­ch thÆ°á»›c gÃ³i tin
    plt.figure(figsize=(8, 5))
    for mode in ("x25519", "rsa"):
        sub = df_size[df_size["mode"] == mode]
        plt.plot(sub["size_label"], sub["overhead_bytes"], marker="^", label=mode.upper())
    plt.title("Overhead kÃ­ch thÆ°á»›c gÃ³i .hfc")
    plt.xlabel("KÃ­ch thÆ°á»›c tá»‡p gá»‘c")
    plt.ylabel("Overhead (bytes)")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(BENCH_DIR / "chart_4_overhead.png", dpi=150)
    plt.close()

    print("Da ve xong 4 bieu do PNG trong benchmarks/")


def main():
    save_env_info()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        df_size = run_by_size(tmp_dir, repeats=10)
        df_rec = run_by_recipients(tmp_dir, repeats=10)
        plot_charts(df_size, df_rec)


if __name__ == "__main__":
    main()
