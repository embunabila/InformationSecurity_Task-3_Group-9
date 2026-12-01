"""Compare AES, DES, and RC4 as Medimo uses them"""

from __future__ import annotations

import argparse
import csv
import secrets
import statistics
import sys
import time
import uuid

from crypto_core import ALGORITHMS, decrypt_blob, encrypt_blob

# Typical sizes in Medimo: a profile, an ID scan, a lab document, a video.
DEFAULT_SIZES = ["1KB", "1MB", "5MB", "10MB", "25MB"]
UNITS = {"B": 1, "KB": 1024, "MB": 1024 * 1024}


def parse_size(text: str) -> int:
    text = text.strip().upper()
    for unit in ("KB", "MB", "B"):
        if text.endswith(unit):
            number = text[: -len(unit)]
            if number.isdigit() and int(number) > 0:
                return int(number) * UNITS[unit]
    raise argparse.ArgumentTypeError(
        f"Invalid size {text!r}. Use a number with B, KB, or MB, e.g. 5MB."
    )


def format_size(size: int) -> str:
    if size >= UNITS["MB"] and size % UNITS["MB"] == 0:
        return f"{size // UNITS['MB']} MB"
    if size >= UNITS["KB"] and size % UNITS["KB"] == 0:
        return f"{size // UNITS['KB']} KB"
    return f"{size} B"


def measure(algorithm: str, data: bytes, repeat: int) -> dict:
    master_key = secrets.token_bytes(32)
    context = {"owner_id": 1, "kind": "file", "item_id": str(uuid.uuid4())}

    # One warm-up round so imports and caches do not affect the first result.
    envelope = encrypt_blob(data, master_key, algorithm, context)
    decrypt_blob(envelope, master_key, algorithm, context)

    encrypt_times = []
    decrypt_times = []

    for _ in range(repeat):
        start = time.perf_counter()
        envelope = encrypt_blob(data, master_key, algorithm, context)
        encrypt_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        plaintext = decrypt_blob(envelope, master_key, algorithm, context)
        decrypt_times.append(time.perf_counter() - start)

        if plaintext != data:
            raise RuntimeError(f"{algorithm} did not return the original data.")

    encrypt_median = statistics.median(encrypt_times)
    decrypt_median = statistics.median(decrypt_times)
    mib = len(data) / UNITS["MB"]

    return {
        "algorithm": algorithm,
        "size_bytes": len(data),
        "encrypt_ms": encrypt_median * 1000,
        "decrypt_ms": decrypt_median * 1000,
        "encrypt_mib_s": mib / encrypt_median if encrypt_median else 0.0,
        "decrypt_mib_s": mib / decrypt_median if decrypt_median else 0.0,
        "stored_bytes": len(envelope),
        "overhead_bytes": len(envelope) - len(data),
    }


def print_table(results: list[dict]) -> None:
    headers = [
        "Size", "Algorithm", "Encrypt (ms)", "Decrypt (ms)",
        "Encrypt (MiB/s)", "Decrypt (MiB/s)", "Stored (bytes)", "Overhead (bytes)",
    ]
    rows = [
        [
            format_size(r["size_bytes"]),
            r["algorithm"],
            f"{r['encrypt_ms']:.3f}",
            f"{r['decrypt_ms']:.3f}",
            f"{r['encrypt_mib_s']:.1f}",
            f"{r['decrypt_mib_s']:.1f}",
            f"{r['stored_bytes']:,}",
            f"{r['overhead_bytes']:,}",
        ]
        for r in results
    ]
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]

    def line(cells):
        return "  ".join(
            cell.ljust(widths[i]) if i < 2 else cell.rjust(widths[i])
            for i, cell in enumerate(cells)
        )

    print(line(headers))
    print("  ".join("-" * w for w in widths))
    previous_size = None
    for row in rows:
        if previous_size is not None and row[0] != previous_size:
            print()
        print(line(row))
        previous_size = row[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare AES, DES, and RC4 encryption in Medimo."
    )
    parser.add_argument(
        "--sizes", nargs="+", type=parse_size,
        default=[parse_size(s) for s in DEFAULT_SIZES],
        help="Data sizes to test (default: 1KB 1MB 5MB 10MB 25MB)",
    )
    parser.add_argument(
        "--repeat", type=int, default=5,
        help="Measurements per algorithm and size; the median is shown (default: 5)",
    )
    parser.add_argument("--csv", help="Also save the results to this CSV file")
    args = parser.parse_args(argv)

    if args.repeat < 1:
        parser.error("--repeat must be at least 1.")

    print(f"Python {sys.version.split()[0]} | {args.repeat} runs per test, median shown")
    print("Each run = HKDF + padding + encryption + HMAC-SHA256 (one Medimo copy)\n")

    results = []
    for size in args.sizes:
        data = secrets.token_bytes(size)
        for algorithm in ALGORITHMS:
            print(f"Measuring {algorithm} with {format_size(size)}...", end="\r", flush=True)
            results.append(measure(algorithm, data, args.repeat))
    print(" " * 60, end="\r")

    print_table(results)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(results[0]))
            writer.writeheader()
            writer.writerows(results)
        print(f"\nResults saved to {args.csv}")

    print(
        "\nNote: DES and RC4 are insecure legacy ciphers. Medimo stores them "
        "only for the Assignment 1 comparison; AES is the copy to rely on."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())