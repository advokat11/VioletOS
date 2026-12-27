#!/usr/bin/env python3
"""Pull WCN7850 (kiwi) Wi-Fi firmware blobs from a rooted OnePlus 12 via adb su
into gitignored build/oneplus-12/wlan/, printing sizes and SHA-256 hashes.

Never commit the extracted blobs to git.
"""
import argparse, hashlib, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
DEFAULT_OUT = REPO / "build/oneplus-12/wlan"

FILES = (
    ("/vendor/firmware_mnt/image/kiwi/amss20.bin", "amss20.bin"),
    ("/vendor/firmware_mnt/image/kiwi/phy_ucode20.elf", "phy_ucode20.elf"),
    ("/odm/etc/wifi/kiwi/bdwlan.b0c", "bdwlan.b0c"),
    ("/odm/etc/wifi/kiwi/regdb.bin", "regdb.bin"),
)


def pull(remote: str, dest: Path) -> bytes:
    r = subprocess.run(
        ["adb", "exec-out", f'su -c "cat {remote}"'],
        capture_output=True,
        check=True,
    )
    if not r.stdout:
        sys.exit(f"empty read from {remote}")
    dest.write_bytes(r.stdout)
    return r.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    for remote, local in FILES:
        dest = a.out / local
        data = pull(remote, dest)
        digest = hashlib.sha256(data).hexdigest()
        print(f"{local:20s} {len(data):10d}  sha256={digest}")


if __name__ == "__main__":
    main()
