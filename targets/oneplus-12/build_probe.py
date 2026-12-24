#!/usr/bin/env python3
"""Собирает диагностический boot.img (Android boot v4) для OnePlus 12 через zig.

    python3 targets/oneplus-12/build_probe.py [--qemu]
"""
import argparse, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "build/oneplus-12"
PAGE = 4096
# Как в рабочем boot_b. При нуле ABL отвечает "Invalid Parameter"
# (GetOsVerAndSecPactchLevel в VerifiedBoot.c).
OS_VERSION = 0x220001ab


def pack_boot_v4(kernel):
    hdr = bytearray(PAGE)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<IIII", hdr, 8, len(kernel), 0, OS_VERSION, 1584)
    struct.pack_into("<I", hdr, 40, 4)
    return bytes(hdr) + kernel + bytes(-len(kernel) % PAGE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", action="store_true")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    name = "probe-qemu" if args.qemu else "probe"
    elf, img = OUT / f"{name}.elf", OUT / f"{name}.Image"
    src = HERE / "probe"
    subprocess.run([
        "zig", "cc", "-target", "aarch64-freestanding-none", "-mcpu=generic-neon-fp_armv8", "-O2",
        "-ffreestanding", "-fno-builtin", "-nostdlib", "-static", "-fno-pic", "-mstrict-align",
        "-mgeneral-regs-only", "-fno-stack-protector", "-fno-sanitize=all", "-Wall", "-Wextra", "-Werror",
        *(["-DPROBE_QEMU"] if args.qemu else ["-DWDT_ENABLE=3"]),
        f"-Wl,-T,{src/'link.ld'}", "-Wl,--build-id=none", src / "head.S", src / "probe.c", "-o", elf], check=True)
    subprocess.run(["zig", "objcopy", "-O", "binary", elf, img], check=True)
    data = img.read_bytes()
    size = struct.unpack_from("<Q", data, 16)[0]
    if data[56:60] != b"ARM\x64" or size < len(data):
        sys.exit("bad Image header")
    data += bytes(size - len(data))
    img.write_bytes(data)
    boot = OUT / f"{name}.boot.img"
    boot.write_bytes(pack_boot_v4(data))
    print(f"{boot}: {boot.stat().st_size} bytes, image_size {size:#x}")


if __name__ == "__main__":
    main()
