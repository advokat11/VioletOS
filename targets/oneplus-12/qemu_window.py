#!/usr/bin/env python3
"""QEMU: какие физические адреса ядро отобразило как кешируемую память (должна быть только его RAM)."""
import os, re, struct, subprocess, sys, time, socket, tempfile
from pathlib import Path
out = Path(__file__).resolve().parents[2] / "build/sel4/oneplus-12-qemu"
syms = subprocess.run(["readelf", "-sW", out / "kernel/kernel.elf"], capture_output=True, text=True).stdout
va = int(re.search(r"(\w+)\s+\S+\s+OBJECT\s+\S+\s+\S+\s+\S+\s+armKSGlobalKernelPDs", syms)[1], 16)
RAM = (0x6a000000, 0x6e000000)
with tempfile.TemporaryDirectory() as t:
    q = subprocess.Popen(["qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "cortex-a55", "-m", "2G", "-display", "none",
                          "-serial", "null", "-no-reboot", "-kernel", out / "Image", "-monitor", f"unix:{t}/m,server,nowait"])
    try:
        time.sleep(3)
        s = socket.socket(socket.AF_UNIX); s.connect(f"{t}/m"); time.sleep(.3)
        s.send(f"pmemsave {RAM[0] + (va & 0xffffff):#x} 0x200000 \"{t}/pd\"\n".encode()); time.sleep(1)
        pd = struct.unpack("<262144Q", Path(f"{t}/pd").read_bytes())
    finally:
        q.kill()
blocks = [x for x in pd if x & 3 == 1]
bad = [x for x in blocks if not RAM[0] <= x & 0xffffffe00000 < RAM[1] or x >> 8 & 3 != 3]
print(f"{len(blocks)} blocks, outside the kernel's RAM or not inner shareable: {len(bad)}")
sys.exit(bool(bad) or not blocks)
