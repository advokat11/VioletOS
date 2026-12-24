#!/usr/bin/env python3
"""Запускает сборку build_violet.py --qemu и снимает «панель» телефона: qemu_violet.py СЕКУНДА... -> build/.../panelN.png"""
import json, socket, subprocess, sys, tempfile, time
from pathlib import Path
from PIL import Image
if "--keep" in sys.argv:    # память в файле и без снимков: для violet_usb.py с VIOLET_QEMU_RAM, до сигнала
    build, ram = Path(__file__).resolve().parents[2] / "build/sel4/oneplus-12-violet-qemu", sys.argv[sys.argv.index("--keep") + 1]
    import os
    os.execvp("timeout", ["timeout", "300", "qemu-system-aarch64", "-M", "virt,gic-version=3,memory-backend=ram", "-smp", "2", "-cpu", "cortex-a55", "-m", "3G",
              "-object", f"memory-backend-file,id=ram,size=3G,share=on,mem-path={ram}", "-display", "none", "-serial", f"file:{build}/serial.log",
              "-no-reboot", "-kernel", str(build / "Image")])
out = Path(__file__).resolve().parents[2] / "build/sel4/oneplus-12-violet-qemu"
times = [int(t) for t in sys.argv[1:]] or [20]
with tempfile.TemporaryDirectory() as t:
    p = subprocess.Popen(["qemu-system-aarch64", "-M", "virt,gic-version=3", "-smp", "2", "-cpu", "cortex-a55", "-m", "3G", "-display", "none",
                          "-serial", f"file:{out}/serial.log", "-no-reboot", "-kernel", out / "Image", "-qmp", f"unix:{t}/q,server,nowait"])
    start = time.time()
    try:
        time.sleep(1)
        s = socket.socket(socket.AF_UNIX); s.connect(f"{t}/q"); f = s.makefile("rw"); f.readline()
        def q(cmd, **a):
            f.write(json.dumps({"execute": cmd, "arguments": a}) + "\n"); f.flush()
            while True:
                r = json.loads(f.readline())
                if "return" in r or "error" in r: return r
        q("qmp_capabilities")
        for n in times:
            time.sleep(max(0, n - (time.time() - start)))
            if p.poll() is not None: sys.exit(f"QEMU stopped before {n} s")
            q("pmemsave", val=0x50000000, size=1440 * 3168 * 4, filename=f"{t}/fb")
            Image.frombytes("RGBA", (1440, 3168), Path(f"{t}/fb").read_bytes(), "raw", "BGRA").convert("RGB").save(out / f"panel{n}.png")
        q("pmemsave", val=0x89220000, size=4096, filename=str(out / "open.log"))
        print(q("human-monitor-command", **{"command-line": "info registers"})["return"][:120])
    finally:
        p.kill(); p.wait()
