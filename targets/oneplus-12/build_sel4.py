#!/usr/bin/env python3
"""Собирает seL4 с первой программой в boot.img для OnePlus 12 (или QEMU virt).

    python3 targets/oneplus-12/build_sel4.py [--qemu]
"""
import argparse, os, shutil, struct, subprocess, sys, hashlib
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
B = REPO / "build/sel4"
sys.path.insert(0, str(HERE))
from build_probe import pack_boot_v4
SHA = "cda7844ba516ba8920ba1f24ec8ab98302f0527007c1ec0cfe294aa46443b0fe"
CC = [HERE / "bin/clang", "-O2", "-ffreestanding", "-nostdlib", "-static", "-fno-pic", "-mgeneral-regs-only",
      "-mstrict-align", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]


def kernel(out, qemu, seconds, edit_dts=lambda text: text, cores=1):
    src = out / "upstream"
    patches = [REPO / "kernel/sel4/aarch64/linux-svc.patch", REPO / "kernel/sel4/aarch64/ellis-timer.patch",
               HERE / "sel4/kernel.patch"]
    stamp = hashlib.sha256(b"".join(p.read_bytes() for p in patches)).hexdigest()
    if not (src / ".violet").is_file() or (src / ".violet").read_text() != stamp:
        archive = B / "seL4-17.0.0.tar.gz"
        if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA:
            sys.exit("seL4 archive hash mismatch")
        shutil.rmtree(src, ignore_errors=True); shutil.rmtree(out / "kernel", ignore_errors=True)
        subprocess.run(["tar", "xf", archive, "-C", out], check=True)
        (out / "seL4-17.0.0").rename(src)
        env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(out)}
        for p in patches:
            subprocess.run(["git", "apply", p], cwd=src, env=env, check=True)
        (src / ".violet").write_text(stamp)

    def put(rel, data):
        p = src / rel; p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists() or p.read_bytes() != data: p.write_bytes(data)
    put("src/plat/waffle/board.dts", edit_dts((HERE / f"sel4/board{'-qemu' if qemu else ''}.dts").read_text()).encode())
    put("src/plat/waffle/config.cmake", (HERE / "sel4/config.cmake").read_bytes()
        .replace(b"${WAFFLE_TIMER_HZ}", b"62500000" if qemu else b"19200000"))
    put("src/drivers/serial/violet-fb.c", (HERE / "sel4/violet-fb.c").read_bytes())
    put("include/violet-font.h", (HERE / "probe/font.h").read_bytes())
    put("include/arch/arm/arch/object/ellis_timer.h", (REPO / "kernel/sel4/aarch64/ellis_timer.h").read_bytes())
    put("libsel4/sel4_plat_include/waffle/sel4/plat/api/constants.h",
        (src / "libsel4/sel4_plat_include/rk3568/sel4/plat/api/constants.h").read_bytes())
    inst = "0xd4000002" if qemu else "0xd4000003"       # hvc #0 / smc #0
    put("include/waffle_timeout.h", (f'#pragma once\n#define VIOLET_PSCI_INST "{inst}"\n'
        f"#define VIOLET_WAFFLE_EL1_TIMEOUT_TICKS {seconds * 500}\n").encode())
    k = out / "kernel"
    env = {**os.environ, "PATH": f"{HERE / 'bin'}:{B / 'venv/bin'}:{os.environ['PATH']}", "CMAKE_POLICY_VERSION_MINIMUM": "3.5"}
    opts = dict(KernelPlatform="waffle", KernelSel4Arch="aarch64", KernelIsMCS="OFF", KernelPrinting="ON",
                KernelDebugBuild="OFF", KernelVerificationBuild="OFF", KernelIRQReporting="ON", KernelColourPrinting="OFF",
                KernelArmExportVCNTUser="ON", KernelArmExportPTMRUser="OFF", KernelAllowSMCCalls="ON",
                KernelMaxNumNodes=str(cores), KernelRootCNodeSizeBits="16", KernelArmHypervisorSupport="OFF")
    subprocess.run(["cmake", "-GNinja", "-S", src, "-B", k, f"-DCMAKE_TOOLCHAIN_FILE={src / 'llvm.cmake'}",
                    "-DTRIPLE=aarch64-none-elf", f"-DPYTHON3={B / 'venv/bin/python3'}",
                    *[f"-D{a}={b}" for a, b in opts.items()]], env=env, check=True, stdout=subprocess.DEVNULL)
    gen = ["include/sel4/shared_types_gen.h", "include/sel4/syscall.h", "include/sel4/invocation.h",
           "include/interfaces/sel4_client.h", "arch_include/arm/sel4/arch/invocation.h",
           "sel4_arch_include/aarch64/sel4/sel4_arch/invocation.h", "sel4_arch_include/aarch64/sel4/sel4_arch/types_gen.h"]
    subprocess.run(["ninja", "-C", k, "--quiet", "kernel.elf", *["libsel4/" + g for g in gen]], env=env, check=True)
    return src, k


def no_fp(elf):
    """FP/NEON в коде, где FPU ещё выключен, — это исключение при загрузке."""
    import re
    syms = subprocess.run(["readelf", "-sW", elf], capture_output=True, text=True).stdout
    names = sorted({f[7] for f in map(str.split, syms.splitlines()) if len(f) > 7 and f[3] == "FUNC"})
    cmd = ["gdb", "-nx", "-batch", "-ex", "set architecture aarch64"]
    for n in names: cmd += ["-ex", f"disassemble '{n}'"]
    text = subprocess.run([*cmd, elf], capture_output=True, text=True).stdout
    fn, hits, enables = "", set(), set()
    for line in text.splitlines():
        if m := re.match(r"Dump of assembler code for function (\w+)", line): fn = m[1]
        elif "cpacr_el1" in line: enables.add(fn)      # сама включает FPU
        elif re.search(r">:\t\S+\t.*\b[qvd]\d+\b", line): hits.add(fn)
    # Gunyah эмулирует GICD и не разбирает запись с автоинкрементом: исключение на телефоне, а в QEMU всё работает.
    fn = ""
    for line in text.splitlines():
        if m := re.match(r"Dump of assembler code for function (\w+)", line): fn = m[1]
        elif re.search(r"IRQ|gic|dist", fn) and re.search(r"\t(st|ld)\w*\t.*\[(?!sp).*(\], #|\]!)", line):
            sys.exit(f"writeback access to the interrupt controller in {fn}: {line.strip()}")
    if len(names) < 5: sys.exit(f"no_fp: cannot read functions of {elf}")
    # Форматирование паники Rust: на него ссылаются таблицы, но обработчик загрузчика его не вызывает.
    hits = {h for h in hits if not h.startswith(("_ZN4core3fmt", "_ZN4core3str"))}
    if extra := hits - enables:
        sys.exit(f"FP registers used in {elf}: {sorted(extra)[:8]}")
    print(f"no_fp: {Path(elf).name}: {len(names)} functions, FP only in {sorted(hits)}")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--qemu", action="store_true")
    ap.add_argument("--seconds", type=int, default=15)    # +40 с показа < 65 с сторожа
    ap.add_argument("--crash", action="store_true", help="первая программа падает: проверка экрана ошибки")
    a = ap.parse_args()
    out = B / ("oneplus-12-qemu" if a.qemu else "oneplus-12"); out.mkdir(parents=True, exist_ok=True)
    src, k = kernel(out, a.qemu, a.seconds)
    no_fp(k / "kernel.elf")
    d = (["-DPROBE_QEMU"] if a.qemu else []) + (["-DCRASH"] if a.crash else [])
    inc = [src / "libsel4/include", src / "libsel4/arch_include/arm", src / "libsel4/sel4_arch_include/aarch64",
           src / "libsel4/sel4_plat_include/waffle", src / "libsel4/mode_include/64", k / "libsel4/include",
           k / "libsel4/arch_include/arm", k / "libsel4/sel4_arch_include/aarch64", k / "libsel4/autoconf",
           k / "gen_config", k / "libsel4/gen_config"]
    run = lambda *c: subprocess.run([str(x) for x in c], check=True)
    run(*CC, *d, *[f"-I{i}" for i in inc], f"-Wl,-T,{HERE / 'root.ld'}", HERE / "root.c", "-o", out / "root.elf")
    run("zig", "objcopy", "-O", "binary", out / "root.elf", out / "root.bin")
    (out / "payload.S").write_text('.section .payload,"a"\n' + "".join(
        # Хеш в тексте: кеш zig не видит, что изменился файл из .incbin.
        f'// {hashlib.sha256(Path(p).read_bytes()).hexdigest()}\n.balign 4096\n.globl {n}\n{n}: .incbin "{p}"\n.globl {n}_end\n{n}_end:\n'
        for n, p in (("kernel_elf", k / "kernel.elf"), ("root_bin", out / "root.bin"))))
    run(*CC, *d, *([] if a.qemu else ["-DFAST_CORE=0x700ul"]), "-DSEL4_LOADER", "-DWDT_ENABLE=3", f"-Wl,-T,{HERE / 'probe/link.ld'}", "-Wl,--build-id=none",
        HERE / "probe/head.S", HERE / "probe/probe.c", out / "payload.S", "-o", out / "loader.elf")
    no_fp(out / "loader.elf")
    run("zig", "objcopy", "-O", "binary", out / "loader.elf", out / "Image")
    data = (out / "Image").read_bytes(); size = struct.unpack_from("<Q", data, 16)[0]
    for part in (k / 'kernel.elf', out / 'root.bin'):
        if part.read_bytes() not in data: sys.exit(f'stale {part.name} in Image')
    data += bytes(size - len(data)); (out / "Image").write_bytes(data)
    (out / "boot.img").write_bytes(pack_boot_v4(data))
    print(out / "boot.img", len(data), "root", (out / "root.bin").stat().st_size)


if __name__ == "__main__":
    main()
