#!/usr/bin/env python3
"""Собирает VioletOS (супервизор, службы, приложения) в boot.img для OnePlus 12.

    . build/toolchain/env.sh; python3 targets/oneplus-12/build_violet.py [--qemu] [--seconds N]

Это система цели qemu64 (targets/qemu64/stack.py) на ядре waffle. Память QEMU virt,
1 ГиБ с 0x40000000, лежит в свободной RAM телефона (waffle.h), диска, сети, звука и
касаний нет, кадр Display растягивается на панель (panel.rs). Проверенной загрузки
(verify.c) здесь нет: образ запускается только через fastboot boot.
"""
import argparse, hashlib, importlib.util, os, re, shutil, struct, subprocess, sys, tarfile, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
B = REPO / "build/sel4"
os.environ["VIOLET_ARCH"] = "aarch64"
os.environ["VIOLET_WAFFLE"] = "1"
os.environ["VIOLET_CORES"] = "1"
for d in ("targets/board", "image/packages", "tools", "targets/qemu64", "services/touch", "services/radio"):
    sys.path.insert(0, str(REPO / d))
sys.path.insert(0, str(HERE))
import build_sel4 as base
from build_probe import pack_boot_v4
ROOT_BYTES = 0x300000

HOSTAP_SPEC = (
    "wpa_supplicant-2.11",
    "https://w1.fi/releases/wpa_supplicant-2.11.tar.gz",
    "912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a",
)
LWIP_SPEC = (
    "lwip-STABLE-2_2_1_RELEASE",
    "https://codeload.github.com/lwip-tcpip/lwip/tar.gz/refs/tags/STABLE-2_2_1_RELEASE",
    "ce0b7461c0ad9602c376f0bf07c5eb7253b48c7bf66f011c6bf3e2a96731c539",
)


def fetch_source(spec):
    name, url, sha = spec
    dest = B / name
    if dest.is_dir():
        return dest
    dl = B / "downloads"
    dl.mkdir(parents=True, exist_ok=True)
    archive = dl / f"{name}.tar.gz"
    if not archive.is_file() or hashlib.sha256(archive.read_bytes()).hexdigest() != sha:
        print(f"Downloading {name}...")
        urllib.request.urlretrieve(url, archive)
        got = hashlib.sha256(archive.read_bytes()).hexdigest()
        if got != sha:
            archive.unlink(missing_ok=True)
            sys.exit(f"{name}: SHA-256 mismatch ({got} != {sha})")
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(B)
    if not dest.is_dir():
        sys.exit(f"{name}: extracted directory missing at {dest}")
    return dest


def zig_musl_includes():
    zig = shutil.which("zig")
    if not zig:
        sys.exit("zig is required for musl freestanding C headers")
    inc = Path(zig).resolve().parent / "lib/libc/include"
    arch_inc = inc / "aarch64-linux-musl"
    gen_inc = inc / "generic-musl"
    if not (arch_inc.is_dir() and gen_inc.is_dir()):
        sys.exit(f"zig musl headers not found under {inc}")
    return ["-isystem", str(arch_inc), "-isystem", str(gen_inc)]


def build_radio_net_objects(out, common, run):
    """Build BearSSL, waffle_rng.c, hostap (WPA2-PSK), and lwIP (TCP/UDP/DHCP/DNS) for RADIO."""
    from build_tls import build as build_crypto
    bearssl = B / "bearssl-0.6"
    tls_objs = build_crypto(REPO, out, common)
    hostap_root = fetch_source(HOSTAP_SPEC) / "src"
    lwip_root = fetch_source(LWIP_SPEC) / "src"
    musl = zig_musl_includes()
    net_common = [*common, *musl]

    rng_obj = out / "waffle_rng.o"
    run([
        *common,
        "-I", bearssl / "inc",
        "-I", REPO / "services/radio/freestanding",
        f"-DWAFFLE_BUILD_EPOCH={int(time.time())}u",
        "-c", HERE / "wlan/waffle_rng.c",
        "-o", rng_obj,
    ])

    pure = REPO / "targets/moto-g-pure"
    sup_mod = module("moto_supplicant_build", pure / "build_supplicant.py")
    guard_tag = "-guard" if "-fstack-protector-strong" in common else ""
    sup_dir = out / f"waffle-wpa2{guard_tag}"
    sup_dir.mkdir(exist_ok=True)
    sup_flags = [
        *net_common,
        "-I", hostap_root,
        "-I", hostap_root / "utils",
        "-I", bearssl / "inc",
        "-Dos_snprintf=station_format_disabled",
        "-Dbswap_16=__builtin_bswap16",
        "-Dbswap_32=__builtin_bswap32",
        "-Dbswap_64=__builtin_bswap64",
        "-include", pure / "supplicant_port.h",
        "-DCONFIG_NO_STDOUT_DEBUG",
        "-DCONFIG_NO_RANDOM_POOL",
        "-DCONFIG_CRYPTO_INTERNAL",
        "-DCONFIG_NO_RC4",
        "-DCONFIG_INTERNAL_AES",
        "-DCONFIG_INTERNAL_SHA1",
        "-DCONFIG_INTERNAL_SHA256",
        "-DCONFIG_INTERNAL_MD5",
        "-DCONFIG_NO_WPA_MSG",
        "-DCONFIG_NO_WPA_TRACE",
        "-DCONFIG_SAE",
    ]
    sup_sources = [hostap_root / (n + ".c") for n in sup_mod.FILES] + [
        pure / "crypto.c",
        pure / "supplicant.c",
        pure / "supplicant_os.c",
    ]

    ip_mod = module("moto_ip_build", pure / "build_ip.py")
    ip_port = pure / "ip"
    ip_dir = out / f"waffle-lwip{guard_tag}"
    ip_dir.mkdir(exist_ok=True)
    ip_flags = [
        *net_common,
        "-DMEM_ALIGNMENT=8",
        "-I", ip_port,
        "-I", lwip_root / "include",
        "-I", lwip_root,
    ]
    ip_sources = ip_mod.sources(lwip_root, ip_port, ipv6=False, native_vpn=False)

    def _compile(args):
        flags, src, dest_dir = args
        obj = dest_dir / (src.stem + ".o")
        if not obj.is_file() or obj.stat().st_mtime_ns < src.stat().st_mtime_ns:
            subprocess.run([str(x) for x in [*flags, "-c", src, "-o", obj]], cwd=out, check=True)
        return obj

    jobs = [(sup_flags, s, sup_dir) for s in sup_sources] + [(ip_flags, s, ip_dir) for s in ip_sources]
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        compiled = list(pool.map(_compile, jobs))
    return [rng_obj, *compiled, *tls_objs]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


MOVED = 0x10000000
PANICS = (b"range end index ", b" out of range for slice ", b"range start index ", b"slice index starts at ", b" but ends at ",
          b"attempt to divide by zer", b"index out of bounds: the", b" but the index is ")


def pointers(one, two):
    """Абсолютные указатели в загрузчике. Можно только места (файл, длина, строка, столбец) и тексты
    паники Rust: наш обработчик паники их не читает."""
    if len(one) != len(two): sys.exit("загрузчик: вторая компоновка другой длины")
    bad = []
    for i in range(0, len(one) & ~7, 1 << 16):
        if one[i:i + (1 << 16)] == two[i:i + (1 << 16)]: continue
        for j in range(i, min(i + (1 << 16), len(one) & ~7), 8):
            x, y = struct.unpack_from("<Q", one, j)[0], struct.unpack_from("<Q", two, j)[0]
            if x == y: continue
            size = struct.unpack_from("<Q", one, j + 8)[0]
            if y - x == MOVED and size < 256 and (one[x:x + size].endswith(b".rs") or one[x:x + 24].startswith(PANICS)): continue
            bad.append(f"{j:#x}: {x:#x} -> {y:#x} {one[x:x + 24] if y - x == MOVED else ''}")
    if bad: sys.exit("загрузчик: указатели, которые никто не сдвинет:\n" + "\n".join(bad[:20]))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--qemu", action="store_true")
    ap.add_argument("--seconds", type=int, default=60, help="через сколько секунд сам перезагрузится (0: никогда)")
    ap.add_argument("--touch-seconds", type=int, default=8, help="сколько загрузчик показывает касания до старта")
    ap.add_argument("--touch-timed", action="store_true", help="только опросить сенсор и сообщить итог временем до перезагрузки")
    ap.add_argument("--usb", action="store_true", help="для разработки: компьютер видит по USB журнал и экран, ставит и запускает программы")
    ap.add_argument("--usb-try", action="store_true", help="только проверить USB из загрузчика")
    ap.add_argument("--skip-apps", action="store_true", help="взять готовый initfs.cpio")
    ap.add_argument("--cores", type=int, default=8, help="число ядер seL4 SMP (1..8)")
    ap.add_argument("--wlan-fw", type=Path, default=None, help="каталог с bdwlan.b0c и regdb.bin")
    a = ap.parse_args()
    if not 1 <= a.cores <= 8: sys.exit("--cores must be 1..8")
    os.environ["VIOLET_CORES"] = str(a.cores)
    if a.usb: os.environ["VIOLET_WAFFLE_USB"] = "mailbox" if a.qemu else "phone"
    out = B / ("oneplus-12-violet-qemu" if a.qemu else "oneplus-12-violet"); out.mkdir(parents=True, exist_ok=True)
    shift, panel, kram = (0x40000000, 0x50000000, 0x6a000000) if a.qemu else (0x880000000, 0xd5100000, 0xac000000)
    initfs = B / "oneplus-12-violet-initfs.cpio"
    apps = None
    if not (a.skip_apps and initfs.is_file()):
        apps = subprocess.Popen([sys.executable, REPO / "tools/build_initfs.py", initfs, "--arch", "aarch64"], cwd=REPO)

    # Как qemu64-memory.dts; образ ядра и супервизор остаются в проверенном месте.
    # На телефоне добавляем 128 + 64 МиБ в 0x980000000..0x98c000000:
    # 0x988000000 (64 МиБ) -> OPEN_KERNEL_BITS=26 (16 слотов);
    # 0x980000000 (128 МиБ) -> PROCMGR_BITS=20 (32 МиБ) + KERNEL2..4 (32+16+16) + TABLES (8).
    extra_ram = [] if a.qemu else [(0x980000000, 0x08000000), (0x988000000, 0x04000000)]
    ram = [(kram, 0x01000000)] + [(pa + shift, n) for pa, n in ((0x41300000, 0xd00000), (0x42700000, 0x1500000), (0x70000000, 0x8000000))] + extra_ram
    cells = "\n               ".join(f"0x{pa >> 32:x} 0x{pa & 0xffffffff:08x} 0x0 0x{n:08x}" for pa, n in ram)

    def dts(text):
        text, n = re.subn(r"(memory@\w+ \{\s*device_type = \"memory\";\s*reg = )<[^>]*>", rf"\1<{cells}>", text)
        assert n == 1
        return text
    src, k = base.kernel(out, a.qemu, a.seconds, dts, cores=a.cores)
    base.no_fp(k / "kernel.elf")

    import violet_arch, violet_build_cas as cas, violet_toolchain as tc
    violet_arch.require_components()
    qemu64 = module("qemu64_image_build", REPO / "targets/qemu64/build.py")
    stack = module("qemu64_stack_build", REPO / "targets/qemu64/stack.py")
    packages = module("violet_package_build", REPO / "image/packages/build.py")
    board = qemu64.boards.load("qemu64")
    cc = tc.find_llvm_bin("clang", repo=REPO)
    ld, objcopy, nm = (qemu64._llvm_sibling(cc, n) for n in ("ld.lld", "llvm-objcopy", "llvm-nm"))
    _, incs = qemu64.kernel_tools(k)
    rustc = stack.find_rustc("aarch64-unknown-none")
    common = [cc, *violet_arch.clang_flags(), "-mstrict-align", "-Oz", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
              "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-pic", "-ffunction-sections", "-fdata-sections",
              *cas.c_remap_flags(REPO, out)]
    service = violet_arch.service_c(common)
    pinc, loader = REPO / "platform/sel4/include", REPO / "platform/sel4/loader"
    run = lambda c, **kw: subprocess.run([str(x) for x in c], cwd=out, check=True, **kw)
    wlan_dir = a.wlan_fw or (REPO / "build/oneplus-12/wlan")
    wlan_ok = (not a.qemu) and (wlan_dir / "bdwlan.b0c").is_file() and (wlan_dir / "regdb.bin").is_file()
    radio_objs = []
    if wlan_ok:
        (out / "waffle_wlan_fw.S").write_text(
            '.section .rodata.waffle_wlan_fw,"a"\n.balign 16\n'
            '.globl waffle_bdwlan_start, waffle_bdwlan_end, waffle_regdb_start, waffle_regdb_end\n'
            f'waffle_bdwlan_start: .incbin "{(wlan_dir / "bdwlan.b0c").resolve()}"\nwaffle_bdwlan_end:\n'
            '.balign 16\n'
            f'waffle_regdb_start: .incbin "{(wlan_dir / "regdb.bin").resolve()}"\nwaffle_regdb_end:\n'
        )
        run([*common, "-c", out / "waffle_wlan_fw.S", "-o", out / "waffle_wlan_fw.o"])
        radio_objs.append(out / "waffle_wlan_fw.o")
        radio_objs.extend(build_radio_net_objects(out, service, run))
    if not a.qemu:
        os.environ["VIOLET_WAFFLE_BEAM"] = "1"
    defines = ["-DNDEBUG", f"-DROOT_BYTES={ROOT_BYTES:#x}", f"-DVIOLET_CORES={a.cores}", "-DVIOLET_QEMU", "-DVIOLET_WAFFLE",
               f"-DWAFFLE_SHIFT={shift:#x}ul", f"-DWAFFLE_PANEL_PA={panel:#x}ul", "-I", HERE,
               *([] if a.qemu else ["-DWAFFLE_TOUCH", "-DWAFFLE_POWER", "-DWAFFLE_UFS", "-DWAFFLE_ADSP", "-DWAFFLE_MPSS", "-DWAFFLE_AUDIO", "-DWAFFLE_BEAM"]),
               *(["-DWAFFLE_WLAN", "-DWAFFLE_BT"] if wlan_ok else []),
               *(["-DWAFFLE_USB"] if a.usb else [])]

    from firmware import prepare
    prepare(out, "qemu", None)
    os.environ["VIOLET_FIRMWARE_RS"] = str(out / "firmware.rs")
    os.environ["VIOLET_CATALOG_VOLUME_RS"] = str(REPO / "system/package-manager/catalog_volume.rs")
    cflags = [*common, *incs, *defines, "-I", out, "-I", pinc, "-std=gnu11"]
    scflags = [*service, *incs, *defines, "-I", out, "-I", pinc, "-std=gnu11"]
    shims = []
    for s in (REPO / "services/touch/events.c", REPO / "services/storage/storage_ipc.c", REPO / "platform/sel4/board/watchdog.c",
              REPO / "targets/qemu/fixture.c", loader / "strings.c", *([] if a.qemu else [HERE / "poweroff.c", HERE / "adsp_smc.c"])):
        shims.append(out / f"component-{s.name}.o")
        run([*scflags, "-DVIOLET_COMPONENT", "-c", s, "-o", shims[-1]])
    power_objs = []
    if not a.qemu:
        moto_dir = REPO / "targets/moto-g-play-2024"
        for src_c, obj_name in ((moto_dir / "ssc_wire.c", "waffle_ssc_wire.o"),
                                (HERE / "fastrpc_vfs.c", "waffle_fastrpc_vfs.o")):
            obj_p = out / obj_name
            run([*service, "-mgeneral-regs-only", "-std=gnu11", "-I", moto_dir, "-I", HERE,
                 "-c", src_c, "-o", obj_p])
            power_objs.append(obj_p)
    packages.components(REPO, out, cc, common, incs, rustc, shims, None, None, None, "qemu",
                        touch_backend=None if a.qemu else HERE / "touch.rs",
                        power_backend=None if a.qemu else HERE / "power.rs",
                        power_objects=power_objs,
                        audio_backend=None if a.qemu else HERE / "audio.rs",
                        radio_backend=HERE / "radio.rs" if wlan_ok else None,
                        radio_objects=radio_objs,
                        ufs_probe=None if a.qemu else HERE / "ufs.rs")
    (out / "catalog.S").write_text(
        '.section .rodata.catalog,"a"\n.balign 4\n.global builtin_catalog,builtin_catalog_end\nbuiltin_catalog: .incbin "catalog.bin"\n'
        'builtin_catalog_end:\n.balign 4\n.global recovery_manager\nrecovery_manager: .incbin "packages/package_manager.vpk"\n')
    run([*common, "-c", "catalog.S", "-o", "catalog.o"])
    from sign import config as signing_config, write_keys, summary
    signer = signing_config(REPO, "qemu")
    os.environ["VIOLET_PACKAGE_KEYS_RS"] = str(write_keys(signer, out))
    from build_tls import build as build_crypto
    bearssl = B / "bearssl-0.6"
    crypto = build_crypto(REPO, out, common)[1]
    rust = stack.rust_flags(rustc, board, out)
    run([*common, "-I", bearssl / "inc", "-I", REPO / "services/radio/freestanding", "-c", REPO / "system/package-manager/verify_crypto.c", "-o", "verify-crypto.o"])
    run([*rust, "--crate-type=lib", "--emit=obj", REPO / "system/package-manager/verify.rs", "-o", "package-verify.o"])
    run([*rust, "--crate-type=staticlib", "--cfg", "package_volume", "--cfg", "large_catalog", REPO / "system/package-manager/volume.rs", "-o", "volume.a"])
    run([*common, f"-DROOT_BYTES={ROOT_BYTES:#x}", "-c", loader / "root64.S", "-o", "supervisor-entry.o"])
    for s in (loader / "strings.c", REPO / "system/supervisor/supervisor.c"):
        run([*cflags, "-c", s, "-o", s.stem + ".o"])
    (out / "root.ld").write_text("ENTRY(_start)\nSECTIONS { . = 0x100000; .image : { KEEP(*(.entry)) *(.text*) *(.rodata*) . = ALIGN(4096); "
                                 "writable_start = .; *(.data*) *(.got*) *(.bss*) *(COMMON) image_end = .; } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n")
    run([ld, "--gc-sections", "-z", "max-page-size=4096", "-T", "root.ld", "supervisor-entry.o", "supervisor.o", "strings.o", "volume.a",
         "catalog.o", "package-verify.o", "verify-crypto.o", crypto, "-o", "root.elf"])
    run([objcopy, "-O", "binary", "root.elf", "root.bin"])
    root = (out / "root.bin").read_bytes()
    if len(root) > ROOT_BYTES - 8192: sys.exit("супервизору не хватает места под стек")
    if qemu64.symbols(nm, out / "root.elf")["_start"] != 0x100000: sys.exit("вход супервизора не в начале окна")
    (out / "root.bin").write_bytes(root.ljust(ROOT_BYTES, b"\0"))
    print(summary(signer))
    if apps and apps.wait(): sys.exit("build_initfs.py failed")

    parts = (("kernel_elf", k / "kernel.elf"), ("root_bin", out / "root.bin"), ("initfs", initfs))
    (out / "payload.S").write_text('.section .payload,"a"\n' + "".join(
        f'// {hashlib.sha256(p.read_bytes()).hexdigest()}\n.balign 4096\n.globl {n}\n{n}: .incbin "{p}"\n.globl {n}_end\n{n}_end:\n' for n, p in parts))
    touch = []
    if not a.qemu:
        # Загрузчик работает с выключенным MMU: без FP и невыровненных обращений.
        run([rustc, "--edition=2021", "--target=aarch64-unknown-none", "--crate-type=staticlib", "-Copt-level=2", "-Cpanic=abort",
             "-Ctarget-feature=+strict-align,-neon,-fp-armv8", "--cfg", "touch_loader", *(["--cfg", "usb"] if a.usb_try else []), HERE / "probe/touch_loader.rs", "-o", "touch-loader.a"])
        touch = [f"-DTOUCH_SECONDS={a.touch_seconds}", *(["-DTOUCH_TIMED"] if a.touch_timed else []), *(["-DUSB_TRY"] if a.usb_try else []), "touch-loader.a", "-Wl,--gc-sections"]
    # Загрузчик скомпонован с адреса 0, а работает с другого, и указатели в данных никто не двигает.
    # Вторая компоновка с иным адресом их показывает: такие слова меняются.
    script = (HERE / "probe/link.ld").read_text()
    if script.count(". = 0;") != 1: sys.exit("link.ld: нет начального адреса")
    (out / "moved.ld").write_text(script.replace(". = 0;", f". = {MOVED:#x};"))
    fast_core = [f"-DFAST_CORE={0x1 if a.qemu else 0x700:#x}ul"] if a.cores == 1 else []
    link = [*base.CC, *touch, *(["-DPROBE_QEMU"] if a.qemu else []), "-DSEL4_LOADER", f"-DVIOLET_CORES={a.cores}", *fast_core, "-DVIOLET", f"-DWAFFLE_SHIFT={shift:#x}ul", "-DWDT_ENABLE=3",
            "-Wl,--build-id=none", HERE / "probe/head.S", HERE / "probe/probe.c", "payload.S"]
    run([*link, f"-Wl,-T,{HERE / 'probe/link.ld'}", "-o", "loader.elf"])
    run([*link, f"-Wl,-T,{out / 'moved.ld'}", "-o", "moved.elf"])
    run(["zig", "objcopy", "-O", "binary", "moved.elf", "moved.bin"])
    base.no_fp(out / "loader.elf")
    run(["zig", "objcopy", "-O", "binary", "loader.elf", "Image"])
    pointers((out / "Image").read_bytes(), (out / "moved.bin").read_bytes())
    data = (out / "Image").read_bytes(); size = struct.unpack_from("<Q", data, 16)[0]
    for _, p in parts:
        if p.read_bytes() not in data: sys.exit(f"stale {p.name} in Image")
    data += bytes(size - len(data)); (out / "Image").write_bytes(data)
    if not a.qemu and 0xa8010000 + len(data) > kram: sys.exit("образ доходит до RAM ядра")
    (out / "boot.img").write_bytes(pack_boot_v4(data))
    print(out / "boot.img", len(data), "supervisor", len(root), "initfs", initfs.stat().st_size)


main()
