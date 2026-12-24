#!/usr/bin/env python3
"""Подъём PCIe0 и Wi-Fi WCN7850 на OnePlus 12 с компьютера, через пробный загрузчик (build_violet.py --usb-try).
Все изменения живут до перезагрузки. Команды: survey (только чтение) | up | boot (up и прошивка) | reboot.
Прошивка с самого телефона: build/oneplus-12/wlan/amss20.bin (/vendor/firmware_mnt/image/kiwi).

Порядок и значения: Linux v6.12 (qcom_pcie_init_2_7_0, qmp_pcie, gcc-sm8650, rpmh-rsc) и device tree этого телефона.
"""
import struct, sys, time
from violet_usb import Phone

GCC, TCSR, TLMM, RSC, CMDDB = 0x100000, 0x1FC0000, 0xF100000, 0x17A20000, 0x81C60000
PARF, PHY, DBI, ELBI, ATU, CONF = 0x1C00000, 0x1C06000, 0x60000000, 0x60000F20, 0x60001000, 0x60100000
WLAN_EN, BT_EN, PERST, CLKREQ, WAKE = 16, 17, 94, 95, 96
# напряжения из узла qcom,cnss-kiwi: сеть питания -> мВ
RAILS = {"ldob15": 1800, "ldoc3": 1200, "smpc2": 976, "smpc3": 916, "smpi4": 940, "smpc6": 1864, "smpc1": 1316}
PHY_RAILS = ("ldoi1", "ldoi3")

# qcom,phy-sequence из device tree: регистр PHY, значение. Последние два снимают сброс и запускают PHY.
PHY_SEQUENCE = (
    (0x240, 0x3), (0xc0, 0x1), (0xcc, 0x62), (0xd0, 0x2), (0x60, 0xf8), (0x64, 0x1), (0x0, 0x93), (0x4, 0x1), (0xe0, 0x90), (0xe4, 0x82), (0xf4, 0x7),
    (0x70, 0x2), (0x10, 0x2), (0x74, 0x16), (0x14, 0x16), (0x78, 0x36), (0x18, 0x36), (0x110, 0x8), (0xbc, 0xa), (0x120, 0x42), (0x80, 0x4),
    (0x84, 0xd), (0x20, 0xa), (0x24, 0x1a), (0x88, 0x41), (0x28, 0x34), (0x90, 0xab), (0x94, 0xaa), (0x98, 0x1), (0x30, 0x55), (0x34, 0x55),
    (0x38, 0x1), (0x140, 0x14), (0x164, 0x34), (0x3c, 0x1), (0x1c, 0x4), (0x174, 0x16), (0x1bc, 0xf), (0x170, 0xa0), (0x11a4, 0x38), (0x10dc, 0x11),
    (0x1160, 0xbf), (0x1164, 0xbf), (0x1168, 0xb7), (0x116c, 0xea), (0x115c, 0x3f), (0x1174, 0x5c), (0x1178, 0x9c), (0x117c, 0x1a), (0x1180, 0x89),
    (0x1170, 0xdc), (0x1188, 0x94), (0x118c, 0x5b), (0x1190, 0x1a), (0x1194, 0x89), (0x10cc, 0x0), (0x1008, 0x9), (0x1014, 0x5), (0x104c, 0x8),
    (0x1050, 0x8), (0x10d8, 0xf), (0x1118, 0x1c), (0x10f8, 0x7), (0x11f8, 0x8), (0x1600, 0x0), (0xe84, 0x15), (0xe90, 0x3f), (0xee4, 0x2),
    (0xe40, 0x9), (0xe3c, 0x15), (0x19a4, 0x38), (0x18dc, 0x11), (0x1960, 0xbf), (0x1964, 0xbf), (0x1968, 0xb7), (0x196c, 0xea), (0x195c, 0x3f),
    (0x1974, 0x5c), (0x1978, 0x9c), (0x197c, 0x1a), (0x1980, 0x89), (0x1970, 0xdc), (0x1988, 0x94), (0x198c, 0x5b), (0x1990, 0x1a), (0x1994, 0x89),
    (0x18cc, 0x0), (0x1808, 0x9), (0x1814, 0x5), (0x184c, 0x8), (0x1850, 0x8), (0x18d8, 0xf), (0x1918, 0x1c), (0x18f8, 0x7), (0x19f8, 0x8),
    (0x1684, 0x15), (0x1690, 0x3f), (0x16e4, 0x2), (0x1640, 0x9), (0x163c, 0x15), (0x2dc, 0x5), (0x388, 0x77), (0x398, 0xb), (0x6a4, 0x1e),
    (0x6f4, 0x27), (0x3e0, 0xf), (0x60c, 0x1d), (0x614, 0x7), (0x620, 0xc1), (0x694, 0x0), (0x3d0, 0x8c), (0x368, 0x17), (0x370, 0x2e), (0x200, 0x0),
    (0x244, 0x3),
)


class Board:
    def __init__(self, wait=60):
        self.p = Phone(wait); self.db = None

    def rd(self, a): return struct.unpack("<I", self.p.read(a, 4))[0]
    def wr(self, a, v): self.p.write(a, struct.pack("<I", v & 0xFFFFFFFF))
    def set(self, a, mask, v):
        n = self.rd(a) & ~mask | v
        self.wr(a, n); return self.rd(a)

    def until(self, a, mask, v, seconds, what):
        end = time.time() + seconds
        while (got := self.rd(a)) & mask != v:
            if time.time() > end: raise SystemExit(f"{what}: не дождались, {a:#x} = {got:#x}")
        return got

    def resources(self):
        """Command DB: имя -> (адрес RPMh, данные)."""
        if self.db is None:
            b = self.p.read(CMDDB, 0x8000)
            if b[4:8] != bytes((0xDB, 0x30, 0x03, 0x0C)): raise SystemExit(f"Command DB: чужая подпись {b[:8].hex()}")
            self.db = {}; data = 8 + 8 * 16 + 8
            for i in range(8):
                slave, heads, body, count = struct.unpack_from("<4H", b, 8 + 16 * i)
                for j in range(count if slave else 0):
                    at = data + heads + 24 * j
                    name = b[at:at + 8].split(b"\0")[0].decode("latin1"); addr, n, off = struct.unpack_from("<IHH", b, at + 16)
                    self.db[name] = (addr, b[data + body + off:data + body + off + n])
        return self.db

    def rpmh(self, addr, value=None):
        """Одна команда через TCS 0, как rpmh() в probe/touch.h. value None: чтение."""
        tcs = RSC + 0xD00; v3 = self.rd(RSC) >> 16 & 0xFF == 3
        control, enable, cmd = tcs + (0x24 if v3 else 0x14), tcs + (0x2C if v3 else 0x1C), tcs + (0x34 if v3 else 0x30)
        self.wr(tcs + 8, 1); self.set(tcs, 0, 1)
        c = self.rd(control) & ~(1 << 24); self.wr(control, c); self.wr(control, c & ~(1 << 16))
        self.wr(cmd, 8 | 1 << 8 | (0 if value is None else 1 << 16)); self.wr(cmd + 4, addr); self.wr(cmd + 8, value or 0)
        self.wr(enable, 1); self.wr(control, 1 << 16); self.wr(control, 1 << 16 | 1 << 24)
        end, ok = time.time() + 0.2, True
        while not self.rd(tcs + 4) & 1:
            if time.time() > end: ok = False; break
        got = self.rd(cmd + 16)
        self.wr(control, 1 << 16); self.wr(control, 0); self.wr(enable, 0); self.set(tcs, 1, 0); self.wr(tcs + 8, 1)
        if not ok: raise SystemExit(f"RPMh {addr:#x}: нет ответа")
        return got

    def rail(self, name):
        a = self.resources()[name][0]
        return [self.rpmh(a + 4 * i) for i in range(3)]     # мВ, включена, режим


def survey(b):
    db = b.resources()
    print("Command DB:", len(db), "записей")
    for n in (*RAILS, *PHY_RAILS): print(f"  {n:7} {db[n][0]:#x} мВ/вкл/режим", b.rail(n), "нужно", RAILS.get(n, "-"))
    for n in ("SN4", "SH1", "CN0", "SH0", "MC0", "SN0", "ACV", "SN3"):
        print(f"  {n:4} {db[n][0]:#x} данные {db[n][1].hex()} голос {b.rpmh(db[n][0]):#x}")
    print("  xo.lvl и другие:", {n: hex(v[0]) for n, v in db.items() if n.startswith(("xo", "cx", "mx"))})
    for n in (WLAN_EN, BT_EN, 18, 19, PERST, CLKREQ, WAKE): print(f"  вывод {n}: ctl {b.rd(TLMM + 0x1000 * n):#x} io {b.rd(TLMM + 0x1000 * n + 4):#x}")
    for name, off in (("PCIE_0_BCR", 0x6B000), ("GDSC", 0x6B004), ("PHY GDSC", 0x6C000), ("PHY_BCR", 0x6C01C), ("NOCSR", 0x6C020), ("PHY_NOCSR", 0x6C028),
                      ("LINK_DOWN", 0x6C014), ("голоса GDSC", 0x5214C), ("голоса 0", 0x52000), ("голоса 8", 0x52008), ("slv_q2a", 0x6B01C), ("slv_axi", 0x6B020),
                      ("mstr_axi", 0x6B02C), ("cfg_ahb", 0x6B038), ("aux", 0x6B03C), ("pipe", 0x6B048), ("rchng", 0x6B054), ("rchng cmd", 0x6B058),
                      ("rchng cfg", 0x6B05C), ("pipe src", 0x6B070), ("aux cmd", 0x6B074), ("aux cfg", 0x6B078), ("cnoc_sf", 0x10058), ("aggre", 0x10064), ("qtb", 0x10074)):
        print(f"  {name}: {b.rd(GCC + off):#x}", end=";")
    print(f"\n  опорный такт PCIe0: {b.rd(TCSR + 0x31100):#x}")


def pin(b, n, ctl, high=0):
    b.wr(TLMM + 0x1000 * n + 4, high << 1); b.wr(TLMM + 0x1000 * n, ctl); b.rd(TLMM + 0x1000 * n)


OUT, UP, MA16 = 1 << 9, 3, 7 << 6


def chip_on(b):
    """Питание WCN7850. PERST прижат с самого начала."""
    db = b.resources()
    pin(b, PERST, OUT); pin(b, WLAN_EN, OUT); pin(b, BT_EN, OUT); time.sleep(0.05)
    pin(b, CLKREQ, 1 << 2 | UP); pin(b, WAKE, UP)
    for n, mv in RAILS.items():
        a = db[n][0]
        b.rpmh(a, mv); b.rpmh(a + 8, 7); b.rpmh(a + 4, 1)
        print(f"  {n}:", [v & 0x7FFFFFFF for v in b.rail(n)], end="")
    b.rpmh(db["clka1"][0] + 4, 1)                       # RF_CLK1: опорный такт чипа
    print(); time.sleep(0.05)
    pin(b, WLAN_EN, OUT | UP | MA16, 1); time.sleep(0.1)
    print(f"  WLAN_EN {b.rd(TLMM + 0x1000 * WLAN_EN + 4):#x}, SW_CTRL {b.rd(TLMM + 0x1000 * 18 + 4):#x} {b.rd(TLMM + 0x1000 * 19 + 4):#x}, CLKREQ {b.rd(TLMM + 0x1000 * CLKREQ + 4):#x}")


def host_on(b):
    """Домены питания, такты, PHY и контроллер."""
    b.rpmh(b.resources()["SN4"][0], 1 << 30 | 1 << 29 | 0x200 << 14 | 0x200)    # шина PCIe -> память
    b.set(GCC + 0x5214C, 1 | 8, 0)
    b.until(GCC + 0x6B008, 1 << 16, 1 << 16, 0.5, "домен PCIe0"); b.until(GCC + 0x6C004, 1 << 16, 1 << 16, 0.5, "домен PHY")
    print("  домены питания включены")
    b.set(TCSR + 0x31100, 0, 1)
    for bcr in (0x6B000, 0x6C01C): b.set(GCC + bcr, 0, 1)
    time.sleep(0.002)
    for bcr in (0x6C01C, 0x6B000): b.set(GCC + bcr, 1, 0)
    time.sleep(0.002)
    b.wr(GCC + 0x6B05C, 6 << 8 | 5)                     # 100 МГц: GPLL0 even / 3
    b.set(GCC + 0x6B058, 0, 1); b.until(GCC + 0x6B058, 1, 0, 0.2, "такт rchng")
    b.set(GCC + 0x52000, 0, 1 << 12 | 1 << 19 | 1 << 22); b.set(GCC + 0x52008, 0, 0x7F)
    for off, n in ((0x6B038, "cfg_ahb"), (0x6B020, "slv_axi"), (0x6B01C, "slv_q2a"), (0x6B03C, "aux"), (0x6B054, "rchng")):
        if not b.rd(GCC + off) & 2: b.until(GCC + off, 1 << 31, 0, 0.2, "такт " + n)
    print("  такты идут; PARF", hex(b.rd(PARF)), "тип", hex(b.rd(PARF + 0x1000)))
    b.wr(PARF + 0x1000, 4)                              # корневой порт
    b.set(PARF + 0x40, 1, 0)
    b.wr(PARF + 0x350, DBI); b.wr(PARF + 0x354, 0); b.wr(PARF + 0x634, ATU); b.wr(PARF + 0x638, 0)
    b.wr(PARF + 0x358, 0); b.wr(PARF + 0x35C, 0x80000000)
    b.set(PARF, 1 << 29, 0); b.set(PARF + 0x174, 0, 1 << 4); b.set(PARF + 0x20, 1 << 5, 0); b.set(PARF + 0x1A8, 0, 1 << 31)
    for a, v in PHY_SEQUENCE: b.wr(PHY + a, v)
    b.wr(GCC + 0x6B070, 0)                              # такт pipe от PHY
    b.until(PHY + 0x214, 1 << 6, 0, 0.5, "PHY")
    print("  PHY готов", hex(b.rd(PHY + 0x214)))


def link(b):
    print("  корневой порт", hex(b.rd(DBI)))
    pin(b, PERST, OUT, 1); time.sleep(0.02)
    b.set(PARF + 0x1B0, 0, 1 << 8)
    end = time.time() + 1
    while not (s := b.rd(DBI + 0x80)) >> 29 & 1:
        if time.time() > end: raise SystemExit(f"линия не поднялась: LTSSM {b.rd(PARF + 0x1B0):#x}, статус {s:#x}, CLKREQ {b.rd(TLMM + 0x1000 * CLKREQ + 4):#x}")
    print(f"  линия есть: поколение {s >> 16 & 15}, полос {s >> 20 & 63}")
    b.wr(DBI + 0x18, 0x00010100)                        # шины 0, 1, 1
    atu = lambda i, kind, base, size, to: [b.wr(ATU + 0x200 * i + o, v) for o, v in
        ((8, base), (12, 0), (16, base + size - 1), (20, to), (24, 0), (0, kind), (4, 1 << 31))]
    atu(0, 4, CONF, 0x100000, 1 << 24)                  # конфигурация 01:00.0
    atu(1, 0, 0x60300000, 0x3D00000, 0x60300000)        # память
    time.sleep(0.1)
    ids = b.rd(CONF)
    print(f"  устройство 01:00.0: {ids & 0xFFFF:04x}:{ids >> 16:04x}, класс {b.rd(CONF + 8):#x}")
    return ids


BAR, RAM = 0x60400000, 0xAC000000       # RAM: 32 МиБ в блоке загрузчика, до seL4 свободны
EE = ("PBL", "SBL", "AMSS", "RDDM", "WFW", "PTHRU", "EDL")


def smmu(b):
    """Контекст SMMU для PCIe0 (потоки 0x1400 и 0x1401): один к одному и только 32 МиБ с адреса RAM.
    Без него первое же обращение чипа к памяти вешает телефон."""
    S, SMR, CB = 0x15000000, 100, 40
    b.p.write(0xFFF00100, struct.pack("<II", RAM, 0x2000000))
    b.p.write(RAM, bytes(0x100000))
    l1, l2 = RAM + 0xD000, RAM + 0xE000
    b.p.write(l1 + 8 * (RAM >> 30), struct.pack("<Q", l2 | 3))
    block = lambda a: a | 1 << 10 | 3 << 8 | 1 << 6 | 1             # AF, SH, чтение и запись, блок 2 МиБ
    b.p.write(l2 + 8 * (RAM >> 21 & 511), b"".join(struct.pack("<Q", block(RAM + (i << 21))) for i in range(16)))
    if b.rd(S + 0x800 + 4 * SMR) not in (0, 0x80011400): raise SystemExit("SMMU: контекст занят")
    cb = S + 0x80000 + 0x1000 * CB
    b.wr(cb, 0); b.wr(S + 0x1800 + 4 * CB, 1); b.wr(S + 0x1000 + 4 * CB, 0x1F000)
    for o, v in ((0x10, 7 << 15 | 2), (0x30, 1 << 23 | 3 << 12 | 32), (0x20, l1), (0x24, 0), (0x28, 0), (0x2C, 0), (0x38, 0x44), (0x3C, 0), (0x58, 0xFFFFFFFF)): b.wr(cb + o, v)
    b.wr(cb + 0x618, 0); b.wr(cb + 0x7F0, 0)
    b.wr(cb, 1 << 12 | 1 << 8 | 1 << 5 | 1 << 2 | 1 << 1 | 1)
    b.wr(S + 0xC00 + 4 * SMR, CB); b.wr(S + 0x800 + 4 * SMR, 1 << 31 | 1 << 16 | 0x1400)
    print(f"  SMMU: SMR {b.rd(S + 0x800 + 4 * SMR):#x}, S2CR {b.rd(S + 0xC00 + 4 * SMR):#x}, CBAR {b.rd(S + 0x1000 + 4 * CB):#x}, SCTLR {b.rd(cb):#x}, TCR {b.rd(cb + 0x30):#x}")
    b.fault = lambda: f"SMMU FSR {b.rd(cb + 0x58):#x} FAR {b.rd(cb + 0x64):x}{b.rd(cb + 0x60):08x} FSYNR0 {b.rd(cb + 0x68):#x} общий {b.rd(S + 0x48):#x} поток {b.rd(S + 0x54):#x}"


class Mhi:
    """MHI до режима AMSS (Linux: drivers/bus/mhi/host). Без прерываний: MSI пишутся в обычную память."""
    CTX, EV0, EV1, CMD, MSI, VEC, FW = (RAM + o for o in (0, 0x4000, 0x8000, 0xC000, 0xF000, 0x10000, 0x100000))

    def __init__(self, b):
        self.b = b; self.bhi, self.bhie = BAR + b.rd(BAR + 0x28), BAR + b.rd(BAR + 0x2C)

    def ee(self):
        v = self.b.rd(self.bhi + 0x28)
        return EE[v] if v < len(EE) else hex(v)

    def state(self): return f"EE {self.ee()}, MHISTATUS {self.b.rd(BAR + 0x48):#x}"

    def wait_ee(self, want, seconds):
        end = time.time() + seconds
        while (e := self.ee()) not in want:
            if time.time() > end: raise SystemExit(f"не дождались {want}: {self.state()}")
        return e

    def load(self, fw):
        b = self.b
        t = time.time(); b.p.write(self.FW, fw + bytes(-len(fw) % 4))
        print(f"  прошивка {len(fw)} байт в памяти телефона за {time.time() - t:.1f} с")
        b.wr(CONF + 0x54, self.MSI); b.wr(CONF + 0x58, 0); b.wr(CONF + 0x5C, 0)     # MSI, 64 бита
        b.set(CONF + 0x50, 7 << 20, 1 << 16 | 4 << 20)
        # 1. SBL: первые 512 КиБ, через BHI
        b.wr(self.bhi + 0x20, 0); b.wr(self.bhi + 0x2C, 0)
        for o, v in ((0xC, 0), (8, self.FW), (0x10, 0x80000), (0x18, 0x1234567)): b.wr(self.bhi + o, v)
        end = time.time() + 3
        while not (s := b.rd(self.bhi + 0x2C)) >> 30:
            if time.time() > end: break
        if s >> 30 != 2: raise SystemExit(f"SBL не загрузился: статус {s:#x}, ошибки {[hex(b.rd(self.bhi + o)) for o in (0x30, 0x34, 0x38, 0x3C)]}, {self.state()}")
        print("  SBL принят;", self.state())
        # 2. READY, контексты и кольца событий, M0
        b.until(BAR + 0x38, 2, 0, 5, "сброс MHI"); b.until(BAR + 0x48, 1, 1, 5, "MHI READY")
        ring = lambda base, n: struct.pack("<4Q", base, 16 * n, base, base + 16 * (n - 1))
        event = lambda vec, base, n: struct.pack("<3I", 0, 1, vec) + ring(base, n)
        b.p.write(self.CTX + 0x2000, event(1, self.EV0, 32) + event(2, self.EV1, 256))
        b.p.write(self.CTX + 0x3000, struct.pack("<3I4Q", 0, 0, 0, self.CMD, 16 * 128, self.CMD, self.CMD))
        for o, v in ((0x58, self.CTX), (0x60, self.CTX + 0x2000), (0x68, self.CTX + 0x3000), (0x80, 0), (0x98, 0)):
            b.wr(BAR + o + 4, 0); b.wr(BAR + o, v)
        for o in (0x88, 0xA0): b.wr(BAR + o + 4, 0); b.wr(BAR + o, 0xFFFFFFFF)
        b.set(BAR + 0x10, 0xFFFF << 16, 2 << 16)
        db = BAR + b.rd(BAR + 0x20)
        for i, (base, n) in enumerate(((self.EV0, 32), (self.EV1, 256))): b.wr(db + 8 * i + 4, 0); b.wr(db + 8 * i, base + 16 * (n - 1))
        b.set(BAR + 0x38, 0xFF00, 2 << 8)
        b.until(BAR + 0x48, 0xFF00, 2 << 8, 5, "MHI M0")
        print("  MHI в M0;", self.state()); self.wait_ee(("SBL", "AMSS"), 5)
        # 3. вся прошивка кусками по 512 КиБ, через BHIE
        parts = [(self.FW + o, min(0x80000, len(fw) - o)) for o in range(0, len(fw), 0x80000)]
        b.p.write(self.VEC, b"".join(struct.pack("<QQ", *x) for x in parts))
        for o, v in ((0x30, 0), (0x2C, self.VEC), (0x34, 16 * len(parts)), (0x3C, 0x2345678)): b.wr(self.bhie + o, v)
        end = time.time() + 5
        while not (s := b.rd(self.bhie + 0x44)) >> 30:
            if time.time() > end: break
        if s >> 30 != 2: raise SystemExit(f"прошивка не принята: {s:#x}, {self.state()}")
        print("  прошивка принята;", self.state())
        print("  среда:", self.wait_ee(("AMSS", "WFW"), 10), self.state())
        self.events()

    def crash_prepare(self, size=0x780000):
        """Память, куда упавшая прошивка сложит свой дамп (RDDM): место уже ненужного образа."""
        parts = [(self.FW + o, min(0x80000, size - o)) for o in range(0, size, 0x80000)]
        self.b.p.write(self.VEC, b"".join(struct.pack("<QQ", *x) for x in parts))
        for o, v in ((0x64, 0), (0x60, self.VEC), (0x68, 16 * len(parts)), (0x70, 0x3456789)): self.b.wr(self.bhie + o, v)
        self.dump = size

    def crash(self, path):
        """Дамп упавшей прошивки в файл; True, если чип его отдал."""
        end = time.time() + 5
        while not (s := self.b.rd(self.bhie + 0x78)) >> 30:
            if time.time() > end: break
        if s >> 30 != 2: print(f"  дампа нет: {s:#x}"); return False
        path.write_bytes(self.b.p.read(self.FW, self.dump)); return True

    def events(self):
        for base in (self.EV0, self.EV1):
            e = [x for x in struct.iter_unpack("<QII", self.b.p.read(base, 512)) if any(x)]
            print("  события:", [tuple(map(hex, x)) for x in e])


def boot(b):
    from pathlib import Path
    fw = (Path(__file__).resolve().parents[2] / "build/oneplus-12/wlan/amss20.bin").read_bytes()
    up(b)
    smmu(b)
    b.wr(CONF + 0x10, BAR); b.wr(CONF + 0x14, 0)
    b.wr(DBI + 0x20, 0x60506040); b.set(DBI + 4, 0, 6); b.set(CONF + 4, 0, 6)
    m = Mhi(b)
    if m.ee() != "PBL": raise SystemExit("ожидался PBL: " + m.state())
    try: m.load(fw)
    finally: print(" ", b.fault())


def up(b):
    chip_on(b); host_on(b)
    if link(b) != 0x110717CB: raise SystemExit("это не WCN7850")
    print("WCN7850 виден на PCIe")


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "help"
    if what not in ("survey", "up", "boot", "reboot"): sys.exit(__doc__)
    b = Board()
    if what == "reboot": b.p.action(9)
    else: globals()[what](b)
