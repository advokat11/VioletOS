#!/usr/bin/env python3
"""Разговор с прошивкой WCN7850 с компьютера: каналы MHI 20/21, QRTR, QMI WLFW, затем WMI и поиск сетей. Продолжение violet_pcie.py.
Файлы с самого телефона, в build/oneplus-12/wlan/: amss20.bin и phy_ucode20.elf из /vendor/firmware_mnt/image/kiwi,
bdwlan.b0c и regdb.bin из /odm/etc/wifi/kiwi.

Номера сообщений и полей: Linux v6.12, ath12k: qmi.c, ce.c, hal.c, htc.c, wmi.c (BSD-3-Clause-Clear) и uapi/linux/qrtr.h.
"""
import struct, sys, time
from pathlib import Path
from violet_pcie import BAR, RAM, Board, Mhi, boot

FILES = Path(__file__).resolve().parents[2] / "build/oneplus-12/wlan"
BOARD_FILE = "bdwlan.b0c"                   # чип платы не знает (0xff), имя берёт Android
ME, PORT, CTRL = 1, 0x4001, 0xFFFFFFFE          # наш узел и порт QRTR, служебный порт
DATA, HELLO, NEW_SERVER, RESUME_TX = 1, 2, 4, 7
u8, u16, u32, u64 = (lambda v, f=f: struct.pack("<" + f, v) for f in "BHIQ")


class Link:
    """Каналы IPCR: 20 к чипу, 21 от него. Кольца по 64 элемента, буферы по 8 КиБ."""
    UP, DOWN, TX, RX, N = RAM + 0xC800, RAM + 0xCC00, RAM + 0xA0000, RAM + 0x20000, 64

    def __init__(self, m):
        self.m, self.b = m, m.b; b = self.b
        self.chdb = BAR + b.rd(BAR + 0x18); self.erdb = BAR + b.rd(BAR + 0x20)
        self.db(self.chdb + 8 * 127, 1)                                     # не давать чипу засыпать
        self.seen = {0: 0, 1: 0}; self.len = {0: 32, 1: 256}; self.base = {0: m.EV0, 1: m.EV1}
        self.sent = 0; self.packets = []; self.commands = 0; self.done = {}
        for ch, ring, kind in ((20, self.UP, 1), (21, self.DOWN, 2)):
            b.p.write(ring, bytes(16 * self.N))
            b.p.write(m.CTX + 44 * ch, struct.pack("<3I4Q", 1 | 2 << 8, kind, 1, ring, 16 * self.N, ring, ring))
            self.command(18, ch)
        b.p.write(self.DOWN, b"".join(self.tre(self.RX + 8192 * i, 8192) for i in range(self.N)))
        self.fed = self.N - 1; self.feed()

    @staticmethod
    def tre(a, n): return struct.pack("<QII", a, n, 2 << 16 | 1 << 9)
    def db(self, a, v): self.b.wr(a + 4, 0); self.b.wr(a, v)

    def ring(self, ch, base, count):
        at = base + 16 * (count % self.N)
        self.b.p.write(self.m.CTX + 44 * ch + 36, u64(at)); self.db(self.chdb + 8 * ch, at)

    def feed(self): self.ring(21, self.DOWN, self.fed)

    def command(self, what, ch):
        at = self.m.CMD + 16 * (self.commands % 128); self.commands += 1
        self.b.p.write(at, struct.pack("<QII", 0, 0, ch << 24 | what << 16))
        wp = self.m.CMD + 16 * (self.commands % 128)
        self.b.p.write(self.m.CTX + 0x3000 + 36, u64(wp)); self.db(BAR + 0x70, wp)
        end = time.time() + 5
        while at not in self.done:
            self.poll()
            if time.time() > end: raise SystemExit(f"MHI: нет ответа на команду {what} каналу {ch}; {self.m.state()}")
        if (code := self.done.pop(at)) != 1: raise SystemExit(f"MHI: команда {what} каналу {ch}: код {code}")

    def poll(self):
        for i in (0, 1):
            rp = struct.unpack("<Q", self.b.p.read(self.m.CTX + 0x2000 + 44 * i + 28, 8))[0]
            now = (rp - self.base[i]) // 16
            if not 0 <= now < self.len[i]: raise SystemExit(f"MHI: чужой указатель событий {rp:#x}")
            if now == self.seen[i]: continue
            while self.seen[i] != now:
                ptr, a, d = struct.unpack("<QII", self.b.p.read(self.base[i] + 16 * self.seen[i], 16))
                self.seen[i] = (self.seen[i] + 1) % self.len[i]
                self.event(ptr, a >> 24, a & 0xFFFF, d >> 24, d >> 16 & 0xFF)
            wp = self.base[i] + 16 * ((now - 1) % self.len[i])
            self.b.p.write(self.m.CTX + 0x2000 + 44 * i + 36, u64(wp)); self.db(self.erdb + 8 * i, wp)

    def event(self, ptr, code, size, ch, kind):
        if kind == 0x21: self.done[ptr] = code
        elif kind == 0x22 and ch == 21:
            slot = (ptr - self.DOWN) // 16
            if code != 2 or not 0 <= slot < self.N or size > 8192: raise SystemExit(f"MHI: приём: код {code}, слот {slot}, {size} байт")
            self.packets.append(self.b.p.read(self.RX + 8192 * slot, (size + 3) & ~3)[:size])
            self.fed += 1; self.feed()
        elif kind == 0x22 and code not in (2, 4): raise SystemExit(f"MHI: передача: код {code}")
        elif kind in (0x20, 0x40): print(f"    MHI: {'состояние' if kind == 0x20 else 'среда'} {code}")

    def send(self, data):
        i = self.sent % 16
        if len(data) > 8192: raise SystemExit("пакет больше буфера")
        self.b.p.write(self.TX + 8192 * i, data + bytes(-len(data) % 4))
        self.b.p.write(self.UP + 16 * (self.sent % self.N), self.tre(self.TX + 8192 * i, len(data)))
        self.sent += 1; self.ring(20, self.UP, self.sent)


class Qmi:
    """QRTR с одним собеседником и клиент службы WLFW (0x45)."""
    def __init__(self, link):
        self.l, self.node, self.wlfw = link, None, None
        self.txn, self.replies, self.signals, self.services = 0, {}, [], []
        self.wait(lambda: self.wlfw, 10, "служба WLFW")

    def packet(self, kind, body, src, dst): self.l.send(struct.pack("<8I", 1, kind, ME, src, 0, len(body), *dst) + body + bytes(-len(body) % 4))

    def turn(self):
        self.l.poll()
        while self.l.packets:
            p = self.l.packets.pop(0)
            if p[0] == 1: _, kind, node, port, confirm, n, _, to = struct.unpack_from("<8I", p); body = p[32:32 + n]
            elif p[0] == 3: _, kind, flags, opt, n, node, port, _, to = struct.unpack_from("<4BI4H", p); confirm = flags & 1; body = p[16 + opt:16 + opt + n]
            else: raise SystemExit(f"QRTR: версия {p[0]}: {p[:32].hex()}")
            if kind == HELLO:
                self.node = node; self.packet(HELLO, struct.pack("<5I", HELLO, 0, 0, 0, 0), CTRL, (node, CTRL))
            elif kind == NEW_SERVER:
                _, service, instance, n2, p2 = struct.unpack_from("<5I", body); self.services.append((service, instance, n2, p2))
                if service == 0x45: self.wlfw = (n2, p2)
            elif kind == DATA: self.message(body)
            if confirm: self.packet(RESUME_TX, struct.pack("<5I", RESUME_TX, ME, to, 0, 0), CTRL, (node, CTRL))

    def message(self, d):
        kind, txn, msg, n = struct.unpack_from("<BHHH", d); t, at = {}, 7
        while at + 3 <= 7 + n:
            k, size = struct.unpack_from("<BH", d, at); t[k] = d[at + 3:at + 3 + size]; at += 3 + size
        if kind == 2: self.replies[txn] = t
        elif kind == 4: self.signals.append((msg, t))

    def wait(self, ready, seconds, what):
        end = time.time() + seconds
        while not (got := ready()):
            self.turn()
            if time.time() > end: raise SystemExit(f"не дождались: {what}; {self.l.m.state()}; службы {self.services}; сигналы {[hex(s[0]) for s in self.signals]}")
        return got

    def ask(self, msg, what, *fields, soft=False):
        self.txn += 1; body = b"".join(struct.pack("<BH", k, len(v)) + v for k, v in fields)
        self.packet(DATA, struct.pack("<BHHH", 0, self.txn, msg, len(body)) + body, PORT, self.wlfw)
        t = self.wait(lambda: self.replies.pop(self.txn, None), 10, what)
        result, error = struct.unpack("<HH", t[2])
        if result and not soft: raise SystemExit(f"{what}: отказ, ошибка {error}")
        return None if result else t

    def signal(self, msg, seconds, what):
        def take():
            for i, (k, t) in enumerate(self.signals):
                if k == msg: del self.signals[i]; return (t,)
        return self.wait(take, seconds, what)[0]


def configure(b, q):
    """Память, данные платы, регуляторная база и микрокод PHY: до сигнала «прошивка готова»."""
    phy = q.ask(0x57, "PHY", soft=True) or {}
    print("  PHY:", {hex(k): v.hex() for k, v in phy.items()})
    q.ask(0x20, "подписка", (0x10, u8(1)), (0x15, u32(0x4B4E454C)), (0x16, u8(1)), (0x17, u8(1)), (0x18, u8(1)), (0x1B, u8(1)))
    # предел MLO-узлов обязателен: без него эта прошивка на WMI init просит «N − 2» объектов при N = 0 и падает
    links = bytes((0, 2, 0, 1, 1, 1))
    mlo = ((0x21, u8(1)), (0x22, struct.pack("<H", 0)), (0x23, u8(0)), (0x24, struct.pack("<H", 32)), (0x25, u8(1)), (0x26, links + bytes(2 * len(links))))
    q.ask(0x34, "возможности хоста", *mlo, (0x10, u32(1)), (0x13, u8(2 | 4 | 8)), (0x14, u8(1)), (0x16, u8(1)), (0x17, u8(1)), (0x1A, u8(0)), (0x1C, u8(0)), (0x27, u64(1 << 3 | 1 << 4)))
    d = q.signal(0x35, 10, "запрос памяти")[1]; at, segments, free = 1, [], RAM + 0xA00000
    for _ in range(d[0]):
        size, kind, n = struct.unpack_from("<IIB", d, at); at += 9 + 13 * n
        known = kind in (1, 3, 4, 9); segments.append((free if known else 0, size, kind))
        if known: free += (size + 0xFFFF) & ~0xFFFF
    print("  просит память:", [(hex(a), s, k) for a, s, k in segments])
    if free > RAM + 0x1C00000: raise SystemExit(f"не хватает памяти: {(free - RAM - 0xA00000) >> 10} КиБ")
    b.memory = free
    q.ask(0x36, "память", (1, u8(len(segments)) + b"".join(struct.pack("<QIIB", a, s, k, 0) for a, s, k in segments)))
    q.signal(0x37, 10, "память готова")
    cap = q.ask(0x24, "сведения о чипе"); board = struct.unpack("<I", cap[0x11])[0] if 0x11 in cap else 0xFF
    print(f"  чип {cap.get(0x10, b'').hex()}, плата {board:#x}, soc {cap.get(0x12, b'').hex()}, прошивка {cap.get(0x14, b'').decode('latin1')}")
    for name, kind in (("regdb.bin", 4), (BOARD_FILE, 1)):
        data = (FILES / name).read_bytes(); left = len(data)
        for i, o in enumerate(range(0, len(data), 6144)):
            part = data[o:o + 6144]
            q.ask(0x25, name, (1, u8(1)), (0x10, u32(board)), (0x11, u32(left)), (0x12, u32(i)), (0x13, u16(len(part)) + part), (0x14, u8(o + 6144 >= len(data))), (0x15, u8(kind)))
            left -= len(part)
        print(f"  {name}: {len(data)} байт принято")
    m3 = (FILES / "phy_ucode20.elf").read_bytes()
    b.p.write(b.memory, m3 + bytes(-len(m3) % 4)); q.ask(0x3C, "микрокод PHY", (1, u64(b.memory)), (2, u32(len(m3))))
    b.memory += (len(m3) + 0xFFFF) & ~0xFFFF
    q.signal(0x38, 20, "прошивка готова")
    print("  прошивка готова;", q.l.m.state())


class Rings:
    """Copy Engine: кольца в памяти телефона, регистры чипа через окно BAR0 (0x1b80000)."""
    MEM, POINTERS, DEPTH, SIZE = RAM + 0x1C00000, RAM + 0x1C00000, 32, 2048
    TO, FROM = (0, 3, 4), (1, 2)

    def __init__(self, b):
        self.b = b; self.head = {}; self.tail = {}; self.posted = {}; self.at = {}; self.buf = {}
        b.wr(BAR + 0x3004, 1); self.window(0xA00000); self.umac(); self.window(0x1B80000)
        b.p.write(self.POINTERS, bytes(0x10000)); free = self.MEM + 0x10000
        for i, n in enumerate((0, 3, 4, 1, 2)):
            self.at[n] = self.MEM + 0x1000 * (i + 1); self.buf[n] = free; free += self.SIZE * self.DEPTH
        for n in self.TO:
            self.source(self.regs(n), self.at[n], 4, self.POINTERS + 4 * n, 3 + n, 1); self.head[n] = 0
        for n in self.FROM:
            r = self.regs(n, 1); self.source(r, self.at[n], 2, self.POINTERS + 4 * (16 + n), 3 + n, 0)
            b.set(r + 0xB0, 0xFFFF, self.SIZE)
            self.status(r + 0x58, r + 0x408, self.at[n] + 0x800, self.POINTERS + 4 * (32 + n), 3 + n, 100 + n)
            b.p.write(self.at[n], b"".join(struct.pack("<II", self.buf[n] + self.SIZE * i, 0) for i in range(self.DEPTH)))
            self.tail[n] = 0; self.posted[n] = self.DEPTH - 1

    def window(self, at): self.b.wr(BAR + 0x310C, 0x40000000 | at >> 19); self.b.rd(BAR + 0x310C)

    def umac(self, count=4096):
        """Запас дескрипторов для WBM и сроки REO: без них прошивка падает на WMI init."""
        links, ring = self.MEM + 0x100000, self.MEM + 0x180000; b = self.b; b.p.write(links, bytes(128 * count))
        b.p.write(ring, b"".join(struct.pack("<II", links + 128 * i, 1 << 8 | (((count - i + 0x4000) << 3) & 0xFFFFF) << 12) for i in range(count)))
        r, reo = BAR + 0x80000 + 0x34000 + 0xD3C, BAR + 0x80000 + 0x38000
        self.many((r, ring), (r + 4, 2 * count << 8), (r + 8, 2), (r + 0x30, 256 << 16 | 2), (r + 0x34, 0))
        heads = BAR + 0x80000 + 0x34000 + 0x30B8
        self.many((heads, 0), (heads + 4, 0), (r + 0x10, 1 << 6 | 1 << 1 | 1), (heads, 2 * (count - 1)))
        b.set(reo, 0, 1 << 2 | 1 << 3); b.set(reo + 0xB7C, 0xFF << 17, 0)
        self.many((reo + 0xB08, 100000), (reo + 0xB0C, 100000), (reo + 0xB10, 100000), (reo + 0xB14, 40000), (reo + 0xC, 0x43214321), (reo + 0x10, 0x43214321))

    def regs(self, n, down=0): return BAR + 0x80000 + 0x2000 * n + 0x1000 * down
    def many(self, *pairs):
        for a, v in pairs: self.b.wr(a, v)

    def source(self, r, at, words, pointer, vector, batch):
        self.many((r + 0x48, Mhi.MSI), (r + 0x4C, 1 << 8), (r + 0x50, vector), (r, at), (r + 4, words * self.DEPTH << 8), (r + 8, words),
                  (r + 0x30, batch * words), (r + 0x34, 0), (r + 0x1C, pointer), (r + 0x20, 0), (r + 0x400, 0), (r + 0x404, 0), (r + 0x10, 1 << 6 | 1 << 1))

    def status(self, r, heads, at, pointer, vector, ring):
        self.many((r + 0x48, Mhi.MSI), (r + 0x4C, 1 << 8), (r + 0x50, vector), (r, at), (r + 4, 4 * self.DEPTH << 8), (r + 8, ring << 8 | 4),
                  (r + 0x24, 0x1000 >> 3 << 16 | 4), (r + 0x14, pointer), (r + 0x18, 0), (heads, 0), (heads + 4, 0), (r + 0x10, 1 << 6))

    def start(self):
        for n in self.FROM: self.b.wr(self.regs(n, 1) + 0x400, 2 * self.posted[n])

    def send(self, n, data, tag):
        i = self.head[n]; at = self.buf[n] + self.SIZE * i; end = time.time() + 3
        if len(data) > self.SIZE: raise SystemExit("пакет больше буфера CE")
        while (i + 1) % self.DEPTH == struct.unpack("<I", self.b.p.read(self.POINTERS + 4 * n, 4))[0] // 4:
            if time.time() > end: raise SystemExit(f"CE{n}: чип не забирает пакеты")
        self.b.p.write(at, data + bytes(-len(data) % 4)); self.b.p.write(self.at[n] + 16 * i, struct.pack("<4I", at, len(data) << 16, tag, 0))
        self.head[n] = (i + 1) % self.DEPTH; self.b.wr(self.regs(n) + 0x400, 4 * self.head[n])

    def receive(self):
        """Принятые пакеты: (труба, данные)."""
        got = []
        for n in self.FROM:
            now = struct.unpack("<I", self.b.p.read(self.POINTERS + 4 * (32 + n), 4))[0] // 4
            while self.tail[n] != now:
                i = self.tail[n]; at = self.at[n] + 0x800 + 16 * i
                size = struct.unpack("<I", self.b.p.read(at, 4))[0] >> 16
                if not 0 < size <= self.SIZE: raise SystemExit(f"CE{n}: длина {size}")
                got.append((n, self.b.p.read(self.buf[n] + self.SIZE * i, (size + 3) & ~3)[:size]))
                self.tail[n] = (i + 1) % self.DEPTH; self.posted[n] = (self.posted[n] + 1) % self.DEPTH
                self.b.wr(self.regs(n, 1) + 0x40C, 4 * self.tail[n]); self.b.wr(self.regs(n, 1) + 0x400, 2 * self.posted[n])
        return got


# куда идёт каждая служба HTC: (служба, 1 от чипа / 2 к чипу, номер CE)
SERVICES = [(s, d, 3 if d == 2 else 2) for s in (0x104, 0x102, 0x101, 0x103, 0x100) for d in (2, 1)] + [(1, 2, 0), (1, 1, 2), (0x300, 2, 4), (0x300, 1, 1)]
ENGINES = [(0, 2, 32, 2048, 0), (1, 1, 32, 2048, 0), (2, 1, 32, 2048, 0), (3, 2, 32, 2048, 0), (4, 2, 256, 256, 8), (5, 1, 32, 2048, 0), (6, 3, 32, 16384, 0), (7, 4, 0, 0, 8), (8, 3, 32, 16384, 0)]


class Wmi:
    """HTC и команды WMI поверх Copy Engine."""
    def __init__(self, b, q):
        q.ask(0x2F, "журнал", (0x10, u8(1)))
        q.ask(0x23, "настройка труб", (0x10, b"VioletOS\0"), (0x11, u8(len(ENGINES)) + b"".join(struct.pack("<5I", *e) for e in ENGINES)),
              (0x12, u8(len(SERVICES)) + b"".join(struct.pack("<3I", *s) for s in SERVICES)))
        q.ask(0x22, "рабочий режим", (1, u32(0)), (0x10, u8(0)))
        self.b, self.q, self.c, self.seq, self.pipe = b, q, Rings(b), {}, {0: 0}
        self.control, self.events, self.credits, self.seen = [], [], 0, {}
        self.c.start()
        ready = self.wait(lambda: self.control and self.control.pop(0), 10, "HTC ready")
        a, size = struct.unpack_from("<II", ready)
        if a & 0xFFFF != 1: raise SystemExit(f"HTC: {ready.hex()}")
        self.total, self.unit = a >> 16, size & 0xFFFF
        print(f"  HTC готов: {self.total} кредитов по {self.unit} байт")
        self.answers = []; self.htt = self.connect(0x300, 4, 1 << 3); self.wmi = self.connect(0x100, 3, self.total << 8); self.credits = self.total
        self.frame(0, struct.pack("<3I", 5, 0, 0))

    def connect(self, service, pipe, flags):
        self.frame(0, struct.pack("<II", 2 | service << 16, flags))
        r = self.wait(lambda: self.control and self.control.pop(0), 5, f"служба {service:#x}"); a, d = struct.unpack_from("<II", r)
        if a != 3 | service << 16 or d & 0xFF: raise SystemExit(f"HTC: служба {service:#x}: {r.hex()}")
        self.pipe[d >> 8 & 0xFF] = pipe; return d >> 8 & 0xFF

    def frame(self, end, data, flags=0):
        n = self.seq.get(end, 0); self.seq[end] = n + 1 & 0xFF
        self.c.send(self.pipe[end], struct.pack("<II", end | flags << 8 | len(data) << 16, n << 8) + data, end)

    def turn(self):
        self.q.turn()
        for _, p in self.c.receive():
            info, control = struct.unpack_from("<II", p); end, size, tail = info & 0xFF, info >> 16, control & 0xFF
            body = p[8:8 + size]
            if info >> 8 & 2:
                t = body[len(body) - tail:]; body = body[:len(body) - tail]
                while len(t) >= 4 and t[1]:
                    if t[0] == 1: self.credits += sum(t[4 + i + 1] for i in range(0, t[1], 4) if t[4 + i] == getattr(self, "wmi", None))
                    t = t[4 + t[1]:]
            if not body: continue
            if end == 0: self.control.append(body)
            elif end == getattr(self, "htt", None): self.answers.append(body)
            elif end == getattr(self, "wmi", None):
                e = struct.unpack_from("<I", body)[0] & 0xFFFFFF; self.seen[e] = self.seen.get(e, 0) + 1; self.events.append((e, body[4:]))

    def wait(self, ready, seconds, what):
        end = time.time() + seconds
        while not (got := ready()):
            self.turn()
            if time.time() > end: raise SystemExit(f"не дождались: {what}; {self.q.l.m.state()}; события WMI {[(hex(k), v) for k, v in self.seen.items()]}, кредиты {self.credits}")
        return got

    def event(self, want, seconds, what):
        def take():
            for i, (e, d) in enumerate(self.events):
                if e == want: del self.events[i]; return (d,)
        return self.wait(take, seconds, what)[0]

    def command(self, what, *tlvs):
        data = u32(what) + b"".join(u32(tag << 16 | len(v)) + v for tag, v in tlvs); need = -(-(len(data) + 8) // self.unit)
        self.wait(lambda: self.credits >= need, 5, "кредиты WMI"); self.credits -= need; self.frame(self.wmi, data, 1)


def receiver(w):
    """Буферы приёма: общее кольцо для прошивки, по кольцу на каждое из двух радио и кольцо ошибок (HTT)."""
    b = w.b; count, at, bufs = 512, RAM + 0x1DC0000, RAM + 0x1E00000; pointers = RAM + 0x1C08000
    if b.memory > Rings.MEM: raise SystemExit("память чипа заняла место колец")
    w.frame(w.htt, u32(0)); answer = w.wait(lambda: w.answers and w.answers.pop(0), 5, "версия HTT")
    v = struct.unpack_from("<I", answer)[0]; print(f"  HTT {v >> 16 & 0xFF}.{v >> 8 & 0xFF}")
    b.p.write(at, bytes(0x40000)); b.p.write(at, b"".join(struct.pack("<4I", bufs + 2048 * i, 6 << 8 | (i + 1) << 12, 0, 0) for i in range(count)))
    b.p.write(pointers, struct.pack("<I", 4 * (count - 1)))
    #        номер кольца HTT, вид, радио, адрес, записей, слов в записи
    rings = [(5, 2, 0, at, count, 4), (0, 1, 1, at + 0x10000, 1024, 4), (0, 1, 2, at + 0x18000, 1024, 4), (6, 0, 1, at + 0x20000, 1024, 8)]
    for i, (ring, kind, pdev, base, n, size) in enumerate(rings):
        heads = pointers + 8 * i; buffers = kind != 0
        w.frame(w.htt, words(0xB | pdev << 8 | ring << 16 | kind << 24, base, 0, n * size | size << 16 | (kind == 1) << 25, heads, 0, heads + 4, 0, 0, 0, 0,
                             (500 >> 3) << 16 if buffers else (256 >> 3) << 16 | size, n >> 3 if buffers else 0))
    for pdev in (1, 2):
        w.frame(w.htt, words(0xC | pdev << 8 | 1 << 26, 2048, 0, 0, 1 << 24, 1 << 18 | 1 << 21 | 1 << 24, 1 << 0 | 1 << 2 | 1 << 3,
                             PAYLOAD | HEADER << 16, START << 16, 0, 0, 0, 0, 0, 0, 0, 0))


# разметка приёмного буфера WCN7850: msdu_end, mpdu_start, копия заголовка, данные
START, HEADER, PAYLOAD = 144, 272, 400


def tlvs(d):
    at = 0
    while at + 4 <= len(d):
        h = struct.unpack_from("<I", d, at)[0]; yield h >> 16, d[at + 4:at + 4 + (h & 0xFFFF)]; at += 4 + (h & 0xFFFF)


words = lambda *v: struct.pack(f"<{len(v)}I", *v)


def radio(b, q):
    """Служба WMI до готовности прошивки к работе. Возвращает (wmi, MAC, маска антенн)."""
    w = Wmi(b, q)
    service = dict(tlvs(w.event(1, 10, "WMI service ready")))[0x20]; f = struct.unpack_from(f"<{len(service) // 4}I", service)
    print(f"  WMI: антенн {f[9]}, запросов памяти {f[18]}")
    if f[18]: raise SystemExit("прошивка просит память WMI: ещё не поддержано")
    w.event(0x4009, 10, "WMI service ready ext"); chains = (1 << f[9]) - 1
    config = [4, 16, 3, 3, 2, 32, 16, chains, chains, 100, 100, 100, 40, 1, 4, 3, 3, 8, 0, 0, 0, 1024, 0, 0, 0, 0, 0, 2, 0x400, 10, 1, 8, 2, 0x20, 0x16] + [0] * 8 + [1 << 5]
    config += [0] * 9 + [1, 0, 0, 1] + [0] * 10 + [1 << 9] + [0] * 4
    w.command(1, (0x4A, words(*[0] * 7)), (0x4B, words(*config)), (0x12, b""))
    r = dict(tlvs(w.event(2, 10, "WMI ready")))[0x23]; mac, status = r[24:30], struct.unpack_from("<I", r, 32)[0]
    if status: raise SystemExit(f"WMI init: отказ {status}")
    print("  радио готово; адрес", "свой" if any(mac) else "не задан")
    w.command(0x401E, (0x203, words(0, 1, 0))); receiver(w)
    return w, mac if any(mac) else bytes((2, 0x56, 0x4F, 0x53, 0, 1)), chains


def scan(w, mac, chains, seconds=25):
    """Пассивный поиск: только слушаем маяки, ничего не передаём."""
    n = bin(chains).count("1")
    w.command(0x5001, (0x56, words(0, 2, 0) + mac + bytes(2) + words(2, 0, 0, 0, 0, 0xFF)),
              (0x12, b"".join(u32(0x19B << 16 | 12) + words(band, n, n) for band in (0, 1))))
    channels = [2412 + 5 * i for i in range(13)] + [5180 + 20 * i for i in range(8)] + [5500 + 20 * i for i in range(12)] + [5745 + 20 * i for i in range(5)]
    w.command(0x3003, (0x4F, words(len(channels), 0, 0)),
              (0x12, b"".join(u32(0x50 << 16 | 24) + words(c, c, 0, 1 << 7 | 1 << 11 | (5 if c < 5000 else 4), 20 << 8 | 20 << 16, 0) for c in channels)))
    head = [0xA000, 1, 0, 1, 0x1F | 0x40, 50, 150, 50, 500, 0, 0, 0, 20000, 5, 0x11, 0, len(channels), 1, 0, 0, 0] + [0] * 4 + [0] * 8 + [0, 0, 0, 40, 30, 0]
    w.command(0x3001, (0x4D, words(*head)), (0x10, words(*channels)), (0x13, b""), (0x13, b"\xff" * 6 + bytes(2)), (0x11, b""))
    found, end, beacons = {}, time.time() + seconds, 0
    while time.time() < end:
        w.turn(); events, w.events = w.events, []
        for e, d in events:
            if e == 0x3001:
                kind, reason, freq = struct.unpack_from("<3I", dict(tlvs(d))[0x24])
                if kind != 8 and kind != 4: print(f"  поиск: событие {kind:#x}, причина {reason}")
                if kind & 0x42: end = 0
            elif e == 0x7001:
                t = dict(tlvs(d)); h, frame = t[0x2C], t[0x11]; v = struct.unpack_from("<17I", h); frame = frame[:v[4]]
                if len(frame) < 38 or frame[0] not in (0x80, 0x50): continue
                beacons += 1; at, name, safe = 36, b"", False
                while at + 2 <= len(frame):
                    if frame[at] == 0: name = frame[at + 2:at + 2 + frame[at + 1]]
                    if frame[at] == 48: safe = True
                    at += 2 + frame[at + 1]
                found[frame[16:22]] = (v[16], struct.unpack("<i", u32(v[11]))[0], v[1], name, safe)
    return found, beacons


def ready(b):
    boot(b); b.mhi = Mhi(b); b.mhi.crash_prepare(); q = Qmi(Link(b.mhi))
    print("  службы QRTR:", [tuple(map(hex, s)) for s in q.services])
    configure(b, q); return q


if __name__ == "__main__":
    b = Board()
    try:
        found, beacons = scan(*radio(b, ready(b)))
        print(f"  точек доступа: {len(found)}, маяков: {beacons}")
        for freq, rssi, snr, name, safe in sorted(found.values(), key=lambda x: -x[2]):   # имена чужих сетей не печатаем
            print(f"    {freq} МГц, сигнал {rssi} дБм (SNR {snr}), имя из {len(name)} байт{'' if any(name) else ' (скрыто)'}, {'WPA2/3' if safe else 'без RSN'}")
    finally:
        if hasattr(b, "fault"): print(" ", b.fault())
        if hasattr(b, "mhi") and b.mhi.ee() == "RDDM" and b.mhi.crash(FILES / "crash.bin"): print("  прошивка чипа упала, дамп:", FILES / "crash.bin")
