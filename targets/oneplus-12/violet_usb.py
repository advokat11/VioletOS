#!/usr/bin/env python3
"""Связь с VioletOS на OnePlus 12 по USB (usb.rs, usb_service.rs), через usbfs, без библиотек и root.
Нужна сборка build_violet.py --usb.

    violet_usb.py status | report | apps | home | reboot
    violet_usb.py log [-f]                журнал системы (-f: следить)
    violet_usb.py shot ФАЙЛ.png           снимок экрана 720x1600
    violet_usb.py fps [СЕКУНД]            сколько кадров в секунду показывает программа
    violet_usb.py launch ИМЯ              открыть программу
    violet_usb.py push ИМЯ ФАЙЛ           поставить программу (bundle VBDL1 или ELF для /apps)
    violet_usb.py put ПУТЬ ФАЙЛ           записать файл в /data
    violet_usb.py tap X Y | swipe X0 Y0 X1 Y1 [МС] | text СТРОКА

Координаты 720x1600. VIOLET_QEMU_RAM=файл: вместо телефона QEMU (qemu_violet.py --keep).
"""
import ctypes, fcntl, glob, mmap, os, struct, sys, time
from pathlib import Path

VID, PID = "1209", "0001"
PRODUCT = "VioletOS OnePlus 12"
CONTROL = 0xC0185500  # USBDEVFS_CONTROL, 64 бита


def find():
    for d in glob.glob("/sys/bus/usb/devices/*/idVendor"):
        d = os.path.dirname(d)
        read = lambda n: open(f"{d}/{n}").read().strip() if os.path.exists(f"{d}/{n}") else ""
        try:
            if (read("idVendor"), read("idProduct"), read("product")) == (VID, PID, PRODUCT):
                return f"/dev/bus/usb/{int(read('busnum')):03}/{int(read('devnum')):03}"
        except (OSError, ValueError):
            pass
    return None


class Phone:
    def __init__(self, wait=0):
        end = time.time() + wait
        while True:
            path = find()
            if path:
                try:
                    self.fd = os.open(path, os.O_RDWR); return
                except PermissionError:
                    if time.time() > end: raise      # udev ещё не выдал доступ
            if time.time() > end: raise SystemExit("телефон с VioletOS по USB не найден")
            time.sleep(0.05)

    def control(self, kind, request, address=0, data=0, timeout=2000):
        """data: байты для записи или длина чтения."""
        n = data if isinstance(data, int) else len(data)
        buf = ctypes.create_string_buffer(n) if isinstance(data, int) else ctypes.create_string_buffer(bytes(data), n)
        arg = bytearray(struct.pack("BBHHHIxxxxQ", kind, request, address & 0xFFFF, address >> 16, n, timeout, ctypes.addressof(buf)))
        got = fcntl.ioctl(self.fd, CONTROL, arg)  # изменяемый буфер: вернёт длину
        return buf.raw[:got]

    def read(self, address, size):
        return b"".join(self.control(0xC0, 1, address + i, min(4096, size - i)) for i in range(0, size, 4096))

    def write(self, address, data):
        for i in range(0, len(data), 4096):
            self.control(0x40, 2, address + i, data[i:i + 4096])

    def report(self):
        return struct.unpack("<20I", self.control(0xC0, 3, 0, 80))

    def action(self, what):
        self.control(0x40, 4, what)


class Qemu(Phone):
    """Те же запросы через страницу памяти (usb_service.rs, usb_mailbox)."""
    MAILBOX = 0x491E0000        # адрес 0x891e0000 (WAFFLE_SHIFT 1 ГиБ) минус начало RAM 0x40000000

    def __init__(self, path):
        with open(path, "r+b") as f: self.m = mmap.mmap(f.fileno(), 0x3000, offset=self.MAILBOX)

    def ask(self, op, address, size):
        serial = struct.unpack("<I", self.m[:4])[0] + 1 & 0xFFFFFFFF
        self.m[8:20] = struct.pack("<III", op, address, size); self.m[:4] = struct.pack("<I", serial)
        end = time.time() + 5
        while struct.unpack("<I", self.m[4:8])[0] != serial:
            if time.time() > end: raise TimeoutError("служба USB не отвечает")
            time.sleep(0.0005)
        if self.m[20:24] != b"\1\0\0\0": raise OSError("отказ")

    def control(self, kind, request, address=0, data=0, timeout=2000):
        if request == 2: self.m[0x2000:0x2000 + len(data)] = bytes(data)
        self.ask(request, address, data if isinstance(data, int) else len(data))
        return self.m[0x2000:0x2000 + data] if request == 1 else b""


class Window:
    """Окно памяти телефона, с которым работает tools/emulator_push.py."""
    def __init__(self, phone, at): self.p, self.at = phone, at
    def __getitem__(self, s): return self.p.read(self.at + s.start, s.stop - s.start)
    def __setitem__(self, s, data): self.p.write(self.at + s.start, data)
    def flush(self): pass


MAGIC, INSTALL, TOUCH, ACK, HEAD, STATE = 0x4D485356, 0x49100000, 0x49120000, 0x49122000, 0x49124000, 0x49128000
EVENTS, LOG, LONG, COMMANDS, SCREEN = 0x49129000, 0x49130000, 0x49138000, 0x49140000, 0x79450000
W, H = 720, 1600


def words(p, at, n=1):
    v = struct.unpack(f"<{n}I", p.read(at, 4 * n))
    return v[0] if n == 1 else v


def put(p, at, *v): p.write(at, struct.pack(f"<{len(v)}I", *v))


def until(what, seconds, ready):
    end = time.time() + seconds
    while True:
        r = ready()
        if r: return r
        if time.time() > end: raise SystemExit(f"нет ответа: {what}")
        time.sleep(0.01)


def command(p, op, text=b"", flags=0, arg0=0, arg1=0):
    """Команда Open Runtime (runtime/open/shm_ring.rs): код и ответ."""
    if words(p, STATE) != MAGIC: raise SystemExit("VioletOS ещё не запустила программы")
    magic, _, session, _, head = words(p, HEAD, 5)
    if magic != MAGIC or not session:
        session, head = int(time.time()) & 0x7FFFFFFF | 1, 0
        put(p, HEAD + 0x10, 0); put(p, HEAD + 4, 1, session); put(p, HEAD, MAGIC)
    until("сеанс команд", 20, lambda: words(p, STATE + 8) == session)
    events = words(p, STATE + 0x1C)
    serial = head + 1 & 0xFFFFFFFF
    p.write(COMMANDS + head % 128 * 512, struct.pack("<IHHIIQHH", serial, op, flags, arg0, arg1, 0, len(text), 0) + text + bytes(-len(text) % 4))
    put(p, HEAD + 0x10, serial)

    def answer():
        nonlocal events
        while events != words(p, STATE + 0x1C):
            e = p.read(EVENTS + events % 64 * 256, 256); events = events + 1 & 0xFFFFFFFF
            _, kind, fl, req, status, a0, _, _, n, _ = struct.unpack_from("<IHHIiIIQHH", e)
            if kind == 1 and req == serial:
                return status, p.read(LONG, a0) if fl & 1 else e[36:36 + n]
    return until("команда", 20, answer)


def say(r):
    print(r[1].decode(errors="replace"))
    if r[0]: sys.exit(1)


def touch(p, points):
    """[(секунда, x, y, 1 нажал / 2 ведёт / 3 отпустил)]: пока идёт жест, Display слушает только его."""
    session = int(time.time() * 1000) & 0x7FFFFFFF | 1
    put(p, TOUCH + 0x10, 0); put(p, TOUCH + 4, 1, session); put(p, TOUCH, MAGIC)
    try:
        until("экран", 10, lambda: words(p, ACK + 8) == session)
        start = time.time()
        for i, (at, x, y, state) in enumerate(points):
            time.sleep(max(0, start + at - time.time()))
            p.write(TOUCH + 0x1000 + i % 64 * 64, struct.pack("<IHHQHHBBH", i + 1, 1, 0, 0, x, y, 0, state, 0))
            put(p, TOUCH + 0x10, i + 1)
        until("касание", 5, lambda: words(p, ACK + 12) == len(points))
        time.sleep(0.05)
    finally:
        put(p, TOUCH + 8, 0)


def log(p, follow):
    at = None
    while True:
        head = struct.unpack("<Q", p.read(STATE + 0x28, 8))[0]
        if at is None or head - at > 32768 or head < at: at = max(0, head - 32768)
        if head > at:
            ring = p.read(LOG, 32768)
            sys.stdout.write(bytes(ring[i % 32768] for i in range(at, head)).decode(errors="replace")); sys.stdout.flush()
            at = head
        if not follow: return
        time.sleep(0.2)


def fps(p, seconds):
    """Кадры программ в секунду по счётчику Open Runtime и его часам."""
    def sample():
        while True:
            b = p.read(STATE + 0x80, 0x20); again = p.read(STATE + 0x80, 4)
            if b[:4] == again and not b[0] & 1: return struct.unpack_from("<I", b, 0x14)[0], struct.unpack_from("<Q", b, 0x18)[0]
    n0, t0 = sample(); time.sleep(seconds); n1, t1 = sample()
    print(f"{((n1 - n0) & 0xFFFFFFFF) * 1e9 / max(1, t1 - t0):.1f} кадров/с")


def shot(p, path):
    from PIL import Image
    Image.frombytes("RGBA", (W, H), p.read(SCREEN, W * H * 4), "raw", "BGRA").convert("RGB").save(path)


def push(p, name, path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    from emulator_push import push_memory
    ok = push_memory(Window(p, INSTALL), name, Path(path).read_bytes(), first_timeout=30)
    print("готово" if ok else "отказ (см. log)")
    if not ok: sys.exit(1)


def panel():
    """Из пробного загрузчика: частота панели и состояние дисплейного блока, только чтение."""
    p = Phone(60)
    for pin in (86, 85):
        n, low, high, up, cfg = struct.unpack("<5I", p.control(0xC0, 1, 0xFFF00000 | pin, 20, 3000))
        print(f"pin {pin}: {n} импульсов/с, период {low / 19200:.3f}..{high / 19200:.3f} мс, импульс {up / 19.2:.0f} мкс, cfg {cfg:#x}")
    r = lambda a: struct.unpack("<I", p.read(a, 4))[0]
    intf = 0x0AE36000
    for name, off in (("TEAR vsync_sel", 0x280), ("check_en", 0x284), ("config_vsync", 0x288), ("height", 0x28C), ("wrcount", 0x290), ("init", 0x294),
                      ("int_count", 0x298), ("thresh", 0x29C), ("start_pos", 0x2A0), ("rd_ptr_irq", 0x2A4), ("autorefresh", 0x2B4), ("frame_count", 0xAC), ("intf_status", 0x26C)):
        print(f"{name} {r(intf + off):#x}", end="; ")
    a, t = r(intf + 0x298) >> 16, time.time(); time.sleep(1); b, dt = r(intf + 0x298) >> 16, time.time() - t
    print(f"\nint_count: {((b - a) & 0xFFFF) / dt:.1f} в секунду")
    print("DSI0:", " ".join(f"{v:x}" for v in struct.unpack("<24I", p.read(0x0AE94000, 96))))
    print("DSI0 +0x80:", " ".join(f"{v:x}" for v in struct.unpack("<16I", p.read(0x0AE94080, 64))))
    p.action(9)


def trial():
    """Проба из загрузчика (build_violet.py --usb-try)."""
    p = Phone(60)
    print("report", " ".join(f"{v:x}" for v in p.report()))
    t = time.time(); data = p.read(0, 1 << 20); dt = time.time() - t
    ok = all(data[i:i + 4096] == bytes(j * 7 & 255 for j in range(4096)) for i in range(0, len(data), 4096))
    print(f"read 1 MiB: {'OK' if ok else 'WRONG'}, {1 / dt:.1f} MiB/s")
    good = bytes(j * 5 & 255 for j in range(4096))
    for n in (1, 63, 64, 65, 512, 4095, 4096): p.write(0, good[:n])
    try: p.write(0, b"\1"); print("a refused write: ACCEPTED, wrong")
    except OSError: p.write(0, good); print("writes: OK, a refused one stalls and the next works")
    p.action(9); print("asked to restart")


def main():
    args = sys.argv[1:] or ["help"]
    if args[0] == "trial": return trial()
    if args[0] == "panel": return panel()
    ram = os.environ.get("VIOLET_QEMU_RAM")
    known = {"status": 0, "report": 0, "apps": 0, "home": 0, "reboot": 0, "log": 0, "shot": 1, "fps": 0, "launch": 1, "push": 2, "put": 2, "tap": 2, "swipe": 4, "text": 1}
    if args[0] not in known or len(args) - 1 < known[args[0]]: sys.exit(__doc__)
    p = Qemu(ram) if ram else Phone(5)
    what, rest = args[0], args[1:]
    if what == "status": say(command(p, 2))
    elif what == "report": print(" ".join(f"{v:x}" for v in p.report()))
    elif what == "apps": say(command(p, 7))
    elif what == "home": say(command(p, 6))
    elif what == "launch": say(command(p, 5, rest[0].encode()))
    elif what == "text": say(command(p, 3, rest[0].encode()))
    elif what == "log": log(p, "-f" in rest)
    elif what == "fps": fps(p, float(rest[0]) if rest else 3)
    elif what == "shot": shot(p, rest[0])
    elif what == "push": push(p, ("bundle/" if Path(rest[1]).read_bytes()[:5] == b"VBDL1" else "") + rest[0], rest[1])
    elif what == "put": push(p, "data/" + rest[0], rest[1])
    elif what == "tap":
        x, y = map(int, rest[:2]); touch(p, [(0, x, y, 1), (0.08, x, y, 3)])
    elif what == "swipe":
        x0, y0, x1, y1 = map(int, rest[:4]); n = 16; t = (int(rest[4]) if len(rest) > 4 else 250) / 1000
        at = lambda i: (x0 + (x1 - x0) * i // n, y0 + (y1 - y0) * i // n)
        touch(p, [(t * i / n, *at(i), 2 if i else 1) for i in range(n + 1)] + [(t, x1, y1, 3)])
    elif what == "reboot":
        try: p.action(1)
        except OSError: pass
        print("перезагрузка")


if __name__ == "__main__":
    main()
