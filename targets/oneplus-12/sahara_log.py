#!/usr/bin/env python3
"""Читает лог загрузчика VioletOS из RAM, когда телефон в аварийном режиме Qualcomm (05c6:900e).

    python3 targets/oneplus-12/sahara_log.py /dev/bus/usb/BUS/DEV [--reset] 0xd59ca000:0x180000:strip.bin 0xbfe5c0000:0x4000:log.bin

Протокол Sahara, режим memory debug. Только чтение: ничего не пишет и не прошивает.
"""
import argparse, ctypes, errno, fcntl, os, struct, sys, time

HELLO, HELLO_RESP, MEM_DEBUG, MEM_READ, MEM_DEBUG64, MEM_READ64 = 1, 2, 9, 10, 16, 17


class Usb:
    """Bulk-обмен через usbfs: драйвера tty для 900e может не быть."""
    def __init__(self, node):
        self.fd, self.buf = os.open(node, os.O_RDWR), b""
        fcntl.ioctl(self.fd, 0x8004550F, struct.pack("I", 0))          # USBDEVFS_CLAIMINTERFACE

    def bulk(self, ep, mem, n, ms):
        req = struct.pack("IIIxxxxQ", ep, n, ms, ctypes.addressof(mem))  # USBDEVFS_BULK
        return fcntl.ioctl(self.fd, 0xC0185502, bytearray(req), True)    # изменяемый буфер: вернёт число байт

    def write(self, data):
        self.bulk(0x01, ctypes.create_string_buffer(data, len(data)), len(data), 2000)


def read(dev, n, t):
    end = time.time() + t
    while len(dev.buf) < n and time.time() < end:
        mem = ctypes.create_string_buffer(4096)
        try:
            got = dev.bulk(0x81, mem, 4096, max(1, int((end - time.time()) * 1000)))
        except OSError as e:
            if e.errno != errno.ETIMEDOUT:
                raise
            break
        dev.buf += mem.raw[:got]
    out, dev.buf = dev.buf[:n], dev.buf[n:]
    return out


def packet(fd, t):
    head = read(fd, 8, t)
    if len(head) < 8:
        return None, head
    cmd, size = struct.unpack("<II", head)
    if not 8 <= size <= 4096:
        return None, head
    return cmd, read(fd, size - 8, 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("node")
    ap.add_argument("want", nargs="*", help="ADDR:LEN:FILE")
    ap.add_argument("--reset", action="store_true", help="в конце перезагрузить телефон")
    a = ap.parse_args()
    fd = Usb(a.node)
    cmd, body = packet(fd, 5)
    print("first packet:", cmd, body[:40].hex())
    if cmd == HELLO:
        ver, compat, maxlen, mode = struct.unpack_from("<IIII", body)
        print(f"hello: version {ver}, mode {mode}")
        fd.write(struct.pack("<IIIIII", HELLO_RESP, 0x30, ver, compat, 0, mode) + bytes(24))
        cmd, body = packet(fd, 5)
        print("after hello:", cmd, body[:40].hex())
    elif cmd is None:
        # Приветствие шлётся один раз; если его уже прочли, отвечаем на него вслепую (режим 2 = memory debug).
        fd.write(struct.pack("<IIIIII", HELLO_RESP, 0x30, 2, 1, 0, 2) + bytes(24))
        cmd, body = packet(fd, 5)
        print("after blind hello:", cmd, body[:40].hex())
    if cmd not in (MEM_DEBUG, MEM_DEBUG64):
        sys.exit("phone does not offer memory reading")
    wide = cmd == MEM_DEBUG64
    table, size = struct.unpack_from("<QQ" if wide else "<II", body)
    fmt = "<QQQ20s20s" if wide else "<III20s20s"
    raw, ok = fetch(fd, wide, table, size), []
    for _, base, length, desc, name in struct.iter_unpack(fmt, raw[:len(raw) // struct.calcsize(fmt) * struct.calcsize(fmt)]):
        ok.append((base, length))
        print(f"  {base:#x}+{length:#x} {desc.split(bytes(1))[0].decode('latin1')} {name.split(bytes(1))[0].decode('latin1')}")
    for item in a.want:
        addr, length, out = item.split(":")
        addr, length = int(addr, 0), int(length, 0)
        # Запрос вне таблицы обрывает связь и перезагружает телефон.
        if not any(b <= addr and addr + length <= b + n for b, n in ok):
            print(f"{addr:#x}: not offered by the phone, skipped")
            continue
        data = fetch(fd, wide, addr, length)
        with open(out, "wb") as f:
            f.write(data)
        print(f"{out}: {len(data)} bytes")
    if a.reset:
        fd.write(struct.pack("<II", 7, 8))      # SAHARA_RESET
        print("reset sent")


def fetch(fd, wide, addr, length):
    data = b""
    while len(data) < length:
        n = min(0x1000, length - len(data))
        at = addr + len(data)
        fd.write(struct.pack("<IIQQ", MEM_READ64, 0x18, at, n) if wide
                 else struct.pack("<IIII", MEM_READ, 0x10, at, n))
        got = read(fd, n, 4)
        data += got
        if len(got) < n:
            print(f"short read at {at:#x}: {len(got)} bytes: {got[:32].hex()}")
            break
    return data


main()
