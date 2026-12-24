#pragma once
// OnePlus 12: the QEMU board's 1 GiB (0x40000000-0x80000000) sits in the phone's free RAM,
// WAFFLE_SHIFT higher (build_violet.py). Pages that are real devices in QEMU (below
// 0x40000000: two UARTs, virtio) are plain RAM here that the loader leaves saying "nothing
// there"; they sit before 0x49000000, so device untypeds are still used in ascending order.
#define WAFFLE_PANEL 0xd5100000u
#define WAFFLE_PANEL_BYTES 0x1200000u
static inline seL4_Word board_pa(seL4_Word pa) {
#ifdef WAFFLE_TOUCH
    if(pa>=0x0f100000 && pa<0x0f400000) return pa; // the phone's own TLMM
#endif
#if defined(WAFFLE_USB) && defined(WAFFLE_TOUCH)
    if(pa==0x00139000 || (pa>=0x0a600000 && pa<0x0a700000)) return pa; // GCC's USB page, the USB controller
#endif
    if(pa>=WAFFLE_PANEL && pa<WAFFLE_PANEL+WAFFLE_PANEL_BYTES) return WAFFLE_PANEL_PA+(pa-WAFFLE_PANEL);
    if(pa<0x40000000)
        pa=0x48000000+(pa&0xfffff)+((pa>>24)==0x0a ? 0x100000 : 0);
    return pa+WAFFLE_SHIFT;
}
