/* Первая программа под seL4 на OnePlus 12: печатает через ядро, затем сама
 * получает кусок экрана по capability и рисует на нём счётчик секунд. */
#include <sel4/sel4.h>
#include "probe/font.h"
#ifdef PROBE_QEMU
#define FB_PAGE 0x50c00000ul
#define FB_PA   0x50000000ul
#else
#define FB_PAGE 0xd5c00000ul
#define FB_PA   0xd5100000ul
#endif
#define FB_VA   0x10000000ul
enum { FB_W = 1440, SCALE = 4 };

__thread seL4_IPCBuffer *__sel4_ipc_buffer;

static void out(const char *s) { while (*s) seL4_DebugPutChar(*s++); }
static void num(seL4_Word v) {
    char b[20]; int n = 0;
    do b[n++] = (char)('0' + v % 10); while (v /= 10);
    while (n) seL4_DebugPutChar(b[--n]);
}
static void stop(const char *why, seL4_Word v) { out(why); num(v); out("\n"); for (;;) seL4_Yield(); }

/* Строка row (от начала буфера), крупный шрифт. Рисует только внутри страницы. */
static void text(unsigned row, const char *s, unsigned fg) {
    for (unsigned cx = 64; *s; s++, cx += 16 * SCALE)
        for (unsigned y = 0; y < 32 * SCALE; y++)
            for (unsigned x = 0; x < 16 * SCALE; x++) {
                unsigned long off = ((unsigned long)(row + y) * FB_W + cx + x) * 4 - (FB_PAGE - FB_PA);
                if (off < 0x200000)
                    *(volatile unsigned *)(FB_VA + off) =
                        font[*s - 32][y / SCALE] >> (15 - x / SCALE) & 1 ? fg : 0xff3a1c6cu;
            }
}
static unsigned long ticks(void) { unsigned long v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }

void root_main(seL4_BootInfo *bi) {
    __sel4_ipc_buffer = bi->ipcBuffer;
    out("VioletOS root task: hello from EL0 on seL4\n");
#ifdef CRASH
    *(volatile int *)0x1234000ul = 1;
#endif
    seL4_Word ram = 0, dev = 0; int hit = -1;
    seL4_Word n = bi->untyped.end - bi->untyped.start;
    for (seL4_Word i = 0; i < n; i++) {
        seL4_UntypedDesc *u = &bi->untypedList[i];
        if (!u->isDevice) { ram += 1ul << u->sizeBits; continue; }
        dev++;
        if (u->paddr <= FB_PAGE && FB_PAGE + 0x200000 <= u->paddr + (1ul << u->sizeBits)) hit = (int)i;
    }
    out("free RAM KiB "); num(ram >> 10); out(", device regions "); num(dev); out("\n");
    if (hit < 0) stop("no capability covers the screen ", n);

    /* Страницы нарезаются с начала региона: нужная — последняя из них. */
    seL4_Word count = ((FB_PAGE - bi->untypedList[hit].paddr) >> 21) + 1, slot = bi->empty.start;
    for (seL4_Word done = 0; done < count;) {
        seL4_Word k = count - done > 200 ? 200 : count - done;
        long e = seL4_Untyped_Retype(bi->untyped.start + (seL4_Word)hit, seL4_ARM_LargePageObject, 0,
                                     seL4_CapInitThreadCNode, 0, 0, slot + done, k);
        if (e) stop("retype error ", (seL4_Word)e);
        done += k;
    }
    long e = seL4_ARM_Page_Map(slot + count - 1, seL4_CapInitThreadVSpace, FB_VA, seL4_ReadWrite, 0);
    if (e) stop("map error ", (seL4_Word)e);
    out("screen mapped by capability\n");

    const unsigned top = (FB_PAGE - FB_PA) / (FB_W * 4) + 46;    /* первая строка страницы + отступ */
    text(top, "seL4 on OnePlus 12", 0xfff4ecd8u);
    unsigned long hz, t0 = ticks();
    __asm__("mrs %0, cntfrq_el0" : "=r"(hz));
    for (unsigned last = ~0u;;) {
        unsigned s = (unsigned)((ticks() - t0) / hz);
        if (s != last) {
            char b[] = "alive 000 s";
            b[6] = (char)('0' + s / 100 % 10); b[7] = (char)('0' + s / 10 % 10); b[8] = (char)('0' + s % 10);
            text(top + 152, b, 0xffa8e6ffu);
            last = s;
        }
        seL4_Yield();
    }
}
__asm__(".section .text.start\n.globl _start\n_start: adrp x1, root_tls\n add x1, x1, :lo12:root_tls\n msr tpidr_el0, x1\n adrp x1, root_stack_top\n add x1, x1, :lo12:root_stack_top\n mov sp, x1\n bl root_main\n b .\n");
/* Одна переменная потока: TP + 16 (заголовок TCB AArch64). */
__attribute__((aligned(16))) char root_tls[64];
__attribute__((aligned(16))) char root_stack[16384];
__asm__(".globl root_stack_top\n.set root_stack_top, root_stack + 16384\n");
