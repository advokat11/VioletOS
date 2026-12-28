/* Первый запуск своего кода на OnePlus 12 (SM8650, "waffle").
 *
 * Ничего не пишет на накопитель. Лог кладёт в консольную зону ramoops, которую
 * Android после тёплой перезагрузки показывает в /sys/fs/pstore, и печатает его
 * на экране в буфере загрузочной картинки: на PJD110 RAM между запусками не
 * сохранилась. Через HOLD_S секунд сам перезагружает телефон.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#ifdef PROBE_QEMU
#define LOG_PA      0x7f000000ul
#define SMCCC       "hvc #0"
#define HOLD_S      20
#define FB_PA       0x50000000ul
#else
/* /sys/module/ramoops/parameters: mem_address, console_size (ftrace и dmesg = 0). */
#define LOG_PA      0xbfe5c0000ul
#define SMCCC       ".inst 0xd4000003"  /* smc #0: ассемблер zig требует для него el3 */
#define HOLD_S      60
#define FB_PA       SPLASH_PA
#endif
#define LOG_SIZE    0x40000u
#define PRZ_SIG     0x43474244u

/* Живой device tree: splash_region. */
#define SPLASH_PA   0xd5100000ul

#include "font.h"

/* simplefb из mainline-порта этой модели: 1440x3168 ARGB8888. */
enum { FB_W = 1440, FB_H = 3168, GW = 16, GH = 32, MARGIN = 160 };
#define BG 0xff2a1250u
#define FG 0xfff4ecd8u
static u32 cx, cy = MARGIN;

static void fb_clear(void) {
    /* ABL рисовал через кеш: его грязные строки не должны лечь поверх нашей картинки. */
    u64 ctr; __asm__("mrs %0, ctr_el0" : "=r"(ctr));
    for (u64 a = FB_PA; a < FB_PA + (u64)FB_W * FB_H * 4; a += 4ul << (ctr >> 16 & 15))
        __asm__ volatile("dc civac, %0" :: "r"(a));
    __asm__ volatile("dsb sy" ::: "memory");
    volatile u64 *p = (volatile u64 *)FB_PA;
    for (u64 i = 0; i < (u64)FB_W * FB_H / 2; i++) p[i] = (u64)BG << 32 | BG;
    __asm__ volatile("dsb sy" ::: "memory");
}
static void fb_putc(char c) {
    if (c == '\n' || cx + GW > FB_W - 32) {
        cx = 0; cy += GH;
        if (cy + GH > FB_H - MARGIN) cy = MARGIN;
        for (u32 y = 0; y < GH; y++)
            for (u32 x = 0; x < FB_W; x++) ((volatile u32 *)FB_PA)[(u64)(cy + y) * FB_W + x] = BG;
        if (c == '\n') return;
    }
    if (c < 32 || c > 126) c = '?';
    for (u32 y = 0; y < GH; y++) {
        u32 bits = font[c - 32][y];
        volatile u32 *row = (volatile u32 *)FB_PA + (u64)(cy + y) * FB_W + 32 + cx;
        for (u32 x = 0; x < GW; x++) if (bits >> (15 - x) & 1) row[x] = FG;
    }
    cx += GW;
}

struct prz { volatile u32 sig, start, size; volatile u8 data[]; };
static u32 len;

static void sync(void) {
    struct prz *z = (struct prz *)LOG_PA;
    z->start = len;
    z->size = len;
    z->sig = PRZ_SIG;
    __asm__ volatile("dsb sy" ::: "memory");
}
static void putch(char c) {
    if (len < LOG_SIZE - 16) ((struct prz *)LOG_PA)->data[len++] = (u8)c;
    fb_putc(c);
#ifdef PROBE_QEMU
    *(volatile u32 *)0x09000000ul = (u8)c;
#endif
}
static void puts_(const char *s) { while (*s) putch(*s++); sync(); }
static void hex(u64 v) {
    int seen = 0;
    putch('0'); putch('x');
    for (int sh = 60; sh >= 0; sh -= 4) {
        u32 d = (v >> sh) & 15;
        if (d || seen || !sh) { putch((char)(d < 10 ? '0' + d : 'a' + d - 10)); seen = 1; }
    }
}
static void kv(const char *k, u64 v) { puts_(k); hex(v); puts_("\n"); }

static u64 smc(u64 fn, u64 a, u64 b) {
    register u64 x0 __asm__("x0") = fn;
    register u64 x1 __asm__("x1") = a;
    register u64 x2 __asm__("x2") = b;
    register u64 x3 __asm__("x3") = 0;
    __asm__ volatile(SMCCC : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) ::
        "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "memory");
    return x0;
}
#ifdef SEL4_LOADER
volatile u64 m3_guard, m3_fault;
u32 m3_safe_rd32(u64 pa);
static void smc4(u64 fn, u64 a, u64 b, u64 *r0, u64 *r1) {
    register u64 x0 __asm__("x0") = fn;
    register u64 x1 __asm__("x1") = a;
    register u64 x2 __asm__("x2") = b;
    register u64 x3 __asm__("x3") = 0;
    __asm__ volatile(SMCCC : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) ::
        "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "memory");
    *r0 = x0; *r1 = x1;
}
#endif
#if defined(SEL4_LOADER) && (defined(FAST_CORE) || (defined(VIOLET_CORES) && VIOLET_CORES > 1))
/* seL4 работает на одном ядре (FAST_CORE) или на всех VIOLET_CORES ядрах (SMP).
 * MMU и D-кеш здесь выключены, поэтому аргументы сразу видны другим ядрам в памяти. */
void second_core(void);
void smp_secondary(void);
static u64 cpu_on(u64 mpidr, u64 entry, u64 context) {
    register u64 x0 __asm__("x0") = 0xc4000003;      /* PSCI CPU_ON */
    register u64 x1 __asm__("x1") = mpidr;
    register u64 x2 __asm__("x2") = entry;
    register u64 x3 __asm__("x3") = context;
    __asm__ volatile("dsb sy\n" SMCCC : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) ::
        "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "memory");
    return x0;
}
#endif
static u64 now(void) { u64 v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }
static u64 freq(void) { u64 v; __asm__("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
static void wait_ms(u64 ms) { u64 end = now() + freq() / 1000 * ms; while (now() < end) ; }

static void reset(void) {
    puts_("violet-probe: reset\n");
    smc(0xc4000012, 0, 0);          /* PSCI SYSTEM_RESET2, тёплая: сохраняет RAM */
    puts_("violet-probe: warm reset refused\n");
    smc(0x84000009, 0, 0);          /* PSCI SYSTEM_RESET */
}


static u32 be32(const u8 *p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static int same(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *a, const char *b) {
    while (*b) if (*a++ != *b++) return 0;
    return 1;
}

#ifdef VIOLET
/* 1: окно 1 ГиБ (0x8c0000000) и пул 2 ГиБ+ (0x900000000..0x988000000) целиком в RAM и без резервов. */
static int window_ok;
static void check_window(int reserved, u64 a, u64 n) {
    static int hit;
    u64 lo = 0x40000000ul + WAFFLE_SHIFT;
#ifdef PROBE_QEMU
    u64 hi = lo + 0x40000000ul;
#else
    u64 hi = 0x98c000000ul;
#endif
    if (reserved && a < hi && a + n > lo) hit = 1;
    if (!reserved && a <= lo && a + n >= hi) window_ok = 1;
    if (hit) window_ok = 0;
}
#endif
/* Печатает память, резервы и initrd: по ним раскладывается образ seL4. */
static void dump_fdt(u64 pa) {
    const u8 *f = (const u8 *)pa;
    if ((pa & 7) || !pa || be32(f) != 0xd00dfeed) { puts_("fdt: no magic\n"); return; }
    kv("fdt size=", be32(f + 4));
    const u8 *p = f + be32(f + 8), *end = p + be32(f + 36);
    const char *str = (const char *)f + be32(f + 12);
    int depth = 0, in_memory = 0, in_reserved = 0, in_chosen = 0;
    const char *node = "";
    while (p < end) {
        u32 t = be32(p); p += 4;
        if (t == 1) {
            node = (const char *)p;
            u32 n = 0; while (p[n]) n++;
            p += (n + 4) & ~3u;
            if (++depth == 2) {
                in_memory = starts(node, "memory");
                in_reserved = same(node, "reserved-memory");
                in_chosen = same(node, "chosen");
            }
        } else if (t == 2) {
            if (depth-- == 2) in_memory = in_reserved = in_chosen = 0;
        } else if (t == 3) {
            u32 n = be32(p); const char *name = str + be32(p + 4); p += 8;
            if ((in_memory || (in_reserved && depth == 3)) && same(name, "reg")) {
#ifdef VIOLET
                for (u32 i = 0; i + 16 <= n; i += 16)
                    check_window(in_reserved, (u64)be32(p + i) << 32 | be32(p + i + 4), (u64)be32(p + i + 8) << 32 | be32(p + i + 12));
#endif
                puts_(node); putch(':');
                for (u32 i = 0; i + 16 <= n; i += 16) {
                    putch(' '); hex((u64)be32(p + i) << 32 | be32(p + i + 4));
                    putch('+'); hex((u64)be32(p + i + 8) << 32 | be32(p + i + 12));
                }
                puts_("\n");
            } else if (in_chosen && depth == 2 && starts(name, "linux,initrd")) {
                puts_(name); kv(" ", n == 8 ? (u64)be32(p) << 32 | be32(p + 4) : be32(p));
            }
            p += (n + 3) & ~3u;
        } else if (t == 9) break;
        else if (t != 4) { kv("fdt: bad token ", t); break; }
    }
}

/* Дисплейный блок не трогаем: ABL оставляет экран обновляться самостоятельно (так же живёт
 * simplefb в mainline-порте), а ручной CTL_START обрывает кадры и замораживает картинку. */

/* Держит текст на экране, кормит сторожа. */
static void hold(void) {
    for (int i = 0; i < HOLD_S; i++) {
        wait_ms(1000);
#ifndef PROBE_QEMU
        smc(0x86000007, 0, 0);      /* VIRT_WDT_PET */
#endif
    }
}

void probe_fault(u64 esr, u64 elr, u64 far) {
    kv("FAULT esr=", esr); kv("  elr=", elr); kv("  far=", far);
    hold();
    reset();
}

#ifdef SEL4_LOADER
/* ---- Запуск seL4: ядро и первая программа лежат внутри образа ---- */
#ifdef PROBE_QEMU
#define KRAM_PA 0x6a000000ul
#else
#define KRAM_PA 0xac000000ul        /* memory@ в sel4/board.dts */
#endif
#define KRAM_SIZE 0x03000000ul
#define ROOT_PA   (KRAM_PA + 0x400000ul)
#ifdef VIOLET
#define ROOT_VA   0x100000ul        /* супервизор VioletOS, окно 3 МиБ */
#else
#define ROOT_VA   0x400000ul        /* root.ld */
#endif
#define MAIR      0x0000bbff440c0400ul

extern const u8 kernel_elf[], kernel_elf_end[], root_bin[], root_bin_end[];
void enter_kernel(u64 ui_p, u64 ui_end, u64 pv, u64 entry, u64 dtb, u64 dtb_size, u64 kernel,
                  const u64 *regs);

static u64 lo0[512] __attribute__((aligned(4096))), lo1[512] __attribute__((aligned(4096))),
           lo2[512] __attribute__((aligned(4096))), hi0[512] __attribute__((aligned(4096))),
           hi1[512] __attribute__((aligned(4096))), hi2[512] __attribute__((aligned(4096)));

static void die(const char *why) { puts_("STOP: "); puts_(why); puts_("\n"); hold(); reset(); }
static u64 le(const u8 *p, int n) { u64 v = 0; while (n--) v = v << 8 | p[n]; return v; }

static void cache(u64 a, u64 end, int clean) {
    u64 ctr; __asm__("mrs %0, ctr_el0" : "=r"(ctr));
    u64 line = 4ul << (ctr >> 16 & 15);
    __asm__ volatile("dsb sy");
    for (a &= ~(line - 1); a < end; a += line)
        if (clean) __asm__ volatile("dc civac, %0" :: "r"(a));
        else __asm__ volatile("dc ivac, %0" :: "r"(a));
    __asm__ volatile("dsb sy" ::: "memory");
}
static void copy(u64 dst, const u8 *src, u64 n) {
    u64 i = 0;
    if (!((dst | (u64)src) & 7)) for (; i + 8 <= n; i += 8) *(volatile u64 *)(dst + i) = *(const volatile u64 *)(src + i);
    for (; i < n; i++) *(volatile u8 *)(dst + i) = src[i];
}
static void zero(u64 dst, u64 n) {
    for (; n && (dst & 7); n--) *(volatile u8 *)dst++ = 0;
    for (; n >= 8; n -= 8, dst += 8) *(volatile u64 *)dst = 0;
    for (; n; n--) *(volatile u8 *)dst++ = 0;
}
#ifdef VIOLET
/* Раскладка памяти QEMU в свободной RAM телефона, сдвинутая на WAFFLE_SHIFT (waffle.h). */
extern const u8 initfs[], initfs_end[];
#define WIN(pa) ((pa) + WAFFLE_SHIFT)
static void fill_window(void) {
    static const u64 zeros[][2] = {{0x48000000, 0x4a000000}, {0x58000000, 0x59001000}, {0x79450000, 0x79a00000}};
    for (u32 i = 0; i < sizeof zeros / sizeof *zeros; i++) {
        cache(WIN(zeros[i][0]), WIN(zeros[i][1]), 1);
        zero(WIN(zeros[i][0]), zeros[i][1] - zeros[i][0]);
    }
    u64 n = (u64)(initfs_end - initfs);
    if (n > 0x06000000) die("initfs too big");
    cache(WIN(0x4a000000ul), WIN(0x50000000ul), 1);
    copy(WIN(0x4a000000ul), initfs, n);
    zero(WIN(0x4a000000ul) + n, 0x1000);
    /* Что обычно сообщает tools/run.py: сеть есть, заряд 85 %. */
    *(volatile u32 *)WIN(0x49001000ul) = 1;
    *(volatile u32 *)WIN(0x49002000ul) = 85;
    /* Два PL011, у которых нет входящих символов (FR: TXFE | RXFE). */
    *(volatile u32 *)WIN(0x48000018ul) = 0x90;
    *(volatile u32 *)WIN(0x48010018ul) = 0x90;
    for (u32 i = 0; i < sizeof zeros / sizeof *zeros; i++) cache(WIN(zeros[i][0]), WIN(zeros[i][1]), 0);
    cache(WIN(0x4a000000ul), WIN(0x50000000ul), 0);
}
#endif
#ifdef TOUCH_SECONDS
#include "touch.h"
#endif
static int overlaps(u64 a, u64 b) { return a < KRAM_PA + KRAM_SIZE && b > KRAM_PA; }

struct waffle_smp_cpu {
    volatile u64 ready, el, mpidr, midr;
    u64 pad[4];
};
struct waffle_smp_handoff {
    u64 mair, tcr, ttbr0, ttbr1, k_entry, ui_p, ui_end, pv_off, ui_entry;
    u64 pad[7];
    struct waffle_smp_cpu cpus[8];
};
_Static_assert(sizeof(struct waffle_smp_cpu) == 64, "waffle_smp_cpu must be 64B");
_Static_assert(__builtin_offsetof(struct waffle_smp_handoff, cpus) == 0x80, "cpus offset");
struct waffle_smp_handoff waffle_smp_boot __attribute__((aligned(64)));

#if defined(VIOLET_CORES) && VIOLET_CORES > 1
/* Matches targets/oneplus-12/sel4/board.dts BIG_FIRST order. */
static const u64 waffle_mpidr[8] = {
    0x0ul, 0x600ul, 0x500ul, 0x400ul, 0x700ul, 0x300ul, 0x200ul, 0x100ul,
};
#endif

static void start_sel4(u64 fdt, u64 img0, u64 img1) {
    if (overlaps(img0, img1)) die("loader sits in the kernel's RAM");
    if (overlaps(fdt, fdt + be32((const u8 *)fdt + 4))) die("device tree sits in the kernel's RAM");
    u64 root_end = ROOT_PA + (u64)(root_bin_end - root_bin);
    cache(KRAM_PA, root_end, 1);

    const u8 *e = kernel_elf;
    if (be32(e) != 0x7f454c46 || le(e + 18, 2) != 183) die("bad kernel ELF");
    u64 entry = le(e + 24, 8), phoff = le(e + 32, 8), vbase = ~0ul, pbase = ~0ul;
    for (u64 i = 0; i < le(e + 56, 2); i++) {
        const u8 *ph = e + phoff + i * le(e + 54, 2);
        if (le(ph, 4) != 1) continue;
        u64 off = le(ph + 8, 8), va = le(ph + 16, 8), pa = le(ph + 24, 8), fs = le(ph + 32, 8), ms = le(ph + 40, 8);
        if (pa < KRAM_PA || pa + ms > ROOT_PA) die("kernel segment outside its RAM");
        copy(pa, e + off, fs); zero(pa + fs, ms - fs);
        if (va < vbase) { vbase = va; pbase = pa; }
    }
    copy(ROOT_PA, root_bin, (u64)(root_bin_end - root_bin));
    kv("kernel va=", vbase); kv("kernel pa=", pbase); kv("kernel entry=", entry);
    if ((vbase | pbase) & 0x1fffff) die("kernel is not 2 MiB aligned");

    /* Отображаем только себя и RAM ядра: рядом лежит память TrustZone. */
    const u64 flags = 1ul | 1ul << 10 | 3ul << 8;               /* блок, AF, inner shareable */
    if ((img0 >> 30) != ((img1 - 1) >> 30)) die("loader crosses 1 GiB");
    lo0[img0 >> 39 & 511] = (u64)lo1 | 3;
    lo1[img0 >> 30 & 511] = (u64)lo2 | 3;
    for (u64 a = img0 & ~0x1ffffful; a < img1; a += 0x200000) lo2[a >> 21 & 511] = a | 3ul << 2 | flags;
    hi0[vbase >> 39 & 511] = (u64)hi1 | 3;
    hi1[vbase >> 30 & 511] = (u64)hi2 | 3;
    for (u64 a = 0; a < KRAM_SIZE; a += 0x200000)
        hi2[((vbase + a) >> 21) & 511] = (pbase + a) | 4ul << 2 | flags;

    cache(KRAM_PA, root_end, 0);
    cache(img0, img1, 0);
    u64 mmfr0; __asm__("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr0));
    u64 ips = mmfr0 & 15; if (ips > 5) ips = 5;
    u64 tcr = 16ul | 1ul << 8 | 1ul << 10 | 3ul << 12 | 16ul << 16 | 1ul << 24 | 1ul << 26 |
              3ul << 28 | 2ul << 30 | ips << 32 | ((mmfr0 >> 4 & 15) == 2 ? 1ul << 36 : 0);
    static u64 regs[4];
    regs[0] = MAIR; regs[1] = tcr; regs[2] = (u64)lo0; regs[3] = (u64)hi0;
#ifdef VIOLET
    if (!window_ok) die("the device tree does not offer the window's RAM");
    puts_("loader: filling the VioletOS window\n");
    fill_window();
#ifndef PROBE_QEMU
    /* Strictly read-only Milestone 3 Gunyah + UFS + SMMU probe -> WIN(0x4912f000). */
    {
        volatile u32 *m3 = (volatile u32 *)WIN(0x4912f000ul);
        for (u32 i = 0; i < 64; i++) m3[i] = 0;
        m3[0] = 0x4d335052u; /* "M3PR" */
        static const u64 addrs[5] = { 0x81d00000ul, 0x00406000ul, 0x0ae00000ul, 0x0ae36000ul, 0x0ae94000ul };
        for (u32 i = 0; i < 5; i++) {
            m3[1 + i] = m3_safe_rd32(addrs[i]);
            m3[6 + i] = (u32)m3_fault;
        }
        static const u64 ufs_regs[10] = {
            0x01d84000ul, 0x01d84008ul, 0x01d84020ul, 0x01d84030ul, 0x01d84034ul,
            0x01d84050ul, 0x01d84060ul, 0x01d84380ul, 0x01da0000ul, 0x01da4000ul,
        };
        for (u32 i = 0; i < 10; i++) {
            u32 v = m3_safe_rd32(ufs_regs[i]);
            m3[11 + i] = m3_fault ? (0xe0000000u | (u32)(m3_fault & 0xfffffffu)) : v;
        }
        static const u32 pids[4] = { 1, 4, 13, 18 }; /* ADSP, Modem, GPU ZAP, CDSP */
        for (u32 i = 0; i < 4; i++) {
            u64 r0 = 0, r1 = 0;
            smc4(0x42000207ul, 1, pids[i], &r0, &r1);
            m3[21 + 2 * i] = (u32)r0;
            m3[22 + 2 * i] = (u32)r1;
            smc4(0x02000207ul, 1, pids[i], &r0, &r1);
            m3[29 + 2 * i] = (u32)r0;
            m3[30 + 2 * i] = (u32)r1;
        }
        static const u64 smmu_regs[6] = {
            0x15000020ul, 0x15000024ul, 0x15000028ul, 0x15000000ul, 0x15000048ul, 0x15000050ul,
        };
        for (u32 i = 0; i < 6; i++) {
            u32 v = m3_safe_rd32(smmu_regs[i]);
            m3[37 + i] = m3_fault ? (0xe0000000u | (u32)(m3_fault & 0xfffffffu)) : v;
        }
        u32 nsmr = m3[37] & 0xffu;
        u32 ncb = m3[38] & 0xffu;
        m3[43] = nsmr;
        m3[44] = ncb;
        u32 hits = 0;
        for (u32 i = 0; i < nsmr && i < 128 && hits < 6; i++) {
            u32 smr = m3_safe_rd32(0x15000800ul + 4 * i);
            if (m3_fault) break;
            u32 sid = smr & 0x7fffu;
            if ((smr & (1u << 31)) && (sid == 0x60u || sid == 0x1c00u || sid == 0x1400u || sid == 0x40u)) {
                u32 s2cr = m3_safe_rd32(0x15000c00ul + 4 * i);
                m3[45 + 3 * hits] = i;
                m3[46 + 3 * hits] = smr;
                m3[47 + 3 * hits] = s2cr;
                hits++;
            }
        }
        m3[63] = hits;
        /* Strictly read-only Milestone 5 probe -> WIN(0x4912f100) (words 64..127 of same page). */
        volatile u32 *m5 = (volatile u32 *)WIN(0x4912f100ul);
        for (u32 i = 0; i < 64; i++) m5[i] = 0;
        m5[0] = 0x4d355052u; /* "M5PR" */
        /* SMEM TOC at 0x81eff000 (smem_region@81d00000 + 0x1ff000). */
        m5[1] = m3_safe_rd32(0x81eff000ul);
        m5[4] = (u32)m3_fault;
        if (!m3_fault) {
            m5[2] = m3_safe_rd32(0x81eff004ul);
            m5[3] = m3_safe_rd32(0x81eff008ul);
            u32 thits = 0;
            u32 tcnt = m5[3];
            if (m5[1] == 0x434f5424u && tcnt <= 64) {
                for (u32 i = 0; i < tcnt && i < 16 && thits < 6; i++) {
                    u64 e = 0x81eff000ul + 32ul + 48ul * i;
                    u32 off = m3_safe_rd32(e);
                    u32 sz = m3_safe_rd32(e + 4);
                    u32 hosts = m3_safe_rd32(e + 12);
                    if (m3_fault) break;
                    if (sz != 0 && (hosts & 0xffffu) <= 16 && ((hosts >> 16) & 0xffffu) <= 16) {
                        m5[5 + 3 * thits] = hosts;
                        m5[6 + 3 * thits] = off;
                        m5[7 + 3 * thits] = sz;
                        thits++;
                    }
                }
            }
            m5[23] = thits;
        }
        /* MDSS INTF (0x0ae36000) + 5 ms delta + DSI0 (0x0ae94000) + MDP (0x0ae00000). */
        static const u32 intf_offs[10] = { 0x000, 0x004, 0x008, 0x00c, 0x01c, 0x024, 0x0a8, 0x0ac, 0x0b0, 0x170 };
        for (u32 i = 0; i < 10; i++) {
            u32 v = m3_safe_rd32(0x0ae36000ul + intf_offs[i]);
            m5[24 + i] = m3_fault ? (0xe0000000u | (u32)(m3_fault & 0xfffffffu)) : v;
        }
        wait_ms(5);
        m5[34] = m3_safe_rd32(0x0ae360acul);
        m5[35] = m3_safe_rd32(0x0ae360b0ul);
        static const u32 dsi_offs[7] = { 0x004, 0x008, 0x00c, 0x03c, 0x084, 0x110, 0x11c };
        for (u32 i = 0; i < 7; i++) {
            u32 v = m3_safe_rd32(0x0ae94000ul + dsi_offs[i]);
            m5[36 + i] = m3_fault ? (0xe0000000u | (u32)(m3_fault & 0xfffffffu)) : v;
        }
        m5[43] = m3_safe_rd32(0x0ae00000ul);
        /* Adreno 750 RBBM / GMU / CHIP_ID. */
        static const u64 gpu_addrs[3] = { 0x03d00000ul, 0x03d6a000ul, 0x03d00500ul };
        for (u32 i = 0; i < 3; i++) {
            m5[44 + 2 * i] = m3_safe_rd32(gpu_addrs[i]);
            m5[45 + 2 * i] = (u32)m3_fault;
        }
        /* QUPv3 SE14 BT HS-UART (0x00898000). */
        static const u64 bt_addrs[3] = { 0x00898000ul, 0x00898040ul, 0x00898080ul };
        for (u32 i = 0; i < 3; i++) {
            m5[50 + 2 * i] = m3_safe_rd32(bt_addrs[i]);
            m5[51 + 2 * i] = (u32)m3_fault;
        }
        /* Strictly read-only M8A probe: AOSS QMP, q6_adsp_dtb, adspslpi, PAS_META RAM. */
        static const u64 m8a_addrs[4] = { 0x0c300000ul, 0x9de80000ul, 0x9df00000ul, 0xb2a00000ul };
        for (u32 i = 0; i < 4; i++) {
            m5[56 + 2 * i] = m3_safe_rd32(m8a_addrs[i]);
            m5[57 + 2 * i] = (u32)m3_fault;
        }
        cache(WIN(0x4912f000ul), WIN(0x49130000ul), 1);
    }
#endif
#endif
#ifdef TOUCH_SECONDS
#ifdef USB_TRY
    usb_bring_up();
#endif
    touch_bring_up();
#endif
    puts_("loader: entering seL4\n");
#if defined(VIOLET_CORES) && VIOLET_CORES > 1
    waffle_smp_boot.mair = MAIR;
    waffle_smp_boot.tcr = tcr;
    waffle_smp_boot.ttbr0 = (u64)lo0;
    waffle_smp_boot.ttbr1 = (u64)hi0;
    waffle_smp_boot.k_entry = entry;
    waffle_smp_boot.ui_p = ROOT_PA;
    waffle_smp_boot.ui_end = root_end;
    waffle_smp_boot.pv_off = ROOT_PA - ROOT_VA;
    waffle_smp_boot.ui_entry = ROOT_VA;
    for (u64 i = 0; i < 8; i++) waffle_smp_boot.cpus[i].ready = 0;
    cache((u64)&waffle_smp_boot, (u64)&waffle_smp_boot + sizeof(waffle_smp_boot), 1);
    __asm__ volatile("dsb sy" ::: "memory");
    kv("smp: cores=", (u64)VIOLET_CORES);
    for (u64 i = 1; i < (u64)VIOLET_CORES; i++) {
        u64 r = cpu_on(waffle_mpidr[i], (u64)smp_secondary, i);
        if (r) { kv("smp: cpu_on idx=", i); kv("smp: err=", r); die("psci_cpu_on failed"); }
    }
    u64 hz = freq(), t0 = now();
    for (u64 i = 1; i < (u64)VIOLET_CORES; i++) {
        while (!waffle_smp_boot.cpus[i].ready) {
            if (now() - t0 > 2 * hz) { kv("smp: timeout idx=", i); die("smp secondary timeout"); }
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }
    puts_("smp: all cores ready\n");
#elif defined(FAST_CORE)
    static u64 args[8];
    args[0] = ROOT_PA; args[1] = root_end; args[2] = ROOT_PA - ROOT_VA; args[3] = ROOT_VA;
    args[4] = args[5] = 0; args[6] = (u64)entry; args[7] = (u64)regs;
    u64 on = cpu_on(FAST_CORE, (u64)second_core, (u64)args);
    if (on) { kv("cpu_on=", on); die("the fast core did not start"); }
    smc(0x84000002, 0, 0);          /* PSCI CPU_OFF; если откажет, ядро 0 просто спит */
    for (;;) __asm__ volatile("wfi");
#endif
    enter_kernel(ROOT_PA, root_end, ROOT_PA - ROOT_VA, ROOT_VA, 0, 0, entry, regs);
}
#endif

void probe_main(u64 fdt, u64 img0, u64 img1) {
    u64 v;
    fb_clear();
    puts_("\nviolet-probe: OnePlus 12 alive\n");
    __asm__("mrs %0, CurrentEL" : "=r"(v)); kv("el=", v >> 2);
    __asm__("mrs %0, midr_el1" : "=r"(v)); kv("midr=", v);
    __asm__("mrs %0, mpidr_el1" : "=r"(v)); kv("mpidr=", v);
    __asm__("mrs %0, sctlr_el1" : "=r"(v)); kv("sctlr_el1=", v);
    __asm__("mrs %0, id_aa64mmfr0_el1" : "=r"(v)); kv("mmfr0=", v);
    __asm__("mrs %0, id_aa64pfr0_el1" : "=r"(v)); kv("pfr0=", v);
    kv("cntfrq=", freq());
    kv("fdt=", fdt); kv("image=", img0); kv("image_end=", img1);
    kv("psci=", smc(0x84000000, 0, 0));
#ifndef PROBE_QEMU
    /* Сторож Gunyah (gh_virt_wdt.c): зависание закончится перезагрузкой. */
    kv("wdt time=", smc(0x86000008, 60000, 65000));
    kv("wdt on=", smc(0x86000005, WDT_ENABLE, 0));
#endif
    dump_fdt(fdt);
#ifdef SEL4_LOADER
    __asm__("mrs %0, CurrentEL" : "=r"(v));
    if (v >> 2 != 1) die("not at EL1");
    start_sel4(fdt, img0, img1);
#endif
    puts_("violet-probe: done\n");
    hold();
    reset();
}
