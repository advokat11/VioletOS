/* Консоль ядра seL4: полоса экрана, оставленного включённым загрузчиком. */
#include <config.h>
#include <stdint.h>
#include <util.h>
#include <machine/io.h>
#include <plat/machine/devices_gen.h>

#ifdef CONFIG_PRINTING
#include "violet-font.h"
enum { FB_W = 1440, GW = 16, GH = 32, ROWS = 8, LEFT = 32 };
static uint32_t cx, cy;

/* Последние строки: при остановке ядра повторяются крупно. */
enum { HIST = 8, HCOLS = 88, BIG = 2, BCOLS = 43 };
void violet_fb_big(void);
word_t violet_alive;

static char hist[HIST][HCOLS];
static uint32_t hlen[HIST], hcur;

static void remember(unsigned char c)
{
    if (c == '\n') {
        /* Дамп стека и вводные строки вытеснили бы саму причину. */
        const char *l = hist[hcur];
        bool_t noise = hlen[hcur] > 1 && ((l[0] == '0' && l[1] == 'x') || (l[0] == 'W' && l[1] == 'i') ||
                                          (l[0] == 'w' && l[1] == 'h') || (l[0] == 'C' && l[1] == 'a'));
        if (noise) {
            hlen[hcur] = 0;
        } else if (hlen[hcur]) {
            hcur = (hcur + 1) % HIST;
            hlen[hcur] = 0;
        }
    } else if (hlen[hcur] < HCOLS) {
        hist[hcur][hlen[hcur]++] = c;
    }
}
void violet_fb_big(void)
{
    volatile uint32_t *fb = (volatile uint32_t *)UART_PPTR;
    for (uint32_t i = 0; i < 0x180000 / 4; i++) {
        fb[i] = violet_alive ? 0xff106030u : 0xff7a1020u;   /* зелёный: плановое завершение */
    }
    /* Снизу вверх: самая новая строка в самом низу, длинные занимают два ряда. */
    int row = 3;
    for (uint32_t k = 0; k < HIST && row >= 0; k++) {
        uint32_t l = (hcur + HIST - k) % HIST;
        if (!hlen[l]) {
            continue;
        }
        for (int part = (int)((hlen[l] - 1) / BCOLS); part >= 0 && row >= 0; part--, row--) {
            for (uint32_t n = 0; n < BCOLS && (uint32_t)part * BCOLS + n < hlen[l]; n++) {
                char c = hist[l][(uint32_t)part * BCOLS + n];
                if (c < 32 || c > 126) {
                    c = '?';
                }
                for (uint32_t y = 0; y < GH * BIG; y++) {
                    for (uint32_t x = 0; x < GW * BIG; x++) {
                        if ((font[c - 32][y / BIG] >> (15 - x / BIG)) & 1) {
                            fb[((uint32_t)row * GH * BIG + y) * FB_W + LEFT + n * GW * BIG + x] = 0xffffffffu;
                        }
                    }
                }
            }
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

/* Причина остановки как число: halt ждёт 3 + 2*код секунд, и её видно по времени
 * возврата телефона, даже когда экран не обновляется. Порядок важен: частное раньше общего. */
word_t violet_fatal;                    /* 20..35: номер вектора исключения */
word_t violet_code(void);
word_t violet_code(void)
{
    static const char *const keys[] = {
        "no capability", "retype error", "map error", "unknown syscall", "null fault",       /* 0..4 */
        "unknown fault", "is not null", "Debug halt", "screen mapped", "hello from EL0",     /* 5..9 */
        "dropped to user", "Bootstrapping", "Kernel init", "Can't mark", "Invalid",          /* 10..14 */
    };
    if (violet_alive) {
        return 1;                    /* счётчик тиков дошёл до конца: всё работает */
    }
    if (violet_fatal) {
        return violet_fatal;
    }
    word_t any = 0;
    for (word_t k = 0; k < ARRAY_SIZE(keys); k++) {
        for (word_t l = 0; l < HIST; l++) {
            any |= hlen[l];
            for (word_t at = 0; at < hlen[l]; at++) {
                word_t n = 0;
                while (keys[k][n] && at + n < hlen[l] && hist[l][at + n] == keys[k][n]) {
                    n++;
                }
                if (!keys[k][n]) {
                    return k;
                }
            }
        }
    }
    return any ? 15 : 16;               /* другой текст : текста не было */
}

static void clear_row(uint32_t r)
{
    volatile uint32_t *p = (volatile uint32_t *)UART_PPTR + (word_t)r * GH * FB_W;
    for (uint32_t i = 0; i < GH * FB_W; i++) {
        p[i] = 0xff10283cu;
    }
}
void uart_drv_putchar(unsigned char c)
{
    if (c == '\r') {
        return;
    }
    remember(c);
    if (c == '\n' || LEFT + cx + GW > FB_W) {
        cx = 0;
        cy = (cy + 1) % ROWS;
        clear_row(cy);
        if (c == '\n') {
            return;
        }
    }
    if (c < 32 || c > 126) {
        c = '?';
    }
    volatile uint32_t *p = (volatile uint32_t *)UART_PPTR + (word_t)cy * GH * FB_W + LEFT + cx;
    for (uint32_t y = 0; y < GH; y++, p += FB_W) {
        for (uint32_t x = 0; x < GW; x++) {
            p[x] = (font[c - 32][y] >> (15 - x)) & 1 ? 0xffa8e6ffu : 0xff10283cu;
        }
    }
    cx += GW;
    __asm__ volatile("dsb sy" ::: "memory");
}
#endif
#ifdef CONFIG_DEBUG_BUILD
unsigned char uart_drv_getchar(void) { return 0; }
#endif
