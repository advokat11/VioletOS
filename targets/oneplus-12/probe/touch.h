/* Питание и сброс сенсора S3910, затем показ его ответов и касаний на экране.
 * Дальше VioletOS получает уже включённый сенсор и видит только пять выводов TLMM. */
#define R32(a) (*(volatile u32 *)(a))
#define PIN(n) (0x0f100000ul + 0x1000ul * (n))

/* Для Rust: побайтово, без NEON и невыровненных обращений (MMU выключен). */
void *memset(void *d, int c, u64 n) { volatile u8 *p = d; while (n--) *p++ = (u8)c; return d; }
void *memcpy(void *d, const void *s, u64 n) { volatile u8 *p = d; const u8 *q = s; while (n--) *p++ = *q++; return d; }

const u32 ticks_per_ms = 19200;
void delay_ms(u32 ms) { wait_ms(ms); }
void touch_initialize(u8 status[40]);
int touch_sample(u32 *x, u32 *y, u8 *down);
void touch_raw(u8 out[8]);
void touch_pins(void);
u32 touch_trace(u8 out[16][12]);
u32 touch_describe(u32 info[3], u8 out[256]);

#ifdef USB_TRY
u32 usb_try(u32 seconds, u32 out[21]);
void wdt_pet(void) { smc(0x86000007, 0, 0); }        /* VIRT_WDT_PET: без него телефон падает в дамп */
/* Проба USB. Итог временем до возврата Android:
 * действие 9 от компьютера: сразу; иначе по 2 с на последний шаг, 7 и больше: событий нет, сбросов нет, запросов нет. */
static void usb_bring_up(void) {
    static u32 out[21];
    fb_clear(); cx = 0; cy = MARGIN;
    {
        puts_("USB: waiting for the computer\n");
        u32 act = usb_try(600, out);
        static const char names[][8] = {"stage ", "resets ", "setups ", "events ", "error ", "count "};
        for (u32 i = 0; i < 6; i++) { puts_(names[i]); hex(out[i]); putch(' '); }
        puts_("\n");
        for (u32 i = 6; i < 21; i++) { putch(' '); hex(out[i]); }
        puts_("\n");
        if (act) { kv("USB: the computer asked for ", act); reset(); }
        smc(0x86000007, 0, 0);
    }
    u32 k = out[0] < 7 ? out[0] : !out[3] ? (out[5] ? 8 : 7) : !out[1] ? 9 : 10;
    kv("USB: result ", k);
    for (u32 i = 0; i < 2 * k; i++) { wait_ms(1000); wdt_pet(); }
    reset();
}
#endif

/* Одна команда RPMh через TCS 0 (активный) драйвера 2; порядок записей из rpmh-rsc.c.
 * 0: выполнена. Чтение кладёт ответ в *v. */
static u32 rpmh_seen[2];    /* STATUS и CMD_STATUS последней команды, для экрана */
static int rpmh(u32 addr, u32 *v, int write) {
    const u64 drv = 0x17a20000ul, tcs = drv + 0xd00;
    u32 major = R32(drv) >> 16 & 0xff;
    if (major != 2 && major != 3) return 1;
    const int v3 = major == 3;
    const u64 control = tcs + (v3 ? 0x24 : 0x14), enable = tcs + (v3 ? 0x2c : 0x1c),
              cmd = tcs + (v3 ? 0x34 : 0x30);           /* msgid, addr, data, status, resp */
    /* Как в Linux: готовность видна только в IRQ_STATUS. До GIC прерывание не доходит, он его не включал. */
    R32(tcs + 8) = 1;
    R32(tcs) = R32(tcs) | 1;
    u32 c = R32(control);
    R32(control) = c &= ~(1u << 24); (void)R32(control);
    R32(control) = c &= ~(1u << 16); (void)R32(control);
    R32(cmd) = 8 | 1u << 8 | (write ? 1u << 16 : 0);
    R32(cmd + 4) = addr;
    R32(cmd + 8) = write ? *v : 0;
    R32(enable) = 1; (void)R32(enable);
    R32(control) = 1u << 16; (void)R32(control);
    R32(control) = 1u << 16 | 1u << 24;
    u64 end = now() + freq() / 20;
    int bad = 0;
    while (!(R32(tcs + 4) & 1)) if (now() > end) { bad = 3; break; }
    rpmh_seen[0] = R32(tcs + (v3 ? 0x28 : 0x18)); rpmh_seen[1] = R32(cmd + 12);
    if (!bad && !write) *v = R32(cmd + 16);
    R32(control) = 1u << 16; (void)R32(control);
    R32(control) = 0;
    R32(enable) = 0;
    R32(tcs) = R32(tcs) & ~1u;
    R32(tcs + 8) = 1;                                   /* IRQ_CLEAR */
    __asm__ volatile("dsb sy" ::: "memory");
    return bad;
}
static void pin_out(u32 n, u32 high) {
    R32(PIN(n) + 4) = high << 1;
    R32(PIN(n)) = (R32(PIN(n)) & ~0x3ffu) | 1u << 9;    /* GPIO, 2 мА, без подтяжки */
    (void)R32(PIN(n));
}
static void touch_bring_up(void) {
    /* L4B, 1,8 В: ldob4 в Command DB этого телефона; те же 1800 мВ, HPM ставит Android. */
    enum { LDOB4 = 0x41c00 };
    u32 mv = 0, on = 0, vote = 0;
    kv("touch: rsc id=", R32(0x17a20000ul));
    int e1 = rpmh(LDOB4, &mv, 0), e2 = rpmh(LDOB4 + 4, &on, 0);
    kv("touch: tcs status=", rpmh_seen[0]); kv("touch: cmd status=", rpmh_seen[1]);
    kv("touch: L4B mV=", mv); kv("touch: L4B on=", on); kv("touch: read errors=", (u64)(e1 << 4 | e2));
    if (e1 || e2 || mv != 1800 || !(on & 1)) {
        u32 v = 1800, hpm = 7, one = 1;
        int e = rpmh(LDOB4, &v, 1);
        if (!e) e = rpmh(LDOB4 + 8, &hpm, 1);
        if (!e) e = rpmh(LDOB4 + 4, &one, 1);
        kv("touch: L4B vote error=", (u64)e); vote = e ? 2 : 1;
    }
    pin_out(108, 1);                                    /* 2,8 В */
    wait_ms(200);
    pin_out(161, 0); touch_pins(); wait_ms(10);                       /* сброс */
    pin_out(161, 1); wait_ms(80);
    kv("touch: irq pin=", R32(PIN(162) + 4) & 1);

    fb_clear(); cx = 0; cy = MARGIN;                    /* дальше на экране только сенсор */
    static u8 status[40], format[256];
    static u32 info[3];
    touch_initialize(status);
    if (status[0]) { puts_((const char *)status); puts_("\n"); }
    else {
        u32 n = touch_describe(info, format);
        kv("touch: OK, max x=", info[0]); kv("touch: max y=", info[1]); kv("touch: crc/rc=", info[2]);
        puts_("touch: format");
        for (u32 i = 0; i < n; i++) { putch(' '); hex(format[i]); }
        puts_("\n\nTOUCH THE SCREEN: SQUARES FOLLOW THE FINGER\n");
    }
    (void)vote;                                         /* нужен только TOUCH_TIMED */
#ifdef TOUCH_TIMED
    static u8 trace[16][12];
    u32 traced = touch_trace(trace);
    for (u32 i = 0; i < traced; i++) {
        puts_("bus "); hex(trace[i][0]); puts_(" >"); hex(trace[i][1]); puts_(" <");
        for (u32 j = 2; j < 12; j++) { putch(' '); hex(trace[i][j]); }
        puts_("\n");
    }
    /* Сырые ответы на чтение 8 байт с подтяжкой MISO вниз и вверх: разница значит, что линией никто не управляет. */
    u32 floating = 0;
    static u8 raw[2][8];
    for (u32 up = 0; up < 2; up++) {
        R32(PIN(48)) = (R32(PIN(48)) & ~3u) | (up ? 3 : 1);
        wait_ms(20);
        touch_raw(raw[up]);
        puts_(up ? "touch: raw up  " : "touch: raw down");
        for (u32 i = 0; i < 8; i++) { putch(' '); hex(raw[up][i]); if (raw[up][i] != raw[0][i]) floating = 1; }
        puts_("\n");
    }
    for (u32 n = 48; n < 52; n++) { kv("touch: pin ctl=", R32(PIN(n))); }
    kv("touch: irq pin now=", R32(PIN(162) + 4) & 1);
    /* Результат временем до возврата Android: 35 с при ошибке, иначе 1 с и по 3 с на L4B (0 была включена, 1 включили, 2 отказ). */
    kv("touch: MISO floating=", floating);
    wait_ms(status[0] ? 35000 : 1000 + 3000 * vote);
    reset();
#endif
    u32 x = 0, y = 0, downs = 0; u8 down = 0, was = 0;
    for (u64 end = now() + freq() * TOUCH_SECONDS; now() < end;) {
        if (status[0]) continue;
        touch_sample(&x, &y, &down);
        if (down && !was) downs++;
        was = down;
        if (!down) continue;
        u32 px = x * 2, py = y * 99 / 50;
        for (u32 j = 0; j < 24 && py + j < FB_H; j++)
            for (u32 i = 0; i < 24 && px + i < FB_W; i++) ((volatile u32 *)FB_PA)[(u64)(py + j) * FB_W + px + i] = 0xff40ff40u;
    }
    kv("touch: presses=", downs);
    smc(0x86000007, 0, 0);                              /* VIRT_WDT_PET */
}
