// Диагностический образ OnePlus 12 (SM8650). ABL передаёт управление с
// выключенными MMU и D-кешем, x0 = физический адрес живого FDT.
    .section .text.head, "ax"
    .globl _start
_start:
    b       entry
    .long   0
    .quad   0                       // text_offset
    .quad   _image_end - _start     // image_size
    .quad   0xa                     // LE, страницы 4K, любое место в RAM
    .quad   0, 0, 0
    .ascii  "ARM\x64"
    .long   0
entry:
    msr     daifset, #0xf
    mov     x19, x0
    adrp    x1, _bss_start
    add     x1, x1, :lo12:_bss_start
    adrp    x2, _bss_end
    add     x2, x2, :lo12:_bss_end
0:  cmp     x1, x2
    b.hs    1f
    str     xzr, [x1], #8
    b       0b
1:  adrp    x1, _stack_top
    add     x1, x1, :lo12:_stack_top
    mov     sp, x1
    adrp    x1, vectors
    add     x1, x1, :lo12:vectors
    mrs     x2, CurrentEL
    cmp     x2, #(2 << 2)
    b.ne    2f
    msr     vbar_el2, x1
    b       3f
2:  msr     vbar_el1, x1
3:  isb
    mov     x0, x19
    adrp    x1, _start
    adrp    x2, _image_end
    add     x2, x2, :lo12:_image_end
    bl      probe_main
4:  wfe
    b       4b

fault:
#ifdef SEL4_LOADER
    adrp    x3, m3_guard
    add     x3, x3, :lo12:m3_guard
    ldr     x4, [x3]
    cbz     x4, 9f
    str     xzr, [x3]
    adrp    x3, m3_fault
    add     x3, x3, :lo12:m3_fault
    mrs     x4, esr_el1
    str     x4, [x3]
    mrs     x4, elr_el1
    add     x4, x4, #4
    msr     elr_el1, x4
    movz    x0, #0xbeef
    movk    x0, #0xdead, lsl #16
    eret
9:
#endif
    adrp    x5, _stack_top
    add     x5, x5, :lo12:_stack_top
    mov     sp, x5
    mrs     x3, CurrentEL
    cmp     x3, #(2 << 2)
    b.ne    5f
    mrs     x0, esr_el2
    mrs     x1, elr_el2
    mrs     x2, far_el2
    b       6f
5:  mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
6:  bl      probe_fault
    b       4b

#ifdef SEL4_LOADER
    .globl m3_safe_rd32
m3_safe_rd32:                       // x0 = pa -> w0 = val (0xdeadbeef on fault), m3_fault = esr
    adrp    x1, m3_guard
    add     x1, x1, :lo12:m3_guard
    adrp    x2, m3_fault
    add     x2, x2, :lo12:m3_fault
    str     xzr, [x2]
    mov     x3, #1
    str     x3, [x1]
    dsb     sy
    ldr     w0, [x0]
    dsb     sy
    str     xzr, [x1]
    ret

    .globl second_core
second_core:                        // сюда PSCI CPU_ON приводит быстрое ядро; x0 = u64[8] для enter_kernel
    msr     daifset, #0xf
    mov     x8, x0
    adrp    x1, _stack_top
    add     x1, x1, :lo12:_stack_top
    mov     sp, x1
    adrp    x1, vectors
    add     x1, x1, :lo12:vectors
    msr     vbar_el1, x1
    isb
    ldp     x0, x1, [x8]
    ldp     x2, x3, [x8, #16]
    ldp     x4, x5, [x8, #32]
    ldp     x6, x7, [x8, #48]
    b       enter_kernel

    .globl smp_secondary
smp_secondary:                      // SMP: x0 = logical core ID (1..7), MMU/caches off
    msr     daifset, #0xf
    and     x19, x0, #7
    adrp    x20, waffle_smp_boot
    add     x20, x20, :lo12:waffle_smp_boot
    add     x21, x20, #0x80
    add     x21, x21, x19, lsl #6
    mrs     x9, CurrentEL
    lsr     x9, x9, #2
    str     x9, [x21, #0x08]
    mrs     x10, mpidr_el1
    str     x10, [x21, #0x10]
    mrs     x11, midr_el1
    str     x11, [x21, #0x18]
    dsb     sy
    ldp     x12, x13, [x20, #0x00]  // mair, tcr
    ldp     x14, x15, [x20, #0x10]  // ttbr0, ttbr1
    msr     cntp_ctl_el0, xzr
    msr     cntv_ctl_el0, xzr
    msr     mair_el1, x12
    msr     tcr_el1, x13
    msr     ttbr0_el1, x14
    msr     ttbr1_el1, x15
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     sy
    isb
    movz    x9, #0x30d0, lsl #16
    movk    x9, #0x1805             // I, C, M
    msr     sctlr_el1, x9
    isb
    mov     x9, #1
    str     x9, [x21, #0x00]
    dc      civac, x21
    dsb     sy
    msr     tpidr_el1, x19
    isb
    ldp     x0, x1, [x20, #0x28]    // ui_p, ui_end
    ldp     x2, x3, [x20, #0x38]    // pv_off, ui_entry
    mov     x4, #0
    mov     x5, #0
    ldr     x6, [x20, #0x20]        // k_entry
    br      x6

    .globl enter_kernel
enter_kernel:                       // x0..x5 — аргументы seL4, x6 — вход, x7 — MAIR,TCR,TTBR0,TTBR1
    ldp     x9, x10, [x7]
    ldp     x11, x12, [x7, #16]
    msr     cntp_ctl_el0, xzr
    msr     cntv_ctl_el0, xzr
    msr     tpidr_el1, xzr
    msr     esr_el1, xzr            // 0 на экране ошибки = исключения не было
    msr     elr_el1, xzr
    msr     far_el1, xzr
    dsb     sy
    msr     mair_el1, x9
    msr     tcr_el1, x10
    msr     ttbr0_el1, x11
    msr     ttbr1_el1, x12
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     sy
    isb
    movz    x9, #0x30d0, lsl #16    // RES1 и SPAN; ничего лишнего от ABL
    movk    x9, #0x1805             // I, C, M
    msr     sctlr_el1, x9
    isb
    br      x6
#endif

    .balign 2048
vectors:
    .rept   16
    b       fault
    .balign 128
    .endr
