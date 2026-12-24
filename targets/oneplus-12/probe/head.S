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
