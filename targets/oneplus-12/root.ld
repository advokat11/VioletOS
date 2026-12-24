ENTRY(_start)
SECTIONS {
    . = 0x400000;
    .text : { KEEP(*(.text.start)) *(.text*) *(.rodata*) }
    .data : ALIGN(4096) { *(.data*) *(.got*) }
    .tbss : { *(.tbss*) }
    .bss : { *(.bss*) *(COMMON) }
    .tail : { . = ALIGN(4096); BYTE(0) . = ALIGN(4096); }
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM*) }
}
