ENTRY(_start)
SECTIONS {
    . = 0;
    .text : { KEEP(*(.text.head)) *(.text*) }
    .rodata : ALIGN(16) { *(.rodata*) }
    .payload : ALIGN(4096) { KEEP(*(.payload)) }
    .data : ALIGN(16) { *(.data*) *(.got*) }
    .bss : ALIGN(16) {
        _bss_start = .;
        *(.bss*) *(COMMON)
        . = ALIGN(16);
        . += 0x4000;
        _stack_top = .;
        _bss_end = .;
    }
    . = ALIGN(4096);
    _image_end = .;
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM*) }
}
