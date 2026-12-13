ENTRY(attach_thunk)
SECTIONS {
    . = 0x10031ec0;
    .witness : { KEEP(*(.witness)) }
    . = 0x10031f00;
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) }
    . = ALIGN(4);
    __thunk_end = .;
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
ASSERT(__thunk_end <= 0x10032000, "Attach/reset thunk exceeds last256B of reserved RAM")
