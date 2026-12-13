ENTRY(stage2_entry)
MEMORY {
    LOADER (rwx) : ORIGIN = 0x10005000, LENGTH = 0xfc0
    RESIDENT (rwx) : ORIGIN = 0x10030000, LENGTH = 0x1c00
    STATE (rw) : ORIGIN = 0x10031c00, LENGTH = 0x400
}
SECTIONS {
    .loader : {
        KEEP(*(.image2.table))
        KEEP(*(.low.entry))
        . = ALIGN(4);
    } > LOADER
    .resident : AT(LOADADDR(.loader) + SIZEOF(.loader)) {
        __resident_start = .;
        KEEP(*(.text.stage2_attach_live))
        *(.text*)
        *(.rodata*)
        *(.data*)
        . = ALIGN(4);
        __resident_end = .;
    } > RESIDENT
    __resident_load = LOADADDR(.resident);
    __payload_load_end = LOADADDR(.resident) + SIZEOF(.resident);
    .state (NOLOAD) : {
        __state_start = .;
        KEEP(*(.state))
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        __state_end = .;
    } > STATE
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
}
ASSERT(SIZEOF(.loader) <= 0x100, "Low loader unexpectedly large")
ASSERT(__payload_load_end <= 0x10005fc0, "Candidate does not fit one 4KiB Flash sector with two headers")
ASSERT(__resident_end <= 0x10031c00, "Resident overlaps witness")
ASSERT(__state_end <= 0x10032000, "Witness outside reserved high RAM")
