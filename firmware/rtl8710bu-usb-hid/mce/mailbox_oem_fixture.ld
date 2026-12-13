ENTRY(fixture_init)
MEMORY { RAM (rwx) : ORIGIN = 0x10034000, LENGTH = 0x6000 }
SECTIONS {
 .text : { KEEP(*(.text.fixture_*)) *(.text*) *(.rodata*) } > RAM
 .data : ALIGN(4) { *(.data*) } > RAM
 .bss (NOLOAD) : ALIGN(64) { __bss_start__ = .; *(.bss*) *(COMMON) __bss_end__ = .; } > RAM
 ASSERT(__bss_end__ <= 0x1003a000, "offline fixture too large")
 /DISCARD/ : { *(.comment*) *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
}
PROVIDE(memset = 0x00000c11);
