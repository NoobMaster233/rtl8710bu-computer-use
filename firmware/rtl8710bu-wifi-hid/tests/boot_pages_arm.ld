ENTRY(rwk_device_boot_begin)
MEMORY { CODE (rwx) : ORIGIN = 0x10034000, LENGTH = 0x6000 }
SECTIONS {
 .text : { *(.text*) *(.rodata*) } > CODE
 .data : { *(.data*) } > CODE
 .bss (NOLOAD): { __bss_start__ = .; *(.bss*) *(COMMON) __bss_end__ = .; } > CODE
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) }
}
