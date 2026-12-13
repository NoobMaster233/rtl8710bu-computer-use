ENTRY(mce_probe_arm)
MEMORY { PROBE (rwx) : ORIGIN = 0x10032000, LENGTH = 0x8000 }
SECTIONS {
  .text : ALIGN(4) { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } > PROBE
  .data : ALIGN(4) { *(.data*) } > PROBE
  .bss (NOLOAD) : ALIGN(64) { __bss_start__ = .; *(.bss*) *(COMMON) __bss_end__ = .; } > PROBE
  ASSERT(__bss_end__ <= 0x10039c00, "probe code/data/stack overlaps witness")
  .witness 0x10039c00 : { KEEP(*(.witness)) } > PROBE
  .end 0x10039ffc : { LONG(0); } > PROBE
  /DISCARD/ : { *(.comment*) *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
}
