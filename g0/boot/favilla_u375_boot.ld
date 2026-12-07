/* favilla_u375_boot.ld: the U375 signer's secure bootloader (boot_main.c) and
 * its hand-over stub (boot_stub.s). Secure aliases: flash 0x0C000000, SRAM
 * 0x30000000. Layout: g0/boot/boot_main.c and PROVISIONING.md. */
ENTRY(Reset_Handler)
MEMORY
{
  BOOT  (rx)  : ORIGIN = 0x0C000000, LENGTH = 28K   /* bank 1 pages 0..6: hidden after boot */
  STUB  (rx)  : ORIGIN = 0x0C007000, LENGTH = 4K    /* bank 1 page 7: secure, not hidden */
  SRAM  (rw)  : ORIGIN = 0x3003F000, LENGTH = 4K    /* the top 4 KB of SRAM2, kept secure */
}
_estack = ORIGIN(SRAM) + LENGTH(SRAM);
_Min_Stack_Size = 0xA00;
_sstack = _estack - _Min_Stack_Size;   /* the startup file sets MSPLIM from it: a stack overflow faults instead of running into .bss */
SECTIONS
{
  .isr_vector : { . = ALIGN(4); KEEP(*(.isr_vector)) . = ALIGN(4); } >BOOT
  .text : {
    . = ALIGN(4);
    *(.text) *(.text*) *(.glue_7) *(.glue_7t) *(.eh_frame)
    KEEP(*(.init)) KEEP(*(.fini))
    . = ALIGN(4); _etext = .;
  } >BOOT
  .rodata : { . = ALIGN(4); *(.rodata) *(.rodata*) . = ALIGN(4); } >BOOT
  .ARM.extab : { *(.ARM.extab* .gnu.linkonce.armextab.*) } >BOOT
  .ARM : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; } >BOOT
  .preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array*)) PROVIDE_HIDDEN(__preinit_array_end = .); } >BOOT
  .init_array : { PROVIDE_HIDDEN(__init_array_start = .); KEEP(*(SORT(.init_array.*))) KEEP(*(.init_array*)) PROVIDE_HIDDEN(__init_array_end = .); } >BOOT
  .fini_array : { PROVIDE_HIDDEN(__fini_array_start = .); KEEP(*(SORT(.fini_array.*))) KEEP(*(.fini_array*)) PROVIDE_HIDDEN(__fini_array_end = .); } >BOOT
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data) *(.data*) . = ALIGN(4); _edata = .; } >SRAM AT> BOOT
  .bss : { . = ALIGN(4); _sbss = .; __bss_start__ = _sbss; *(.bss) *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; __bss_end__ = _ebss; } >SRAM
  ._stack_room : { . = ALIGN(8); . = . + _Min_Stack_Size; . = ALIGN(8); } >SRAM   /* fails the link if data + stack do not fit */
  .stub : { KEEP(*(.stub_vectors)) KEEP(*(.stub_text)) } >STUB
  .ARM.attributes 0 : { *(.ARM.attributes) }
}
