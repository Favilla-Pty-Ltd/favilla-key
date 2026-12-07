/* boot_stub.s: the hand-over stub, bank 1 page 7 (0x0C007000), secure,
 * write-protected, NOT hidden: ST's RSSLIB CloseExitHDP closes the hidden
 * areas (the bootloader and the floor page) and jumps here, since code inside
 * a hidden area cannot run once it is closed. The stub holds nothing secret.
 * It points the non-secure world at the firmware's vector table (0x08008400,
 * already checked by the bootloader), loads its stack pointer, clears every
 * register the secure side used, and jumps into the non-secure firmware. */
    .syntax unified
    .cpu cortex-m33
    .thumb

    .section .stub_vectors, "a"
    .global stub_vectors
stub_vectors:
    .word 0x30040000            /* secure stack: the top of the secure 4 KB */
    .word stub_reset + 1

    .section .stub_text, "ax"
    .thumb_func
    .global stub_reset
stub_reset:
    ldr   r0, =0x08008400       /* the firmware's vector table (image slot + 0x400) */
    ldr   r1, =0xE002ED08       /* SCB_NS->VTOR */
    str   r0, [r1]
    ldr   r1, [r0]              /* its stack pointer */
    msr   msp_ns, r1
    ldr   r4, [r0, #4]          /* its reset handler */
    bic   r4, r4, #1            /* BLXNS: bit 0 clear means "into the non-secure state" */
    dsb
    isb
    movs  r0, #0
    movs  r1, #0
    movs  r2, #0
    movs  r3, #0
    movs  r5, #0
    movs  r6, #0
    movs  r7, #0
    mov   r8, r0
    mov   r9, r0
    mov   r10, r0
    mov   r11, r0
    mov   r12, r0
    msr   apsr_nzcvq, r0
    blxns r4
1:  b     1b
    .ltorg
