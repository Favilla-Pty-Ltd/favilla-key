/* boot_install.h: install a staged, owner-approved update (see boot_image.h).
 * Portable: the bootloader passes real flash, the host test a simulated one
 * that loses power at every step. */
#pragma once
#include <stdint.h>

typedef struct {
    const uint8_t *active;     /* the slot, readable (0x08008000) */
    const uint8_t *stage;      /* staging (0x08080000) */
    const uint8_t *ctrl;       /* install record page (0x080E8000) */
    int (*erase)(void *ctx, uint32_t addr);                          /* one 4 KB page by address, 0 ok */
    int (*prog)(void *ctx, uint32_t addr, uint32_t lo, uint32_t hi); /* one doubleword, 0 ok */
    void *ctx;
} bu_flash_t;

/* results (the bootloader reports them in TAMP BKP14) */
#define BU_NONE       0     /* no install record */
#define BU_INSTALLED  1     /* copied, checked, record cleared */
#define BU_SAME       2     /* the slot already held it: record cleared */
#define BU_REFUSED    3     /* staged image failed boot_check (code in bits 8..15) or is not the approved one */
#define BU_COPY_FAIL  4     /* copy did not read back: record kept, tried again at the next start */

int bu_run(const bu_flash_t *f, const uint8_t pub[60], uint32_t floor, uint32_t ram_lo, uint32_t ram_hi);
