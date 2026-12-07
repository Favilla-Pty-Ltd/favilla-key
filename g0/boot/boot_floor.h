/* =============================================================================
 * boot_floor.h: the anti-rollback floor, kept by the bootloader alone
 * =============================================================================
 * "The lowest version allowed to boot." It lives in one 4 KB flash page that
 * TrustZone makes secure and the hide protection (HDP) closes before the
 * firmware starts, so only the bootloader can ever read or change it.
 *
 * The page is an append-only log of 8-byte records, never erased:
 *     u32 floor (LE) || u32 ~floor (LE)
 * The floor is the highest valid record. An erased slot (all 0xFF) is free; a
 * torn or damaged slot is skipped and never reused. A raise appends one
 * record, so a power cut leaves either the old floor or the new one. 512
 * slots: one raise per security fix, for the life of the KEY.
 * ========================================================================== */
#pragma once
#include <stdint.h>

#define BF_SLOTS 512u

typedef struct {
    /* read slot i into lo/hi; return 0 if the read hit an ECC error (torn) */
    int (*read)(void *ctx, uint32_t slot, uint32_t *lo, uint32_t *hi);
    /* program slot i (one doubleword); return 0 on success */
    int (*prog)(void *ctx, uint32_t slot, uint32_t lo, uint32_t hi);
    void *ctx;
} bf_flash_t;

/* The current floor (0 if none). *free_slot = the first erased slot after
 * every used one, or BF_SLOTS if the page is full. */
uint32_t bf_read(const bf_flash_t *f, uint32_t *free_slot);

/* Raise the floor to want, if want is higher. 0 = done or nothing to do,
 * -1 = the page is full, -2 = the write did not read back. */
int bf_raise(const bf_flash_t *f, uint32_t want);
