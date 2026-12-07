/* boot_floor.c: see boot_floor.h */
#include "boot_floor.h"

static int erased(uint32_t lo, uint32_t hi) { return lo == 0xFFFFFFFFu && hi == 0xFFFFFFFFu; }
static int valid(uint32_t lo, uint32_t hi) { return hi == ~lo && !erased(lo, hi); }

uint32_t bf_read(const bf_flash_t *f, uint32_t *free_slot) {
    uint32_t floor = 0, next = 0;
    for (uint32_t i = 0; i < BF_SLOTS; i++) {
        uint32_t lo = 0, hi = 0;
        const int ok = f->read(f->ctx, i, &lo, &hi);
        if (ok && erased(lo, hi)) continue;            /* free (a later slot may still be used) */
        next = i + 1;                                  /* used, valid or not: never written again */
        if (ok && valid(lo, hi) && lo > floor) floor = lo;
    }
    if (free_slot) *free_slot = next;
    return floor;
}

int bf_raise(const bf_flash_t *f, uint32_t want) {
    uint32_t slot;
    if (want <= bf_read(f, &slot)) return 0;
    for (; slot < BF_SLOTS; slot++) {
        uint32_t lo = 0, hi = 0;
        if (!f->read(f->ctx, slot, &lo, &hi) || !erased(lo, hi)) continue;
        if (f->prog(f->ctx, slot, want, ~want) == 0 && bf_read(f, 0) >= want) return 0;
        /* a failed write leaves a used slot; try the next one */
    }
    return bf_read(f, 0) >= want ? 0 : -1;
}
