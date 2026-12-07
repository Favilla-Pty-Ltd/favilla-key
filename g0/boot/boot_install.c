/* boot_install.c: see boot_install.h and boot_image.h */
#include "boot_install.h"
#include "boot_image.h"
#include <string.h>

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

/* clear the record first, then the staged header: a power cut between the two
 * leaves a staged image with no record, which is never installed */
static void cleanup(const bu_flash_t *f) {
    f->erase(f->ctx, BI_CTRL_ADDR);
    f->erase(f->ctx, BI_STAGE_ADDR);
}

int bu_run(const bu_flash_t *f, const uint8_t pub[60], uint32_t floor, uint32_t ram_lo, uint32_t ram_hi) {
    const uint8_t *c = f->ctrl;
    if (le32(c) != BI_INST_MAGIC || le32(c + 40) != ~BI_INST_MAGIC || le32(c + 44) != 0) return BU_NONE;
    uint8_t m[32]; uint32_t ver = 0;
    const int rc = boot_check(f->stage, BI_SLOT_ADDR, pub, floor, ram_lo, ram_hi, m, &ver, 0);
    if (rc != BI_OK || ver != le32(c + 4) || memcmp(m, c + 8, 32) != 0) {
        cleanup(f);
        return BU_REFUSED | ((rc ? rc : 0x10) << 8);       /* 0x10: a good image, but not the one the owner approved */
    }
    const uint32_t len = le32(f->stage + 12), sl = le32(f->stage + 16);
    const uint32_t total = (BI_IMAGE_OFF + ((len + 15u) & ~15u) + sl + 7u) & ~7u;   /* boot_check kept this inside the slot */
    if (memcmp(f->active, f->stage, total) == 0) { cleanup(f); return BU_SAME; }
    for (uint32_t a = 0; a < total; a += BI_PAGE)
        if (f->erase(f->ctx, BI_SLOT_ADDR + a)) return BU_COPY_FAIL;
    for (uint32_t a = 0; a < total; a += 8) {
        const uint32_t lo = le32(f->stage + a), hi = le32(f->stage + a + 4);
        if (lo == 0xFFFFFFFFu && hi == 0xFFFFFFFFu) continue;            /* already erased */
        if (f->prog(f->ctx, BI_SLOT_ADDR + a, lo, hi)) return BU_COPY_FAIL;
    }
    if (memcmp(f->active, f->stage, total) != 0) return BU_COPY_FAIL;
    cleanup(f);
    return BU_INSTALLED;
}
