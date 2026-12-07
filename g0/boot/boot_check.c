/* boot_check.c: decide whether the image in the slot may run. Portable (the
 * bootloader runs it on the U375; tests/run_boot.sh runs it on a host). */
#include "boot_image.h"
#include "lms_verify.h"
#include "sha256.h"
#include <string.h>

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

int boot_check(const uint8_t *slot, uint32_t slot_addr, const uint8_t pub[60], uint32_t min_ver,
               uint32_t ram_lo, uint32_t ram_hi, uint8_t measured[32], uint32_t *fw_ver, uint32_t *floor_req) {
    memset(measured, 0, 32);
    if (fw_ver) *fw_ver = 0;
    if (floor_req) *floor_req = 0;
    const uint8_t *h = slot;
    if (le32(h + 4 * BI_H_MAGIC) != BI_MAGIC) return BI_E_MAGIC;
    if (le32(h + 4 * BI_H_HDRVER) != BI_HDR_VER) return BI_E_HDR;
    for (uint32_t i = 6; i < 16; i++) if (le32(h + 4 * i)) return BI_E_HDR;
    for (uint32_t i = BI_HDR_LEN; i < BI_IMAGE_OFF; i++) if (h[i]) return BI_E_HDR;
    const uint32_t ver = le32(h + 4 * BI_H_FWVER), len = le32(h + 4 * BI_H_LEN), sl = le32(h + 4 * BI_H_SIGLEN);
    if (fw_ver) *fw_ver = ver;
    if (le32(h + 4 * BI_H_FLOOR) > ver) return BI_E_HDR;    /* an image may not ask for a floor above itself */
    if (len < BI_IMAGE_MIN || len > BI_SLOT_SIZE || sl == 0 || sl > BI_SIG_MAX) return BI_E_LEN;
    const uint32_t sig_off = BI_IMAGE_OFF + ((len + 15u) & ~15u);
    if (sig_off > BI_SLOT_SIZE || sl > BI_SLOT_SIZE - sig_off) return BI_E_LEN;
    {   sha256_ctx c; sha256_init(&c);
        sha256_update(&c, (const uint8_t *)BI_LABEL, sizeof(BI_LABEL) - 1);
        sha256_update(&c, h, BI_HDR_LEN);
        sha256_update(&c, slot + BI_IMAGE_OFF, len);
        sha256_final(&c, measured); }
    if (ver < min_ver) return BI_E_ROLLBACK;
    if (hss_verify(pub, 60, measured, 32, slot + sig_off, sl) != 1) return BI_E_SIG;
    {   /* the signed image's own vector table: a stack in SRAM, a reset handler inside the image, Thumb */
        const uint32_t sp = le32(slot + BI_IMAGE_OFF), pc = le32(slot + BI_IMAGE_OFF + 4);
        const uint32_t lo = slot_addr + BI_IMAGE_OFF, hi = lo + len;
        if (sp < ram_lo || sp > ram_hi || (sp & 7u)) return BI_E_VECTORS;
        if (!(pc & 1u) || (pc & ~1u) < lo + 8u || (pc & ~1u) >= hi) return BI_E_VECTORS;
    }
    if (floor_req) *floor_req = le32(h + 4 * BI_H_FLOOR);   /* only handed out for an image that passed everything */
    return BI_OK;
}
