/* =============================================================================
 * pqv_glue.inc: quantum-safe vault locks in the G0's register file (TEST image)
 * =============================================================================
 * 6 Dec 2026. Built only in env g0_pqv (-DFAV_PQV -DFAV_NO_EMBER), never in the
 * normal image. The lock logic is src/pqv.c (host-tested, harness/pqsb_split);
 * this file moves bytes, gates the door, fetches the seed through get_seed()
 * (spend PIN, latch checked and burned, as every Bitcoin signature) and keeps
 * the never-twice records. docs/PQSB_SPLIT.md.
 *
 * REGISTERS (exact length or dropped)
 *   0x26 PQV_IN   W 256  op 1 | level 1 (with 0x80: the lock with tags, 8 Dec 2026) | lock number u32 LE | request length u16 LE | request (up to 248)
 *   0x27 PQV_OUT  R      readable in SIG_READY from the offset last written:
 *                        "PQVO" | ver 1 | op | rc | length u16 LE | payload
 *                 W 2    the read offset, u16 LE (only in SIG_READY)
 * COMMAND 0x2B PQV (BTC door only; answers SIG_READY, the result is in PQV_OUT)
 *   op 0 PROBE   no seed: rc 0, payload "PQV1" (the ESP32 asks before it asks for a PIN)
 *   op 1 EXPORT  SEED_IN/ENT_IN: the public lock FVPL (src/pqv.h)
 *   op 2 OPEN    SEED_IN/ENT_IN + the request FVPS: every check of pqv_spend, the record written,
 *                then the openings FVPW
 *   rc: 0 ok | get_seed's codes (1..9, 0xE0..0xEF) | 0x80 + n for pqv error -n |
 *       0xC1 bad input | 0xC2 record page full | 0xC3 record write failed
 *
 * RECORDS: one 2 KB page at 0x0801D000, below the Emberwill pages, kept clear by
 * this image's size cap (118,784 bytes). "PQVREC01" then 48-byte records:
 *   "PQR2" | level | 0 0 0 | lock number u32 LE | SHA-256 of the opened request 32 | program, first 4 bytes
 *   A record belongs to (level, number, program): a wallet restored from other words has other programs, so
 *   the old wallet's records do not block it (audit V4). The program is read from the request before the
 *   seed is fetched; a request naming a program that is not the derived lock's is refused by pqv_spend.
 *   "PQR1" records (the first test image: txid, no program) match any program of their (level, number) and
 *   never a request hash (audit F1): those vaults stay refused. Never a second opening, only fewer.
 * written magic last, so a torn write is skipped; never erased once formatted.
 * ========================================================================== */
#if defined(FAV_U3)
#error "the vault test glue is for the G0 image only"
#endif
#include "pqv.h"

#define G0_REG_PQV_IN   0x26
#define G0_REG_PQV_OUT  0x27
#define G0_CMD_PQV      0x2B
#define PQV_IN_LEN      256u
#define PQV_OUT_MAX     (9u + PQV_EXPORT_MAX)
#define PQV_REC_PAGE    0x0801D000u   /* must be writable under the MPU: main.c mpu_init, g_mpu_srd 0x03 in this image */
#ifndef PQV_MAP                                  /* host tests map the page onto RAM */
#define PQV_MAP(a)      ((const uint8_t *)(uintptr_t)(a))
#endif
#define PQV_REC_LEN     48u
#define PQV_REC_SLOTS   ((2048u - 8u) / PQV_REC_LEN)

static uint8_t g_pqv_in[PQV_IN_LEN]; static volatile uint8_t g_pqv_in_valid = 0;
static uint8_t g_pqv_out[PQV_OUT_MAX]; static uint16_t g_pqv_out_len = 0; static volatile uint16_t g_pqv_off = 0;
static pqv_lock_t g_pqv_lock;

static void pqv_glue_wipe(void) {
    secure_wipe(g_pqv_in, sizeof g_pqv_in); g_pqv_in_valid = 0;
    secure_wipe(g_pqv_out, sizeof g_pqv_out); g_pqv_out_len = 0; g_pqv_off = 0;
    secure_wipe(&g_pqv_lock, sizeof g_pqv_lock);
}

/* ---- the record page */
static const uint8_t PQV_PAGE_MAGIC[8] = { 'P','Q','V','R','E','C','0','1' };
static int pqv_blank(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i] != 0xFF) return 0; return 1; }
static const uint8_t *pqv_page(void) { return PQV_MAP(PQV_REC_PAGE); }
/* 0 ready, -1 failed. Formats a blank page, or a page holding anything else (leftovers of an older,
 * larger image), once. */
static int pqv_page_ready(void) {
    const uint8_t *p = pqv_page();
    if (!memcmp(p, PQV_PAGE_MAGIC, 8)) return 0;
    if (!pqv_blank(p, 2048) && ks_pqv_erase() != 0) return -1;
    return ks_pqv_program(PQV_REC_PAGE, PQV_PAGE_MAGIC, 8) == 0 && !memcmp(p, PQV_PAGE_MAGIC, 8) ? 0 : -1;
}
/* The record of (level, number, program): 1 found (request hash copied), 0 not found. *free_slot: the first blank slot or -1. */
static int pqv_rec_find(uint8_t level, uint32_t index, const uint8_t prog[32], uint8_t req[32], int *free_slot) {
    const uint8_t *p = pqv_page() + 8;
    *free_slot = -1;
    for (unsigned i = 0; i < PQV_REC_SLOTS; i++, p += PQV_REC_LEN) {
        if (pqv_blank(p, PQV_REC_LEN)) { if (*free_slot < 0) *free_slot = (int)i; continue; }
        const int v1 = !memcmp(p, "PQR1", 4);
        if (!v1 && memcmp(p, "PQR2", 4)) continue;                /* a torn write: skipped, never reused */
        uint32_t ix = p[8] | (uint32_t)p[9] << 8 | (uint32_t)p[10] << 16 | (uint32_t)p[11] << 24;
        if (p[4] == level && ix == index && (v1 || !memcmp(p + 44, prog, 4))) { memcpy(req, p + 12, 32); return 1; }
    }
    return 0;
}
static int pqv_rec_write(int slot, uint8_t level, uint32_t index, const uint8_t prog[32], const uint8_t req[32]) {
    uint8_t r[PQV_REC_LEN] = {0};
    memcpy(r, "PQR2", 4); r[4] = level; memcpy(r + 44, prog, 4);
    r[8] = (uint8_t)index; r[9] = (uint8_t)(index >> 8); r[10] = (uint8_t)(index >> 16); r[11] = (uint8_t)(index >> 24);
    memcpy(r + 12, req, 32);
    uint32_t a = PQV_REC_PAGE + 8u + (uint32_t)slot * PQV_REC_LEN;
    if (ks_pqv_program(a + 8, r + 8, PQV_REC_LEN - 8) != 0) return -1;   /* the body first */
    if (ks_pqv_program(a, r, 8) != 0) return -1;                         /* then the magic */
    return memcmp(PQV_MAP(a), r, PQV_REC_LEN) ? -1 : 0;
}

static void pqv_out(uint8_t op, uint8_t rc, const uint8_t *p, size_t n) {
    memcpy(g_pqv_out, "PQVO", 4); g_pqv_out[4] = 1; g_pqv_out[5] = op; g_pqv_out[6] = rc;
    g_pqv_out[7] = (uint8_t)n; g_pqv_out[8] = (uint8_t)(n >> 8);
    if (p && n && p != g_pqv_out + 9) memcpy(g_pqv_out + 9, p, n);
    g_pqv_out_len = (uint16_t)(9 + n); g_pqv_off = 0;
}

static int do_pqv(void) {
    secure_wipe(g_pqv_out, sizeof g_pqv_out); g_pqv_out_len = 0; g_pqv_off = 0;
    pqv_stage = 1;
    if (!g_pqv_in_valid) { pqv_out(0xFF, 0xC1, NULL, 0); return 0; }
    const uint8_t op = g_pqv_in[0], level = g_pqv_in[1];
    const uint32_t index = g_pqv_in[2] | (uint32_t)g_pqv_in[3] << 8 | (uint32_t)g_pqv_in[4] << 16 | (uint32_t)g_pqv_in[5] << 24;
    const size_t rl = g_pqv_in[6] | (size_t)g_pqv_in[7] << 8;
    if (op == 0) { pqv_out(0, 0, (const uint8_t *)"PQV1", 4); return 0; }
    uint8_t D[PQV_H_MAX];
    if ((op != 1 && op != 2) || !pqv_layout(level, D) || (level & 0x7F) == PQV_LEVEL_TEST || rl > PQV_IN_LEN - 8 || (op == 2 && rl < 42)) {
        pqv_out(op, 0xC1, NULL, 0); return 0;
    }
    /* OPEN: the record is checked before the seed is fetched, so a full page costs no PIN burn */
    pqv_record_t rec = {0}; int slot = -1, had = 0;
    if (op == 2) {
        if (pqv_page_ready() != 0) { pqv_out(op, 0xC3, NULL, 0); return 0; }
        had = pqv_rec_find(level, index, g_pqv_in + 8 + 10, rec.req, &slot);   /* the request's program */
        rec.used = (uint8_t)had;
        if (!had && slot < 0) { pqv_out(op, 0xC2, NULL, 0); return 0; }
    }
    pqv_stage = 2;
    uint8_t seed[64]; int step = 0; uint8_t d[8] = {0};
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { secure_wipe(seed, 64); pqv_out(op, gr, NULL, 0); return 0; } }
    pqv_stage = 3;
    int rc = pqv_derive(g_ctx, seed, index, level, &g_pqv_lock);
    secure_wipe(seed, 64);
    if (rc != PQV_OK) { secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); pqv_out(op, (uint8_t)(0x80 - rc), NULL, 0); return 0; }
    if (op == 1) {
        size_t n = pqv_export(&g_pqv_lock, g_pqv_out + 9, PQV_EXPORT_MAX);
        secure_wipe(&g_pqv_lock, sizeof g_pqv_lock);
        pqv_out(op, n ? 0 : 0xC1, g_pqv_out + 9, n);
        return 0;
    }
    size_t n = 0; pqv_summary_t sum;
    rc = pqv_spend(g_ctx, &g_pqv_lock, g_pqv_in + 8, rl, 1, &rec, &sum, g_pqv_out + 9, PQV_OUT_MAX - 9, &n);
    secure_wipe(&g_pqv_lock, sizeof g_pqv_lock);
    if (rc != PQV_OK) { secure_wipe(g_pqv_out, sizeof g_pqv_out); pqv_out(op, (uint8_t)(0x80 - rc), NULL, 0); return 0; }
    /* the record before anything leaves: a first opening writes it, the same request again finds it.
     * pqv_spend accepted, so the request's program is the derived lock's */
    if (!had && pqv_rec_write(slot, level, index, g_pqv_in + 8 + 10, rec.req) != 0) { secure_wipe(g_pqv_out, sizeof g_pqv_out); pqv_out(op, 0xC3, NULL, 0); return 0; }
    pqv_stage = 21;
    pqv_out(op, 0, g_pqv_out + 9, n);
    pqv_stage = 22;
    return 0;
}

/* ISR side: PQV_IN (exact length, while accepting), PQV_OUT's offset (2 bytes, in SIG_READY). 1 = handled. */
static int pqv_commit_write(uint8_t reg, const uint8_t *p, size_t plen) {
    if (reg == G0_REG_PQV_IN) { if (plen == PQV_IN_LEN && accepting()) { memcpy(g_pqv_in, p, PQV_IN_LEN); g_pqv_in_valid = 1; } return 1; }
    if (reg == G0_REG_PQV_OUT) {
        if (plen == 2 && g_status == G0_ST_SIG_READY) { uint16_t o = (uint16_t)(p[0] | p[1] << 8); g_pqv_off = (o <= g_pqv_out_len) ? o : g_pqv_out_len; }
        return 1;
    }
    return 0;
}
static const uint8_t *pqv_tx_byte(uint16_t idx) {
    /* while a command runs: byte 0 is how far it has got (pqv_stage, bench diagnosis); nothing else is readable */
    if (g_status == G0_ST_BUSY) return idx == 0 ? (const uint8_t *)(uintptr_t)&pqv_stage : NULL;
    uint32_t at = (uint32_t)g_pqv_off + idx;
    return (g_status == G0_ST_SIG_READY && at < g_pqv_out_len) ? &g_pqv_out[at] : NULL;
}
