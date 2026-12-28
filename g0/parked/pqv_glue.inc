/* =============================================================================
 * pqv_glue.inc: quantum-safe vault locks in the G0's register file (TEST image)
 * =============================================================================
 * 6 Dec 2026. Built only in env g0_pqv (-DFAV_PQV -DFAV_NO_EMBER), never in the
 * normal image. The lock logic is parked/pqv.c (host-tested, harness/pqsb_split);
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
 *   op 1 EXPORT  SEED_IN/ENT_IN: the public lock FVPL (parked/pqv.h)
 *   op 2 OPEN    SEED_IN/ENT_IN + the request FVPS: every check of pqv_spend, the record written,
 *                then the openings FVPW
 *   The strong option (10 Dec 2026, docs/PQSB_SPLIT.md 13), a vault that opens only for a payment approved first:
 *   op 4 EXPORT_STRONG  as op 1, the strong vault of that number (FVPL version 2)
 *   op 3 APPROVE        the request is: program 32 | prev txid 32 | vout u32 | amount u64 (the coin, proven by the
 *                       ESP32 from the deposit) | value u64 | spk_len | spk (the one recipient) | change 1 |
 *                       [change amount u64 [| spk_len | spk]]  (change 0 none, 1 into the next strong vault, 2 to that
 *                       script). SEED_IN/ENT_IN. The approval is recorded, then: nonce 32 [| the change vault's FVPL]
 *                       (12 Dec 2026, review on PQSB issue 7: the coin is in the approval hash and so in the nonce)
 *   op 5 OPEN_STRONG    as op 2 for a strong vault: only a payment that was approved, with its nonce last,
 *                       found inside the room
 *   rc: 0 ok | get_seed's codes (1..9, 0xE0..0xEF) | 0x80 + n for pqv error -n |
 *       0xC1 bad input | 0xC2 record page full | 0xC3 record write failed | 0xC4 another payment already approved
 *
 * RECORDS: one 2 KB page at 0x0801D000, below the Emberwill pages, kept clear by
 * this image's size cap (118,784 bytes). "PQVREC01" then 48-byte records:
 *   "PQR2" | level | 0 0 0 | lock number u32 LE | SHA-256 of the opened request 32 | program, first 4 bytes
 *   A record belongs to (level, number, program): a wallet restored from other words has other programs, so
 *   the old wallet's records do not block it (audit V4). The program is read from the request before the
 *   seed is fetched; a request naming a program that is not the derived lock's is refused by pqv_spend.
 *   "PQA2" | level | 0 0 0 | lock number u32 LE | approval hash 32 (pqv_appr_hash: outputs and coin) | program, first 4:
 *   the approval of a strong vault: ONE a vault (12 Dec 2026, review on PQSB issue 7: each approved payment is another
 *   room of answers); the same payment again uses its record. "PQA1" records (10 Dec, outputs only, up to three a
 *   vault) are no longer read: their nonces are not this image's, so they can never be opened, and they keep nothing.
 *   "PQR1" records (the first test image: txid, no program) match any program of their (level, number) and
 *   never a request hash (audit F1): those vaults stay refused. Never a second opening, only fewer.
 * written magic last, so a torn write is skipped; never erased once formatted.
 * ROOM (11 Dec 2026): 42 records. A plain opening takes one; a strong vault takes one for each approval and one for
 * its opening, and the opening's record is kept for it from its first approval (pqv_page_room). Op 6 reports the page:
 * records in all, blank, kept. A strong payment approved once therefore costs two: 21 in the page's life.
 * ========================================================================== */
#if defined(FAV_U3)
#error "the vault test glue is for the G0 image only"
#endif
#include "pqv.h"

#define G0_REG_PQV_IN   0x26
#define G0_REG_PQV_OUT  0x27
#define G0_CMD_PQV      0x2B
#define PQV_IN_LEN      256u
#define PQV_OUT_MAX     (9u + 32u + PQV_EXPORT_MAX)
#define PQV_REC_PAGE    0x0801D000u   /* must be writable under the MPU: main.c mpu_init, g_mpu_srd 0x03 in this image */
#ifndef PQV_PAGES
#define PQV_PAGES       3u            /* 13 Dec 2026: 0x0801D000, D800 and E000 (Emberwill's pages, free in this image;
                                       * the PIN try log has E800). Each page carries its own magic. */
#endif
#define PQV_PAGE_ADDR(k) (PQV_REC_PAGE + (uint32_t)(k) * 0x800u)
#ifndef PQV_MAP                                  /* host tests map the page onto RAM */
#define PQV_MAP(a)      ((const uint8_t *)(uintptr_t)(a))
#endif
#define PQV_REC_LEN     48u
#define PQV_REC_SLOTS   ((2048u - 8u) / PQV_REC_LEN)          /* 42 a page */
#define PQV_REC_TOTAL   (PQV_PAGES * PQV_REC_SLOTS)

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
/* Record i of PQV_REC_TOTAL, across the pages. A page whose magic is not written reads as blank records. */
static uint32_t pqv_rec_addr(unsigned i) { return PQV_PAGE_ADDR(i / PQV_REC_SLOTS) + 8u + (uint32_t)(i % PQV_REC_SLOTS) * PQV_REC_LEN; }
static const uint8_t *pqv_rec(unsigned i) { return PQV_MAP(pqv_rec_addr(i)); }
static int pqv_page_fmt(unsigned k) { return !memcmp(PQV_MAP(PQV_PAGE_ADDR(k)), PQV_PAGE_MAGIC, 8); }
/* 0 ready, -1 failed. Formats each blank page, or a page holding anything else (leftovers of an older,
 * larger image, or Emberwill's pages from the normal image), once. */
static int pqv_page_ready(void) {
    for (unsigned k = 0; k < PQV_PAGES; k++) {
        const uint8_t *p = PQV_MAP(PQV_PAGE_ADDR(k));
        if (pqv_page_fmt(k)) continue;
        if (!pqv_blank(p, 2048) && ks_pqv_erase_page(PQV_PAGE_ADDR(k)) != 0) return -1;
        if (ks_pqv_program(PQV_PAGE_ADDR(k), PQV_PAGE_MAGIC, 8) != 0 || !pqv_page_fmt(k)) return -1;
    }
    return 0;
}
/* The record of (level, number, program): 1 found (request hash copied), 0 not found. *free_slot: the first blank slot or -1. */
static int pqv_rec_find(uint8_t level, uint32_t index, const uint8_t prog[32], uint8_t req[32], int *free_slot) {
    *free_slot = -1;
    for (unsigned i = 0; i < PQV_REC_TOTAL; i++) {
        const uint8_t *p = pqv_rec(i);
        if (pqv_blank(p, PQV_REC_LEN)) { if (*free_slot < 0) *free_slot = (int)i; continue; }
        const int v1 = !memcmp(p, "PQR1", 4);
        if (!v1 && memcmp(p, "PQR2", 4)) continue;                /* a torn write: skipped, never reused */
        uint32_t ix = p[8] | (uint32_t)p[9] << 8 | (uint32_t)p[10] << 16 | (uint32_t)p[11] << 24;
        if (p[4] == level && ix == index && (v1 || !memcmp(p + 44, prog, 4))) { memcpy(req, p + 12, 32); return 1; }
    }
    return 0;
}
/* The approvals of a strong vault: how many, and 1 in *has if `hash` is among them. *free_slot as above. */
static int pqv_appr_count(uint8_t level, uint32_t index, const uint8_t prog[32], const uint8_t hash[32], int *has, int *free_slot) {
    int n = 0;
    *free_slot = -1; *has = 0;
    for (unsigned i = 0; i < PQV_REC_TOTAL; i++) {
        const uint8_t *p = pqv_rec(i);
        if (pqv_blank(p, PQV_REC_LEN)) { if (*free_slot < 0) *free_slot = (int)i; continue; }
        if (memcmp(p, "PQA2", 4)) continue;
        uint32_t ix = p[8] | (uint32_t)p[9] << 8 | (uint32_t)p[10] << 16 | (uint32_t)p[11] << 24;
        if (p[4] == level && ix == index && !memcmp(p + 44, prog, 4)) { n++; if (!memcmp(p + 12, hash, 32)) *has = 1; }
    }
    return n;
}
/* The page's room (11 Dec 2026): blank records, and the openings still owed. A strong vault with an approval and no
 * opening yet needs one more record to be opened, and that record is kept for it: nothing else may take it, or the
 * vault could be approved and then never opened on this KEY. A page not formatted yet counts as all blank. */
static int pqv_rec_same(const uint8_t *a, const uint8_t *b) { return a[4] == b[4] && !memcmp(a + 8, b + 8, 4) && !memcmp(a + 44, b + 44, 4); }
static void pqv_page_room(int *blank, int *owed) {
    *blank = 0; *owed = 0;
    for (unsigned i = 0; i < PQV_REC_TOTAL; i++) {
        if (!pqv_page_fmt(i / PQV_REC_SLOTS)) { (*blank)++; continue; }   /* a page not formatted yet: all blank */
        const uint8_t *p = pqv_rec(i);
        if (pqv_blank(p, PQV_REC_LEN)) { (*blank)++; continue; }
        if (memcmp(p, "PQA2", 4)) continue;
        int first = 1, opened = 0;
        for (unsigned j = 0; j < PQV_REC_TOTAL; j++) {
            if (!pqv_page_fmt(j / PQV_REC_SLOTS)) continue;
            const uint8_t *r = pqv_rec(j);
            if (j < i && !memcmp(r, "PQA2", 4) && pqv_rec_same(r, p)) first = 0;
            if (!memcmp(r, "PQR2", 4) && pqv_rec_same(r, p)) opened = 1;
            if (!memcmp(r, "PQR1", 4) && r[4] == p[4] && !memcmp(r + 8, p + 8, 4)) opened = 1;
        }
        if (first && !opened) (*owed)++;
    }
}
static int pqv_rec_write_as(const char *magic, int slot, uint8_t level, uint32_t index, const uint8_t prog[32], const uint8_t req[32]);
static int pqv_rec_write(int slot, uint8_t level, uint32_t index, const uint8_t prog[32], const uint8_t req[32]) { return pqv_rec_write_as("PQR2", slot, level, index, prog, req); }
static int pqv_rec_write_as(const char *magic, int slot, uint8_t level, uint32_t index, const uint8_t prog[32], const uint8_t req[32]) {
    uint8_t r[PQV_REC_LEN] = {0};
    memcpy(r, magic, 4); r[4] = level; memcpy(r + 44, prog, 4);
    r[8] = (uint8_t)index; r[9] = (uint8_t)(index >> 8); r[10] = (uint8_t)(index >> 16); r[11] = (uint8_t)(index >> 24);
    memcpy(r + 12, req, 32);
    uint32_t a = pqv_rec_addr((unsigned)slot);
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

/* APPROVE (op 3): a payment of a strong vault, before any search. The recipient and the change are hashed as the
 * spend will carry them, the approval is recorded, and the payment's nonce is returned, with the public lock of the
 * next strong vault when the change goes there. Nothing is recorded for a vault that is already opened. */
#define PQV_APPR_MAX 3   /* 13 Dec 2026 (the owner): a 2nd and 3rd approval, each confirmed on the KEY (op 7) */
static int do_pqv_approve(uint8_t level, uint32_t index, size_t rl, int more) {
    const uint8_t op = more ? 7 : 3, *q = g_pqv_in + 8; size_t k = 32;
    uint8_t outs[2 * 43]; size_t on = 0, sl;
    if (k + 44 > rl) goto bad;
    const uint8_t *cprev = q + 32;               /* the coin: prev txid 32 | vout u32 | amount u64 */
    const uint32_t cvout = q[64] | (uint32_t)q[65] << 8 | (uint32_t)q[66] << 16 | (uint32_t)q[67] << 24;
    uint64_t camount = 0; for (int i = 7; i >= 0; i--) camount = camount << 8 | q[68 + i];
    if (!camount) goto bad;
    k += 44;
    if (k + 9 > rl) goto bad;
    sl = q[k + 8]; if (sl > 34 || k + 9 + sl + 1 > rl) goto bad;
    { int zero = 1; for (int i = 0; i < 8; i++) if (q[k + i]) zero = 0; if (zero) goto bad; }
    memcpy(outs, q + k, 9 + sl); on = 9 + sl; k += 9 + sl;
    const uint8_t change = q[k++]; const uint8_t *camt = q + k, *cspk = NULL; size_t csl = 0;
    if (change > 2) goto bad;
    if (change) { if (k + 8 > rl) goto bad; k += 8; { int zero = 1; for (int i = 0; i < 8; i++) if (camt[i]) zero = 0; if (zero) goto bad; } }
    if (change == 2) { if (k + 1 > rl) goto bad; csl = q[k++]; if (csl > 34 || k + csl > rl) goto bad; cspk = q + k; k += csl; }
    if (k != rl) goto bad;
    if (pqv_page_ready() != 0) { pqv_out(op, 0xC3, NULL, 0); return 0; }
    { uint8_t rq[32]; int fs; if (pqv_rec_find(level, index, q, rq, &fs)) { pqv_out(op, (uint8_t)(0x80 - PQV_E_TWICE), NULL, 0); return 0; } }
    pqv_stage = 2;
    uint8_t seed[64], nkey[32], prog[32]; int step = 0; uint8_t d[8] = {0};
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { secure_wipe(seed, 64); pqv_out(op, gr, NULL, 0); return 0; } }
    pqv_stage = 3;
    int rc = pqv_derive_kind(g_ctx, seed, index, level, 1, &g_pqv_lock);
    if (rc == PQV_OK && memcmp(g_pqv_lock.program, q, 32)) rc = PQV_E_LOCK;
    size_t fl = 0;
    if (rc == PQV_OK) {
        memcpy(nkey, g_pqv_lock.nkey, 32); memcpy(prog, g_pqv_lock.program, 32);
        if (change == 1) {                      /* the change vault: the next strong vault, its public lock sent back */
            rc = pqv_derive_kind(g_ctx, seed, index + 1, level, 1, &g_pqv_lock);
            if (rc == PQV_OK) { fl = pqv_export(&g_pqv_lock, g_pqv_out + 9 + 32, PQV_EXPORT_MAX); if (!fl) rc = PQV_E_INTERNAL; }
            if (rc == PQV_OK) { memcpy(outs + on, camt, 8); outs[on + 8] = 34; outs[on + 9] = 0x00; outs[on + 10] = 0x20; memcpy(outs + on + 11, g_pqv_lock.program, 32); on += 43; }
        } else if (change == 2) { memcpy(outs + on, camt, 8); outs[on + 8] = (uint8_t)csl; memcpy(outs + on + 9, cspk, csl); on += 9 + csl; }
    }
    secure_wipe(seed, 64);
    if (rc != PQV_OK) { secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); secure_wipe(nkey, 32); secure_wipe(g_pqv_out, sizeof g_pqv_out); pqv_out(op, (uint8_t)(0x80 - rc), NULL, 0); return 0; }
    uint8_t oh[32]; int has = 0, slot = -1;
    pqv_appr_hash(outs, on, cprev, cvout, camount, oh);
    const int n = pqv_appr_count(level, index, prog, oh, &has, &slot);
    uint8_t wrc = 0;
    int blank = 0, owed = 0; pqv_page_room(&blank, &owed);
    /* The same payment again is answered from its record. Another payment: refused by op 3 (0xC4), so the KEY can
     * warn; taken by op 7, which the KEY sends only after the owner held ENTER on that warning, up to PQV_APPR_MAX
     * (0xC5). A first approval needs two records beyond those kept for other vaults (this one, and the opening to
     * come); a further one only its own, since the opening is already kept for this vault. */
    if (!has) {
        if (n >= 1 && !more) wrc = 0xC4;
        else if (n >= (int)PQV_APPR_MAX) wrc = 0xC5;
        else if (slot < 0 || blank - owed < (n ? 1 : 2)) wrc = 0xC2;
        else if (pqv_rec_write_as("PQA2", slot, level, index, prog, oh) != 0) wrc = 0xC3;
    }
    if (wrc) { secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); secure_wipe(nkey, 32); secure_wipe(g_pqv_out, sizeof g_pqv_out); pqv_out(op, wrc, NULL, 0); return 0; }
    memcpy(g_pqv_lock.nkey, nkey, 32); memcpy(g_pqv_lock.program, prog, 32);      /* the nonce is the spent vault's, not the change vault's */
    pqv_nonce(&g_pqv_lock, oh, g_pqv_out + 9);
    secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); secure_wipe(nkey, 32);
    pqv_stage = 21;
    pqv_out(op, 0, g_pqv_out + 9, 32 + fl);
    pqv_stage = 22;
    return 0;
bad:
    pqv_out(op, 0xC1, NULL, 0); return 0;
}

static int do_pqv(void) {
    secure_wipe(g_pqv_out, sizeof g_pqv_out); g_pqv_out_len = 0; g_pqv_off = 0;
    pqv_stage = 1;
    if (!g_pqv_in_valid) { pqv_out(0xFF, 0xC1, NULL, 0); return 0; }
    const uint8_t op = g_pqv_in[0], level = g_pqv_in[1];
    const uint32_t index = g_pqv_in[2] | (uint32_t)g_pqv_in[3] << 8 | (uint32_t)g_pqv_in[4] << 16 | (uint32_t)g_pqv_in[5] << 24;
    const size_t rl = g_pqv_in[6] | (size_t)g_pqv_in[7] << 8;
    if (op == 0) { pqv_out(0, 0, (const uint8_t *)"PQV1", 4); return 0; }
    if (op == 6) {                              /* ROOM: the records in all, blank, and kept for approved vaults. No seed, nothing secret. */
        int blank = 0, owed = 0; pqv_page_room(&blank, &owed);
        const uint8_t r[3] = { (uint8_t)PQV_REC_TOTAL, (uint8_t)blank, (uint8_t)owed };
        pqv_out(6, 0, r, 3); return 0;
    }
    uint8_t D[PQV_H_MAX];
    const int strong = (op >= 3 && op <= 5) || op == 7;
    if (op < 1 || (op > 5 && op != 7) || !pqv_layout(level, D) || (level & 0x7F) == PQV_LEVEL_TEST || rl > PQV_IN_LEN - 8 || ((op == 2 || op == 5) && rl < 42)
        || (strong && !(level & PQV_TAGS)) || ((op == 3 || op == 7) && rl < 32 + 44 + 9 + 22 + 1)) {
        pqv_out(op, 0xC1, NULL, 0); return 0;
    }
    if (op == 3 || op == 7) return do_pqv_approve(level, index, rl, op == 7);
    /* OPEN: the record is checked before the seed is fetched, so a full page costs no PIN burn */
    pqv_record_t rec = {0}; int slot = -1, had = 0;
    if (op == 2 || op == 5) {
        if (pqv_page_ready() != 0) { pqv_out(op, 0xC3, NULL, 0); return 0; }
        had = pqv_rec_find(level, index, g_pqv_in + 8 + 10, rec.req, &slot);   /* the request's program */
        rec.used = (uint8_t)had;
        int blank = 0, owed = 0; pqv_page_room(&blank, &owed);
        /* a plain vault's opening may not take a record kept for an approved strong vault; a strong vault's uses its own */
        if (!had && (slot < 0 || (op == 2 && blank - owed < 1))) { pqv_out(op, 0xC2, NULL, 0); return 0; }
    }
    pqv_stage = 2;
    uint8_t seed[64]; int step = 0; uint8_t d[8] = {0};
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { secure_wipe(seed, 64); pqv_out(op, gr, NULL, 0); return 0; } }
    pqv_stage = 3;
    int rc = pqv_derive_kind(g_ctx, seed, index, level, strong, &g_pqv_lock);
    secure_wipe(seed, 64);
    if (rc != PQV_OK) { secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); pqv_out(op, (uint8_t)(0x80 - rc), NULL, 0); return 0; }
    if (op == 5) {                              /* a strong vault: only an approved payment, with its nonce, inside the room */
        uint8_t oh[32]; int has = 0, fs = -1;
        /* the approval is looked up before the nonce is worked out (review on PQSB issue 7): the keyed nonce is
         * only ever computed for a payment the owner approved, so a refusal never shows anything about it */
        rc = pqv_strong_hash(&g_pqv_lock, g_pqv_in + 8, rl, oh);
        if (rc == PQV_OK) { pqv_appr_count(level, index, g_pqv_lock.program, oh, &has, &fs); if (!has) rc = PQV_E_APPROVAL; }
        if (rc == PQV_OK) rc = pqv_strong_check(&g_pqv_lock, g_pqv_in + 8, rl, oh);
        if (rc != PQV_OK) { secure_wipe(&g_pqv_lock, sizeof g_pqv_lock); pqv_out(op, (uint8_t)(0x80 - rc), NULL, 0); return 0; }
    }
    if (op == 1 || op == 4) {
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
