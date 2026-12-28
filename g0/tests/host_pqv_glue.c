/* host_pqv_glue.c: the vault TEST image's command layer (parked/pqv_glue.inc) on the host, with the
 * record page on RAM behaving as NOR flash (a byte is programmed once, from 0xFF), get_seed()
 * mocked, and the requests the phone made (harness/pqsb_split/test_e2e.py passes the files).
 *
 *   host_pqv_glue SEEDHEX LOCK.bin ANSWER.bin REQ_A.bin REQ_B.bin
 *     LOCK: host_pqv's export of lock 7 at level 64; ANSWER: host_pqv's openings for REQ_A;
 *     REQ_B: another spend of the same lock. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "secp256k1.h"
#include "sha256.h"

void secp256k1_default_illegal_callback_fn(const char *m, void *d) { (void)d; printf("ILLEGAL: %s\n", m); abort(); }
void secp256k1_default_error_callback_fn(const char *m, void *d) { (void)d; printf("ERROR: %s\n", m); abort(); }

/* ---- what main.c gives the glue */
#define G0_ST_SIG_READY 0x03
#define G0_ST_BUSY 0x02
static volatile uint8_t g_status = 0;
static secp256k1_context *g_ctx;
static void secure_wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }
static int accepting(void) { return 1; }
static uint8_t s_seed[64], s_seed_rc = 0; static int s_seed_calls = 0;
static uint8_t get_seed(uint8_t seed[64], int *step, uint8_t d[8]) {
    (void)step; (void)d; s_seed_calls++;
    if (s_seed_rc) return s_seed_rc;
    memcpy(seed, s_seed, 64); return 0;
}
/* ---- the record page as NOR flash */
#ifndef PQV_PAGES
#define PQV_PAGES 1u   /* the single-page checks below; run_pqv.sh also builds this with 3 (multipage()) */
#endif
static uint8_t fake[2048 * PQV_PAGES]; static int fail_program = 0, erases = 0;
#define PQV_MAP(a) (fake + ((uint32_t)(a) - 0x0801D000u))
static int ks_pqv_erase_page(uint32_t addr) {
    if (addr < 0x0801D000u || addr >= 0x0801D000u + sizeof fake || (addr & 2047u)) return -1;
    memset(fake + (addr - 0x0801D000u), 0xFF, 2048); erases++; return 0;
}
static int ks_pqv_program(uint32_t addr, const uint8_t *d, size_t n) {
    if (fail_program) return -1;
    if (addr < 0x0801D000u || addr + n > 0x0801D000u + sizeof fake || (addr & 7u) || (n & 7u)) return -1;
    uint8_t *p = fake + (addr - 0x0801D000u);
    for (size_t i = 0; i < n; i++) { if (p[i] != 0xFF) return -1; p[i] = d[i]; }   /* programmed once */
    return 0;
}
#include "pqv_glue.inc"

static int fails;
#define CHECK(c, msg) do { if (c) printf("  ok   %s\n", msg); else { printf("  FAIL %s\n", msg); fails++; } } while (0)
#define CHECK_Q(c) do { if (!(c)) { printf("  FAIL %s\n", #c); fails++; } } while (0)

static size_t readf(const char *p, uint8_t *b, size_t cap) { FILE *f = fopen(p, "rb"); if (!f) return 0; size_t n = fread(b, 1, cap, f); fclose(f); return n; }

/* Run one command as the ESP32 would: PQV_IN, the command, then read PQV_OUT through the offset register. */
static int run(uint8_t op, uint8_t level, uint32_t index, const uint8_t *req, size_t rl, uint8_t *pay, size_t *pl) {
    uint8_t in[PQV_IN_LEN] = {0};
    in[0] = op; in[1] = level; in[2] = (uint8_t)index; in[3] = (uint8_t)(index >> 8); in[4] = (uint8_t)(index >> 16); in[5] = (uint8_t)(index >> 24);
    in[6] = (uint8_t)rl; in[7] = (uint8_t)(rl >> 8); if (req) memcpy(in + 8, req, rl);
    g_status = 0;
    pqv_commit_write(G0_REG_PQV_IN, in, sizeof in);
    do_pqv();
    g_pqv_in_valid = 0;                                        /* finish() does this */
    g_status = G0_ST_SIG_READY;
    uint8_t hdr[9];
    uint8_t off0[2] = {0, 0}; pqv_commit_write(G0_REG_PQV_OUT, off0, 2);
    for (int i = 0; i < 9; i++) { const uint8_t *b = pqv_tx_byte((uint16_t)i); hdr[i] = b ? *b : 0; }
    if (memcmp(hdr, "PQVO", 4) || hdr[4] != 1) return -1000;
    size_t n = hdr[7] | (size_t)hdr[8] << 8;
    for (size_t at = 0; at < n; at += 512) {                   /* 512-byte pages, as the ESP32 reads */
        uint16_t o = (uint16_t)(9 + at); uint8_t ob[2] = { (uint8_t)o, (uint8_t)(o >> 8) };
        pqv_commit_write(G0_REG_PQV_OUT, ob, 2);
        for (size_t i = 0; i < 512 && at + i < n; i++) { const uint8_t *b = pqv_tx_byte((uint16_t)i); pay[at + i] = b ? *b : 0; }
    }
    if (pl) *pl = n;
    { uint16_t o = (uint16_t)(9 + n); uint8_t ob[2] = { (uint8_t)o, (uint8_t)(o >> 8) };
      pqv_commit_write(G0_REG_PQV_OUT, ob, 2);
      if (pqv_tx_byte(0)) return -1001; }                      /* nothing is readable past the end */
    return hdr[6];
}
static int records(void) {
    int k = 0; const uint8_t *p = fake + 8;
    for (unsigned i = 0; i < PQV_REC_SLOTS; i++, p += PQV_REC_LEN) if (!memcmp(p, "PQR1", 4) || !memcmp(p, "PQR2", 4)) k++;
    return k;
}

#if PQV_PAGES > 1
/* 13 Dec 2026: three record pages. The records run on from one page to the next, each page formatted when first
 * needed, a page of something else (Emberwill's, from the normal image) erased first, and ROOM counts them all. */
static int multipage(void) {
    uint8_t pay[PQV_OUT_MAX]; size_t pl = 0;
    memset(fake, 0xFF, sizeof fake);
    memset(fake + 2048, 0x3C, 2048);                       /* page 1 holds leftovers */
    int rc = run(6, 0, 0, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pay[0] == PQV_REC_TOTAL && pay[1] == PQV_REC_TOTAL, "ROOM: 126 records, all blank (a page of leftovers is erased when formatted)");
    CHECK(pqv_page_ready() == 0 && pqv_page_fmt(0) && pqv_page_fmt(1) && pqv_page_fmt(2) && erases == 1, "every page formatted, the leftovers erased once");
    for (unsigned i = 0; i < PQV_REC_SLOTS; i++) {         /* page 0 full */
        uint8_t r[PQV_REC_LEN] = {0}; memcpy(r, "PQR2", 4); r[4] = 64; r[8] = (uint8_t)i;
        CHECK_Q(ks_pqv_program(pqv_rec_addr(i), r, PQV_REC_LEN) == 0);
    }
    uint8_t prog[32] = {0}, req[32] = {0}, got[32]; int fs = -1;
    CHECK(!pqv_rec_find(64, 999, prog, got, &fs) && fs == (int)PQV_REC_SLOTS, "page 0 full: the first free record is on page 1");
    CHECK(pqv_rec_write(fs, 64, 999, prog, req) == 0 && pqv_rec_find(64, 999, prog, got, &fs), "a record written on page 1 is found");
    CHECK(pqv_rec_find(64, 5, prog, got, &fs), "and one on page 0 still is");
    int blank, owed; pqv_page_room(&blank, &owed);
    CHECK(blank == (int)PQV_REC_TOTAL - (int)PQV_REC_SLOTS - 1 && owed == 0, "ROOM after: 83 blank");
    printf("%s\n", fails ? "FAILED" : "multipage test passed");
    return fails != 0;
}
#endif
int main(int argc, char **argv) {
#if PQV_PAGES > 1
    (void)argc; (void)argv; return multipage();
#endif
    /* host_pqv_glue op SEEDHEX PAGE.bin OP LEVEL INDEX IN.bin OUT.bin: one command as the ESP32 would send it, the
     * record page kept in PAGE.bin between runs (missing: a blank page). Prints "result RC" (the G0's code, decimal).
     * For the strong option's tests (harness/pqsb_split/keyfirst_test.py). */
    if (argc == 9 && !strcmp(argv[1], "op")) {
        for (int i = 0; i < 64; i++) { unsigned v; if (sscanf(argv[2] + 2 * i, "%2x", &v) != 1) return 2; s_seed[i] = (uint8_t)v; }
        g_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        memset(fake, 0xFF, sizeof fake); readf(argv[3], fake, sizeof fake);
        static uint8_t in[1024], pay[PQV_OUT_MAX]; size_t il = readf(argv[7], in, sizeof in), pl = 0;
        if (il > PQV_IN_LEN - 8) { printf("result 193\n"); return 1; }        /* too long for PQV_IN: bad input, as the ESP32 would get */
        int rc = run((uint8_t)atoi(argv[4]), (uint8_t)atoi(argv[5]), (uint32_t)atoi(argv[6]), in, il, pay, &pl);
        FILE *f = fopen(argv[3], "wb"); fwrite(fake, 1, sizeof fake, f); fclose(f);
        f = fopen(argv[8], "wb"); fwrite(pay, 1, pl, f); fclose(f);
        printf("result %d\n", rc); return rc != 0;
    }
    if (argc != 6) { fprintf(stderr, "usage: see the top of host_pqv_glue.c\n"); return 2; }
    g_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    for (int i = 0; i < 64; i++) { unsigned v; sscanf(argv[1] + 2 * i, "%2x", &v); s_seed[i] = (uint8_t)v; }
    static uint8_t lock[4096], ans[4096], ra[512], rb[512], pay[4096];
    size_t ll = readf(argv[2], lock, sizeof lock), al = readf(argv[3], ans, sizeof ans);
    size_t al_ = readf(argv[4], ra, sizeof ra), bl = readf(argv[5], rb, sizeof rb), pl = 0;
    memset(fake, 0xFF, sizeof fake);
    int rc;

    rc = run(0, 0, 0, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pl == 4 && !memcmp(pay, "PQV1", 4) && s_seed_calls == 0, "PROBE answers without the seed");
    rc = run(3, 64, 7, NULL, 0, pay, &pl);
    CHECK(rc == 0xC1 && pl == 0, "an unknown op: refused");
    rc = run(1, 0, 7, NULL, 0, pay, &pl);
    CHECK(rc == 0xC1 && s_seed_calls == 0, "the test layout is refused on a KEY, before the seed");
    rc = run(1, 81, 7, NULL, 0, pay, &pl);
    CHECK(rc == 0xC1, "an unknown level: refused");
    g_pqv_in_valid = 0; g_status = 0; do_pqv();
    CHECK(g_pqv_out[6] == 0xC1, "no PQV_IN: refused");

    rc = run(1, 64, 7, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pl == ll && !memcmp(pay, lock, ll), "EXPORT gives the public lock host_pqv gives, read in 512-byte pages");
    CHECK(pqv_blank(fake, sizeof fake), "EXPORT writes no record");

    s_seed_rc = 0xE1; int calls = s_seed_calls;
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0xE1 && pl == 0 && s_seed_calls == calls + 1 && records() == 0, "seed refused (no spend PIN): its code, no openings, no record");
    s_seed_rc = 0;

    memset(fake, 0xA5, sizeof fake); erases = 0;               /* leftovers of an older, larger image */
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0 && pl == al && !memcmp(pay, ans, al), "OPEN gives the openings host_pqv gives");
    CHECK(pqv_stage == 22, "the step marker reached 22 (answer ready) after an OPEN");
    { uint8_t keep = g_status; g_status = G0_ST_BUSY; pqv_stage = 12;
      const uint8_t *b0 = pqv_tx_byte(0), *b1 = pqv_tx_byte(1);
      CHECK(b0 && *b0 == 12 && !b1, "while busy only the step marker is readable, nothing of the answer");
      g_status = keep; }
    CHECK(erases == 1 && !memcmp(fake, "PQVREC01", 8) && records() == 1, "a page holding anything else is formatted once, and the record written");
    { uint8_t h[32]; sha256(ra, al_, h);
      CHECK(!memcmp(fake + 8, "PQR2", 4) && !memcmp(fake + 8 + 12, h, 32), "the record holds SHA-256 of the whole request, the amount included (audit F1)");
      CHECK(!memcmp(fake + 8 + 44, ra + 10, 4), "and the first bytes of the lock's program: the record belongs to this wallet (audit V4)"); }
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0 && pl == al && !memcmp(pay, ans, al) && records() == 1 && erases == 1, "the same transaction again: the same openings, no second record, no erase");
    calls = s_seed_calls;
    rc = run(2, 64, 7, rb, bl, pay, &pl);
    CHECK(rc == 0x86 && pl == 0 && records() == 1, "another transaction for an opened lock: refused (never twice), nothing out");

    /* a record written by the first test image (it held the txid): never matches a request, so refused */
    { uint8_t keep[PQV_REC_LEN]; memcpy(keep, fake + 8, PQV_REC_LEN);
      memcpy(fake + 8, "PQR1", 4); memset(fake + 8 + 12, 0x3C, 36);
      rc = run(2, 64, 7, ra, al_, pay, &pl);
      CHECK(rc == 0x86 && pl == 0, "a record from the txid-keyed image (PQR1): that vault is refused from then on, whatever the wallet");
      memcpy(fake + 8, keep, PQV_REC_LEN); }

    /* another wallet's record for lock 7 (other words restored on this KEY): it does not block this one */
    { uint8_t keep[PQV_REC_LEN]; memcpy(keep, fake + 8, PQV_REC_LEN); fake[8 + 44] ^= 0xFF;
      rc = run(2, 64, 7, ra, al_, pay, &pl);
      CHECK(rc == 0 && pl == al && records() == 2, "another wallet's record for the same lock number: not this vault's, opened and recorded (audit V4)");
      memcpy(fake, "PQVREC01", 8); memset(fake + 8, 0xFF, sizeof fake - 8); memcpy(fake + 8, keep, PQV_REC_LEN); }
    rc = run(2, 64, 7, ra, 41, pay, &pl);
    CHECK(rc == 0xC1, "a request too short to name its program: refused before anything");

    /* a torn write in the next slot: skipped, the next lock's record goes after it */
    memset(fake + 8 + PQV_REC_LEN + 8, 0x00, 40);
    uint8_t rb8[512]; memcpy(rb8, rb, bl); rb8[6] = 8;           /* lock 8: refused by the lock check, after the seed */
    rc = run(2, 64, 8, rb8, bl, pay, &pl);
    CHECK(rc == 0x82 && records() == 1, "a request naming another lock than the one derived: refused");

    /* a full page: refused before the seed is fetched */
    memset(fake, 0xFF, sizeof fake); memcpy(fake, "PQVREC01", 8);
    for (unsigned i = 0; i < PQV_REC_SLOTS; i++) { uint8_t *p = fake + 8 + i * PQV_REC_LEN; memset(p, 0, PQV_REC_LEN); memcpy(p, "PQR1", 4); p[4] = 64; p[8] = (uint8_t)(100 + i); }
    calls = s_seed_calls;
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0xC2 && s_seed_calls == calls, "record page full: refused before the seed is fetched");

    /* ROOM (op 6): the page's records, and the record kept for an approved strong vault's opening */
    memset(fake, 0xFF, sizeof fake);
    rc = run(6, 0, 0, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pl == 3 && pay[0] == PQV_REC_SLOTS && pay[1] == PQV_REC_SLOTS && pay[2] == 0 && pqv_blank(fake, sizeof fake), "ROOM on a page never used: all 42 blank, and nothing written");
    memcpy(fake, "PQVREC01", 8);
    for (unsigned i = 0; i < PQV_REC_SLOTS - 1; i++) { uint8_t *p = fake + 8 + i * PQV_REC_LEN; memset(p, 0, PQV_REC_LEN); memcpy(p, "PQR2", 4); p[4] = 64; p[8] = (uint8_t)(100 + i); }
    { uint8_t *p = fake + 8; memcpy(p, "PQA2", 4); p[4] = 0xD0; p[8] = 3; memset(p + 44, 0x77, 4); }      /* a strong vault approved, not opened */
    rc = run(6, 0, 0, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pay[1] == 1 && pay[2] == 1, "ROOM: one blank record, and it is kept for the approved vault");
    calls = s_seed_calls;
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0xC2 && s_seed_calls == calls, "a plain opening may not take the record kept for an approved strong vault");
    { uint8_t *p = fake + 8 + PQV_REC_LEN; memcpy(p, "PQR2", 4); p[4] = 0xD0; p[8] = 3; memset(p + 9, 0, 3); memset(p + 44, 0x77, 4); }   /* that vault opened: another record's place taken */
    rc = run(6, 0, 0, NULL, 0, pay, &pl);
    CHECK(rc == 0 && pay[1] == 1 && pay[2] == 0, "once that vault is opened nothing is kept");
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0 && records() == (int)PQV_REC_SLOTS - 1, "and the plain opening takes the last record");

    /* the record cannot be written: no openings */
    memset(fake, 0xFF, sizeof fake); memcpy(fake, "PQVREC01", 8); fail_program = 1;
    rc = run(2, 64, 7, ra, al_, pay, &pl);
    CHECK(rc == 0xC3 && pl == 0, "the record write fails: nothing out");
    fail_program = 0;
    { const uint8_t *q = (const uint8_t *)&g_pqv_lock; int z = 1; for (size_t i = 0; i < sizeof g_pqv_lock; i++) if (q[i]) z = 0;
      CHECK(z, "the lock's secrets are wiped after every command"); }
    pqv_glue_wipe();
    { int z = 1; for (size_t i = 0; i < sizeof g_pqv_out; i++) if (g_pqv_out[i]) z = 0; CHECK(z && !g_pqv_out_len, "RESET wipes the output"); }

    printf("%s\n", fails ? "FAILED" : "glue test passed");
    return fails != 0;
}
