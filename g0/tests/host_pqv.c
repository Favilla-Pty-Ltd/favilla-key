/* host_pqv.c: parked/pqv.c on the host. Run from g0/ through tests/run_pqv.sh.
 *
 *   host_pqv selftest
 *   host_pqv export SEEDHEX INDEX LEVEL OUT              the public lock (FVPL)
 *   host_pqv script SEEDHEX INDEX LEVEL OUT              the witness script, for the test only
 *   host_pqv spend  SEEDHEX INDEX LEVEL REQ REC OUT      check, then reveal (FVPW); REC holds the record
 *   host_pqv check  SEEDHEX INDEX LEVEL REQ REC          check only (the screen before ENTER)
 *   host_pqv secrets SEEDHEX INDEX LEVEL OUT             the secrets as hex: host tests only, never on a device
 * Exit code 0 on success; the pqv error code is printed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqv.h"
#include "sha256.h"

void secp256k1_default_illegal_callback_fn(const char *m, void *d) { (void)d; printf("ILLEGAL: %s\n", m); abort(); }
void secp256k1_default_error_callback_fn(const char *m, void *d) { (void)d; printf("ERROR: %s\n", m); abort(); }

static secp256k1_context *ctx;
static pqv_lock_t L;

static int unhex(const char *h, uint8_t *o, size_t n) {
    if (strlen(h) != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return 0; o[i] = (uint8_t)v; }
    return 1;
}
static size_t readf(const char *p, uint8_t *b, size_t cap) {
    FILE *f = fopen(p, "rb"); if (!f) return 0; size_t n = fread(b, 1, cap, f); fclose(f); return n;
}
static void writef(const char *p, const uint8_t *b, size_t n) { FILE *f = fopen(p, "wb"); fwrite(b, 1, n, f); fclose(f); }

static int fails;
#define CHECK(c, msg) do { if (c) printf("  ok   %s\n", msg); else { printf("  FAIL %s\n", msg); fails++; } } while (0)

static uint64_t rs = 88172645463325252ull;
static uint8_t rnd8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)rs; }

static void sub1(uint8_t *a) { for (int i = 31; i >= 0; i--) { if (a[i]--) break; } }

static int selftest(void) {
    uint8_t seed[64]; for (int i = 0; i < 64; i++) seed[i] = (uint8_t)i;
    pqv_lock_t *a = malloc(sizeof *a), *b = malloc(sizeof *b);
    CHECK(pqv_derive(ctx, seed, 0, 80, a) == PQV_OK, "derive lock 0 at level 80");
    CHECK(pqv_derive(ctx, seed, 0, 80, b) == PQV_OK && !memcmp(a, b, sizeof *a), "the same seed and number give the same lock");
    CHECK(pqv_derive(ctx, seed, 1, 80, b) == PQV_OK && memcmp(a->s, b->s, sizeof a->s), "another number gives other secrets");
    CHECK(pqv_derive(ctx, seed, 0, 72, b) == PQV_OK && memcmp(a->s, b->s, sizeof a->s), "another level gives other secrets");
    CHECK(pqv_derive(ctx, seed, 0, 81, b) == PQV_E_ARG, "an unknown level is refused");
    CHECK(a->script_len == 1985, "level 80's script is 1,985 bytes");

    /* the coarse test never says yes (or no) where the exact test says otherwise, for any s in the interval;
     * d is drawn near every edge of the windows, where the two could differ */
    int n_yes = 0, n_no = 0, n_und = 0, bad = 0;
    for (int it = 0; it < 200000; it++) {
        uint8_t s[32], d[32], u[32], co[7]; int e = (rnd8() & 1) ? 1 : -1; uint8_t D = (uint8_t)(55 + rnd8() % 5);
        memcpy(s, a->s[rnd8() % a->n], 32);
        for (int i = 25; i < 32; i++) s[i] = rnd8();                  /* vary s inside its coarse interval */
        pqv_coarse(s, co);
        /* pick t near an edge: a, L, n - L or n - a, +- up to 2^210 */
        uint8_t edge[32] = {0}; int b2 = D - 28; int which = rnd8() % 4;
        uint8_t ea[32] = {0}, eL[32] = {0};
        ea[31 - (8 * b2 - 9) / 8] = (uint8_t)(1u << ((8 * b2 - 9) % 8));
        eL[31 - (8 * b2 - 1) / 8] = (uint8_t)(1u << ((8 * b2 - 1) % 8)); sub1(eL);
        static const uint8_t NN[32] = { 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
            0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41 };
        #define SUB(r, x, y) do { int br = 0; for (int i = 31; i >= 0; i--) { int v = (int)(x)[i] - (y)[i] - br; br = v < 0; (r)[i] = (uint8_t)(v + (br ? 256 : 0)); } } while (0)
        #define ADD(r, x, y) do { unsigned c = 0; for (int i = 31; i >= 0; i--) { unsigned v = (unsigned)(x)[i] + (y)[i] + c; (r)[i] = (uint8_t)v; c = v >> 8; } } while (0)
        if (which == 0) memcpy(edge, ea, 32); else if (which == 1) memcpy(edge, eL, 32);
        else if (which == 2) SUB(edge, NN, eL); else SUB(edge, NN, ea);
        uint8_t off[32] = {0}; for (int i = 6; i < 32; i++) off[i] = rnd8(); off[6] &= 0x03;
        uint8_t t[32]; if (rnd8() & 1) ADD(t, edge, off); else SUB(t, edge, off);
        /* d = t - e s mod n, with t < n */
        uint8_t es[32]; if (e == 1) memcpy(es, s, 32); else SUB(es, NN, s);
        int br = 0; for (int i = 31; i >= 0; i--) { int v = (int)t[i] - es[i] - br; br = v < 0; d[i] = (uint8_t)(v + (br ? 256 : 0)); }
        if (br) ADD(d, d, NN);
        int ct = pqv_coarse_test(d, e, co, D);
        /* the exact test at s and at both ends of the interval */
        uint8_t ends[3][32]; memcpy(ends[0], s, 32);
        memcpy(ends[1], s, 32); memcpy(ends[2], s, 32);
        ends[1][6] &= 0xF0; for (int i = 7; i < 32; i++) ends[1][i] = 0;
        ends[2][6] |= 0x0F; for (int i = 7; i < 32; i++) ends[2][i] = 0xFF;
        for (int k = 0; k < 3; k++) {
            uint8_t tt[32], nt[32]; int pass;
            if (e == 1) { ADD(tt, d, ends[k]); } else { SUB(tt, d, ends[k]); }
            /* reduce mod n (inputs are below n, so one step) */
            if (e == 1) {                                             /* carry out of d + s, or at least n: take n */
                unsigned c = 0; for (int i = 31; i >= 0; i--) c = ((unsigned)d[i] + ends[k][i] + c) >> 8;
                if (c || memcmp(tt, NN, 32) >= 0) SUB(tt, tt, NN);
            } else {                                                  /* borrow out of d - s: add n */
                int b3 = 0; for (int i = 31; i >= 0; i--) b3 = ((int)d[i] - ends[k][i] - b3) < 0;
                if (b3) ADD(tt, tt, NN);
            }
            SUB(nt, NN, tt);
            memcpy(u, memcmp(tt, nt, 32) <= 0 ? tt : nt, 32);
            pass = memcmp(u, ea, 32) >= 0 && memcmp(u, eL, 32) <= 0;
            if ((ct == 1 && !pass) || (ct == 0 && pass)) bad++;
        }
        if (ct == 1) n_yes++; else if (ct == 0) n_no++; else n_und++;
    }
    printf("  coarse test near the edges: %d yes, %d no, %d undecided\n", n_yes, n_no, n_und);
    CHECK(bad == 0, "the coarse test never disagrees with the exact test at s or at the ends of its interval");
    CHECK(n_yes > 1000 && n_no > 1000 && n_und > 100, "every outcome was reached");
    free(a); free(b);
    return fails;
}

int main(int argc, char **argv) {
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (argc >= 2 && !strcmp(argv[1], "selftest")) { int f = selftest(); printf("%s\n", f ? "FAILED" : "selftest passed"); return f != 0; }
    if (argc == 6 && !strcmp(argv[1], "zero")) {                     /* zero Z0 Z1 E COARSE: 1 if an opening key could be zero in that interval */
        uint8_t z0[32], z1[32], co[7];
        if (!unhex(argv[2], z0, 32) || !unhex(argv[3], z1, 32) || !unhex(argv[5], co, 7)) return 2;
        printf("%d\n", pqv_coarse_zero(z0, z1, atoi(argv[4]), co)); return 0;
    }
    if (argc < 5) { fprintf(stderr, "usage: see the top of host_pqv.c\n"); return 2; }
    uint8_t seed[64];
    if (!unhex(argv[2], seed, 64)) { fprintf(stderr, "seed: 128 hex digits\n"); return 2; }
    /* PQV_STRONG=1 in the environment: the strong vault of that number (docs/PQSB_SPLIT.md 13) */
    int rc = pqv_derive_kind(ctx, seed, (uint32_t)atoi(argv[3]), (uint8_t)atoi(argv[4]), getenv("PQV_STRONG") != NULL, &L);
    if (rc) { printf("derive %d\n", rc); return 1; }
    if (!strcmp(argv[1], "nonce") && argc == 8) {                     /* nonce SEED N LEVEL outputs.bin coin.bin nonce.bin: the nonce of a payment */
        uint8_t o[512], cn[44], h[32], nn[32]; size_t n = readf(argv[5], o, sizeof o);          /* coin: prev 32 | vout u32 | amount u64 */
        if (readf(argv[6], cn, sizeof cn) != 44) return 2;
        uint32_t v = cn[32] | (uint32_t)cn[33] << 8 | (uint32_t)cn[34] << 16 | (uint32_t)cn[35] << 24; uint64_t a = 0; for (int i = 7; i >= 0; i--) a = a << 8 | cn[36 + i];
        pqv_appr_hash(o, n, cn, v, a, h); pqv_nonce(&L, h, nn); writef(argv[7], nn, 32); return 0;
    }
    if (!strcmp(argv[1], "strongcheck") && argc == 6) {                /* the strong checks of a request: result, then the hash of its approved outputs */
        uint8_t req[1024], h[32] = {0}; size_t rl = readf(argv[5], req, sizeof req);
        rc = pqv_strong_hash(&L, req, rl, h); if (rc == PQV_OK) rc = pqv_strong_check(&L, req, rl, h); printf("result %d\n", rc); for (int i = 0; i < 32; i++) printf("%02x", h[i]); printf("\n"); return rc != PQV_OK;
    }
    if (!strcmp(argv[1], "export") && argc == 6) {
        uint8_t o[PQV_EXPORT_MAX]; size_t n = pqv_export(&L, o, sizeof o); writef(argv[5], o, n); return 0;
    }
    if (!strcmp(argv[1], "script") && argc == 6) { writef(argv[5], L.script, L.script_len); return 0; }
    if (!strcmp(argv[1], "secrets") && argc == 6) {                   /* host tests only: the lock's secrets as hex */
        FILE *f = fopen(argv[5], "w");
        for (int j = 0; j < L.n; j++) { for (int i = 0; i < 32; i++) fprintf(f, "%02x", L.s[j][i]); fprintf(f, "\n"); }
        for (int i = 0; i < 32; i++) fprintf(f, "%02x", L.key[i]);
        fprintf(f, "\n"); fclose(f); return 0;
    }
    if ((!strcmp(argv[1], "spend") && argc == 8) || (!strcmp(argv[1], "check") && argc == 7)) {
        uint8_t req[1024], out[4096]; size_t rl = readf(argv[5], req, sizeof req), ol = 0;
        pqv_record_t rec = {0}; readf(argv[6], (uint8_t *)&rec, sizeof rec);
        pqv_summary_t sum;
        int reveal = !strcmp(argv[1], "spend");
        rc = pqv_spend(ctx, &L, req, rl, reveal, &rec, &sum, out, sizeof out, &ol);
        printf("result %d\n", rc);
        if (rc == PQV_OK) {
            printf("amount %llu fee %llu outputs %d\n", (unsigned long long)sum.amount, (unsigned long long)sum.fee, sum.n_out);
            if (reveal) { writef(argv[6], (uint8_t *)&rec, sizeof rec); writef(argv[7], out, ol); }
        }
        return rc != PQV_OK;
    }
    fprintf(stderr, "usage: see the top of host_pqv.c\n"); return 2;
}
