/* sim.c: the KEY's vault code (g0/src/pqv.c) built for a browser, for the KEY simulator page
 * (harness/pqsb_split/web). A TEST for throwaway amounts: a browser is not a signer. No libc: the few
 * functions the code needs are below. Build: sim/build.sh. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "secp256k1.h"
#include "sha256.h"
#include "pbkdf2.h"
#include "pqv.h"
#define EXPORT(n) __attribute__((export_name(#n))) n
void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; if (a < b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; } return d; }
void *memset(void *d, int c, size_t n) { uint8_t *a = d; while (n--) *a++ = (uint8_t)c; return d; }
int memcmp(const void *x, const void *y, size_t n) { const uint8_t *a = x, *b = y; for (; n--; a++, b++) if (*a != *b) return *a < *b ? -1 : 1; return 0; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static uint8_t heap[1 << 16]; static size_t heap_at;
void *malloc(size_t n) { n = (n + 15) & ~(size_t)15; if (heap_at + n > sizeof heap) return 0; void *p = heap + heap_at; heap_at += n; return p; }
void free(void *p) { (void)p; }
void abort(void) { __builtin_trap(); }
int printf(const char *f, ...) { (void)f; return 0; }
void secp256k1_default_illegal_callback_fn(const char *m, void *d) { (void)m; (void)d; __builtin_trap(); }
void secp256k1_default_error_callback_fn(const char *m, void *d) { (void)m; (void)d; __builtin_trap(); }

static secp256k1_context *ctx;
static uint8_t io[8192], seed[64]; static int have_seed;
static pqv_lock_t L;
uint8_t *EXPORT(sim_io)(void) { return io; }
/* SHA-256 of io[0..n) to io[0..32) */
void EXPORT(sim_sha256)(uint32_t n) { uint8_t h[32]; sha256(io, n, h); memcpy(io, h, 32); }
/* the BIP-39 seed from the words in io[0..n) (already checked and joined by single spaces), no passphrase */
void EXPORT(sim_seed)(uint32_t n) {
    if (!ctx) ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    pbkdf2_hmac_sha512_64(io, n, (const uint8_t *)"mnemonic", 8, 2048, seed); have_seed = 1; memset(io, 0, sizeof io);
}
void EXPORT(sim_forget)(void) { memset(seed, 0, 64); memset(&L, 0, sizeof L); memset(io, 0, sizeof io); have_seed = 0; }
/* the public lock (FVPL) of vault `index` at `level` into io; its length, or a negative pqv code */
int EXPORT(sim_export)(uint32_t index, uint32_t level) {
    if (!have_seed || !ctx) return -100;
    int rc = pqv_derive(ctx, seed, index, (uint8_t)level, &L); if (rc) return rc;
    size_t n = pqv_export(&L, io, sizeof io); memset(&L, 0, sizeof L); return n ? (int)n : -101;
}
/* a spend request (FVPS v1) in io[0..n). reveal 0: check only; io gets the summary: amount u64 | fee u64 |
 * n_out | PQV_MAX_OUT x (value u64 | spk_len | spk 34). reveal 1: the openings (FVPW) into io, their length returned.
 * The caller keeps the never-twice record (SHA-256 of the request) BEFORE it shows the openings. */
int EXPORT(sim_spend)(uint32_t index, uint32_t level, uint32_t n, uint32_t reveal) {
    static uint8_t req[600], out[4096]; pqv_record_t rec; pqv_summary_t s; size_t ol = 0;
    if (!have_seed || !ctx || n > sizeof req) return -100;
    memcpy(req, io, n); memset(io, 0, sizeof io); memset(&rec, 0, sizeof rec); memset(&s, 0, sizeof s);
    int rc = pqv_derive(ctx, seed, index, (uint8_t)level, &L);
    if (!rc) rc = pqv_spend(ctx, &L, req, n, reveal ? 1 : 0, &rec, &s, out, sizeof out, &ol);
    memset(&L, 0, sizeof L);
    if (rc) return rc;
    if (reveal) { memcpy(io, out, ol); memset(out, 0, sizeof out); return (int)ol; }
    uint8_t *p = io; for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.amount >> (8 * i)); for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.fee >> (8 * i));
    *p++ = s.n_out;
    for (int o = 0; o < PQV_MAX_OUT; o++) { for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.value[o] >> (8 * i)); *p++ = s.spk_len[o]; memcpy(p, s.spk[o], 34); p += 34; }
    return (int)(p - io);
}
