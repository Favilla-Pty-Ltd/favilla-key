/* sim.c: the KEY's vault code (g0/parked/pqv.c) built for a browser, for the KEY simulator page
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
static int strong_of(uint32_t level) { return (level >> 8) & 1; }   /* bit 8 of `level` here: a strong vault (docs 13) */
int EXPORT(sim_export)(uint32_t index, uint32_t level) {
    if (!have_seed || !ctx) return -100;
    int rc = pqv_derive_kind(ctx, seed, index, (uint8_t)level, strong_of(level), &L); if (rc) return rc;
    size_t n = pqv_export(&L, io, sizeof io); memset(&L, 0, sizeof L); return n ? (int)n : -101;
}
/* a spend request (FVPS v1) in io[0..n). reveal 0: check only; io gets the summary: amount u64 | fee u64 |
 * n_out | PQV_MAX_OUT x (value u64 | spk_len | spk 34). reveal 1: the openings (FVPW) into io, their length returned.
 * The caller keeps the never-twice record (SHA-256 of the request) BEFORE it shows the openings. */
int EXPORT(sim_spend)(uint32_t index, uint32_t level, uint32_t n, uint32_t reveal) {
    static uint8_t req[600], out[4096]; pqv_record_t rec; pqv_summary_t s; size_t ol = 0;
    if (!have_seed || !ctx || n > sizeof req) return -100;
    memcpy(req, io, n); memset(io, 0, sizeof io); memset(&rec, 0, sizeof rec); memset(&s, 0, sizeof s);
    uint8_t oh[32] = {0};
    int rc = pqv_derive_kind(ctx, seed, index, (uint8_t)level, strong_of(level), &L);
    if (!rc && strong_of(level)) rc = pqv_strong_hash(&L, req, n, oh);      /* the approval hash (the caller looks it up) */
    if (!rc && strong_of(level)) rc = pqv_strong_check(&L, req, n, oh);     /* then the nonce and the room, as the G0's op 5 */
    if (!rc) rc = pqv_spend(ctx, &L, req, n, reveal ? 1 : 0, &rec, &s, out, sizeof out, &ol);
    memset(&L, 0, sizeof L);
    if (rc) return rc;
    if (reveal) { memcpy(io, out, ol); memset(out, 0, sizeof out); return (int)ol; }
    memcpy(io + 17 + PQV_MAX_OUT * 43, oh, 32);   /* a strong vault: the approval hash (outputs and coin), after the summary */
    uint8_t *p = io; for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.amount >> (8 * i)); for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.fee >> (8 * i));
    *p++ = s.n_out;
    for (int o = 0; o < PQV_MAX_OUT; o++) { for (int i = 0; i < 8; i++) *p++ = (uint8_t)(s.value[o] >> (8 * i)); *p++ = s.spk_len[o]; memcpy(p, s.spk[o], 34); p += 34; }
    return (int)(p - io);
}

/* APPROVE, as the G0's op 3 (g0/parked/pqv_glue.inc do_pqv_approve) without the record, which the caller keeps:
 * io[0..n) = program 32 | prev txid 32 | vout u32 | amount u64 | value u64 | spk_len | spk | change | [amount u64 [| spk_len | spk]].
 * io gets: approval hash 32 | nonce 32 | [the next strong vault's FVPL]; its length, or a negative pqv code. */
int EXPORT(sim_approve)(uint32_t index, uint32_t level, uint32_t n) {
    static uint8_t q[220]; uint8_t outs[2 * 43], oh[32], nkey[32], prog[32]; size_t on = 0, k = 32, sl, csl = 0, fl = 0;
    if (!have_seed || !ctx || n > sizeof q) return -100;
    memcpy(q, io, n); memset(io, 0, sizeof io);
    if (k + 44 > n) return PQV_E_ARG;
    const uint32_t cvout = q[64] | (uint32_t)q[65] << 8 | (uint32_t)q[66] << 16 | (uint32_t)q[67] << 24;
    uint64_t camount = 0; for (int i = 7; i >= 0; i--) camount = camount << 8 | q[68 + i];
    k += 44;
    if (k + 9 > n) return PQV_E_ARG;
    sl = q[k + 8]; if (sl > 34 || k + 9 + sl + 1 > n) return PQV_E_ARG;
    memcpy(outs, q + k, 9 + sl); on = 9 + sl; k += 9 + sl;
    const uint8_t change = q[k++], *camt = q + k, *cspk = 0;
    if (change > 2) return PQV_E_ARG;
    if (change) { if (k + 8 > n) return PQV_E_ARG; k += 8; }
    if (change == 2) { if (k + 1 > n) return PQV_E_ARG; csl = q[k++]; if (csl > 34 || k + csl > n) return PQV_E_ARG; cspk = q + k; k += csl; }
    if (k != n) return PQV_E_ARG;
    int rc = pqv_derive_kind(ctx, seed, index, (uint8_t)level, 1, &L); if (rc) return rc;
    if (memcmp(L.program, q, 32)) { memset(&L, 0, sizeof L); return PQV_E_LOCK; }
    memcpy(nkey, L.nkey, 32); memcpy(prog, L.program, 32);
    if (change == 1) {
        rc = pqv_derive_kind(ctx, seed, index + 1, (uint8_t)level, 1, &L); if (rc) return rc;
        fl = pqv_export(&L, io + 64, sizeof io - 64); if (!fl) return PQV_E_INTERNAL;
        memcpy(outs + on, camt, 8); outs[on + 8] = 34; outs[on + 9] = 0x00; outs[on + 10] = 0x20; memcpy(outs + on + 11, L.program, 32); on += 43;
    } else if (change == 2) { memcpy(outs + on, camt, 8); outs[on + 8] = (uint8_t)csl; memcpy(outs + on + 9, cspk, csl); on += 9 + csl; }
    pqv_appr_hash(outs, on, q + 32, cvout, camount, oh);
    memcpy(L.nkey, nkey, 32); memcpy(L.program, prog, 32);
    memcpy(io, oh, 32); pqv_nonce(&L, oh, io + 32);
    memset(&L, 0, sizeof L); memset(nkey, 0, 32);
    return (int)(64 + fl);
}
