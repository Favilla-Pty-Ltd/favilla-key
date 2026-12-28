#pragma once
// REFERENCE FOR TESTS ONLY: the curve maths the KEY used until 25 Dec 2026 (issue #160).
// curve_equal_test.cpp proves that curve.h gives the same answers. Never build it into firmware.
// ============================================================
// secp256k1.h  —  native 32-bit field arithmetic  (FIXED)
// Bugs fixed vs previous version:
//   1. sc_add: carry detection was wrong (false carry when s==a[i])
//   2. sc_mul: hi*SC_R upper 4 limbs were silently discarded
//   3. nip44_padded: missing +2 for length prefix (NIP-44 spec compliance)
// ============================================================

#include <stdint.h>
#include "fav_wipe.h"
#include <string.h>
#include <Arduino.h>
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>

typedef struct { uint32_t n[8]; } fe;
typedef struct { uint64_t n[4]; } sc;
typedef struct { fe x, y; int inf; } Pt;
typedef struct { fe X, Y, Z; int inf; } JPt;

static const uint32_t FE_P[8] = {
    0xFFFFFC2FUL, 0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
    0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL };
static const uint64_t SC_N[4] = {
    0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL,
    0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL };
// 2^256 mod n
static const uint64_t SC_R[4] = {
    0x402DA1732FC9BEBFULL, 0x4551231950B75FC4ULL, 0x1ULL, 0x0ULL };

static inline void fe_from_b32(fe *r, const uint8_t b[32]) {
    for (int i = 0; i < 8; i++)
        r->n[i] = ((uint32_t)b[28-4*i]<<24)|((uint32_t)b[29-4*i]<<16)|
                  ((uint32_t)b[30-4*i]<< 8)|               b[31-4*i];
}
static inline void fe_to_b32(uint8_t b[32], const fe *a) {
    for (int i = 0; i < 8; i++) {
        b[28-4*i] = (a->n[i]>>24)&0xFF; b[29-4*i] = (a->n[i]>>16)&0xFF;
        b[30-4*i] = (a->n[i]>> 8)&0xFF; b[31-4*i] =  a->n[i]     &0xFF;
    }
}
static inline void sc_from_b32(sc *r, const uint8_t b[32]) {
    for (int i = 0; i < 4; i++)
        r->n[i] = ((uint64_t)b[24-8*i]<<56)|((uint64_t)b[25-8*i]<<48)|
                  ((uint64_t)b[26-8*i]<<40)|((uint64_t)b[27-8*i]<<32)|
                  ((uint64_t)b[28-8*i]<<24)|((uint64_t)b[29-8*i]<<16)|
                  ((uint64_t)b[30-8*i]<< 8)|              b[31-8*i];
}
static inline void sc_to_b32(uint8_t b[32], const sc *a) {
    for (int i = 0; i < 4; i++) {
        b[24-8*i]=(a->n[i]>>56)&0xFF; b[25-8*i]=(a->n[i]>>48)&0xFF;
        b[26-8*i]=(a->n[i]>>40)&0xFF; b[27-8*i]=(a->n[i]>>32)&0xFF;
        b[28-8*i]=(a->n[i]>>24)&0xFF; b[29-8*i]=(a->n[i]>>16)&0xFF;
        b[30-8*i]=(a->n[i]>> 8)&0xFF; b[31-8*i]= a->n[i]     &0xFF;
    }
}

static int fe_cmp_raw(const uint32_t a[8], const uint32_t b[8]) {
    for (int i = 7; i >= 0; i--) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return  1;
    }
    return 0;
}
static void u256_sub(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)t;
        borrow = (t >> 32) & 1;
    }
}
static void fe_norm(fe *r) {
    if (fe_cmp_raw(r->n, FE_P) >= 0)
        u256_sub(r->n, r->n, FE_P);
}

static void fe_add(fe *r, const fe *a, const fe *b) {
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)a->n[i] + b->n[i] + carry;
        r->n[i] = (uint32_t)t; carry = t >> 32;
    }
    if (carry) {
        uint64_t c2 = 977;
        for (int i = 0; i < 8 && c2; i++) {
            uint64_t t2 = (uint64_t)r->n[i] + c2; r->n[i] = (uint32_t)t2; c2 = t2>>32;
        }
        uint64_t c3 = 1;
        for (int i = 1; i < 8 && c3; i++) {
            uint64_t t3 = (uint64_t)r->n[i] + c3; r->n[i] = (uint32_t)t3; c3 = t3>>32;
        }
    }
    fe_norm(r);
}

static void fe_sub(fe *r, const fe *a, const fe *b) {
    uint32_t negb[8]; u256_sub(negb, FE_P, b->n);
    fe nb; memcpy(nb.n, negb, 32);
    fe_add(r, a, &nb);
}

static inline void fe_muladd(uint64_t *lo, uint64_t *hi, uint32_t a, uint32_t b) {
    uint64_t prod = (uint64_t)a * b;
    uint64_t old  = *lo;
    *lo += prod;
    if (*lo < old) (*hi)++;
}

static void fe_mul(fe *r, const fe *a, const fe *b) {
    uint64_t t_lo[16] = {0}, t_hi[16] = {0};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            fe_muladd(&t_lo[i+j], &t_hi[i+j], a->n[i], b->n[j]);
    for (int i = 0; i < 15; i++) {
        uint64_t c_lo = (t_lo[i] >> 32) + (t_hi[i] << 32);
        uint64_t c_hi = t_hi[i] >> 32;
        t_lo[i] &= 0xFFFFFFFF;
        t_hi[i]  = 0;
        uint64_t old = t_lo[i+1];
        t_lo[i+1] += c_lo;
        if (t_lo[i+1] < old) t_hi[i+1]++;
        t_hi[i+1] += c_hi;
    }
    uint64_t acc[9] = {0};
    for (int i = 0; i < 8; i++) {
        acc[i]   += t_lo[i] + t_lo[8+i] * 977ULL;
        acc[i+1] += t_lo[8+i];
    }
    for (int i = 0; i < 8; i++) { acc[i+1] += acc[i]>>32; acc[i] &= 0xFFFFFFFF; }
    if (acc[8]) {
        acc[0] += acc[8] * 977ULL;
        acc[1] += acc[8];
        acc[8]  = 0;
        for (int i = 0; i < 8; i++) { acc[i+1] += acc[i]>>32; acc[i] &= 0xFFFFFFFF; }
    }
    for (int i = 0; i < 8; i++) r->n[i] = (uint32_t)acc[i];
    fe_norm(r);
}

static inline void fe_sqr(fe *r, const fe *a) { fe_mul(r, a, a); }

static inline int fe_is_zero(const fe *a) {
    fe t = *a; fe_norm(&t);
    uint32_t acc = 0;
    for (int i = 0; i < 8; i++) acc |= t.n[i];
    return acc == 0;
}
static inline int fe_is_odd(const fe *a) {
    fe t = *a; fe_norm(&t); return t.n[0] & 1;
}
static void fe_negate(fe *r, const fe *a) {
    fe z = {0}; fe_sub(r, &z, a);
}

static void fe_inv(fe *r, const fe *a) {
    static const uint32_t PM2[8] = {
        0xFFFFFC2DUL, 0xFFFFFFFEUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL };
    fe result = {0}; result.n[0] = 1;
    fe base   = *a;
    for (int i = 0; i < 256; i++) {
        if ((PM2[i/32] >> (i%32)) & 1) fe_mul(&result, &result, &base);
        fe_sqr(&base, &base);
    }
    *r = result;
}

static void fe_sqrt(fe *r, const fe *a) {
    static const uint32_t EXP[8] = {
        0xBFFFFF0CUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL,
        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0x3FFFFFFFUL };
    fe result = {0}; result.n[0] = 1;
    fe base   = *a;
    for (int i = 0; i < 256; i++) {
        if ((EXP[i/32] >> (i%32)) & 1) fe_mul(&result, &result, &base);
        fe_sqr(&base, &base);
    }
    *r = result;
}

static inline int sc_is_zero(const sc *a) {
    return (a->n[0]|a->n[1]|a->n[2]|a->n[3]) == 0;
}
static inline int sc_get_bit(const sc *a, int i) {
    return (a->n[i/64] >> (i%64)) & 1;
}

static void sc_reduce_once(sc *r) {
    int ge = 1;
    for (int i = 3; i >= 0; i--) {
        if (r->n[i] < SC_N[i]) { ge = 0; break; }
        if (r->n[i] > SC_N[i]) { ge = 1; break; }
    }
    if (ge) {
        uint64_t borrow = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t prev = r->n[i];
            uint64_t sub  = SC_N[i] + borrow;
            r->n[i]       = prev - sub;
            borrow        = (prev < sub) ? 1 : 0;
        }
    }
}

// ── FIX 1: sc_add ────────────────────────────────────────────────────────
static const uint64_t SC_R_LIMBS[4] = {
    0x402DA1732FC9BEBFULL, 0x4551231950B75FC4ULL, 0x1ULL, 0x0ULL };

static void sc_add(sc *r, const sc *a, const sc *b) {
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t ab   = a->n[i] + b->n[i];
        uint64_t ab_c = (ab < a->n[i]) ? 1ULL : 0ULL;
        uint64_t s    = ab + carry;
        uint64_t s_c  = (s < ab) ? 1ULL : 0ULL;
        r->n[i] = s;
        carry = ab_c + s_c;
    }
    if (carry) {
        uint64_t c2 = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t old = r->n[i];
            uint64_t t   = r->n[i] + SC_R_LIMBS[i] + c2;
            c2 = (t < old || (c2 && t == old)) ? 1ULL : 0ULL;
            r->n[i] = t;
        }
    }
    sc_reduce_once(r);
}

static void sc_sub(sc *r, const sc *a, const sc *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t prev = a->n[i];
        uint64_t sub  = b->n[i] + borrow;
        r->n[i]       = prev - sub;
        borrow        = (prev < sub) ? 1 : 0;
    }
    if (borrow) {
        uint64_t carry = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t ab   = r->n[i] + SC_N[i];
            uint64_t ab_c = (ab < r->n[i]) ? 1ULL : 0ULL;
            uint64_t s    = ab + carry;
            uint64_t s_c  = (s < ab) ? 1ULL : 0ULL;
            r->n[i] = s;
            carry = ab_c + s_c;
        }
    }
}

static inline void mul64(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi) {
    uint64_t a_lo = a & 0xFFFFFFFFULL, a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL, b_hi = b >> 32;
    uint64_t ll = a_lo * b_lo;
    uint64_t lh = a_lo * b_hi;
    uint64_t hl = a_hi * b_lo;
    uint64_t hh = a_hi * b_hi;
    uint64_t mid  = (ll >> 32) + (lh & 0xFFFFFFFFULL) + (hl & 0xFFFFFFFFULL);
    *lo = (ll & 0xFFFFFFFFULL) | (mid << 32);
    *hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
}

static inline void sc_accum(uint64_t *acc_lo, uint64_t *acc_h0, uint64_t *acc_h1, int i,
                             uint64_t prod_lo, uint64_t prod_hi) {
    uint64_t old;
    old = acc_lo[i]; acc_lo[i] += prod_lo;
    if (acc_lo[i] < old) acc_h0[i]++;
    old = acc_h0[i]; acc_h0[i] += prod_hi;
    if (acc_h0[i] < old) acc_h1[i]++;
}

// ── FIX 2: sc_mul ────────────────────────────────────────────────────────
static void sc_mul(sc *r, const sc *a, const sc *b) {
    uint64_t t_lo[8]={0}, t_h0[8]={0}, t_h1[8]={0};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) {
            uint64_t plo, phi;
            mul64(a->n[i], b->n[j], &plo, &phi);
            sc_accum(t_lo, t_h0, t_h1, i+j, plo, phi);
        }
    for (int i = 0; i < 7; i++) {
        uint64_t c_lo = t_h0[i];
        uint64_t c_hi = t_h1[i];
        t_h0[i] = 0; t_h1[i] = 0;
        uint64_t old = t_lo[i+1]; t_lo[i+1] += c_lo;
        if (t_lo[i+1] < old) c_hi++;
        t_h0[i+1] += c_hi;
    }

    sc lo, hi;
    for (int i = 0; i < 4; i++) { lo.n[i] = t_lo[i]; hi.n[i] = t_lo[4+i]; }
    sc_reduce_once(&lo);

    sc result = lo;
    while (!sc_is_zero(&hi)) {
        uint64_t t2_lo[8]={0}, t2_h0[8]={0}, t2_h1[8]={0};
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++) {
                uint64_t plo, phi;
                mul64(hi.n[i], SC_R_LIMBS[j], &plo, &phi);
                sc_accum(t2_lo, t2_h0, t2_h1, i+j, plo, phi);
            }
        for (int i = 0; i < 7; i++) {
            uint64_t c_lo = t2_h0[i], c_hi = t2_h1[i];
            t2_h0[i] = 0; t2_h1[i] = 0;
            uint64_t old = t2_lo[i+1]; t2_lo[i+1] += c_lo;
            if (t2_lo[i+1] < old) c_hi++;
            t2_h0[i+1] += c_hi;
        }
        sc contrib_lo, contrib_hi;
        for (int i=0;i<4;i++) { contrib_lo.n[i]=t2_lo[i]; contrib_hi.n[i]=t2_lo[4+i]; }
        sc_reduce_once(&contrib_lo);
        sc_add(&result, &result, &contrib_lo);
        hi = contrib_hi;
    }
    *r = result;
}

static void sc_negate(sc *r, const sc *a) {
    if (sc_is_zero(a)) { *r = *a; return; }
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t sub = a->n[i] + borrow;
        r->n[i]      = SC_N[i] - sub;
        borrow       = (SC_N[i] < sub) ? 1 : 0;
    }
}

static void tagged_hash(const char *tag, const uint8_t *data, size_t dlen, uint8_t out[32]) {
    uint8_t th[32];
    mbedtls_sha256((const uint8_t *)tag, strlen(tag), th, 0);
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, th, 32);
    mbedtls_sha256_update(&ctx, th, 32);
    mbedtls_sha256_update(&ctx, data, dlen);
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
}

static void jpt_dbl(JPt *R, const JPt *P) {
    if (P->inf) { R->inf = 1; return; }
    fe Y2, S, M, t2, X3, Y3, Z3, t;
    fe_sqr(&Y2, &P->Y);
    fe_mul(&S, &P->X, &Y2); fe_add(&S,&S,&S); fe_add(&S,&S,&S);
    fe_sqr(&M, &P->X); t2=M; fe_add(&M,&M,&t2); fe_add(&M,&M,&t2);
    fe_sqr(&X3, &M); fe_sub(&X3,&X3,&S); fe_sub(&X3,&X3,&S);
    fe_sub(&Y3, &S, &X3); fe_mul(&Y3,&M,&Y3);
    fe_sqr(&t, &Y2); fe_add(&t,&t,&t); fe_add(&t,&t,&t); fe_add(&t,&t,&t);
    fe_sub(&Y3, &Y3, &t);
    fe_mul(&Z3, &P->Y, &P->Z); fe_add(&Z3,&Z3,&Z3);
    R->X=X3; R->Y=Y3; R->Z=Z3; R->inf=0;
}

static void jpt_madd(JPt *R, const JPt *P, const Pt *Q) {
    if (P->inf) {
        R->X=Q->x; R->Y=Q->y;
        memset(R->Z.n, 0, 32); R->Z.n[0]=1;
        R->inf = 0; return;
    }
    fe Z2, Z3, U2, S2, H, r2, H2, H3, X3, Y3, Z3r, tmp;
    fe_sqr(&Z2, &P->Z); fe_mul(&Z3,&Z2,&P->Z);
    fe_mul(&U2,&Q->x,&Z2); fe_mul(&S2,&Q->y,&Z3);
    fe_sub(&H,&U2,&P->X);  fe_sub(&r2,&S2,&P->Y);
    if (fe_is_zero(&H)) {
        if (fe_is_zero(&r2)) { jpt_dbl(R, P); }
        else                 { R->inf = 1; }
        return;
    }
    fe_sqr(&H2,&H); fe_mul(&H3,&H2,&H);
    fe_sqr(&X3,&r2);
    fe_sub(&X3,&X3,&H3);
    fe_mul(&tmp,&P->X,&H2); fe_sub(&X3,&X3,&tmp); fe_sub(&X3,&X3,&tmp);
    fe_sub(&Y3,&tmp,&X3); fe_mul(&Y3,&r2,&Y3);
    fe_mul(&tmp,&P->Y,&H3); fe_sub(&Y3,&Y3,&tmp);
    fe_mul(&Z3r,&P->Z,&H);
    R->X=X3; R->Y=Y3; R->Z=Z3r; R->inf=0;
}

static void jpt_to_affine(Pt *r, const JPt *P) {
    if (P->inf) { r->inf=1; return; }
    fe zi, z2i, z3i;
    fe_inv(&zi, &P->Z);
    fe_sqr(&z2i, &zi);
    fe_mul(&z3i, &z2i, &zi);
    fe_mul(&r->x, &P->X, &z2i);
    fe_mul(&r->y, &P->Y, &z3i);
    r->inf = 0;
}

static Pt G_pt;
static bool G_init = false;
static void init_G() {
    if (G_init) return;
    static const uint8_t gx[32] = {
        0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,0x07,
        0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,0x17,0x98 };
    static const uint8_t gy[32] = {
        0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,0x5D,0xA4,0xFB,0xFC,0x0E,0x11,0x08,0xA8,
        0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,0x9C,0x47,0xD0,0x8F,0xFB,0x10,0xD4,0xB8 };
    fe_from_b32(&G_pt.x, gx);
    fe_from_b32(&G_pt.y, gy);
    G_pt.inf = 0; G_init = true;
}

static void pt_mul_base(JPt *R, const sc *k) {
    init_G();
    R->inf = 1;
    for (int i = 255; i >= 0; i--) {
        JPt tmp = *R; jpt_dbl(R, &tmp);
        if (sc_get_bit(k, i)) { tmp = *R; jpt_madd(R, &tmp, &G_pt); }
    }
}

static void pt_mul_pt(JPt *R, const sc *k, const Pt *Q) {
    R->inf = 1;
    for (int i = 255; i >= 0; i--) {
        JPt tmp = *R; jpt_dbl(R, &tmp);
        if (sc_get_bit(k, i)) { tmp = *R; jpt_madd(R, &tmp, Q); }
    }
}

inline bool schnorr_sign(const uint8_t priv32[32], const uint8_t msg32[32], uint8_t sig64[64]) {
    sc d; sc_from_b32(&d, priv32);
    sc_reduce_once(&d);
    if (sc_is_zero(&d)) return false;

    JPt Pj; pt_mul_base(&Pj, &d);
    Pt  P;  jpt_to_affine(&P, &Pj);
    if (fe_is_odd(&P.y)) {
        sc_negate(&d, &d);
        pt_mul_base(&Pj, &d);
        jpt_to_affine(&P, &Pj);
    }

    uint8_t db[32]; sc_to_b32(db, &d);
    uint8_t ni[64]; memcpy(ni, db, 32); memcpy(ni+32, msg32, 32);
    uint8_t kb[32]; tagged_hash("BIP0340/nonce", ni, 64, kb);
    sc k; sc_from_b32(&k, kb); sc_reduce_once(&k);
    if (sc_is_zero(&k)) return false;

    JPt Rj; pt_mul_base(&Rj, &k);
    Pt  Ra; jpt_to_affine(&Ra, &Rj);
    if (fe_is_odd(&Ra.y)) { sc_negate(&k, &k); }

    uint8_t rx[32], px[32];
    fe_to_b32(rx, &Ra.x); fe_to_b32(px, &P.x);
    uint8_t ch[96]; memcpy(ch, rx, 32); memcpy(ch+32, px, 32); memcpy(ch+64, msg32, 32);
    uint8_t eb[32]; tagged_hash("BIP0340/challenge", ch, 96, eb);
    sc e; sc_from_b32(&e, eb);

    sc ed; sc_mul(&ed, &e, &d);
    sc s;  sc_add(&s, &k, &ed);

    memcpy(sig64, rx, 32);
    sc_to_b32(sig64+32, &s);
    return true;
}

inline bool bip340_make_key(uint8_t priv32[32], uint8_t pub32[32]) {
    sc d; sc_from_b32(&d, priv32); sc_reduce_once(&d);
    if (sc_is_zero(&d)) return false;
    JPt Pj; pt_mul_base(&Pj, &d);
    Pt  P;  jpt_to_affine(&P, &Pj);
    if (fe_is_odd(&P.y)) {
        sc_negate(&d, &d);
        pt_mul_base(&Pj, &d);
        jpt_to_affine(&P, &Pj);
    }
    sc_to_b32(priv32, &d);
    fe_to_b32(pub32, &P.x);
    return true;
}

static bool ecdh_raw(const uint8_t priv32[32], const uint8_t xpub32[32], uint8_t shared[32]) {
    sc d; sc_from_b32(&d, priv32); sc_reduce_once(&d);
    if (sc_is_zero(&d)) return false;
    fe x, y, t;
    fe_from_b32(&x, xpub32);
    fe_sqr(&t, &x); fe_mul(&t, &t, &x);
    fe c7 = {0}; c7.n[0] = 7; fe_add(&t, &t, &c7);
    fe_sqrt(&y, &t);
    // SEC: invalid-curve check. fe_sqrt is a blind (p+1)/4 exponentiation and
    // returns an arbitrary value when t is a non-residue, i.e. when xpub32 is
    // not the x-coordinate of a secp256k1 point. Without this check we would
    // run a scalar mult with the private key on an attacker-supplied point of
    // unknown group structure. Verify y^2 == x^3 + 7 and fail closed.
    { fe y2, dz; fe_sqr(&y2, &y); fe_sub(&dz, &y2, &t);
      if (!fe_is_zero(&dz)) return false; }
    if (fe_is_odd(&y)) fe_negate(&y, &y);
    Pt Q; Q.x=x; Q.y=y; Q.inf=0;
    JPt Rj; pt_mul_pt(&Rj, &d, &Q);
    if (Rj.inf) return false;
    Pt R; jpt_to_affine(&R, &Rj);
    fe_to_b32(shared, &R.x);
    return true;
}

// 23 Nov 2026 (#61): constant-time ECDH for a LONG-TERM secret scalar.
// ecdh_raw's pt_mul_pt is double-and-add with data-dependent branches, which
// a caller who picks the point can time (the /api/session es term against the
// pairing key g_dDevice). This one runs the scalar multiply in mbedTLS
// (mbedtls_ecp_mul on secp256k1: a fixed comb, with coordinate blinding from
// the RNG). Lifting x to the even-y point and the curve check stay in the code
// above: they only touch the public point. Same answer as ecdh_raw.
#include <mbedtls/ecp.h>
#ifdef ESP_PLATFORM
#include <esp_random.h>
static int ecdh_ct_rng(void*, unsigned char* out, size_t n) { esp_fill_random(out, n); return 0; }
#else
#include <stdlib.h>
static int ecdh_ct_rng(void*, unsigned char* out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (unsigned char)rand(); return 0; }   // host tests only
#endif
static bool ecdh_ct(const uint8_t priv32[32], const uint8_t xpub32[32], uint8_t shared[32]) {
    // Public half: lift x to the even-y point, fail closed off the curve.
    fe x, y, t;
    fe_from_b32(&x, xpub32);
    fe_sqr(&t, &x); fe_mul(&t, &t, &x);
    fe c7 = {0}; c7.n[0] = 7; fe_add(&t, &t, &c7);
    fe_sqrt(&y, &t);
    { fe y2, dz; fe_sqr(&y2, &y); fe_sub(&dz, &y2, &t);
      if (!fe_is_zero(&dz)) return false; }
    if (fe_is_odd(&y)) fe_negate(&y, &y);
    uint8_t q65[65]; q65[0] = 0x04; fe_to_b32(q65 + 1, &x); fe_to_b32(q65 + 33, &y);
    // Secret half: mbedTLS.
    mbedtls_ecp_group grp; mbedtls_ecp_point Q, R; mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&Q); mbedtls_ecp_point_init(&R); mbedtls_mpi_init(&d);
    bool ok = false;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &Q, q65, sizeof q65) == 0 &&
        mbedtls_ecp_check_pubkey(&grp, &Q) == 0 &&
        mbedtls_mpi_read_binary(&d, priv32, 32) == 0 &&
        mbedtls_mpi_cmp_int(&d, 0) > 0 && mbedtls_mpi_cmp_mpi(&d, &grp.N) < 0 &&
        mbedtls_ecp_mul(&grp, &R, &d, &Q, ecdh_ct_rng, nullptr) == 0 &&
        mbedtls_ecp_is_zero(&R) == 0) {
        uint8_t r65[65]; size_t rl = 0;   // R.X is private in mbedTLS 3: write the point and take x
        if (mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &rl, r65, sizeof r65) == 0 && rl == 65) {
            memcpy(shared, r65 + 1, 32); ok = true;
        }
        memset(r65, 0, sizeof r65);
    }
    mbedtls_mpi_free(&d); mbedtls_ecp_point_free(&R); mbedtls_ecp_point_free(&Q); mbedtls_ecp_group_free(&grp);
    memset(q65, 0, sizeof q65);
    if (!ok) fav_wipe(shared, 32);
    return ok;
}

