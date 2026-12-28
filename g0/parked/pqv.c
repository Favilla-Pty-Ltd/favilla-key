/* pqv.c: quantum-safe vault locks, the KEY's side. See pqv.h and docs/PQSB_SPLIT.md. */
#include "pqv.h"
#include <string.h>
#include "sha256.h"
#include "sha512.h"
#include "ripemd160.h"

/* ---------------------------------------------------------------- numbers mod n, 32-byte big-endian */
static const uint8_t NN[32] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
    0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41 };
/* r = X(kG), k = (n + 1) / 2: 21 bytes. Its inverse mod n. */
static const uint8_t RX[21] = {
    0x3b,0x78,0xce,0x56,0x3f,0x89,0xa0,0xed,0x94,0x14,0xf5,0xaa,0x28,0xad,0x0d,0x96,0xd6,0x79,0x5f,0x9c,0x63 };
static const uint8_t RINV[32] = {
    0x8e,0xb3,0xea,0xf1,0x83,0x36,0x6f,0x8d,0xec,0x87,0x5d,0x3d,0x1a,0x86,0xc3,0x67,
    0xb7,0x5c,0xa8,0x4a,0x06,0xfe,0xbf,0xc7,0xbd,0x1b,0x54,0x29,0x81,0x39,0x9a,0x44 };

static int u_cmp(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 32); }
static int u_zero(const uint8_t *a) { for (int i = 0; i < 32; i++) if (a[i]) return 0; return 1; }
static int u_add(uint8_t *r, const uint8_t *a, const uint8_t *b) {
    unsigned c = 0;
    for (int i = 31; i >= 0; i--) { unsigned v = (unsigned)a[i] + b[i] + c; r[i] = (uint8_t)v; c = v >> 8; }
    return (int)c;
}
static int u_sub(uint8_t *r, const uint8_t *a, const uint8_t *b) {
    int br = 0;
    for (int i = 31; i >= 0; i--) { int v = (int)a[i] - b[i] - br; br = v < 0; r[i] = (uint8_t)(v + (br ? 256 : 0)); }
    return br;
}
static void u_reduce(uint8_t *a) { if (u_cmp(a, NN) >= 0) u_sub(a, a, NN); }
static void m_add(uint8_t *r, const uint8_t *a, const uint8_t *b) {
    if (u_add(r, a, b) || u_cmp(r, NN) >= 0) u_sub(r, r, NN);
}
static void m_sub(uint8_t *r, const uint8_t *a, const uint8_t *b) { if (u_sub(r, a, b)) u_add(r, r, NN); }
static void m_neg(uint8_t *r, const uint8_t *a) {
    if (u_zero(a)) { memset(r, 0, 32); return; }
    u_sub(r, NN, a);
}
static void m_half(uint8_t *r, const uint8_t *a) {           /* a * (n + 1) / 2 mod n, a < n */
    uint8_t t[32]; int c = 0;
    if (a[31] & 1) c = u_add(t, a, NN); else memcpy(t, a, 32);
    for (int i = 0; i < 32; i++) { uint8_t nb = (uint8_t)(t[i] & 1); r[i] = (uint8_t)((t[i] >> 1) | (c << 7)); c = nb; }
}
static void u_set_pow2(uint8_t *a, int bit) { memset(a, 0, 32); a[31 - bit / 8] = (uint8_t)(1u << (bit % 8)); }
static void u_shl(uint8_t *r, const uint8_t *a, int bits) {  /* r = a << bits (bits < 256), dropped above 2^256 */
    uint8_t t[32] = {0}; int B = bits / 8, b = bits % 8;
    for (int i = 0; i < 32; i++) {
        int src = i + B; if (src >= 32) break;
        unsigned v = (unsigned)a[src] << b;
        if (b && src + 1 < 32) v |= a[src + 1] >> (8 - b);
        t[i] = (uint8_t)v;
    }
    memcpy(r, t, 32);
}
static void u_mul_small(uint8_t *r, const uint8_t *a, uint32_t m) {
    uint64_t c = 0;
    for (int i = 31; i >= 0; i--) { uint64_t v = (uint64_t)a[i] * m + c; r[i] = (uint8_t)v; c = v >> 8; }
}
static uint32_t u_div_small(uint8_t *q, const uint8_t *a, uint32_t m) {
    uint64_t rem = 0;
    for (int i = 0; i < 32; i++) { uint64_t v = (rem << 8) | a[i]; q[i] = (uint8_t)(v / m); rem = v % m; }
    return (uint32_t)rem;
}
static int u_bitlen(const uint8_t *a) {
    for (int i = 0; i < 32; i++) if (a[i]) { int b = 8; while (!(a[i] & (1u << (b - 1)))) b--; return (31 - i) * 8 + b; }
    return 0;
}

/* a = 2^(8b - 9), L = 2^(8b - 1) - 1, b = D - 28: T = (r, u) has exactly D bytes when a <= u <= L. */
static void bounds(uint8_t D, uint8_t a[32], uint8_t L[32]) {
    int b = D - 28; uint8_t one[32] = {0}; one[31] = 1;
    u_set_pow2(a, 8 * b - 9);
    u_set_pow2(L, 8 * b - 1); u_sub(L, L, one);
}

/* ---------------------------------------------------------------- layouts (theirs, docs/pins.md) */
int pqv_layout(uint8_t level, uint8_t D[PQV_H_MAX]) {
    uint8_t first; const int h = (level & PQV_TAGS) ? PQV_H_TAGS : PQV_H_PINS;
    switch (level & 0x7F) {                                           /* the same names in both locks */
    case PQV_LEVEL_TEST: first = 59; break;
    case 64: first = 58; break;
    case 72: first = 57; break;
    case 80: first = 56; break;
    case 88: first = 55; break;
    default: return 0;
    }
    memset(D, 0, PQV_H_MAX);
    D[0] = first;
    for (int i = 1; i < h; i++) D[i] = 59;
    return h;
}

/* ---------------------------------------------------------------- encodings */
static size_t der_int(uint8_t *o, const uint8_t *v, size_t n) {   /* minimal positive integer */
    size_t i = 0; while (i < n - 1 && v[i] == 0) i++;
    size_t k = 0;
    if (v[i] & 0x80) o[k++] = 0;
    memcpy(o + k, v + i, n - i); return k + n - i;
}
static size_t der_sig(uint8_t *o, const uint8_t *r, size_t rn, const uint8_t s[32]) {   /* with type ALL */
    uint8_t a[34], b[34]; size_t la = der_int(a, r, rn), lb = der_int(b, s, 32);
    size_t k = 0;
    o[k++] = 0x30; o[k++] = (uint8_t)(4 + la + lb);
    o[k++] = 0x02; o[k++] = (uint8_t)la; memcpy(o + k, a, la); k += la;
    o[k++] = 0x02; o[k++] = (uint8_t)lb; memcpy(o + k, b, lb); k += lb;
    o[k++] = 0x01; return k;
}
static void sha256d(const uint8_t *d, size_t n, uint8_t out[32]) { uint8_t h[32]; sha256(d, n, h); sha256(h, 32, out); }
static void put32le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void put64le(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32le(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t get64le(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | p[i]; return v; }

/* ---------------------------------------------------------------- the script (their layout, docs/pins.md) */
enum { OP_0 = 0x00, OP_1 = 0x51, OP_2DROP = 0x6d, OP_2DUP = 0x6e, OP_3DUP = 0x6f, OP_DROP = 0x75, OP_OVER = 0x78, OP_PICK = 0x79, OP_ROLL = 0x7a,
       OP_SIZE = 0x82, OP_EQUALVERIFY = 0x88, OP_ABS = 0x90, OP_ADD = 0x93, OP_SUB = 0x94, OP_RIPEMD160 = 0xa6, OP_HASH160 = 0xa9,
       OP_CODESEPARATOR = 0xab, OP_CHECKSIG = 0xac, OP_CHECKSIGVERIFY = 0xad };

typedef struct { uint8_t *p; size_t n, cap; int bad; } wbuf;
static void w1(wbuf *w, uint8_t b) { if (w->n < w->cap) w->p[w->n++] = b; else w->bad = 1; }
static void wpush(wbuf *w, const uint8_t *d, size_t n) {           /* pushes of at most 75 bytes are all this needs */
    if (n == 0 || n > 75) { w->bad = 1; return; }
    w1(w, (uint8_t)n); for (size_t i = 0; i < n; i++) w1(w, d[i]);
}
static void wnum(wbuf *w, int v) {                                   /* the shortest push of 0 .. 32767 */
    if (v == 0) { w1(w, OP_0); return; }
    if (v <= 16) { w1(w, (uint8_t)(OP_1 + v - 1)); return; }
    uint8_t e[3]; size_t k = 0;
    while (v) { e[k++] = (uint8_t)v; v >>= 8; }
    if (e[k - 1] & 0x80) e[k++] = 0;
    wpush(w, e, k);
}

/* Labels of the witness items under the pool, bottom first: [tag] T A H B idx for each position, the last first. */
enum { LB_TAG, LB_T, LB_A, LB_H, LB_B, LB_IDX };
#define LBL(t, i) ((t) * 16 + (i))
static void gates_and_key(pqv_lock_t *L, wbuf *w, int pool);
static int build_script_pins(pqv_lock_t *L) {
    int below[PQV_H_PINS * 6], nb = 0;
    for (int i = PQV_H_PINS - 1; i >= 0; i--) {
        if (i < PQV_K) below[nb++] = LBL(LB_TAG, i);
        below[nb++] = LBL(LB_T, i); below[nb++] = LBL(LB_A, i); below[nb++] = LBL(LB_H, i);
        below[nb++] = LBL(LB_B, i); below[nb++] = LBL(LB_IDX, i);
    }
    int pool = PQV_N_PINS, top = 0;
#define FIND(lb) ({ int _k = -1; for (int _j = 0; _j < nb; _j++) if (below[_j] == (lb)) { _k = _j; break; } _k; })
#define DEPTH(lb) (top + pool + nb - 1 - FIND(lb))
#define REMOVE(lb) do { int _k = FIND(lb); for (int _j = _k; _j < nb - 1; _j++) below[_j] = below[_j + 1]; nb--; } while (0)
    wbuf w = { L->script, 0, sizeof L->script, 0 };
    for (int j = PQV_N_PINS; j >= 1; j--) wpush(&w, L->com[j - 1], 20);   /* C_n first, C_1 on top */
    for (int i = 0; i < PQV_H_PINS; i++) {
        if (i < PQV_K) { wnum(&w, DEPTH(LBL(LB_IDX, i))); w1(&w, OP_PICK); }
        else { wnum(&w, DEPTH(LBL(LB_IDX, i))); w1(&w, OP_ROLL); REMOVE(LBL(LB_IDX, i)); }
        w1(&w, OP_ROLL); pool--; top = 1;
        wnum(&w, DEPTH(LBL(LB_H, i))); w1(&w, OP_PICK); w1(&w, OP_HASH160); w1(&w, OP_EQUALVERIFY); top = 0;
        if (i < PQV_K) {
            wnum(&w, DEPTH(LBL(LB_IDX, i))); w1(&w, OP_ROLL); REMOVE(LBL(LB_IDX, i));
            if (i) { wnum(&w, i); w1(&w, OP_ADD); }
            w1(&w, OP_ROLL); pool--; top = 1;
            wnum(&w, DEPTH(LBL(LB_TAG, i))); w1(&w, OP_ROLL); w1(&w, OP_RIPEMD160); w1(&w, OP_EQUALVERIFY);
            REMOVE(LBL(LB_TAG, i)); top = 0;
        }
    }
#undef FIND
#undef DEPTH
#undef REMOVE
    gates_and_key(L, &w, pool);
    if (w.bad) return 0;
    L->script_len = (uint16_t)w.n;
    sha256(L->script, w.n, L->program);
    return 1;
}

/* The end of both scripts: the pool dropped, the gate of each position, the co-signature key. */
static void gates_and_key(pqv_lock_t *L, wbuf *w, int pool) {
    for (int i = 0; i < pool / 2; i++) w1(w, OP_2DROP);
    if (pool % 2) w1(w, OP_DROP);
    L->codes[0] = 0;
    for (int i = 0; i < L->h; i++) {
        w1(w, OP_OVER); wnum(w, 3); w1(w, OP_PICK); w1(w, OP_CHECKSIGVERIFY);
        wnum(w, 3); w1(w, OP_PICK); w1(w, OP_SIZE); wnum(w, L->D[i]); w1(w, OP_EQUALVERIFY);
        w1(w, OP_OVER); w1(w, OP_CHECKSIGVERIFY);
        w1(w, OP_CODESEPARATOR); L->codes[i + 1] = (uint16_t)w->n;
        w1(w, OP_CHECKSIGVERIFY); w1(w, OP_CHECKSIGVERIFY);
    }
    wpush(w, L->pub, 33); w1(w, OP_CHECKSIG);
}

/* ---------------------------------------------------------------- the lock with tags (their layout, docs/tags.md)
 * One layout: schedule AllBlCllllf, joins 422. A, B, C check a group's tag: the group's witness numbers are
 * fetched and joined into one number, which picks the tag's commitment. l is a lookup of the group whose copy
 * is on top, f a lookup with a number of its own. Positions are numbered by the order of the lookups. */
static const char TAG_SCHED[] = "AllBlCllllf";
static const uint8_t TAG_M[PQV_G] = { 3, 2, 2 };                  /* copies of each group: joins 4, 2, 2 */
#define TAG_EV 11
typedef struct { char typ; uint8_t g, j, above, pos; } tag_ev;    /* typ: 'T' a tag check, 'l', 'f' */
typedef struct { tag_ev ev[TAG_EV]; uint8_t cp[PQV_G][3]; uint8_t last[PQV_G]; } tag_plan;
static void tag_events(tag_plan *P) {
    uint8_t stg[8], stj[8]; int ns = 0, pos = 0;
    memset(P, 0, sizeof *P);
    for (int i = 0; i < TAG_EV; i++) {
        const char ch = TAG_SCHED[i]; tag_ev *e = &P->ev[i];
        if (ch >= 'A' && ch <= 'C') {
            const uint8_t g = (uint8_t)(ch - 'A');
            for (uint8_t j = 0; j < TAG_M[g]; j++) { stg[ns] = g; stj[ns] = j; ns++; }
            e->typ = 'T'; e->g = g; e->above = (uint8_t)ns;
        } else if (ch == 'l') {
            ns--; e->typ = 'l'; e->g = stg[ns]; e->j = stj[ns]; e->above = (uint8_t)ns; e->pos = (uint8_t)pos;
            P->cp[e->g][e->j] = (uint8_t)pos; P->last[e->g] = (uint8_t)i; pos++;
        } else { e->typ = 'f'; e->above = (uint8_t)ns; e->pos = (uint8_t)pos; pos++; }
    }
}
/* the joined number of a group: w0 - w1 + w2 (join 4), |w0 - w1| (join 2) */
static int tag_join(int g, const int *w) { if (TAG_M[g] == 3) return w[0] - w[1] + w[2]; return w[0] > w[1] ? w[0] - w[1] : w[1] - w[0]; }

static int build_script_tags(pqv_lock_t *L) {
    tag_plan P; tag_events(&P);
    int below[PQV_G + PQV_H_TAGS * 5], nb = 0;
    for (int g = 0; g < PQV_G; g++) below[nb++] = LBL(LB_TAG, g);
    for (int i = PQV_H_TAGS - 1; i >= 0; i--) {
        below[nb++] = LBL(LB_T, i); below[nb++] = LBL(LB_A, i); below[nb++] = LBL(LB_H, i);
        below[nb++] = LBL(LB_B, i); below[nb++] = LBL(LB_IDX, i);
    }
    int pool = PQV_N_TAGS, top = 0;
#define FIND(lb) ({ int _k = -1; for (int _j = 0; _j < nb; _j++) if (below[_j] == (lb)) { _k = _j; break; } _k; })
#define DEPTH(lb) (top + pool + nb - 1 - FIND(lb))
#define REMOVE(lb) do { int _k = FIND(lb); for (int _j = _k; _j < nb - 1; _j++) below[_j] = below[_j + 1]; nb--; } while (0)
    wbuf w = { L->script, 0, sizeof L->script, 0 };
    for (int j = PQV_N_TAGS; j >= 1; j--) wpush(&w, L->com[j - 1], 20);   /* C_n first, C_1 on top */
    for (int i = 0; i < TAG_EV; i++) {
        const tag_ev *e = &P.ev[i];
        if (e->typ == 'T') {
            for (int q = 0; q < TAG_M[e->g]; q++) {                       /* the group's numbers, fetched once */
                const int lb = LBL(LB_IDX, P.cp[e->g][q]);
                wnum(&w, DEPTH(lb)); w1(&w, OP_ROLL); REMOVE(lb); top++;
            }
            if (TAG_M[e->g] == 3) { w1(&w, OP_3DUP); w1(&w, OP_SUB); w1(&w, OP_SUB); }
            else { w1(&w, OP_2DUP); w1(&w, OP_SUB); w1(&w, OP_ABS); }
            top++;                                                        /* copies kept, the joined number on top */
            w1(&w, OP_ROLL); pool--;                                      /* the commitment of the tag */
            wnum(&w, DEPTH(LBL(LB_TAG, e->g))); w1(&w, OP_ROLL); w1(&w, OP_RIPEMD160); w1(&w, OP_EQUALVERIFY);
            REMOVE(LBL(LB_TAG, e->g)); top--;
        } else {
            if (e->typ == 'f') { const int lb = LBL(LB_IDX, e->pos); wnum(&w, DEPTH(lb)); w1(&w, OP_ROLL); REMOVE(lb); top++; }
            w1(&w, OP_ROLL); pool--;                                      /* the commitment of the position */
            wnum(&w, DEPTH(LBL(LB_H, e->pos))); w1(&w, OP_PICK); w1(&w, OP_HASH160); w1(&w, OP_EQUALVERIFY); top--;
        }
    }
#undef FIND
#undef DEPTH
#undef REMOVE
    if (top != 0) return 0;
    gates_and_key(L, &w, pool);
    if (w.bad) return 0;
    L->script_len = (uint16_t)w.n;
    sha256(L->script, w.n, L->program);
    return 1;
}
static int build_script(pqv_lock_t *L) { return (L->level & PQV_TAGS) ? build_script_tags(L) : build_script_pins(L); }

/* ---------------------------------------------------------------- the secrets, from the seed */
typedef struct { uint8_t root[64]; uint32_t index; uint8_t level; } drbg;
static void draw(const drbg *g, const char tag[4], uint32_t item, uint32_t ctr, uint8_t out[32]) {
    uint8_t msg[17], h[64];
    memcpy(msg, tag, 4);
    msg[4] = (uint8_t)(g->index >> 24); msg[5] = (uint8_t)(g->index >> 16); msg[6] = (uint8_t)(g->index >> 8); msg[7] = (uint8_t)g->index;
    msg[8] = g->level;
    msg[9] = (uint8_t)(item >> 24); msg[10] = (uint8_t)(item >> 16); msg[11] = (uint8_t)(item >> 8); msg[12] = (uint8_t)item;
    msg[13] = (uint8_t)(ctr >> 24); msg[14] = (uint8_t)(ctr >> 16); msg[15] = (uint8_t)(ctr >> 8); msg[16] = (uint8_t)ctr;
    hmac_sha512(g->root, 64, msg, sizeof msg, h);
    memcpy(out, h, 32);
    memset(h, 0, sizeof h);
}

volatile uint8_t pqv_stage = 0;

int pqv_derive(const secp256k1_context *ctx, const uint8_t seed[64], uint32_t index, uint8_t level, pqv_lock_t *L) {
    return pqv_derive_kind(ctx, seed, index, level, 0, L);
}

int pqv_derive_kind(const secp256k1_context *ctx, const uint8_t seed[64], uint32_t index, uint8_t level, int strong, pqv_lock_t *L) {
    static const char LABEL[] = "Favilla PQSB lock v1", STRONG[] = "Favilla PQSB strong v1";
    memset(L, 0, sizeof *L);
    if (strong && !(level & PQV_TAGS)) return PQV_E_ARG;           /* a strong vault is a lock with tags */
    const int H = pqv_layout(level, L->D);
    if (!H) return PQV_E_ARG;
    L->level = level; L->index = index; L->h = (uint8_t)H; L->n = (level & PQV_TAGS) ? PQV_N_TAGS : PQV_N_PINS;
    const int N_ = L->n;
    drbg g; g.index = index; g.level = level;
    if (strong) hmac_sha512((const uint8_t *)STRONG, sizeof STRONG - 1, seed, 64, g.root);
    else hmac_sha512((const uint8_t *)LABEL, sizeof LABEL - 1, seed, 64, g.root);
    L->strong = strong ? 1 : 0;
    if (strong) draw(&g, "nkey", 0, 0, L->nkey);

    /* Their cells: lo = L + 1, hi = (n - 1) / 2 - L, width = (hi - lo + 1) / N, spread = width - 2L - 1, with L of
     * the loosest position (59 bytes in every layout here). Each secret in a cell of its own, the cells in a
     * secret order: every two of the 2N windows around +-s stay more than 2L apart. */
    uint8_t a[32], Lm[32], one[32] = {0}, lo[32], hi[32], width[32], spread[32], t[32];
    one[31] = 1;
    bounds(59, a, Lm);
    u_add(lo, Lm, one);
    memcpy(hi, NN, 32); u_sub(hi, hi, one); { uint8_t c = 0; for (int i = 0; i < 32; i++) { uint8_t nb = hi[i] & 1; hi[i] = (uint8_t)(hi[i] >> 1 | c << 7); c = nb; } }
    u_sub(hi, hi, Lm);
    u_sub(t, hi, lo); u_add(t, t, one); u_div_small(width, t, (uint32_t)N_);
    u_sub(spread, width, Lm); u_sub(spread, spread, Lm); u_sub(spread, spread, one);
    int sbits = u_bitlen(spread);
    if (sbits <= 200) return PQV_E_INTERNAL;

    uint8_t cells[PQV_N_MAX];
    for (int i = 0; i < N_; i++) cells[i] = (uint8_t)i;
    for (int i = N_ - 1; i > 0; i--) {                             /* Fisher-Yates; bias below 2^-248 */
        uint8_t r[32], q[32]; draw(&g, "perm", (uint32_t)i, 0, r);
        uint32_t j = u_div_small(q, r, (uint32_t)i + 1);
        uint8_t x = cells[i]; cells[i] = cells[j]; cells[j] = x;
    }
    for (int j = 0; j < N_; j++) {
        uint8_t x[32];
        for (uint32_t ctr = 0;; ctr++) {
            draw(&g, "scal", (uint32_t)j, ctr, x);
            int drop = 256 - sbits;                                   /* keep the low sbits bits */
            for (int b = 0; b < drop / 8; b++) x[b] = 0;
            if (drop % 8) x[drop / 8] &= (uint8_t)(0xFF >> (drop % 8));
            if (u_cmp(x, spread) < 0) break;
            if (ctr > 64) return PQV_E_INTERNAL;
        }
        u_mul_small(t, width, cells[j]);
        u_add(t, t, lo); u_add(L->s[j], t, x);
        L->open_len[j] = (uint8_t)der_sig(L->open[j], RX, sizeof RX, L->s[j]);
        hash160(L->open[j], L->open_len[j], L->com[j]);
    }
    for (int i = 0; i < N_; i++)
        for (int j = i + 1; j < N_; j++)
            if (!memcmp(L->com[i], L->com[j], 20)) return PQV_E_INTERNAL;

    for (uint32_t ctr = 0;; ctr++) {
        draw(&g, "ckey", 0, ctr, L->key);
        if (secp256k1_ec_seckey_verify(ctx, L->key)) break;
        if (ctr > 64) return PQV_E_INTERNAL;
    }
    secp256k1_pubkey pk; size_t pl = 33;
    if (!secp256k1_ec_pubkey_create(ctx, &pk, L->key)) return PQV_E_INTERNAL;
    secp256k1_ec_pubkey_serialize(ctx, L->pub, &pl, &pk, SECP256K1_EC_COMPRESSED);
    memset(&g, 0, sizeof g);
    if (!build_script(L)) return PQV_E_INTERNAL;
    pqv_stage = 4;
    return PQV_OK;
}

void pqv_coarse(const uint8_t s[32], uint8_t out[7]) {
    /* s >> 204 is below 2^51: bytes 0..6 of s hold bits 255..200; shift right by 4. */
    uint8_t c = 0;
    for (int i = 0; i < 7; i++) { out[i] = (uint8_t)(c << 4 | s[i] >> 4); c = s[i] & 0x0F; }
}

size_t pqv_export(const pqv_lock_t *L, uint8_t *out, size_t cap) {
    if (cap < (size_t)PQV_EXPORT_OF(L->n)) return 0;
    size_t k = 0;
    memcpy(out, "FVPL", 4); k = 4; out[k++] = L->strong ? 2 : 1; out[k++] = L->level; put32le(out + k, L->index); k += 4;
    memcpy(out + k, L->program, 32); k += 32; memcpy(out + k, L->pub, 33); k += 33; out[k++] = L->n;
    for (int j = 0; j < L->n; j++) { memcpy(out + k, L->com[j], 20); k += 20; }
    for (int j = 0; j < L->n; j++) { pqv_coarse(L->s[j], out + k); k += 7; }
    return k;
}

/* ---------------------------------------------------------------- the predicate */
int pqv_coarse_test(const uint8_t d[32], int e, const uint8_t coarse[7], uint8_t D) {
    if (D < 55 || D > 59 || (e != 1 && e != -1)) return 0;            /* 2^P must stay below a */
    uint8_t c[32] = {0}, slo[32], shi[32], w[32], tlo[32], thi[32], a[32], L[32], nL[32], na[32];
    memcpy(c + 25, coarse, 7);
    u_shl(slo, c, PQV_P);
    u_set_pow2(w, PQV_P); { uint8_t one[32] = {0}; one[31] = 1; u_sub(w, w, one); }   /* 2^P - 1 */
    u_add(shi, slo, w);
    if (u_cmp(shi, NN) >= 0) return 0;
    if (e == 1) m_add(tlo, d, slo); else m_sub(tlo, d, shi);
    if (u_add(thi, tlo, w) || u_cmp(thi, NN) >= 0) return 0;          /* wraps through 0: all below a or above n - a */
    bounds(D, a, L);
    u_sub(nL, NN, L); u_sub(na, NN, a);
    if ((u_cmp(tlo, a) >= 0 && u_cmp(thi, L) <= 0) || (u_cmp(tlo, nL) >= 0 && u_cmp(thi, na) <= 0)) return 1;
    int apart1 = u_cmp(thi, a) < 0 || u_cmp(tlo, L) > 0;
    int apart2 = u_cmp(thi, nL) < 0 || u_cmp(tlo, na) > 0;
    return (apart1 && apart2) ? 0 : -1;
}

int pqv_coarse_zero(const uint8_t z0[32], const uint8_t z1[32], int e, const uint8_t coarse[7]) {
    uint8_t c[32] = {0}, slo[32], shi[32], w[32], sa[32], sb[32];
    memcpy(c + 25, coarse, 7);
    u_shl(slo, c, PQV_P);
    u_set_pow2(w, PQV_P); { uint8_t one[32] = {0}; one[31] = 1; u_sub(w, w, one); }
    u_add(shi, slo, w);
    m_add(sa, z1, z1); if (e == -1) m_neg(sa, sa);                    /* key A zero: e s / 2 = z1 */
    m_add(sb, z0, z0); if (e == 1) m_neg(sb, sb);                     /* key B zero: e s / 2 = -z0 */
    return (u_cmp(sa, slo) >= 0 && u_cmp(sa, shi) <= 0) || (u_cmp(sb, slo) >= 0 && u_cmp(sb, shi) <= 0);
}

/* u = min(t, n - t) for t = d + e s; 1 if a <= u <= L. */
static int exact_test(const uint8_t d[32], int e, const uint8_t s[32], uint8_t D, uint8_t u[32]) {
    uint8_t t[32], nt[32], a[32], L[32];
    if (e == 1) m_add(t, d, s); else m_sub(t, d, s);
    m_neg(nt, t);
    memcpy(u, u_cmp(t, nt) <= 0 ? t : nt, 32);
    bounds(D, a, L);
    return u_cmp(u, a) >= 0 && u_cmp(u, L) <= 0;
}

/* ---------------------------------------------------------------- picks and pins (their rules, docs/pins.md) */
static int picks(const uint8_t ent[PQV_H_PINS], uint8_t idx[PQV_H_PINS], uint8_t tags[PQV_K]) {
    uint8_t pool[PQV_N_PINS]; int len = PQV_N_PINS;
    for (int p = 0; p < PQV_N_PINS; p++) pool[p] = (uint8_t)p;
    for (int i = 0; i < PQV_H_PINS; i++) {
        int d = -1;
        for (int p = 0; p < len; p++) if (pool[p] == ent[i]) { d = p; break; }
        if (d < 0) return 0;
        memmove(pool + d, pool + d + 1, (size_t)(len - d - 1)); len--;
        idx[i] = (uint8_t)d;
        if (i < PQV_K) {
            if (d + i >= len) return 0;
            uint8_t x = pool[d + i];
            for (int j = i + 1; j < PQV_H_PINS; j++) if (ent[j] == x) return 0;
            tags[i] = x;
            memmove(pool + d + i, pool + d + i + 1, (size_t)(len - d - i - 1)); len--;
        }
    }
    return 1;
}

/* How many orders of the spend's openings the script takes with only its K tags to show. */
static uint32_t arrangements(const uint8_t gates[PQV_H_PINS], const uint8_t tags[PQV_K], unsigned used, unsigned shown, int i) {
    if (i == PQV_K) { uint32_t f = 1; for (int x = 2; x <= PQV_H_PINS - PQV_K; x++) f *= (uint32_t)x; return f; }
    uint32_t total = 0;
    for (int g = 0; g < PQV_H_PINS; g++) {
        if (used >> g & 1) continue;
        int at = gates[g] + 1, skip = i;
        for (;;) {
            if (at >= PQV_N_PINS) break;
            int gone = 0;
            for (int x = 0; x < PQV_H_PINS; x++) if ((used >> x & 1) && gates[x] == at) gone = 1;
            for (int x = 0; x < PQV_K; x++) if ((shown >> x & 1) && tags[x] == at) gone = 1;
            if (!gone && !skip) break;
            if (!gone) skip--;
            at++;
        }
        if (at >= PQV_N_PINS) continue;
        for (int x = 0; x < PQV_K; x++)
            if (!(shown >> x & 1) && tags[x] == at) total += arrangements(gates, tags, used | 1u << g, shown | 1u << x, i + 1);
    }
    return total;
}

/* ---------------------------------------------------------------- tags over groups (their rules, docs/tags.md)
 * The pool is the entries not yet taken, in order; an entry's place is its number less the taken ones below it. */
typedef struct { const tag_plan *P; uint8_t gone[PQV_N_TAGS]; } tag_pool;
static int tag_rank(const tag_pool *t, int o) { int r = 0; for (int x = 0; x < o; x++) r += !t->gone[x]; return r; }

/* The model of the picks: the witness number of each position for these openings and these tags' entries.
 * 1 if every entry is in the pool when it is wanted and every group's joined number points at its tag. */
static int tag_run(const tag_plan *P, const uint8_t ent[PQV_H_TAGS], const uint8_t tg[PQV_G], uint8_t wnumber[PQV_H_TAGS]) {
    tag_pool t; int w[PQV_H_TAGS], trank[PQV_G] = {0}, tab[PQV_G] = {0};
    t.P = P; memset(t.gone, 0, sizeof t.gone);
    for (int i = 0; i < TAG_EV; i++) {
        const tag_ev *e = &P->ev[i];
        if (e->typ == 'T') {
            if (t.gone[tg[e->g]]) return 0;
            trank[e->g] = tag_rank(&t, tg[e->g]); tab[e->g] = e->above; t.gone[tg[e->g]] = 1;
        } else {
            const int o = ent[e->pos];
            if (t.gone[o]) return 0;
            w[e->pos] = tag_rank(&t, o) + e->above; t.gone[o] = 1;
            if (e->typ == 'l' && i == P->last[e->g]) {
                int wg[3]; for (int q = 0; q < TAG_M[e->g]; q++) wg[q] = w[P->cp[e->g][q]];
                if (tag_join(e->g, wg) - tab[e->g] != trank[e->g]) return 0;
            }
        }
    }
    for (int i = 0; i < PQV_H_TAGS; i++) { if (w[i] < 0 || w[i] > 127) return 0; wnumber[i] = (uint8_t)w[i]; }
    return 1;
}

/* How many (order of the openings, aim of the tags) the script takes when only these openings and these tags
 * can be shown, counted up to cap + 1. The spend itself is one of them. */
typedef struct { tag_pool t; const uint8_t *ent, *tg; unsigned usedo, usedt; int w[PQV_H_TAGS], trank[PQV_G], tab[PQV_G]; uint32_t found, cap; } tag_arr;
static void tag_arr_go(tag_arr *a, int i) {
    if (a->found > a->cap) return;
    if (i == TAG_EV) { a->found++; return; }
    const tag_ev *e = &a->t.P->ev[i];
    if (e->typ == 'T') {
        for (int x = 0; x < PQV_G; x++) {
            const int tgt = a->tg[x];
            if ((a->usedt >> x & 1) || a->t.gone[tgt]) continue;
            const int r0 = a->trank[e->g], b0 = a->tab[e->g];
            a->trank[e->g] = tag_rank(&a->t, tgt); a->tab[e->g] = e->above; a->t.gone[tgt] = 1; a->usedt |= 1u << x;
            tag_arr_go(a, i + 1);
            a->usedt &= ~(1u << x); a->t.gone[tgt] = 0; a->trank[e->g] = r0; a->tab[e->g] = b0;
        }
        return;
    }
    for (int x = 0; x < PQV_H_TAGS; x++) {
        const int o = a->ent[x];
        if ((a->usedo >> x & 1) || a->t.gone[o]) continue;
        const int w0 = a->w[e->pos];
        a->w[e->pos] = tag_rank(&a->t, o) + e->above;
        int fits = 1;
        if (e->typ == 'l' && i == a->t.P->last[e->g]) {
            int wg[3]; for (int q = 0; q < TAG_M[e->g]; q++) wg[q] = a->w[a->t.P->cp[e->g][q]];
            fits = tag_join(e->g, wg) - a->tab[e->g] == a->trank[e->g];
        }
        if (fits) { a->t.gone[o] = 1; a->usedo |= 1u << x; tag_arr_go(a, i + 1); a->usedo &= ~(1u << x); a->t.gone[o] = 0; }
        a->w[e->pos] = w0;
    }
}
static uint32_t tag_arrangements(const tag_plan *P, const uint8_t ent[PQV_H_TAGS], const uint8_t tg[PQV_G], uint32_t cap) {
    tag_arr a; memset(&a, 0, sizeof a);
    a.t.P = P; a.ent = ent; a.tg = tg; a.cap = cap;
    tag_arr_go(&a, 0);
    return a.found;
}

/* ---------------------------------------------------------------- the spend */
typedef struct {
    uint8_t prev[32]; uint32_t vout; uint64_t amount; uint32_t seq, locktime;
    uint8_t n_out; uint64_t value[PQV_MAX_OUT]; uint8_t spk[PQV_MAX_OUT][34]; uint8_t spk_len[PQV_MAX_OUT];
    uint8_t ent[PQV_H_MAX]; int8_t e[PQV_H_MAX]; uint8_t tg[PQV_G];
} req_t;

static int standard_spk(const uint8_t *s, uint8_t n) {
    if (n == 22 && s[0] == 0x00 && s[1] == 0x14) return 1;                         /* P2WPKH */
    if (n == 34 && (s[0] == 0x00 || s[0] == 0x51) && s[1] == 0x20) return 1;       /* P2WSH, P2TR */
    if (n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) return 1;
    if (n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) return 1;
    return 0;
}

static int parse_req(const pqv_lock_t *L, const uint8_t *p, size_t n, req_t *r) {
    size_t k = 0;
#define NEED(x) do { if (k + (x) > n) return PQV_E_ARG; } while (0)
    NEED(4 + 1 + 1 + 4 + 32);
    if (memcmp(p, "FVPS", 4) || p[4] != 1) return PQV_E_ARG;
    if (p[5] != L->level || get32le(p + 6) != L->index || memcmp(p + 10, L->program, 32)) return PQV_E_LOCK;
    k = 42;
    NEED(32 + 4 + 8 + 4 + 4 + 1);
    memcpy(r->prev, p + k, 32); k += 32; r->vout = get32le(p + k); k += 4;
    r->amount = get64le(p + k); k += 8; r->seq = get32le(p + k); k += 4; r->locktime = get32le(p + k); k += 4;
    r->n_out = p[k++];
    if (r->n_out < 1 || r->n_out > PQV_MAX_OUT) return PQV_E_OUTPUTS;
    for (int o = 0; o < r->n_out; o++) {
        NEED(9); r->value[o] = get64le(p + k); k += 8; r->spk_len[o] = p[k++];
        if (r->spk_len[o] > 34) return PQV_E_OUTPUTS;
        NEED(r->spk_len[o]); memcpy(r->spk[o], p + k, r->spk_len[o]); k += r->spk_len[o];
        /* an OP_RETURN data output carries the KEY-first nonce (docs 13), only as the last output; anything else must
           be a standard payment output */
        if (r->spk_len[o] >= 1 && r->spk[o][0] == 0x6a) { if (o != r->n_out - 1) return PQV_E_OUTPUTS; }
        else if (!standard_spk(r->spk[o], r->spk_len[o])) return PQV_E_OUTPUTS;
    }
    NEED(2 * (size_t)L->h);
    for (int i = 0; i < L->h; i++) {
        r->ent[i] = p[k++]; uint8_t sg = p[k++];
        if (r->ent[i] >= L->n || sg > 1) return PQV_E_ARG;
        r->e[i] = sg ? -1 : 1;
    }
    if (L->level & PQV_TAGS) { NEED(PQV_G); for (int g = 0; g < PQV_G; g++) { r->tg[g] = p[k++]; if (r->tg[g] >= L->n) return PQV_E_ARG; } }
    if (k != n) return PQV_E_ARG;
#undef NEED
    /* audit V1: never a time-locked spend */
    if (!(r->seq & PQV_SEQ_NO_RELATIVE) || r->locktime < PQV_LT_START || r->locktime - PQV_LT_START >= PQV_LT_COUNT) return PQV_E_TIMELOCK;
    uint64_t sum = 0;
    for (int o = 0; o < r->n_out; o++) {
        if (r->spk_len[o] >= 1 && r->spk[o][0] == 0x6a) { if (r->value[o] != 0) return PQV_E_OUTPUTS; }  /* the nonce carries no value */
        else { if (r->value[o] > r->amount - sum || r->value[o] == 0) return PQV_E_OUTPUTS; sum += r->value[o]; }
    }
    return PQV_OK;
}

static size_t outputs_ser(const req_t *r, uint8_t *o) {
    size_t k = 0;
    for (int i = 0; i < r->n_out; i++) { put64le(o + k, r->value[i]); k += 8; o[k++] = r->spk_len[i]; memcpy(o + k, r->spk[i], r->spk_len[i]); k += r->spk_len[i]; }
    return k;
}

/* BIP 143 digest of input 0 with the script code from `at`. */
static void digest(const pqv_lock_t *L, const req_t *r, const uint8_t hp[32], const uint8_t hs[32], const uint8_t ho[32],
                   int at, uint8_t z[32]) {
    sha256_ctx c; uint8_t b[16], h[32];
    sha256_init(&c);
    put32le(b, 2); sha256_update(&c, b, 4);
    sha256_update(&c, hp, 32); sha256_update(&c, hs, 32);
    sha256_update(&c, r->prev, 32); put32le(b, r->vout); sha256_update(&c, b, 4);
    size_t cl = (size_t)L->script_len - at;
    if (cl < 0xfd) { b[0] = (uint8_t)cl; sha256_update(&c, b, 1); }
    else { b[0] = 0xfd; b[1] = (uint8_t)cl; b[2] = (uint8_t)(cl >> 8); sha256_update(&c, b, 3); }
    sha256_update(&c, L->script + at, cl);
    put64le(b, r->amount); put32le(b + 8, r->seq); sha256_update(&c, b, 12);
    sha256_update(&c, ho, 32);
    put32le(b, r->locktime); put32le(b + 4, 1); sha256_update(&c, b, 8);
    sha256_final(&c, h); sha256(h, 32, z);
}

/* ---------------------------------------------------------------- the strong option (docs/PQSB_SPLIT.md 13) */
uint64_t pqv_room(uint8_t level) {              /* ceil(6 * expected tries), as the phone's nonce_room */
    if (level & PQV_TAGS) switch (level & 0x7F) { case 64: return 16903ull; case 72: return 4327081ull; case 80: return 1107732586ull; case 88: return 283579541914ull; }
    return (uint64_t)PQV_LT_COUNT;              /* the test layout: one whole sequence */
}
void pqv_appr_hash(const uint8_t *outs, size_t outs_len, const uint8_t prev[32], uint32_t vout, uint64_t amount, uint8_t h[32]) {
    sha256_ctx c; uint8_t b[12];
    sha256_init(&c); sha256_update(&c, outs, outs_len); sha256_update(&c, prev, 32);
    put32le(b, vout); put64le(b + 4, amount); sha256_update(&c, b, 12);
    sha256_final(&c, h);
}
void pqv_nonce(const pqv_lock_t *L, const uint8_t appr_hash[32], uint8_t nonce[32]) {
    uint8_t msg[4 + 32 + 32], h[64];
    memcpy(msg, "FVN2", 4); memcpy(msg + 4, L->program, 32); memcpy(msg + 36, appr_hash, 32);   /* FVN2: the hash names the coin */
    hmac_sha512(L->nkey, 32, msg, sizeof msg, h);
    memcpy(nonce, h, 32); memset(h, 0, sizeof h);
}
static int strong_req(const pqv_lock_t *L, const uint8_t *req, size_t req_len, req_t *r, uint8_t appr_hash[32]) {
    int rc;
    if (!L->strong) return PQV_E_ARG;
    if ((rc = parse_req(L, req, req_len, r)) != PQV_OK) return rc;
    const int last = r->n_out - 1;
    if (last < 1 || r->spk_len[last] != 34 || r->spk[last][0] != 0x6a || r->spk[last][1] != 0x20) return PQV_E_NONCE;
    uint8_t ob[PQV_MAX_OUT * 43]; size_t k = 0;
    for (int i = 0; i < last; i++) { put64le(ob + k, r->value[i]); k += 8; ob[k++] = r->spk_len[i]; memcpy(ob + k, r->spk[i], r->spk_len[i]); k += r->spk_len[i]; }
    pqv_appr_hash(ob, k, r->prev, r->vout, r->amount, appr_hash);
    return PQV_OK;
}
int pqv_strong_hash(const pqv_lock_t *L, const uint8_t *req, size_t req_len, uint8_t appr_hash[32]) {
    req_t r; return strong_req(L, req, req_len, &r, appr_hash);
}
int pqv_strong_check(const pqv_lock_t *L, const uint8_t *req, size_t req_len, const uint8_t appr_hash[32]) {
    req_t r; uint8_t h[32], nonce[32]; int rc;
    if ((rc = strong_req(L, req, req_len, &r, h)) != PQV_OK) return rc;
    if (memcmp(h, appr_hash, 32)) return PQV_E_APPROVAL;            /* not the payment the caller looked up */
    pqv_nonce(L, h, nonce);
    const int last = r.n_out - 1;
    if (memcmp(nonce, r.spk[last] + 2, 32)) return PQV_E_NONCE;
    const uint64_t at = (uint64_t)((r.seq & 0x7FFFFFFFu) - 1u) * PQV_LT_COUNT + (r.locktime - PQV_LT_START);
    if ((r.seq & 0x7FFFFFFFu) < 1u || at >= pqv_room(L->level)) return PQV_E_ROOM;
    return PQV_OK;
}

static void txid_of(const req_t *r, uint8_t out[32]) {
    uint8_t b[4 + 1 + 36 + 1 + 4 + 1 + PQV_MAX_OUT * 43 + 4]; size_t k = 0;
    put32le(b, 2); k = 4; b[k++] = 1;
    memcpy(b + k, r->prev, 32); k += 32; put32le(b + k, r->vout); k += 4; b[k++] = 0; put32le(b + k, r->seq); k += 4;
    b[k++] = r->n_out; k += outputs_ser(r, b + k);
    put32le(b + k, r->locktime); k += 4;
    sha256d(b, k, out);
}

static int key_of(const secp256k1_context *ctx, uint8_t x[32], uint8_t out[33]) {
    secp256k1_pubkey pk; size_t pl = 33;
    if (u_zero(x)) return 0;
    if (!secp256k1_ec_seckey_tweak_mul(ctx, x, RINV)) return 0;
    if (!secp256k1_ec_pubkey_create(ctx, &pk, x)) return 0;
    secp256k1_ec_pubkey_serialize(ctx, out, &pl, &pk, SECP256K1_EC_COMPRESSED);
    return 1;
}

int pqv_spend(const secp256k1_context *ctx, const pqv_lock_t *L, const uint8_t *req, size_t req_len,
              int reveal, pqv_record_t *rec, pqv_summary_t *sum, uint8_t *out, size_t cap, size_t *out_len) {
    req_t r; int rc; const int H = L->h, tagged = (L->level & PQV_TAGS) != 0;
    if (out_len) *out_len = 0;
    if ((rc = parse_req(L, req, req_len, &r)) != PQV_OK) return rc;

    /* the digests, all from the KEY's own script and the request's transaction */
    uint8_t ob[PQV_MAX_OUT * 43], hp[32], hs[32], ho[32], b[36], z[PQV_H_MAX + 1][32];
    memcpy(b, r.prev, 32); put32le(b + 32, r.vout); sha256d(b, 36, hp);
    put32le(b, r.seq); sha256d(b, 4, hs);
    sha256d(ob, outputs_ser(&r, ob), ho);
    for (int i = 0; i <= H; i++) { digest(L, &r, hp, hs, ho, L->codes[i], z[i]); }
    pqv_stage = 5;

    /* every position must pass on the coarse values alone, so the answer depends on nothing the phone lacks */
    uint8_t d[PQV_H_MAX][32];
    for (int i = 0; i < H; i++) {
        uint8_t z0[32], z1[32], df[32], co[7];
        memcpy(z1, z[i], 32); memcpy(z0, z[i + 1], 32); u_reduce(z0); u_reduce(z1);
        m_sub(df, z0, z1); m_add(d[i], df, df);
        pqv_coarse(L->s[r.ent[i]], co);
        if (pqv_coarse_test(d[i], r.e[i], co, L->D[i]) != 1 || pqv_coarse_zero(z0, z1, r.e[i], co)) return PQV_E_UNDECIDED;
    }
    pqv_stage = 6;
    uint8_t idx[PQV_H_MAX], tags[PQV_K];
    for (int i = 0; i < H; i++) for (int j = i + 1; j < H; j++) if (r.ent[i] == r.ent[j]) return PQV_E_PINS;
    if (tagged) {
        /* the tags the phone names must be the ones the joined numbers point at, and the spend must leave a
         * forger no more than the cap of arrangements: the bound of a level holds only within the cap */
        tag_plan P; tag_events(&P);
        for (int g = 0; g < PQV_G; g++) {
            for (int j = g + 1; j < PQV_G; j++) if (r.tg[g] == r.tg[j]) return PQV_E_PINS;
            for (int i = 0; i < H; i++) if (r.tg[g] == r.ent[i]) return PQV_E_PINS;
        }
        if (!tag_run(&P, r.ent, r.tg, idx)) return PQV_E_PINS;
        const uint32_t left = tag_arrangements(&P, r.ent, r.tg, PQV_CAP_TAGS);
        if (left < 1 || left > PQV_CAP_TAGS) return PQV_E_PINS;
    } else {
        if (!picks(r.ent, idx, tags)) return PQV_E_PINS;
        if (arrangements(r.ent, tags, 0, 0, 0) > PQV_CUTOFF) return PQV_E_PINS;
    }
    pqv_stage = 7;

    /* never twice (F1, 6 Dec 2026): the record is the hash of the WHOLE request, the amount included.
     * The txid leaves the amount out, so a record keyed by it let a wrong-amount request and then the
     * right one both be opened: two sets of openings. Now only one exact request is ever opened. */
    uint8_t txid[32], rh[32]; txid_of(&r, txid); sha256(req, req_len, rh);
    if (rec && rec->used && memcmp(rec->req, rh, 32)) return PQV_E_TWICE;
    if (sum) {
        memset(sum, 0, sizeof *sum);
        sum->amount = r.amount; sum->n_out = r.n_out; memcpy(sum->txid, txid, 32);
        uint64_t s = 0;
        for (int o = 0; o < r.n_out; o++) { sum->value[o] = r.value[o]; memcpy(sum->spk[o], r.spk[o], r.spk_len[o]); sum->spk_len[o] = r.spk_len[o]; s += r.value[o]; }
        sum->fee = r.amount - s;
    }
    if (!reveal) return PQV_OK;
    if (!rec || !out) return PQV_E_ARG;

    /* the openings */
    uint8_t T[PQV_H_MAX][PQV_OPEN_MAX], A[PQV_H_MAX][33], B[PQV_H_MAX][33]; uint8_t Tl[PQV_H_MAX];
    for (int i = 0; i < H; i++) {
        const uint8_t *s = L->s[r.ent[i]];
        uint8_t u[32], c[32], x[32], z0[32], z1[32];
        if (!exact_test(d[i], r.e[i], s, L->D[i], u)) return PQV_E_INTERNAL;   /* the coarse test already said yes */
        Tl[i] = (uint8_t)der_sig(T[i], RX, sizeof RX, u);
        if (Tl[i] != L->D[i]) return PQV_E_INTERNAL;
        memcpy(z1, z[i], 32); memcpy(z0, z[i + 1], 32); u_reduce(z0); u_reduce(z1);
        m_half(c, s); if (r.e[i] == -1) m_neg(c, c);                  /* c = e s k, so e s R = c G */
        m_sub(x, c, z1); if (!key_of(ctx, x, A[i])) return PQV_E_INTERNAL;
        m_neg(x, c); m_sub(x, x, z0); if (!key_of(ctx, x, B[i])) return PQV_E_INTERNAL;
        pqv_stage = (uint8_t)(10 + i);
    }
    secp256k1_ecdsa_signature sg; uint8_t cs[74]; size_t csl = 72;
    if (!secp256k1_ecdsa_sign(ctx, &sg, z[H], L->key, NULL, NULL)) return PQV_E_INTERNAL;
    secp256k1_ecdsa_signature_serialize_der(ctx, cs, &csl, &sg); cs[csl++] = 0x01;
    pqv_stage = 20;

    /* the record first: the caller writes it before the openings leave */
    rec->used = 1; memcpy(rec->req, rh, 32);

    wbuf w = { out, 0, cap, 0 };
    const char *m = "FVPW"; for (int i = 0; i < 4; i++) w1(&w, (uint8_t)m[i]);
    w1(&w, 1);
    w1(&w, (uint8_t)(1 + H * 5 + (tagged ? PQV_G : PQV_K)));
#define ITEM(p, l) do { w1(&w, (uint8_t)(l)); for (size_t _q = 0; _q < (size_t)(l); _q++) w1(&w, (p)[_q]); } while (0)
    ITEM(cs, csl);
    if (tagged) for (int g = 0; g < PQV_G; g++) { uint8_t tg[32]; sha256(L->open[r.tg[g]], L->open_len[r.tg[g]], tg); ITEM(tg, 32); }
    for (int i = H - 1; i >= 0; i--) {
        if (!tagged && i < PQV_K) { uint8_t tg[32]; sha256(L->open[tags[i]], L->open_len[tags[i]], tg); ITEM(tg, 32); }
        ITEM(T[i], Tl[i]); ITEM(A[i], 33); ITEM(L->open[r.ent[i]], L->open_len[r.ent[i]]); ITEM(B[i], 33);
        if (idx[i]) { uint8_t v = idx[i]; ITEM(&v, 1); } else w1(&w, 0);
    }
#undef ITEM
    if (w.bad) return PQV_E_ARG;
    *out_len = w.n;
    return PQV_OK;
}
