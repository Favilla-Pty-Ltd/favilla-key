/* lms_verify.c: HSS / LMS verification, RFC 8554 sections 4.6, 5.4.2 and 6.3.
 * Written from the RFC; tested against its Appendix F vectors and against two
 * independent signers (g0/boot/tests). See lms_verify.h. */
#include "lms_verify.h"
#include "sha256.h"
#include <string.h>

#define N 32u                    /* hash output, both LMS (m) and LM-OTS (n) */
#define D_PBLC 0x8080u
#define D_MESG 0x8181u
#define D_LEAF 0x8282u
#define D_INTR 0x8383u

static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

/* LMS height for types 5..9 (RFC 8554 table 2), 0 = unsupported */
static uint32_t lms_h(uint32_t t) {
    switch (t) { case 5: return 5; case 6: return 10; case 7: return 15; case 8: return 20; case 9: return 25; default: return 0; }
}
/* LM-OTS w, p, ls for types 1..4 (RFC 8554 table 1); 0 = unsupported */
static int ots_params(uint32_t t, uint32_t *w, uint32_t *p, uint32_t *ls) {
    switch (t) {
    case 1: *w = 1; *p = 265; *ls = 7; return 1;
    case 2: *w = 2; *p = 133; *ls = 6; return 1;
    case 3: *w = 4; *p = 67;  *ls = 4; return 1;
    case 4: *w = 8; *p = 34;  *ls = 0; return 1;
    default: return 0;
    }
}
static size_t ots_sig_len(uint32_t t) { uint32_t w, p, ls; return ots_params(t, &w, &p, &ls) ? 4u + N + (size_t)p * N : 0; }
static size_t lms_sig_len(uint32_t lt, uint32_t ot) {
    uint32_t h = lms_h(lt); size_t o = ots_sig_len(ot);
    return (h && o) ? 4u + o + 4u + (size_t)h * N : 0;
}

/* coef(S, i, w), RFC 8554 section 3.1.3 */
static uint32_t coef(const uint8_t *s, uint32_t i, uint32_t w) {
    uint32_t mask = (1u << w) - 1u;
    uint32_t byte = (i * w) / 8u, shift = 8u - (w * (i % (8u / w)) + w);
    return (s[byte] >> shift) & mask;
}

/* Algorithm 4b: the candidate LM-OTS public key Kc from a signature. The
 * caller has checked ots_len == ots_sig_len(ots_type). */
static void ots_candidate(uint32_t ots_type, const uint8_t I[16], uint32_t q,
                          const uint8_t *msg, size_t msg_len, const uint8_t *ots, uint8_t kc[N]) {
    uint32_t w = 8, p = 0, ls = 0; ots_params(ots_type, &w, &p, &ls);   /* the caller has checked the type */
    const uint8_t *C = ots + 4, *y = ots + 4 + N;
    uint8_t qb[4]; wr32(qb, q);
    uint8_t Q[N + 2];
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, I, 16); sha256_update(&c, qb, 4);
    { uint8_t d[2] = { (uint8_t)(D_MESG >> 8), (uint8_t)D_MESG }; sha256_update(&c, d, 2); }
    sha256_update(&c, C, N); sha256_update(&c, msg, msg_len);
    sha256_final(&c, Q);
    {   /* checksum, section 4.4 */
        uint32_t sum = 0, max = (1u << w) - 1u;
        for (uint32_t i = 0; i < (N * 8u) / w; i++) sum += max - coef(Q, i, w);
        sum <<= ls;
        Q[N] = (uint8_t)(sum >> 8); Q[N + 1] = (uint8_t)sum;
    }
    sha256_ctx kc_ctx;
    sha256_init(&kc_ctx);
    sha256_update(&kc_ctx, I, 16); sha256_update(&kc_ctx, qb, 4);
    { uint8_t d[2] = { (uint8_t)(D_PBLC >> 8), (uint8_t)D_PBLC }; sha256_update(&kc_ctx, d, 2); }
    const uint32_t top = (1u << w) - 1u;
    for (uint32_t i = 0; i < p; i++) {
        uint32_t a = coef(Q, i, w);
        uint8_t tmp[N]; memcpy(tmp, y + (size_t)i * N, N);
        uint8_t pre[16 + 4 + 2 + 1 + N];
        memcpy(pre, I, 16); memcpy(pre + 16, qb, 4);
        pre[20] = (uint8_t)(i >> 8); pre[21] = (uint8_t)i;
        for (uint32_t j = a; j < top; j++) {
            pre[22] = (uint8_t)j; memcpy(pre + 23, tmp, N);
            sha256(pre, sizeof pre, tmp);
        }
        sha256_update(&kc_ctx, tmp, N);
    }
    sha256_final(&kc_ctx, kc);
}

/* Algorithm 6a: one LMS signature over msg against a 56-byte LMS public key
 * (lms_type || ots_type || I || T1). sig_len must be the exact length. */
static int lms_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len) {
    uint32_t lt = rd32(pk), ot = rd32(pk + 4);
    const uint8_t *I = pk + 8, *T1 = pk + 24;
    uint32_t h = lms_h(lt); size_t ol = ots_sig_len(ot);
    if (!h || !ol || sig_len != lms_sig_len(lt, ot)) return 0;
    uint32_t q = rd32(sig);
    const uint8_t *ots = sig + 4;
    if (rd32(ots) != ot) return 0;                        /* the signature's LM-OTS type must be the key's */
    if (rd32(sig + 4 + ol) != lt) return 0;               /* and its LMS type */
    if (h < 32 && q >= (1u << h)) return 0;
    const uint8_t *path = sig + 4 + ol + 4;
    uint8_t kc[N]; ots_candidate(ot, I, q, msg, msg_len, ots, kc);
    uint32_t node = (1u << h) + q;
    uint8_t tmp[N], buf[16 + 4 + 2 + 2 * N];
    memcpy(buf, I, 16);
    wr32(buf + 16, node); buf[20] = (uint8_t)(D_LEAF >> 8); buf[21] = (uint8_t)D_LEAF;
    memcpy(buf + 22, kc, N);
    sha256(buf, 22 + N, tmp);
    for (uint32_t i = 0; node > 1; i++, node >>= 1) {
        wr32(buf + 16, node >> 1); buf[20] = (uint8_t)(D_INTR >> 8); buf[21] = (uint8_t)D_INTR;
        if (node & 1u) { memcpy(buf + 22, path + (size_t)i * N, N); memcpy(buf + 22 + N, tmp, N); }
        else           { memcpy(buf + 22, tmp, N); memcpy(buf + 22 + N, path + (size_t)i * N, N); }
        sha256(buf, sizeof buf, tmp);
    }
    uint8_t diff = 0;
    for (uint32_t i = 0; i < N; i++) diff |= (uint8_t)(tmp[i] ^ T1[i]);
    return diff == 0;
}

/* Section 6.3: HSS. pub = u32 L || LMS public key. sig = u32 Nspk || Nspk x
 * (LMS signature || next LMS public key) || final LMS signature. */
int hss_verify(const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len) {
    if (!pub || !sig || (!msg && msg_len) || pub_len != HSS_PUBKEY_LEN || sig_len < 4) return 0;
    uint32_t L = rd32(pub);
    if (L < 1 || L > 8) return 0;
    uint32_t nspk = rd32(sig);
    if (nspk + 1u != L) return 0;
    const uint8_t *key = pub + 4;
    size_t off = 4;
    for (uint32_t i = 0; i < nspk; i++) {
        size_t sl = lms_sig_len(rd32(key), rd32(key + 4));
        if (!sl || sig_len - off < sl + 56u) return 0;
        const uint8_t *next = sig + off + sl;              /* the next level's LMS public key, signed by this level */
        if (!lms_verify(key, next, 56, sig + off, sl)) return 0;
        key = next; off += sl + 56u;
    }
    size_t sl = lms_sig_len(rd32(key), rd32(key + 4));
    if (!sl || sig_len - off != sl) return 0;
    return lms_verify(key, msg ? msg : (const uint8_t *)"", msg_len, sig + off, sl);
}

size_t hss_sig_len(uint32_t levels, uint32_t lms_type, uint32_t ots_type) {
    size_t sl = lms_sig_len(lms_type, ots_type);
    if (!sl || levels < 1 || levels > 8) return 0;
    return 4u + (size_t)(levels - 1u) * (sl + 56u) + sl;
}
