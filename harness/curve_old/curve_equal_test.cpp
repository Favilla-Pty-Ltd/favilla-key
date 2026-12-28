// Issue #160: the KEY's curve work moved from our own maths to bitcoin-core's
// libsecp256k1. This runs both on the same inputs and wants the same answer,
// good or refused, every time. Run: sh harness/curve_old/run.sh [count]
#include "Arduino.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <mbedtls/platform_util.h>
#include "fav_wipe.h"
#include "mbed_secret.h"
#include "nip_crypto.h"   // hmac_sha256, which the old ECDSA signer borrows
namespace oldc {
#include "old_secp256k1.h"
#include "old_ecdsa.h"
#include "old_antiexfil_host.h"
#include "old_bip32.h"
#include "old_bunker_sign.h"
}
#include "nip_crypto.h"
#include "antiexfil_host.h"
#include "bip32.h"
#include "bunker_sign.h"
bool (*g_nostr_ecdh_hook)(const uint8_t peer_xonly32[32], uint8_t shared[32]) = nullptr;
typedef uint8_t u8;
static uint64_t S = 0x9E3779B97F4A7C15ull;
static u8 rb() { S ^= S << 13; S ^= S >> 7; S ^= S << 17; return (u8)(S >> 24); }
static void rnd(u8* b, size_t n) { while (n--) *b++ = rb(); }
static long fails = 0, checks = 0, oldBug = 0;
#define EQ(name, ok1, ok2, a, b, n) do { checks++; if ((ok1) != (ok2) || ((ok1) && memcmp(a, b, n))) { if (fails++ < 20) printf("DIFFER %s at %ld (old %d new %d)\n", name, i, (int)(ok1), (int)(ok2)); } } while (0)
static const u8 N[32] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41};
// Keys near the edges as well as random ones: 1, 2, 3, n-1, n-2, few bits set, long runs.
static void key(u8 k[32], long i) {
  rnd(k, 32);
  switch (i % 16) {
    case 0: memset(k, 0, 32); k[31] = 1 + (rb() & 7); break;
    case 1: memcpy(k, N, 32); k[31] -= 1 + (rb() & 15); break;
    case 2: { int z = rb() & 31; memset(k, 0, z); if (z == 31 && !k[31]) k[31] = 1; } break;
    case 3: { int z = 1 + rb() % 30; memset(k + z, 0xFF, 32 - z); k[0] &= 0x7F; } break;
    case 4: memset(k, 0, 32); k[rb() & 31] = (u8)(1 << (rb() & 7)); if (k[0] & 0x80) {} break;
  }
}
int main(int argc, char** argv) {
  const long n = argc > 1 ? atol(argv[1]) : 100000;
  if (argc > 2) S += 0xD1B54A32D192ED03ull * (uint64_t)atol(argv[2]);   // another set of keys
  if (!S) S = 1;                                                        // a zero state gives zeros for ever
  { u8 z = 0, w[64]; rnd(w, 64); for (u8 v : w) z |= v; if (!z) { printf("FAIL: the test's random numbers are all zero\n"); return 1; } }
  for (long i = 0; i < n; i++) {
    u8 a[32], b[32], m[32], aux[32]; key(a, i); key(b, i / 16); rnd(m, 32); rnd(aux, 32);
    u8 p1[33], p2[33]; bool o1 = oldc::bip32_priv_to_pub_compressed(a, p1), o2 = curve_pub33(a, p2);
    EQ("public key", o1, o2, p1, p2, 33);
    u8 k1[32], k2[32], x1[32], x2[32]; memcpy(k1, a, 32); memcpy(k2, a, 32);
    o1 = oldc::bip340_make_key(k1, x1); o2 = curve_xonly_key(k2, x2);
    // The new secret must be a or n - a by a third implementation (mbedTLS), with the pubkey's x unchanged.
    { mbedtls_mpi A, Q, R; mbedtls_mpi_init(&A); mbedtls_mpi_init(&Q); mbedtls_mpi_init(&R); u8 want[32]; memcpy(want, a, 32);
      if (p2[0] == 3) { mbedtls_mpi_read_binary(&A, a, 32); mbedtls_mpi_read_binary(&Q, N, 32); mbedtls_mpi_sub_mpi(&R, &Q, &A); mbedtls_mpi_write_binary(&R, want, 32); }
      checks++; if (!o2 || memcmp(want, k2, 32) || memcmp(x2, p2 + 1, 32)) { fails++; printf("new even-y secret wrong at %ld\n", i); }
      mbedtls_mpi_free(&A); mbedtls_mpi_free(&Q); mbedtls_mpi_free(&R); }
    // Found by this test, 25 Dec 2026: the old n - d dropped a borrow when a whole 64-bit limb of the
    // secret was ones (about 1 random key in 2^64), and gave a wrong key. Known, counted, and left out.
    bool ones = false; for (int l = 0; l < 4; l++) { bool f = true; for (int j = 0; j < 8; j++) f &= a[8 * l + j] == 0xFF; ones |= f; }
    if (ones && p2[0] == 3 && memcmp(k1, k2, 32)) { oldBug++; memcpy(k1, k2, 32); memcpy(x1, x2, 32); }
    EQ("xonly key", o1, o2, x1, x2, 32); EQ("even-y secret", o1, o2, k1, k2, 32);
    // a private and a public BIP-32 child, both ways, from the same parent
    oldc::bip32_xprv P1; bip32_xprv P2, C2; oldc::bip32_xprv C1; memset(&P1, 0, sizeof P1); memset(&P2, 0, sizeof P2);
    memcpy(P1.key, a, 32); memcpy(P1.chain_code, m, 32); memcpy(P2.key, a, 32); memcpy(P2.chain_code, m, 32);
    const uint32_t idx = ((uint32_t)rb() << 8 | rb()), hard = (i & 1) ? 0x80000000u : 0;
    o1 = oldc::bip32_derive_child(&P1, idx | hard, &C1); o2 = bip32_derive_child(&P2, idx | hard, &C2);
    EQ("BIP-32 private child", o1, o2, C1.key, C2.key, 32); EQ("chain code", o1, o2, C1.chain_code, C2.chain_code, 32);
    oldc::bip32_xpub X1, Y1; bip32_xpub X2, Y2; memset(&X1, 0, sizeof X1); memset(&X2, 0, sizeof X2);
    memcpy(X1.pubkey, p1, 33); memcpy(X1.chain_code, m, 32); memcpy(X2.pubkey, p1, 33); memcpy(X2.chain_code, m, 32);
    o1 = oldc::bip32_derive_child_pub(&X1, idx, &Y1); o2 = bip32_derive_child_pub(&X2, idx, &Y2);
    EQ("BIP-32 public child", o1, o2, Y1.pubkey, Y2.pubkey, 33);
    if (!hard) { u8 pc[33]; checks++; if (!curve_pub33(C2.key, pc) || memcmp(pc, Y2.pubkey, 33)) fails++; }
    // ECDH, with real points and with junk that is mostly off the curve
    u8 bp[32], bk[32], s1[32], s2[32]; memcpy(bk, b, 32); if (!curve_xonly_key(bk, bp)) continue;
    if (i % 5 == 0) rnd(bp, 32);
    if (i % 50 == 0) memset(bp, 0xFF, 32);
    o2 = curve_ecdh_x(a, bp, s2);
    if (i % 50 != 0) { o1 = oldc::ecdh_raw(a, bp, s1); EQ("ECDH", o1, o2, s1, s2, 32); }
    else { checks++; if (o2) fails++; }                       // x >= p: the library refuses it, ours used to wrap it
    if (i % 5) { u8 s3[32]; checks++; u8 ax[32], ak[32]; memcpy(ak, a, 32); curve_xonly_key(ak, ax); if (!curve_ecdh_x(bk, ax, s3) || memcmp(s2, s3, 32)) fails++; }
    // Schnorr: the bunker's signature must be the same 64 bytes; both sides verify, and refuse a changed one
    u8 g1[64], g2[64]; o1 = oldc::bunkersign::sign(k1, x1, m, aux, g1); o2 = bunkersign::sign(k2, x2, m, aux, g2);
    EQ("BIP-340 signature", o1, o2, g1, g2, 64);
    if (i % 3 == 0) g2[rb() & 63] ^= (u8)(1 << (rb() & 7));
    o1 = oldc::schnorr_verify(x1, m, g2); o2 = curve_schnorr_verify(x1, m, g2); EQ("BIP-340 verify", o1, o2, m, m, 0);
    // ECDSA: signed by the old code, low s and high s, whole and changed
    u8 r[32], s[32]; if (oldc::ecdsa_sign(a, m, r, s)) {
      if (i & 1) { int bo = 0; for (int j = 31; j >= 0; j--) { int v = N[j] - s[j] - bo; bo = v < 0; s[j] = (u8)(v + (bo ? 256 : 0)); } }
      if (i % 3 == 0) (rb() & 1 ? r : s)[rb() & 31] ^= (u8)(1 << (rb() & 7));
      o1 = oldc::ecdsa_verify_rs(p1, m, r, s); o2 = curve_ecdsa_verify(p1, m, r, s); EQ("ECDSA verify", o1, o2, m, m, 0);
      checks++; if (o2 != (i % 3 != 0)) { fails++; printf("ECDSA verify wrong at %ld\n", i); } }
    // the anti-exfil relation, true and false
    const u8 kind = (u8)(1 + i % 3); u8 r0[33], e[32], buf[65], sum[33], t[32]; rnd(t, 32); curve_pub33(b, r0);
    memcpy(buf, r0, 33); memcpy(buf + 33, t, 32); tagged_hash(ae_tag_point(kind), buf, 65, e); curve_pub_add(r0, e, sum);
    if (i % 4 == 0) sum[1 + (rb() & 31)] ^= (u8)(1 << (rb() & 7));
    o1 = oldc::ae_host_check(kind, r0, t, sum + 1); o2 = ae_host_check(kind, r0, t, sum + 1); EQ("anti-exfil check", o1, o2, m, m, 0);
    checks++; if (o2 != (i % 4 != 0)) fails++;
  }
  // refused outright: 0, n, n+1, all ones
  { long i = -1; u8 z[32] = {0}, q[32], f[32], o[33]; memcpy(q, N, 32); memset(f, 0xFF, 32);
    u8 n1[32]; memcpy(n1, N, 32); n1[31]++;
    for (const u8* k : {(const u8*)z, (const u8*)q, (const u8*)n1, (const u8*)f}) { u8 c[32], x[32]; memcpy(c, k, 32); checks += 3;
      if (curve_pub33(k, o)) { fails++; printf("bad secret accepted\n"); } if (curve_xonly_key(c, x)) fails++; if (curve_ecdh_x(k, f, x)) fails++; } (void)i; }
  printf("%s: %ld keys, %ld comparisons, %ld differ (%ld made-up keys hit the old negation bug, and the new answer is right)\n", fails ? "FAIL" : "PASS", n, checks, fails, oldBug);
  return fails != 0;
}
