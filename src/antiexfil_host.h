// =============================================================================
// antiexfil_host.h — the ESP32 (host) side of anti-exfil signing. 27 Oct 2026.
// =============================================================================
//
// Every signature the G0 makes is now two round trips (see g0 antiexfil.h):
//   1. host draws t (32 B), sends h = TAGGED_DATA(t) with the message
//   2. G0 answers R0 = k0*G, its nonce commitment
//   3. host reveals t
//   4. G0 answers the signature made with k = k0 + TAGGED_POINT(R0 || t)
//   5. host checks  x(R0 + TAGGED_POINT(R0 || t) * G) == r   <- THIS FILE
//      then verifies the signature as usual                  <- THIS FILE
//
// Step 5 is what makes the property real: a G0 that chose its final nonce by
// itself (to leak key bits through public signatures) cannot satisfy it,
// because it committed to R0 before it knew t. A host that skips this check
// gets nothing from the protocol, so the check is unconditional in a ship
// build. FAVILLA_BENCH_ANTIEXFIL_SKIP exists ONLY to demonstrate, on the
// bench, that a deliberately leaky G0 is accepted without the check and
// refused with it (acceptance test 4); it is stripped before a unit leaves
// the bench, like RCE_SIM was.
//
// Tags: ECDSA (BIP-143 inputs, BIP-137 messages) uses libsecp256k1-zkp's
// ecdsa_s2c tags "s2c/ecdsa/data" / "s2c/ecdsa/point"; BIP-340 (Nostr) uses
// the upstream Schnorr sign-to-contract proposal's "s2c/schnorr/data" /
// "s2c/schnorr/point". TAGGED(x) is the BIP-340 tagged hash
// SHA256(SHA256(tag) || SHA256(tag) || x). Must match g0 antiexfil.c byte for
// byte; the fixed-t KATs in both trees pin it.
//
// This header is included from g0_signer.cpp AFTER nip_crypto.h (tagged_hash).
// The curve work and both signature checks are bitcoin-core's library, behind
// curve.h (issue #160). They exist because until 27 Oct 2026 the ESP32 trusted
// the G0's signatures (the Bitcoin path compared only the pubkey and the sighash).
// =============================================================================
#pragma once
#include "curve.h"

enum : uint8_t { AE_KIND_SCHNORR = 1, AE_KIND_ECDSA = 2, AE_KIND_ECDSA_RC = 3 };

static inline const char* ae_tag_data(uint8_t kind)  { return kind == AE_KIND_SCHNORR ? "s2c/schnorr/data"  : "s2c/ecdsa/data"; }
static inline const char* ae_tag_point(uint8_t kind) { return kind == AE_KIND_SCHNORR ? "s2c/schnorr/point" : "s2c/ecdsa/point"; }

// h = TAGGED_DATA(t)
static void ae_host_commit(uint8_t kind, const uint8_t t[32], uint8_t h[32]) {
  tagged_hash(ae_tag_data(kind), t, 32, h);
}

// The anti-exfil relation: x(R0 + TAGGED_POINT(R0 || t) * G) == r32.
// For BIP-340 r32 is sig[0..32] (a field element); for ECDSA it is r, which
// is x mod n (x >= n has probability ~2^-128; one subtraction covers it).
static bool ae_host_check(uint8_t kind, const uint8_t r0_33[33], const uint8_t t[32], const uint8_t r32[32]) {
  uint8_t buf[65]; memcpy(buf, r0_33, 33); memcpy(buf + 33, t, 32);
  uint8_t e[32]; tagged_hash(ae_tag_point(kind), buf, 65, e);
  uint8_t sum[33];
  if (!curve_pub_add(r0_33, e, sum)) return false;      // R0 + e*G; also refuses an R0 that is not a point
  if (memcmp(sum + 1, r32, 32) == 0) return true;
  if (kind == AE_KIND_SCHNORR) return false;
  // ECDSA: r = x mod n. Only when x >= n does it differ from x: then r + n == x.
  static const uint8_t N[32] = { 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
                                 0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x41 };
  if (memcmp(sum + 1, N, 32) < 0) return false;
  uint8_t x[32]; int borrow = 0;
  for (int i = 31; i >= 0; i--) { int v = (int)sum[1 + i] - N[i] - borrow; borrow = v < 0; x[i] = (uint8_t)(v + (borrow ? 256 : 0)); }
  return memcmp(x, r32, 32) == 0;
}

// DER (as the G0 returns it, strict low-S from libsecp256k1) -> r, s.
static bool der_to_rs(const uint8_t* der, size_t len, uint8_t r32[32], uint8_t s32[32]) {
  if (len < 8 || der[0] != 0x30 || der[1] != len - 2) return false;
  size_t p = 2;
  for (int i = 0; i < 2; i++) {
    if (p + 2 > len || der[p] != 0x02) return false;
    size_t l = der[p + 1]; p += 2;
    if (l == 0 || l > 33 || p + l > len) return false;
    const uint8_t* v = der + p; size_t vl = l;
    if (vl == 33) { if (v[0] != 0x00) return false; v++; vl--; }
    uint8_t* out = i == 0 ? r32 : s32;
    memset(out, 0, 32); memcpy(out + (32 - vl), v, vl);
    p += l;
  }
  return p == len;
}
