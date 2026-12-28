#ifndef FAVILLA_BIP32_H
#define FAVILLA_BIP32_H

// BIP32 hierarchical deterministic key derivation for Favilla Key
//
// Generalised BIP32 layer used by both NIP-06 (Nostr) and BIP-84 (Bitcoin).
// Supports both hardened (index >= 0x80000000) and non-hardened steps.

#include "fav_wipe.h"
#include "mbed_secret.h"   // 2 Nov 2026: secret mbedTLS work stays on-chip
#include <stdint.h>
#include <string.h>
#include "mbedtls/md.h"
#include "curve.h"   // bitcoin-core's libsecp256k1 (issue #160)


// ── HMAC-SHA512 helper ────────────────────────────────────────────────────
static void bip32_hmac_sha512(const uint8_t* key, size_t key_len,
                               const uint8_t* data, size_t data_len,
                               uint8_t out[64]) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, md, 1);
  mbedtls_md_hmac_starts(&ctx, key, key_len);
  mbedtls_md_hmac_update(&ctx, data, data_len);
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
}

// ── Extended key (private side) ───────────────────────────────────────────
typedef struct {
  uint8_t key[32];
  uint8_t chain_code[32];
  uint8_t depth;
  uint32_t child_number;
  uint8_t parent_fingerprint[4];
} bip32_xprv;

// ── Master key from seed ──────────────────────────────────────────────────
static bool bip32_master_from_seed(const uint8_t* seed, size_t seed_len,
                                    bip32_xprv* out) {
  MbedSecretScope _mbedSecret;   // 2 Nov 2026: keep this on-chip (mbed_secret.h)
  uint8_t I[64];
  bip32_hmac_sha512((const uint8_t*)"Bitcoin seed", 12, seed, seed_len, I);
  memcpy(out->key, I, 32);
  memcpy(out->chain_code, I + 32, 32);
  out->depth = 0;
  out->child_number = 0;
  memset(out->parent_fingerprint, 0, 4);
  return true;
}

// ── Compressed pubkey from privkey ────────────────────────────────────────
static bool bip32_priv_to_pub_compressed(const uint8_t priv32[32],
                                          uint8_t pub33_out[33]) {
  return curve_pub33(priv32, pub33_out);
}

// ── Child derivation ──────────────────────────────────────────────────────
static bool bip32_derive_child(const bip32_xprv* parent, uint32_t index,
                                bip32_xprv* out) {
  MbedSecretScope _mbedSecret;   // 2 Nov 2026: keep this on-chip (mbed_secret.h)
  uint8_t data[37];
  if (index >= 0x80000000UL) {
    data[0] = 0x00;
    memcpy(data + 1, parent->key, 32);
  } else {
    uint8_t parent_pub[33];
    if (!bip32_priv_to_pub_compressed(parent->key, parent_pub)) return false;
    memcpy(data, parent_pub, 33);
  }
  data[33] = (index >> 24) & 0xFF;
  data[34] = (index >> 16) & 0xFF;
  data[35] = (index >>  8) & 0xFF;
  data[36] =  index        & 0xFF;

  uint8_t I[64];
  bip32_hmac_sha512(parent->chain_code, 32, data, 37, I);

  // child = I_L + parent (mod n). Refused if I_L >= n or the sum is 0, as BIP-32 asks.
  uint8_t child[32]; memcpy(child, parent->key, 32);
  const bool ok = curve_priv_add(child, I);
  if (ok) {
    memcpy(out->key, child, 32);
    memcpy(out->chain_code, I + 32, 32);
    out->depth = parent->depth + 1;
    out->child_number = index;
    memset(out->parent_fingerprint, 0, 4);
  }
  fav_wipe(child, sizeof child); fav_wipe(I, sizeof I); fav_wipe(data, sizeof data);
  return ok;
}

static bool bip32_derive_path(const bip32_xprv* master,
                               const uint32_t* path, int path_len,
                               bip32_xprv* out) {
  MbedSecretScope _mbedSecret;   // 2 Nov 2026: keep this on-chip (mbed_secret.h)
  bip32_xprv cur = *master;
  bip32_xprv next;
  bool ok = true;
  for (int i = 0; i < path_len && ok; i++) {
    ok = bip32_derive_child(&cur, path[i], &next);
    if (ok) cur = next;
  }
  if (ok) *out = cur;
  // 11fm (26 Nov 2026, mem scan): cur and next held the derived key and chain
  // code and stayed in the dead stack. Wiped through fav_wipe.
  fav_wipe(&cur, sizeof(cur));
  fav_wipe(&next, sizeof(next));
  return ok;
}

// ════════════════════════════════════════════════════════════════════════
//  PUBLIC (watch-only) derivation — CKD-pub
// ════════════════════════════════════════════════════════════════════════
//
// This is the seed-free half of BIP-32. It lets the device verify change
// outputs and derive receive addresses from a cached account-level *public*
// key, with no private key and no seed in RAM. It is the foundation of the
// two-door design: the daily door can prove "this output is my change"
// without ever touching spend-bound material.
//
// CKD-pub only works for UNHARDENED children (index < 0x80000000). Hardened
// derivation structurally requires the private key — bip32_derive_child_pub
// returns false for hardened indices by design, never silently. The BIP-84
// address paths we care about (change/index) are unhardened, so this covers
// them; the hardened prefix m/84'/0'/0' must already have been walked on the
// private side at onboarding to produce the account xpub we start from.
//
// Math: for child i,
//   I       = HMAC-SHA512(cc_parent, ser_P(K_parent) || ser32(i))
//   I_L,I_R = I[0..32), I[32..64)
//   K_child = point(I_L) + K_parent      (elliptic-curve point addition)
//   cc_child= I_R
// Failure (caller must treat as "cannot derive", NOT as a valid key):
//   - hardened index
//   - I_L >= n
//   - K_child is the point at infinity   (point(I_L) == -K_parent)

// ── Extended key (public side) ────────────────────────────────────────────
typedef struct {
  uint8_t pubkey[33];          // compressed SEC point
  uint8_t chain_code[32];
  uint8_t depth;
  uint32_t child_number;
  uint8_t parent_fingerprint[4];
} bip32_xpub;

// ── Public child derivation (CKD-pub) ─────────────────────────────────────
// Derives an unhardened child PUBLIC key from a parent public key, with no
// private material. Returns false for hardened indices and for the two
// degenerate cases BIP-32 mandates skipping (I_L >= n, child == infinity).
static bool bip32_derive_child_pub(const bip32_xpub* parent, uint32_t index,
                                    bip32_xpub* out) {
  // Hardened derivation is impossible without the private key. Refuse loudly.
  if (index >= 0x80000000UL) return false;

  // data = ser_P(K_parent) || ser32(index)   (37 bytes: 33 + 4)
  uint8_t data[37];
  memcpy(data, parent->pubkey, 33);
  data[33] = (index >> 24) & 0xFF;
  data[34] = (index >> 16) & 0xFF;
  data[35] = (index >>  8) & 0xFF;
  data[36] =  index        & 0xFF;

  uint8_t I[64];
  bip32_hmac_sha512(parent->chain_code, 32, data, 37, I);

  // K_child = I_L*G + K_parent. Refused if K_parent is not a real point, if
  // I_L >= n, or if the sum is the point at infinity.
  if (!curve_pub_add(parent->pubkey, I, out->pubkey)) return false;
  memcpy(out->chain_code, I + 32, 32);
  out->depth = parent->depth + 1;
  out->child_number = index;
  memset(out->parent_fingerprint, 0, 4);
  return true;
}

// ── Convenience: account xprv → account xpub ──────────────────────────────
// Produces the public counterpart of a private extended key, so onboarding
// can cache the xpub (public, persistable) while the seed is briefly in RAM.
static bool bip32_xprv_to_xpub(const bip32_xprv* xprv, bip32_xpub* out) {
  if (!bip32_priv_to_pub_compressed(xprv->key, out->pubkey)) return false;
  memcpy(out->chain_code, xprv->chain_code, 32);
  out->depth = xprv->depth;
  out->child_number = xprv->child_number;
  memcpy(out->parent_fingerprint, xprv->parent_fingerprint, 4);
  return true;
}

#endif // FAVILLA_BIP32_H
