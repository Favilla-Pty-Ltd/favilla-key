// nostr_key.h: the Nostr key from the seed words (11fo, 26 Nov 2026).
//
// NIP-06 is m/44'/1237'/<account>'/0/0: the first three steps hardened, the
// last two NOT. Until 11fo the KEY derived m/44'/1237'/0'/0'/0' (all five
// hardened, src/bip39.h nip06_derive), so the same words gave a different
// npub here than in every NIP-06 wallet. From 11fo onboarding and restore use
// the standard path. The old path stays reachable at restore only (a KEY set
// up before Dec 2026), never offered in a menu.
//
// Both paths are checked against a known answer before any real seed is
// used: NIP-06's own test vector ("leader monkey parrot ring guide accident
// before fence cannon height naive bean", whose seed is below) must give
// 7f7ff03d...ba9a on the standard path, and the old path must give the value
// it always gave. A mismatch refuses: no key from a broken derivation.
#pragma once
#include "bip32.h"
#include "bip39.h"
#include "fav_wipe.h"

static const uint8_t NOSTR_KAT_SEED[64] = {
  0x17,0x3b,0x9c,0x5f,0x0d,0x16,0x55,0x02,0xd0,0x8a,0x4d,0x12,0x2b,0x2c,0x9b,0xf1,
  0xe3,0x3e,0x27,0x80,0x6e,0xac,0x11,0x97,0x13,0x60,0x0a,0x26,0x3c,0x12,0x41,0x10,
  0x1d,0xc5,0x5f,0xb7,0xcf,0xfb,0x8f,0x48,0xa5,0x9b,0x19,0xa5,0xba,0x65,0xb0,0x37,
  0x90,0x4f,0x90,0x7b,0xb8,0xd0,0x8e,0xb5,0xbf,0xf8,0xa1,0x7e,0x85,0xc2,0xee,0x93 };
static const uint8_t NOSTR_KAT_STD[32] = {   // NIP-06 test vector, m/44'/1237'/0'/0/0
  0x7f,0x7f,0xf0,0x3d,0x12,0x37,0x92,0xd6,0xac,0x59,0x4b,0xfa,0x67,0xbf,0x6d,0x0c,
  0x0a,0xb5,0x5b,0x6b,0x1f,0xdb,0x62,0x49,0x30,0x3f,0xe8,0x61,0xf1,0xcc,0xba,0x9a };
static const uint8_t NOSTR_KAT_OLD[32] = {   // the same words on the pre-11fo path, m/44'/1237'/0'/0'/0'
  0x0a,0xbe,0x8f,0xbc,0x17,0x93,0xee,0xea,0x6d,0x8f,0xca,0x5a,0x98,0x14,0x42,0x38,
  0x9e,0x22,0x31,0x04,0x02,0xe6,0xdb,0xe0,0x05,0x8e,0xaf,0x46,0x8d,0x0e,0xa4,0x6c };

// The standard NIP-06 key, account 0.
static bool nostr_key_std(const uint8_t seed[64], uint8_t out[32]) {
  bip32_xprv m, k;
  const uint32_t p[5] = { 0x80000000u + 44, 0x80000000u + 1237, 0x80000000u + 0, 0, 0 };
  bool ok = bip32_master_from_seed(seed, 64, &m) && bip32_derive_path(&m, p, 5, &k);
  if (ok) memcpy(out, k.key, 32);
  fav_wipe(&m, sizeof m); fav_wipe(&k, sizeof k);
  return ok;
}

// Known-answer test of both paths (about 10 child derivations, no PBKDF2).
static bool nostr_key_kat() {
  uint8_t a[32], b[32];
  bool ok = nostr_key_std(NOSTR_KAT_SEED, a) && memcmp(a, NOSTR_KAT_STD, 32) == 0
         && nip06_derive(NOSTR_KAT_SEED, b) && memcmp(b, NOSTR_KAT_OLD, 32) == 0;
  fav_wipe(a, sizeof a); fav_wipe(b, sizeof b);
  return ok;
}

// The Nostr key for these words. legacy = the pre-Dec 2026 Favilla path
// (restore only). Refuses if the known-answer test fails.
static bool nostr_key_from_seed(const uint8_t seed[64], bool legacy, uint8_t out[32]) {
  if (!nostr_key_kat()) { Serial.println("[NOSTR] derivation self-test FAILED: refusing to make a key"); return false; }
  return legacy ? nip06_derive(seed, out) : nostr_key_std(seed, out);
}
