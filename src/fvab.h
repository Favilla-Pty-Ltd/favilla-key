#pragma once
// ============================================================
// fvab.h: the Favilla address batch (FVAB v1), 5 Dec 2026.
//
// The address-only wallet (docs/ADDRESS_ONLY_WALLET.md): instead of the
// account xpub, the KEY gives the phone a numbered batch of its addresses.
// Nothing in a batch lets anyone work out other addresses or any pubkey; a
// pubkey first appears on-chain when its coin is spent.
//
// Layout (all integers little-endian), carried as UR "bytes":
//   0   "FVAB"
//   4   version 1
//   5   network: 0 mainnet
//   6   script: 1 = P2WPKH, BIP-84 account m/84'/0'/0'
//   7   0 (reserved)
//   8   master fingerprint (4)
//   12  segment count (1)
//   then per segment:
//       chain (1: 0 receive, 1 change) | first index u32 | count u16 |
//       count x HASH160(pubkey) (20 bytes each; the P2WPKH witness program)
// ============================================================
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "hash160.h"

#define FVAB_VERSION      1
#define FVAB_SCRIPT_WPKH  1
#define FVAB_HDR          13

typedef bool (*fvab_derive_fn)(uint32_t chain, uint32_t index, uint8_t pub33_out[33]);

static size_t fvab_size(uint16_t recv_n, uint16_t chg_n) {
  return FVAB_HDR + (7u + 20u * recv_n) + (7u + 20u * chg_n);
}

// Writes a two-segment batch (receive, then change). Returns its length, or 0
// if it does not fit or any address cannot be derived (no partial batch).
static size_t fvab_build(uint8_t *out, size_t cap, const uint8_t fp[4], fvab_derive_fn derive,
                         uint32_t recv_first, uint16_t recv_n, uint32_t chg_first, uint16_t chg_n) {
  const size_t need = fvab_size(recv_n, chg_n);
  if (!out || !derive || need > cap || recv_n == 0) return 0;
  if ((uint64_t)recv_first + recv_n > 0x80000000ULL || (uint64_t)chg_first + chg_n > 0x80000000ULL) return 0;
  size_t o = 0;
  memcpy(out, "FVAB", 4); o = 4;
  out[o++] = FVAB_VERSION; out[o++] = 0; out[o++] = FVAB_SCRIPT_WPKH; out[o++] = 0;
  memcpy(out + o, fp, 4); o += 4;
  out[o++] = 2;
  const uint32_t first[2] = { recv_first, chg_first };
  const uint16_t cnt[2] = { recv_n, chg_n };
  for (uint32_t chain = 0; chain < 2; chain++) {
    out[o++] = (uint8_t)chain;
    for (int i = 0; i < 4; i++) out[o++] = (uint8_t)(first[chain] >> (8 * i));
    out[o++] = (uint8_t)cnt[chain]; out[o++] = (uint8_t)(cnt[chain] >> 8);
    for (uint32_t k = 0; k < cnt[chain]; k++) {
      uint8_t pub[33];
      if (!derive(chain, first[chain] + k, pub)) { memset(out, 0, o); return 0; }
      hash160(pub, 33, out + o); o += 20;
    }
  }
  return o;
}
