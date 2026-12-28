// bunker_sign.h - 11hf (30 Nov 2026, issue #91): BIP-340 signing for a
// pairing's own bunker key, on the ESP32.
//
// Each NIP-46 app paired with a bunker link made from 11hf gets its own
// random secp256k1 key (the "bunker key"). It signs the kind-24133 reply
// envelopes and opens and seals the NIP-44 transport to that one app, so those
// steps no longer go to the G0. It never signs as the owner: sign_event, the
// owner's DMs and get_public_key stay on the G0 / the Nostr key.
//
// schnorr_sign() in secp256k1.h multiplies with data-dependent branches,
// which is fine for a key used once but not for a long-term key whose reply
// times an app can watch. Here the two secret multiplies use mbedTLS
// (mbedtls_ecp_mul: fixed comb, coordinate blinding), as ecdh_ct does for the
// transport ECDH. Nonce: BIP-340 with fresh aux randomness from the caller.
#pragma once
#include "old_secp256k1.h"
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <mbedtls/platform_util.h>

namespace bunkersign {

// k*G with mbedTLS; out x (32) and whether y is odd. False on any failure.
static bool mulG(const uint8_t k32[32], uint8_t x32[32], bool* yOdd) {
  mbedtls_ecp_group grp; mbedtls_ecp_point R; mbedtls_mpi k;
  mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&R); mbedtls_mpi_init(&k);
  bool ok = false; uint8_t out65[65]; size_t ol = 0;
  if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 &&
      mbedtls_mpi_read_binary(&k, k32, 32) == 0 &&
      mbedtls_mpi_cmp_int(&k, 0) > 0 && mbedtls_mpi_cmp_mpi(&k, &grp.N) < 0 &&
      mbedtls_ecp_mul(&grp, &R, &k, &grp.G, ecdh_ct_rng, nullptr) == 0 &&
      mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &ol, out65, sizeof out65) == 0 && ol == 65) {
    memcpy(x32, out65 + 1, 32); *yOdd = (out65[64] & 1) != 0; ok = true;
  }
  mbedtls_platform_zeroize(out65, sizeof out65);
  mbedtls_mpi_free(&k); mbedtls_ecp_point_free(&R); mbedtls_ecp_group_free(&grp);
  return ok;
}

// A new bunker key from 32 random bytes (favillaRandom on the KEY). priv32 is
// replaced by the even-y form BIP-340 signs with; pub32 is its x-only pubkey.
static bool makeKey(uint8_t priv32[32], uint8_t pub32[32]) {
  bool odd = false;
  if (!mulG(priv32, pub32, &odd)) return false;
  if (odd) {   // d := n - d, so P has even y (the pubkey's x is the same)
    mbedtls_ecp_group grp; mbedtls_mpi d, nd; mbedtls_ecp_group_init(&grp); mbedtls_mpi_init(&d); mbedtls_mpi_init(&nd);
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) == 0 &&
              mbedtls_mpi_read_binary(&d, priv32, 32) == 0 &&
              mbedtls_mpi_sub_mpi(&nd, &grp.N, &d) == 0 &&
              mbedtls_mpi_write_binary(&nd, priv32, 32) == 0;
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&nd); mbedtls_ecp_group_free(&grp);
    if (!ok) return false;
  }
  return true;
}

// BIP-340 signature of msg32 by an even-y key (from makeKey) with pubkey pub32.
static bool sign(const uint8_t priv32[32], const uint8_t pub32[32], const uint8_t msg32[32],
                 const uint8_t aux32[32], uint8_t sig64[64]) {
  // t = d xor H_aux(a); k0 = H_nonce(t || P || m) mod n
  uint8_t ha[32]; tagged_hash("BIP0340/aux", aux32, 32, ha);
  uint8_t pre[96];
  for (int i = 0; i < 32; i++) pre[i] = priv32[i] ^ ha[i];
  memcpy(pre + 32, pub32, 32); memcpy(pre + 64, msg32, 32);
  uint8_t kb[32]; tagged_hash("BIP0340/nonce", pre, 96, kb);
  mbedtls_platform_zeroize(pre, sizeof pre); mbedtls_platform_zeroize(ha, sizeof ha);
  mbedtls_ecp_group grp; mbedtls_mpi k, e, d, s;
  mbedtls_ecp_group_init(&grp); mbedtls_mpi_init(&k); mbedtls_mpi_init(&e); mbedtls_mpi_init(&d); mbedtls_mpi_init(&s);
  bool ok = false;
  do {
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) != 0) break;
    if (mbedtls_mpi_read_binary(&k, kb, 32) != 0 || mbedtls_mpi_mod_mpi(&k, &k, &grp.N) != 0) break;
    if (mbedtls_mpi_cmp_int(&k, 0) == 0) break;
    uint8_t k32[32]; if (mbedtls_mpi_write_binary(&k, k32, 32) != 0) break;
    uint8_t rx[32]; bool odd = false;
    const bool r = mulG(k32, rx, &odd);
    mbedtls_platform_zeroize(k32, sizeof k32);
    if (!r) break;
    if (odd && mbedtls_mpi_sub_mpi(&k, &grp.N, &k) != 0) break;
    // e = H_challenge(R.x || P || m) mod n; s = k + e*d mod n
    uint8_t ch[96]; memcpy(ch, rx, 32); memcpy(ch + 32, pub32, 32); memcpy(ch + 64, msg32, 32);
    uint8_t eb[32]; tagged_hash("BIP0340/challenge", ch, 96, eb);
    if (mbedtls_mpi_read_binary(&e, eb, 32) != 0 || mbedtls_mpi_mod_mpi(&e, &e, &grp.N) != 0) break;
    if (mbedtls_mpi_read_binary(&d, priv32, 32) != 0) break;
    if (mbedtls_mpi_mul_mpi(&s, &e, &d) != 0 || mbedtls_mpi_add_mpi(&s, &s, &k) != 0 || mbedtls_mpi_mod_mpi(&s, &s, &grp.N) != 0) break;
    memcpy(sig64, rx, 32);
    if (mbedtls_mpi_write_binary(&s, sig64 + 32, 32) != 0) break;
    ok = true;
  } while (0);
  mbedtls_platform_zeroize(kb, sizeof kb);
  mbedtls_mpi_free(&k); mbedtls_mpi_free(&e); mbedtls_mpi_free(&d); mbedtls_mpi_free(&s); mbedtls_ecp_group_free(&grp);
  return ok;
}

}  // namespace bunkersign
