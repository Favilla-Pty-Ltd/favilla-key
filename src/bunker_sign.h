// bunker_sign.h - 11hf (30 Nov 2026, issue #91): BIP-340 signing for a
// pairing's own bunker key, on the ESP32.
//
// Each NIP-46 app paired with a bunker link made from 11hf gets its own
// random secp256k1 key (the "bunker key"). It signs the kind-24133 reply
// envelopes and opens and seals the NIP-44 transport to that one app, so those
// steps no longer go to the G0. It never signs as the owner: sign_event, the
// owner's DMs and get_public_key stay on the G0 / the Nostr key.
//
// The maths is bitcoin-core's libsecp256k1 (curve.h, issue #160), constant time in
// the key. Nonce: BIP-340 with fresh aux randomness from the caller.
#pragma once
#include "curve.h"

namespace bunkersign {

// A new bunker key from 32 random bytes (favillaRandom on the KEY). priv32 is
// replaced by the even-y form BIP-340 signs with; pub32 is its x-only pubkey.
static bool makeKey(uint8_t priv32[32], uint8_t pub32[32]) { return curve_xonly_key(priv32, pub32); }

// BIP-340 signature of msg32, with fresh aux32. pub32 must be the key's own pubkey.
static bool sign(const uint8_t priv32[32], const uint8_t pub32[32], const uint8_t msg32[32],
                 const uint8_t aux32[32], uint8_t sig64[64]) {
  return curve_schnorr_sign(priv32, pub32, msg32, aux32, sig64);
}

}  // namespace bunkersign
