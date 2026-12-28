#pragma once
// =============================================================================
// curve.h - everything the main chip does on the secp256k1 curve, in bytes.
// 25 Dec 2026 (issue #160). The maths is bitcoin-core's libsecp256k1, the same
// files the signer uses (curve_core.c). This replaces our own field, scalar and
// point code, whose time depended on the secret.
//
// All keys and scalars are 32 bytes, big-endian. "xonly" is a BIP-340 public key
// (the x of the point with even y). A secret that is 0 or not below the curve
// order is refused, never reduced. Every function returns false on any bad input
// and then leaves its output zeroed.
// =============================================================================
#include <stdint.h>
#include <stddef.h>

// ---- with a secret ----
// Compressed public key (33 bytes) of a secret.
bool curve_pub33(const uint8_t priv32[32], uint8_t pub33[33]);
// BIP-340 key: priv32 becomes the form whose point has even y, pub32 its xonly.
bool curve_xonly_key(uint8_t priv32[32], uint8_t pub32[32]);
// xonly public key of a secret, the secret left alone.
bool curve_xonly_pub(const uint8_t priv32[32], uint8_t pub32[32]);
// x of priv * (the even-y point with x = peer32). Constant time in the secret.
bool curve_ecdh_x(const uint8_t priv32[32], const uint8_t peer32[32], uint8_t shared32[32]);
// key32 = key32 + tweak32 mod n (BIP-32 private child). False if tweak >= n or the sum is 0.
bool curve_priv_add(uint8_t key32[32], const uint8_t tweak32[32]);
// BIP-340 signature of a 32-byte message with 32 fresh random bytes, checked against pub32 (the
// secret's own xonly key) before it is returned.
bool curve_schnorr_sign(const uint8_t priv32[32], const uint8_t pub32[32], const uint8_t msg32[32], const uint8_t aux32[32], uint8_t sig64[64]);

// ---- public only ----
// Is this a real compressed point?
bool curve_pub33_ok(const uint8_t pub33[33]);
// out33 = in33 + tweak32 * G (BIP-32 public child, the anti-exfil relation).
bool curve_pub_add(const uint8_t in33[33], const uint8_t tweak32[32], uint8_t out33[33]);
bool curve_schnorr_verify(const uint8_t pub32[32], const uint8_t msg32[32], const uint8_t sig64[64]);
// ECDSA over (r, s). A high s is accepted, as in standard ECDSA.
bool curve_ecdsa_verify(const uint8_t pub33[33], const uint8_t msg32[32], const uint8_t r32[32], const uint8_t s32[32]);
