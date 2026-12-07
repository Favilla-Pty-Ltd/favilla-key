/* =============================================================================
 * lms_verify.h: HSS / LMS signature check (RFC 8554), for the signer's locked
 * bootloader (issue #112, Dec 2026)
 * =============================================================================
 * LMS is a hash-based signature: its security rests only on SHA-256, so a
 * quantum computer does not break it (NIST SP 800-208). The bootloader holds
 * the public key; a firmware image runs only if its signature checks.
 *
 * Verify only. Signing is stateful (each one-time key may be used once) and
 * happens only on the Forge, never here and never on GitHub.
 *
 * Supported: SHA-256 with 32-byte outputs only (RFC 8554's original sets):
 *   LMS      types 5..9   = LMS_SHA256_M32_H5, H10, H15, H20, H25
 *   LM-OTS   types 1..4   = LMOTS_SHA256_N32_W1, W2, W4, W8
 *   HSS      1..8 levels
 * Every length is checked exactly; anything else is invalid.
 * ========================================================================== */
#pragma once
#include <stdint.h>
#include <stddef.h>

/* HSS public key: u32 L || u32 lms_type || u32 ots_type || I[16] || T1[32] = 60 bytes */
#define HSS_PUBKEY_LEN 60u

/* 1 = valid, 0 = invalid (wrong key, wrong message, malformed or truncated). */
int hss_verify(const uint8_t *pub, size_t pub_len,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len);

/* The length of an HSS signature for the given levels and types (all levels
 * the same types), or 0 if a type is unsupported. For the image format. */
size_t hss_sig_len(uint32_t levels, uint32_t lms_type, uint32_t ots_type);
