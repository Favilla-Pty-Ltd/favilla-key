/* signer/pins.inc: part of src/main.c (included there, in order; not compiled on its own).
 * PINs: the stand-in the secure element stores, the door secrets, the try log, the door references. */

/* ===========================================================================
 * PIN mods (13 Dec 2026, firmware issue #128). The SE051 never holds a PIN:
 * PINKEY turns the typed PIN into the stand-in S_d it stores, and keeps the
 * door secret P_d for this power-on life. The inner layers of the Nostr scalar
 * (door 1), the seed and entropy container (door 2) and the passkey master
 * (door 3) are keyed by K_d = HMAC(K_G0, "favilla-door-inner" | d | P_d), so a
 * stand-in read out of the SE opens nothing here. Each PINKEY is written to the
 * try log first (key_store.c); a door's count clears only when this chip's own
 * check after an unwrap passes (the door reference), never on the SE's word.
 * ======================================================================== */
#define G0_CMD_PINKEY    0x2C   /* HASH_IN = door(1..3) || 6 ASCII digits || zeros; SIG_OUT "PINK" */
#define G0_CMD_PINFORGET 0x2D   /* forget every P_d (lock, sleep) */
#define G0_CMD_PINCHECK  0x2E   /* the passkey PIN checked against the master's inner layer (pk_glue.inc) */
static uint8_t g_psec[4][32];
static uint8_t g_psec_ok = 0;   /* bit d: P_d held */
#ifdef U3_UPDATE
/* Signer updates need the VAULT PIN (14 Dec 2026, issue #112 ruling): a right PINCHECK
 * marked for an update (HASH_IN[1] = 'U') arms one UPD_COMMIT for UPD_PIN_MS. The
 * check is this chip's own (door 3's write-once reference), not the SE's or the
 * ESP32's word. Consumed by the COMMIT, dropped by PINFORGET (lock, sleep). */
#define UPD_PIN_MS 60000u
static uint8_t g_upd_pin_armed = 0; static uint32_t g_upd_pin_at = 0;
#endif
#ifdef FAV_HCHK
#include "hchk.h"   /* 15 Dec 2026: the breach check's hashes, RAM only, forgotten with the door secrets */
#endif
static void psec_forget(void) {
    secure_wipe(g_psec, sizeof(g_psec)); g_psec_ok = 0;
#ifdef FAV_HCHK
    hc_wipe();
#endif
#ifdef U3_UPDATE
    g_upd_pin_armed = 0;
#endif
}
static void pin_mac(const char *label, uint8_t d, const uint8_t pin[6], uint8_t out[32]) {
    uint8_t k[32], m[6 + 1 + 6];
    hmac_sha256(g_kg0, KG0_LEN, (const uint8_t *)"favilla-pin-key", 15, k);   /* K_PIN */
    memcpy(m, label, 6); m[6] = d; memcpy(m + 7, pin, 6);
    hmac_sha256(k, 32, m, sizeof m, out);
    secure_wipe(k, 32); secure_wipe(m, sizeof m);
}
static int door_key(uint8_t d, uint8_t out[32]) {
    if (d < 1 || d > 3 || !(g_psec_ok & (1u << d)) || !g_keys_valid) return -1;
    uint8_t m[18 + 1 + 32];
    memcpy(m, "favilla-door-inner", 18); m[18] = d; memcpy(m + 19, g_psec[d], 32);
    hmac_sha256(g_kg0, KG0_LEN, m, sizeof m, out);
    secure_wipe(m, sizeof m);
    return 0;
}
/* 8 bytes of SHA-256("FVR" d || secret): the door's reference (key_store.h). */
static void door_ref(uint8_t d, const uint8_t *sec, size_t n, uint8_t ref[8]) {
    uint8_t h[32]; uint8_t tag[4] = { 'F', 'V', 'R', d };
    sha256_ctx c; sha256_init(&c); sha256_update(&c, tag, 4); sha256_update(&c, sec, n); sha256_final(&c, h);
    memcpy(ref, h, 8); secure_wipe(h, 32);
}
/* 1 if sec matches the door's stored reference (constant time); then the try
 * count clears. 0 for a mismatch or no reference: the caller fails closed. */
static int door_check(uint8_t d, const uint8_t *sec, size_t n) {
    uint8_t r[8], want[8]; if (!ks_ref_load(d, want)) return 0;
    door_ref(d, sec, n, r);
    uint8_t x = 0; for (int i = 0; i < 8; i++) x |= (uint8_t)(r[i] ^ want[i]);
    secure_wipe(r, 8);
    if (x) return 0;
    (void)pl_ok(d);
    return 1;
}
/* At the onboarding seal: the reference is written once; a different secret
 * for a door that already has one is refused. */
static int door_ref_set(uint8_t d, const uint8_t *sec, size_t n) {
    uint8_t r[8]; door_ref(d, sec, n, r);
    int ok = ks_ref_store(d, r);
    secure_wipe(r, 8);
    if (ok) (void)pl_ok(d);
    return ok;
}
/* PINKEY. SIG_OUT: "PINK" 4 ver(1) 5 rc (0 ok | 0xE0 no keys | 0xE1 bad input |
 * 0xE2 locked: PL_MAX tries with no success | 0xE3 try not written | 0xE4 this
 * wallet was made before the PIN mods: wipe and restore) 6 door 7 tries used
 * (this one included) 8..15 S_d. */
static int do_pinkey(void) {
    memset(g_sig_out, 0, 64);
    g_sig_out[0] = 'P'; g_sig_out[1] = 'I'; g_sig_out[2] = 'N'; g_sig_out[3] = 'K'; g_sig_out[4] = 1;
    uint8_t d = g_hash_in[0], ok = g_hash_in_valid && d >= 1 && d <= 3;
    for (int i = 1; ok && i < 7; i++) if (g_hash_in[i] < '0' || g_hash_in[i] > '9') ok = 0;
    for (int i = 7; ok && i < 32; i++) if (g_hash_in[i]) ok = 0;
    g_sig_out[6] = ok ? d : 0;
    if (!g_keys_valid)     { g_sig_out[5] = 0xE0; return 0; }
    if (!ks_pm_present())  { g_sig_out[5] = 0xE4; return 0; }
    if (!ok)               { g_sig_out[5] = 0xE1; return 0; }
    int t = pl_tries(d);
    g_sig_out[7] = (uint8_t)t;
    if (t >= (int)PL_MAX)  { g_sig_out[5] = 0xE2; return 0; }
    if (!pl_try(d))        { g_sig_out[5] = 0xE3; return 0; }   /* the try is on flash before anything is answered */
    g_sig_out[7] = (uint8_t)(t + 1);
    uint8_t s[32];
    pin_mac("FVPIN1", d, g_hash_in + 1, s); memcpy(g_sig_out + 8, s, 8); secure_wipe(s, 32);
    pin_mac("FVPIN2", d, g_hash_in + 1, g_psec[d]); g_psec_ok |= (uint8_t)(1u << d);
    return 0;
}
