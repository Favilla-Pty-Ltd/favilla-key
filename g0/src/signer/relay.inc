/* signer/relay.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The blind relay to the secure element, the entropy pool, and the side-channel blinding. */

/* ---------------------------------------------------------------------------
 * The blind relay (step 3)
 *
 * RELAY_OUT is one read-stream [len_hi][len_lo][payload] from byte 0 on EVERY
 * read; the ESP32 reads 2 bytes, then 2+len (g0_pump_relay). Nothing here
 * advances across reads. RELAY_IN is accepted only in NEED_RELAY, only at
 * exactly 2+len bytes with len matching its own header (invariant 1), and
 * flips STATUS to BUSY inside the ISR so the ESP32 cannot pump the same frame
 * twice. The command thread sleeps in WFI meanwhile and wakes on the tick.
 * ------------------------------------------------------------------------- */
static uint8_t  g_relay_out[2 + RELAY_MAX];      /* header + C-APDU */
static volatile uint16_t g_relay_out_len = 0;    /* payload bytes */
static uint8_t  g_relay_in[RELAY_MAX];           /* R-APDU */
static volatile uint16_t g_relay_in_len = 0;
static volatile uint8_t  g_relay_in_ready = 0;

/* Entropy for the SCP03 host challenge. No TRNG on this die (the U375 build adds its TRNG, below): the pool is
 * K_SE (secret), the tick, the SysTick fraction, and every card challenge the
 * SE has ever sent us (its certified TRNG) — so from the second session on the
 * host challenge is unpredictable to anyone who does not hold K_SE. */
static uint8_t g_pool[32];
static void entropy_mix(const uint8_t *d, size_t n) {
    uint32_t t = HAL_GetTick(), st = SysTick->VAL;
    sha256_ctx c; sha256_init(&c);
    sha256_update(&c, g_pool, 32); sha256_update(&c, (const uint8_t *)&t, 4);
    sha256_update(&c, (const uint8_t *)&st, 4); sha256_update(&c, g_kse, KSE_LEN);
    if (d && n) sha256_update(&c, d, n);
#ifdef FAV_U3
    {   /* u3: the U375's TRNG on top (the G0 has none). A failed read adds
         * nothing; the pool keeps every other input either way. */
        uint8_t r[32];
        if (u3_rng_read(r)) sha256_update(&c, r, 32);
        secure_wipe(r, 32);
    }
#endif
    sha256_final(&c, g_pool);
}
#include "hedge.inc"   /* v18: hedge32 (the host tests include the same file after their own entropy_mix) */
static void host_challenge(uint8_t hc[8]) {
    static const uint8_t label[] = "favilla-g0-host-challenge";
    uint8_t h[32]; entropy_mix(label, sizeof(label) - 1);
    sha256(g_pool, 32, h); memcpy(hc, h, 8); secure_wipe(h, 32);
}

/* 19 Oct 2026 (review C2, power side channel via the INA232 on the ESP32's
 * bus). Two countermeasures that live HERE, in RDP2-protected G0 firmware,
 * so code running on the ESP32 cannot turn them off:
 *   - secp256k1 context blinding: the generator multiplication runs on a
 *     random offset of the scalar, re-drawn every BLIND_EVERY key operations,
 *     so no two runs of traces share the same intermediate values for long.
 *   - a random delay of 0..~1.5 ms before every key operation, so a sampled
 *     current trace cannot be lined up with the start of the computation.
 * Seeds come from the entropy pool (SE TRNG card challenges, K_SE, clocks),
 * which the ESP32 cannot predict. Outputs are unchanged: BIP-340 / RFC6979
 * signatures do not depend on the blinding. */
#define BLIND_EVERY 4
static uint8_t g_blind_ops = 0;
static void ctx_reblind(void) {
    static const uint8_t label[] = "favilla-g0-secp-blind";
    uint8_t seed[32];
    entropy_mix(label, sizeof(label) - 1);
    sha256(g_pool, 32, seed);
    (void)secp256k1_context_randomize(g_ctx, seed);
    secure_wipe(seed, 32);
    g_blind_ops = 0;
}
static void sca_jitter(void) {
    static const uint8_t label[] = "favilla-g0-jitter";
    uint8_t h[32];
    entropy_mix(label, sizeof(label) - 1);
    sha256(g_pool, 32, h);
    uint32_t n = ((uint32_t)h[0] | ((uint32_t)h[1] << 8)) & 0x3FFFu;   /* 0..16383 loops, ~0..1.5 ms at 64 MHz */
    secure_wipe(h, 32);
    for (volatile uint32_t i = 0; i < n; i++) { __NOP(); }
}
static int is_key_op(uint8_t cmd) {
    switch (cmd) {
    case G0_CMD_SIGN_INIT: case G0_CMD_AE_FINISH: case G0_CMD_ECDH: case G0_CMD_PUBKEY:
    case G0_CMD_PROVISION: case G0_CMD_SESSIONTEST:
    case G0_CMD_DOORKEYS: case G0_CMD_BTCSIGN_INIT: case G0_CMD_MSGSIGN_INIT:
    case 0x22:   /* G0_CMD_PKSIGN (pk_glue.inc, included below) */
    case 0x28:   /* G0_CMD_VAULT (vault_glue.inc): AES / HMAC under K_vault on ESP32-chosen data (review 2 Nov 2026) */
    case 0x31: case 0x32: case 0x33: case 0x39:   /* Emberwill EM_SET / EM_CER_INIT / EM_CER_FIN / EM_PULSE (ember_glue.inc) */
#ifdef FAV_PQV
    case 0x2B:   /* G0_CMD_PQV (pqv_glue.inc): the vault TEST image */
#endif
        return 1;
    default: return 0;
    }
}

/* scp03 transport: park, wait for the ESP32, hand back. Returns 0 ok. */
static int relay_xfer(void *ctx, const uint8_t *apdu, size_t alen,
                      uint8_t *rsp, size_t rcap, size_t *rlen) {
    (void)ctx;
    if (alen == 0 || alen > RELAY_MAX) return -1;
    g_relay_out[0] = (uint8_t)(alen >> 8); g_relay_out[1] = (uint8_t)alen;
    memcpy(g_relay_out + 2, apdu, alen);
    g_relay_in_ready = 0; g_relay_in_len = 0;
    __disable_irq(); g_relay_out_len = (uint16_t)alen; g_status = G0_ST_NEED_RELAY; __enable_irq();
    uint32_t t0 = HAL_GetTick();
    while (!g_relay_in_ready) {
        if (g_reset_pending) { g_status = G0_ST_BUSY; return -4; }       /* ESP32 aborted */
        if (HAL_GetTick() - t0 > RELAY_TIMEOUT_MS) { g_status = G0_ST_BUSY; return -2; }
        __WFI();
    }
    size_t n = g_relay_in_len;
    if (n < 2 || n > rcap) { secure_wipe(g_relay_in, sizeof(g_relay_in)); return -3; }
    memcpy(rsp, g_relay_in, n); *rlen = n;
    secure_wipe(g_relay_in, n); secure_wipe(g_relay_out, 2 + alen); g_relay_out_len = 0;
    return 0;
}
