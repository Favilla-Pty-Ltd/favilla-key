/* signer/state.inc: part of src/main.c (included there, in order; not compiled on its own).
 * Everything the signer holds in RAM: long-lived keys, the door, one-shots, the life token, input and output registers. */

/* ---------------------------------------------------------------------------
 * libsecp256k1 hooks — trap; there is nothing to print to.
 * ------------------------------------------------------------------------- */
void secp256k1_default_illegal_callback_fn(const char *m, void *d) { (void)m; (void)d; __disable_irq(); for (;;) __BKPT(0); }
void secp256k1_default_error_callback_fn  (const char *m, void *d) { (void)m; (void)d; __disable_irq(); for (;;) __BKPT(0); }

static uint8_t g_ctx_buf[512] __attribute__((aligned(16)));
static secp256k1_context *g_ctx;

static void secure_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}
static void entropy_mix(const uint8_t *d, size_t n);
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* ---------------------------------------------------------------------------
 * Long-lived key material. STEP 5: the working copy is in RAM (fast path for
 * the SCP03 host challenge and the K_G0 unwrap), but it is LOADED from flash at
 * boot and WRITTEN to flash by SETKEYS, so it survives a power cycle. RDP-2
 * (step 6) makes the flash page unreadable over SWD.
 * ------------------------------------------------------------------------- */
static uint8_t g_kse[KSE_LEN];
static uint8_t g_kg0[KG0_LEN];
static uint8_t g_kmode[KMODE_LEN];   /* S: extends MODE_PCR to BTC = SHA256(NEUTRAL || S). Never output. */
static uint8_t g_keys_valid = 0;
/* v5.1: SE object generation (include/se_objects.h). 0xFF = no keys. Every
 * object id this chip names is base + g_gen_off. */
static uint8_t g_gen = 0xFF;
uint32_t g_gen_off = 0;
static void gen_set(uint8_t g) { g_gen = g; g_gen_off = (g == 0xFF) ? 0 : ((uint32_t)g << 8); }
/* 14 Oct 2026: set ONLY inside do_wipeall() when the delete of
 * SE_AUTH_OBJ_RECOVER came back 9000 under a verified R-MAC. The WIPEKEYS
 * gate accepts it so that a second WIPEALL in the same power-on life (the
 * ESP32's se_pin_destroy runs one itself before sending WIPEKEYS) is not
 * needed - by then the G0 auth object is gone too and nothing could be
 * proven again. Cleared whenever the key record changes; zeroed at every
 * boot by ram_scrub_at_boot(). */
static uint8_t g_recover_gone = 0;

/* ---------------------------------------------------------------------------
 * Two-door power-cycle witness (MODE_RESET).
 * g_mode_reset_arm is set ONCE, in main(), which runs only on a physical G0
 * reset (NRST -> TC2030, un-triggerable by the ESP32). It is burned on the
 * first MODE_RESET and never re-armed by any command, so the ESP32 can obtain
 * at most one MODE_PCR->NEUTRAL per real battery cycle. This is the ONLY thing
 * on the board that can neutralise the mode latch, and it cannot be faked by a
 * compromised ESP32. Does NOT touch the sign/scalar path.
 * ------------------------------------------------------------------------- */
static uint8_t g_mode_reset_arm = 0;
/* BTC-door one-shot (16 Sep 2026). Same rules as g_mode_reset_arm: set ONLY in
 * main() (physical boot), burned on first use, never re-armed by any command,
 * untouched by wipe_transient() and RESET. The SE's seed key is gated on
 * MODE_PCR == SHA256(NEUTRAL || S); S lives only here, so the ESP32 — RCE or
 * not, PIN or not — cannot produce that value. One BTC door per battery cycle,
 * enforced by the SE policy plus this arm. */
static uint8_t g_mode_btc_arm = 0;
/* ── Door memory (24 Sep 2026) ──────────────────────────────────────────────
 * Why: until now the G0 decided whether to mint the BTC latch value by
 * READING the latch from the SE. A malicious SE could lie ("neutral, go
 * ahead") and, with an ESP32 RCE driving it, Bitcoin could be signed while
 * the device was online — in a NOSTR life the MODEBTC one-shot is never
 * consumed, so it was still armed. The G0 is the only chip that strips the
 * seed's inner layer and signs, so it must keep its OWN answer.
 *
 * g_door is RAM only. It is set ONCE per physical boot by the first
 * DOORNOSTR / DOORBTC the ESP32 sends (the select-mode screen, before any
 * radio comes up), re-sends of the SAME door are accepted (soft reboots),
 * the OTHER door is refused, and nothing but power loss clears it:
 * wipe_transient() and CMD_RESET do not touch it, Stop mode retains RAM,
 * ram_scrub_at_boot() zeroes it only on a real reset.
 *   NOSTR (1): MODEBTC / DOORKEYS / BTCSIGN are refused whatever the SE says
 *   BTC   (2): SIGN / ECDH / PUBKEY / PROVISION / SESSIONTEST refused
 *   unset (0): Bitcoin-side commands refused (fail closed); Nostr-side allowed
 *              so first-ever onboarding (no door chosen yet) can run
 * Persistence-in-flash on the ESP32 (an RCE that survives to the next cold
 * boot and sends DOORBTC itself) is NOT covered here — that is secure boot. */
#define DOOR_UNSET   0
#define DOOR_NOSTR   1
#define DOOR_BTC     2
#define DOOR_PASSKEY 3   /* 30 Oct 2026: generic doors. PASSKEY: MODEDOOR mints V_3; every Nostr- and Bitcoin-side command is refused */
static uint8_t g_door = DOOR_UNSET;
/* PASSKEY-door one-shot (30 Oct 2026). Same rules as g_mode_btc_arm, its own
 * bit: one mint from ARM_N per physical boot. Life token bit 12. */
static uint8_t g_mode_pk_arm = 0;
/* Reset-cause snapshot (16 Sep 2026 bench): RCC->CSR flags captured in main()
 * before they are cleared, so the MRST/MBTC diagnostics can prove whether this
 * chip actually rebooted (PWRRSTF/BORRSTF = power, PINRSTF = NRST) and how long
 * ago (HAL_GetTick). Un-fakeable by the ESP32. */
static uint32_t g_boot_rcc_csr = 0;

/* ── Life token (16 Oct 2026) ────────────────────────────────────────────────
 * Until now main() re-armed the one-shots and cleared the door on ANY reset:
 * the "fresh power cycle" signal was "main() ran", and main() runs on a
 * brown-out, a NRST pulse or a software reset just as it does on a battery
 * insertion. NRST and software resets are unreachable from the ESP32, but a
 * brown-out is a supply event, and a compromised ESP32 does control most of
 * the board's current draw. Close it: the life state (door, one-shot arms,
 * passphrase budget) is mirrored into TAMP backup register 0, which the
 * backup domain keeps through every system reset (NRST, software, watchdog,
 * BOR) and loses only when VDD actually goes away. Rule (see main()): on a
 * NON-power reset a valid token means "same life": restore it, do not re-arm.
 * On a POWER reset (PWRRSTF) the life is fresh regardless of the token, so a
 * normal battery pull always offers the door screen; the token only closes
 * NRST / software / watchdog resets, none of which the ESP32 can trigger.
 * Layout: [31:16] magic  [12] passkey-arm spent  [11] btc-arm spent
 *         [10] mode-reset spent  [9:8] door (0..3)  [7:0] passphrase budget.
 * (30 Oct 2026: door 3 = PASSKEY and bit 12 added.)
 * (2 Nov 2026: [15:13] vault budget refills used this life, 0..4, Vault P5 = C+.)
 * BKP0R is full. Second word, BKP1R (v15, 3 Nov 2026; the G0B1 has BKP0R..BKP4R):
 *         [31:16] magic 0xA5F2  [10] keys wiped this life (v22)  [9] import window used  [8:0] LABELs used (0..400).
 * Read only when BKP0R restored; a valid BKP0R with no valid BKP1R (a token
 * from before v15) fails closed: window used, LABELs spent, until a power cycle. */
#define LIFE2_MAGIC 0xA5F2u
#define LIFE_MAGIC 0xA5F1u
static uint8_t g_life_resumed = 0;   /* 1 = this boot restored a token (not a power cycle) */
static void life_save(void);

/* ---------------------------------------------------------------------------
 * Register file. Everything the ESP32 can write lands in a fixed-size slot
 * and is only accepted at exactly its expected length (invariant 1).
 * ------------------------------------------------------------------------- */
static uint8_t g_hash_in[32];       static volatile uint8_t g_hash_in_valid = 0;
static uint8_t g_keys_in[KEYS_LEN]; static volatile uint8_t g_keys_in_valid = 0;
static uint8_t g_sig_out[64];       /* SIG_OUT: 64 bytes, readable only in SIG_READY */
static uint8_t g_seed_in[SEED_IN_LEN]; static volatile uint8_t g_seed_in_valid = 0;   /* v3 */
static uint8_t g_btc_in[BTC_REQ_LEN];  static volatile uint8_t g_btc_in_valid = 0;    /* v3 */
static uint8_t g_btc_out[BTC_OUT_LEN]; /* v3: BTC_OUT, readable only in SIG_READY */
/* v4 — per-session passphrase wallets. ENT_IN carries the SE-layer ciphertext
 * of an ENTROPY container (same 96-byte shape as SEED_IN, different inner
 * key); PASS_IN is a staging buffer consumed by the next DOORKEYS/BTCSIGN;
 * g_pass is the passphrase this chip will use for the rest of the power-on
 * life. Nothing derived from it is ever cached: every signature still fetches
 * the container from the SE (PIN + latch + burn) and runs PBKDF2 again. */
static uint8_t g_ent_in[SEED_IN_LEN]; static volatile uint8_t g_ent_in_valid = 0;
static uint8_t g_pass_in[PASS_IN_LEN]; static volatile uint8_t g_pass_in_valid = 0;
static uint8_t g_pass[PASS_MAX]; static uint8_t g_pass_len = 0; static uint8_t g_pass_valid = 0;
static uint8_t g_pass_budget = 0;   /* set in main() only; never re-armed; survives wipe_transient/RESET/Stop like the one-shots */
/* 2 Nov 2026 (Vault P5 = C+): vault budget refills used this power-on life, 0..VLT_REFILLS_MAX. Kept in the life token. */
#define VLT_REFILLS_MAX 4u
static uint8_t g_vlt_refills = 0;
/* v15 (3 Nov 2026, Vault spec 7f P4-4 and P4-8): kept in BKP1R so a reset that keeps the life keeps them too. */
#define VLT_LABEL_PER_LIFE 800u   /* 2 x RK_MAX: two full listings per power-on life (v23: RK_MAX 400; was 400) */
static uint16_t g_lbl_used = 0;   /* LABELs used this life */
static uint8_t g_imp_used = 0;    /* this life's import window has been opened */
/* v22 (23 Nov 2026, audit #60): set by a WIPEKEYS that forgot the keys; kept in
 * BKP1R bit 10, so only power loss clears it. SETKEYS refuses while it is set:
 * code on the ESP32 cannot cut the power, so it cannot wipe and re-key in one
 * life. Every honest re-onboard already sits behind a power cycle (Delete Key
 * then a battery pull; the recovery wipe holds the restart screen). */
static uint8_t g_wiped_life = 0;
#ifndef FAV_U3
static void life_bkp_enable(void) {
    __HAL_RCC_PWR_CLK_ENABLE();
    __HAL_RCC_RTCAPB_CLK_ENABLE();      /* TAMP registers sit behind the RTC APB clock on the G0 */
    HAL_PWR_EnableBkUpAccess();
}
#else
static void life_bkp_enable(void) { u3_bkp_enable(); }
#endif
static void life_save(void) {
    uint32_t v = ((uint32_t)LIFE_MAGIC << 16)
               | ((uint32_t)(g_door & 3u) << 8)
               | ((g_mode_reset_arm ? 0u : 1u) << 10)
               | ((g_mode_btc_arm   ? 0u : 1u) << 11)
               | ((g_mode_pk_arm    ? 0u : 1u) << 12)
               | ((uint32_t)(g_vlt_refills & 7u) << 13)
               | ((uint32_t)g_pass_budget & 0xFFu);
    TAMP->BKP0R = v;
    TAMP->BKP1R = ((uint32_t)LIFE2_MAGIC << 16) | ((g_wiped_life ? 1u : 0u) << 10) | ((g_imp_used ? 1u : 0u) << 9) | ((uint32_t)((g_lbl_used + 1u) / 2u) & 0x1FFu);   /* v23: kept in pairs (9 bits hold 511 pairs), rounded up: a reset never gives one back */
}
/* RULE (24 Nov 2026): every RAM static this function refills must also be
 * cleared in g0_power_on() in g0/tests/host_g0/harness.inc. On a host the
 * statics keep their values across a simulated boot; a real boot starts them
 * from their initialisers. Add the new static to both places together. */
static int life_restore(void) {
    uint32_t v = TAMP->BKP0R;
    if ((v >> 16) != LIFE_MAGIC) return 0;
    uint8_t d = (uint8_t)((v >> 8) & 3u);
    g_door           = (d == DOOR_NOSTR || d == DOOR_BTC || d == DOOR_PASSKEY) ? d : DOOR_UNSET;
    g_mode_reset_arm = (v & (1u << 10)) ? 0 : 1;
    g_mode_btc_arm   = (v & (1u << 11)) ? 0 : 1;
    g_mode_pk_arm    = (v & (1u << 12)) ? 0 : 1;
    { uint8_t r = (uint8_t)((v >> 13) & 7u); g_vlt_refills = (r <= VLT_REFILLS_MAX) ? r : VLT_REFILLS_MAX; }   /* out of range = cap reached */
    uint8_t b = (uint8_t)(v & 0xFFu);
    g_pass_budget    = (b <= PASS_BUDGET_PER_LIFE) ? b : 0;
    {   uint32_t w = TAMP->BKP1R;   /* v15 */
        if ((w >> 16) == LIFE2_MAGIC) { uint16_t l = (uint16_t)((w & 0x1FFu) * 2u); g_lbl_used = (l <= VLT_LABEL_PER_LIFE) ? l : VLT_LABEL_PER_LIFE;   /* v23: pairs */ g_imp_used = (uint8_t)((w >> 9) & 1u); g_wiped_life = (uint8_t)((w >> 10) & 1u); }
        else { g_lbl_used = VLT_LABEL_PER_LIFE; g_imp_used = 1; g_wiped_life = 1; }   /* fail closed */
    }
    return 1;
}
/* v5.1 seed store. STORE_IN is the staging register for SEEDSTORE. The
 * "pending" record is what the last SEEDSEAL/ENTSEAL of this power-on life
 * produced: SEEDSTORE accepts an outer blob only for THAT inner ciphertext
 * (by hash) and THAT kind. It is not secret (a hash of ciphertext); it is
 * cleared on a successful store and by wipe_keys, and zeroed at every boot. */
static uint8_t g_store_in[STORE_IN_LEN]; static volatile uint8_t g_store_in_valid = 0;
/* ── anti-exfil state (27 Oct 2026) ─────────────────────────────────────────
 * AE_IN / AE_T are single-use inputs like HASH_IN (wiped by finish()). g_ae is
 * the one pending operation: the key, k0, R0, h and the message live here
 * between INIT and FINISH, in the same RAM the fetched scalar always lived
 * in, and are wiped by: AE_FINISH (any outcome), CMD_RESET (wipe_transient),
 * Stop-mode entry, WIPEKEYS, the AE_TIMEOUT_MS tick, and ram_scrub_at_boot.
 * An INIT while one is pending is refused and does NOT clear it (the host
 * cannot use a second INIT to make this chip forget a commitment it gave). */
static uint8_t g_ae_in[AE_IN_LEN]; static volatile uint8_t g_ae_in_valid = 0;
static uint8_t g_ae_t[32];         static volatile uint8_t g_ae_t_valid = 0;
typedef struct {
    uint8_t  kind;        /* AE_KIND_* ; AE_KIND_NONE = nothing pending */
    uint8_t  key[32];     /* the Nostr scalar, or the BIP-32 leaf key */
    uint8_t  k0[32];
    uint8_t  r0[33];
    uint8_t  h[32];
    uint8_t  msg[32];     /* event id / BIP-143 sighash / BIP-137 digest */
    uint8_t  pub33[33];   /* Bitcoin kinds: the leaf pubkey, for the release checks */
    uint8_t  btc_kind;    /* BTCSIGN request kind byte, echoed in BTC_OUT[6] */
    uint8_t  vault;       /* v14: a backup signature (k_pub; from v31 started by VAULT op VSIGN); pub33[0..31] = its x-only key */
    uint32_t t0;          /* HAL_GetTick() at INIT */
} ae_pending_t;
static ae_pending_t g_ae;
static void ae_wipe(void) { secure_wipe(&g_ae, sizeof(g_ae)); }
static int  ae_expired(void) { return g_ae.kind != AE_KIND_NONE && (HAL_GetTick() - g_ae.t0) > AE_TIMEOUT_MS; }
static uint8_t g_pend_ihash[32]; static uint8_t g_pend_kind = 0; static uint8_t g_pend_valid = 0;
/* v5.1 Door-1 boot lock. 0 at every physical boot (ram_scrub_at_boot). Set
 * by a successful DOOR1LOCK (the PCR was pushed off the unlocked value, or is
 * authenticated-absent) or by SETKEYS (the ESP32 recreates the PCR locked in
 * the same onboarding). While 0 this chip refuses to fetch the Nostr scalar,
 * so an ESP32 that skips the lock at boot gets no Nostr signatures at all,
 * whatever state an unclean power-down left the SE's PCR in. */
static uint8_t g_door1_locked = 0;
/* v5.1 seal window. A seed may be sealed and stored ONLY in the power-on life
 * in which SETKEYS ran (onboarding), and only before any door is committed
 * (the ESP32 commits a door before any radio comes up). Without this, a
 * keyed wallet with no seed page (an nsec-only restore) would accept a seed
 * of the ESP32's choosing at any later time. RAM only: a reboot closes it. */
static uint8_t g_seal_window = 0;
#ifndef FAV_U3
#define SELFTEST_LEN 27   /* 30 Oct 2026: +[24] passkey arm, +[25] generic doors present; v19: +[26] RDP level */
#else
#define SELFTEST_LEN 28   /* u3: +[27] the signer chip (a G0 reads 0 here: bytes past the end read as 0x00) */
#endif
static uint8_t g_selftest[SELFTEST_LEN];   /* v6: 22 bytes — see tx_next() for the live tail */

static volatile uint8_t g_status = G0_ST_IDLE;
static volatile uint8_t g_cmd_pending = 0;
static volatile uint8_t g_addr_wake   = 0;   /* set by the ADDR ISR: a REAL address match woke us */
static uint8_t g_sleep_entries = 0, g_sleep_wakes = 0;  /* diagnostics, reported in SELFTEST[14..15] */
static uint8_t g_deep_entries = 0;           /* SLEEPDEEP entries (SE cut), SELFTEST[21] */

/* SE051 ENA driver (PB2, UFQFPN32 pin 17). Push-pull so the 1 M pull-up never has to fight
 * leakage; the pull-up only matters while the G0 is in reset or unprogrammed. */
static inline void se_ena_write(int on) {
    HAL_GPIO_WritePin(SE_ENA_PORT, SE_ENA_PIN, on ? GPIO_PIN_SET : GPIO_PIN_RESET);
}
static inline uint8_t se_ena_level(void) {
    return (uint8_t)(HAL_GPIO_ReadPin(SE_ENA_PORT, SE_ENA_PIN) == GPIO_PIN_SET);
}
#ifndef FAV_U3
static void se_ena_init(void) {
    __HAL_RCC_GPIOB_CLK_ENABLE();
    /* ODR first, then mode: the pin goes from hi-Z (pull-up holding ENA high)
     * straight to driven-high with no low glitch — a glitch here would drop
     * the SE into DPD for a moment and lose nothing persistent, but it would
     * cost the ESP32 a T=1 resync it is not expecting. */
    se_ena_write(1);
    GPIO_InitTypeDef g = {0};
    g.Pin = SE_ENA_PIN; g.Mode = GPIO_MODE_OUTPUT_PP; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(SE_ENA_PORT, &g);
}
#else
static void se_ena_init(void) { u3_se_ena_init(); }
#endif
static volatile uint8_t g_reset_pending = 0;
