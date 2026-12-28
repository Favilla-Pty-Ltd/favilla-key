/* S13 to S16 (25 Dec 2026). Written after breaking one rule at a time in the source (g0/tests/break_it.py) and
 * finding six that no test noticed: an input of the wrong length, a register that gives out a key, SETKEYS over
 * live keys, a wrong PIN accepted by the signer's own check, unlimited passphrase tries, and keys forgotten
 * without proof that the recovery object is gone. */
uint8_t h_tx_byte;
/* read n bytes of a register the way the ESP32 does: write the register number, then read */
static void hrd(uint8_t reg, uint8_t *out, size_t n) {
    uint8_t r = reg; host_write(&r, 1);
    s_tx_idx = 0;
    for (size_t i = 0; i < n; i++) { h_tx_byte = 0xEE; tx_next(&hi2c1); out[i] = h_tx_byte; }
}
static int has(const uint8_t *hay, size_t n, const uint8_t *key, size_t k) {   /* any 8 bytes in a row of the key */
    for (size_t i = 0; i + 8 <= k; i++) for (size_t j = 0; j + 8 <= n; j++) if (!memcmp(hay + j, key + i, 8)) return 1;
    return 0;
}
/* reads every register, and says which one gives out a secret, or (quiet) anything at all where it should give nothing */
static int scan(const wallet_t *w, const char *when) {
    static uint8_t b[2048]; int bad = 0;
    for (int reg = 0; reg < 256; reg++) {
        hrd((uint8_t)reg, b, sizeof b);
        const struct { const char *n; const uint8_t *p; size_t l; } S[] = {
            { "K_SE", w->kse, 16 }, { "K_G0", w->kg0, 32 }, { "S", w->S, 32 }, { "the seed", w->seed, 64 }, { "the Nostr key", w->scalar, 32 },
            { "a door secret", g_psec[1], 32 }, { "a door secret", g_psec[2], 32 }, { "a door secret", g_psec[3], 32 } };
        for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) {
            uint8_t z = 0; for (size_t k = 0; k < S[i].l; k++) z |= S[i].p[k];
            if (z && has(b, sizeof b, S[i].p, S[i].l)) { printf("  register 0x%02X gives out %s (%s)\n", reg, S[i].n, when); bad = 1; }
        }
        int out = reg == G0_REG_STATUS || reg == G0_REG_SELFTEST ||
                  (g_status == G0_ST_SIG_READY && (reg == G0_REG_SIG_OUT || reg == G0_REG_BTC_OUT || reg == G0_REG_VAULT_OUT || reg == G0_REG_EM_OUT));
        if (!out) for (size_t i = 0; i < sizeof b; i++) if (b[i]) { printf("  register 0x%02X is not an output and reads %02X at %zu (%s)\n", reg, b[i], i, when); bad = 1; break; }
    }
    return bad;
}
static void s13_bus(void) {
    printf("S13 the bus: exact lengths in, nothing secret out\n");
    setup_user(); g0_power_on(1);
    const struct { uint8_t reg; size_t len; volatile uint8_t *flag; const char *n; } R[] = {
        { G0_REG_HASH_IN, 32, &g_hash_in_valid, "HASH_IN" },          { G0_REG_KEYS_IN, KEYS_LEN, &g_keys_in_valid, "KEYS_IN" },
        { G0_REG_SEED_IN, SEED_IN_LEN, &g_seed_in_valid, "SEED_IN" }, { G0_REG_BTC_IN, BTC_REQ_LEN, &g_btc_in_valid, "BTC_IN" },
        { G0_REG_ENT_IN, SEED_IN_LEN, &g_ent_in_valid, "ENT_IN" },    { G0_REG_PASS_IN, PASS_IN_LEN, &g_pass_in_valid, "PASS_IN" },
        { G0_REG_STORE_IN, STORE_IN_LEN, &g_store_in_valid, "STORE_IN" }, { G0_REG_AE_IN, AE_IN_LEN, &g_ae_in_valid, "AE_IN" },
        { G0_REG_AE_T, 32, &g_ae_t_valid, "AE_T" },                   { G0_REG_PK_IN, PK_IN_LEN, &g_pk_in_valid, "PK_IN" },
        { G0_REG_PKM_IN, PKM_IN_LEN, &g_pkm_valid, "PKM_IN" },        { G0_REG_VAULT_IN, VLT_IN_LEN, &g_vlt_in_valid, "VAULT_IN" } };
    uint8_t p[RX_MAX]; memset(p, 0x5A, sizeof p); int wrong = 0;
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++)
        for (size_t n = 0; n < RX_MAX; n++) {
            hreset(); *R[i].flag = 0; hw(R[i].reg, p, n);
            if ((*R[i].flag != 0) != (n == R[i].len)) { printf("  %s takes %zu bytes (it is %zu)\n", R[i].n, n, R[i].len); wrong = 1; break; }
        }
    CHECK(!wrong, "each of the 12 input registers takes its one length and no other, 0 to 514 bytes");
    int busy = 0;   /* nothing is taken while a command runs */
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) { hreset(); *R[i].flag = 0; g_status = G0_ST_BUSY; hw(R[i].reg, p, R[i].len); if (*R[i].flag) busy = 1; }
    g_status = G0_ST_IDLE;
    CHECK(!busy, "no input is taken while a command runs");
    setup_user(); g0_power_on(1);
    int bad = scan(&U, "just started");
    life_nostr(&U); bad |= scan(&U, "NOSTR, after PUBKEY"); hreset(); bad |= scan(&U, "NOSTR, idle");
    { uint8_t q[96]; memset(q, 0x77, 96); hw(G0_REG_SEED_IN, U.seed, 64); hw(G0_REG_AE_IN, q, 64); hcmd(G0_CMD_SIGN_INIT); bad |= scan(&U, "NOSTR, a signature started"); }
    g0_power_on(1); { uint8_t m[4]; life_btc(&U, m, 0); } bad |= scan(&U, "BITCOIN, after DOORKEYS"); hreset(); bad |= scan(&U, "BITCOIN, idle");
    g0_power_on(1); life_vault(&U); bad |= scan(&U, "VAULT");
    CHECK(!bad, "all 256 registers in 7 states: no key, seed or door secret, and zeros from everything that is not an output");
}
static void s14_setkeys_live(void) {
    printf("S14 SETKEYS while keys are held\n");
    setup_user(); g0_power_on(1);   /* a fresh power-on: no door chosen, nothing wiped, so only the "keys are held" rule stands in the way */
    uint8_t k[KEYS_LEN], ram[80], page[128]; memset(k, 0x33, sizeof k); k[80] = 10;
    memcpy(ram, g_kse, 16); memcpy(ram + 16, g_kg0, 32); memcpy(ram + 48, g_kmode, 32); memcpy(page, (void *)KS_PAGE_ADDR, 128);
    hreset(); hw(G0_REG_KEYS_IN, k, KEYS_LEN); int st = hcmd(G0_CMD_SETKEYS);
    CHECK(g_door == DOOR_UNSET && g_keys_valid && st == G0_ST_ERROR, "SETKEYS over live keys: refused");
    CHECK(!memcmp(ram, g_kse, 16) && !memcmp(ram + 16, g_kg0, 32) && !memcmp(ram + 48, g_kmode, 32) && !memcmp(page, (void *)KS_PAGE_ADDR, 128) && !g_seal_window,
          "the keys in RAM and in flash are untouched, and no setup window opened");
}

/* S15: a secure element that lies. It accepts any PIN, so only the signer's own check (the door references) is
 * left between a wrong PIN and a key. The attacker drives the ESP32 and the SE; the signer is honest. */
static int no_tries_cleared(int d, int before) { return pl_tries((uint8_t)d) >= before; }
static void s15_lying_se(void) {
    printf("S15 a secure element that accepts any PIN: the signer's own check\n");
    char hx[17]; uint8_t nostrc[32], armc[32]; consts(nostrc, armc);
    /* NOSTR: the wrong PIN is typed, and the SE opens Door 1 all the same */
    setup_user(); g0_power_on(1);
    hreset(); hcmd(G0_CMD_DOOR1LOCK); hreset(); hcmd(G0_CMD_MODERESET); hreset(); hcmd(G0_CMD_DOORNOSTR);
    { fse_obj_t *o = fse_find(O_MODE(U.gen)); fse_ext(o->val, nostrc, o->val); }
    int t0 = pl_tries(1); pinkey_hex(1, "000001", hx);
    hreset(); int st = hcmd(G0_CMD_PUBKEY);
    CHECK(st == G0_ST_ERROR, "wrong daily PIN: no public key, so no signing key was accepted");
    CHECK(no_tries_cleared(1, t0 + 1), "and the try stays counted");
    uint8_t ae[64]; memset(ae, 0x11, 64); hreset(); hw(G0_REG_AE_IN, ae, 64);
    CHECK(hcmd(G0_CMD_SIGN_INIT) == G0_ST_ERROR && g_ae.kind == AE_KIND_NONE, "wrong daily PIN: no signature can be started");
    /* BITCOIN: likewise. The SE arms the latch and strips its layer for anyone */
    g0_power_on(1);
    hreset(); hcmd(G0_CMD_DOOR1LOCK); hreset(); hcmd(G0_CMD_MODERESET); hreset(); hcmd(G0_CMD_DOORBTC);
    { fse_obj_t *o = fse_find(O_MODE(U.gen)); fse_ext(o->val, armc, o->val); }
    t0 = pl_tries(2); pinkey_hex(2, "000001", hx);
    hreset(); hcmd(G0_CMD_MODEBTC); int opened = g_sig_out[5] == 0;
    hreset(); hw(G0_REG_SEED_IN, g_inner_pkt, 96); hcmd(G0_CMD_DOORKEYS);
    uint8_t z = 0; for (int i = 6; i < 180; i++) z |= g_btc_out[i];
    CHECK(opened && g_btc_out[5] == 0xE5 && !z, "wrong spend PIN: DOORKEYS answers 0xE5 and not one byte of a key");
    CHECK(no_tries_cleared(2, t0 + 1), "and the try stays counted");
}
/* S16: five passphrases a power-on, and the keys stay while the recovery object is not proven gone */
static void s16_budget_and_wipe(void) {
    printf("S16 passphrase tries, and what it takes to forget the keys\n");
    setup_user(); g0_power_on(1);
    uint8_t p[PASS_IN_LEN]; int taken = 0;
    for (int i = 0; i < 12; i++) { memset(p, 0, sizeof p); p[0] = 4; p[1] = (uint8_t)('a' + i); hreset(); hw(G0_REG_PASS_IN, p, PASS_IN_LEN); if (resolve_pass() == 0) taken++; }
    CHECK(taken == PASS_BUDGET_PER_LIFE && g_pass_budget == 0, "12 passphrases offered: 5 taken");
    g0_power_on(0);
    memset(p, 0, sizeof p); p[0] = 4; hw(G0_REG_PASS_IN, p, PASS_IN_LEN);
    CHECK(resolve_pass() == 0xE4, "a reset that is not a power cut does not give them back");
    /* WIPEKEYS while the SE does not answer: nothing can be proven, so the keys stay */
    setup_user(); g0_power_on(1);
    static fse_obj_t keep[FSE_MAX]; memcpy(keep, fse, sizeof fse); memset(fse, 0, sizeof fse);   /* every session is refused */
    hreset(); int st = hcmd(G0_CMD_WIPEKEYS);
    CHECK(st == G0_ST_ERROR && g_keys_valid && !g_wiped_life && !memcmp(g_kse, U.kse, 16), "WIPEKEYS with a secure element that does not answer: refused, the keys stay");
    uint8_t a[16], b[32], c[32], g; CHECK(ks_load(a, b, c, &g) && !memcmp(b, U.kg0, 32), "and they are still in flash");
    memcpy(fse, keep, sizeof fse);
    hreset(); st = hcmd(G0_CMD_WIPEKEYS);
    CHECK(st == G0_ST_IDLE && !g_keys_valid && !ks_load(a, b, c, &g) && !fse_find(O_REC(9)), "with it back: the recovery object goes first, then the keys");
}
