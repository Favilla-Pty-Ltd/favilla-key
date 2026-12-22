/* scenarios for the harness (audit 21 Nov 2026) */
static int fails = 0;
#define CHECK(c, msg) do { if (c) printf("  ok   %s\n", msg); else { printf("  FAIL %s\n", msg); fails++; } } while (0)

static wallet_t U;   /* the user's wallet */
static void setup_user(void) {
    memset(fse, 0, sizeof fse);
    h_flash_init();
    wallet_make(&U, 9, 0x11);
    g0_power_on(1);
    int r = onboard(&U);
    CHECK(r == 0, "honest onboarding (generation 9)");
    g0_power_on(1);
    r = life_btc(&U, U.mfp, 1);
    CHECK(r == 0, "first BTC life opens the wallet with the spend PIN");
    printf("       wallet fingerprint %02x%02x%02x%02x\n", U.mfp[0], U.mfp[1], U.mfp[2], U.mfp[3]);
}

/* S1: the door model as designed */
static void s1_doors(void) {
    printf("S1 honest lives and the obvious attacks\n");
    setup_user();
    g0_power_on(1);
    CHECK(life_nostr(&U) == 0, "NOSTR life: door NOSTR, latch NOSTR, PUBKEY works");
    uint8_t m[4];
    hreset(); hcmd(G0_CMD_DOORBTC);
    CHECK(g_door == DOOR_NOSTR, "DOORBTC in a NOSTR life: first-wins keeps NOSTR");
    int r = btc_unlock_and_keys(U.gen, U.spin, m, 0);
    CHECK(r != 0, "even WITH the spend PIN, the BTC door does not open in a NOSTR life");
    printf("       before reset: door %u arms r%u b%u bkp %08X\n", g_door, g_mode_reset_arm, g_mode_btc_arm, fake_tamp.BKP0R);
    g0_power_on(0);   /* a non-power reset keeps the life */
    printf("       after reset: door %u arms r%u b%u resumed %d\n", g_door, g_mode_reset_arm, g_mode_btc_arm, g_life_resumed);
    CHECK(g_door == DOOR_NOSTR && !g_mode_reset_arm && g_life_resumed, "NRST/soft reset restores the life token (door NOSTR, MODERESET one-shot spent)");
    g0_power_on(1);
    r = life_btc(&U, m, 1);
    CHECK(r == 0 && !memcmp(m, U.mfp, 4), "after a power cycle the BTC door opens again with the same wallet");
}

/* S2: issue #53, the seed swap from a NOSTR life */
static void s2_seed_swap(int expect_blocked) {
    printf("S2 NOSTR-life attacker: WIPEALL, WIPEKEYS, SETKEYS, re-onboard with its own seed\n");
    setup_user();
    g0_power_on(1);
    CHECK(life_nostr(&U) == 0, "NOSTR life");
    /* attacker */
    hreset(); hcmd(G0_CMD_WIPEALL);
    printf("       WIPEALL diag rc %02X\n", g_sig_out[5]);
    hreset(); int st = hcmd(G0_CMD_WIPEKEYS);
    printf("       WIPEKEYS status %02X keys_valid %d\n", st, g_keys_valid);
    wallet_t A; wallet_make(&A, 10, 0x66);
    int r = onboard_x(&A, 1);
    printf("       attacker onboarding in the NOSTR life: %d\n", r);
    /* next real power cycle: the user opens Bitcoin */
    g0_power_on(1);
    uint8_t m[4]; memset(m, 0, 4);
    int b = life_btc(&U, m, 1);
    int b2 = -99; uint8_t m2[4] = {0};
    if (b != 0) { g0_power_on(1); b2 = life_btc(&A, m2, 1); }
    printf("       user's own PIN: %d, attacker's PIN: %d fp %02x%02x%02x%02x\n", b, b2, m2[0], m2[1], m2[2], m2[3]);
    int swapped = (r == 0 && b2 == 0 && memcmp(m2, U.mfp, 4) != 0);
    if (expect_blocked) CHECK(!swapped, "the G0 refused the swap (seed page cannot change in a NOSTR life)");
    else CHECK(swapped, "reproduced: the BTC door now opens an attacker-chosen wallet");
}

/* S5: the ARM step accepts any PIN session's extend. An attacker with code in
 * a BTC-door boot (needs persistence), the daily PIN and an inner packet seen
 * in an earlier BTC life gets DOORKEYS without the spend PIN. */
static void s5_arm_by_daily(void) {
    printf("S5 ARM from the daily PIN, inner packet replayed (needs code in a BTC-door boot)\n");
    setup_user();   /* the first BTC life left the inner packet in g_inner_pkt */
    uint8_t pkt[96]; memcpy(pkt, g_inner_pkt, 96);
    uint8_t nostrc[32], armc[32]; consts(nostrc, armc);
    g0_power_on(1);
    hreset(); hcmd(G0_CMD_DOOR1LOCK); hreset(); hcmd(G0_CMD_MODERESET); hreset(); hcmd(G0_CMD_DOORBTC);
    int armed = pin_extend(PIN_D(U.gen), U.dpin, O_MODE(U.gen), armc);
    hreset(); hcmd(G0_CMD_MODEBTC); int mint = g_sig_out[5];
    hreset(); hw(G0_REG_SEED_IN, pkt, 96); hcmd(G0_CMD_DOORKEYS);
    int ok = g_status == G0_ST_SIG_READY && g_btc_out[5] == 0 && !memcmp(g_btc_out + 6, U.mfp, 4);
    printf("       daily-PIN arm %d, MODEBTC diag %02X, DOORKEYS rc %02X\n", armed, mint, g_btc_out[5]);
    CHECK(!ok, "PIN mods: the daily PIN and a replayed inner packet no longer open the wallet (no spend PIN, no P_2)");
    /* the same with the passkey PIN would need a passkey PIN object; not modelled */
}

/* S6: the same swap from a life whose door is still UNSET (a radio up
 * before the door commit, issue #55). FIX53 alone does not cover this. */
static void s6_unset_window(void) {
    printf("S6 attacker in the UNSET window of a fresh boot (radio before the door commit)\n");
    setup_user();
    g0_power_on(1);
    hreset(); hcmd(G0_CMD_WIPEALL);
    hreset(); hcmd(G0_CMD_WIPEKEYS);
    wallet_t A; wallet_make(&A, 10, 0x77);
    int r = onboard_x(&A, 1);
    g0_power_on(1);
    uint8_t m2[4] = {0}; int b2 = life_btc(&A, m2, 1);
    int swapped = (r == 0 && b2 == 0 && memcmp(m2, U.mfp, 4) != 0);
    printf("       attacker onboarding %d, attacker wallet opens %d\n", r, b2);
    CHECK(!swapped, "the G0 refused the swap in the UNSET window (G0 v22: no SETKEYS in the life that ran WIPEKEYS, #60)");
}

/* PIN mods (13 Dec 2026, issue #128). S10: someone who has read everything in
 * the SE051 (a back door in it) and holds the KEY: they can open every PIN
 * session by putting the stand-in S_d on the bus themselves, but never typed a
 * PIN, so the G0 has no door secret. Then they try to guess through PINKEY. */
static void s10_se_read(void) {
    printf("S10 the SE051 read out (stand-ins known), the KEY in hand, no PIN\n");
    setup_user();
    uint8_t nostrc[32], armc[32]; consts(nostrc, armc);
    const char *sd = (const char *)fse_find(PIN_D(U.gen))->val, *ss = (const char *)fse_find(PIN_S(U.gen))->val;
    /* NOSTR life: daily session opened with S_1 straight on the bus */
    g0_power_on(1);
    hreset(); hcmd(G0_CMD_DOOR1LOCK); hreset(); hcmd(G0_CMD_MODERESET); hreset(); hcmd(G0_CMD_DOORNOSTR);
    int ext = pin_ok_s(PIN_D(U.gen), sd);
    if (ext) { fse_obj_t *o = fse_find(O_MODE(U.gen)); fse_ext(o->val, nostrc, o->val); }
    hreset(); int st = hcmd(G0_CMD_PUBKEY);
    CHECK(ext && st != G0_ST_SIG_READY, "Nostr: the SE opens to the stand-in, the G0 does not unwrap the key");
    /* BTC life: spend session opened with S_2, outer layer stripped by the SE */
    g0_power_on(1);
    hreset(); hcmd(G0_CMD_DOOR1LOCK); hreset(); hcmd(G0_CMD_MODERESET); hreset(); hcmd(G0_CMD_DOORBTC);
    int arm = pin_ok_s(PIN_S(U.gen), ss);
    if (arm) { fse_obj_t *o = fse_find(O_MODE(U.gen)); fse_ext(o->val, armc, o->val); }
    hreset(); hcmd(G0_CMD_MODEBTC); int mint = g_sig_out[5];
    hreset(); hcmd(G0_CMD_SEEDGET);
    uint8_t outer[96]; memcpy(outer, g_btc_out + 8, 96); uint8_t inner[64];
    int dec = fse_cipher(PIN_S(U.gen), O_SEEDK(U.gen), 1, outer + 16, outer, inner) == 0x9000 &&
              fse_cipher(PIN_S(U.gen), O_SEEDK(U.gen), 1, outer + 64, outer + 48, inner + 32) == 0x9000;
    uint8_t pkt[96] = {0}; memcpy(pkt, inner, 64); memcpy(pkt + 64, INNER_PKT_MAGIC, 4);
    hreset(); hw(G0_REG_SEED_IN, pkt, 96); hcmd(G0_CMD_DOORKEYS);
    int opened = g_status == G0_ST_SIG_READY && g_btc_out[5] == 0;
    printf("       arm %d, MODEBTC %02X, SE stripped %d, DOORKEYS rc %02X\n", arm, mint, dec, g_btc_out[5]);
    CHECK(arm && mint == 0 && dec && !opened, "Bitcoin: the latch arms and the SE strips its layer, the G0 does not open the seed");
    /* guessing the daily PIN through PINKEY: compare each S with the one read out */
    int answered = 0, found = 0; char hx[17], g[7];
    for (int n = 0; n < 1000; n++) {
        snprintf(g, sizeof g, "%06d", 900000 + n);
        if (!strcmp(g, U.dpin)) continue;
        if (!pinkey_hex(1, g, hx)) break;
        answered++; if (!strcmp(hx, sd)) found = 1;
    }
    printf("       PINKEY answered %d guesses, then rc %02X\n", answered, g_pinkey_rc);
    CHECK(answered <= 10 && g_pinkey_rc == 0xE2 && !found, "guessing through the G0 stops at 10");
    CHECK(!pinkey_hex(1, U.dpin, hx) && g_pinkey_rc == 0xE2, "once locked, the right PIN is refused too (wipe and restore)");
    CHECK(pinkey_hex(2, U.spin, hx), "the lock is per door: the spend PIN still answers");
}
/* S11: a long honest life. Every unlock writes a try and a success, so the
 * try log fills and is rewritten many times; wrong PINs in between are counted
 * and cleared by the next right one. */
static void s11_try_log(void) {
    printf("S11 the try log over 400 unlocks, with wrong PINs among them\n");
    setup_user();
    int bad = 0;
    for (int i = 0; i < 400 && !bad; i++) {
        g0_power_on(1);
        if (i % 7 == 3) { char hx[17]; for (int k = 0; k < 9; k++) if (!pinkey_hex(1, "000001", hx)) bad = 1; }
        if (life_nostr(&U) != 0) bad = 2;
    }
    CHECK(!bad, "400 unlocks, 9 wrong PINs before every seventh: the right PIN always opens");
    char hx[17]; for (int k = 0; k < 9; k++) (void)pinkey_hex(1, "000001", hx);
    CHECK(pl_tries(1) == 9, "nine wrong PINs are counted");
    h_flash[PL_PAGE_ADDR - FLASH_BASE + 9 * 8] = 0x00;   /* a torn record */
    CHECK(pl_tries(1) >= 9, "a torn record never lowers the count");
}

/* S12 (19 Dec 2026, issue #131): vault backups are signed in VAULT mode only.
 * The old command is gone, the new VAULT op answers in a PASSKEY life alone,
 * and a backup signature can only be finished there. (The signature itself,
 * with a readable master, is tests/host_vault.c section 11.) */
static void s12_backup_door(void) {
    printf("S12 the vault backup signature: VAULT mode only\n");
    setup_user();
    uint8_t ae[64], vin[VLT_IN_LEN]; memset(ae, 0x42, sizeof ae);
    memset(vin, 0, sizeof vin); vin[0] = VLT_OP_VSIGN; vin[1] = 0; vin[2] = 64; memset(vin + 3, 0x42, 64);
    g0_power_on(1);
    CHECK(life_nostr(&U) == 0, "a NOSTR life, daily PIN in");
    hreset(); hw(G0_REG_AE_IN, ae, 64);
    CHECK(hcmd(0x29) != G0_ST_SIG_READY && g_ae.kind == AE_KIND_NONE, "NOSTR life: the retired VSIGN_INIT 0x29 does nothing");
    hreset(); hw(G0_REG_VAULT_IN, vin, sizeof vin);
    CHECK(hcmd(G0_CMD_VAULT) != G0_ST_SIG_READY && g_ae.kind == AE_KIND_NONE, "NOSTR life: VAULT op VSIGN is refused, nothing pending");
    {   uint8_t d0 = g_door, k0 = g_ae.kind, v0 = g_ae.vault; int ok = 1;
        g_ae.kind = AE_KIND_SCHNORR; g_ae.vault = 1;
        g_door = DOOR_PASSKEY; ok &= door_permits(G0_CMD_AE_FINISH) == 1;
        g_door = DOOR_NOSTR;   ok &= door_permits(G0_CMD_AE_FINISH) == 0;
        g_door = DOOR_UNSET;   ok &= door_permits(G0_CMD_AE_FINISH) == 0;
        g_door = DOOR_BTC;     ok &= door_permits(G0_CMD_AE_FINISH) == 0;
        g_ae.vault = 0;
        g_door = DOOR_PASSKEY; ok &= door_permits(G0_CMD_AE_FINISH) == 0;
        g_door = DOOR_NOSTR;   ok &= door_permits(G0_CMD_AE_FINISH) == 1;
        g_door = d0; g_ae.kind = k0; g_ae.vault = v0;
        CHECK(ok, "AE_FINISH: a backup signature finishes in a PASSKEY life only, a Nostr one never there");
    }
    g0_power_on(1);
    CHECK(life_vault(&U) == 0, "a VAULT life, VAULT PIN in");
    hreset(); hw(G0_REG_AE_IN, ae, 64);
    CHECK(hcmd(0x29) != G0_ST_SIG_READY && g_ae.kind == AE_KIND_NONE, "VAULT life: the retired VSIGN_INIT 0x29 does nothing");
    hreset(); hw(G0_REG_VAULT_IN, vin, sizeof vin);
    {   int st = hcmd(G0_CMD_VAULT);   /* no master handed in (PKM_IN): refused inside the op, as every VAULT op */
        CHECK(st == G0_ST_SIG_READY && g_vlt_out[5] != 0 && g_ae.kind == AE_KIND_NONE, "VAULT life with no master handed in: VSIGN answers an error, nothing pending"); }
    vin[2] = 63; hreset(); hw(G0_REG_VAULT_IN, vin, sizeof vin); (void)hcmd(G0_CMD_VAULT);
    CHECK(g_vlt_out[5] == VLT_E_INPUT && g_ae.kind == AE_KIND_NONE, "VSIGN with 63 bytes: refused as bad input");
}
