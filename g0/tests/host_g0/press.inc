/* S17 (v34, 29 Dec 2026): no touch, no signature. Built with -DFAV_PRESS (the U375's rule); the ESP32 here is the
 * attacker: it can send any command, but it cannot press ENTER. ms() is time passing with the button up or down. */
static void ms(int n, int down) { if (down) fake_gpioa.ODR &= ~GPIO_PIN_8; else fake_gpioa.ODR |= GPIO_PIN_8; for (int i = 0; i < n; i++) { h_tick++; press_tick(); } }
static void push(void) { ms(60, 0); ms(40, 1); ms(60, 0); }
static int press_cmd(uint8_t op, const uint8_t *d, size_t n) {
    static uint8_t in[PRESS_IN_LEN]; memset(in, 0, sizeof in); in[0] = op; in[1] = (uint8_t)(n >> 8); in[2] = (uint8_t)n; if (n) memcpy(in + 3, d, n);
    hreset(); hw(G0_REG_PRESS_IN, in, sizeof in); hcmd(G0_CMD_PRESS); return g_sig_out[5];
}
static int arm1(uint8_t kind, const uint8_t item[32]) { uint8_t d[34]; d[0] = 1; d[1] = kind; memcpy(d + 2, item, 32); return press_cmd(1, d, 34); }
static int nostr_sign(const uint8_t id[32]) {   /* the whole honest exchange: 1 = a signature came out */
    uint8_t ae[64], t[32]; memset(t, 0x3C, 32); memcpy(ae, id, 32); ae_host_commit(AE_KIND_SCHNORR, t, ae + 32);
    hreset(); hw(G0_REG_AE_IN, ae, 64); if (hcmd(G0_CMD_SIGN_INIT) != G0_ST_SIG_READY) return 0;
    hw(G0_REG_AE_T, t, 32); return hcmd(G0_CMD_AE_FINISH) == G0_ST_SIG_READY;
}
static void s17_press(void) {
    printf("S17 no touch, no signature: the ESP32 is the attacker and cannot press ENTER\n");
    uint8_t a[32], b[32], z[32] = {0}, d[1 + 33 * PR_MAX]; memset(a, 0xA1, 32); memset(b, 0xB2, 32);
    ms(100, 0); setup_user(); g0_power_on(1); ms(10, 0);
    CHECK(life_nostr(&U) == 0, "a NOSTR life, daily PIN in");
    CHECK(!nostr_sign(a), "nothing armed: no signature");
    CHECK(press_cmd(2, 0, 0) == 0 && g_sig_out[8] == PR_NOSTR && !memcmp(g_sig_out + 9, a, 32), "and the chip says which item wanted a press");
    arm1(PR_NOSTR, a); CHECK(g_sig_out[6] == 1 && !nostr_sign(a), "armed, not pressed: no signature");
    push(); CHECK(!nostr_sign(b), "pressed for A: B is refused");
    CHECK(nostr_sign(a), "A signs");
    CHECK(!nostr_sign(a), "once: A again needs another press");
    push(); CHECK(!nostr_sign(a), "a press with nothing armed is worth nothing");
    ms(200, 1); arm1(PR_NOSTR, a); ms(500, 1); CHECK(!nostr_sign(a), "ENTER already held down when it was armed: not a press");
    ms(60, 0); CHECK(!nostr_sign(a), "nor is letting go of it");
    ms(40, 1); CHECK(nostr_sign(a), "the next press counts");
    ms(60, 0); arm1(PR_NOSTR, a); ms(60, 0); for (int i = 0; i < 40; i++) { ms(5, 1); ms(5, 0); } CHECK(!nostr_sign(a), "contact noise of 5 ms is not a press");
    arm1(PR_NOSTR, a); push(); arm1(PR_NOSTR, b); CHECK(!nostr_sign(a) && !nostr_sign(b), "a new ARM drops the old approval and has none itself");
    arm1(PR_NOSTR, a); push(); hreset(); hreset(); CHECK(nostr_sign(a), "RESET between commands keeps the approval (it names its item)");
    arm1(PR_NOSTR, a); push(); h_tick += PR_OK_MS + 5; CHECK(!nostr_sign(a), "an approval runs out");
    arm1(PR_NOSTR, a); h_tick += PR_ARM_MS + 5; press_cmd(2, 0, 0); push(); CHECK(!nostr_sign(a), "so does an ARM");
    arm1(PR_NOSTR, a); push(); hreset(); hcmd(G0_CMD_PINFORGET); CHECK(g_pr_state == 0, "a lock drops it");
    g0_power_on(1); ms(10, 0); life_nostr(&U);
    d[0] = 3; for (int i = 0; i < 3; i++) { d[1 + 33 * i] = PR_NOSTR; memset(d + 2 + 33 * i, 0x40 + i, 32); }
    press_cmd(1, d, 1 + 99); push(); { int n = 0; for (int i = 0; i < 4; i++) { uint8_t m[32]; memset(m, 0x40 + i, 32); n += nostr_sign(m); } CHECK(n == 3, "one press for three named copies of a message: those three, not a fourth"); }
    d[0] = 9; CHECK(press_cmd(1, d, 1 + 33 * 8) == 0xE1 && g_pr_state == 0, "nine items: refused");
    d[0] = 1; d[1] = 0; CHECK(press_cmd(1, d, 34) == 0xE1, "an unknown kind: refused"); d[1] = PR_KINDS; CHECK(press_cmd(1, d, 34) == 0xE1, "past the last kind: refused");
    /* an approval of one kind is not one of another */
    { int x = 0; for (int k = 1; k < PR_KINDS; k++) if (k != PR_NOSTR) { arm1((uint8_t)k, a); push(); x += nostr_sign(a); } CHECK(!x, "a press for a payment, a passkey or a password does not sign a post"); }
    /* the finish checks again: an INIT that was allowed does not release after the approval is gone */
    { uint8_t ae[64], t[32]; memset(t, 0x3C, 32); memcpy(ae, a, 32); ae_host_commit(AE_KIND_SCHNORR, t, ae + 32);
      arm1(PR_NOSTR, a); push(); hreset(); hw(G0_REG_AE_IN, ae, 64); int st = hcmd(G0_CMD_SIGN_INIT); press_drop(); hw(G0_REG_AE_T, t, 32);
      CHECK(st == G0_ST_SIG_READY && hcmd(G0_CMD_AE_FINISH) == G0_ST_ERROR, "started, then the approval dropped: nothing is released"); }
    /* Auto */
    uint8_t on = 1, off = 0; z[0] = 1;
    CHECK(press_cmd(4, &on, 1) == 0xE2 && !nostr_sign(a), "Auto without a press: refused");
    arm1(PR_MODE, z); push(); CHECK(press_cmd(4, &on, 1) == 0 && nostr_sign(a) && nostr_sign(b), "Auto after a press: posts sign by themselves");
    g0_power_on(1); ms(10, 0); life_nostr(&U); CHECK(nostr_sign(a), "and after a power cycle");
    CHECK(press_cmd(4, &off, 1) == 0 && !nostr_sign(a), "back to asking: at once, no press needed");
    g0_power_on(1); ms(10, 0); life_nostr(&U); CHECK(!nostr_sign(a), "and after a power cycle");
    /* relay sign-in */
    char e[400]; char pk[65]; for (int i = 0; i < 64; i++) pk[i] = "0123456789abcdef"[i % 16]; pk[64] = 0; uint8_t id[32];
    snprintf(e, sizeof e, "[0,\"%s\",1790000000,22242,[[\"relay\",\"wss://r.example\"],[\"challenge\",\"abc\"]],\"\"]", pk); sha256((uint8_t *)e, strlen(e), id);
    CHECK(!nostr_sign(id), "a relay sign-in not handed over: refused like the rest");
    CHECK(press_cmd(5, (uint8_t *)e, strlen(e)) == 0 && !nostr_sign(a) && nostr_sign(id), "handed over: it signs, and only it"); CHECK(!nostr_sign(id), "once");
    { const char *bad[] = { "[0,\"%s\",1790000000,1,[[\"relay\",\"22242\"]],\"\"]", "[0,\"%s\",1790000000,22242,[[\"relay\",\"x\"]],\"hello\"]", "[0,\"%s\",1790000000,222421,[[\"relay\",\"x\"]],\"\"]",
        "[0,\"%s\",1790000000,1,[],\",22242,[[\"x\"]],\"\"]", "[0,\"%s\",,22242,[[\"relay\",\"x\"]],\"\"]", "[1,\"%s\",1790000000,22242,[[\"relay\",\"x\"]],\"\"]", "[0,\"%s\",17900000001,22242,[[\"relay\",\"x\"]],\"\"]" };
      int x = 0; for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) { snprintf(e, sizeof e, bad[i], pk); x += press_cmd(5, (uint8_t *)e, strlen(e)) != 0xE4; sha256((uint8_t *)e, strlen(e), id); x += nostr_sign(id); }
      CHECK(!x, "a post, a post that mentions 22242, one with words in it: none passes as a relay sign-in"); }
    /* Bitcoin: with nothing approved the latch is not even burned */
    g0_power_on(1); ms(10, 0); { uint8_t m[4]; CHECK(life_btc(&U, m, 0) == 0, "a BITCOIN life"); }
    { uint8_t bi[BTC_REQ_LEN], ae[64]; memset(bi, 0, sizeof bi); memset(ae, 0, 64); memset(ae + 32, 7, 32); uint8_t latch[32]; memcpy(latch, fse_find(O_MODE(U.gen))->val, 32);
      hreset(); hw(G0_REG_BTC_IN, bi, BTC_REQ_LEN); hw(G0_REG_SEED_IN, g_inner_pkt, 96); hw(G0_REG_AE_IN, ae, 64); hcmd(G0_CMD_BTCSIGN_INIT);
      CHECK(g_btc_out[5] == 0xDA && !memcmp(latch, fse_find(O_MODE(U.gen))->val, 32) && g_ae.kind == AE_KIND_NONE, "no press: a payment is refused before the seed is touched"); }
    g0_power_on(1); ms(10, 0);
    { uint8_t p[PRESS_IN_LEN]; int x = 0; for (size_t n = 0; n < RX_MAX; n++) { hreset(); g_press_in_valid = 0; memset(p, 1, sizeof p); static uint8_t q[RX_MAX]; hw(G0_REG_PRESS_IN, q, n); x += (g_press_in_valid != 0) != (n == PRESS_IN_LEN); } CHECK(!x, "PRESS_IN takes 514 bytes and no other length"); }
    /* a million-command attacker who never presses: every kind of ARM, every command, no signature */
    int out = 0; memset(fse, 0, sizeof fse); setup_user(); g0_power_on(1); ms(100, 0); life_nostr(&U);
    int iters = getenv("ITERS17") ? atoi(getenv("ITERS17")) : 4000;
    for (int i = 0; i < iters; i++) {
        uint8_t it[32]; memset(it, rnd() % 4, 32); if (rnd() % 2) arm1((uint8_t)(rnd() % (PR_KINDS + 1)), it);
        if (rnd() % 4 == 0) { uint8_t m = (uint8_t)(rnd() % 3); press_cmd((uint8_t)(rnd() % 7), &m, rnd() % 2); }
        if (rnd() % 8 == 0) ms(rnd() % 50, 0);
        out += nostr_sign(it);
    }
    CHECK(!out, "thousands of random attempts with nobody at the button: not one signature");
}
