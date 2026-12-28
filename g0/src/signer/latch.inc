/* signer/latch.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The mode latch in the secure element: resetting it, reading it, opening a door. */

/* SESSIONTEST: exercise the whole SE fetch path and report the diagnostic.
 * Post step-4 there is no RAM stub to compare against, so the scalar==RAM flag
 * (bit0) and RAM-copy-present flag (bit1) are no longer set — a real fetch that
 * returns rc 0 through CloseSession is itself the proof. Never outputs the
 * scalar. Kept as a standing health check; harmless to leave enabled. */
/* Two-door: reset MODE_PCR to NEUTRAL over the G0's own SCP03 session.
 * Gated by the boot one-shot: only the FIRST call after a physical boot does
 * anything; later calls (same power cycle) are refused. MODE_PCR's SE policy
 * grants DELETE (reset) to the G0 auth object ONLY, so this is the sole path
 * to neutral, and it is anchored to the G0's physical reset. Returns 0 on a
 * successful reset, -1 if not armed (already used this boot / not a fresh boot),
 * negative SCP03 codes on session failure. Writes a 64-byte diag on SIG_OUT
 * (reuses the G0SE layout) — never anything secret.
 *
 * WritePCR(reset): CLA via scp03 session, INS_WRITE 0x01, P1_PCR 0x09, P2 0x00,
 * data = TAG_1(0x41) len 4 = MODE_PCR id, NO TAG_2/TAG_3 (=> reset to initial). */
static int g0_read_mode_pcr(scp03_session_t *s, uint8_t out[32]);   /* defined below */

static const uint8_t MODE_CONST_SPENT[32] = {
  'F','A','V','I','L','L','A','-','M','O','D','E','-','S','P','E','N','T',
  0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
/* v3: the PIN-session "arm". Before MODEBTC the ESP32 extends the latch with
 * this constant from inside an open PIN session (the SE verified a PIN to
 * open it). This chip then only mints BTC from an ARMed value:
 *   ARM_N = SHA256(NEUTRAL || ARM)   fresh boot   -> extend(S) once per physical boot
 *   ARM_S = SHA256(SPENT   || ARM)   after a burn -> reset, extend(S), no limit
 *   ARM_B = SHA256(BTC     || ARM)   leftover     -> reset, extend(S)
 * Bare NEUTRAL/SPENT/BTC (nobody entered a PIN since the last burn) -> refuse.
 * The arm extend is a WRITE, which both PINs hold, so the SE cannot tell which
 * PIN armed — that is accepted: either PIN is user-typed, and in a NOSTR life
 * the latch is NOSTR and NOSTR||ARM matches nothing. */
static const uint8_t MODE_CONST_NOSTR[32] = {
  'F','A','V','I','L','L','A','-','M','O','D','E','-','N','O','S','T','R',
  0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
static const uint8_t MODE_CONST_ARM[32] = {
  'F','A','V','I','L','L','A','-','M','O','D','E','-','A','R','M',
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 };

/* Generic doors (30 Oct 2026): the secret behind door d's latch value.
 * d = 2 (BTC) is S itself, so V_2 is byte-identical to the BTC value every
 * onboarded unit already uses. Other doors: SHA256(S || "FAVILLA-DOOR" || d).
 * The derived value never leaves this chip and is wiped by the caller. */
static const uint8_t DOOR_TAG[12] = { 'F','A','V','I','L','L','A','-','D','O','O','R' };
static void door_secret(uint8_t d, uint8_t out[32]) {
    if (d == DOOR_BTC) { memcpy(out, g_kmode, 32); return; }
    uint8_t b[32 + 12 + 1];
    memcpy(b, g_kmode, 32); memcpy(b + 32, DOOR_TAG, 12); b[44] = d;
    sha256(b, sizeof(b), out);
    secure_wipe(b, sizeof(b));
}
/* 17 Sep 2026: classify a latch value for the ESP32's boot UX.
 * 1 NEUTRAL  2 NOSTR  3 BTC  4 SPENT  5 ARMed (any of ARM_N/ARM_S/ARM_B, or
 * the PASSKEY door's ARM_S3/ARM_V3)  6 PASSKEY open (V_3)  7 PASSKEY spent
 * (30 Oct 2026)  0 none of these (wedged / unknown). Values are public; only S is secret
 * and it never leaves — BTC/SPENT/ARM_* are derived from S in RAM and wiped. */
static uint8_t mode_latch_class(const uint8_t cur[32]) {
    uint8_t zero32[32] = {0}, neutral[32], nostr[32], btc[32], spent[32], a[32], buf[64];
    uint8_t cls = 0;
    sha256(zero32, 32, neutral);
    memcpy(buf, neutral, 32); memcpy(buf + 32, MODE_CONST_NOSTR, 32); sha256(buf, 64, nostr);
    if (!memcmp(cur, neutral, 32)) cls = 1;
    else if (!memcmp(cur, nostr, 32)) cls = 2;
    else if (g_keys_valid) {
        memcpy(buf, neutral, 32); memcpy(buf + 32, g_kmode, 32); sha256(buf, 64, btc);
        memcpy(buf, btc, 32);     memcpy(buf + 32, MODE_CONST_SPENT, 32); sha256(buf, 64, spent);
        if (!memcmp(cur, btc, 32)) cls = 3;
        else if (!memcmp(cur, spent, 32)) cls = 4;
        else {
            memcpy(buf, neutral, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, a);
            if (!memcmp(cur, a, 32)) cls = 5;
            memcpy(buf, spent, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, a);
            if (!memcmp(cur, a, 32)) cls = 5;
            memcpy(buf, btc, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, a);
            if (!memcmp(cur, a, 32)) cls = 5;
            if (!cls) {   /* 30 Oct 2026: the PASSKEY door's values */
                uint8_t s3[32];
                door_secret(DOOR_PASSKEY, s3);
                memcpy(buf, neutral, 32); memcpy(buf + 32, s3, 32); sha256(buf, 64, btc);     /* btc := V_3 */
                memcpy(buf, btc, 32);     memcpy(buf + 32, MODE_CONST_SPENT, 32); sha256(buf, 64, spent);   /* spent := SPENT_3 */
                if (!memcmp(cur, btc, 32)) cls = 6;
                else if (!memcmp(cur, spent, 32)) cls = 7;
                else {
                    memcpy(buf, spent, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, a);
                    if (!memcmp(cur, a, 32)) cls = 5;
                    memcpy(buf, btc, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, a);
                    if (!memcmp(cur, a, 32)) cls = 5;
                }
                secure_wipe(s3, 32);
            }
        }
    }
    secure_wipe(btc, 32); secure_wipe(spent, 32); secure_wipe(a, 32); secure_wipe(buf, 64);
    return cls;
}

static int do_modereset(void) {
    memset(g_sesdiag, 0, 64);
    g_sesdiag[0]='M'; g_sesdiag[1]='R'; g_sesdiag[2]='S'; g_sesdiag[3]='T';
    g_sesdiag[4] = 2;   /* v2: diag[20] carries the latch class on a refused (0xEE) reset */
    /* NOTE: every exit below returns 0. finish() wipes g_sig_out and raises
     * ERROR whenever rc != 0, which would destroy the very diagnostic the ESP32
     * needs to read — that is exactly what made a spent one-shot look like
     * "G0 unreachable". The MRST diagnostic IS the result (same contract as
     * do_sessiontest); success/failure is read from diag[5], not from rc. */
    if (!g_mode_reset_arm) {                 /* one-shot spent, or not a fresh boot */
        g_sesdiag[5] = 0xEE;                 /* "not armed" marker */
        /* 17 Sep 2026: still READ the latch and report its class in diag[20]
         * (0xFF = could not read), so the ESP32 can tell "soft reboot inside
         * the same life, carry on" from "wrong door for this latch, power
         * cycle needed" BEFORE it shows a PIN screen. Read only, no write. */
        g_sesdiag[20] = 0xFF;
        if (g_keys_valid) {
            scp03_session_t rs; uint8_t rhc[8], rcc[8] = {0}, cur[32];
            memset(&rs, 0, sizeof(rs));
            host_challenge(rhc);
            if (scp03_open(&rs, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, rhc, rcc) == 0) {
                entropy_mix(rcc, 8);
                if (g0_read_mode_pcr(&rs, cur) == 0) g_sesdiag[20] = mode_latch_class(cur);
                scp03_close(&rs);
            }
            scp03_wipe(&rs); secure_wipe(rhc, 8); secure_wipe(cur, 32);
        }
        uint32_t up = HAL_GetTick();
        g_sesdiag[12]=(uint8_t)up; g_sesdiag[13]=(uint8_t)(up>>8); g_sesdiag[14]=(uint8_t)(up>>16); g_sesdiag[15]=(uint8_t)(up>>24);
        g_sesdiag[16]=(uint8_t)g_boot_rcc_csr; g_sesdiag[17]=(uint8_t)(g_boot_rcc_csr>>8);
        g_sesdiag[18]=(uint8_t)(g_boot_rcc_csr>>16); g_sesdiag[19]=(uint8_t)(g_boot_rcc_csr>>24);
        g_sesdiag[21]=g_life_resumed;   /* 16 Oct 2026: 1 = this boot resumed a life token (reset without power loss) */
        memcpy(g_sig_out, g_sesdiag, 64);
        return 0;
    }
    if (!g_keys_valid) { g_sesdiag[5]=0xE0; memcpy(g_sig_out,g_sesdiag,64); return 0; }

    scp03_session_t s; uint8_t hc[8], cc[8] = {0};
    memset(&s, 0, sizeof(s));
    int step = 1, rc;
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    entropy_mix(cc, 8);
    if (rc) { step = 1 + s.stage; goto out; }

    /* WritePCR(reset) on MODE_PCR: TAG_1 id only. hasle=0. */
    {
        uint32_t oid = SE_OBJ_PCR_MODE;
        uint8_t data[6];
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(oid >> 24); data[3] = (uint8_t)(oid >> 16);
        data[4] = (uint8_t)(oid >> 8);  data[5] = (uint8_t)oid;
        step = 5;
        rc = scp03_cmd(&s, 0x01 /*INS_WRITE*/, 0x09 /*P1_PCR*/, 0x00 /*P2*/,
                       data, sizeof(data), 0 /*hasle*/, NULL, 0, NULL);
    }
    scp03_close(&s);
    if (!rc) { step = 0; g_mode_reset_arm = 0; life_save(); }   /* BURN the one-shot on success */
out:
    g_sesdiag[5] = (uint8_t)step;
    g_sesdiag[6] = s.stage;
    g_sesdiag[7] = (uint8_t)(int8_t)rc;
    g_sesdiag[8] = (uint8_t)(s.last_sw >> 8); g_sesdiag[9] = (uint8_t)s.last_sw;
    g_sesdiag[10] = s.nxfer;
    g_sesdiag[11] = g_mode_reset_arm;              /* 0 after a successful burn */
    {   /* 12..15 uptime ms LE, 16..19 RCC->CSR at boot LE */
        uint32_t up = HAL_GetTick();
        g_sesdiag[12]=(uint8_t)up; g_sesdiag[13]=(uint8_t)(up>>8); g_sesdiag[14]=(uint8_t)(up>>16); g_sesdiag[15]=(uint8_t)(up>>24);
        g_sesdiag[16]=(uint8_t)g_boot_rcc_csr; g_sesdiag[17]=(uint8_t)(g_boot_rcc_csr>>8);
        g_sesdiag[18]=(uint8_t)(g_boot_rcc_csr>>16); g_sesdiag[19]=(uint8_t)(g_boot_rcc_csr>>24);
    }
    memcpy(g_sig_out, g_sesdiag, 64);
    scp03_wipe(&s); secure_wipe(hc, 8);
    return 0;   /* always 0 — see the note above; outcome is in diag[5] */
}

/* Two-door (16 Sep 2026, v2): put MODE_PCR at BTC = SHA256(NEUTRAL || S) for
 * ONE seed unwrap. The ESP32 burns the latch to SPENT the moment the seed is
 * in RAM, so BTC never persists — a power-off, crash or pulled G0 leaves
 * SPENT, which no key gate matches. Every unwrap therefore needs this chip
 * again. What this chip agrees to depends on what the latch READS (over its
 * own session, so the value is SE-authenticated, not ESP32-supplied):
 *
 *   NEUTRAL   fresh G0 boot reset it     -> extend(S), ONCE per physical boot
 *   SPENT     a legitimately-entered BTC  -> reset, then extend(S); no limit
 *             life burned it after use
 *   BTC       leftover (crash in the      -> reset, then extend(S) — never
 *             unwrap window)                accepted as found (v2.1)
 *   NOSTR / anything else               -> refuse (0xEA). This is the rule
 *             that keeps a Nostr-life RCE out: from NOSTR the only route to
 *             BTC is a reset, and this chip will not reset from NOSTR.
 *
 * SPENT = SHA256(BTC || "FAVILLA-MODE-SPENT" zero-padded to 32) — the same
 * constant mode_pcr.inc uses. diag[5]: 0 ok | 0xEE NEUTRAL but one-shot spent
 * | 0xEF no S | 0xE0 no keys | 0xEA latch not NEUTRAL/SPENT | 0xEB latch
 * unreadable | else failing step. diag[20] = latch class seen (1 NEUTRAL,
 * 2 SPENT, 3 BTC-already, 4 other). Always returns 0 (diag contract). */
static int g0_read_mode_pcr(scp03_session_t *s, uint8_t out[32]) {
    uint32_t oid = SE_OBJ_PCR_MODE;
    uint8_t data[6] = { 0x41, 0x04, (uint8_t)(oid >> 24), (uint8_t)(oid >> 16), (uint8_t)(oid >> 8), (uint8_t)oid };
    uint8_t rsp[96]; size_t rl = 0;
    int rc = scp03_cmd(s, 0x02 /*INS_READ*/, 0x00 /*P1_DEFAULT*/, 0x00 /*P2*/, data, sizeof(data), 1 /*hasle*/, rsp, sizeof(rsp), &rl);
    if (rc) return rc;
    /* Tolerant TLV scan (16 Sep 2026 v2.1 fix): the SE returns the value in a
     * TLV whose tag byte and length encoding vary by applet, and the decrypted
     * body may carry trailing bytes. The old exact "41 20 <32>" match rejected
     * a valid read as -3 (0xEB). Walk TLVs, accept the first value of length
     * 32 whatever its tag — this mirrors what the ESP32's parseTLVLength-based
     * reader does. */
    size_t i = 0;
    while (i + 2 <= rl) {
        uint8_t tag = rsp[i++];
        size_t len = rsp[i++];
        if (len == 0x81) { if (i >= rl) break; len = rsp[i++]; }
        else if (len == 0x82) { if (i + 1 >= rl) break; len = ((size_t)rsp[i] << 8) | rsp[i+1]; i += 2; }
        if (i + len > rl) break;
        if (len == 32) { (void)tag; memcpy(out, rsp + i, 32); return 0; }
        i += len;
    }
    return -3;
}
/* Generic doors (30 Oct 2026): do_modedoor(d) is the old do_modebtc() with
 * the door as a parameter. For d = DOOR_BTC every byte it writes and every
 * diagnostic it returns is unchanged ("MBTC", the same arm, S itself). For
 * d = DOOR_PASSKEY the secret is S_3, the one-shot is g_mode_pk_arm, the diag
 * tag is "MDOR" with diag[21] = 3. The caller (door_permits + the dispatch)
 * guarantees d is the door this chip holds. In the code below "btc" means
 * V_d and "spent" means SPENT_d. */
static int do_modedoor(uint8_t d) {
    uint8_t *arm = (d == DOOR_PASSKEY) ? &g_mode_pk_arm : &g_mode_btc_arm;
    memset(g_sesdiag, 0, 64);
    if (d == DOOR_BTC) { g_sesdiag[0]='M'; g_sesdiag[1]='B'; g_sesdiag[2]='T'; g_sesdiag[3]='C'; }
    else               { g_sesdiag[0]='M'; g_sesdiag[1]='D'; g_sesdiag[2]='O'; g_sesdiag[3]='R'; g_sesdiag[21] = d; }
    g_sesdiag[4]=3;   /* v3: ARM classes */
    if (d != DOOR_BTC && d != DOOR_PASSKEY) { g_sesdiag[5] = 0xED; memcpy(g_sig_out, g_sesdiag, 64); return 0; }
    if (!g_keys_valid)   { g_sesdiag[5] = 0xE0; memcpy(g_sig_out, g_sesdiag, 64); return 0; }
    {   int z = 1, f = 1;
        for (int i = 0; i < KMODE_LEN; i++) { if (g_kmode[i] != 0x00) z = 0; if (g_kmode[i] != 0xFF) f = 0; }
        if (z || f) { g_sesdiag[5] = 0xEF; memcpy(g_sig_out, g_sesdiag, 64); return 0; } }

    /* the values this chip can recognise */
    uint8_t zero32[32] = {0}, neutral[32], btc[32], spent[32], buf[64], sd[32];
    uint8_t arm_n[32], arm_s[32], arm_b[32];
    door_secret(d, sd);
    sha256(zero32, 32, neutral);
    memcpy(buf, neutral, 32); memcpy(buf + 32, sd, 32); sha256(buf, 64, btc);
    memcpy(buf, btc, 32);     memcpy(buf + 32, MODE_CONST_SPENT, 32); sha256(buf, 64, spent);
    memcpy(buf, neutral, 32); memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, arm_n);
    memcpy(buf, spent, 32);   memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, arm_s);
    memcpy(buf, btc, 32);     memcpy(buf + 32, MODE_CONST_ARM, 32); sha256(buf, 64, arm_b);

    scp03_session_t s; uint8_t hc[8], cc[8] = {0};
    memset(&s, 0, sizeof(s));
    int step = 1, rc; uint16_t sw = 0; uint8_t cur[32]; uint8_t cls = 4;
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    entropy_mix(cc, 8);
    if (rc) { step = 1 + s.stage; sw = s.last_sw; goto out; }

    step = 4;
    rc = g0_read_mode_pcr(&s, cur);
    if (rc) { sw = s.last_sw; step = 0xEB; goto close; }
    /* diag[20]: 1 ARM_N, 2 ARM_S, 3 ARM_B (accepted); 5/6/7 bare NEUTRAL/SPENT/BTC
     * (refused 0xEC: no PIN session armed it); 4 other (refused 0xEA). */
    if      (!memcmp(cur, arm_n, 32))   cls = 1;
    else if (!memcmp(cur, arm_s, 32))   cls = 2;
    else if (!memcmp(cur, arm_b, 32))   cls = 3;
    else if (!memcmp(cur, neutral, 32)) cls = 5;
    else if (!memcmp(cur, spent, 32))   cls = 6;
    else if (!memcmp(cur, btc, 32))     cls = 7;
    g_sesdiag[20] = cls;
    if (cls >= 5 && cls <= 7) { step = 0xEC; rc = 0; goto close; }   /* v3: not armed by a PIN session */

    /* v2.1/v3: a latch that already reads BTC (armed or not) is NEVER accepted
     * as-is. Reset and extend again, exactly like SPENT — so every unwrap is
     * preceded by an extend THIS chip just did. From ARM_N the reset is not
     * needed by policy but the value must return to NEUTRAL before extend(S),
     * and only this chip can reset — so ARM_N is reset too, under the
     * one-shot. */
    if (cls == 3) cls = 2;
    if (cls == 1) {
        if (!*arm) { step = 0xEE; rc = 0; goto close; }   /* ARM_N without a fresh boot: no */
        *arm = 0; life_save();                            /* one extend from NEUTRAL per door per physical boot */
        uint32_t oid = SE_OBJ_PCR_MODE;
        uint8_t rst[6] = { 0x41, 0x04, (uint8_t)(oid >> 24), (uint8_t)(oid >> 16), (uint8_t)(oid >> 8), (uint8_t)oid };
        step = 5;
        rc = scp03_cmd(&s, 0x01, 0x09, 0x00, rst, sizeof(rst), 0, NULL, 0, NULL);
        if (rc) { sw = s.last_sw; goto close; }
    } else if (cls == 2) {
        /* SPENT: a real BTC life happened this power cycle and was burned.
         * Reset to NEUTRAL (this chip holds DELETE), then extend. */
        uint32_t oid = SE_OBJ_PCR_MODE;
        uint8_t rst[6] = { 0x41, 0x04, (uint8_t)(oid >> 24), (uint8_t)(oid >> 16), (uint8_t)(oid >> 8), (uint8_t)oid };
        step = 5;
        rc = scp03_cmd(&s, 0x01, 0x09, 0x00, rst, sizeof(rst), 0, NULL, 0, NULL);
        if (rc) { sw = s.last_sw; goto close; }
    } else {
        step = 0xEA; rc = 0; goto close;                     /* NOSTR / non-canonical: refuse */
    }
    {
        uint32_t oid = SE_OBJ_PCR_MODE;
        uint8_t data[6 + 2 + KMODE_LEN];
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(oid >> 24); data[3] = (uint8_t)(oid >> 16);
        data[4] = (uint8_t)(oid >> 8);  data[5] = (uint8_t)oid;
        data[6] = 0x43; data[7] = KMODE_LEN;                 /* TAG_3 = extend data */
        memcpy(data + 8, sd, KMODE_LEN);                     /* S_d (S itself for the BTC door) */
        step = 6;
        rc = scp03_cmd(&s, 0x01 /*INS_WRITE*/, 0x09 /*P1_PCR*/, 0x00, data, sizeof(data), 0, NULL, 0, NULL);
        secure_wipe(data, sizeof(data));
        sw = s.last_sw;
        if (!rc) step = 0;
    }
close:
    scp03_close(&s);
out:
    g_sesdiag[5] = (uint8_t)step;
    g_sesdiag[6] = s.stage;
    g_sesdiag[7] = (uint8_t)(int8_t)rc;
    g_sesdiag[8] = (uint8_t)(sw >> 8); g_sesdiag[9] = (uint8_t)sw;
    g_sesdiag[10] = s.nxfer;
    g_sesdiag[11] = *arm;
    {   uint32_t up = HAL_GetTick();
        g_sesdiag[12]=(uint8_t)up; g_sesdiag[13]=(uint8_t)(up>>8); g_sesdiag[14]=(uint8_t)(up>>16); g_sesdiag[15]=(uint8_t)(up>>24);
        g_sesdiag[16]=(uint8_t)g_boot_rcc_csr; g_sesdiag[17]=(uint8_t)(g_boot_rcc_csr>>8);
        g_sesdiag[18]=(uint8_t)(g_boot_rcc_csr>>16); g_sesdiag[19]=(uint8_t)(g_boot_rcc_csr>>24); }
    memcpy(g_sig_out, g_sesdiag, 64);
    scp03_wipe(&s); secure_wipe(hc, 8); secure_wipe(btc, 32); secure_wipe(spent, 32); secure_wipe(buf, 64);
    secure_wipe(arm_n, 32); secure_wipe(arm_s, 32); secure_wipe(arm_b, 32); secure_wipe(sd, 32);
    return 0;
}
static int do_modebtc(void) { return do_modedoor(DOOR_BTC); }   /* the original command, now an alias for door 2 */

/* MODEDEL RETIRED (19 Oct 2026, review finding 3). DO NOT RE-ADD.
 * This was a wipe helper that let anyone ask this chip to delete MODE_PCR,
 * on the reasoning that deleting the latch only bricks both doors. It does
 * not: a deleted object id can be re-created (anonymously, v5.1 silicon
 * notes) with any INITIAL value, and the BTC value SHA256(NEUTRAL || S) is
 * public (it sits in the seed wrap key's policy and in the ESP32's nvs_sec).
 * Delete + re-create at the BTC value = a latch that reads BTC with no S and
 * no G0 extend, which is the guarantee the whole two-door design rests on.
 * Same class of hole as the v5.1 Door-1 PCR fix.
 * MODE_PCR is now deletable only by SE_AUTH_OBJ_RECOVER inside WIPEALL,
 * after the seed wrap key is confirmed gone (see do_wipeall). Wiped wallets
 * do not need the old latch removed: each onboarding takes a fresh object
 * generation, so a surviving MODE_PCR from a dead generation names nothing.
 * Bench check that should FAIL on this build: Nostr life -> raw cmd 0x0C ->
 * the command is not accepted (commit_write drops it, status stays IDLE). */
