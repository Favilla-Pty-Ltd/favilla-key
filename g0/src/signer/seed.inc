/* signer/seed.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The seed and entropy container: sealing at setup, storage, and the fetch that burns the latch. */

/* ===========================================================================
 * v3 — the seed inside this chip
 * ======================================================================== */

/* Inner seed wrap key + IV, derived from K_G0 so SETKEYS is unchanged and no
 * new secret has to be delivered. Distinct from the scalar's kg0_iv() domain.
 * AES-256-CBC over the 64-byte seed, fixed IV per device (one key, one
 * plaintext — a fixed IV is fine, as for the scalar). */
/* PIN mods: from K_2 (door 2, the spend PIN) instead of K_G0. */
static int kseed_key(uint8_t key[32]) {
    static const uint8_t label[] = "favilla-g0-seedwrap-key";
    uint8_t k2[32]; if (door_key(2, k2)) return -1;
    sha256_ctx c; sha256_init(&c);
    sha256_update(&c, k2, 32); sha256_update(&c, label, sizeof(label) - 1);
    sha256_final(&c, key); secure_wipe(k2, 32);
    return 0;
}
static void kseed_iv(const uint8_t key[32], uint8_t iv[16]) {
    static const uint8_t label[] = "favilla-g0-seedwrap-iv";
    uint8_t h[32]; sha256_ctx c; sha256_init(&c);
    sha256_update(&c, key, 32); sha256_update(&c, label, sizeof(label) - 1);
    sha256_final(&c, h); memcpy(iv, h, 16); secure_wipe(h, 32);
}
static int seed_inner_crypt(uint8_t buf64[64], int encrypt) {
    uint8_t key[32], iv[16]; if (kseed_key(key)) return -1; kseed_iv(key, iv);
    struct AES_ctx a; AES_init_ctx_iv(&a, key, iv);
    if (encrypt) AES_CBC_encrypt_buffer(&a, buf64, 64); else AES_CBC_decrypt_buffer(&a, buf64, 64);
    secure_wipe(&a, sizeof(a)); secure_wipe(key, 32); secure_wipe(iv, 16);
    return 0;
}

/* v4: the entropy container's inner layer uses its own key domain so a seed
 * blob and an entropy blob can never be confused: decrypting one with the
 * other's key yields noise, and the container carries a magic that noise
 * will not reproduce. */
static int kent_key(uint8_t key[32]) {
    static const uint8_t label[] = "favilla-g0-entwrap-key";
    uint8_t k2[32]; if (door_key(2, k2)) return -1;   /* PIN mods: door 2 */
    sha256_ctx c; sha256_init(&c);
    sha256_update(&c, k2, 32); sha256_update(&c, label, sizeof(label) - 1);
    sha256_final(&c, key); secure_wipe(k2, 32);
    return 0;
}
static int ent_inner_crypt(uint8_t buf64[64], int encrypt) {
    uint8_t key[32], iv[16]; if (kent_key(key)) return -1; kseed_iv(key, iv);   /* iv label is keyed by the key, so it differs too */
    struct AES_ctx a; AES_init_ctx_iv(&a, key, iv);
    if (encrypt) AES_CBC_encrypt_buffer(&a, buf64, 64); else AES_CBC_decrypt_buffer(&a, buf64, 64);
    secure_wipe(&a, sizeof(a)); secure_wipe(key, 32); secure_wipe(iv, 16);
    return 0;
}

/* v5 FETCH (15 Oct 2026). pkt: the 96-byte SEED_IN/ENT_IN inner packet =
 * inner CT(64) || "FVI5" || zero(28), produced by the ESP32 inside a verified
 * SPEND PIN session (the SE stripped its own layer there, and only there).
 * ent: 0 = seed (strip K_SEEDWRAP), 1 = entropy container (strip K_ENTWRAP).
 * Sequence: own SCP03 session -> read MODE_PCR, require == BTC (computed here
 * from S) -> BURN to SPENT in the same session -> close -> strip our layer.
 * The latch check is what keeps "one PIN-armed door per signature": an ESP32
 * that cached an inner packet from an earlier life cannot replay it, because
 * BTC only exists after MODEBTC, which only accepts a PIN-ARMed latch.
 * Steps: 0xE0 no keys | 0xE1 no packet | 0xE6 not a v5 inner packet |
 * v5.1: 0xE8 no seed stored on this chip | 0xE9 wrong kind | 0xEA packet is
 * not the inner layer of the stored seed | 0xEF no S | 1..4 session | 5 latch read | 9 latch is not BTC | 7 burn |
 * 8 close (tolerated). Returns 0 on success (step 0 or 8). */
static int fetch_blob_se(const uint8_t *pkt, int ent, uint8_t seed[64], int *step_out, uint8_t diag[8]) {
    scp03_session_t s; uint8_t hc[8], cc[8] = {0}; int step = 1, rc = 0; uint16_t sw = 0;
    uint8_t zero32[32] = {0}, neutral[32], btc[32], buf[64], cur[32];
    memset(&s, 0, sizeof(s));
    if (!g_keys_valid) { rc = -100; step = 0xE0; goto out; }
    if (!pkt) { rc = -101; step = 0xE1; goto out; }
    if (memcmp(pkt + 64, INNER_PKT_MAGIC, 4) != 0) { rc = -102; step = 0xE6; goto out; }
    {   /* v5.1: the packet must be the inner layer of THE seed stored on this
         * chip, of the kind stored. Checked before any SE traffic, so a wrong
         * packet costs nothing and burns nothing. */
        uint8_t k = 0, ih[32], h[32];
        if (!ss_load(&k, NULL, ih)) { rc = -106; step = 0xE8; goto out; }
        if (k != (ent ? SS_KIND_ENTROPY : SS_KIND_SEED)) { rc = -107; step = 0xE9; goto out; }
        sha256(pkt, 64, h);
        int same = (memcmp(h, ih, 32) == 0);
        secure_wipe(h, 32); secure_wipe(ih, 32);
        if (!same) { rc = -108; step = 0xEA; goto out; }
    }
    {   int z = 1, f = 1;
        for (int i = 0; i < KMODE_LEN; i++) { if (g_kmode[i] != 0x00) z = 0; if (g_kmode[i] != 0xFF) f = 0; }
        if (z || f) { rc = -103; step = 0xEF; goto out; } }
    sha256(zero32, 32, neutral);
    memcpy(buf, neutral, 32); memcpy(buf + 32, g_kmode, 32); sha256(buf, 64, btc);
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    entropy_mix(cc, 8);
    if (rc) { step = 1 + s.stage; sw = s.last_sw; goto out; }
    step = 5; rc = g0_read_mode_pcr(&s, cur);
    if (rc) { sw = s.last_sw; goto close; }
    if (memcmp(cur, btc, 32) != 0) { step = 9; rc = -104; goto close; }   /* no live BTC door: refuse */
    {   /* BURN: extend MODE_PCR with SPENT. TAG_3 = extend data (silicon fact). */
        uint32_t oid = SE_OBJ_PCR_MODE;
        uint8_t data[6 + 2 + 32];
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(oid >> 24); data[3] = (uint8_t)(oid >> 16);
        data[4] = (uint8_t)(oid >> 8);  data[5] = (uint8_t)oid;
        data[6] = 0x43; data[7] = 32; memcpy(data + 8, MODE_CONST_SPENT, 32);
        step = 7;
        rc = scp03_cmd(&s, 0x01 /*INS_WRITE*/, 0x09 /*P1_PCR*/, 0x00, data, sizeof(data), 0, NULL, 0, NULL);
        sw = s.last_sw;
        if (rc) goto close;                                   /* no burn -> no seed */
    }
    step = 8; rc = scp03_close(&s);
    memcpy(seed, pkt, 64);
    /* PIN mods: K_2 needs the spend PIN's P_2; a seed is checked here against
     * the door 2 reference (an entropy container by its magic, in get_seed). */
    if ((ent ? ent_inner_crypt(seed, 0) : seed_inner_crypt(seed, 0)) || (!ent && !door_check(2, seed, 64))) {
        step = 0xE5; rc = -106; goto out;
    }
    if (!rc) step = 0;
    goto out;
close:
    scp03_close(&s);
out:
    if (diag) { diag[0] = s.stage; diag[1] = (uint8_t)(int8_t)rc; diag[2] = (uint8_t)(sw >> 8); diag[3] = (uint8_t)sw; diag[4] = s.nxfer; }
    if (step_out) *step_out = step;
    scp03_wipe(&s); secure_wipe(hc, 8);
    secure_wipe(btc, 32); secure_wipe(buf, 64); secure_wipe(cur, 32);
    if (step != 0 && step != 8) { secure_wipe(seed, 64); return -1; }
    return 0;
}

/* SEEDSEAL: onboarding only. SEED_IN[0..63] = plaintext seed (this is the
 * air-gapped ceremony, the same trust window as PROVISION). Answers the
 * 64-byte inner ciphertext on SIG_OUT; the ESP32 then SE-wraps each 32-byte
 * half under the seed wrap key and hands the 96-byte blob back to THIS chip
 * (SEEDSTORE, v5.1). It is never stored on the ESP32. */
/* v5.1: refused while a seed is stored here (a sealed seed of the ESP32's
 * choosing could otherwise be swapped in), and the result's hash is kept as
 * the pending record SEEDSTORE must match. */
static void pend_set(uint8_t kind) {
    sha256(g_sig_out, 64, g_pend_ihash); g_pend_kind = kind; g_pend_valid = 1;
}
static int do_seedseal(void) {
    if (!g_seed_in_valid || !g_keys_valid) return -1;
    if (ss_present() || !g_seal_window) return -1;
    memcpy(g_sig_out, g_seed_in, 64);
    if (seed_inner_crypt(g_sig_out, 1) || !door_ref_set(2, g_seed_in, 64)) { secure_wipe(g_sig_out, 64); return -1; }   /* PIN mods */
    pend_set(SS_KIND_SEED);
    return 0;
}

/* SEEDSTORE (v5.1). STORE_IN = kind || outer(96). SIG_OUT diag (always rc 0):
 *   0..3 "SSTO" 4 ver(1) 5 rc: 0 stored | 0xE0 no keys | 0xE1 no STORE_IN |
 *   0xE7 a seed is already stored (write-once) | 0xE8 no SEEDSEAL/ENTSEAL this
 *   life | 0xE9 kind differs from the seal | 0xEA flash write/verify failed |
 *   0xEB seal window closed (not the onboarding life, or a door was committed)
 *   6..37 the stored inner hash (on rc 0), so the ESP32 can cross-check. */
static int do_seedstore(void) {
    memset(g_sig_out, 0, 64);
    g_sig_out[0]='S'; g_sig_out[1]='S'; g_sig_out[2]='T'; g_sig_out[3]='O'; g_sig_out[4]=1;
    uint8_t rc = 0;
    if (!g_keys_valid)                         rc = 0xE0;
    else if (!g_store_in_valid)                rc = 0xE1;
    else if (!g_seal_window)                   rc = 0xEB;
    else if (ss_present())                     rc = 0xE7;
    else if (!g_pend_valid)                    rc = 0xE8;
    else if (g_store_in[0] != g_pend_kind)     rc = 0xE9;
    else if (!ss_store(g_pend_kind, g_store_in + 1, g_pend_ihash)) rc = 0xEA;
    if (rc == 0) { memcpy(g_sig_out + 6, g_pend_ihash, 32); secure_wipe(g_pend_ihash, 32); g_pend_valid = 0; g_seal_window = 0; }
    g_sig_out[5] = rc;
    return 0;
}

/* SEEDGET (v5.1). BTC_OUT: 0..3 "SGET" 4 ver(1) 5 rc (0 | 0xE8 none stored)
 *   6 kind  8..103 outer blob  104..135 inner hash. All of it is ciphertext or
 *   a hash of ciphertext; door-agnostic. */
static int do_seedget(void) {
    memset(g_btc_out, 0, BTC_OUT_LEN);
    g_btc_out[0]='S'; g_btc_out[1]='G'; g_btc_out[2]='E'; g_btc_out[3]='T'; g_btc_out[4]=1;
    uint8_t k = 0;
    if (ss_load(&k, g_btc_out + 8, g_btc_out + 104)) { g_btc_out[5] = 0; g_btc_out[6] = k; }
    else g_btc_out[5] = 0xE8;
    return 0;
}

/* DOOR1LOCK (v5.1). Extend SE_OBJ_PCR_UNLOCK with a fixed junk value over this
 * chip's own session. The PCR's policy (ESP32 pcrCreateLocked) gives this
 * chip WRITE (extend) only: no reset, no delete, no read. Extending can only
 * move the PCR AWAY from the unlocked value, which is SHA256(rest || X) where X
 * is read from an object only the daily PIN can read (SE_OBJ_DOOR1_SECRET), so
 * neither this chip nor anyone holding its keys can extend back to it.
 * Only the daily PIN session resets and re-unlocks.
 * Absent PCR (fresh device): proven by an authenticated CheckObjectExists ->
 * locked by definition (the ESP32 creates it locked).
 * SIG_OUT diag: "D1LK" 4 ver(1) 5 rc: 0 locked now | 1 PCR absent (proven) |
 *   0xE0 no keys | 1..4 session | 6 extend refused | 7 existence check failed
 *   6 stage 7 rc(int8) 8..9 SW. Always returns 0. */
static const uint8_t DOOR1_LOCK_JUNK[32] = {
  'F','A','V','I','L','L','A','-','D','O','O','R','1','-','B','O','O','T','-','L','O','C','K',
  0,0,0,0,0,0,0,0,0 };
static int do_door1lock(void) {
    memset(g_sig_out, 0, 64);
    g_sig_out[0]='D'; g_sig_out[1]='1'; g_sig_out[2]='L'; g_sig_out[3]='K'; g_sig_out[4]=1;
    if (!g_keys_valid) { g_sig_out[5] = 0xE0; return 0; }
    scp03_session_t s; uint8_t hc[8], cc[8] = {0}; uint8_t rc8 = 0; int rc; uint16_t sw = 0;
    memset(&s, 0, sizeof(s));
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    entropy_mix(cc, 8);
    if (rc) { rc8 = (uint8_t)(1 + s.stage); sw = s.last_sw; goto out; }
    {
        uint32_t oid = SE_OBJ_PCR_UNLOCK;
        uint8_t data[6 + 2 + 32];
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(oid >> 24); data[3] = (uint8_t)(oid >> 16);
        data[4] = (uint8_t)(oid >> 8);  data[5] = (uint8_t)oid;
        data[6] = 0x43; data[7] = 32; memcpy(data + 8, DOOR1_LOCK_JUNK, 32);
        rc = scp03_cmd(&s, 0x01 /*INS_WRITE*/, 0x09 /*P1_PCR*/, 0x00, data, sizeof(data), 0, NULL, 0, NULL);
        sw = s.last_sw;
        if (rc == 0) { rc8 = 0; g_door1_locked = 1; scp03_close(&s); goto out; }
    }
    {   /* Refused. Only an AUTHENTICATED "does not exist" counts as locked: an
         * error SW carries no MAC and the relay could forge it. */
        uint8_t data[6]; uint8_t o[8]; size_t ol = 0;
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(SE_OBJ_PCR_UNLOCK >> 24); data[3] = (uint8_t)(SE_OBJ_PCR_UNLOCK >> 16);
        data[4] = (uint8_t)(SE_OBJ_PCR_UNLOCK >> 8);  data[5] = (uint8_t)SE_OBJ_PCR_UNLOCK;
        int r = scp03_cmd(&s, 0x04 /*INS_MGMT*/, 0x00, 0x27 /*P2_EXIST*/, data, sizeof(data), 1, o, sizeof(o), &ol);
        int absent = 0;
        if (r == 0) {
            if (ol >= 3 && o[0] == 0x41 && o[1] == 0x01) absent = (o[2] == 0x02);
            else if (ol == 1)                           absent = (o[0] == 0x02);
        }
        if (absent) { rc8 = 1; g_door1_locked = 1; }
        else rc8 = (r == 0) ? 6 : 7;
        scp03_close(&s);
    }
out:
    g_sig_out[5] = rc8; g_sig_out[6] = s.stage; g_sig_out[7] = (uint8_t)(int8_t)rc;
    g_sig_out[8] = (uint8_t)(sw >> 8); g_sig_out[9] = (uint8_t)sw;
    scp03_wipe(&s); secure_wipe(hc, 8);
    return 0;
}

/* ===========================================================================
 * v4 (24 Sep 2026) — per-session passphrase: the ENTROPY inside this chip
 * ======================================================================== */

/* ENTSEAL: onboarding only, the same trust window as SEEDSEAL. ENT_IN[0] =
 * word count (12 or 24), ENT_IN[1..32] = entropy (16 or 32 bytes, zero
 * padded), rest ignored. Builds the 64-byte container
 *   "FENT" | wc | entropy[32] | zero[27]
 * encrypts it under K_ENTWRAP and answers the inner ciphertext on SIG_OUT;
 * the ESP32 then SE-wraps each 32-byte half exactly as for a seed and stores
 * the 96-byte blob in NVS, tagged as an entropy blob. */
static int do_entseal(void) {
    if (!g_ent_in_valid || !g_keys_valid) return -1;
    if (ss_present() || !g_seal_window) return -1;   /* v5.1: as SEEDSEAL */
    uint8_t wc = g_ent_in[0];
    if (wc != 12 && wc != 24) return -1;
    memset(g_sig_out, 0, 64);
    g_sig_out[0] = ENT_MAGIC0; g_sig_out[1] = ENT_MAGIC1; g_sig_out[2] = ENT_MAGIC2; g_sig_out[3] = ENT_MAGIC3;
    g_sig_out[4] = wc;
    memcpy(g_sig_out + 5, g_ent_in + 1, 32);
    if (ent_inner_crypt(g_sig_out, 1)) { secure_wipe(g_sig_out, 64); return -1; }   /* PIN mods: needs P_2 */
    pend_set(SS_KIND_ENTROPY);
    return 0;
}

/* Container + passphrase -> 64-byte BIP-39 seed. The mnemonic is rebuilt from
 * the entropy with this chip's own copy of the word list (same table as the
 * ESP32's), then PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048).
 * The passphrase is opaque bytes: no character check, no trimming — the
 * ESP32 enforces printable ASCII at entry; here only the length is bounded,
 * by construction of PASS_IN. Returns 0 ok, -1 bad container. */
static int derive_from_container(const uint8_t cont[64], const uint8_t *pass, uint8_t plen, uint8_t seed[64]) {
    if (cont[0] != ENT_MAGIC0 || cont[1] != ENT_MAGIC1 || cont[2] != ENT_MAGIC2 || cont[3] != ENT_MAGIC3) return -1;
    int wc = cont[4];
    if (wc != 12 && wc != 24) return -1;
    char mn[224]; uint8_t salt[8 + PASS_MAX];
    int ml = bip39_mnemonic_from_entropy(cont + 5, wc, mn, sizeof(mn));
    if (ml < 0) { secure_wipe(mn, sizeof(mn)); return -1; }
    memcpy(salt, "mnemonic", 8); if (plen) memcpy(salt + 8, pass, plen);
    pbkdf2_hmac_sha512_64((const uint8_t *)mn, (size_t)ml, salt, 8 + (size_t)plen, 2048, seed);
    secure_wipe(mn, sizeof(mn)); secure_wipe(salt, sizeof(salt));
    return 0;
}

/* Which passphrase applies to this life. A fresh PASS_IN (staging) replaces the
 * cached one and costs one unit of the per-life budget; with the budget spent
 * the staging buffer is refused and the cached passphrase (if any) stays. The
 * budget is what turns "DOORKEYS with any passphrase" from an unlimited
 * guessing oracle for an in-life RCE into five tries per battery pull.
 * Returns 0 ok, 0xE3 no passphrase at all, 0xE4 budget spent. */
static uint8_t resolve_pass(void) {
    if (g_pass_in_valid) {
        uint8_t l = g_pass_in[0];
        if (l > PASS_MAX) { secure_wipe(g_pass_in, sizeof(g_pass_in)); g_pass_in_valid = 0; return 0xE3; }
        if (g_pass_budget == 0) { secure_wipe(g_pass_in, sizeof(g_pass_in)); g_pass_in_valid = 0; return 0xE4; }
        g_pass_budget--; life_save();
        secure_wipe(g_pass, sizeof(g_pass));
        memcpy(g_pass, g_pass_in + 1, l); g_pass_len = l; g_pass_valid = 1;
        secure_wipe(g_pass_in, sizeof(g_pass_in)); g_pass_in_valid = 0;
    }
    return g_pass_valid ? 0 : 0xE3;
}

/* The seed for a DOORKEYS/BTCSIGN, whichever kind of wallet this is:
 *   ENT_IN present  -> entropy wallet: resolve passphrase, fetch + burn, derive.
 *   SEED_IN present -> seed wallet (v3): fetch + burn, done.
 * Both fetches walk the same gate (v5: the SE layer already stripped by the
 * spend PIN; here MODE_PCR == BTC is checked over this chip's session and
 * burned before anything leaves), so a per-session wallet costs one PBKDF2 per
 * signature and nothing else. rc as DOORKEYS byte 5. */
static uint8_t get_seed(uint8_t seed[64], int *step, uint8_t d[8]) {
    if (g_ent_in_valid) {
        uint8_t pr = resolve_pass();
        if (pr) return pr;
        uint8_t cont[64];
        if (fetch_blob_se(g_ent_in, 1, cont, step, d) != 0) { secure_wipe(cont, 64); return (uint8_t)*step; }
        int rc = derive_from_container(cont, g_pass, g_pass_len, seed);
        secure_wipe(cont, 64);
        if (rc) { secure_wipe(seed, 64); return 0xE5; }     /* not an entropy container (wrong blob for this key, or a wrong spend PIN) */
        (void)pl_ok(2);                                      /* PIN mods: the magic is this door's check */
        em_glue_tier1(0);                                    /* Emberwill tier-1 life: spend PIN */
        return 0;
    }
    if (g_seed_in_valid) {
        if (fetch_blob_se(g_seed_in, 0, seed, step, d) != 0) return (uint8_t)*step;
        em_glue_tier1(0);
        return 0;
    }
    return 0xE1;
}
