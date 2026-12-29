/* signer/keys.inc: part of src/main.c (included there, in order; not compiled on its own).
 * Setup and forgetting: sealing the Nostr key, storing the device keys, wiping RAM. */

static int do_provision(void) {
    if (!g_hash_in_valid || !g_keys_valid) return -1;
    /* PIN mods: needs the daily PIN's P_1 (PINKEY door 1) and writes the door 1
     * reference; a second, different scalar for this wallet is refused. */
    memcpy(g_sig_out, g_hash_in, 32);
    if (inner1_crypt(g_sig_out, 1) || !door_ref_set(1, g_hash_in, 32)) { secure_wipe(g_sig_out, 64); return -1; }
    /* No RAM copy kept (step 4): the sealed blob goes to the SE and every later
     * read comes back through the session. The plaintext scalar dies with
     * g_hash_in in finish(). */
    return 0;
}

static int do_setkeys(void) {
    if (!g_keys_in_valid) return -1;
    /* 14 Oct 2026 (pentest prep, finding N4): SETKEYS is refused while a key
     * record is live. Otherwise any code on the ESP32 could overwrite K_SE /
     * K_G0 / S with bytes of its choosing - the same orphaned-recovery-object
     * brick the WIPEKEYS gate exists to prevent, plus a scalar and seed whose
     * inner layer is now under a K_G0 nobody holds. Keys change only through
     * WIPEKEYS (which runs the gate) followed by a fresh SETKEYS. */
    if (g_keys_valid) return -1;
    /* v21 (22 Nov 2026, audit #53): SETKEYS only before any door is committed.
     * Onboarding always runs in a door-UNSET life (a KEY with no wallet boots
     * offline and commits no door). In a committed life (a NOSTR life with its
     * radios up) WIPEALL + WIPEKEYS + SETKEYS used to reopen the seal window,
     * so SEEDSEAL + SEEDSTORE (and PKMASTER) could take a seed of the caller's
     * choosing. Refusing here keeps the window closed for the whole life. */
    if (g_door != DOOR_UNSET) return -1;
    /* v22 (23 Nov 2026, audit #60): and never in the life that wiped the keys.
     * With the door UNSET (a boot whose door commit failed) the swap chain was
     * WIPEALL + WIPEKEYS + SETKEYS + onboard; it now needs a power cycle in the
     * middle, which only the owner can do. A first-ever onboarding has no wipe. */
    if (g_wiped_life) return -1;
    /* v5.1: no keys = no wallet. A seed page left behind (an upgrade from a
     * pre-v5.1 key page, or a torn wipe) belongs to no one; clear it so this
     * onboarding's SEEDSEAL is not refused. */
    if (ss_present() && !ss_erase()) return -1;
    /* STEP 5: persist BEFORE acking. ks_store erases, writes, reads back and
     * verifies the digest + the exact key bytes; it returns 1 only if the page
     * is durably correct. If it fails we do NOT set the RAM copy and do NOT
     * ack — the ESP32 then refuses to rely on the SE auth object, so a G0 that
     * could not store the keys never leaves the SE holding an unusable auth key. */
    {   uint8_t g = g_keys_in[KSE_LEN + KG0_LEN + KMODE_LEN];   /* v5.1 generation */
        if (g < 1 || g > SE_GEN_MAX) return -1;
        if (!ks_store(g_keys_in, g_keys_in + KSE_LEN, g_keys_in + KSE_LEN + KG0_LEN, g)) return -1;
        gen_set(g); }
    memcpy(g_kse, g_keys_in, KSE_LEN);
    memcpy(g_kg0, g_keys_in + KSE_LEN, KG0_LEN);
    memcpy(g_kmode, g_keys_in + KSE_LEN + KG0_LEN, KMODE_LEN);
    g_keys_valid = 1; g_recover_gone = 0;   /* a new identity has its own recovery object */
    psec_forget(); (void)pl_erase();       /* PIN mods: a new identity starts with no door secrets and no tries */
    g_pk_scratch_own = 0; g_pk_dirty = 0; g_pk_master_done = 0;   /* restorable passkeys: new generation, new window */
    uv_clear();                                                   /* user verification: new keys, new PIN */
    g_true_pk_ok = 0;                        /* 19 Oct 2026: new identity, new cached pubkey */
    /* v5.1: the ESP32 deleted and recreated SE_OBJ_PCR_UNLOCK (locked, with
     * this chip's extend right) inside the user's daily PIN session just
     * before sending these keys (se_provision_g0_identity), so whatever state
     * Door 1 is in now was set under that PIN in this life. */
    g_door1_locked = 1;
    g_seal_window = 1;   /* v5.1: this onboarding may seal + store one seed */
    entropy_mix(NULL, 0);
    /* Ack = SHA256(K_SE || K_G0 || S || gen) over all KEYS_LEN (81) bytes. We reach
     * here only if flash verified, so the ack certifies durable storage. */
    sha256(g_keys_in, KEYS_LEN, g_sig_out);
    return 0;
}

static void wipe_transient(void) {
    secure_wipe(g_relay_out, sizeof(g_relay_out)); g_relay_out_len = 0;
    secure_wipe(g_relay_in, sizeof(g_relay_in)); g_relay_in_len = 0; g_relay_in_ready = 0;
    secure_wipe(g_hash_in, sizeof(g_hash_in)); g_hash_in_valid = 0;
    secure_wipe(g_keys_in, sizeof(g_keys_in)); g_keys_in_valid = 0;
    secure_wipe(g_seed_in, sizeof(g_seed_in)); g_seed_in_valid = 0;   /* v3 */
    secure_wipe(g_btc_in, sizeof(g_btc_in));   g_btc_in_valid = 0;    /* v3 */
    secure_wipe(g_ent_in, sizeof(g_ent_in));   g_ent_in_valid = 0;    /* v4 */
    secure_wipe(g_pass_in, sizeof(g_pass_in)); g_pass_in_valid = 0;   /* v4: staging only; g_pass lives for the power-on life */
    secure_wipe(g_store_in, sizeof(g_store_in)); g_store_in_valid = 0; /* v5.1 */
    secure_wipe(g_ae_in, sizeof(g_ae_in)); g_ae_in_valid = 0;         /* anti-exfil */
    secure_wipe(g_ae_t, sizeof(g_ae_t));   g_ae_t_valid = 0;
    secure_wipe(g_pk_in, sizeof(g_pk_in)); g_pk_in_valid = 0;         /* restorable passkeys: single-use */
    secure_wipe(g_pkm_in, sizeof(g_pkm_in)); g_pkm_valid = 0;          /* v19: the ESP32 writes the master's inner layer before every op */
    secure_wipe(g_vlt_in, sizeof(g_vlt_in)); g_vlt_in_valid = 0;      /* vault records */
    secure_wipe(g_vlt_out, sizeof(g_vlt_out));                        /* an opened record never outlives a RESET */
    ae_wipe();                                                        /* CMD_RESET forgets a pending INIT (k0 and the key go with it) */
    secure_wipe(g_sig_out, sizeof(g_sig_out));
    secure_wipe(g_btc_out, sizeof(g_btc_out));
    em_glue_wipe_transient();                                         /* Emberwill: stage, inputs, ceremony */
#ifdef FAV_PQV
    pqv_glue_wipe();                                                  /* vault TEST image: input, output, lock */
#endif
}
static void wipe_keys(void) {
    secure_wipe(g_kse, sizeof(g_kse)); secure_wipe(g_kg0, sizeof(g_kg0));
    secure_wipe(g_kmode, sizeof(g_kmode)); g_keys_valid = 0; g_recover_gone = 0;
    secure_wipe(g_pass, sizeof(g_pass)); g_pass_len = 0; g_pass_valid = 0;   /* v4: a wipe forgets the passphrase too */
    uv_clear();   /* user verification ref (31 Oct 2026) */
    ks_erase();   /* STEP 5: a wallet wipe must not leave keys in flash */
    psec_forget(); (void)pl_erase();   /* PIN mods */
    press_drop();                      /* v34 */
#ifdef FAV_PRESS
    g_pr_free = 0;                     /* its log went with the key page */
#endif
    gen_set(0xFF);
    ss_erase();   /* v5.1: nor the seed blob (useless without the SE objects, but a wipe is a wipe) */
    secure_wipe(g_pend_ihash, 32); g_pend_valid = 0;
    g_door1_locked = 0; g_seal_window = 0;
    secure_wipe(&g_true_pk, sizeof(g_true_pk)); g_true_pk_ok = 0;   /* 19 Oct 2026 */
    secure_wipe(g_pkm_in, sizeof(g_pkm_in)); g_pkm_valid = 0;          /* v19 */
    ae_wipe();                                                        /* anti-exfil: no pending signature outlives the keys */
}
