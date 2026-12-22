/* ===========================================================================
 * Vault backup publishing key (v14, 2 Nov 2026, Favilla Vault spec phase 3).
 * Included from main.c after vault_glue.inc.
 *
 * KEY. k_pub = the first HMAC(K_vault, "PUB" || ctr) (ctr = 0, 1, ...) that is
 * a valid secp256k1 secret key. K_vault comes from S_pk (words only, D6), so a
 * restore from the words finds the backup by the x-only public key P.
 *
 * NO COPY (19 Dec 2026, issue #131, the owner: backup in VAULT mode only).
 * Until v30 backups were signed in the NOSTR life, which never reads S_pk, so
 * k_pub had a second copy under the daily PIN (SE_OBJ_VPUB, PUBSEAL's sealed
 * bytes). VAULT mode has Bluetooth to the paired app now, so the backup is
 * signed where the master already is:
 *   VAULT op 14 VSIGN (PASSKEY life, in a passkey window): data = event id 32
 *           || h 32. k_pub is worked out from K_vault and an anti-exfil Schnorr
 *           signature is started exactly as SIGN_INIT does; out = R0 (33).
 *           AE_FINISH releases it after verifying against P.
 *   VAULT op 4 PUBSEAL: out = 32 zero bytes || P || check8 (the first 32 were
 *           the sealed key; nothing is sealed any more).
 *   G0_CMD_VSIGN_INIT 0x29 is retired: no handler, refused at the CMD write.
 *   SE_OBJ_VPUB is never read. WIPEALL still deletes an old one.
 * k_pub signs ONLY backup events: it opens no record and signs no passkey.
 * ========================================================================= */

/* k_pub from K_vault. 0 or -1. */
static int vlt_kpub(const uint8_t kv[32], uint8_t k[32]) {
    for (unsigned c = 0; c < 256; c++) {
        uint8_t ctr = (uint8_t)c;
        vlt_sub(kv, "PUB", &ctr, 1, k);
        if (secp256k1_ec_seckey_verify(g_ctx, k)) return 0;
    }
    secure_wipe(k, 32);
    return -1;
}

/* VAULT op 4. out72 = 32 zero bytes || xonly32 || check8. 0 or -1. */
static int vlt_pubseal(const uint8_t kv[32], uint8_t out72[72]) {
    uint8_t k[32], h[32]; secp256k1_keypair kp; secp256k1_xonly_pubkey xp; int rc = -1;
    if (vlt_kpub(kv, k) != 0) goto out;
    if (!secp256k1_keypair_create(g_ctx, &kp, k) || !secp256k1_keypair_xonly_pub(g_ctx, &xp, NULL, &kp)) goto out;
    memset(out72, 0, 32);
    secp256k1_xonly_pubkey_serialize(g_ctx, out72 + 32, &xp);
    vlt_sub(kv, "CHK", NULL, 0, h); memcpy(out72 + 64, h, 8);
    rc = 0;
out:
    secure_wipe(k, 32); secure_wipe(h, 32); secure_wipe(&kp, sizeof(kp));
    return rc;
}

/* VAULT op 14 VSIGN. in64 = event id || h. As SIGN_INIT, with k_pub from
 * K_vault. The x-only public key is kept with the pending operation
 * (g_ae.pub33[0..31]) so AE_FINISH verifies against it. r0 = R0 (33). 0 or -1. */
static int vlt_vsign(const uint8_t kv[32], const uint8_t in64[64], uint8_t r0[33]) {
    uint8_t k[32], aux[32]; secp256k1_keypair kp; secp256k1_xonly_pubkey xp; int rc = -1;
    if (g_ae.kind != AE_KIND_NONE) return -1;        /* one at a time; the pending one is NOT cleared */
    if (vlt_kpub(kv, k) != 0) return -1;
    if (!secp256k1_keypair_create(g_ctx, &kp, k) || !secp256k1_keypair_xonly_pub(g_ctx, &xp, NULL, &kp)) goto out;
    {
        static const uint8_t label[] = "favilla-g0-vault-aux";
        uint8_t fresh[32]; sha256_ctx c;
        entropy_mix(label, sizeof(label) - 1); sha256(g_pool, 32, fresh);
        sha256_init(&c); sha256_update(&c, g_kg0, KG0_LEN); sha256_update(&c, in64, 32); sha256_update(&c, fresh, 32); sha256_final(&c, aux);
        secure_wipe(fresh, 32);
    }
    if (ae_schnorr_init(g_ctx, k, in64, aux, in64 + 32, g_ae.k0, g_ae.r0) == 0) {
        memcpy(g_ae.key, k, 32);
        memcpy(g_ae.h, in64 + 32, 32);
        memcpy(g_ae.msg, in64, 32);
        secp256k1_xonly_pubkey_serialize(g_ctx, g_ae.pub33, &xp);
        g_ae.vault = 1;
        g_ae.t0 = HAL_GetTick();
        g_ae.kind = AE_KIND_SCHNORR;
        memcpy(r0, g_ae.r0, 33);
        rc = 0;
    } else ae_wipe();
out:
    secure_wipe(k, 32); secure_wipe(aux, 32); secure_wipe(&kp, sizeof(kp));
    return rc;
}
