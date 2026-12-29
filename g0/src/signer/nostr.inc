/* signer/nostr.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The Nostr door: public key, ECDH, signing, and the release step every signature goes through. */

static int do_sessiontest(void) {
    uint8_t scalar[32];
    (void)fetch_scalar_se(scalar, SE_OBJ_NOSTR_SCALAR, g_sesdiag);
    secure_wipe(scalar, 32);
    memcpy(g_sig_out, g_sesdiag, 64);
    return 0;                                /* the diagnostic IS the result; always readable */
}

/* Nostr ECDH wants the raw X coordinate, not SHA256(compressed point). */
static int ecdh_x_only(unsigned char *out, const unsigned char *x32, const unsigned char *y32, void *data) {
    (void)y32; (void)data; memcpy(out, x32, 32); return 1;
}

/* 19 Oct 2026: the identity's x-only pubkey, cached once per power-on life
 * and used to verify every signature before release. Filled by PUBKEY (the
 * ESP32 asks for the pubkey at every unlock, before any signing): computed
 * twice from that one scalar with a re-blind in between and compared, so one
 * glitch cannot plant a wrong value (at worst it makes every later check fail
 * = no signatures, never a bad one). One SE session per command, always: a
 * second fetch would exceed the ESP32's relay step guard. Reset whenever the
 * keys change. */
static secp256k1_xonly_pubkey g_true_pk;
static uint8_t g_true_pk_ok = 0;   /* tentatively declared above fetch_scalar */
static int true_pubkey_fill(const uint8_t scalar[32]) {
    secp256k1_keypair k1, k2; secp256k1_xonly_pubkey a, b; uint8_t sa[32], sb[32]; int ok;
    ok = secp256k1_keypair_create(g_ctx, &k1, scalar) && secp256k1_keypair_xonly_pub(g_ctx, &a, NULL, &k1);
    ctx_reblind();
    ok = ok && secp256k1_keypair_create(g_ctx, &k2, scalar) && secp256k1_keypair_xonly_pub(g_ctx, &b, NULL, &k2);
    secure_wipe(&k1, sizeof(k1)); secure_wipe(&k2, sizeof(k2));
    if (!ok) return 0;
    secp256k1_xonly_pubkey_serialize(g_ctx, sa, &a); secp256k1_xonly_pubkey_serialize(g_ctx, sb, &b);
    if (memcmp(sa, sb, 32) != 0) return 0;
    g_true_pk = a; g_true_pk_ok = 1;
    return 1;
}

/* SIGN_INIT (Nostr, anti-exfil 27 Oct 2026). AE_IN = event id (32) || h (32).
 * SIG_OUT = R0 (33 bytes, compressed) followed by zeros. The scalar is fetched
 * over the SE session here and kept in g_ae (with k0) until AE_FINISH. */
static int do_sign_init(void) {
    uint8_t scalar[32], aux[32]; int rc = -1;
    if (!g_ae_in_valid) return -1;
    if (g_ae.kind != AE_KIND_NONE) return -1;        /* one at a time; the pending one is NOT cleared */
    if (!press_ok(PR_NOSTR, g_ae_in)) return -1;     /* v34: no touch, no signature */
    if (fetch_scalar(scalar) != 0) return -1;
    /* Invariant 2: the nonce comes from BIP-340's own derivation.
     * 19 Oct 2026 (fault hardening): aux_rand = SHA256(K_G0 || msg || fresh
     * pool bytes), so the same message never gives the same nonce twice (one
     * glitched signature next to a good one over the same message is the
     * classic fault attack on deterministic signing). The pool (SE TRNG card
     * challenges, K_SE, clocks) is unpredictable to the ESP32. 27 Oct 2026:
     * ae_schnorr_init appends the host commitment h to this aux, so k0 is also
     * bound to the host's (still hidden) t. */
    {
        static const uint8_t label[] = "favilla-g0-bip340-aux";
        uint8_t fresh[32];
        entropy_mix(label, sizeof(label) - 1); sha256(g_pool, 32, fresh);
        sha256_ctx c; sha256_init(&c);
        sha256_update(&c, g_kg0, KG0_LEN); sha256_update(&c, g_ae_in, 32); sha256_update(&c, fresh, 32); sha256_final(&c, aux);
        secure_wipe(fresh, 32);
    }
    if (!g_true_pk_ok) {
        /* No PUBKEY yet this life (the ESP32 always sends one at unlock).
         * Cache from this fetch but refuse THIS signature: a key glitched
         * on this very load must not both set the reference and sign. */
        (void)true_pubkey_fill(scalar);
    } else if (ae_schnorr_init(g_ctx, scalar, g_ae_in, aux, g_ae_in + 32, g_ae.k0, g_ae.r0) == 0) {
        memcpy(g_ae.key, scalar, 32);
        memcpy(g_ae.h, g_ae_in + 32, 32);
        memcpy(g_ae.msg, g_ae_in, 32);
        g_ae.t0 = HAL_GetTick();
        g_ae.kind = AE_KIND_SCHNORR;
        memcpy(g_sig_out, g_ae.r0, 33);
        rc = 0;
    } else ae_wipe();
    secure_wipe(scalar, 32); secure_wipe(aux, 32);
    return rc;
}

/* v14: AE_FINISH's release check for a vault signature (VAULT op VSIGN,
 * vpub_glue.inc): it verifies against the key that made it, kept with the
 * pending operation in g_ae.pub33[0..31]. 1 = release. */
static int ae_vault_verify(const uint8_t sig[64]) {
    secp256k1_xonly_pubkey vp;
    return secp256k1_xonly_pubkey_parse(g_ctx, &vp, g_ae.pub33) &&
           secp256k1_schnorrsig_verify(g_ctx, sig, g_ae.msg, 32, &vp);
}

/* AE_FINISH: AE_T = t. Ends the pending operation whatever happens (success,
 * wrong t, no t, expired). Refused with no INIT pending.
 *   Nostr:   SIG_OUT = sig64, verified against the TRUE x-only pubkey cached
 *            once per life (19 Oct 2026 fault check) before release.
 *   Bitcoin: BTC_OUT "BSIG" v3: 5 rc (0 | 0xD3 sign/verify | 0xD4 DER | 0xD7
 *            nothing pending / expired | 0xD8 t does not open h | 0xDA no press | 0xE2 no t)
 *            6 kind  7 der_len  8..40 pub33  41..112 DER  113..144 sighash
 *            152..184 R0 echo  150..151 ms
 *   Message: BTC_OUT "MSIG" v2: 5 rc (as above)  8..40 pub33  41..105 sig65
 *            106..137 digest  152..184 R0 echo  150..151 ms
 * The Bitcoin kinds always return 0 (the diagnostic IS the result, as every
 * BTC_OUT command does); the Nostr kind fails closed as plain ERROR. */
static int do_ae_finish(void) {
    uint8_t kind = g_ae.kind, h2[32]; int rc = -1, code = 0; uint32_t t0 = HAL_GetTick();
    if (kind == AE_KIND_ECDSA || kind == AE_KIND_ECDSA_RC) {
        memset(g_btc_out, 0, BTC_OUT_LEN);
        if (kind == AE_KIND_ECDSA) { g_btc_out[0]='B'; g_btc_out[1]='S'; g_btc_out[2]='I'; g_btc_out[3]='G'; g_btc_out[4]=BTCSIGN_VER; g_btc_out[6] = g_ae.btc_kind; }
        else                       { g_btc_out[0]='M'; g_btc_out[1]='S'; g_btc_out[2]='I'; g_btc_out[3]='G'; g_btc_out[4]=MSGSIGN_VER_AE; }
    }
    if (kind == AE_KIND_NONE || ae_expired()) { code = 0xD7; goto out; }
    if (!g_ae_t_valid) { code = 0xE2; goto out; }
    ae_host_commit(kind, g_ae_t, h2);
    if (memcmp(h2, g_ae.h, 32) != 0) { code = 0xD8; goto out; }   /* t does not open the commitment the nonce was bound to */
    switch (kind) {
    case AE_KIND_SCHNORR: {
        uint8_t sig[64];
        if (ae_schnorr_finish(g_ctx, g_ae.key, g_ae.msg, g_ae.k0, g_ae.r0, g_ae_t, sig) == 0 &&
            (g_ae.vault ? ae_vault_verify(sig)      /* v14: a vault signature verifies against k_pub */
                        : (g_true_pk_ok && secp256k1_schnorrsig_verify(g_ctx, sig, g_ae.msg, 32, &g_true_pk))) &&
            (g_ae.vault || press_use(PR_NOSTR, g_ae.msg))) {      /* v34: checked again at the release, and spent */
            memcpy(g_sig_out, sig, 64); rc = 0;
        }
        secure_wipe(sig, 64);
        break; }
    case AE_KIND_ECDSA: {
        secp256k1_ecdsa_signature sig; uint8_t dl = 0;
        if (!press_use(PR_BTC, g_ae.msg)) { code = 0xDA; break; }   /* v34 */
        if (ae_ecdsa_finish(g_ctx, kind, g_ae.key, g_ae.msg, g_ae.k0, g_ae.r0, g_ae_t, &sig, NULL) != 0) { code = 0xD3; break; }
        int r = btc_sign_release(g_ctx, g_ae.key, g_ae.msg, g_ae.pub33, &sig, g_btc_out + 41, &dl);
        secure_wipe(&sig, sizeof(sig));
        if (r != 0) { memset(g_btc_out + 41, 0, 72); code = (uint8_t)(0xD0 + (uint8_t)(-r)); break; }
        g_btc_out[7] = dl;
        memcpy(g_btc_out + 8, g_ae.pub33, 33); memcpy(g_btc_out + 113, g_ae.msg, 32); memcpy(g_btc_out + 152, g_ae.r0, 33);
        break; }
    case AE_KIND_ECDSA_RC: {
        secp256k1_ecdsa_recoverable_signature rs;
        if (!press_use(PR_MSG, g_ae.msg)) { code = 0xDA; break; }   /* v34 */
        if (ae_ecdsa_finish(g_ctx, kind, g_ae.key, g_ae.msg, g_ae.k0, g_ae.r0, g_ae_t, NULL, &rs) != 0) { code = 0xD3; break; }
        int r = btc_msg_release(g_ctx, g_ae.msg, g_ae.pub33, &rs, g_btc_out + 41);
        secure_wipe(&rs, sizeof(rs));
        if (r != 0) { memset(g_btc_out + 41, 0, 65); code = (uint8_t)(0xD0 + (uint8_t)(-r)); break; }
        memcpy(g_btc_out + 8, g_ae.pub33, 33); memcpy(g_btc_out + 106, g_ae.msg, 32); memcpy(g_btc_out + 152, g_ae.r0, 33);
        break; }
    default: code = 0xD7; break;
    }
out:
    ae_wipe();                                   /* FINISH always ends the pending operation */
    if (kind == AE_KIND_ECDSA || kind == AE_KIND_ECDSA_RC) {
        g_btc_out[5] = code;
        put16(g_btc_out + 150, HAL_GetTick() - t0);
        return 0;                                /* diag is the result */
    }
    (void)code;
    return rc;
}

static int do_pubkey(void) {
    uint8_t scalar[32]; int rc = -1;
    if (fetch_scalar(scalar) != 0) return -1;
    secp256k1_keypair kp; secp256k1_xonly_pubkey pk;
    if (secp256k1_keypair_create(g_ctx, &kp, scalar) &&
        secp256k1_keypair_xonly_pub(g_ctx, &pk, NULL, &kp) &&
        secp256k1_xonly_pubkey_serialize(g_ctx, g_sig_out, &pk)) rc = 0;
    if (rc == 0 && !g_true_pk_ok) (void)true_pubkey_fill(scalar);   /* 19 Oct 2026: reference for sign checks */
    secure_wipe(&kp, sizeof(kp)); secure_wipe(scalar, 32);
    return rc;
}

static int do_ecdh(void) {
    uint8_t scalar[32], comp[33]; int rc = -1;
    if (!g_hash_in_valid) return -1;                 /* HASH_IN carries the peer x */
    if (fetch_scalar(scalar) != 0) return -1;
    comp[0] = 0x02; memcpy(comp + 1, g_hash_in, 32); /* lift as even-y, per NIP-04/44 */
    secp256k1_pubkey peer;
    if (secp256k1_ec_pubkey_parse(g_ctx, &peer, comp, 33) &&     /* rejects off-curve x */
        secp256k1_ecdh(g_ctx, g_sig_out, &peer, scalar, ecdh_x_only, NULL)) rc = 0;
    secure_wipe(scalar, 32);
    return rc;
}
