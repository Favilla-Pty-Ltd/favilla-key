/* signer/selftest.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The test vectors that must pass at every start before any command runs. */

/* ---------------------------------------------------------------------------
 * Boot self-test (step 1), unchanged in substance
 * ------------------------------------------------------------------------- */
static int run_selftest(void) {
    uint8_t npass = 0, ntotal = 0, flags = 0; uint32_t t_sign = 0, t_verify = 0, t_ecdh = 0;
    for (size_t i = 0; i < BIP340_NVECS; i++) {
        const bip340_vec_t *v = &BIP340_VECS[i];
        if (v->has_sk) { ntotal++; secp256k1_keypair kp; uint8_t sig[64]; uint32_t t0 = HAL_GetTick();
            int ok = secp256k1_keypair_create(g_ctx, &kp, v->sk) && secp256k1_schnorrsig_sign32(g_ctx, sig, v->msg, &kp, v->aux);
            t_sign += HAL_GetTick() - t0; if (ok && !memcmp(sig, v->sig, 64)) npass++; else flags |= 0x01; secure_wipe(&kp, sizeof(kp)); }
        ntotal++; { secp256k1_xonly_pubkey pk; int parsed = secp256k1_xonly_pubkey_parse(g_ctx, &pk, v->pk); uint32_t t0 = HAL_GetTick();
            int ok = parsed && secp256k1_schnorrsig_verify(g_ctx, v->sig, v->msg, 32, &pk);
            t_verify += HAL_GetTick() - t0; if ((ok ? 1 : 0) == v->expect_ok) npass++; else flags |= 0x02; }
    }
    { ntotal++; static const uint8_t a[32] = { [31] = 0x03 };
      static const uint8_t b[32] = { 0xB7,0xE1,0x51,0x62,0x8A,0xED,0x2A,0x6A,0xBF,0x71,0x58,0x80,0x9C,0xF4,0xF3,0xC7,0x62,0xE7,0x16,0x0F,0x38,0xB4,0xDA,0x56,0xA7,0x84,0xD9,0x04,0x51,0x90,0xCF,0xEF };
      secp256k1_pubkey A, B; uint8_t s1[32], s2[32]; uint32_t t0 = HAL_GetTick();
      int ok = secp256k1_ec_pubkey_create(g_ctx, &A, a) && secp256k1_ec_pubkey_create(g_ctx, &B, b) &&
               secp256k1_ecdh(g_ctx, s1, &B, a, ecdh_x_only, NULL) && secp256k1_ecdh(g_ctx, s2, &A, b, ecdh_x_only, NULL);
      t_ecdh += HAL_GetTick() - t0; if (ok && !memcmp(s1, s2, 32)) npass++; else flags |= 0x04; }
    /* v8 (27 Oct 2026): anti-exfil KATs through the real INIT / FINISH cores
     * with a fixed t. Same inputs must give the same R0 and the same final
     * signature as the host run that generated include/antiexfil_vectors.h,
     * which pins the tweak derivation (the one place a bug would live). Two
     * BIP-340 and two ECDSA vectors: ~0.4 s each on the M0+, so the boot
     * self-test grows from ~4.8 s to ~6.4 s; the ESP32's boot wait is 12 s. */
#ifdef BENCH_LEAKY_NONCE
    /* BENCH ONLY: the leaky nonce fails these four vectors by construction,
     * and a failed self-test makes this chip refuse every command (seen on
     * silicon 27 Oct 2026: 20/24, flags 0x18, boot status ERROR). Skip them
     * here so the dishonest signatures reach the ESP32 and ITS check is what
     * is being tested. A ship build never has this flag. */
    if (0)
#endif
    for (size_t i = 0; i < AE_SCHNORR_NVECS; i++) {
        const ae_schnorr_vec_t *v = &AE_SCHNORR_VECS[i]; uint8_t k0[32], r0[33], sig[64]; ntotal++;
        int ok = ae_schnorr_init(g_ctx, v->sk, v->msg, v->aux, v->h, k0, r0) == 0 && !memcmp(r0, v->r0, 33) &&
                 ae_schnorr_finish(g_ctx, v->sk, v->msg, k0, r0, v->t, sig) == 0 && !memcmp(sig, v->sig, 64);
        if (ok) npass++; else flags |= 0x08;
        secure_wipe(k0, 32); secure_wipe(sig, 64);
    }
#ifdef BENCH_LEAKY_NONCE
    if (0)
#endif
    for (size_t i = 0; i < AE_ECDSA_NVECS; i++) {
        const ae_ecdsa_vec_t *v = &AE_ECDSA_VECS[i]; uint8_t k0[32], r0[33], c64[64]; secp256k1_ecdsa_signature sg; ntotal++;
        int ok = ae_ecdsa_init(g_ctx, v->key, v->msg, v->h, k0, r0) == 0 && !memcmp(r0, v->r0, 33) &&
                 ae_ecdsa_finish(g_ctx, AE_KIND_ECDSA, v->key, v->msg, k0, r0, v->t, &sg, NULL) == 0 &&
                 secp256k1_ecdsa_signature_serialize_compact(g_ctx, c64, &sg) && !memcmp(c64, v->sig, 64);
        if (ok) npass++; else flags |= 0x10;
        secure_wipe(k0, 32); secure_wipe(&sg, sizeof(sg));
    }
    memset(g_selftest, 0, sizeof(g_selftest));
    g_selftest[0]='G'; g_selftest[1]='0'; g_selftest[2]='S'; g_selftest[3]='T'; g_selftest[4]=SELFTEST_VER;
    g_selftest[5]=npass; g_selftest[6]=ntotal; g_selftest[7]=flags;
    put16(g_selftest+8, t_sign); put16(g_selftest+10, t_verify); put16(g_selftest+12, t_ecdh);
    return (npass == ntotal && flags == 0) ? 0 : -1;
}
