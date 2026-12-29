/* signer/bitcoin.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The Bitcoin door: account keys, transaction and message signing (first half). */

/* DOORKEYS, BTC_OUT (192):
 *   0..3 "DKEY"  4 ver (2 = v5 inner packet)  5 rc (0 ok | 0xE0 no keys | 0xE1 no
 *   SEED_IN/ENT_IN | 0xE6 not a v5 inner packet | 0xEF no S | 1..9 fetch step | 0xD2 derivation failed | v4: 0xE3 no passphrase for an entropy wallet |
 *   0xE4 passphrase budget spent this power-on life | 0xE5 blob is not an
 *   entropy container)   6..9 master fp
 *   10..42 xpub84 pub33   43..74 cc   75..78 parent fp
 *   79..111 xpub48 pub33  112..143 cc 144..147 parent fp
 *   148..179 sealed-state key
 *   180 stage  181 rc(int8)  182..183 SW  184 relay steps  185..186 ms
 * Always returns 0 (the diagnostic IS the result); key bytes are present only
 * when rc == 0. */
static int do_doorkeys(void) {
    uint8_t seed[64]; int step = 0; uint8_t d[8] = {0}; uint32_t t0 = HAL_GetTick();
    memset(g_btc_out, 0, BTC_OUT_LEN);
    g_btc_out[0]='D'; g_btc_out[1]='K'; g_btc_out[2]='E'; g_btc_out[3]='Y'; g_btc_out[4]=DOORKEYS_VER;
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { g_btc_out[5] = gr; goto out; } }
    {
        btc_xprv a; btc_xpub_t x; uint8_t mfp[4], pfp[4]; int ok = 1;
        if (btc_account(g_ctx, seed, 84, &a, mfp, pfp) || btc_xpub_of(g_ctx, &a, pfp, &x)) ok = 0;
        else { memcpy(g_btc_out + 6, mfp, 4); memcpy(g_btc_out + 10, x.pub, 33); memcpy(g_btc_out + 43, x.cc, 32); memcpy(g_btc_out + 75, x.parent_fp, 4); }
        if (ok && (btc_account(g_ctx, seed, 48, &a, NULL, pfp) || btc_xpub_of(g_ctx, &a, pfp, &x))) ok = 0;
        else if (ok) { memcpy(g_btc_out + 79, x.pub, 33); memcpy(g_btc_out + 112, x.cc, 32); memcpy(g_btc_out + 144, x.parent_fp, 4); }
        if (ok) btc_state_key(seed, g_btc_out + 148);
        secure_wipe(&a, sizeof(a)); secure_wipe(&x, sizeof(x));
        if (!ok) { memset(g_btc_out + 6, 0, 174); g_btc_out[5] = 0xD2; }
        else g_btc_out[5] = 0;
    }
out:
    secure_wipe(seed, 64);
    g_btc_out[180] = d[0]; g_btc_out[181] = d[1]; g_btc_out[182] = d[2]; g_btc_out[183] = d[3]; g_btc_out[184] = d[4];
    put16(g_btc_out + 185, HAL_GetTick() - t0);
    return 0;
}

/* BTCSIGN_INIT (anti-exfil, 27 Oct 2026), BTC_OUT (192), "BSIG" v3:
 *   0..3 "BSIG"  4 ver=3  5 rc (0 ok | 0xE0/0xE1/0xE6/0xE8..0xEA/0xEF/1..9 as
 *   DOORKEYS | 0xE2 no BTC_IN or no AE_IN | 0xD1 bad request | 0xD2 derivation |
 *   0xD5 nonce commitment failed | 0xD6 another signature is pending | 0xDA no press for it (v34))
 *   6 kind  7 0  8..40 pub33  41..73 R0 (compressed)  113..144 sighash
 *   145 stage  146 rc(int8)  147..148 SW  149 relay steps  150..151 ms
 * The seed is fetched (and the latch burned) HERE, the leaf key derived and
 * the sighash computed, then the seed is wiped: only the 32-byte leaf key,
 * k0, R0, h and the sighash stay in g_ae until AE_FINISH. The sighash is
 * echoed so the ESP32 can compare it with its own bip143.h computation of
 * the same input and refuse on mismatch (a field KAT of both implementations,
 * every signature). AE_IN must be zeros(32) || h: the message half has no
 * meaning for a Bitcoin input (the sighash is computed here) and is required
 * to be zero so the two kinds of INIT cannot be confused on the wire. */
static int ae_in_msg_is_zero(void) { uint8_t acc = 0; for (int i = 0; i < 32; i++) acc |= g_ae_in[i]; return acc == 0; }

static int do_btcsign_init(void) {
    uint8_t seed[64]; int step = 0; uint8_t d[8] = {0}; uint32_t t0 = HAL_GetTick();
    memset(g_btc_out, 0, BTC_OUT_LEN);
    g_btc_out[0]='B'; g_btc_out[1]='S'; g_btc_out[2]='I'; g_btc_out[3]='G'; g_btc_out[4]=BTCSIGN_VER;
    g_btc_out[6] = g_btc_in[0];
    if (!g_btc_in_valid || !g_ae_in_valid) { g_btc_out[5] = 0xE2; goto out; }
    if (!ae_in_msg_is_zero()) { g_btc_out[5] = 0xD1; goto out; }
    if (g_ae.kind != AE_KIND_NONE) { g_btc_out[5] = 0xD6; goto out; }   /* refused; the pending one is kept */
    if (!press_any(PR_BTC)) { g_btc_out[5] = 0xDA; goto out; }          /* v34: nothing approved at all: before the latch is burned */
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { g_btc_out[5] = gr; goto out; } }
    {
        int rc = btc_sign_prepare(g_ctx, seed, g_btc_in, g_ae.key, g_ae.pub33, g_ae.msg);
        if (rc != 0) { ae_wipe(); g_btc_out[5] = (uint8_t)(0xD0 + (uint8_t)(-rc)); goto out; }
        if (!press_ok(PR_BTC, g_ae.msg)) { ae_wipe(); g_btc_out[5] = 0xDA; goto out; }   /* v34: not this input */
        memcpy(g_ae.h, g_ae_in + 32, 32);
        { uint8_t hx[32]; hedge32("favilla-g0-ecdsa-hedge", g_ae.h, hx);   /* v18: RFC 6979 extra data = h hedged with fresh bytes; g_ae.h (the host commitment AE_FINISH checks t against) is unchanged */
          const int ir = ae_ecdsa_init(g_ctx, g_ae.key, g_ae.msg, hx, g_ae.k0, g_ae.r0); secure_wipe(hx, 32);
          if (ir != 0) { ae_wipe(); g_btc_out[5] = 0xD5; goto out; } }
        g_ae.btc_kind = g_btc_in[0];
        g_ae.t0 = HAL_GetTick();
        g_ae.kind = AE_KIND_ECDSA;          /* last: nothing is pending until everything above held */
        g_btc_out[5] = 0;
        memcpy(g_btc_out + 8, g_ae.pub33, 33);
        memcpy(g_btc_out + 41, g_ae.r0, 33);
        memcpy(g_btc_out + 113, g_ae.msg, 32);
    }
out:
    secure_wipe(seed, 64);
    g_btc_out[145] = d[0]; g_btc_out[146] = d[1]; g_btc_out[147] = d[2]; g_btc_out[148] = d[3]; g_btc_out[149] = d[4];
    put16(g_btc_out + 150, HAL_GetTick() - t0);
    return 0;
}

/* MSGSIGN_INIT (BIP-137 + anti-exfil), BTC_OUT (192), "MSIG" v2:
 *   0..3 "MSIG"  4 ver=2  5 rc (as BTCSIGN_INIT; 0xD1 bad request)
 *   8..40 pub33  41..73 R0  106..137 digest
 *   145 stage  146 rc(int8)  147..148 SW  149 relay steps  150..151 ms
 * Every message signature costs one spend-PIN-armed door and burns the latch,
 * exactly like a transaction input. The digest is built here from the message
 * bytes (btc_msg_prepare), never accepted as a hash. */
static int do_msgsign_init(void) {
    uint8_t seed[64]; int step = 0; uint8_t d[8] = {0}; uint32_t t0 = HAL_GetTick();
    memset(g_btc_out, 0, BTC_OUT_LEN);
    g_btc_out[0]='M'; g_btc_out[1]='S'; g_btc_out[2]='I'; g_btc_out[3]='G'; g_btc_out[4]=MSGSIGN_VER_AE;
    if (!g_btc_in_valid || !g_ae_in_valid) { g_btc_out[5] = 0xE2; goto out; }
    /* validate the whole request BEFORE the fetch burns the latch */
    if (!btc_msg_request_valid(g_btc_in) || !ae_in_msg_is_zero()) { g_btc_out[5] = 0xD1; goto out; }
    if (g_ae.kind != AE_KIND_NONE) { g_btc_out[5] = 0xD6; goto out; }
    if (!press_any(PR_MSG)) { g_btc_out[5] = 0xDA; goto out; }          /* v34 */
    { uint8_t gr = get_seed(seed, &step, d); if (gr) { g_btc_out[5] = gr; goto out; } }
    {
        int rc = btc_msg_prepare(g_ctx, seed, g_btc_in, g_ae.key, g_ae.pub33, g_ae.msg);
        if (rc != 0) { ae_wipe(); g_btc_out[5] = (uint8_t)(0xD0 + (uint8_t)(-rc)); goto out; }
        if (!press_ok(PR_MSG, g_ae.msg)) { ae_wipe(); g_btc_out[5] = 0xDA; goto out; }   /* v34: not this message */
        memcpy(g_ae.h, g_ae_in + 32, 32);
        { uint8_t hx[32]; hedge32("favilla-g0-ecdsa-hedge", g_ae.h, hx);   /* v18: RFC 6979 extra data = h hedged with fresh bytes; g_ae.h (the host commitment AE_FINISH checks t against) is unchanged */
          const int ir = ae_ecdsa_init(g_ctx, g_ae.key, g_ae.msg, hx, g_ae.k0, g_ae.r0); secure_wipe(hx, 32);
          if (ir != 0) { ae_wipe(); g_btc_out[5] = 0xD5; goto out; } }
        g_ae.t0 = HAL_GetTick();
        g_ae.kind = AE_KIND_ECDSA_RC;
        g_btc_out[5] = 0;
        memcpy(g_btc_out + 8, g_ae.pub33, 33);
        memcpy(g_btc_out + 41, g_ae.r0, 33);
        memcpy(g_btc_out + 106, g_ae.msg, 32);
    }
out:
    secure_wipe(seed, 64);
    g_btc_out[145] = d[0]; g_btc_out[146] = d[1]; g_btc_out[147] = d[2]; g_btc_out[148] = d[3]; g_btc_out[149] = d[4];
    put16(g_btc_out + 150, HAL_GetTick() - t0);
    return 0;
}
