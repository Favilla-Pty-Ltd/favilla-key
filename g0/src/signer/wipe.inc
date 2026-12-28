/* signer/wipe.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The recovery wipe, and the proof required before the signer forgets its keys. */

/* ===========================================================================
 * v4.1 (24 Sep 2026) — WIPEALL: the recovery credential
 * ===========================================================================
 * The SE locks a PIN object for good at its tenth wrong verify. If the daily
 * PIN locks, nothing that only the daily PIN may delete can ever be deleted,
 * and the chip can never be re-onboarded: a brick. An RCE on the ESP32 can do
 * that in a second; so can ten typos over a lifetime if the counter is
 * cumulative. The recovery credential closes it:
 *   - SE_AUTH_OBJ_RECOVER is an AESKey auth object (K_RECOVER, derived from
 *     K_SE and never delivered separately). AESKey objects are created with
 *     maxAttempts 0 = unlimited, so spamming it cannot lock it.
 *   - Every object's policy grants it DELETE and nothing else.
 *   - It is used ONLY here, in one fixed order: key material and gates first,
 *     the PIN objects LAST, itself at the very end. The ESP32 cannot ask this
 *     chip to delete one object on its own, so a PIN object can never be
 *     deleted while the objects it guards still exist (a deleted-and-recreated
 *     PIN would otherwise be a PIN reset).
 * The ESP32 (or an RCE) can invoke this at will: the result is a wallet that
 * must be restored from words - a denial of service, the same class as
 * erasing NVS - never a lock, and never a key. Door-agnostic.
 * WALL diag (SIG_OUT): "WALL" ver rc | [6..7] done mask (bit i = object i
 * deleted) | [8..9] missing mask (SW 6A88 not found = fine) | [10] stage |
 * [11] rc8 | [12..13] last SW | [14] nxfer. rc: 0 all present objects gone,
 * 0xE0 no keys, 1..4 session open, 0xD0 one or more deletes refused or
 * skipped (incl. a pre-gen-9 G0 auth object, which has no RECOVER right). */
static void krecover_key(uint8_t key[16]) {
    static const uint8_t label[] = "favilla-recover-key";
    uint8_t h[32]; sha256_ctx c; sha256_init(&c);
    sha256_update(&c, g_kse, KSE_LEN); sha256_update(&c, label, sizeof(label) - 1);
    sha256_final(&c, h); memcpy(key, h, 16); secure_wipe(h, 32);
}
/* v5.1: secrets and gates of THIS generation, then RECOVER itself. The PIN
 * objects are NOT here: RECOVER holds no right on them (a deleted PIN can be
 * recreated with a known value = a PIN reset). They stay as dead objects; the
 * next onboarding uses the next generation. The Door-1 PCR is not here
 * either (RECOVER has no right on it, v5.1).
 *
 * 20 Oct 2026 (N2): this chip's own SE auth object (K_SE) IS here now, second
 * to last. Every object whose policy names it (scalar, nsec import, both wrap
 * keys, the latch) is deleted before it, and it is deleted ONLY if each of
 * those is gone (done or already absent): a deleted-and-recreated auth object
 * under a known key could otherwise act as "the G0" towards a survivor. The
 * SE policy grants RECOVER DELETE on it from generation 9 (se_signer.cpp,
 * se_provision_g0_identity); an older object refuses with 6986, which is
 * reported (0xD0) but does not stop the wipe, so legacy units still wipe. */
#define WIPE_N 15   /* 2 Nov 2026 (v14): +VPUB before the G0 auth object (its policy names it). 30 Oct 2026: +PK_SCRATCH, +PK_MASTER. 2 Nov 2026 (2b): +K_PK, +K_PKN, +PK_MASTER_P before the latch (both keys name it) */
#define WIPE_IDX_SEEDWRAP 3   /* wipe_order(3) == SE_OBJ_AES_WRAP_SEED */
#define WIPE_IDX_KPK      6   /* wipe_order(6) == SE_OBJ_K_PK (its rights are gated on MODE_PCR) */
#define WIPE_IDX_KPKN     7   /* wipe_order(7) == SE_OBJ_K_PKN (likewise) */
#define WIPE_IDX_G0AUTH  13   /* wipe_order(13) == SE_AUTH_OBJ_G0 */
/* bits of wipe_order() indices whose policies name SE_AUTH_OBJ_G0 */
#define WIPE_G0AUTH_DEPS  ((1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11) | (1u << 12))
static uint32_t wipe_order(int i) {
    switch (i) {
    case 0: return SE_OBJ_NOSTR_SCALAR;   case 1: return SE_OBJ_NSEC_IMPORT;
    case 2: return SE_OBJ_AES_WRAP_DAILY; case 3: return SE_OBJ_AES_WRAP_SEED;
    case 4: return SE_OBJ_PAIR_WRAP;      case 5: return SE_OBJ_DOOR1_SECRET;
    case 6: return SE_OBJ_K_PK;           case 7: return SE_OBJ_K_PKN;         /* 2b: absent on older units = "missing", fine */
    case 8: return SE_OBJ_PK_MASTER_P;
    case 9: return SE_OBJ_PCR_MODE;
    case 10: return SE_OBJ_PK_SCRATCH;    case 11: return SE_OBJ_PK_MASTER;    /* restorable passkeys; absent on most units = "missing", fine */
    case 12: return SE_OBJ_VPUB;          /* v14: vault publishing key copy; absent on older units = "missing", fine */
    case 13: return SE_AUTH_OBJ_G0;       /* N2: only once 0,1,2,3,6..12 are gone */
    default: return SE_AUTH_OBJ_RECOVER;   /* last: our own session dies with it */
    }
}
static int do_wipeall(void) {
    memset(g_sesdiag, 0, 64);
    g_sesdiag[0]='W'; g_sesdiag[1]='A'; g_sesdiag[2]='L'; g_sesdiag[3]='L'; g_sesdiag[4]=1;
    if (!g_keys_valid) { g_sesdiag[5] = 0xE0; memcpy(g_sig_out, g_sesdiag, 64); return 0; }
    scp03_session_t s; uint8_t hc[8], cc[8] = {0}, kr[16];
    memset(&s, 0, sizeof(s));
    int step = 1, rc; uint16_t sw = 0, done = 0, missing = 0;
    krecover_key(kr);
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, kr, SE_AUTH_OBJ_RECOVER, hc, cc);
    secure_wipe(kr, 16);
    entropy_mix(cc, 8);
    if (rc) { step = 1 + s.stage; sw = s.last_sw; g_sesdiag[5] = (uint8_t)step; goto out; }
    step = 5;
    for (int i = 0; i < WIPE_N; i++) {
        uint32_t oid = wipe_order(i);
        uint8_t data[6];
        data[0] = 0x41; data[1] = 0x04;
        data[2] = (uint8_t)(oid >> 24); data[3] = (uint8_t)(oid >> 16);
        data[4] = (uint8_t)(oid >> 8);  data[5] = (uint8_t)oid;
        /* 19 Oct 2026 (finding 3): MODE_PCR and our own RECOVER object go
         * ONLY if the seed wrap key is gone. If the seed key survived (a
         * policy refusal, an old object without the RECOVER right) and the
         * latch were deleted, its id could be re-created at the public BTC
         * value and the seed key would answer the spend PIN in any life.
         * Stopping here keeps RECOVER, so K_SE is kept (WIPEKEYS gate) and the
         * wipe can be retried. A forged "absent" SW from the relay cannot
         * fake this: skipping a command breaks the SCP03 MAC chain, so every
         * later command in the session fails at the SE. */
        if (oid == SE_OBJ_PCR_MODE && !(done & (1u << WIPE_IDX_SEEDWRAP)) && !(missing & (1u << WIPE_IDX_SEEDWRAP))) {
            g_sesdiag[5] = 0xD1;   /* seed wrap key still present: latch and RECOVER kept */
            break;
        }
        /* 2 Nov 2026 (2b): the same rule for the passkey keys, whose rights are
         * gated on the latch: a surviving K_PK / K_PKN must not meet a latch that
         * was re-created at a chosen value. */
        if (oid == SE_OBJ_PCR_MODE && (!((done | missing) & (1u << WIPE_IDX_KPK)) || !((done | missing) & (1u << WIPE_IDX_KPKN)))) {
            g_sesdiag[5] = 0xD2;   /* a passkey key still present: latch and RECOVER kept */
            break;
        }
        /* 20 Oct 2026 (N2): our own auth object goes only once everything that
         * names it is gone. If any of those survived (a refusal above), skip
         * it - it stays a dead object, as before - and carry on to RECOVER. */
        if (oid == SE_AUTH_OBJ_G0 && (((done | missing) & WIPE_G0AUTH_DEPS) != WIPE_G0AUTH_DEPS)) {
            g_sesdiag[5] = 0xD0;
            continue;
        }
        int r = scp03_cmd(&s, 0x04 /*INS_MGMT*/, 0x00, 0x28 /*P2_DELETE_OBJECT*/, data, sizeof(data), 0, NULL, 0, NULL);
        sw = s.last_sw;
        if (r == 0) done |= (uint16_t)(1u << i);
        else if (sw == 0x6985 || sw == 0x6A88 || sw == 0x6A82) missing |= (uint16_t)(1u << i);   /* not there: fine. Silicon (24 Sep 2026): this SE answers 6985 for a delete of an absent object; a policy refusal is 6986 */
        else { g_sesdiag[5] = 0xD0; }                                            /* refused: keep going, report */
        if (i == WIPE_N - 1) break;   /* the last delete was our own auth object; the session is gone with it */
    }
    if (g_sesdiag[5] == 0) step = 0;
    if (done & (uint16_t)(1u << (WIPE_N - 1))) g_recover_gone = 1;   /* authenticated: R-MAC verified 9000 */
    g_pk_scratch_own = 0;   /* restorable passkeys: the scratch object is gone (or must be re-claimed) */
    scp03_close(&s);
out:
    g_sesdiag[6] = (uint8_t)(done >> 8); g_sesdiag[7] = (uint8_t)done;
    g_sesdiag[8] = (uint8_t)(missing >> 8); g_sesdiag[9] = (uint8_t)missing;
    g_sesdiag[10] = s.stage; g_sesdiag[11] = (uint8_t)(int8_t)rc;
    g_sesdiag[12] = (uint8_t)(sw >> 8); g_sesdiag[13] = (uint8_t)sw; g_sesdiag[14] = s.nxfer;
    (void)step;
    memcpy(g_sig_out, g_sesdiag, 64);
    scp03_wipe(&s); secure_wipe(hc, 8);
    return 0;
}

/* WIPEKEYS gate (24 Sep 2026; hardened 14 Oct 2026). K_RECOVER is derived from
 * K_SE, so if this chip forgot K_SE while the recovery object still stood on
 * the SE, nothing could ever open it again and a locked PIN object would be a
 * brick after all - an RCE that sends WIPEKEYS before spamming the PIN. So
 * K_SE is forgotten ONLY once the recovery object is PROVABLY gone.
 *
 * 14 Oct 2026 (pentest prep, finding N3): the earlier gate also accepted
 * "absent" from an error status word - 6985/6A88 on the delete, or any
 * non-9000 at CreateSession. Those SWs arrive BEFORE any R-MAC check (an
 * error response carries no MAC), so the ESP32 that pumps the relay can forge
 * them and have this chip forget K_SE while the object still exists. Only
 * two signals are now accepted, both authenticated under a session key the
 * ESP32 does not hold:
 *   (a) WIPEALL's own delete of SE_AUTH_OBJ_RECOVER returned 9000 with a good
 *       R-MAC (the `done` bit), or
 *   (b) a CheckObjectExists on SE_AUTH_OBJ_RECOVER, issued INSIDE an SCP03
 *       session opened as SE_AUTH_OBJ_G0, answered 9000 (R-MAC checked,
 *       body decrypted) with result 0x02 = does not exist.
 * Anything else - relay never pumped, cryptogram failure, a refusal, an
 * error SW, a G0 auth object that is itself gone - keeps the keys and answers
 * ERROR. That is the safe direction: a chip that keeps K_SE can always retry
 * WIPEALL through RECOVER later. 0 = may forget. */
static int recover_obj_absent_authenticated(void) {
    scp03_session_t s; uint8_t hc[8], cc[8] = {0};
    memset(&s, 0, sizeof(s));
    host_challenge(hc);
    int rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    secure_wipe(hc, 8);
    entropy_mix(cc, 8);
    if (rc) { scp03_wipe(&s); return 0; }                 /* cannot prove anything: treat as present */
    uint8_t data[6];
    data[0] = 0x41; data[1] = 0x04;
    data[2] = (uint8_t)(SE_AUTH_OBJ_RECOVER >> 24); data[3] = (uint8_t)(SE_AUTH_OBJ_RECOVER >> 16);
    data[4] = (uint8_t)(SE_AUTH_OBJ_RECOVER >> 8);  data[5] = (uint8_t)SE_AUTH_OBJ_RECOVER;
    uint8_t out[8]; size_t olen = 0;
    /* AN12543 CheckObjectExists: INS_MGMT P1_DEFAULT P2_EXIST(0x27), TAG_1 oid.
     * Response body TLV[TAG_1] = 1 byte: 0x01 exists, 0x02 does not exist. */
    int r = scp03_cmd(&s, 0x04 /*INS_MGMT*/, 0x00, 0x27 /*P2_EXIST*/, data, sizeof(data), 1, out, sizeof(out), &olen);
    scp03_close(&s);
    scp03_wipe(&s);
    if (r != 0) return 0;                                   /* only an authenticated 9000 counts */
    int absent = 0;
    if (olen >= 3 && out[0] == 0x41 && out[1] == 0x01) absent = (out[2] == 0x02);
    else if (olen == 1)                                    absent = (out[0] == 0x02);
    secure_wipe(out, sizeof(out));
    return absent;
}
static int wipekeys_gate(void) {
    if (!g_keys_valid) return 0;
    if (g_recover_gone) return 0;                           /* (a) an earlier WIPEALL this life deleted it, authenticated */
    do_wipeall();
    if (g_recover_gone) return 0;                           /* (a) this WIPEALL deleted it, authenticated */
    if (recover_obj_absent_authenticated()) return 0;       /* (b) authenticated "does not exist" via the G0 auth object */
    return -1;
}
