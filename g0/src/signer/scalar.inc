/* signer/scalar.inc: part of src/main.c (included there, in order; not compiled on its own).
 * Fetching the Nostr private key through the signer's own secure element session. */

/* PIN mods: the scalar's inner layer is keyed by K_1 (door 1), its IV from K_1. */
static int inner1_crypt(uint8_t buf[32], int encrypt) {
    uint8_t k[32], h[32], iv[16];
    if (door_key(1, k)) return -1;
    {   static const uint8_t label[] = "favilla-g0-wrap-iv";
        sha256_ctx c; sha256_init(&c); sha256_update(&c, k, 32); sha256_update(&c, label, sizeof(label) - 1);
        sha256_final(&c, h); memcpy(iv, h, 16); secure_wipe(h, 32); }
    struct AES_ctx a; AES_init_ctx_iv(&a, k, iv);
    if (encrypt) AES_CBC_encrypt_buffer(&a, buf, 32); else AES_CBC_decrypt_buffer(&a, buf, 32);
    secure_wipe(&a, sizeof(a)); secure_wipe(iv, sizeof(iv)); secure_wipe(k, 32);
    return 0;
}

/* Diagnostic for SESSIONTEST, 64 bytes on SIG_OUT:
 *   0..3  "G0SE"   4 ver   5 result (0 ok, else the failing step: 1 CreateSession,
 *         2 INIT UPDATE, 3 card cryptogram (wrong K_SE), 4 EXT AUTH, 5 ReadObject,
 *         6 CipherOneShot, 7 CloseSession)
 *   6 scp03 stage reached   7 rc (int8)   8..9 last SE SW   10 relay steps used
 *   11 flags: b0 scalar == RAM stub copy, b1 RAM stub present, b2 keys valid,
 *             b3 blob read was 48 bytes
 *   12..13 elapsed ms   14..21 session id   22..29 card challenge   rest 0
 * Nothing secret is in here: the session id is dead by the time this is read. */
static uint8_t g_sesdiag[64];

/* THE STEP-4 FETCH. Opens this chip's own SE session through the relay, reads
 * the 48-byte blob (allowed only while the Door-1 PCR holds the unlocked value),
 * strips the SE's layer with the daily wrap key inside the same session, closes
 * the session, then strips K_G0's layer locally. The SE never emits the scalar;
 * the bus never carries anything but session ciphertext. */
static int fetch_scalar_se(uint8_t scalar[32], uint32_t obj, uint8_t *diag) {
    scp03_session_t s; uint8_t hc[8], cc[8] = {0}, blob[SE_BLOB_LEN], inner[32];
    size_t bl = 0; int step = 1, rc;
    uint32_t t0 = HAL_GetTick();
    memset(&s, 0, sizeof(s));
    if (!g_keys_valid) { rc = -100; goto out; }
    if (!g_door1_locked) { rc = -105; step = 0xE7; goto out; }   /* v5.1: no Door-1 boot lock this life */
    host_challenge(hc);
    rc = scp03_open(&s, relay_xfer, NULL, g_kse, SE_AUTH_OBJ_G0, hc, cc);
    entropy_mix(cc, 8);
    if (rc) { step = 1 + s.stage; goto out; }   /* 1 CreateSession, 2 INIT UPDATE, 3 cryptogram (wrong K_SE), 4 EXT AUTH */
    step = 5; rc = scp03_read_object(&s, obj, blob, sizeof(blob), &bl);
    if (rc == 0 && bl != SE_BLOB_LEN) rc = SCP03_E_FORMAT;
    if (rc) { scp03_close(&s); goto out; }
    step = 6; rc = scp03_cipher_oneshot(&s, SE_OBJ_AES_WRAP_DAILY, 1, blob + 16, blob, inner);
    if (rc) { scp03_close(&s); goto out; }
    step = 7; rc = scp03_close(&s);                    /* a close failure is reported, not fatal */
    /* PIN mods: inner = AES-256-CBC(K_1, scalar); then this chip's own check
     * that the daily PIN behind P_1 was the right one (door reference). */
    memcpy(scalar, inner, 32);
    if (inner1_crypt(scalar, 0) || !door_check(1, scalar, 32)) { step = 0xE5; rc = -106; secure_wipe(scalar, 32); goto out; }
    if (!rc) step = 0;
out:
    if (diag) {
        memset(diag, 0, 64);
        diag[0]='G'; diag[1]='0'; diag[2]='S'; diag[3]='E'; diag[4]=SESSIONTEST_VER;
        diag[5] = (uint8_t)step; diag[6] = s.stage; diag[7] = (uint8_t)(int8_t)rc;
        diag[8] = (uint8_t)(s.last_sw >> 8); diag[9] = (uint8_t)s.last_sw; diag[10] = s.nxfer;
        diag[11] = (uint8_t)((g_keys_valid ? 4 : 0) | (bl == SE_BLOB_LEN ? 8 : 0));
        put16(diag + 12, HAL_GetTick() - t0);
        memcpy(diag + 14, s.sid, 8); memcpy(diag + 22, cc, 8);
    }
    scp03_wipe(&s);
    secure_wipe(blob, sizeof(blob)); secure_wipe(inner, sizeof(inner)); secure_wipe(hc, 8);
    return (step == 0 || step == 7) ? 0 : -1;   /* 7 = scalar good, close failed */
}
