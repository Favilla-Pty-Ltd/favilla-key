/* signer/access.inc: part of src/main.c (included there, in order; not compiled on its own).
 * When a command is accepted, and the one way every Nostr operation gets its key. */

/* A new command or input is accepted whenever nothing is executing. The
 * ESP32 reads SIG_OUT and then simply issues the next command; it only sends
 * RESET on failure paths. So SIG_READY and ERROR both count as "free". */
static int accepting(void) {
    return g_cmd_pending == 0 &&
           (g_status == G0_ST_IDLE || g_status == G0_ST_SIG_READY || g_status == G0_ST_ERROR);
}

/* ---------------------------------------------------------------------------
 * Crypto primitives on the (RAM-resident, step 2) scalar
 * ------------------------------------------------------------------------- */

/* Every scalar op goes through the SE session (step 4). The scalar exists in
 * G0 RAM only for the few ms between unwrap and use, then is wiped by the
 * caller. Returns 0 on success; a relay/session/PCR failure returns non-zero
 * and the operation fails closed. */
static int true_pubkey_fill(const uint8_t scalar[32]);
static uint8_t g_true_pk_ok;           /* defined with g_true_pk below */
static int fetch_scalar(uint8_t scalar[32]) {
    int rc = fetch_scalar_se(scalar, SE_OBJ_NOSTR_SCALAR, NULL);
    if (rc == 0) {
        /* 28 Oct 2026 (silicon): the first fetch of a life is the unlock-time
         * pubkey request, and the tier-1 hook used to fire before the cached
         * pubkey existed, so the owner stayed unbound until the next fetch and
         * a Pulse straight after unlock was refused (-29). Fill the cache
         * first; do_pubkey then finds it already filled (same work, once). */
        if (!g_true_pk_ok) (void)true_pubkey_fill(scalar);
        em_glue_tier1(1);              /* Emberwill tier-1 life: a PIN-gated fetch (r7) */
    }
    return rc;
}
