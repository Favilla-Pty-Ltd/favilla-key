/* Host test for g0/boot/lms_verify.c. Run: sh run_lms.sh
 * Every vector must verify; every single-byte change to a signature, a public
 * key or a message must not; nor a truncated or extended signature, nor a
 * signature against another vector's key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "lms_verify.h"
#include "lms_vectors.h"

static int fails = 0, checks = 0;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

int main(void) {
    for (size_t v = 0; v < LMS_NVECS; v++) {
        const lms_vec_t *t = &LMS_VECS[v];
        CHECK(hss_verify(t->pub, t->pl, t->msg, t->ml, t->sig, t->sl) == 1, "%s does not verify", t->name);
        uint8_t *s = malloc(t->sl + 1), *p = malloc(t->pl), *m = malloc(t->ml + 1);
        memcpy(s, t->sig, t->sl); memcpy(p, t->pub, t->pl); memcpy(m, t->msg, t->ml);
        size_t step = t->sl <= 4000 ? 1 : 3, bad = 0;   /* every byte of the smaller signatures, every third of the big ones */
        for (size_t i = 0; i < t->sl; i += step) {
            s[i] ^= 0x01; if (hss_verify(p, t->pl, m, t->ml, s, t->sl)) bad++; s[i] ^= 0x01;
        }
        CHECK(bad == 0, "%s: %zu one-bit signature changes still verify", t->name, bad);
        bad = 0;
        for (size_t i = 0; i < t->pl; i++) { p[i] ^= 0x80; if (hss_verify(p, t->pl, m, t->ml, s, t->sl)) bad++; p[i] ^= 0x80; }
        CHECK(bad == 0, "%s: %zu public-key changes still verify", t->name, bad);
        bad = 0;
        for (size_t i = 0; i < t->ml; i++) { m[i] ^= 0x01; if (hss_verify(p, t->pl, m, t->ml, s, t->sl)) bad++; m[i] ^= 0x01; }
        CHECK(bad == 0, "%s: %zu message changes still verify", t->name, bad);
        CHECK(!hss_verify(p, t->pl, m, t->ml - 1, s, t->sl), "%s: shorter message verifies", t->name);
        m[t->ml] = 0; CHECK(!hss_verify(p, t->pl, m, t->ml + 1, s, t->sl), "%s: longer message verifies", t->name);
        CHECK(!hss_verify(p, t->pl, m, t->ml, s, t->sl - 1), "%s: truncated signature verifies", t->name);
        s[t->sl] = 0; CHECK(!hss_verify(p, t->pl, m, t->ml, s, t->sl + 1), "%s: extended signature verifies", t->name);
        CHECK(!hss_verify(p, t->pl - 1, m, t->ml, s, t->sl), "%s: short public key verifies", t->name);
        CHECK(hss_verify(p, t->pl, m, t->ml, s, t->sl) == 1, "%s: buffers not restored", t->name);
        for (size_t w = 0; w < LMS_NVECS; w++) if (w != v)
            CHECK(!hss_verify(LMS_VECS[w].pub, LMS_VECS[w].pl, m, t->ml, s, t->sl), "%s verifies under %s's key", t->name, LMS_VECS[w].name);
        free(s); free(p); free(m);
    }
    /* hss_sig_len against the uniform vectors' real lengths */
    CHECK(hss_sig_len(1, 5, 4) == 1296, "len H5/W8");
    CHECK(hss_sig_len(1, 5, 1) == 8688, "len H5/W1");
    CHECK(hss_sig_len(1, 6, 3) == 2512, "len H10/W4");
    CHECK(hss_sig_len(2, 5, 2) == 8980, "len L2 H5/W2");
    CHECK(hss_sig_len(1, 10, 4) == 0 && hss_sig_len(1, 5, 5) == 0 && hss_sig_len(0, 5, 4) == 0 && hss_sig_len(9, 5, 4) == 0, "unsupported types give 0");
    CHECK(!hss_verify(NULL, 60, (const uint8_t *)"x", 1, LMS_VECS[0].sig, LMS_VECS[0].sl), "NULL key");
    printf(fails ? "lms: %d of %d checks FAILED\n" : "lms: %d/%d passed (%zu vectors)\n", fails ? fails : checks, checks, LMS_NVECS);
    return fails != 0;
}
