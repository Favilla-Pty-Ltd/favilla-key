/* 15 Dec 2026: g0/src/hchk.h and g0_sha1 (totp.c) on the host. Stdin: lines of
 *   P slot password      -> prints "prefix-hex same strength"
 *   M last prefix-hex suffixes-hex...   -> prints "r n slot:hit ..."
 *   S last prefix-hex suffixes-hex...   -> as M, but only the first 5 bytes of each are given to the match (v32)
 *   W                   -> wipe */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
static void secure_wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
#include "../src/totp.h"
#include "../src/hchk.h"
static int hx(const char *s, uint8_t *o, size_t n) { for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0; o[i] = (uint8_t)v; } return 1; }
int main(void) {
    char line[65536];
    static uint8_t suf[18 * 3000];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        if (line[0] == 'P') { unsigned slot; char pw[512] = {0}; sscanf(line + 2, "%u %511s", &slot, pw);
            uint8_t h[20], o[5]; g0_sha1((const uint8_t *)pw, strlen(pw), h);
            int r = hc_put((uint16_t)slot, h, o);
            printf("%d %02x%02x%02x %u %u\n", r, o[0], o[1], o[2], (unsigned)(o[3] << 8 | o[4]), hc_strength((const uint8_t *)pw, strlen(pw)));
        } else if (line[0] == 'M' || line[0] == 'S') { const size_t w = line[0] == 'S' ? HC_SHORT : 18; int last; char ph[8]; char *rest; last = atoi(line + 2); sscanf(line + 4, "%6s", ph); rest = line + 11;
            uint8_t p[3]; hx(ph, p, 3); size_t k = 0;
            while (*rest == ' ') rest++;
            while (*rest && k < 3000) { hx(rest, suf + 18 * k, 18); k++; rest += 36; while (*rest == ' ') rest++; }
            for (size_t i = 0; i < k && w < 18; i++) memmove(suf + i * w, suf + i * 18, w);
            uint8_t out[600]; int r = hc_match(last, p, suf, k, w, out, sizeof out);
            printf("%d", r); for (int i = 0; i < r; i++) printf(" %u:%u", (unsigned)(out[3*i] << 8 | out[3*i+1]), out[3*i+2]); printf("\n");
        } else if (line[0] == 'W') { hc_wipe(); printf("wiped\n"); }
        fflush(stdout);
    }
    return 0;
}
