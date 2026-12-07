/* 6 Dec 2026 (audit F1): the ESP32's check of FVPS v2 (src/pqv_req.h) on the host.
 * req_v2 IN OUT: reads a v2 request, prints "result N" (PQVR_*), on 0 writes the v1 part to OUT. */
#include <stdio.h>
#include "pqv_req.h"
static uint8_t b[8192];
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
    size_t n = fread(b, 1, sizeof b, f); fclose(f);
    size_t v1 = 0; uint64_t value = 0;
    int r = pqv_req_from_v2(b, n, &v1, &value);
    printf("result %d\n", r);
    if (r == PQVR_OK) {
        printf("proven %llu v1 %zu\n", (unsigned long long)value, v1);
        for (size_t i = v1; i < n; i++) if (b[i]) { printf("not wiped\n"); return 1; }
        f = fopen(argv[2], "wb"); if (!f) return 2; fwrite(b, 1, v1, f); fclose(f);
    }
    return 0;
}
