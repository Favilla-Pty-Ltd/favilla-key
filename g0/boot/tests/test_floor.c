/* Host test for boot_floor.c: a simulated 4 KB page with ECC-style torn writes
 * and a power cut at every point. Run: sh run_floor.sh */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "boot_floor.h"

typedef struct { uint32_t lo[BF_SLOTS], hi[BF_SLOTS]; uint8_t torn[BF_SLOTS]; int writes_left, fail_prog, dead; } sim_t;
static int rd(void *c, uint32_t i, uint32_t *lo, uint32_t *hi) { sim_t *s = c; *lo = s->lo[i]; *hi = s->hi[i]; return !s->torn[i]; }
static int pg(void *c, uint32_t i, uint32_t lo, uint32_t hi) {
    sim_t *s = c;
    if (s->lo[i] != 0xFFFFFFFFu || s->hi[i] != 0xFFFFFFFFu) return -1;   /* flash: a doubleword is written once */
    if (s->dead) return -1;                                               /* the power is gone: nothing more happens */
    if (s->writes_left == 0) { s->dead = 1; s->torn[i] = 1; s->lo[i] = lo & 0x00FF00FFu; s->hi[i] = 0x12345678u; return -1; }  /* power cut mid-write */
    if (s->writes_left > 0) s->writes_left--;
    if (s->fail_prog) { s->fail_prog--; s->lo[i] = 0; s->hi[i] = 0; return -1; }
    s->lo[i] = lo; s->hi[i] = hi; return 0;
}
static void erase(sim_t *s) { memset(s, 0, sizeof *s); memset(s->lo, 0xFF, sizeof s->lo); memset(s->hi, 0xFF, sizeof s->hi); s->writes_left = -1; }
static int fails = 0, n = 0;
#define CHECK(c, ...) do { n++; if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

int main(void) {
    static sim_t s; bf_flash_t f = { rd, pg, &s };
    uint32_t fr;
    erase(&s);
    CHECK(bf_read(&f, &fr) == 0 && fr == 0, "empty page: floor 0");
    CHECK(bf_raise(&f, 5) == 0 && bf_read(&f, 0) == 5, "raise to 5");
    CHECK(bf_raise(&f, 3) == 0 && bf_read(&f, 0) == 5, "a lower raise changes nothing");
    CHECK(bf_read(&f, &fr) == 5 && fr == 1, "one slot used");
    CHECK(bf_raise(&f, 5) == 0 && bf_read(&f, &fr) == 5 && fr == 1, "same value writes nothing");
    CHECK(bf_raise(&f, 9) == 0 && bf_read(&f, 0) == 9, "raise to 9");
    /* power cut during a raise: old or new floor, never lower, and the next raise still works */
    for (int cut = 0; cut < 3; cut++) {
        erase(&s); bf_raise(&f, 4);
        s.writes_left = cut ? cut - 1 : 0;   /* 0: the very next write tears */
        bf_raise(&f, 20);
        uint32_t v = bf_read(&f, 0);
        CHECK(v == 4 || v == 20, "cut %d: floor %u is old or new", cut, v);
        s.writes_left = -1; s.dead = 0;   /* power back */
        CHECK(bf_raise(&f, 21) == 0 && bf_read(&f, 0) == 21, "cut %d: raise after the cut", cut);
    }
    /* a torn slot in the middle is skipped, never reused, and does not lower the floor */
    erase(&s); bf_raise(&f, 3); s.writes_left = 0; bf_raise(&f, 4); s.writes_left = -1; s.dead = 0; bf_raise(&f, 6);
    CHECK(bf_read(&f, &fr) == 6 && fr == 3, "torn slot skipped (floor 6, 3 slots used)");
    /* a record that only looks like a big number but fails its check is ignored */
    erase(&s); bf_raise(&f, 2); s.lo[1] = 0xFFFFFFF0u; s.hi[1] = 0; CHECK(bf_read(&f, 0) == 2, "bad check word ignored");
    /* a failed write uses the next slot */
    erase(&s); s.fail_prog = 1; CHECK(bf_raise(&f, 7) == 0 && bf_read(&f, &fr) == 7 && fr == 2, "failed write: next slot");
    /* a full page: no more raises, floor kept */
    erase(&s); for (uint32_t i = 1; i <= BF_SLOTS; i++) bf_raise(&f, i);
    CHECK(bf_read(&f, &fr) == BF_SLOTS && fr == BF_SLOTS, "512 raises fill the page");
    CHECK(bf_raise(&f, BF_SLOTS + 1) == -1 && bf_read(&f, 0) == BF_SLOTS, "full page: raise refused, floor kept");
    /* a written slot after free ones: the free ones before it are not used (append only) */
    erase(&s); s.lo[10] = 8; s.hi[10] = ~8u; CHECK(bf_read(&f, &fr) == 8 && fr == 11, "append after the last used slot");
    CHECK(bf_raise(&f, 9) == 0 && s.lo[11] == 9, "next raise goes after it");
    printf(fails ? "floor: %d of %d FAILED\n" : "floor: %d/%d passed\n", fails ? fails : n, n);
    return fails != 0;
}
