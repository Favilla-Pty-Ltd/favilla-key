/* Host test for boot_install.c: a simulated slot, staging area and record
 * page; the power is cut at every step of an install and the next start must
 * finish the job. Images A (running) and B (staged) are real signed images
 * made by test_install.py with a throwaway key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "boot_image.h"
#include "boot_install.h"

static uint8_t ACT[BI_SLOT_SIZE], STG[BI_SLOT_SIZE], CTL[BI_PAGE];
static long budget = -1; static jmp_buf cut; static int ops;
static uint8_t *at(uint32_t a, uint32_t *room) {
    if (a >= BI_SLOT_ADDR && a < BI_SLOT_ADDR + BI_SLOT_SIZE) { *room = BI_SLOT_ADDR + BI_SLOT_SIZE - a; return ACT + (a - BI_SLOT_ADDR); }
    if (a >= BI_STAGE_ADDR && a < BI_STAGE_ADDR + BI_SLOT_SIZE) { *room = BI_STAGE_ADDR + BI_SLOT_SIZE - a; return STG + (a - BI_STAGE_ADDR); }
    if (a >= BI_CTRL_ADDR && a < BI_CTRL_ADDR + BI_PAGE) { *room = BI_CTRL_ADDR + BI_PAGE - a; return CTL + (a - BI_CTRL_ADDR); }
    fprintf(stderr, "write outside the three areas: %08x\n", a); exit(3);
}
static void tick(uint8_t *p, size_t n) {   /* the power may go now: leave the target half done */
    ops++;
    if (budget == 0) { for (size_t i = 0; i < n; i += 2) p[i] = 0xA5; longjmp(cut, 1); }
    if (budget > 0) budget--;
}
static int er(void *c, uint32_t a) { (void)c; uint32_t r; if (a % BI_PAGE) exit(4); uint8_t *p = at(a, &r); tick(p, BI_PAGE); memset(p, 0xFF, BI_PAGE); return 0; }
static int pg(void *c, uint32_t a, uint32_t lo, uint32_t hi) {
    (void)c; uint32_t r; uint8_t *p = at(a, &r);
    if (a % 8) exit(5);
    for (int i = 0; i < 8; i++) if (p[i] != 0xFF) return -1;                /* flash: write once after erase */
    tick(p, 8);
    for (int i = 0; i < 4; i++) { p[i] = (uint8_t)(lo >> (8 * i)); p[4 + i] = (uint8_t)(hi >> (8 * i)); }
    return 0;
}
static const bu_flash_t F = { ACT, STG, CTL, er, pg, 0 };
static uint8_t A[BI_SLOT_SIZE], B[BI_SLOT_SIZE], PUB[60]; static size_t na, nb;
static int fails = 0, n = 0;
#define CHECK(c, ...) do { n++; if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
#define RAM 0x20000000u, 0x2003F000u

static size_t load(const char *path, uint8_t *b, size_t cap) { FILE *f = fopen(path, "rb"); if (!f) exit(2); size_t k = fread(b, 1, cap, f); fclose(f); return k; }
static void w32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void setup(const uint8_t *stage, size_t ns, int record, int wrong_m) {
    memset(ACT, 0xFF, sizeof ACT); memset(STG, 0xFF, sizeof STG); memset(CTL, 0xFF, sizeof CTL);
    memcpy(ACT, A, na); memcpy(STG, stage, ns);
    if (record) {
        uint8_t m[32]; uint32_t v; boot_check(stage, BI_SLOT_ADDR, PUB, 0, RAM, m, &v, 0);
        if (wrong_m) m[0] ^= 1;
        w32(CTL, BI_INST_MAGIC); w32(CTL + 4, v); memcpy(CTL + 8, m, 32); w32(CTL + 40, ~BI_INST_MAGIC); w32(CTL + 44, 0);
    }
}
static int runs_ok(const uint8_t *img, size_t ni) {   /* the slot holds img and boots */
    uint8_t m[32]; uint32_t v;
    return memcmp(ACT, img, ni) == 0 && boot_check(ACT, BI_SLOT_ADDR, PUB, 0, RAM, m, &v, 0) == BI_OK;
}
/* the install record no longer valid (erased, or torn by a cut while being erased) */
static int no_record(void) { const uint32_t m = (uint32_t)CTL[0] | (uint32_t)CTL[1] << 8 | (uint32_t)CTL[2] << 16 | (uint32_t)CTL[3] << 24; return m != BI_INST_MAGIC; }
static int clean(void) { for (int i = 0; i < 48; i++) if (CTL[i] != 0xFF) return 0; return STG[0] == 0xFF && STG[4] == 0xFF; }

int main(int argc, char **argv) {
    if (argc != 4) return 9;
    na = load(argv[1], A, sizeof A); nb = load(argv[2], B, sizeof B); load(argv[3], PUB, 60);
    setup(B, nb, 0, 0); CHECK(bu_run(&F, PUB, 0, RAM) == BU_NONE && runs_ok(A, na), "no record: nothing happens");
    setup(B, nb, 1, 0); CHECK(bu_run(&F, PUB, 0, RAM) == BU_INSTALLED && runs_ok(B, nb) && clean(), "record: B installed, record cleared");
    CHECK(bu_run(&F, PUB, 0, RAM) == BU_NONE && runs_ok(B, nb), "next start: nothing more");
    setup(B, nb, 1, 1); CHECK(bu_run(&F, PUB, 0, RAM) == (BU_REFUSED | 0x1000) && runs_ok(A, na) && clean(), "record for another image: refused, A kept");
    setup(B, nb, 1, 0); STG[0x400 + 77] ^= 1; CHECK((bu_run(&F, PUB, 0, RAM) & 0xFF) == BU_REFUSED && runs_ok(A, na) && clean(), "staged image changed after approval: refused");
    setup(B, nb, 1, 0); CHECK(bu_run(&F, PUB, 6, RAM) == (BU_REFUSED | (BI_E_ROLLBACK << 8)) && runs_ok(A, na), "below the floor: refused");
    setup(B, nb, 1, 0); CTL[40] ^= 1; CHECK(bu_run(&F, PUB, 0, RAM) == BU_NONE && runs_ok(A, na), "torn record: ignored");
    setup(A, na, 1, 0); CHECK(bu_run(&F, PUB, 0, RAM) == BU_SAME && runs_ok(A, na) && clean(), "staged = running: record cleared");
    /* the power cut at every step (every erase and every 7th doubleword), then a normal start */
    setup(B, nb, 1, 0); ops = 0; budget = -1; bu_run(&F, PUB, 0, RAM); const int total_ops = ops;
    int cuts = 0, bad = 0;
    for (int k = 0; k < total_ops; k += (k < 40 || k > total_ops - 40) ? 1 : 7) {
        setup(B, nb, 1, 0); budget = k;
        if (setjmp(cut) == 0) bu_run(&F, PUB, 0, RAM);
        budget = -1; cuts++;
        int r = bu_run(&F, PUB, 0, RAM);
        int booted_b = runs_ok(B, nb), booted_a = runs_ok(A, na);
        /* after a cut and one more start, B must be running with no record left */
        /* a cut while clearing may leave the staged copy behind with no record: harmless, never installed again */
        if (!(booted_b && no_record() && (r == BU_INSTALLED || r == BU_SAME || r == BU_NONE)) ) {
            bad++; if (bad < 5) printf("  cut at op %d of %d: result %d, B runs %d, A runs %d, clean %d\n", k, total_ops, r, booted_b, booted_a, clean());
        }
    }
    CHECK(bad == 0, "power cut at %d points: %d did not end with B running and no record", cuts, bad);
    printf("  (%d steps in one install, %d cut points tried)\n", total_ops, cuts);
    printf(fails ? "install: %d of %d FAILED\n" : "install: %d/%d passed\n", fails ? fails : n, n);
    return fails != 0;
}
