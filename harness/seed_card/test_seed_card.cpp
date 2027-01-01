// Host test for src/seed_card_core.h on frames from render.py (18 Dec 2026).
// Runs the KEY's own box finding, letter cells, matching and word pick.
#include <stdio.h>
#include <stdlib.h>
#include <openssl/sha.h>
static void mbedtls_sha256(const unsigned char* d, size_t n, unsigned char* o, int is224) { (void)is224; SHA256(d, n, o); }


#include "wordlist_host.h"
#include "seed_card_core.h"

static int loadPgm(const char* p, uint8_t* out) {
  FILE* f = fopen(p, "rb"); if (!f) return 0;
  int w, h, m; if (fscanf(f, "P5 %d %d %d", &w, &h, &m) != 3 || w != SC_W || h != SC_H) { fclose(f); return 0; }
  fgetc(f); size_t r = fread(out, 1, SC_W * SC_H, f); fclose(f); return r == SC_W * SC_H;
}
static int grab(const char* dir, const char* name, uint8_t* fr, int want) {
  char p[256]; snprintf(p, sizeof p, "%s/%s.pgm", dir, name);
  if (!loadPgm(p, fr)) { printf("cannot read %s\n", p); exit(2); }
  scThreshold(fr); scFindBoxes();
  if (g_sc->nbox != want) { printf("  %s: %d boxes, want %d\n", name, g_sc->nbox, want); return 0; }
  if (want == 24) { static const int lay[6] = { 4, 4, 4, 4, 4, 4 }; if (!scLayoutOk(6, lay)) { printf("  %s: wrong layout\n", name); return 0; } }
  return 1;
}
int main(int argc, char** argv) {
  const char* dir = argv[1];
  static ScState st; g_sc = &st;
  g_sc->bin = (uint8_t*)malloc(SC_W * SC_H); g_sc->integ = (uint32_t*)malloc((SC_W + 1) * (SC_H + 1) * 4);
  g_sc->lab = (uint16_t*)malloc(SC_W * SC_H * 2); g_sc->stack = (int32_t*)malloc(SC_W * SC_H * 4);
  static uint8_t fr[SC_W * SC_H];
  int fails = 0;
  // --net <vectors>: the network in C must give the trainer's own scores
  if (argc > 2 && !strcmp(argv[1], "--net")) {
    FILE* f = fopen(argv[2], "rb"); if (!f) return 2;
    static uint8_t x[64][256]; static float want[64][26];
    if (fread(x, 1, sizeof x, f) != sizeof x || fread(want, 1, sizeof want, f) != sizeof want) return 2;
    fclose(f); float worst = 0; int same = 0;
    for (int i = 0; i < 64; i++) { float lg[26]; scNet(x[i], lg); int a = 0, b = 0;
      for (int k = 0; k < 26; k++) { float d = lg[k] - want[i][k]; if (d < 0) d = -d; if (d > worst) worst = d; if (lg[k] > lg[a]) a = k; if (want[i][k] > want[i][b]) b = k; }
      same += a == b; }
    printf("network in C: %d of 64 letters agree with the trainer, largest score difference %.4f\n", same, worst);
    return same == 64 && worst < 0.05f ? 0 : 1;
  }
  // --boxes <pgm>: any picture; every box found, in reading order, with its best letters
  if (argc > 2 && !strcmp(argv[1], "--boxes")) {
    if (!loadPgm(argv[2], fr)) { printf("cannot read %s\n", argv[2]); return 2; }
    scThreshold(fr); scFindBoxes(); printf("%d boxes in %d rows:", g_sc->nbox, g_sc->nrows);
    int k = 0;
    for (int r = 0; r < g_sc->nrows; r++) { printf("  ");
      for (int c = 0; c < g_sc->rowN[r]; c++, k++) { scCell(k);
        if (g_sc->blank[k]) { printf("_"); continue; }
        uint32_t cost[26]; scLetterCosts(k, cost); int b = 0; for (int L = 1; L < 26; L++) if (cost[L] < cost[b]) b = L;
        printf("%c", 'A' + b);
        if (argc > 3) { char fn[64]; snprintf(fn, sizeof fn, "%s/cell%02d.pgm", argv[3], k); FILE* o = fopen(fn, "wb"); fprintf(o, "P5 16 16 255\n"); fwrite(g_sc->cell[k], 1, 256, o); fclose(o); }
      } }
    printf("\n"); return 0;
  }
  // --frame <pgm>: one part of 24 boxes, print what each box reads as (bench pictures)
  if (argc > 2 && !strcmp(argv[1], "--frame")) {
    if (!loadPgm(argv[2], fr)) { printf("cannot read %s\n", argv[2]); return 2; }
    scThreshold(fr); scFindBoxes(); printf("%d boxes in %d rows\n", g_sc->nbox, g_sc->nrows);
    if (g_sc->nbox != 24) return 1;
    for (int i = 0; i < 24; i++) scCell(i);
    for (int w = 0; w < 6; w++) { scPickWord(w, w * 4); printf("  row %d: boxes %s  word %-10s margin %u\n", w + 1, g_sc->reads[w], BIP39_WORDS[g_sc->words[w]], g_sc->margin[w]); }
    return 0;
  }
  // --pass <dir>: the passphrase card, 7 rows of 4, and the text it gives
  if (argc > 2 && !strcmp(argv[1], "--pass")) {
    char p[256], w[7][12]; snprintf(p, sizeof p, "%s/pass.txt", argv[2]); FILE* f = fopen(p, "r"); if (!f) return 2;
    for (int i = 0; i < 7; i++) if (fscanf(f, "%11s", w[i]) != 1) return 2;
    fclose(f); snprintf(p, sizeof p, "%s/pass.pgm", argv[2]); if (!loadPgm(p, fr)) return 2;
    static const int lay[7] = { 4, 4, 4, 4, 4, 4, 4 };
    scThreshold(fr); scFindBoxes(); int right = 0;
    if (!scLayoutOk(7, lay)) { printf("%s: %d boxes in %d rows, 0 of 7\n", argv[2], g_sc->nbox, g_sc->nrows); return 1; }
    for (int i = 0; i < 28; i++) scCell(i);
    int first = 0; for (int i = 0; i < 7; i++) { scPickWord(i, i * 4); first += !strcmp(BIP39_WORDS[g_sc->words[i]], w[i]); }
    const bool fits = scFixByCheck(); printf("read %d fits %d\n", first, (int)fits);
    for (int i = 0; i < 7; i++) {  right += !strcmp(BIP39_WORDS[g_sc->words[i]], w[i]) && !scRowEmpty(i * 4); }
    if (right == 7 && scCheckWord(g_sc->words) != g_sc->words[6]) { printf("the check word is not the card tool's\n"); return 1; }
    { int16_t o[7]; memcpy(o, g_sc->words, sizeof o); int miss = 0; for (int i = 0; i < 6; i++) for (int k = 1; k < 2048; k++) { o[i] = (int16_t)((g_sc->words[i] + k) % 2048); miss += scCheckWord(o) == o[6]; o[i] = g_sc->words[i]; }
      if (miss > 25) { printf("%d of 12282 wrong words pass the check word\n", miss); return 1; } }
    char got[101], full[128] = ""; for (int i = 0; i < 7; i++) { if (i) strcat(full, " "); strcat(full, w[i]); }
    bool same = scJoin(g_sc->words, 7, got, sizeof got) && !strcmp(got, full);
    for (int c = 0; c < 2; c++) g_sc->blank[c] = true;
    if (!scRowEmpty(0)) { printf("an empty row must not become a word\n"); return 1; }
    char tiny[20]; if (scJoin(g_sc->words, 7, tiny, sizeof tiny) || tiny[0]) { printf("a short buffer must be refused\n"); return 1; }
    int16_t none[7]; memcpy(none, g_sc->words, sizeof none); none[3] = -1; if (scJoin(none, 7, got, sizeof got) || got[0]) { printf("a missing word must be refused\n"); return 1; }
    printf("%s: %d of 7 words right, text %s\n", argv[2], right, same ? "right" : "WRONG"); return right == 7 && same ? 0 : 1;
  }
  char want[24][12]; FILE* wf; char p[256]; snprintf(p, sizeof p, "%s/words.txt", dir); wf = fopen(p, "r");
  for (int i = 0; i < 24; i++) if (fscanf(wf, "%11s", want[i]) != 1) return 2;
  fclose(wf);
  int right = 0;
  for (int part = 0; part < 4; part++) {
    char n[16]; snprintf(n, sizeof n, "seed%d", part);
    if (!grab(dir, n, fr, 24)) { fails++; for (int w = 0; w < 6; w++) g_sc->words[part * 6 + w] = -1; continue; }
    for (int i = 0; i < 24; i++) scCell(i);
    for (int w = 0; w < 6; w++) scPickWord(part * 6 + w, w * 4);
  }
  for (int i = 0; i < 24; i++) {
    const char* got = g_sc->words[i] >= 0 ? BIP39_WORDS[g_sc->words[i]] : "?";
    int ok = !strcmp(got, want[i]); right += ok;
    if (!ok) printf("  word %2d: read %-10s want %-10s margin %u\n", i + 1, got, want[i], g_sc->margin[i]);
  }
  int cs = scChecksum(g_sc->words, 24);
  printf("%s: %d of 24 words right, checksum %s, %d frames failed\n", dir, right, cs ? "OK" : "FAILED", fails);
  return right == 24 ? 0 : 1;
}
