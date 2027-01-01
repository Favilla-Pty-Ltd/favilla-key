// g++ -std=c++17 -Wall -fsanitize=address,undefined -Isrc harness/scan_wait/test.cpp -o /tmp/sw && /tmp/sw [frames.raw]
// The page while the camera starts: stays in its square, always moves, its corners are whole.
#define SCANWAIT_HOST
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include "scan_wait.h"
int main(int argc, char** argv) {
  FILE* f = argc > 1 ? fopen(argv[1], "wb") : nullptr; static uint16_t a[SCANWAIT_W][SCANWAIT_W], b[SCANWAIT_W][SCANWAIT_W]; int bad = 0;
  for (uint32_t t = 0; t < 3900; t += 40) {
    for (int y = 0; y < SCANWAIT_W; y++) scanWaitRow(a[y], y, t, 0, 0x2124, 0xDD48, 0xFF7C);
    if (t && !memcmp(a, b, sizeof a)) { bad++; printf("FAIL still at %u\n", t); }
    for (int i = 0; i < SCANWAIT_W; i++) for (int k : {0, SCANWAIT_W - 1}) if (i > 30 && i < SCANWAIT_W - 30 && (a[k][i] || a[i][k])) { bad++; printf("FAIL edge at %u\n", t); i = 999; break; }
    int arms = 0; for (int i = 0; i < SCANWAIT_W; i++) arms += a[i][i] == 0xDD48 || a[i][SCANWAIT_W - 1 - i] == 0xDD48; if (!arms) { bad++; printf("FAIL no corners at %u\n", t); }
    memcpy(b, a, sizeof a); if (f) fwrite(a, 2, SCANWAIT_W * SCANWAIT_W, f);
  }
  for (uint32_t t : {0u, 0xFFFFFFFFu, 1299u, 1300u}) for (int y = 0; y < SCANWAIT_W; y++) scanWaitRow(a[y], y, t, 0, 1, 2, 3);
  if (f) { fclose(f); }
  printf("scan wait: %s\n", bad ? "FAILED" : "all ok"); return bad != 0;
}
