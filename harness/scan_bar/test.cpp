// g++ -std=c++17 -Wall -fsanitize=address,undefined -Isrc harness/scan_bar/test.cpp -o /tmp/sb && /tmp/sb [frames.raw]
// The scan's progress bar: smooth, never back, never as far as a part that has not been read.
#define SCANBAR_HOST
#include <cstdio>
#include "scan_bar.h"
static int bad = 0;
#define CHECK(c, what) do { if (!(c)) { bad++; printf("FAIL %s\n", what); } } while (0)
int main(int argc, char** argv) {
  // the owner's film: 5 parts, the count as it was read, ms from the first one
  const int when[] = { 0, 1000, 2500, 5000, 6500 }, got[] = { 0, 1, 3, 4, 5 };
  FILE* f = argc > 1 ? fopen(argv[1], "wb") : nullptr;
  float pos = 0, was = 0, most = 0; int still = 0, longest = 0;
  for (int t = 0; t <= 6800; t += 33) {
    int g = 0; for (int i = 0; i < 5; i++) if (t >= when[i]) g = got[i];
    pos = scanBarStep(pos, g, 5, g == 5, 33);
    CHECK(pos >= was, "never back"); CHECK(g == 5 || pos < (g + 1) / 5.0f, "not as far as an unread part");
    if (pos - was > most) most = pos - was;
    still = pos - was < 0.00005f && pos < 0.999f ? still + 33 : 0; if (still > longest) longest = still;
    was = pos;
    uint16_t row[SCANBAR_W]; for (int r = 0; r < SCANBAR_H; r++) { scanBarRow(row, r, pos, (t % 1900) / 1900.0f * 336 - 60, 0, 0x2965, 0xDD48, 0xFF7C); if (f) fwrite(row, 2, SCANBAR_W, f); }
  }
  CHECK(pos >= 0.999f, "full 300 ms after the last part"); CHECK(most < 0.12f, "no jump"); CHECK(longest < 100, "never stands still");
  for (int n = 1; n <= 40; n++) { float p = 0; for (int i = 0; i < 9000; i++) p = scanBarStep(p, n - 1, n, false, 33); CHECK(p < 1, "one part short is never full"); p = scanBarStep(p, n + 3, n, false, 5000); CHECK(p <= 1.0f, "never past the end"); }
  CHECK(scanBarStep(0.3f, 1, 0, false, 33) == 0.3f, "no total yet");
  if (f) fclose(f);
  printf("scan bar: %s, biggest step %.1f%%, longest still %d ms\n", bad ? "FAILED" : "all ok", most * 100, longest);
  return bad != 0;
}
