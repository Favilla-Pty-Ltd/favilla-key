// g++ -std=c++17 -Wall -fsanitize=address,undefined -DCAM5640_HOST -Isrc harness/camera/test.cpp -o /tmp/cam && /tmp/cam
// The lens numbers, the sharpness measure and the focus search (src/cam5640.h), on a made-up lens.
#include "cam5640.h"
#include <cmath>
#include <cstdio>
#include <vector>
#define T(c, w) do { if (!(c)) { printf("FAIL %s\n", w); return 1; } } while (0)
typedef std::vector<uint8_t> Pic;
static Pic blurred(int r, int gain, int off) {   // a page of squares, out of focus by r
  const int W = 320, H = 240; Pic a(W * H), t(W * H), o(W * H);
  for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) a[y * W + x] = ((x / 6 * 7 + y / 6 * 13) % 5 < 2) ? 20 : 220;
  for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) { int s = 0, n = 0; for (int k = -r; k <= r; k++) if (x + k >= 0 && x + k < W) { s += a[y * W + x + k]; n++; } t[y * W + x] = s / n; }
  for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) { int s = 0, n = 0; for (int k = -r; k <= r; k++) if (y + k >= 0 && y + k < H) { s += t[(y + k) * W + x]; n++; } o[y * W + x] = (uint8_t)(s / n * gain / 100 + off); }
  return o; }
int main() {
  for (int f = 0; f <= 1000; f++) T(((cam5640Reg3603(f) & 0x3F) << 4 | cam5640Reg3602(f) >> 4) == f && !(cam5640Reg3603(f) & 0x80), "position to registers, the coil never powered down");
  T(cam5640Reg3603(5000) == cam5640Reg3603(1000) && cam5640Reg3602(-5) == cam5640Reg3602(0), "held in range");
  for (int a = 0; a <= 1000; a += 7) for (int b = -20; b <= 1020; b += 13) {   // the lens glides: small steps, one register each, and it arrives
    const int to = b < 0 ? 0 : b > 1000 ? 1000 : b; int at = a, n = 0;
    for (int x; (x = cam5640Next(at, b)) != at; at = x, n++) { T(std::abs(x - at) <= 16 && x >= 0 && x <= 1007 && n < 70, "small steps"); T((cam5640Reg3603(x) != cam5640Reg3603(at)) != (cam5640Reg3602(x) != cam5640Reg3602(at)), "one register a step"); }
    T(at == to, "it arrives"); }
  uint32_t last = ~0u; for (int r = 0; r < 8; r++) { const uint32_t s = camSharp(blurred(r, 100, 0).data(), 320, 240); T(s < last, "more blur, less sharp"); last = s; }
  const uint32_t a = camSharp(blurred(2, 100, 0).data(), 320, 240), b = camSharp(blurred(2, 50, 60).data(), 320, 240); T(a && std::abs((int)a - (int)b) * 10 < (int)a, "a dimmer picture is about as sharp");
  T(camSharp(Pic(320 * 240, 128).data(), 320, 240) == 0, "a blank wall is nothing");
  for (int want : { 0, 130, 375, 642, 990 }) { int n = 0; uint32_t best = 0; const int at = camFindFocus([&](int f) -> long { n++; return camSharp(blurred(std::abs(f - want) / 15, 100, 0).data(), 320, 240); }, &best); T(at >= 0 && std::abs(at - want) <= 15 && n <= 30 && best, "the search finds it"); }
  T(camFindFocus([](int) -> long { return 0; }) == -1 && camFindFocus([](int f) -> long { return f > 200 ? -1 : 5; }) == -1, "nothing in view, or stopped");
  Pic bars(320 * 240); for (int i = 0; i < 320 * 240; i++) bars[i] = (uint8_t)(i % 320 / 40 * 30 + 10);
  uint32_t bits[8]; T(camBarsBad(bars.data(), 320, 240, bits) == 0, "clean bars");
  for (int i = 0; i < 320 * 240; i++) bars[i] = (uint8_t)(235 - i % 320 / 40 * 31);
  T(camBarsBad(bars.data(), 320, 240, bits) == 0 && camBarsInOrder(bars.data() + 120 * 320, 320), "white to black");
  for (int shift = 40; shift <= 280; shift += 10) { Pic sh(320 * 240); for (int y = 0; y < 240; y++) for (int x = 0; x < 320; x++) sh[y * 320 + x] = bars[y * 320 + (x + shift) % 320];
    T(camBarsBad(sh.data(), 320, 240, bits) == 0 && !camBarsInOrder(sh.data() + 120 * 320, 320), "lines that start in the wrong place"); }
  { Pic sl(320 * 240); for (int y = 0; y < 240; y++) for (int x = 0; x < 320; x++) sl[y * 320 + x] = bars[(y * 320 + x + y * 3) % (320 * 240)]; T(camBarsBad(sl.data(), 320, 240, bits) > 20, "a picture that slants"); }
  { Pic mi(320 * 240); for (int i = 0; i < 320 * 240; i++) mi[i] = bars[i / 320 * 320 + 319 - i % 320]; T(camBarsInOrder(mi.data(), 320), "either way round"); }
  T(!camBarsInOrder(Pic(320, 90).data(), 320), "flat is not bars");
  Pic one = bars; uint32_t rnd = 1; for (auto& v : one) { rnd = rnd * 1664525 + 1013904223; if (rnd >> 30 == 0) v ^= 0x40; }
  T(camBarsBad(one.data(), 320, 240, bits) > 200 && bits[6] > 10000 && bits[6] > bits[5] * 20 && bits[6] > bits[7] * 20, "one bad data line is named");
  T(camBarsBad(Pic(320 * 240, 16).data(), 320, 240, bits) == 1000, "no bars is not clean");
  puts("camera: all ok"); }
