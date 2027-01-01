// scan_wait.h - what the screen does while the camera starts (1 Jan 2027, the owner: "something nicer than nothing").
//
// ENTER on SCAN left the menu standing for about three seconds, as if it had not been pressed. Now the page is there at
// once: a viewfinder with a small code in it, drawn by a line that runs down. When the first picture comes the viewfinder
// opens onto it (dispAirgapPreviewFrameRaw). The buttons' own task draws it, so it moves while the camera starts and no
// new memory is asked for just before the camera needs its one large block.
#pragma once
#include <stdint.h>
#include <math.h>

#define SCANWAIT_W 134                 // the square it is drawn in, in the middle of the screen
#define SCANWAIT_AT (120 - SCANWAIT_W / 2)
#define SCANWAIT_N 11                  // cells across
#define SCANWAIT_P 9                   // from one cell to the next
#define SCANWAIT_MS 1300               // one run of the line

static inline uint16_t scanWaitMix(uint16_t a, uint16_t b, float k) {
  if (k <= 0) return a;
  if (k >= 1) return b;
  const int q = (int)(k * 32);
  const int r = (a >> 11) + ((b >> 11) - (a >> 11)) * q / 32, g = (a >> 5 & 63) + ((b >> 5 & 63) - (a >> 5 & 63)) * q / 32, c = (a & 31) + ((b & 31) - (a & 31)) * q / 32;
  return (uint16_t)(r << 11 | g << 5 | c);
}
// The brackets of a square of half side h, in pixels from its middle: arms 22 long, 3 thick, round corners.
static bool scanWaitBracket(float dx, float dy, float h) {
  const float u = h - fabsf(dx), v = h - fabsf(dy), R = 8;             // from the outer edge inwards
  if (u < 0 || v < 0) return false;
  if (u < R && v < R) { const float d = sqrtf((R - u) * (R - u) + (R - v) * (R - v)); return d <= R && d > R - 3; }
  return (v < 3 && u <= 22) || (u < 3 && v <= 22);
}
// Is this cell part of the code of run n? Three corner squares as a real one has, the rest by chance; it is no code at all.
static bool scanWaitCell(int r, int c, uint32_t n) {
  auto corner = [&](int r0, int c0) { const int a = r - r0, b = c - c0; return a >= 0 && a < 3 && b >= 0 && b < 3 ? (a == 1 && b == 1 ? 0 : 1) : a >= -1 && a < 4 && b >= -1 && b < 4 ? 0 : -1; };
  for (int k = 0; k < 3; k++) { const int v = corner(k == 2 ? SCANWAIT_N - 3 : 0, k == 1 ? SCANWAIT_N - 3 : 0); if (v >= 0) return v; }
  uint32_t x = n * 2654435761u ^ (uint32_t)(r * 73 + c * 151 + 17) * 2246822519u; x ^= x >> 15; x *= 3266489917u; x ^= x >> 13;
  return x & 1;
}
static void scanWaitRow(uint16_t* out, int y, uint32_t t, uint16_t ground, uint16_t dim, uint16_t brass, uint16_t light) {
  const int g0 = (SCANWAIT_W - (SCANWAIT_N * SCANWAIT_P - 2)) / 2;
  const uint32_t run = t / SCANWAIT_MS; const float at = (float)(t % SCANWAIT_MS) / SCANWAIT_MS;
  const float line = g0 - 10 + at * (SCANWAIT_W - 2 * g0 + 20);          // from a little above the code to a little below
  const float h = 63 + 2 * sinf(t * 0.0042f);                            // the brackets breathe
  const int r = y >= g0 ? (y - g0) / SCANWAIT_P : -1; const bool inRow = r >= 0 && r < SCANWAIT_N && (y - g0) % SCANWAIT_P < 7;
  const bool past = inRow && line > g0 + r * SCANWAIT_P + 3;             // the line has drawn this row in this run
  const float age = past ? line - (g0 + r * SCANWAIT_P + 3) : line - (g0 + r * SCANWAIT_P + 3) + (SCANWAIT_W - 2 * g0 + 20);
  const float lit = expf(-age / 34);
  const float edge = at < 0.06f ? at / 0.06f : at > 0.94f ? (1 - at) / 0.06f : 1, near = (1 - fabsf(y - line) / 1.6f) * edge;
  for (int x = 0; x < SCANWAIT_W; x++) {
    uint16_t c = ground;
    const int q = x >= g0 ? (x - g0) / SCANWAIT_P : -1;
    if (inRow && q >= 0 && q < SCANWAIT_N && (x - g0) % SCANWAIT_P < 7 && (past || run) && scanWaitCell(r, q, past ? run : run - 1)) c = scanWaitMix(dim, brass, lit);
    if (near > 0) { const int m = x < SCANWAIT_W - 1 - x ? x : SCANWAIT_W - 1 - x; const float side = (m - 8) / 14.0f; c = scanWaitMix(c, light, near * (side < 0 ? 0 : side > 1 ? 1 : side)); }
    if (scanWaitBracket(x - (SCANWAIT_W - 1) / 2.0f, y - (SCANWAIT_W - 1) / 2.0f, h)) c = brass;
    out[x] = c;
  }
}

#ifndef SCANWAIT_HOST
static volatile bool g_scanWaitOn = false; static volatile uint32_t g_scanWaitPages = 0, g_scanWaitT0 = 0;
static void scanWaitDraw() {             // the screen is held
  static uint16_t row[SCANWAIT_W];
  tft.startWrite(); tft.setAddrWindow(SCANWAIT_AT, SCANWAIT_AT, SCANWAIT_W, SCANWAIT_W);
  const uint32_t t = millis() - g_scanWaitT0;
  for (int y = 0; y < SCANWAIT_W; y++) {
    scanWaitRow(row, y, t, C_BG, 0x2124, C_EB_BRASS, C_EB_INK);
    for (int x = 0; x < SCANWAIT_W; x++) row[x] = (uint16_t)(row[x] >> 8 | row[x] << 8);
    tft.pushPixels(row, SCANWAIT_W);
  }
  tft.endWrite();
}
// From the buttons' task, every 5 ms. Any other page ends it (dispPush counts them).
static void scanWaitTick() {
  static uint32_t last = 0;
  if (!g_scanWaitOn || millis() - last < 40) return;
  DISP_LOCK();
  if (g_scanWaitOn && g_scanWaitPages == g_dispPages) scanWaitDraw(); else g_scanWaitOn = false;
  DISP_UNLOCK();
  last = millis();
}
static void scanWaitEnd() { if (!g_scanWaitOn) return; DISP_LOCK(); g_scanWaitOn = false; DISP_UNLOCK(); }
// The page, at once. Then start the camera. title in capitals; hint: one line, what to point it at.
static void scanWaitBegin(const char* title, const char* hint) {
  scanWaitEnd();
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(title, 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  spr.drawString(hint, 120 - spr.textWidth(hint) / 2, 207); fEndHard();
  dispPush();
  g_scanWaitPages = g_dispPages; g_scanWaitT0 = millis(); g_scanWaitOn = true;
}
#endif
