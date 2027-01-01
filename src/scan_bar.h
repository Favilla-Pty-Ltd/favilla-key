// scan_bar.h - the progress bar while a code in parts is read (1 Jan 2027, the owner: make it feel more fluid).
//
// It was drawn with each camera picture, two or three times a second, and only at whole parts: with five parts it stood
// still, jumped, and the next page came at 80 percent. Now it has a task of its own, about 30 times a second:
//   - to what has been read it glides;
//   - between parts it goes on slowly, and never as far as a part that has not been read;
//   - at the last part it runs to the end before the next page (scanBarFinish).
#pragma once
#include <stdint.h>
#include <math.h>

#define SCANBAR_X 12
#define SCANBAR_W 216
#define SCANBAR_H 6
#define SCANBAR_Y 226      // in the black strip under the picture, 218 to 239

// Where the bar is after dt ms. 0 to 1, never back.
static float scanBarStep(float pos, int got, int total, bool done, float dt) {
  if (total <= 0) return pos;
  if (got > total) got = total;
  const float at = done ? 1.0f : (float)got / total;
  if (pos < at) { pos += (at - pos) * (1.0f - expf(-dt / (done ? 45.0f : 130.0f))) + 0.0001f * dt; return pos > at ? at : pos; }
  if (got >= total) return pos;
  const float far = at + 0.7f / total;                                   // most of the way to the next part, no further
  return pos < far ? pos + (far - pos) * (1.0f - expf(-dt / 1700.0f)) : pos;
}
static inline uint16_t scanBarMix(uint16_t a, uint16_t b, int k) {       // k 0 to 32
  const int r = (a >> 11) + (((b >> 11) - (a >> 11)) * k) / 32, g = (a >> 5 & 63) + (((b >> 5 & 63) - (a >> 5 & 63)) * k) / 32, c = (a & 31) + (((b & 31) - (a & 31)) * k) / 32;
  return (uint16_t)(r << 11 | g << 5 | c);
}
// One row of it: round ends, the front edge by parts of a pixel so that it slides, and a soft light that runs along the
// filled part. glow: where the light is, in pixels.
static void scanBarRow(uint16_t* out, int row, float pos, float glow, uint16_t ground, uint16_t track, uint16_t fill, uint16_t light) {
  static const float in[SCANBAR_H] = { 1.34f, 0.40f, 0.04f, 0.04f, 0.40f, 1.34f };   // a circle 6 across
  auto part = [](float v) { return v <= 0 ? 0 : v >= 1 ? 32 : (int)(v * 32); };
  const float front = pos * SCANBAR_W;
  for (int x = 0; x < SCANBAR_W; x++) {
    const int k = part(front - x - in[row]);                              // the front is round as well
    uint16_t c = fill;
    const float d = fabsf(x - glow); if (d < 26) c = scanBarMix(fill, light, (int)(16 * (1 - d / 26)));
    out[x] = scanBarMix(ground, scanBarMix(track, c, k), part(x < SCANBAR_W / 2 ? x + 1 - in[row] : SCANBAR_W - x - in[row]));
  }
}

#ifndef SCANBAR_HOST
static TaskHandle_t g_scanBarTask = nullptr;
static volatile bool g_scanBarDone = false, g_scanBarFull = false;
static float g_scanBarPos = 0;            // kept if the task has to start again in the middle of a scan
static void scanBarTaskFn(void*) {
  float pos = g_scanBarPos; const uint32_t pages = g_dispPages; uint32_t last = millis(); const uint32_t t0 = last; bool first = true;
  for (;;) {
    const uint32_t now = millis();
    pos = scanBarStep(pos, *(volatile int*)&g_airgapUrGot, *(volatile int*)&g_airgapUrTotal, g_scanBarDone, (float)(now - last)); last = now;
    const float glow = (float)((now - t0) % 1900) / 1900.0f * (SCANBAR_W + 120) - 60;
    DISP_LOCK();
    // Looked at with the screen held, so nothing lands on top of another page: the scan clears the flag before it goes,
    // and any page at all (an error, an approval) counts itself before it is drawn (dispPush).
    const bool on = pages == g_dispPages && *(volatile bool*)&g_airgapLivePreview && *(volatile int*)&g_airgapUrTotal > 0;
    if (on) {
      if (first) { tft.fillRect(0, 218, 240, 22, TFT_BLACK); first = false; }
      uint16_t row[SCANBAR_W];
      tft.startWrite(); tft.setAddrWindow(SCANBAR_X, SCANBAR_Y, SCANBAR_W, SCANBAR_H);
      for (int r = 0; r < SCANBAR_H; r++) {
        scanBarRow(row, r, pos, glow, TFT_BLACK, C_EB_LINE, C_EB_BRASS, C_EB_INK);
        for (int x = 0; x < SCANBAR_W; x++) row[x] = (uint16_t)(row[x] >> 8 | row[x] << 8);
        tft.pushPixels(row, SCANBAR_W);
      }
      tft.endWrite();
    }
    DISP_UNLOCK();
    if (!on) break;
    g_scanBarPos = pos;
    if (pos >= 0.999f) g_scanBarFull = true;
    vTaskDelay(pdMS_TO_TICKS(30));
  }
  g_scanBarTask = nullptr;
  vTaskDelete(nullptr);
}
// With every preview picture. True while the task draws the strip, so the picture leaves it alone.
static bool scanBarRuns() {
  if (g_airgapUrTotal <= 0) g_scanBarPos = 0;   // a new scan
  if (!g_scanBarTask && g_airgapUrTotal > 0) {
    g_scanBarDone = false; g_scanBarFull = false;
    if (xTaskCreatePinnedToCore(scanBarTaskFn, "scanBar", 3072, nullptr, 2, &g_scanBarTask, 1) != pdPASS) g_scanBarTask = nullptr;   // over the scan's own work, 1 ms in 30
  }
  return g_scanBarTask != nullptr;
}
// The last part is in: to the end, a quarter of a second at most, before the page goes.
static void scanBarFinish() {
  if (!g_scanBarTask || !g_airgapLivePreview) return;
  g_scanBarDone = true;
  for (const uint32_t t0 = millis(); millis() - t0 < 260 && g_scanBarTask && !g_scanBarFull; ) { esp_task_wdt_reset(); delay(10); }
}
#endif
