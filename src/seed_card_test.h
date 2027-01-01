// ─────────────────────────────────────────────────────────────────────────────
// seed_card_test.h — read hand-printed seed words with the camera
//
// Two uses of one reader:
//   RESTORE (22 Dec 2026, the owner: "add a scan from words mode in restore"):
//     first-run Restore > SEED CARD. The words read are shown six at a time for
//     the owner to check and correct, must pass the BIP-39 checksum, and then go
//     down the same road as typed words (passphrase, fingerprint, npub). They are
//     never logged, the picture never leaves RAM, and every buffer that held a
//     picture, a letter or a word is wiped on every way out.
//   PASSPHRASE (1 Jan 2027): the same card with seven rows (tools/make_passphrase_card.py),
//     offered wherever the KEY asks for a passphrase. The seven words in full, one
//     space between, are the passphrase (scJoin). The seventh is a check word
//     (scCheckWord); the owner can hold to use seven words of their own. The same wipes, no log.
//   TEST (18 Dec 2026, bench builds, FAVILLA_BENCH_PROBES): Settings > Device >
//     Seed card test. Test words only: its frame save writes the picture to the log.
//     That save does not exist on the restore path.
//
// The card (tools/make_seed_card.py) has a row of 4 boxes per word, filled in
// BLOCK CAPITALS with the first 4 letters (a 3-letter word leaves box 4 empty).
// No teaching: a small network trained on NIST's handwritten capital letters
// reads each box (seed_card_net.h), and the word list does the spelling correction.
//
// Image path, on a 640x480 grayscale frame (the QR scan's is 320x240):
//   adaptive threshold (integral image) -> connected components -> square,
//   hollow ones with ink on all four edges are boxes -> rows by y, boxes by x ->
//   each box's inside, cut to ink by its own paper level, cropped and scaled to
//   16x16 -> the network's score for each letter -> per-word sum over the 2048 words.
// ─────────────────────────────────────────────────────────────────────────────
#ifndef FAVILLA_SEED_CARD_TEST_H
#define FAVILLA_SEED_CARD_TEST_H

#include "seed_card_core.h"
#define SC_NS "seedcard"

static bool scAlloc() {
  if (g_sc) return true;
  g_sc = (ScState*)heap_caps_calloc(1, sizeof(ScState), MALLOC_CAP_SPIRAM);
  if (!g_sc) return false;
  g_sc->bin   = (uint8_t*) heap_caps_malloc(SC_W * SC_H, MALLOC_CAP_SPIRAM);
  g_sc->integ = (uint32_t*)heap_caps_malloc((SC_W + 1) * (SC_H + 1) * 4, MALLOC_CAP_SPIRAM);
  g_sc->lab   = (uint16_t*)heap_caps_malloc(SC_W * SC_H * 2, MALLOC_CAP_SPIRAM);
  g_sc->stack = (int32_t*) heap_caps_malloc(SC_W * SC_H * 4, MALLOC_CAP_SPIRAM);
  return g_sc->bin && g_sc->integ && g_sc->lab && g_sc->stack;
}
static void scFree() {
  if (!g_sc) return;
  mbedtls_platform_zeroize(g_sc->words, sizeof g_sc->words);
  if (g_sc->bin) { mbedtls_platform_zeroize(g_sc->bin, SC_W * SC_H); heap_caps_free(g_sc->bin); }
  // each of these held the picture or a letter's ink at some point
  if (g_sc->integ) { mbedtls_platform_zeroize(g_sc->integ, (SC_W + 1) * (SC_H + 1) * 4); heap_caps_free(g_sc->integ); }
  if (g_sc->lab)   { mbedtls_platform_zeroize(g_sc->lab, SC_W * SC_H * 2); heap_caps_free(g_sc->lab); }
  if (g_sc->stack) { mbedtls_platform_zeroize(g_sc->stack, SC_W * SC_H * 4); heap_caps_free(g_sc->stack); }
  mbedtls_platform_zeroize(g_sc, sizeof(ScState));
  heap_caps_free(g_sc); g_sc = nullptr;
}
// ── Screen ───────────────────────────────────────────────────────────────────
static void scDrawFrame(const uint8_t* g, const char* top, const char* bottom, bool boxes) {
  // the upright 240x320 frame into 135x180 at (52, 30), stretched so the darkest
  // part is black and the brightest white (display only: reading uses the frame)
  int lo = 255, hi = 0;
  for (int i = 0; i < SC_W * SC_H; i += 37) { if (g[i] < lo) lo = g[i]; if (g[i] > hi) hi = g[i]; }
  int span = hi - lo < 16 ? 16 : hi - lo;
  spr.fillRect(0, 30, 240, 180, C_BG);
  for (int y = 0; y < 180; y++) {
    const uint8_t* row = g + (y * SC_H / 180) * SC_W;
    for (int x = 0; x < 135; x++) {
      int v = (row[x * SC_W / 135] - lo) * 255 / span; v = v < 0 ? 0 : v > 255 ? 255 : v;
      spr.drawPixel(52 + x, 30 + y, spr.color565(v, v, v));
    }
  }
  if (boxes) for (int i = 0; i < g_sc->nbox; i++) {
    const ScBox& b = g_sc->box[i];
    spr.drawRect(52 + b.x0 * 135 / SC_W, 30 + b.y0 * 180 / SC_H, (b.x1 - b.x0) * 135 / SC_W + 1, (b.y1 - b.y0) * 180 / SC_H + 1, C_GREEN);
  }
  spr.fillRect(0, 0, 240, 30, C_BG); spr.fillRect(0, 210, 240, 30, C_BG);
  fSet(F_BODY); spr.setTextColor(C_EB_INK); fDrawCentre(top, 120, 8);
  spr.setTextColor(C_EB_GREY); fDrawCentre(bottom, 120, 216); fEnd();
}
// The camera's 320x240 frame turned upright, the same way the QR preview turns
// it: screen x is the sensor row, screen y runs back along the sensor column.
static void scUpright(const uint8_t* cam, uint8_t* out) {
  for (int dy = 0; dy < SC_H; dy++) for (int dx = 0; dx < SC_W; dx++) out[dy * SC_W + dx] = cam[dx * SC_H + (SC_H - 1 - dy)];   // the camera frame is SC_H wide, SC_W tall
}
static void scMessage(const char* title, const char* l1, const char* l2, const char* l3) {
  spr.fillSprite(C_BG); uiHeader(title, C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_EB_INK); if (l1) fDrawCentre(l1, 120, 70);
  spr.setTextColor(C_EB_GREY); if (l2) fDrawCentre(l2, 120, 100); if (l3) fDrawCentre(l3, 120, 122); fEnd();
  uiCornerAnswers("BACK", "ENTER"); dispPush();
}
static int scWaitKey() {   // 2 = ENTER, 4 = BACK, 1/3 = scroll
  drainButtonsAfterTransition();
  for (;;) { esp_task_wdt_reset(); delay(15);
    if (btn2.isPressed()) return 2; if (btn4.isPressed()) return 4; if (btn1.isPressed()) return 1; if (btn3.isPressed()) return 3; }
}

// The camera is tuned for QR codes on bright phone screens (fixed exposure 40,
// no gain: camApplySensorTuning). Paper under room light needs far more, so the
// test lets the sensor run its own exposure and gain, and puts the QR tuning
// back when it closes.
static bool g_scHalf = false;   // the 640x480 picture did not arrive: 320x240 frames, doubled
static int g_scAe = -1;   // exposure level -2..+2, set with the scroll buttons on the preview
static void scApplyAe() {
  sensor_t* s = esp_camera_sensor_get(); if (!s) return;
  if (s->set_ae_level) s->set_ae_level(s, g_scAe);
}
static void scCamForPaper() {
  sensor_t* s = esp_camera_sensor_get(); if (!s) return;
  if (s->set_exposure_ctrl) s->set_exposure_ctrl(s, 1);
  if (s->set_aec2)          s->set_aec2(s, 1);
  if (s->set_gain_ctrl)     s->set_gain_ctrl(s, 1);
  if (s->set_gainceiling)   s->set_gainceiling(s, (gainceiling_t)1);   // up to 4x
  if (s->set_brightness)    s->set_brightness(s, 0);
  scApplyAe();
  // No sensor zoom: the OV2640's window path (set_res_raw) resets the PLL and
  // the PCLK /2 the firmware relies on, and the DMA overflows (FB-OVF, the
  // preview freezes, then SCCB writes fail). Bench 18 Dec 2026, same as the QR
  // scan zoom on 14 Sep. Full field only.
  for (int i = 0; i < 6; i++) { camera_fb_t* f = esp_camera_fb_get(); if (f) esp_camera_fb_return(f); delay(40); }   // let it settle
}

// The restore path's page around the picture: what to scan, and either the
// answers in the corners or one line under it.
static void scRealDraw(const uint8_t* g, const char* top, const char* msg, bool boxes) {
  scDrawFrame(g, "", "", boxes);
  uiTrackLabel(top, 120, 11, C_EB_BRASS);
  if (msg) { fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK); spr.drawString(msg, 120 - spr.textWidth(msg) / 2, 217); fEndHard(); }
  else uiCornerAnswers("BACK", "READ");
}
// Live preview until ENTER (capture into out) or BACK. true = captured.
static bool scCapture(uint8_t* out, const char* top) {
  drainButtonsAfterTransition();
  uint32_t lastGood = millis(); bool told = false;
  for (;;) {
    esp_task_wdt_reset();
    if (btn4.isPressed()) return false;
    if (!told && millis() - lastGood > 3000) {   // no whole picture for 3 s: say so instead of a frozen page
      told = true; LOG_BOOT("[SEEDCARD] no whole picture for 3 s (%s)\n", g_scHalf ? "320x240" : "640x480");
      scMessage("SEED CARD", "No picture from the camera", "Restart the KEY and try again.", "BACK to leave");
    }
    // scroll buttons: lighter / darker, on the preview itself
    // (restore uses the same two buttons)
    if (btn3.isPressed() && g_scAe < 2)  { g_scAe++; scApplyAe(); LOG_BOOT("[SEEDCARD] exposure %+d\n", g_scAe); }
    if (btn1.isPressed() && g_scAe > -2) { g_scAe--; scApplyAe(); LOG_BOOT("[SEEDCARD] exposure %+d\n", g_scAe); }
    camera_fb_t* fb = esp_camera_fb_get();
    if (!fb) { delay(10); continue; }
    const size_t cw = g_scHalf ? 320 : SC_H, chh = g_scHalf ? 240 : SC_W;
    if (fb->format != PIXFORMAT_GRAYSCALE || fb->width != cw || fb->height != chh || fb->len != cw * chh) {
      static uint32_t lastSay = 0;
      if (millis() - lastSay > 1000) { lastSay = millis(); LOG_BOOT("[SEEDCARD] frame %ux%u len %u: not used\n", (unsigned)fb->width, (unsigned)fb->height, (unsigned)fb->len); }
      esp_camera_fb_return(fb); delay(10); continue;
    }
    lastGood = millis(); told = false;
    bool go = btn2.isPressed();
    if (g_scHalf) { for (int dy = 0; dy < SC_H; dy++) for (int dx = 0; dx < SC_W; dx++) out[dy * SC_W + dx] = fb->buf[(dx / 2) * 320 + (319 - dy / 2)]; }
    else scUpright(fb->buf, out);
    esp_camera_fb_return(fb);
    char hint[48]; snprintf(hint, sizeof hint, "%s  Light %+d  ENTER reads", g_scHalf ? "320" : "640", g_scAe);
    if (g_scReal) scRealDraw(out, top, go ? "Reading, hold on" : nullptr, false);
    else scDrawFrame(out, top, go ? "Reading..." : hint, false);
    dispPush();
    if (go) return true;
  }
}

#ifdef FAVILLA_BENCH_PROBES
// Capture one frame and find the part's layout: `rows` rows of `per[r]` boxes.
// 1 = ok, 0 = retry, -1 = stop.
static int scGrabBoxes(uint8_t* frame, const char* top, int rows, const int* per) {
  if (!scCapture(frame, top)) return -1;
  uint32_t t0 = millis();
  scThreshold(frame); scFindBoxes();
  bool ok = scLayoutOk(rows, per);
  int want = 0; for (int r = 0; r < rows; r++) want += per[r];
  LOG_BOOT("[SEEDCARD] %d boxes in %d rows (want %d in %d) %s, %lu ms\n", g_sc->nbox, g_sc->nrows, want, rows, ok ? "ok" : "wrong layout", (unsigned long)(millis() - t0));
  char bot[48];
  if (ok) snprintf(bot, sizeof bot, "%d boxes, %d rows. ENTER to use", g_sc->nbox, g_sc->nrows);
  else snprintf(bot, sizeof bot, "%d boxes, %d rows: want %d, %d. Retry", g_sc->nbox, g_sc->nrows, want, rows);
  scDrawFrame(frame, top, bot, true); dispPush();
  int k;
  for (;;) {
    k = scWaitKey();
    if (k != 1 && k != 3) break;   // either scroll button
    // Bench: a scroll button writes this frame to the log as base64 ([SCF] lines,
    // SC_W x SC_H grey), so a real card can be tuned on the host. Test words only.
    static const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // The pmv build has no USB serial: the log goes to a 16 KB ring that the
    // Favilla Serial page pulls. The frame is about 100 KB of text, so each
    // line waits until the page has caught up, or the ring would overwrite
    // lines before they are read. If the page stops pulling for 5 seconds,
    // the save gives up and says so.
    bool lost = false;
    auto pace = [&]() {
#if defined(FAVILLA_VCHAN)
      uint32_t t0 = millis();
      while (vchan::s_logW - vchan::s_logCur > vchan::LOG_CAP / 2) {
        esp_task_wdt_reset(); delay(10);
        if (millis() - t0 > 5000) { lost = true; return; }
      }
#else
      esp_task_wdt_reset(); delay(2);
#endif
    };
    scDrawFrame(frame, top, "Saving to the log, wait...", true); dispPush();
    LOG_BOOT("[SCF] begin %dx%d\n", SC_W, SC_H);
    char line[81]; int n = 0;
    for (int i = 0; i < SC_W * SC_H; i += 3) {
      uint32_t v = (uint32_t)frame[i] << 16 | (uint32_t)(i + 1 < SC_W * SC_H ? frame[i + 1] : 0) << 8 | (i + 2 < SC_W * SC_H ? frame[i + 2] : 0);
      line[n++] = B64[v >> 18 & 63]; line[n++] = B64[v >> 12 & 63]; line[n++] = B64[v >> 6 & 63]; line[n++] = B64[v & 63];
      if (n == 80) { pace(); if (lost) break; line[n] = 0; LOG_BOOT("[SCF] %s\n", line); n = 0; }
    }
    if (n && !lost) { pace(); line[n] = 0; LOG_BOOT("[SCF] %s\n", line); }
    if (lost) { LOG_BOOT("[SCF] lost\n"); scDrawFrame(frame, top, "Not saved: open the log page", true); dispPush(); continue; }
    LOG_BOOT("[SCF] end\n");
    scDrawFrame(frame, top, "Frame saved to the log", true); dispPush();
  }
  if (k == 4) return -1;
  return ok ? 1 : 0;
}

// ── Read ─────────────────────────────────────────────────────────────────────
static void scShowWords(int n) {
  bool ok = scChecksum(g_sc->words, n);
  int top = 0;
  for (;;) {
    spr.fillSprite(C_BG); uiHeader(ok ? "CHECKSUM OK" : "CHECKSUM FAILED", ok ? C_GREEN : C_RED);
    fSet(F_BODY);
    for (int i = 0; i < 6 && top + i < n; i++) {
      int r = top + i; char line[40];
      snprintf(line, sizeof line, "%2d  %s", r + 1, g_sc->words[r] >= 0 ? BIP39_WORDS[g_sc->words[r]] : "?");
      spr.setTextColor(C_EB_INK); spr.drawString(line, 16, 40 + i * 26);
      spr.setTextColor(C_EB_GREY); spr.drawString(g_sc->reads[r], 140, 40 + i * 26);   // what each box looked like
      // confidence: margin between the best and the next word
      uint16_t m = g_sc->margin[r]; uint16_t col = m > 3000 ? C_GREEN : m > 1200 ? C_EB_BRASS : C_RED;   // how far ahead of the next best word (the network's scores)
      spr.fillCircle(212, 48 + i * 26, 5, col);
    }
    fEnd();
    uiCornerAnswers("BACK", n > 6 ? "SCROLL" : "");
    dispPush();
    int k = scWaitKey();
    if (k == 4) break;
    if (k == 1 || k == 2) top = top + 6 < n ? top + 6 : 0;
    if (k == 3) top = top >= 6 ? top - 6 : 0;
  }
}
static void scRead(uint8_t* frame, int n) {
  for (int part = 0; part < n / 6; part++) {
    char top[40]; snprintf(top, sizeof top, "Seed card: words %d to %d", part * 6 + 1, part * 6 + 6);
    int r;
    static const int lay[6] = { 4, 4, 4, 4, 4, 4 };
    while ((r = scGrabBoxes(frame, top, 6, lay)) == 0) {}
    if (r < 0) return;
    for (int i = 0; i < 24; i++) scCell(i);
    for (int w = 0; w < 6; w++) scPickWord(part * 6 + w, w * 4);
  }
  scShowWords(n);
}

#endif // FAVILLA_BENCH_PROBES (the test's own pages; the test itself is at the end)

// ── Camera and memory, shared ────────────────────────────────────────────────
// One still picture, so the camera can run at 640x480 here (twice the pixels
// per pen stroke). The driver's picture buffer is sized when it starts, so
// let go of the 320x240 one and start again at VGA; the same on the way out.
static uint8_t* scOpen() {   // the frame, or null with the reason already shown
  uint8_t* frame = scAlloc() ? (uint8_t*)heap_caps_malloc(SC_W * SC_H, MALLOC_CAP_SPIRAM) : nullptr;
  if (!frame) { scFree(); dispError("No memory"); errorPause(); return nullptr; }
  // The OV5640 does not start at 640x480 here (bench, 1 Jan 2027: nearly every card scan said the camera did not wake,
  // waited for a press, then read at 320x240). So it is not asked to: the QR scan's own 320x240, as it stands. 400 drawn
  // passphrase cards at that size: 368 read right at first, 400 with the check word.
  g_scHalf = cam5640Seen();
  if (!g_scHalf) { cameraRelease(); g_camFrameSize = FRAMESIZE_VGA; }   // not running here (a menu page); lets go of a resident 320x240 driver if there is one
  pwrBoost(); camHoldWake();
  g_camQuiet = !g_scHalf; cameraStart(); g_camQuiet = false;
  // Does a whole 640x480 picture arrive? If not, fall back to the QR scan's
  // 320x240 and double it, so the reader can still be tried on this KEY.
  bool big = g_scHalf;   // nothing larger to wait for
  if (!g_scHalf && cameraRunning) for (int i = 0; i < 2 && !big; i++) {
    esp_task_wdt_reset(); camera_fb_t* f = esp_camera_fb_get();
    if (f) { big = f->len == (size_t)SC_W * SC_H; esp_camera_fb_return(f); }
  }
  LOG_BOOT("[SEEDCARD] 640x480 picture: %s\n", g_scHalf ? "not asked for, this camera reads at 320x240" : big ? "arriving" : "NOT arriving, falling back to 320x240 doubled");
  if (!big) {
    if (cameraRunning) cameraStop();
    cameraRelease(); g_camFrameSize = FRAMESIZE_QVGA; g_scHalf = true;
    camHoldWake(); cameraStart();
  }
  if (!cameraRunning) { g_camFrameSize = FRAMESIZE_QVGA; cameraRelease(); heap_caps_free(frame); scFree(); return nullptr; }
  scCamForPaper();
  return frame;
}
static void scClose(uint8_t* frame) {
  camApplySensorTuning(esp_camera_sensor_get());   // the QR scan's fixed exposure back for the next scan
  // The driver's own picture buffer holds the last picture and is freed below
  // without a wipe: note where it is, stop the camera, then clear it.
  uint8_t* last = nullptr; size_t lastN = 0;
  { camera_fb_t* f = esp_camera_fb_get(); if (f) { last = f->buf; lastN = f->len; esp_camera_fb_return(f); } }
  cameraStop();
  if (last) mbedtls_platform_zeroize(last, lastN);
  if (g_camFrameSize != FRAMESIZE_QVGA) cameraRelease();   // the VGA driver goes; the next scan starts a 320x240 one
  g_camFrameSize = FRAMESIZE_QVGA;
  mbedtls_platform_zeroize(frame, SC_W * SC_H); heap_caps_free(frame);
  scFree();
}

// ── Restore from a seed card, or a passphrase from its card ──────────────────
static bool g_scPass = false;      // the passphrase card: one side, seven rows
#define SC_PASS_WORDS 7
static const char* g_scUse = "USE IT";   // what ENTER does with the checked words
static int scRows() { return g_scPass ? SC_PASS_WORDS : 6; }
static void scSideName(char* t, size_t cap, int part) {
  if (g_scPass) snprintf(t, cap, "PASSPHRASE");
  else snprintf(t, cap, "WORDS %d TO %d", part * 6 + 1, part * 6 + 6);
}
static void scRealPage(const char* head, const char* l1, const char* l2, const char* l3, const char* no, const char* yes) {
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(g_scPass ? "PASSPHRASE CARD" : "SEED CARD", 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
  spr.drawString(head, 120 - spr.textWidth(head) / 2, 62);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  const char* l[3] = { l1, l2, l3 };
  for (int i = 0; i < 3; i++) if (l[i]) spr.drawString(l[i], 120 - spr.textWidth(l[i]) / 2, 104 + i * 20);
  fEndHard();
  if (yes) uiCornerAnswers(no, yes);
  dispPush();
}
// Scan one side (6 words, 7 on a passphrase card) into idx and margin. false = BACK.
static bool scRealScan(uint8_t* frame, int part, int n, int16_t* idx, uint16_t* margin) {
  static const int lay[SC_PASS_WORDS] = { 4, 4, 4, 4, 4, 4, 4 };
  const int rows = scRows(), want = rows * 4;
  char top[32]; scSideName(top, sizeof top, part);
  for (;;) {
    if (!scCapture(frame, top)) return false;
    scThreshold(frame); scFindBoxes();
    if (!scLayoutOk(rows, lay)) {
      char m[40];
      if (g_scPass && g_sc->nbox == 24 && g_sc->nrows == 6) snprintf(m, sizeof m, "6 rows: is this a seed card?");
      else if (g_sc->nbox == want) snprintf(m, sizeof m, "Hold it straighter and try again");
      else snprintf(m, sizeof m, "Saw %d of %d boxes, try again", g_sc->nbox > want ? want : g_sc->nbox, want);
      if (g_sc->nbox > want) snprintf(m, sizeof m, g_scPass ? "More than one card in view" : "More than one side in view");
      LOG_BOOT("[SEEDCARD] %d boxes in %d rows, not used\n", g_sc->nbox, g_sc->nrows);
      scRealDraw(frame, top, m, true); dispPush();
      const uint32_t t0 = millis(); while (millis() - t0 < 1800) { esp_task_wdt_reset(); delay(20); }
      clearButtonPending();
      continue;
    }
    for (int i = 0; i < want; i++) { esp_task_wdt_reset(); scCell(i); }
    for (int w = 0; w < rows; w++) { esp_task_wdt_reset(); scPickWord(w, w * 4); idx[part * 6 + w] = g_sc->words[w]; margin[part * 6 + w] = g_sc->margin[w]; }
    if (g_scPass) {   // one side only. A word made up for an empty row must not pass for one that was read: the owner fixes it
      if (scFixByCheck()) for (int w = 0; w < rows; w++) { idx[w] = g_sc->words[w]; margin[w] = g_sc->margin[w]; }
      for (int w = 0; w < rows; w++) if (scRowEmpty(w * 4)) { idx[w] = -1; margin[w] = 0; }
      return true;
    }
    // A side scanned twice (the card not turned over) reads as the same six words.
    for (int q = 0; q < n / 6; q++) if (q != part) {
      int same = 0; for (int w = 0; w < 6; w++) same += idx[q * 6 + w] >= 0 && idx[q * 6 + w] == idx[part * 6 + w];
      if (same < 5) continue;
      for (int w = 0; w < 6; w++) idx[part * 6 + w] = -1;
      char a[40], b[40]; snprintf(a, sizeof a, "This reads as words %d to %d again.", q * 6 + 1, q * 6 + 6); snprintf(b, sizeof b, "Show words %d to %d.", part * 6 + 1, part * 6 + 6);
      scRealPage("Same side twice", a, b, nullptr, "BACK", "SCAN");
      if (scWaitKey() == 4) return false;
      goto again;
    }
    return true;
again:;
  }
}
// One side's words to check. 1 = right, go on; 0 = scan this side again.
static int scRealReview(int part, int n, int16_t* idx, uint16_t* margin) {
  const int rows = scRows(), pitch = rows > 6 ? 23 : 27;   // seven rows sit closer
  int sel = -1;   // none: ENTER goes on
  for (;;) {
    fEnd(); spr.fillSprite(C_BG);
    { char t[32]; scSideName(t, sizeof t, part); uiTrackLabel(t, 120, 11, C_EB_BRASS); }
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    { const char* h = sel < 0 ? "Check every word. Scroll to fix one." : "FIX opens the word."; spr.drawString(h, 120 - spr.textWidth(h) / 2, 30); }
    for (int i = 0; i < rows; i++) {
      const int k = part * 6 + i, y = 51 + i * pitch; char num[4]; snprintf(num, sizeof num, "%d", k + 1);
      fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
      spr.drawString(num, 44 - spr.textWidth(num), y + 5);
      if (margin[k] < 3000) { spr.setTextColor(C_EB_BRASS); spr.drawString("not sure", 228 - spr.textWidth("not sure"), y + 5); }   // the next best word was close
      fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(sel < 0 || sel == i ? C_EB_INK : C_EB_GREY);
      spr.drawString(idx[k] >= 0 ? BIP39_WORDS[idx[k]] : "?", 58, y);
      if (sel == i) spr.fillRect(12, y, 2, 20, C_EB_BRASS);
    }
    fEndHard();
    uiCornerAnswers("RESCAN", sel >= 0 ? "FIX" : g_scPass ? g_scUse : "NEXT");
    dispPush();
    const int key = scWaitKey();
    if (key == 4) return 0;
    if (key == 1) sel = sel == rows - 1 ? -1 : sel + 1;
    else if (key == 3) sel = sel == -1 ? rows - 1 : sel - 1;
    else if (sel < 0) return 1;
    else {
      const int k = part * 6 + sel; char w[12] = {0};
      g_wordTitle = g_scPass ? "PASSPHRASE" : "RESTORE SEED";
      const bool got = enterOneWord(k + 1, n, w);
      g_wordTitle = "RESTORE SEED";
      if (got) for (int i = 0; i < 2048; i++) if (!strcmp(BIP39_WORDS[i], w)) { idx[k] = (int16_t)i; margin[k] = 65535; break; }   // the owner's word: sure
      mbedtls_platform_zeroize(w, sizeof w);
      sel = -1;
    }
  }
}
// n = 12 or 24. true: out holds the words, seen by the owner and with a right checksum.
static bool scRestoreFromCard(int n, char out[24][12]) {
  scRealPage("Scan your words", "Lay the card flat, in good light.", "All 24 boxes of one side in view.", "ENTER reads it.", "BACK", "START");
  if (scWaitKey() != 2) return false;
  scRealPage("Starting the camera", cam5640Seen() ? "A moment." : "This can take 20 seconds.", nullptr, nullptr, nullptr, nullptr);
  int16_t idx[24]; uint16_t margin[24]; bool have[4] = {}; bool ok = false;
  for (int i = 0; i < 24; i++) { idx[i] = -1; margin[i] = 0; }
  uint8_t* frame = scOpen();
  if (!frame) return false;
  g_scReal = true;
  for (int part = 0; part >= 0;) {
    if (!have[part]) {
      if (!scRealScan(frame, part, n, idx, margin)) { part--; continue; }   // BACK: the side before, or out
      have[part] = true;
    }
    if (!scRealReview(part, n, idx, margin)) { have[part] = false; for (int w = 0; w < 6; w++) idx[part * 6 + w] = -1; continue; }
    if (++part < n / 6) continue;
    bool full = true; for (int i = 0; i < n; i++) full = full && idx[i] >= 0;
    if (full && scChecksum(idx, n)) { ok = true; break; }
    LOG_BOOT("[SEEDCARD] restore: checksum wrong\n");
    scRealPage("A word is wrong", "These words do not fit together.", "Check them against the card again,", "the ones marked not sure first.", "STOP", "CHECK");
    if (scWaitKey() == 4) break;
    part = 0;
  }
  if (ok) for (int i = 0; i < n; i++) { strncpy(out[i], BIP39_WORDS[idx[i]], 11); out[i][11] = 0; }
  mbedtls_platform_zeroize(idx, sizeof idx); mbedtls_platform_zeroize(margin, sizeof margin);
  scRealPage(ok ? "Words read" : "Stopped", "Clearing the pictures.", nullptr, nullptr, nullptr, nullptr);
  scClose(frame);
  g_scReal = false;
  clearButtonPending();
  return ok;
}

// A passphrase from its card. true: out holds it, every word seen by the owner.
// A wrong word would be a different wallet with no warning, so a word that could
// not be read must be fixed, and a check word that does not fit is said. Seven
// words of the owner's own are still a passphrase: a hold uses them.
static bool scPassFromCard(char* out, size_t cap, const char* use) {
  if (cap) out[0] = 0;
  g_scPass = true; g_scUse = use;
  struct Off { ~Off() { g_scPass = false; g_scReal = false; g_scUse = "USE IT"; } } _off;
  scRealPage("Scan your card", "Lay the card flat, in good light.", "All 28 boxes in view.", "ENTER reads it.", "BACK", "START");
  if (scWaitKey() != 2) return false;
  scRealPage("Starting the camera", cam5640Seen() ? "A moment." : "This can take 20 seconds.", nullptr, nullptr, nullptr, nullptr);
  int16_t idx[24]; uint16_t margin[24]; bool ok = false;
  for (int i = 0; i < 24; i++) { idx[i] = -1; margin[i] = 0; }
  uint8_t* frame = scOpen();
  if (!frame) return false;
  g_scReal = true;
  while (!ok && scRealScan(frame, 0, SC_PASS_WORDS, idx, margin)) {
    while (scRealReview(0, SC_PASS_WORDS, idx, margin)) {
      if ((ok = scJoin(idx, SC_PASS_WORDS, out, cap))) {
        if (scCheckWord(idx) == idx[6]) break;
        ok = ppNotice("Check word", "The check word does not fit.", "One word is probably wrong.", "Hold only if you chose", "all 7 words yourself.", nullptr, "HOLD TO USE ANYWAY", true);
        if (ok) break;
        mbedtls_platform_zeroize(out, cap);
        continue;   // BACK: the words again
      }
      scRealPage("A word is missing", "Fix the word marked ?", nullptr, nullptr, "BACK", "CHECK");
      scWaitKey();
    }
  }
  mbedtls_platform_zeroize(idx, sizeof idx); mbedtls_platform_zeroize(margin, sizeof margin);
  scRealPage(ok ? "Words read" : "Stopped", "Clearing the pictures.", nullptr, nullptr, nullptr, nullptr);
  scClose(frame);
  LOG_BOOT("[SEEDCARD] passphrase card: %s\n", ok ? "read" : "stopped");
  clearButtonPending();
  return ok;
}

#ifdef FAVILLA_BENCH_PROBES
static void runSeedCardTest() {
  scMessage("SEED CARD", "Test words only", "Never scan your real words.", "ENTER to start");
  if (scWaitKey() != 2) return;
  { Preferences p; if (p.begin(SC_NS, false)) { p.clear(); p.end(); } }   // the taught samples of the first version: gone, the reader needs none
  scMessage("SEED CARD", "Starting the camera", cam5640Seen() ? "A moment." : "This can take 20 seconds.", nullptr);
  g_scReal = false;
  uint8_t* frame = scOpen();
  if (!frame) return;
  static const char* items[] = { "Read 12 words", "Read 24 words", "Passphrase card" };
  static const char* descs[] = { "Two parts of 6", "Four parts of 6", "7 words, as the KEY asks" };
  for (;;) {
    int pick = msPickFrom("Seed card", items, 3, descs);
    if (pick < 0) break;
    if (pick == 2) {   // the real pages, start to finish, with nothing done with the answer
      scClose(frame);
      char pass[PP_MAX + 1] = {0}, l[40]; const bool got = scPassFromCard(pass, sizeof pass);
      snprintf(l, sizeof l, "%d characters, spaces counted", (int)strlen(pass)); mbedtls_platform_zeroize(pass, sizeof pass);
      if (got) { scMessage("PASSPHRASE CARD", "It was read", l, "Not used and not kept."); scWaitKey(); }
      frame = scOpen(); if (!frame) return;
      continue;
    }
    scRead(frame, pick == 0 ? 12 : 24);
    drainButtonsAfterTransition();
  }
  scClose(frame);
}
#endif // FAVILLA_BENCH_PROBES
#endif // FAVILLA_SEED_CARD_TEST_H
