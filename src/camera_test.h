// camera_test.h - Settings > Device > Advanced > Camera test (NOSTR mode) (bench builds only, 1 Jan 2027): live picture, which sensor is
// fitted, how sharp it is, how many pictures a second, and whether a QR code in view reads. For trying the OV5640
// (cam5640.h) against the OV2640 on the same page. Reads nothing into the KEY: a code's text is thrown away.
#pragma once
#ifdef FAVILLA_BENCH_PROBES
struct CamTest { struct quirc* q = nullptr; struct quirc_code* code = nullptr; struct quirc_data* data = nullptr; uint8_t* pic = nullptr; bool flip = false; uint32_t okAt = 0, mirAt = 0, t0 = 0, n = 0, fps10 = 0, waitMs = 0, waits = 0; };
static bool ctGrab(CamTest& c) {   // one whole fresh 320x240 picture into c.pic
  for (int i = 0; i < 6; i++) {
    esp_task_wdt_reset(); const uint32_t w0 = millis(); camera_fb_t* f = esp_camera_fb_get(); c.waitMs += millis() - w0; c.waits++; if (!f) return false;   // it has already waited 4 s
    const bool ok = f->format == PIXFORMAT_GRAYSCALE && f->width == 320 && f->height == 240 && f->len == 320u * 240u;
    if (ok) memcpy(c.pic, f->buf, 320 * 240);
    esp_camera_fb_return(f);
    if (ok) { c.n++; const uint32_t now = millis(); if (now - c.t0 >= 2000) { c.fps10 = c.n * 10000 / (now - c.t0); c.n = 0; c.t0 = now; } return true; }
  }
  return false;
}
static void ctRead(CamTest& c) {   // every other picture is tried mirrored: a mirrored code never reads as it is
  c.flip = !c.flip;
  uint8_t* b = quirc_begin(c.q, nullptr, nullptr); if (!b) return;
  if (!c.flip) memcpy(b, c.pic, 320 * 240); else for (int y = 0; y < 240; y++) for (int x = 0; x < 320; x++) b[y * 320 + x] = c.pic[y * 320 + 319 - x];
  quirc_end(c.q);
  for (int i = 0, k = quirc_count(c.q); i < k; i++) { quirc_extract(c.q, i, c.code); if (quirc_decode(c.code, c.data) == QUIRC_SUCCESS) { (c.flip ? c.mirAt : c.okAt) = millis(); break; } }
  mbedtls_platform_zeroize(c.data, sizeof(struct quirc_data));
}
static void ctDraw(CamTest& c, bool is56, const char* busy) {
  int lo = 255, hi = 0; for (int i = 0; i < 320 * 240; i += 37) { if (c.pic[i] < lo) lo = c.pic[i]; if (c.pic[i] > hi) hi = c.pic[i]; }
  const int span = hi - lo < 16 ? 16 : hi - lo;
  spr.fillSprite(C_BG);
  for (int y = 0; y < 160; y++) for (int x = 0; x < 120; x++) {   // turned upright as the QR preview turns it, half size
    int v = (c.pic[x * 2 * 320 + 319 - y * 2] - lo) * 255 / span; v = v < 0 ? 0 : v > 255 ? 255 : v; spr.drawPixel(60 + x, 44 + y, spr.color565(v, v, v));
  }
  char l[48]; snprintf(l, sizeof l, is56 ? "OV5640  FOCUS %d" : "OV2640  FIXED FOCUS", g_cam56.focus); uiTrackLabel(l, 120, 11, C_EB_BRASS);
  const uint32_t now = millis(); const bool ok = c.okAt && now - c.okAt < 1500, mir = !ok && c.mirAt && now - c.mirAt < 1500;
  if (busy) snprintf(l, sizeof l, "%s", busy); else snprintf(l, sizeof l, "Sharp %lu   %lu.%lu a second", (unsigned long)camSharp(c.pic, 320, 240), (unsigned long)c.fps10 / 10, (unsigned long)c.fps10 % 10);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK); spr.drawString(l, 120 - spr.textWidth(l) / 2, 27);
  if (ok || mir) { const char* m = ok ? "QR READS" : "MIRRORED"; spr.setTextColor(ok ? C_GREEN : C_RED); spr.drawString(m, 120 - spr.textWidth(m) / 2, 207); }
  fEndHard();
  uiCornerAnswers(busy ? "STOP" : "BACK", busy ? "" : is56 ? "AUTO" : ""); dispPush();
}
// The sixteen signal settings tried on the sensor's own test bars; the cleanest is kept. True when one is clean.
static bool ctSignal(CamTest& c, sensor_t* s) {
  uint32_t best = 1001; uint8_t at = g_cam56.sig; const uint8_t was = g_cam56.sig; bool stopped = false;
  s->set_reg(s, 0x503D, 0xFF, 0x80);
  for (uint8_t g = 0; g < CAM5640_SIGS && !stopped; g++) {
    const uint8_t sig = g ^ CAM5640_SIG_FIRST;   // the likeliest first
    char l[32]; snprintf(l, sizeof l, "Checking the signal, %u of %u", g + 1, CAM5640_SIGS); scMessage("CAMERA TEST", l, nullptr, nullptr);
    cam5640Signal(s, sig, 0); delay(300);
    uint32_t bits[8] = {}, bad = 1000; bool got = ctGrab(c) && ctGrab(c) && ctGrab(c);   // the first may be half old, half new
    if (got) bad = camBarsBad(c.pic, 320, 240, bits);
    LOG_BOOT("[CAMTEST] signal %u (%s clock, %s drive, %s MHz, edge %c): %s%lu of 1000 wrong | by data line D0..D7: %lu %lu %lu %lu %lu %lu %lu %lu | line 120: %02X %02X %02X %02X %02X %02X %02X %02X\n",
             sig, sig & 1 ? "in-range" : "driver's", sig & 2 ? "gentle" : "strong", sig & 4 ? "4" : "8", sig & 8 ? 'B' : 'A', got ? "" : "no whole picture, ", (unsigned long)bad,
             (unsigned long)bits[0], (unsigned long)bits[1], (unsigned long)bits[2], (unsigned long)bits[3], (unsigned long)bits[4], (unsigned long)bits[5], (unsigned long)bits[6], (unsigned long)bits[7],
             c.pic[38400 + 20], c.pic[38400 + 60], c.pic[38400 + 100], c.pic[38400 + 140], c.pic[38400 + 180], c.pic[38400 + 220], c.pic[38400 + 260], c.pic[38400 + 300]);
    if (got && bad < best) { best = bad; at = sig; }
    stopped = btn4.isPressed();
    if (best <= 2) break;   // as good as it gets
  }
  uint8_t speed = 0;
  for (uint8_t v = CAM5640_SPEEDS - 1; v && best <= 20 && !stopped; v--) {   // the fastest that is as clean
    scMessage("CAMERA TEST", "Trying it faster", nullptr, nullptr);
    cam5640Signal(s, at, v); delay(300);
    uint32_t bits[8] = {}, worst = 0; bool got = ctGrab(c);
    for (int i = 0; i < 4 && got; i++) { got = ctGrab(c); const uint32_t b = got ? camBarsBad(c.pic, 320, 240, bits) : 1000; if (b > worst) worst = b; }
    LOG_BOOT("[CAMTEST] speed %u: %s%lu of 1000 wrong at worst in 4\n", v, got ? "" : "no whole picture, ", (unsigned long)worst);
    if (got && worst <= best + 3) { speed = v; break; }
  }
  s->set_reg(s, 0x503D, 0xFF, 0x00);
  const bool clean = best <= 20;
  g_cam56.sig = clean ? at : was; if (clean) { g_cam56.speed = speed; g_cam56.sigSeen = true; cam5640Save(); }
  cam5640Signal(s, g_cam56.sig, g_cam56.speed); delay(300);
  LOG_BOOT("[CAMTEST] signal: best is %u with %lu of 1000 wrong, speed %u, %s\n", at, (unsigned long)best, speed, clean ? "kept" : "not clean, nothing kept");
  char l[40]; if (best > 1000) snprintf(l, sizeof l, "No whole picture arrived"); else snprintf(l, sizeof l, "Setting %u, speed %u", at, speed);
  scMessage("CAMERA TEST", clean ? "The signal is clean" : "No clean signal", l, "ENTER to go on");
  drainButtonsAfterTransition(); while (!scWaitKey()) {}
  return clean;
}
static void ctLive(CamTest& c, bool is56) {
  drainButtonsAfterTransition(); c.t0 = millis(); c.n = 0; c.okAt = c.mirAt = 0; c.waitMs = c.waits = 0; uint32_t good = millis();
  for (;;) {
    esp_task_wdt_reset();
    if (btn4.isPressed()) break;
    if (!ctGrab(c)) { if (millis() - good > 3000) { LOG_BOOT("[CAMTEST] no whole picture for 3 s\n"); scMessage("CAMERA TEST", "No picture from the camera", "BACK to leave", nullptr); while (scWaitKey() != 4) {} break; } continue; }
    good = millis();
    sensor_t* s = esp_camera_sensor_get();
    if (is56) {
      const int was = g_cam56.focus; int f = was;
      if (btn1.isPressed()) f -= 20;
      if (btn3.isPressed()) f += 20;
      g_cam56.focus = (int16_t)(f < 0 ? 0 : f > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : f);
      if (g_cam56.focus != was) cam5640Focus(s, g_cam56.focus);
      if (btn2.isPressed()) {
        uint32_t best = 0; const uint32_t t0 = millis();
        const int at = camFindFocus([&](int p) -> long {
          cam5640Focus(s, p); g_cam56.focus = (int16_t)p; delay(60);
          if (!ctGrab(c) || !ctGrab(c)) return -1;   // the first one may have begun before the lens stopped
          const uint32_t v = camSharp(c.pic, 320, 240); LOG_BOOT("[CAMTEST] focus %d sharp %lu\n", p, (unsigned long)v);
          ctDraw(c, true, "Finding the focus"); return btn4.isPressed() ? -1 : (long)v; }, &best);
        g_cam56.focus = (int16_t)(at < 0 ? was : at); cam5640Focus(s, g_cam56.focus);
        LOG_BOOT("[CAMTEST] auto focus: %d, sharp %lu, %lu ms\n", at, (unsigned long)best, (unsigned long)(millis() - t0));
        drainButtonsAfterTransition(); c.t0 = millis(); c.n = 0; good = millis(); continue;
      }
    }
    ctRead(c); ctDraw(c, is56, nullptr);
  }
  if (is56) cam5640Save();
  LOG_BOOT("[CAMTEST] closed: focus %d, %lu.%lu pictures a second, waited %lu ms for each, QR %s\n", g_cam56.focus, (unsigned long)c.fps10 / 10, (unsigned long)c.fps10 % 10, (unsigned long)(c.waits ? c.waitMs / c.waits : 0), c.okAt ? "read" : c.mirAt ? "read only mirrored" : "not read");
}
static void runCameraTest() {
  scMessage("CAMERA TEST", "Starting the camera", nullptr, nullptr);
  CamTest c;
  c.q = quirc_new(); c.pic = (uint8_t*)heap_caps_malloc(320 * 240, MALLOC_CAP_SPIRAM);
  c.code = (struct quirc_code*)heap_caps_calloc(1, sizeof(struct quirc_code), MALLOC_CAP_SPIRAM); c.data = (struct quirc_data*)heap_caps_calloc(1, sizeof(struct quirc_data), MALLOC_CAP_SPIRAM);
  if (!c.q || !c.pic || !c.code || !c.data || quirc_resize(c.q, 320, 240) < 0) { dispError("No memory"); errorPause(); }
  else {
    pwrBoost(); camHoldWake(); cameraStart();
    sensor_t* s = cameraRunning ? esp_camera_sensor_get() : nullptr;
    if (s) {
      const bool is56 = camIs5640(s);
      LOG_BOOT("[CAMTEST] sensor 0x%04X (%s)\n", (unsigned)s->id.PID, is56 ? "OV5640" : "OV2640 path");
      if (is56 && !g_cam56.sigSeen) ctSignal(c, s);
      if (!is56) ctLive(c, false);
      else for (int at = 0;;) {
        char l[24], t[24]; snprintf(l, sizeof l, "Light %+d", g_cam56.light); snprintf(t, sizeof t, "Turn %u of 4", g_cam56.turn + 1);
        const char* items[] = { "Live picture", "Signal check", l, t }; static const char* descs[] = { "Focus, and does a QR read", "Finds the cleanest settings", "ENTER changes it", "ENTER turns or mirrors it" };
        const int k = msPickFrom("Camera test", items, 4, descs, nullptr, MI_NONE, at); if (k < 0) break; at = k;
        if (k == 0) { ctLive(c, true); continue; }
        if (k == 1) { ctSignal(c, s); continue; }
        if (k == 2) g_cam56.light = g_cam56.light >= 2 ? -3 : g_cam56.light + 1; else g_cam56.turn = (g_cam56.turn + 1) & 3;
        cam5640Save(); cam5640Tune(s);
      }
      cameraStop();
    }
    pwrIdle();
  }
  if (c.q) quirc_destroy(c.q);
  if (c.pic) { mbedtls_platform_zeroize(c.pic, 320 * 240); heap_caps_free(c.pic); }
  if (c.code) heap_caps_free(c.code);
  if (c.data) heap_caps_free(c.data);
  clearButtonPending();
}
#endif
