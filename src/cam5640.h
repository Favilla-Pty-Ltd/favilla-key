// cam5640.h - the OV5640 (5 MP, a lens that moves) in place of the OV2640. A TEST, 1 Jan 2027.
//
// The same build works with either: everything here asks the sensor who it is first, and the OV2640's path
// (camApplySensorTuning) is not changed. What the OV5640 needs of its own:
//   - it sets its own exposure and gain: the fixed numbers in camApplySensorTuning are the OV2640's;
//   - its output clock is set by the driver: the PCLK /2 write is an OV2640 register and means nothing here;
//   - its lens: a 10-bit current for the focus coil, straight to the sensor's own coil driver (OV5640 datasheet
//     3.3: 0x3603[5:0] = D[9:4], 0x3602[7:4] = D[3:0], bit 7 of 0x3603 = power down). None of OmniVision's autofocus
//     program is loaded: the KEY finds the sharpest position itself (camera_test.h). A module whose coil has a
//     driver chip of its own ("driver IC" on its drawing) does not move with this.
// Its noise has never been measured, so the seed ceremony refuses it (ovCamStart).
#pragma once
#include <stdint.h>
#include <stddef.h>

#define CAM5640_FOCUS_MAX 1000

// The signal settings, one number: bit 0 = the sensor's clock generator kept inside its own range (the driver runs its
// VCO at 160 MHz; the data sheet's range starts at 500), bit 1 = gentle output drive (the driver sets the strongest),
// bit 2 = pixel clock at half speed, bit 3 = pixel clock the other way up. The first guess is 3; the check on the
// Camera test page (ctSignal) tries all sixteen on the sensor's own test bars and keeps the cleanest.
#define CAM5640_SIGS 16
#define CAM5640_SIG_FIRST 3
// Speed: 0 = the driver's (16 MHz inside, about 8 pictures a second), 1 = 32 MHz, about 16, 2 = 40 MHz and shorter
// lines, about 21. The pixel clock on the wires stays at 8 MHz at every speed. 1 and 2 always use the in-range clock.
#define CAM5640_SPEEDS 3
struct Cam5640Set { int16_t focus = 300; int8_t light = -2; uint8_t turn = 1; uint8_t sig = CAM5640_SIG_FIRST; uint8_t speed = 0; bool sigSeen = false; };   // turn: bit 0 mirror, bit 1 upside down

static inline uint8_t cam5640Reg3603(int f) { f = f < 0 ? 0 : f > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : f; return (uint8_t)(f >> 4 & 0x3F); }
static inline uint8_t cam5640Reg3602(int f) { f = f < 0 ? 0 : f > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : f; return (uint8_t)((f & 15) << 4 | 0x0A); }   // 0x0A: in large steps, then small ones

// The lens glides (1 Jan 2027, the owner heard it tick): sent in one jump from rest to 300, or let go when the power went,
// it knocks. So it goes 16 at a time. That changes one register a step, so the coil never sees a half-written number.
#define CAM5640_STEP_MS 5
static inline int cam5640Next(int at, int to) {
  to = to < 0 ? 0 : to > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : to;
  if ((at ^ to) & 15) return at >= 992 ? at - 16 : (at & ~15) | (to & 15);   // the top is 1000: step back before the small part
  return at < to ? at + 16 : at > to ? at - 16 : at;
}

// How sharp the middle of a grey picture is: the mean square step between pixels two apart, across and down,
// as a share of the picture's own contrast, so a brighter picture is not taken for a sharper one. 0 when it is flat.
static uint32_t camSharp(const uint8_t* p, int w, int h) {
  const int x0 = w / 4, x1 = w - w / 4, y0 = h / 4, y1 = h - h / 4;
  uint64_t step = 0, sum = 0, sq = 0; uint32_t n = 0;
  for (int y = y0; y < y1 - 2; y++) for (int x = x0; x < x1 - 2; x++) {
    const int v = p[y * w + x], a = p[y * w + x + 2] - v, b = p[(y + 2) * w + x] - v;
    step += (uint32_t)(a * a + b * b); sum += v; sq += v * v; n++;
  }
  if (!n) return 0;
  const uint64_t var = (sq - sum * sum / n) / n;
  return var < 30 ? 0 : (uint32_t)(step * 1000 / n / var);
}

// The test bars have every line the same. How many pixels in a thousand differ from the line above by more than the
// picture processing could (12 levels), and which data lines do it. 1000 when there are no bars in the picture.
static uint32_t camBarsBad(const uint8_t* p, int w, int h, uint32_t bits[8]) {
  uint32_t bad = 0, n = 0; int lo = 255, hi = 0;
  for (int i = 0; i < 8; i++) bits[i] = 0;
  for (int y = 1; y < h; y++) for (int x = 0; x < w; x++) {
    const int v = p[y * w + x], u = p[(y - 1) * w + x]; n++;
    if (v < lo) lo = v;
    if (v > hi) hi = v;
    if (v - u > 12 || u - v > 12) { bad++; for (int i = 0; i < 8; i++) bits[i] += (v ^ u) >> i & 1; }
  }
  return hi - lo < 48 ? 1000 : (uint32_t)((uint64_t)bad * 1000 / n);
}

// The bars run from white to black across the line. In a picture whose lines start in the wrong place every line can
// still match the one above, but the order is broken. Looks at the middle of each of the eight bars, either way round.
static bool camBarsInOrder(const uint8_t* line, int w) {
  int up = 0, down = 0;
  for (int i = 1; i < 8; i++) { const int d = line[w * (2 * i + 1) / 16] - line[w * (2 * i - 1) / 16]; if (d > up) up = d; if (-d > down) down = -d; }
  return (up < 12) != (down < 12);
}

// Find the sharpest lens position: every 50, then every 10 around the best. measure(pos) moves the lens, waits and
// returns camSharp of a fresh picture, or -1 to stop. Returns the position, or -1 (stopped, or nothing in view).
template <typename F> static int camFindFocus(F measure, uint32_t* best = nullptr) {
  int at = -1; long top = 0;
  for (int f = 0; f <= CAM5640_FOCUS_MAX; f += 50) { const long s = measure(f); if (s < 0) return -1; if (s > top) { top = s; at = f; } }
  if (at < 0) return -1;
  const int mid = at; top = 0;   // measured again: light changes over the first pass
  for (int f = mid - 40; f <= mid + 40; f += 10) { if (f < 0 || f > CAM5640_FOCUS_MAX) continue; const long s = measure(f); if (s < 0) return -1; if (s > top) { top = s; at = f; } }
  if (best) *best = (uint32_t)top;
  return at;
}

#ifndef CAM5640_HOST
static Cam5640Set g_cam56;
static bool g_cam56Read = false; static uint8_t g_cam56Orders = 0;
static bool camIs5640(sensor_t* s) { return s && s->id.PID == OV5640_PID; }

// Which camera this KEY had last, kept over a restart: the card reader asks before the camera is on (scOpen).
static int8_t g_cam56Seen = -1;
static bool cam5640Seen() { if (g_cam56Seen < 0) { Preferences p; g_cam56Seen = p.begin("cam5640", true) ? p.getBool("seen", false) : 0; p.end(); } return g_cam56Seen > 0; }
static void cam5640Saw(bool is) { if (cam5640Seen() == is) return; g_cam56Seen = is; Preferences p; if (p.begin("cam5640", false)) { p.putBool("seen", is); p.end(); } }
static int g_cam56At = 0;   // where the lens is; 0 = at rest, as after every power cut
static void cam5640Glide(sensor_t* s, int f) {
  for (int n; (n = cam5640Next(g_cam56At, f)) != g_cam56At; delay(CAM5640_STEP_MS)) {
    const bool low = (n ^ g_cam56At) & 15;
    if (s->set_reg(s, low ? 0x3602 : 0x3603, 0xFF, low ? cam5640Reg3602(n) : cam5640Reg3603(n)) < 0) return;   // not answering: do not wait for it 20 times
    g_cam56At = n;
  }
}
// 11kg: at a start the lens glides in a task of its own while the picture is checked (the test bars do not care where it
// is): half a second less to wait. One glide at a time: whoever moves the lens next, or cuts its power, waits for it.
static volatile bool g_cam56Gliding = false; static int g_cam56Goal = 0; static uint32_t g_cam56GlideMs = 0;
static void cam5640LensWait() { while (g_cam56Gliding) { esp_task_wdt_reset(); delay(2); } }   // ends by itself: 63 steps at most, and a sensor that does not answer ends it
static void cam5640Focus(sensor_t* s, int f) { if (!camIs5640(s) || !s->set_reg) return; cam5640LensWait(); cam5640Glide(s, f); }
static void cam5640GlideTask(void* a) {
  const uint32_t t0 = millis(); cam5640Glide((sensor_t*)a, g_cam56Goal); g_cam56GlideMs = millis() - t0;
  g_cam56Gliding = false; vTaskDelete(nullptr);
}
static void cam5640FocusMeanwhile(sensor_t* s, int f) {
  if (!camIs5640(s) || !s->set_reg) return;
  cam5640LensWait(); g_cam56Goal = f; g_cam56Gliding = true;
  if (xTaskCreatePinnedToCore(cam5640GlideTask, "lens", 3072, s, 1, nullptr, 0) != pdPASS) { const uint32_t t0 = millis(); cam5640Glide(s, f); g_cam56GlideMs = millis() - t0; g_cam56Gliding = false; }
}
// Before the sensor is switched off: the lens is put down, not dropped.
static void cam5640Rest(sensor_t* s) { cam5640LensWait(); if (g_cam56At) cam5640Focus(s, 0); g_cam56At = 0; }
// Bench, 1 Jan 2027: nine seconds into a good scan the picture went to slanted stripes and the driver said FB-OVF for
// every one. Measured on a photo of it, each line was about 343 samples long where it should be 320: clock edges counted
// twice. So this chip's own pulse filter is on for all eleven wires (two ticks of 80 MHz, 25 ns, against a clock of 125),
// on all of them so that data and clock are late by the same. And the scan watches the overflow count (scan.inc): when
// it slips all the same, the sensor's output drive is changed, kept here until the next restart.
// The camera driver is a prebuilt library and keeps no count, so its own start and stop are watched (platformio.ini,
// --wrap): each picture is started once and stopped once, and one that did not fit is stopped again.
static volatile uint32_t g_cam_fb_ovf = 0;
static volatile bool g_camInPicture = false;
struct cam_obj_t;
extern "C" {
bool __real_ll_cam_start(cam_obj_t* c, int pos);
bool __real_ll_cam_stop(cam_obj_t* c);
bool IRAM_ATTR __wrap_ll_cam_start(cam_obj_t* c, int pos) { g_camInPicture = true; return __real_ll_cam_start(c, pos); }
bool IRAM_ATTR __wrap_ll_cam_stop(cam_obj_t* c) { if (!g_camInPicture) g_cam_fb_ovf = g_cam_fb_ovf + 1; g_camInPicture = false; return __real_ll_cam_stop(c); }
}
static const uint8_t CAM5640_DRIVES[] = { 0x43, 0xC3, 0x83, 0x03 };   // 0x302C bits 7:6: twice the gentlest, the strongest, three times, the gentlest
static uint8_t g_cam56Drive = 0;   // 0 = as the signal setting has it
static void cam5640Filter() { for (gpio_num_t p : CAM_DVP_INPUTS) PIN_FILTER_EN(GPIO_PIN_MUX_REG[p]); }
static void cam5640Signal(sensor_t* s, uint8_t sig, uint8_t speed) {   // the same 64 MHz inside and 8 MHz out (4 with bit 2) whichever way it is made
  if (!camIs5640(s) || !s->set_reg) return;
  cam5640Filter();
  s->set_reg(s, 0x3035, 0xFF, sig & 1 ? 0x41 : 0x11);   // VCO 20 / 2 x 64 = 640 MHz, / 4    or   20 x 8 = 160 MHz, / 1
  s->set_reg(s, 0x3036, 0xFF, sig & 1 ? 64 : 8);
  s->set_reg(s, 0x3037, 0xFF, sig & 1 ? 0x02 : 0x01);
  s->set_reg(s, 0x302C, 0xFF, sig & 2 ? 0x03 : 0xC3);
  s->set_reg(s, 0x3824, 0xFF, sig & 4 ? 8 : 4);
  if (speed) {
    s->set_reg(s, 0x3035, 0xFF, 0x21);                      // VCO 640 or 800 MHz, / 2
    s->set_reg(s, 0x3036, 0xFF, speed == 2 ? 80 : 64);
    s->set_reg(s, 0x3037, 0xFF, 0x02);
    s->set_reg(s, 0x3824, 0xFF, (speed == 2 ? 10 : 8) * (sig & 4 ? 2 : 1));
  }
  const int line = speed == 2 ? 1896 : 2060;
  s->set_reg(s, 0x380C, 0xFF, line >> 8); s->set_reg(s, 0x380D, 0xFF, line & 0xFF);
  s->set_reg(s, 0x4740, 0xFF, sig & 8 ? 0x01 : 0x21);
}
static void cam5640Save() { Preferences p; if (p.begin("cam5640", false)) { p.putShort("focus", g_cam56.focus); p.putChar("light", g_cam56.light); p.putUChar("turn", g_cam56.turn); if (g_cam56.sigSeen) { p.putUChar("sig", g_cam56.sig); p.putUChar("speed", g_cam56.speed); } p.end(); } }
static void cam5640Load() {
  if (g_cam56Read) return;
  g_cam56Read = true;
  Preferences p; if (!p.begin("cam5640", true)) return;
  const int f = p.getShort("focus", g_cam56.focus), l = p.getChar("light", g_cam56.light), t = p.getUChar("turn", g_cam56.turn), g = p.getUChar("sig", 255), v = p.getUChar("speed", 255); p.end();
  if (g < CAM5640_SIGS) g_cam56.sig = (uint8_t)g;
  if (g < CAM5640_SIGS && v < CAM5640_SPEEDS) { g_cam56.speed = (uint8_t)v; g_cam56.sigSeen = true; }   // no speed yet (11jp): the check runs again
  if (f >= 0 && f <= CAM5640_FOCUS_MAX) g_cam56.focus = (int16_t)f;
  if (l >= -4 && l <= 4) g_cam56.light = (int8_t)l;
  g_cam56.turn = t & 3;
}
// In place of the OV2640's numbers, at every start and resume.
static void cam5640Tune(sensor_t* s, bool meanwhile = false) {   // meanwhile: the lens may still be moving on return
  cam5640LensWait();
  cam5640Saw(true);
  cam5640Load();
  cam5640Signal(s, g_cam56.sig, g_cam56.speed);
  if (g_cam56Drive) s->set_reg(s, 0x302C, 0xFF, g_cam56Drive);
  delay(20);
  if (s->set_brightness)    s->set_brightness(s, 0);
  if (s->set_contrast)      s->set_contrast(s, 2);
  if (s->set_saturation)    s->set_saturation(s, -2);
  if (s->set_exposure_ctrl) s->set_exposure_ctrl(s, 1);
  if (s->set_gain_ctrl)     s->set_gain_ctrl(s, 1);
  if (s->set_aec2)          s->set_aec2(s, 0);               // no night mode: it slows the pictures down
  if (s->set_ae_level)      s->set_ae_level(s, g_cam56.light);
  if (s->set_hmirror)       s->set_hmirror(s, g_cam56.turn & 1);
  if (s->set_vflip)         s->set_vflip(s, g_cam56.turn >> 1 & 1);
  const int hi = s->get_reg ? s->get_reg(s, 0x3603, 0xFF) : -1, lo = s->get_reg ? s->get_reg(s, 0x3602, 0xFF) : -1;
  g_cam56At = hi < 0 || lo < 0 || (hi & 0x80) ? 0 : (hi & 0x3F) << 4 | (lo >> 4 & 15);   // where a reset left it
  LOG_CAM("[CAM] OV5640: own exposure, light %+d, turn %u, lens %d to %d%s\n", g_cam56.light, g_cam56.turn, g_cam56At, g_cam56.focus, meanwhile ? " meanwhile" : "");
  if (meanwhile) cam5640FocusMeanwhile(s, g_cam56.focus); else cam5640Focus(s, g_cam56.focus);
}

// The driver's own start and stop of the picture capture. First bench (1 Jan 2027): the sensor was found and took its
// settings, then the log filled with empty pictures from the moment its power came back, and the restart never
// finished (on a later try it did). Likely cause: capture was already listening while the sensor restarted, its VSYNC pin was not driven yet,
// and the driver's task took every turn. So capture is stopped before the sensor loses power or is restarted, and
// started again only once cam5640Ready has seen real signals.
extern "C" { void cam_stop(void); void cam_start(void); }

// In the middle of a scan, with no picture held: another output drive, and the capture from the beginning.
static void cam5640Redrive(sensor_t* s, int n) {
  const uint8_t d = CAM5640_DRIVES[n & 3];
  cam_stop(); esp_camera_return_all();
  s->set_reg(s, 0x302C, 0xFF, d); g_cam56Drive = d;
  delay(20); cam_start();
  LOG_BOOT("[CAM] OV5640: the picture slipped in the middle of a scan; capture started again with output drive %02X\n", d);
}

// Starts the capture and makes sure the picture is right before anybody sees it (bench, 1 Jan 2027: now and then a
// scan opened on a distorted picture, and opening it again cured it). The sensor draws its test bars for two or three
// pictures, which are compared with what they must be. False when nothing here helped: the caller cuts the sensor's
// power and starts again. The capture is running on return either way.
// 11kg: that power cut costs 2.5 s (bench: a first start with 35 in a thousand wrong, twice, and 0 after it). So the
// quick cures are tried first, a quarter of a second each: the sensor's own standby and back, which makes its clock
// start afresh as the power cut does, then another output drive. A drive that helped stays until the next restart.
static uint32_t g_cam56FreshAt = 0;      // when a start last ended with new pictures (camFlushStale)
static bool g_cam56OrderOff = false;   // clean lines in an order this sensor always gives: not a fault, stop asking
static bool cam5640Start(sensor_t* s) {
  if (g_camFrameSize != FRAMESIZE_QVGA) { cam5640LensWait(); cam_start(); return true; }
  const uint8_t driveWas = g_cam56Drive; const char* cure = "none needed"; uint32_t first = 0;
  const uint32_t t0 = millis(); bool ok = false, order = true; uint32_t bad = 1000; int tries = 0; bool dead = false;   // dead: no picture at all, and each look for one waits 4 s
  s->set_reg(s, 0x503D, 0xFF, 0x80);
  for (; tries < 4 && !ok && !dead; tries++) {
    if (tries) {
      if (tries == 1) first = bad;
      cam_stop(); esp_camera_return_all(); cam5640LensWait();
      if (tries == 1) { cure = "standby"; s->set_reg(s, 0x3008, 0xFF, 0x42); delay(10); s->set_reg(s, 0x3008, 0xFF, 0x02); delay(30); }
      else { cure = tries == 2 ? "drive 43" : "drive C3"; g_cam56Drive = CAM5640_DRIVES[tries - 2]; s->set_reg(s, 0x302C, 0xFF, g_cam56Drive); delay(20); }
      bad = 1000; order = true;
    }
    cam_start();
    for (int i = 0, whole = 0; i < 6 && whole < 2; i++) {   // the first whole one may have begun before the bars
      esp_task_wdt_reset();
      camera_fb_t* f = esp_camera_fb_get(); if (!f) { dead = true; break; }
      if (f->len == 320u * 240u && ++whole == 2) { uint32_t bits[8]; bad = camBarsBad(f->buf, 320, 240, bits); order = camBarsInOrder(f->buf + 120 * 320, 320); ok = bad <= 20 && (order || g_cam56OrderOff); }
      esp_camera_fb_return(f);
    }
  }
  if (!ok) { g_cam56Drive = driveWas; cure = "nothing helped"; }   // the power cut is next, with the usual drive
  cam5640LensWait();
  s->set_reg(s, 0x503D, 0xFF, 0x00);
  for (int i = 0; i < 2 && !dead; i++) { camera_fb_t* f = esp_camera_fb_get(); if (!f) break; esp_camera_fb_return(f); }   // no bars on the screen
  g_cam56FreshAt = millis();
  LOG_BOOT("[CAM] OV5640 start check: %s, %lu of 1000 wrong, order %s, %d start(s), %lu ms | first look %lu, cure: %s | lens %lu ms\n", ok ? "good" : "BAD PICTURE", (unsigned long)bad, order ? "right" : "WRONG", tries, (unsigned long)(millis() - t0), (unsigned long)(tries > 1 ? first : bad), cure, (unsigned long)g_cam56GlideMs);
  if (!ok && bad <= 20) g_cam56Orders++; else if (ok) g_cam56Orders = 0;
  if (g_cam56Orders >= 3) { g_cam56OrderOff = true; LOG_BOOT("[CAM] OV5640: the bars come in this order every time, taken as right\n"); }
  return ok;
}

// Looks at the camera's pins for up to half a second with capture stopped, and says what is there. True when frames
// and lines are coming at a believable rate.
static bool cam5640Ready(sensor_t* s) {
  uint32_t vs = 0, hr = 0, pc = 0, d = 0, n = 0; int lv = gpio_get_level((gpio_num_t)CAM_PIN_VSYNC), lh = gpio_get_level((gpio_num_t)CAM_PIN_HREF), lp = 0; uint32_t d0 = 0;
  const gpio_num_t dp[] = { (gpio_num_t)CAM_PIN_D0, (gpio_num_t)CAM_PIN_D1, (gpio_num_t)CAM_PIN_D2, (gpio_num_t)CAM_PIN_D3, (gpio_num_t)CAM_PIN_D4, (gpio_num_t)CAM_PIN_D5, (gpio_num_t)CAM_PIN_D6, (gpio_num_t)CAM_PIN_D7 };
  const uint32_t t0 = millis();
  while (millis() - t0 < 500 && !(vs >= 2 && hr && millis() - t0 >= 100)) {
    for (int i = 0; i < 200; i++) {
      const int v = gpio_get_level((gpio_num_t)CAM_PIN_VSYNC), h = gpio_get_level((gpio_num_t)CAM_PIN_HREF), p = gpio_get_level((gpio_num_t)CAM_PIN_PCLK);
      vs += v && !lv; hr += h && !lh; pc += p != lp; lv = v; lh = h; lp = p; n++;
    }
    uint32_t now = 0; for (int i = 0; i < 8; i++) now |= (uint32_t)gpio_get_level(dp[i]) << i;
    d |= now ^ d0; d0 = now;
  }
  const uint32_t took = millis() - t0;
  esp_task_wdt_reset();
  const bool ok = vs >= 1 && vs * 1000 / (took ? took : 1) <= 400 && hr > 0;   // loose on purpose: it only keeps out a dead or a wild VSYNC
  LOG_BOOT("[CAM] OV5640 pins in %lu ms: VSYNC %lu, HREF %lu, PCLK changes seen %lu of %lu looks, data lines moving %02X: %s\n",
           (unsigned long)took, (unsigned long)vs, (unsigned long)hr, (unsigned long)pc, (unsigned long)n, (unsigned)(d & 0xFF), ok ? "looks like a picture" : "NOT a picture, capture not started");
  static const uint16_t regs[] = { 0x300A, 0x300B, 0x302C, 0x3008, 0x3017, 0x3018, 0x3034, 0x3035, 0x3036, 0x3037, 0x3108, 0x3824, 0x460C, 0x4300, 0x501F, 0x4740, 0x3808, 0x3809, 0x380A, 0x380B, 0x380C, 0x380D, 0x380E, 0x380F, 0x3820, 0x3821, 0x503D };
  char line[sizeof regs / 2 * 8 + 1]; size_t at = 0;
  for (uint16_t r : regs) at += snprintf(line + at, sizeof line - at, " %04X=%02X", r, s->get_reg(s, r, 0xFF) & 0xFF);
  LOG_BOOT("[CAM] OV5640 registers:%s\n", line);
  return ok;
}
#endif
