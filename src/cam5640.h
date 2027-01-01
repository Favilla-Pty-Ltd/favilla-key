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

struct Cam5640Set { int16_t focus = 300; int8_t light = -1; uint8_t turn = 3; };   // turn: bit 0 mirror, bit 1 upside down

static inline uint8_t cam5640Reg3603(int f) { f = f < 0 ? 0 : f > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : f; return (uint8_t)(f >> 4 & 0x3F); }
static inline uint8_t cam5640Reg3602(int f) { f = f < 0 ? 0 : f > CAM5640_FOCUS_MAX ? CAM5640_FOCUS_MAX : f; return (uint8_t)((f & 15) << 4 | 0x0A); }   // 0x0A: in large steps, then small ones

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
static bool g_cam56Read = false;
static bool camIs5640(sensor_t* s) { return s && s->id.PID == OV5640_PID; }

static void cam5640Focus(sensor_t* s, int f) {
  if (!camIs5640(s) || !s->set_reg) return;
  s->set_reg(s, 0x3603, 0xFF, cam5640Reg3603(f));
  s->set_reg(s, 0x3602, 0xFF, cam5640Reg3602(f));
}
static void cam5640Save() { Preferences p; if (p.begin("cam5640", false)) { p.putShort("focus", g_cam56.focus); p.putChar("light", g_cam56.light); p.putUChar("turn", g_cam56.turn); p.end(); } }
static void cam5640Load() {
  if (g_cam56Read) return;
  g_cam56Read = true;
  Preferences p; if (!p.begin("cam5640", true)) return;
  const int f = p.getShort("focus", g_cam56.focus), l = p.getChar("light", g_cam56.light), t = p.getUChar("turn", g_cam56.turn); p.end();
  if (f >= 0 && f <= CAM5640_FOCUS_MAX) g_cam56.focus = (int16_t)f;
  if (l >= -4 && l <= 4) g_cam56.light = (int8_t)l;
  g_cam56.turn = t & 3;
}
// In place of the OV2640's numbers, at every start and resume.
static void cam5640Tune(sensor_t* s) {
  cam5640Load();
  delay(50);
  if (s->set_brightness)    s->set_brightness(s, 0);
  if (s->set_contrast)      s->set_contrast(s, 2);
  if (s->set_saturation)    s->set_saturation(s, -2);
  if (s->set_exposure_ctrl) s->set_exposure_ctrl(s, 1);
  if (s->set_gain_ctrl)     s->set_gain_ctrl(s, 1);
  if (s->set_aec2)          s->set_aec2(s, 0);               // no night mode: it slows the pictures down
  if (s->set_ae_level)      s->set_ae_level(s, g_cam56.light);
  if (s->set_hmirror)       s->set_hmirror(s, g_cam56.turn & 1);
  if (s->set_vflip)         s->set_vflip(s, g_cam56.turn >> 1 & 1);
  cam5640Focus(s, g_cam56.focus);
  LOG_CAM("[CAM] OV5640: own exposure, light %+d, turn %u, focus %d (coil regs %02X %02X)\n", g_cam56.light, g_cam56.turn, g_cam56.focus,
          s->get_reg ? s->get_reg(s, 0x3603, 0xFF) & 0xFF : 0, s->get_reg ? s->get_reg(s, 0x3602, 0xFF) & 0xFF : 0);
}
#endif
