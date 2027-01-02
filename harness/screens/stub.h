// The firmware around the Bitcoin menus, on the host: a 240x240 sprite that draws with the KEY's own .vlw
// fonts by TFT_eSPI's rules, and buttons that press themselves from a script. Never on a device.
#pragma once
#include "Arduino.h"
#include <math.h>
#include <deque>
#include <stdexcept>
#include <vector>
static unsigned long g_now = 1;
#define millis() (g_now)
#define LOW 0
#define PROGMEM
#include "fonts_data.h"
#include "fonts_brand.h"
#include "fonts_ember.h"
#include "fonts_vault.h"
#include "menu_icons.h"
#include "qrcode.h"
struct Font {
  struct G { int h, w, adv, dy, dx; const uint8_t* bmp; };
  G g[256]; bool has[256]; int asc, desc, space;
  static int rd(const uint8_t* p){ return (int)((uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }
  explicit Font(const uint8_t* a) {
    memset(has, 0, sizeof has); const int n = rd(a); asc = rd(a + 16); desc = rd(a + 20); space = (asc + desc) * 2 / 7;   // as loadMetrics
    const uint8_t* bmp = a + 24 + 28 * n;
    for (int i = 0; i < n; i++) { const uint8_t* m = a + 24 + 28 * i; int u = rd(m);
      G x = { (uint8_t)rd(m + 4), (uint8_t)rd(m + 8), (uint8_t)rd(m + 12), (int16_t)rd(m + 16), (int8_t)rd(m + 20), bmp };
      bmp += x.h * x.w;
      if (u >= 0 && u < 256) { g[u] = x; has[u] = true; } }
  }
};
struct Spr {
  uint16_t px[240][240]; Font* f = nullptr; uint16_t col = 0; int right = 0;   // right: the furthest text pixel since the last clear
  std::vector<std::string> words;
  void put(int x, int y, uint16_t c){ if (x >= 0 && y >= 0 && x < 240 && y < 240) px[y][x] = c; }
  void drawPixel(int x, int y, uint16_t c){ put(x, y, c); }
  void fillSprite(uint16_t c){ fillRect(0, 0, 240, 240, c); right = 0; words.clear(); }
  void fillRect(int x, int y, int w, int h, uint16_t c){ for (int j = 0; j < h; j++) for (int i = 0; i < w; i++) put(x + i, y + j, c); }
  void fillRoundRect(int x, int y, int w, int h, int, uint16_t c){ fillRect(x, y, w, h, c); }
  void drawRect(int x, int y, int w, int h, uint16_t c){ fillRect(x, y, w, 1, c); fillRect(x, y + h - 1, w, 1, c); fillRect(x, y, 1, h, c); fillRect(x + w - 1, y, 1, h, c); }
  void drawRoundRect(int x, int y, int w, int h, int, uint16_t c){ drawRect(x, y, w, h, c); }
  void fillCircle(int x, int y, int r, uint16_t c){ for (int j = -r; j <= r; j++) for (int i = -r; i <= r; i++) if (i * i + j * j <= r * r) fillRect(x + i, y + j, 1, 1, c); }
  void drawFastHLine(int x, int y, int w, uint16_t c){ fillRect(x, y, w, 1, c); }
  void drawFastVLine(int x, int y, int h, uint16_t c){ fillRect(x, y, 1, h, c); }
  void drawWideLine(float x0, float y0, float x1, float y1, float w, uint16_t c);
  void drawWideLine(float x0, float y0, float x1, float y1, float w, uint16_t c, uint16_t){ drawWideLine(x0, y0, x1, y1, w, c); }
  void drawCircle(int, int, int, uint16_t){}   // the steps page is not looked at here
  bool getUnicodeIndex(uint16_t, uint16_t*){ return false; } int gdX[1] = {}, gWidth[1] = {}, gdY[1] = {}, gHeight[1] = {}; struct { int maxAscent = 0; } gFont;
  void loadFont(const uint8_t* a){ delete f; f = new Font(a); } void unloadFont(){ delete f; f = nullptr; }
  void setTextColor(uint16_t c){ col = c; }
  int textWidth(const char* s){ int w = 0; for (; *s; s++) { uint8_t u = *s; if (u == ' ') { w += f->space; continue; }
      if (!f->has[u]) { w += f->space + 1; continue; } auto& g = f->g[u]; if (w == 0 && g.dx < 0) w -= g.dx; w += s[1] ? g.adv : g.dx + g.w; } return w; }
  void drawString(const char* s, int x, int y);
  void pushSprite(int, int){} void pushSprite(int, int, int, int, int, int){}
};
static Spr spr;
#define C_BG 0x0000
#define C_FG 0xFFFF
#define C_DIM 0x9CD3
#define C_MUTED 0xB596
#define C_RED 0xF800
#define C_AMBER 0xF480
#define C_BORDER 0x18C6
#define C_QR_WHITE 0xFFFF
#define C_QR_DARK 0x0000
#define HEADER_H 28
static const uint16_t C_EB_INK = 0xFF7C, C_EB_BRASS = 0xDD48, C_EB_BRASS2 = 0x7AE5, C_EB_BRASS3 = 0x4A04, C_EB_CHAR = 0x18E3, C_EB_GREY = 0x944F, C_EB_LINE = 0x2965;
#define C_BTC_ACCENT C_EB_BRASS
enum { F_TITLE, F_HEAD, F_BODY, F_SMALL, F_MONO, F_HEAD_SM, F_DISPLAY, F_DISPLAY_LT, F_BRAND_B12, F_BRAND_L12, F_BRAND_B14 };
static const uint8_t* const fontData[] = { FONT_JetBrainsMono_Bold_24, FONT_Inter_Semibold_16, FONT_Inter_Regular_12, FONT_Inter_Regular_10,
  FONT_JetBrainsMono_Regular_12, FONT_Inter_Semibold_10, FONT_Archivo_Bold_28, FONT_Archivo_Light_28, FONT_Archivo_Bold_12, FONT_Archivo_Light_12, FONT_Archivo_Bold_14 };
static int currentFont = -1;
static void fSet(int n){ if (currentFont == n) return; spr.loadFont(fontData[n]); currentFont = n; }
static void fEnd(){} static void fEndHard(){ spr.unloadFont(); currentFont = -1; }
static void fDrawCentre(const char* s, int cx, int y){ spr.drawString(s, cx - spr.textWidth(s) / 2, y); }
static bool g_footerHome = false, bgSpinnerRunning = false; static void bgSpinnerStop(){}
static void uiTrackLabel(const char* t, int cx, int y, uint16_t col, int track = 3);
static void uiHoldFooter(const char* action, const char* sub, float p, uint16_t col = C_EB_BRASS);
void uiHeader(const char* title, uint16_t accentCol = C_AMBER);
static const char* g_rowsYes = "OPEN";   // brand.inc
// The script. U D E B = a press of UP DOWN ENTER BACK, H = a full hold of ENTER, "text" = a code the camera reads.
struct Step { char key; std::string text; };
static std::deque<Step> g_script;
struct ScriptOver {};
static int g_polls = 0;
static bool g_stuck = false;   // a press nobody took
static void idle(){ g_now += 10; g_polls++; if (g_script.empty() && g_polls > 2500) throw ScriptOver(); if (g_polls > 5500) { g_stuck = true; throw ScriptOver(); } }
struct Button { char k; int stable = 1; unsigned long pressStart = 0;
  bool isPressed(){ if (!g_script.empty() && g_script[0].key == k) { g_script.pop_front(); g_polls = 0; return true; } return false; }
  bool isPressedFresh(unsigned long){ return isPressed(); }
  float holdProgress(int){ return 0; } void resetHold(){} bool pending = false; void poll(); };
static unsigned long g_letGoAt = 0;   // held buttons (stable == 0) are let go at this time
inline void Button::poll(){ if (g_letGoAt && g_now >= g_letGoAt) stable = 1; }
static Button btn1{'D'}, btn2{'E'}, btn3{'U'}, btn4{'B'};
static float holdSince(Button&, unsigned long, unsigned long){ if (!g_script.empty() && g_script[0].key == 'H') { g_script.pop_front(); return 1.0f; } return 0; }
void shot(const char* what);
static void dispPush(){ shot("page"); } static void dispPushRegion(int, int, int, int){}
static std::string g_said;   // the last message page (dispError, dispSuccess)
static void dispError(const char* s){ g_said = std::string("ERROR ") + s; shot("error"); }
static void dispSuccess(const char* a, const char* b, uint16_t = 0){ g_said = std::string(a) + " / " + b; shot("success"); }
static bool errorPause(unsigned long = 4000){ return true; }
static int g_shownQrs = 0; static std::string g_lastQr;
static void showQR(const char* s, const char* = nullptr, const char* = nullptr){ g_shownQrs++; g_lastQr = s; shot("qr"); }
struct QrDisp { void showUrFrame(const char* s, int, int){ g_shownQrs++; g_lastQr = s; } } ; static QrDisp qrDisp;
static void esp_task_wdt_reset(){ idle(); } static void delay(int){}
static void pwrBoost(){} static void pwrIdle(){} static void autoNetCancel(){} static void cameraStart(){} static void cameraStop(){}
static void clearButtonPending(){} static void drainButtonsAfterTransition(unsigned long = 80, unsigned long = 0){}
static bool tickSleepGesture(){ return false; }
static char qrResultBuf[2048]; static bool qrFound = false, g_airgapLivePreview = false; static int g_airgapUrGot = 0, g_airgapUrTotal = 0; static unsigned long g_ceremonyStart = 0;
static void scanBarFinish(){} static void scanWaitBegin(const char* t, const char* h){ fEnd(); spr.fillSprite(C_BG); uiTrackLabel(t, 120, 14, C_EB_BRASS, 3); spr.loadFont(FONT_Archivo_Regular_13); spr.drawString(h, 120 - spr.textWidth(h) / 2, 207); fEndHard(); dispPush(); }
static bool qrScanOnce(){ if (!g_script.empty() && g_script[0].key == '"') { snprintf(qrResultBuf, sizeof qrResultBuf, "%s", g_script[0].text.c_str()); g_script.pop_front(); g_polls = 0; qrFound = true; } return qrFound; }
static void* ps_malloc(size_t n){ return malloc(n); }
#define PS_ARRAY(T, name, N) T name[N]
#define QR_AIRGAP_SCAN_INTERVAL_MS 1
#define DISP_LOCK() do{}while(0)
#define DISP_UNLOCK() shot("page")
#define LOG_BOOT(...) do{}while(0)
