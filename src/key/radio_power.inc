// key/radio_power.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Radio transmit power, screen light, the busy spinner, fonts and small drawing helpers.

// THE choke point. Nothing else in this firmware may call
// esp_wifi_set_max_tx_power() directly — route every change through here so
// the cap cannot be bypassed by a future code path. Safe to call when the
// radio is down (returns the IDF error, no harm). Must be called AFTER
// esp_wifi_start(): the driver resets TX power on start, so every mode change
// and every AP/STA bring-up has to re-apply.
static bool wifiApplyTxPower(){
  int8_t want = wifiTxQuarter(wifiTxLevel);
  esp_err_t e = esp_wifi_set_max_tx_power(want);
  if(e != ESP_OK){
    LOG_NET("[RFDIAG] set_max_tx_power(%d) failed: %d\n", want, (int)e);
    return false;
  }
  int8_t got = 0; esp_wifi_get_max_tx_power(&got);
  LOG_NET("[RFDIAG] TX lvl=%u req=%d (%.2f dBm) got=%d (%.2f dBm) cap=%d\n",
          wifiTxLevel, want, want*0.25f, got, got*0.25f, WIFI_TX_CAP_Q);
  return true;
}

// 20 Oct 2026: apply the cap on EVERY radio start, whatever started it. The
// background boot connect (ANS_BOOT_WAIT), the path a normal boot takes, never
// called wifiApplyTxPower(), so on most boots the radio ran at the driver
// default (about 20 dBm) and the cap only held after a menu change, a hotspot
// start or a fallback reconnect. The driver resets TX power on every start, so
// hooking STA_START / AP_START (before the first scan or association frame)
// and STA_CONNECTED (belt and braces) covers every path, present and future.
static void wifiTxCapEvent(WiFiEvent_t event, WiFiEventInfo_t info){
  (void)event; (void)info;
  wifiApplyTxPower();
}
static void wifiTxCapInstall(){
  static bool done = false;
  if(done) return;
  done = true;
  WiFi.onEvent(wifiTxCapEvent, ARDUINO_EVENT_WIFI_STA_START);
  WiFi.onEvent(wifiTxCapEvent, ARDUINO_EVENT_WIFI_AP_START);
  WiFi.onEvent(wifiTxCapEvent, ARDUINO_EVENT_WIFI_STA_CONNECTED);
}
#define C_AMBER     0xF480   // #F09000 rich amber
#define C_GREEN     0x8660   // #80CC00 muted lime — closer to PWA
#define C_RED       0xF800   // pure red
#define C_BLUE      0x035F   // proper blue
#define C_PURPLE    0xE118   // Nostr purple, PANEL-TUNED (5 Oct 2026): #A52CFF read as blue-violet on the
                             // ST7789 (weak red primary, strong blue). This is #E742C6 in sRGB - magenta on a
                             // monitor - but lands as the mockup's purple on the glass. Fallback if it reads
                             // pink: 0xD91B (#DE42DE).
#define C_CYAN      0x07FF   // bright cyan — AUTO/adaptive mode accent (distinct from amber hotspot + blue network)
#define C_DIM       0x9CD3   // #9a9a9a — lifted 5 Aug from #707070, which read as
                             // "off" behind the cover glass rather than as dim text. OLD: 0x738E // mid grey (#707070 — brightened from #424242 for legibility)
#define C_VDIM      0x6B6D   // #6e6e6e — lifted from #4a4a4a. OLD: 0x4A49 // very dim — rules, tertiary (#4a4a4a — brightened from #212121)
#define C_PANEL     0x0842   // dark panel
#define C_PANEL2    0x10A2   // lighter panel
#define C_AMBER_DIM 0x7A00   // dim amber
// ── v21 UI redesign colours ─────────────────────────────────────────────
#define C_BORDER    0x18C6   // #1e1e1e subtle border
#define C_BORDER2   0x2945   // #2a2a2a brighter border
#define C_TEXT2     0xD69A   // #d6d6d6 body text — lifted from #bbbbbb
#define C_MUTED     0xB596   // #b4b4b4 muted label — lifted from #909090. OLD: 0x9492 // muted label (#909090 — brightened from #666666)
#define C_AMBER_SOFT 0x0821  // amber tint on black
// ── Entropy Ember palette (5 Oct 2026, hoisted from the boot block so every screen can use it) ──
// Panel-tuned (ST7789 lifts darks, dulls saturation) - these READ as the kit tokens on glass.
// Single-colour UI rule: brass = selected/active, grey = idle, ink = primary text.
// Red is reserved for failure/danger, green for a completed irreversible action.
static const uint16_t C_EB_INK    = 0xFF7C;   // #F8EEE0  11cx: warmer (was 0xF79D #F4F2EE); the panel reads neutrals cool, so white and grey looked blue (bench 22 Nov)
static const uint16_t C_EB_BRASS  = 0xDD48;   // #DCA940  (kit #C9A45C)
static const uint16_t C_EB_BRASS2 = 0x7AE5;   // #7A5C2A  (kit #7A6238)
static const uint16_t C_EB_BRASS3 = 0x4A04;   // #4C4020  (kit #5C4A2C)
static const uint16_t C_EB_CHAR   = 0x18E3;   // #1C1C1C  (kit #262626 reads too light on panel)
static const uint16_t C_EB_GREY   = 0x944F;   // #968A7A  11cx: warmer (was 0x8C71 #8E8E8A), same reason
static const uint16_t C_EB_TINT   = 0x28E2;   // warm near-black: selected tile fill (#291C10)
#define EB_HOLD_CELLS 13                     // lit cells in the ember (destructive-hold ticks)
static const uint16_t C_EB_LINE   = 0x2965;   // hairline on glass (#2A2C2A) - C_EB_CHAR vanished on the panel (video, 5 Oct)
#define C_RED_SOFT  0x1000   // red tint on black
// 11gn (28 Nov 2026, Josh): Settings > Device > Screen > Colours. The tiles (main menu,
// the Apps page's two) draw the selected tile in brass (0, the
// default) or in each tile's own colour (1, as before). NVS "device"/"uicol".
static uint8_t g_uiColour = 0;
static inline uint16_t uiAcc(uint16_t own){ return g_uiColour ? own : C_EB_BRASS; }
// 16 Dec 2026 (Josh): TILE TINT off = the selected tile stays black inside;
// only its frame, icon and label show the colour.
static uint8_t g_uiTint = 1;
static void uiColourLoad(){ Preferences p; if(p.begin("device", true, NVSPART_SEC)){ g_uiColour = p.getUChar("uicol", 0) == 1 ? 1 : 0; g_uiTint = p.getUChar("uitint", 1) == 0 ? 0 : 1; p.end(); } }
static void uiColourSave(){ Preferences p; if(p.begin("device", false, NVSPART_SEC)){ p.putUChar("uicol", g_uiColour); p.putUChar("uitint", g_uiTint); p.end(); } }
// ── 11hu (2 Dec 2026, Josh): light mode ─────────────────────────────────────
// Every screen keeps being drawn as it is (dark); the sprite push maps each
// pixel through a 64K table (lib/TFT_eSPI Sprite.cpp, tft_light_lut): light and
// dark swapped with the hue kept (black to white, white to black, brass stays
// brass), saturated colours a little deeper so they read on white (brass comes
// out near the app's light brass #765A1C). QR codes (C_QR_DARK and the marked
// C_QR_WHITE levels) map to themselves, so they stay dark on light. The camera
// picture is pushed straight to the panel and is never mapped. Table in PSRAM,
// built once (~60 ms) when light mode is first turned on.
static uint8_t g_uiLight = 0;
static uint16_t* s_lightLut = nullptr;
static inline uint16_t lightSwap16(uint16_t v){ return (uint16_t)((v >> 8) | (v << 8)); }
static void lightLutBuild(){
  if(s_lightLut) return;
  s_lightLut = (uint16_t*)heap_caps_malloc(65536 * sizeof(uint16_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!s_lightLut) return;
  for(uint32_t v = 0; v < 65536; v++){
    const uint16_t c = lightSwap16((uint16_t)v);                  // the sprite stores colours byte-swapped
    float r = ((c >> 11) & 31) / 31.0f, g = ((c >> 5) & 63) / 63.0f, b = (c & 31) / 31.0f;
    float mx = r > g ? (r > b ? r : b) : (g > b ? g : b), mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    float l = (mx + mn) * 0.5f, s = 0.0f, h = 0.0f, d = mx - mn;
    if(d >= 0.06f){   // 11hv: below this the colour is rounding noise at a letter's edge: a grey
      s = l > 0.5f ? d / (2.0f - mx - mn) : d / (mx + mn);
      if(mx == r) h = (g - b) / d + (g < b ? 6.0f : 0.0f); else if(mx == g) h = (b - r) / d + 2.0f; else h = (r - g) / d + 4.0f;
      h /= 6.0f;
    }
    float l2 = 1.0f - l;
    { float k = (d - 0.10f) / 0.25f; if(k < 0.0f) k = 0.0f; if(k > 1.0f) k = 1.0f;   // 11hv: deeper in step with how coloured it is,
      if(s > 0.2f){ l2 -= 0.12f * k; if(l2 < 0.0f) l2 = 0.0f; } }                    // so a letter's soft edge follows its core
    float r2 = l2, g2 = l2, b2 = l2;
    if(s > 0.0001f){
      auto hue = [](float p, float q, float t){ if(t < 0) t += 1; if(t > 1) t -= 1; if(t < 1.0f/6) return p + (q - p) * 6 * t; if(t < 0.5f) return q; if(t < 2.0f/3) return p + (q - p) * (2.0f/3 - t) * 6; return p; };
      float q = l2 < 0.5f ? l2 * (1 + s) : l2 + s - l2 * s, p = 2 * l2 - q;
      r2 = hue(p, q, h + 1.0f/3); g2 = hue(p, q, h); b2 = hue(p, q, h - 1.0f/3);
    }
    const uint16_t o = (uint16_t)(((uint16_t)(r2 * 31 + 0.5f) << 11) | ((uint16_t)(g2 * 63 + 0.5f) << 5) | (uint16_t)(b2 * 31 + 0.5f));
    s_lightLut[v] = lightSwap16(o);
  }
  s_lightLut[lightSwap16(C_QR_DARK)] = lightSwap16(C_QR_DARK);     // QR codes stay as drawn
  for(int lv = QR_WHITE_LVL_MIN; lv <= QR_WHITE_LVL_MAX; lv++){ const uint16_t w = qrWhiteOf(lv); s_lightLut[lightSwap16(w)] = lightSwap16(w); }
}
static void uiLightApply(){
  if(g_uiLight){ lightLutBuild(); tft_light_lut = s_lightLut; } else tft_light_lut = nullptr;
  LOG_BOOT("[UI] light mode %s%s\n", g_uiLight ? "on" : "off", g_uiLight && !s_lightLut ? " (no memory for its table: stays dark)" : "");
}
static void uiLightLoad(){ Preferences p; if(p.begin("device", true, NVSPART_SEC)){ g_uiLight = p.getUChar("uilight", 0) == 1 ? 1 : 0; p.end(); } }
static void uiLightSave(){ Preferences p; if(p.begin("device", false, NVSPART_SEC)){ p.putUChar("uilight", g_uiLight); p.end(); } }

// ── Font helpers ───────────────────────────────────────────────────────────
// Font tokens — passed to fSet(). Matched to the PWA's font choices for
// visual continuity between phone app and device.
//
//   F_TITLE   — JetBrains Mono Bold 24 — PIN digits, large numerics
//   F_HEAD    — Inter Semibold 16      — section titles, mode names
//   F_HEAD_SM — Inter Semibold 10      — header strip labels (weight match)
//   F_BODY    — Inter Regular 12       — menu items, body text
//   F_SMALL   — Inter Regular 10       — labels, hints, status bar text
//   F_MONO    — JetBrains Mono Reg 12  — hex, npub, IP, sat amounts
//   F_DISPLAY — Archivo Bold 28        — boot splash wordmark "FAVILLA" (4 Oct 2026: was Bebas Neue 32)
//   F_DISPLAY_LT — Archivo Light 28     — boot splash wordmark "KEY" (drawn tracked, in brass)
//
// Inter for human-readable copy. JetBrains Mono for technical readouts.
// Bebas Neue for the brand wordmark — matches the PWA's display font.
// F_HEAD_SM exists because uiHeader's coloured 4px dot reads strong, and
// the surrounding label needs matching weight at the same small size.
#define F_TITLE   0
#define F_HEAD    1
#define F_BODY    2
#define F_SMALL   3
#define F_MONO    4
#define F_HEAD_SM 5
#define F_DISPLAY 6
#define F_DISPLAY_LT 7
#define F_BRAND_B12  8   // Archivo Bold 12  — header lockup "FAVILLA" (5 Oct 2026)
#define F_BRAND_L12  9   // Archivo Light 12 — header lockup "KEY" (tracked)
#define F_BRAND_B14 10   // Archivo Bold 14  — tile / section labels, tracked caps
#define FONT_COUNT 11

// ── Display ────────────────────────────────────────────────────────────────
TFT_eSPI tft = TFT_eSPI();
TFT_eSprite spr = TFT_eSprite(&tft);

static StaticSemaphore_t dispMutexBuf;
static SemaphoreHandle_t dispMutex = NULL;
// DISP_LOCK also holds off automatic light sleep for the duration of the
// display transaction. A light sleep entered mid-pushSprite gates the SPI
// peripheral clock partway through the frame and tears/corrupts the panel —
// the classic PM failure mode alongside camera DMA. Putting the hold in the
// macro (rather than in dispPush) covers ALL ~21 pushSprite sites, including
// the ones that take DISP_LOCK directly and never go through dispPush().
// pmHoldWake/pmReleaseWake are ref-counted and compile to nothing when
// CONFIG_PM_ENABLE is off, so this costs nothing on non-PM builds.
#define DISP_LOCK()   do { pmHoldWake(); if(dispMutex) xSemaphoreTake(dispMutex, portMAX_DELAY); } while(0)
// No-op macro — approval interruption handled via loop condition checks
#define CHECK_APPROVAL() do { } while(0)
#define DISP_UNLOCK() do { if(dispMutex) xSemaphoreGive(dispMutex); pmReleaseWake(); } while(0)

void blHandoffOnPush();   // 10l: below (the door hand-off's fade-in)
static void scanWaitTick(); static void scanWaitEnd(); static void scanWaitBegin(const char* title, const char* hint);   // scan_wait.h
static volatile uint32_t g_dispPages = 0;   // every whole page drawn; the scan's bar stops at one (scan_bar.h)
void dispPush() {
  g_dispPages = g_dispPages + 1;
  // Light-sleep hold is inside DISP_LOCK/DISP_UNLOCK — see the macro comment.
  DISP_LOCK();
  spr.pushSprite(0, 0);
  DISP_UNLOCK();
  blHandoffOnPush();   // 10l: the first screen after a door hand-off fades in
}

// V21.1: blocking sub-menu loops (run*Menu) have their own while(true) and
// don't return to the main loop(), so the periodic battery read + status-bar
// refresh there never runs — the battery % looked frozen until reboot. Call
// this inside those loops to keep the bar live. Throttled internally (battRead
// has its own 30s gate; the bar repaint is cheap but we cap it to ~2s).

// Global sleep gesture: hold BOTH scroll buttons (btn1+btn3) 2.5s to sleep.
// Defined after the Button struct (needs btn.stable); forward-declared here so
// the menu/status loops above can call it. Returns true when it fires.
bool tickSleepGesture();

#ifdef FAVILLA_FIDO_PROBE
static void vpPump();   // defined in the FAVILLA_FIDO_PROBE vault section (15 Nov: the call was unguarded, which broke the plain builds' link)
#endif
void tickStatusBarInMenu(bool paintFooter=true){
  if(tickSleepGesture()) return;   // both-scroll-held-5s → sleep (global)
  battRead();   // 30s-throttled internally; updates battPercent
#ifdef FAVILLA_FIDO_PROBE
  vpPump();     // 11q: vault jobs the phone asked for, inside blocking menus too
#endif
  tickMenuIdleDim();   // idle dimming + wake inside blocking menu sub-loops
  tickAutoNetInMenu(); // keep AUTO-mode network switching alive in blocking menus
  // 28 Sep 2026: keep the STATION POWER-SAVE POLICY alive in blocking menus too.
  // It only ran from loop(), so the radio froze at whatever state it had when a
  // menu was entered: PS_NONE if the app had been talking (stuck at ~125 mA on
  // the Battery page even after the app was closed), MIN_MODEM otherwise. Same
  // 2 s cadence as the loop's status-bar branch.
  { static uint32_t lastPs = 0; if(millis() - lastPs > 2000){ lastPs = millis(); tickWifiIdlePower(); } }
  motionLockTick();    // keep BMA400 motion auto-lock arming/firing inside submenus
  lockChordTick();     // 11bz: the lock shortcut inside submenus too
  remoteLockTick();    // keep PWA lock/unlock screen-sync firing inside submenus
  pairPromoteTick();  // keep Option A pair-promotion reveal firing inside submenus
  sasConfirmTick();   // Option B: SAS code-confirm modal fires inside submenus too
  // Mark that a blocking menu currently owns the screen. autoNetRefreshUI()
  // checks this so an AUTO network switch completing mid-menu refreshes only the
  // status bar instead of repainting the full main menu over the settings UI.
  blockingMenuScreenUntil = millis() + 250;
                       // (defined after tickIdleDim/Button, where its deps are in scope)
  // Footer repaint is opt-out: screens that deliberately have NO footer (e.g.
  // Auto-lock / Motion-Lock) pass paintFooter=false so this background tick
  // doesn't redraw uiFooter() over their clean layout every 2s.
  if(!paintFooter) return;
  // Don't push the sprite while the reconnect-approve screen owns the display —
  // it would flash the stale menu over the top every 2s.
  if(g_rcApprove.active || g_vaultOverlay || fidoPromptActive()) return;
  static unsigned long lastMenuBar = 0;
  if(dimActive) return;   // 11cf (power): no footer pushes into a dark, sleeping panel
  if(millis() - lastMenuBar > 2000 || g_wakeRepaint){
    lastMenuBar = millis(); g_wakeRepaint = false;
    DISP_LOCK();
    uiFooter();
    spr.pushSprite(0,0);
    DISP_UNLOCK();
  }
}

// Push only a region of the sprite to the LCD. Use during animation to
// avoid pushing the full 240×240 (115KB SPI traffic) every frame when only
// a small area changed. Caller is responsible for ensuring the rest of the
// sprite buffer matches what's currently on-screen.
void dispPushRegion(int x, int y, int w, int h) {
  DISP_LOCK();
  spr.pushSprite(x, y, x, y, w, h);
  DISP_UNLOCK();
}

// ── Backlight dissolve helpers ──────────────────────────────────────────────
// Page-transition dissolve (same curve as bunkerConnectedReveal): ramp the
// backlight down fast, let the caller render the next page while dark, then
// ramp back up. Pure PWM — zero sprite/SPI cost.
void blDimOut(){
  for(int d=blTargetDuty(); d>=0; d-=64){ ledcWrite(TFT_BL_PIN, d); delay(6); }
  ledcWrite(TFT_BL_PIN, 0);
}
void blDimIn(){
  for(int d=0; d<=blTargetDuty(); d+=48){ ledcWrite(TFT_BL_PIN, d); delay(6); }
  ledcWrite(TFT_BL_PIN, blTargetDuty());
}
// One-shot ASYNC dim-in for entering CIPHER. runCipherGame() (cipher_game.h)
// blocks and paints its own intro, so main.cpp can't call blDimIn() "after
// the game's first frame" synchronously. This task waits long enough for the
// intro to paint (panel is dark, over a black frame — no stale-menu flash),
// then ramps the backlight up around it. Backlight PWM is its own peripheral,
// so there's no SPI / display-lock contention with the game's rendering.
static void blDimInTask(void*){
  vTaskDelay(pdMS_TO_TICKS(120));           // let the game paint its intro
  for(int d=0; d<=blTargetDuty(); d+=32){ ledcWrite(TFT_BL_PIN, d); vTaskDelay(pdMS_TO_TICKS(6)); }
  ledcWrite(TFT_BL_PIN, blTargetDuty());
  vTaskDelete(NULL);
}
void blDimInAsync(){ xTaskCreate(blDimInTask, "blDimIn", 2048, NULL, 1, NULL); }
// 10j (Josh, 9 Nov 2026: "can we still have a fade out and fade in between
// pages? that looks better and would use some of the time productively").
// The door to PIN hand-off: Select Mode fades out over ~0.35 s on its own task
// while the boot carries on (SE051, G0 door, network), the panel stays dark
// for whatever is left, and the PIN pad fades in over ~0.35 s once drawn
// (loop's state change, blHandoffFadeIn). Smoothstep both ways, like the boot
// splash, so neither end snaps.
static volatile bool g_blFadeOutBusy = false;
bool g_blFadeInPending = false;
bool g_pinPreDrawn = false;   // 10l: the PIN pad went up during the hand-off; loop's state change keeps its presses
// 10l (Josh, 9 Nov 2026: "make the fade out and in faster and just go straight
// to the PIN page and have the rest happen underneath"; and every door fades).
// Out: 8 x 15 ms, on the caller (Select Mode is static, nothing else to draw).
// In: the next frame anyone pushes (dispPush) starts an 8 x 15 ms ramp on its
// own task, so the screen comes up while the boot carries on underneath.
static inline int blEase(int full, int i, int n, bool up){ const float p = (float)i / n, e = p * p * (3.0f - 2.0f * p); return (int)(full * (up ? e : 1.0f - e)); }
void blHandoffFadeOut(){
  const int from = blTargetDuty();
  for(int i = 1; i <= 10; i++){ ledcWrite(TFT_BL_PIN, blEase(from, i, 10, false)); delay(15); }   // 10m: 0.15 s (Josh: 25% longer)
  ledcWrite(TFT_BL_PIN, 0);
  g_blFadeInPending = true;
  // Safety net in every life (the PASSKEY life never runs loop()): a screen
  // that never goes through dispPush must not leave the panel dark.
  xTaskCreate([](void*){ vTaskDelay(pdMS_TO_TICKS(3000));
    if(g_blFadeInPending){ g_blFadeInPending = false; ledcWrite(TFT_BL_PIN, blTargetDuty()); ets_printf("[UI] hand-off fade-in did not come: backlight restored\n"); }
    vTaskDelete(NULL); }, "blGuard", 2048, NULL, 1, NULL);
}
static void blHandoffInTask(void*){
  g_blFadeOutBusy = true;
  const int to = blTargetDuty();
  for(int i = 1; i <= 10; i++){ ledcWrite(TFT_BL_PIN, blEase(to, i, 10, true)); vTaskDelay(pdMS_TO_TICKS(15)); }   // 10m: 0.15 s
  ledcWrite(TFT_BL_PIN, to);
  g_blFadeOutBusy = false; vTaskDelete(NULL);
}
void blHandoffOnPush(){
  if(!g_blFadeInPending) return;
  g_blFadeInPending = false;
  if(xTaskCreate(blHandoffInTask, "blIn", 2048, NULL, 1, NULL) != pdPASS) ledcWrite(TFT_BL_PIN, blTargetDuty());
}

// Spinner location is fixed in dispLoading (cx=120, cy=106, r=28) and
// dispWaiting (cx=120, cy=96, r=26). With dot radius up to 3 the effective
// drawing area is bounded by these constants:
#define SPIN_LOADING_X   84
#define SPIN_LOADING_Y   70
#define SPIN_LOADING_W   72
#define SPIN_LOADING_H   72
#define SPIN_WAITING_X   84
#define SPIN_WAITING_Y   60
#define SPIN_WAITING_W   72
#define SPIN_WAITING_H   72

// Repaint just the spinner ring area for animation ticks. Clears the
// region in the sprite, redraws the dots, pushes only that region.
// Costs ~5KB SPI vs 115KB for a full dispPush() — about 23× cheaper.
void spinnerTickLoading(uint16_t col) {
  spr.fillRect(SPIN_LOADING_X, SPIN_LOADING_Y, SPIN_LOADING_W, SPIN_LOADING_H, C_BG);
  if(col == C_GREEN) drawSpinnerRingGreen(120, 106, 28, 5);
  else               drawSpinnerRing(120, 106, 28, 5);
  dispPushRegion(SPIN_LOADING_X, SPIN_LOADING_Y, SPIN_LOADING_W, SPIN_LOADING_H);
}
#define WAIT_MARK_OY 52
void ebBreatheDraw(int oy);   // defined with the sign screen
void spinnerTickWaiting() {
  ebBreatheDraw(WAIT_MARK_OY);
  dispPushRegion(96, WAIT_MARK_OY, 48, 48);
}

// ── Background spinner task ────────────────────────────────────────────────
// When the main thread is blocked (e.g. webSocket.loop() during a TLS
// handshake), a polled spinner stops animating because spinTick() is
// never called. The fix is to run the spinner repaint on core 1 — the
// idle core on a dual-core ESP32-S3 — so it ticks regardless of what
// core 0 is doing.
//
// Usage:
//   bgSpinnerStart(C_GREEN);   // begin animating
//   ...long-running blocking work on core 0...
//   bgSpinnerStop();           // stops the task and waits for it to exit
//
// Safety: the spinner writes to the shared sprite buffer and pushes
// regions of it via SPI. Both spr operations and SPI access need
// serialization with whatever core 0 is doing. The dispPushRegion path
// already takes DISP_LOCK, so concurrent pushes are safe. We do NOT
// modify the sprite buffer outside the spinner region while bg spinner
// is active — callers must ensure their static UI is painted before
// starting the bg spinner and must not redraw it until after stopping.
static volatile bool bgSpinnerRunning = false;
static volatile uint16_t bgSpinnerCol = C_AMBER;
static volatile bool bgSpinnerEmber = false;   // 5 Oct 2026: animate the ember (sign screen) instead of the ring
static volatile bool g_signWorkingArmed = false; // set by dispSignWorking; the next bgSpinnerStart consumes it
static TaskHandle_t bgSpinnerTask = nullptr;
void ebSignWorkingTick();                      // defined with the sign screen

static void bgSpinnerTaskFn(void* arg){
  while(bgSpinnerRunning){
    if(bgSpinnerEmber){
      ebSignWorkingTick();                     // self-paced (~50 ms noise step)
      vTaskDelay(pdMS_TO_TICKS(25));
      continue;
    }
    // spinTick reads millis() and computes the correct frame for now,
    // so the rotation rate is uniform regardless of how often this task
    // gets scheduled. If core 1 is briefly busy, we'll skip frames on
    // resume rather than fall behind real time.
    if(spinTick()){
      spinnerTickLoading(bgSpinnerCol);
    }
    vTaskDelay(pdMS_TO_TICKS(8));
  }
  bgSpinnerTask = nullptr;
  vTaskDelete(NULL);
}

void bgSpinnerStart(uint16_t col){
  if(bgSpinnerRunning) return;  // already running
  bgSpinnerCol = col;
  bgSpinnerEmber = g_signWorkingArmed; g_signWorkingArmed = false;
  bgSpinnerRunning = true;
  // 4KB stack is plenty — the task only does region pushes
  xTaskCreatePinnedToCore(bgSpinnerTaskFn, "bgSpin", 4096, nullptr, 1,
                          &bgSpinnerTask, 1 /* core 1 */);
}

void bgSpinnerStop(){
  if(!bgSpinnerRunning) return;
  bgSpinnerRunning = false;
  // Wait for the task to actually exit so it's safe for the caller to
  // reuse the spinner region for other drawing.
  while(bgSpinnerTask != nullptr){
    vTaskDelay(pdMS_TO_TICKS(2));
  }
  bgSpinnerEmber = false;
}

// RAII scope-guard for the background spinner. Construct it after painting a
// static loading screen and before a blocking crypto op; it starts the core-1
// spinner and GUARANTEES bgSpinnerStop() runs on every exit path — normal
// return, early error return, break, or exception — so the spinner task can
// never leak and scribble over the next screen. Usage:
//   { BgSpin _spin(C_GREEN);  ...blocking work, returns/breaks ok... }
// The spinner stops automatically when _spin goes out of scope.
struct BgSpin {
  BgSpin(uint16_t col){ bgSpinnerStart(col); }
  ~BgSpin(){ bgSpinnerStop(); }
  // Manual early stop (e.g. just before drawing a success/failure screen
  // inside the same scope). Safe to call more than once.
  void stop(){ bgSpinnerStop(); }
};

// ── Background button polling task ───────────────────────────────────────
// Buttons are polled by Button::poll() which checks digitalRead and
// debounces. Without this task, poll() only runs when core 0's main loop
// reaches it — which doesn't happen for hundreds of ms at a time when
// core 0 is busy with ATECC operations, TLS handshakes, or NIP-46 request
// processing. During those windows the buttons are completely dead.
//
// Solution: dedicate a tiny task on core 1 that calls poll() on both
// buttons every 5ms. Core 1 is otherwise mostly idle. Buttons stay
// responsive regardless of core 0 load.
//
// Note: the existing in-line btn1.poll()/btn2.poll() calls scattered
// throughout the codebase remain harmless — poll() is idempotent
// (digitalRead + state update). They serve as belt-and-braces during
// blocking work where even core 1 might be briefly delayed.
//
// Forward declarations — Button struct and btn1/btn2 instances are
// defined further down. We just need to call .poll() on them, which
// the linker resolves.
struct Button;
extern Button btn1;
extern Button btn2;
extern Button btn3;   // SCROLL UP   (V21.1)
extern Button btn4;   // BACK/DECLINE (V21.1)
static TaskHandle_t btnPollTask = nullptr;
static TaskHandle_t g_prePinTaskH = nullptr;   // 11w: the PIN pad's task in the door hand-off gap (never sleeps the KEY itself)
static void btnPollTaskFn(void* arg);
void btnPollStart(){
  if(btnPollTask) return;
  // 3 KB since 1 Jan 2027: it also draws the page while the camera starts (scan_wait.h).
  xTaskCreatePinnedToCore(btnPollTaskFn, "btnPoll", 3072, nullptr, 2,
                          &btnPollTask, 1 /* core 1 */);
}



// Font load/unload helpers — always pair fSet with fEnd
static int currentFont = -1;

// Font slot pointers/sizes. Now set by fontsPreload() to embedded flash arrays.
// Indices match F_TITLE, F_HEAD, F_BODY, F_SMALL, F_MONO, F_HEAD_SM, F_DISPLAY.
static uint8_t* fontBufs[FONT_COUNT]      = {};
static uint32_t fontBufSizes[FONT_COUNT]  = {};

// Font slots now point directly at const arrays embedded in the signed
// firmware image (see fonts_data.h). No filenames, no filesystem, no RAM copy:
// TFT_eSPI reads the VLW straight from memory-mapped flash. The array for each
// slot, in F_* index order (F_TITLE..F_DISPLAY).
static const uint8_t* const fontData[FONT_COUNT] = {
  FONT_JetBrainsMono_Bold_24,   // F_TITLE
  FONT_Inter_Semibold_16,       // F_HEAD
  FONT_Inter_Regular_12,        // F_BODY
  FONT_Inter_Regular_10,        // F_SMALL
  FONT_JetBrainsMono_Regular_12,// F_MONO
  FONT_Inter_Semibold_10,       // F_HEAD_SM
  FONT_Archivo_Bold_28,         // F_DISPLAY    (fonts_brand.h)
  FONT_Archivo_Light_28,        // F_DISPLAY_LT (fonts_brand.h)
  FONT_Archivo_Bold_12,         // F_BRAND_B12  (fonts_brand.h)
  FONT_Archivo_Light_12,        // F_BRAND_L12  (fonts_brand.h)
  FONT_Archivo_Bold_14          // F_BRAND_B14  (fonts_brand.h)
};
static const uint32_t fontDataLen[FONT_COUNT] = {
  FONT_JetBrainsMono_Bold_24_len,
  FONT_Inter_Semibold_16_len,
  FONT_Inter_Regular_12_len,
  FONT_Inter_Regular_10_len,
  FONT_JetBrainsMono_Regular_12_len,
  FONT_Inter_Semibold_10_len,
  FONT_Archivo_Bold_28_len,
  FONT_Archivo_Light_28_len,
  FONT_Archivo_Bold_12_len,
  FONT_Archivo_Light_12_len,
  FONT_Archivo_Bold_14_len
};

// Point each font slot at its embedded array. No allocation, no I/O; kept as a
// function so the boot sequence and call site are unchanged.
void fontsPreload() {
  for(int i = 0; i < FONT_COUNT; i++){
    fontBufs[i]     = (uint8_t*)fontData[i];   // const cast: TFT_eSPI only reads
    fontBufSizes[i] = fontDataLen[i];
    LOG_BOOT("Font slot %d embedded (%u bytes)\n", i, (unsigned)fontDataLen[i]);
  }
}

void fSet(int font) {
  if(font < 0 || font >= FONT_COUNT) return;  // bounds check — bad token = no-op
  if(currentFont == font) return;
  if(currentFont >= 0) spr.unloadFont();
  if(fontBufs[font] && fontBufSizes[font] > 0)
    spr.loadFont(fontBufs[font]);
  else
    LOG_BOOT("Font %d not loaded\n", font);
  currentFont = font;
}

// Lazy end: keep the font loaded so the next fSet() with the same font
// short-circuits. The previous behaviour unloaded immediately, forcing a
// reload on every text draw. Switching fonts still does the right thing
// because fSet() unloads the previous font before loading the new one.
// Call fEndHard() if you genuinely need to free the font buffer reference
// (e.g. before extended sleep) — currently unused.
void fEnd() {
  // intentional no-op
}
void fEndHard() {
  if(currentFont >= 0) spr.unloadFont();
  currentFont = -1;
}

// Measure string width using current loaded font
int fWidth(const char* s) {
  return spr.textWidth(s);
}

// Draw string centred on x
void fDrawCentre(const char* s, int cx, int y) {
  int w = fWidth(s);
  spr.drawString(s, cx - w/2, y);
}
// 29 Oct 2026: page-language helpers, defined with uiBrandLabel (declared early: the footer uses them)
static void uiTrackLabel(const char* t, int cx, int y, uint16_t col, int track = 3);   // defined with uiBrandLabel
static int  uiTrackWidth(const char* t, int track);
static void uiHoldFooter(const char* action, const char* sub, float p, uint16_t col = C_EB_BRASS);
// 11hd: the smooth hold bar (defined with uiHoldFooter).
struct HoldBar {
  const char* action; uint16_t col; int lastFill; bool lastHeld;
  uint32_t shownAt, heldAt, heldMs, fulls, pushes, heldPushes;
};
static void holdBarBegin(HoldBar& h, const char* action, uint16_t col);
static void holdBarDrawn(HoldBar& h);
static void holdBarTick(HoldBar& h, float p, const char* sub, const char* heldSub);
static void holdBarLog(HoldBar& h, const char* what, const char* how);

// Draw string right-aligned
void fDrawRight(const char* s, int rx, int y) {
  int w = fWidth(s);
  spr.drawString(s, rx - w, y);
}

// ── v21 UI helpers ────────────────────────────────────────────────────────
void uiCard(int y, int h, const char* title, const char* desc, bool sel,
            uint16_t accent = C_GREEN);
void uiAsk(const char* question, const char* detail = nullptr);
void uiPill(int x, int y, int w, int h, uint16_t bg, uint16_t textCol,
            const char* label, bool ghost=false, uint16_t borderCol=0) {
  int r = h / 2;
  if (ghost) spr.drawRoundRect(x, y, w, h, r, borderCol ? borderCol : C_BORDER2);
  else       spr.fillRoundRect(x, y, w, h, r, bg);
  fSet(F_BODY); spr.setTextColor(textCol);
  int tw = spr.textWidth(label);
  spr.drawString(label, x + (w - tw) / 2, y + (h - 12) / 2);
  fEnd();
}

// ── uiCard: THE choice card ─────────────────────────────────────────────────
// Same shape as runNostrMenu()'s cards, which is the layout in this product
// that already solves "240x240 with no room to waste": inset rounded panel,
// CAPS title at F_HEAD, one-line description at F_BODY, and NO header or
// footer so the cards own the whole screen.
//
// Selection is shown by the BORDER and the TITLE COLOUR, not by inverting the
// row. That matters: the description stays C_TEXT2 on every card, so the
// option you have NOT selected is still fully readable — you can compare two
// choices without scrolling between them. A dimmed alternative forces the user
// to select something just to read it.
void uiCard(int y, int h, const char* title, const char* desc,
            bool sel, uint16_t accent) {
  const int X = 12, W = 216;
  spr.fillRoundRect(X, y, W, h, 10, sel ? C_PANEL2 : C_PANEL);
  spr.drawRoundRect(X, y, W, h, 10, sel ? accent : C_BORDER2);
  const int textX = X + 16;
  fSet(F_HEAD); spr.setTextColor(sel ? accent : C_FG);
  spr.drawString(title, textX, y + 14); fEnd();
  if (desc && *desc) {
    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    spr.drawString(desc, textX, y + 40); fEnd();
  }
}

// Onboarding question block. Onboarding drops uiHeader AND uiFooter: the
// header's 28px strip plus the footer's mode-glyph/battery row cost ~58px of a
// 240px screen to show a section name and status the user cannot act on during
// setup. The question itself does the header's job and can be twice the size.
// 29 Oct 2026 (page language): the question as tracked caps (Archivo Bold 14,
// or 12 if it is long), the detail in Archivo 13 grey. Same y band as before
// (8..44) so every card layout under it stands.
void uiAsk(const char* question, const char* detail) {
  char up[40]; size_t i = 0;
  for(; question[i] && i + 1 < sizeof up; i++) up[i] = (question[i] >= 'a' && question[i] <= 'z') ? question[i] - 32 : question[i];
  up[i] = 0;
  int w = 0; fSet(F_BRAND_B14);
  for(const char* q = up; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + 2; }
  int font = (w - 2 <= 224) ? F_BRAND_B14 : F_BRAND_B12;
  fSet(font); spr.setTextColor(C_EB_INK);
  w = 0; for(const char* q = up; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + 2; }
  int x = 120 - (w - 2) / 2;
  for(const char* q = up; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 10); x += spr.textWidth(c) + 2; }
  if (detail && *detail) {
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    spr.drawString(detail, 120 - spr.textWidth(detail) / 2, 30);
    fEndHard();
  }
}

void uiPanel(int x, int y, int w, int h,
             uint16_t bg=C_PANEL, uint16_t border=C_BORDER) {
  spr.fillRoundRect(x, y, w, h, 8, bg);
  spr.drawRoundRect(x, y, w, h, 8, border);
}

void uiBadge(const char* label, int x, int y, uint16_t col) {
  fSet(F_SMALL); spr.setTextColor(col);
  int tw = spr.textWidth(label);
  fEnd();
  spr.drawRoundRect(x, y, tw + 14, 15, 4, col);
  fSet(F_SMALL); spr.setTextColor(col);
  spr.drawString(label, x + 7, y + 3);
  fEnd();
}

// Geometric right-pointing chevron `›`. Cleaner than the typographic `>`
// glyph used previously — sharper apex, anti-aliased edges via drawWideLine,
// sized independently of the menu font. Apex at (cx,cy); the back edges
// extend w pixels to the left and h pixels above/below.
//
// Use for "select this" indicators on menu rows. For the standard 38px-row
// menus, w=5 h=7 thickness=2 reads as a balanced, modern caret.
void drawChevronRight(int cx, int cy, int w, int h, int thickness, uint16_t col){
  spr.drawWideLine(cx - w, cy - h, cx, cy, thickness, col);
  spr.drawWideLine(cx, cy, cx - w, cy + h, thickness, col);
}
void drawChevronLeft(int cx, int cy, int w, int h, int thickness, uint16_t col){
  spr.drawWideLine(cx + w, cy - h, cx, cy, thickness, col);
  spr.drawWideLine(cx, cy, cx + w, cy + h, thickness, col);
}

// ── Clean restart ──────────────────────────────────────────────────────────
void cleanRestart() {
  WiFi.persistent(true);       // restore normal WiFi persistence
  WiFi.setAutoReconnect(true); // restore auto-reconnect
  fEnd();
  spr.fillSprite(C_BG);
  DISP_LOCK(); spr.pushSprite(0,0); DISP_UNLOCK();
  tft.fillScreen(TFT_BLACK);
  delay(60);
  ESP.restart();
}

// ── WiFi credentials ───────────────────────────────────────────────────────
// ── Multi-network WiFi storage ─────────────────────────────────────────────
// Stores up to 5 networks as JSON in Preferences.
// On connect, tries each in order, connects to first that responds.

#define WIFI_MAX_NETWORKS 5

struct WifiNetwork { char ssid[64]; char pass[64]; };
WifiNetwork wifiNetworks[WIFI_MAX_NETWORKS];
int wifiNetworkCount = 0;
char wifiSSID[64] = {0}; // currently connected SSID
char wifiPass[64] = {0};
bool wifiProvisioned = false;

void wifiLoadCredentials(){
  Preferences p; p.begin("wifi", true);
  // Try new multi-network format first
  String json = p.getString("networks", "");
  // Fall back to legacy single-network format
  if(json.length() == 0){
    String s = p.getString("ssid", "");
    String pw = p.getString("pass", "");
    p.end();
    if(s.length() > 0){
      strncpy(wifiNetworks[0].ssid, s.c_str(), 63);
      strncpy(wifiNetworks[0].pass, pw.c_str(), 63);
      wifiNetworkCount = 1;
      wifiProvisioned = true;
    }
    return;
  }
  p.end();
  // Parse JSON array: [{"s":"ssid","p":"pass"},...]
  wifiNetworkCount = 0;
  int idx = 0;
  while(wifiNetworkCount < WIFI_MAX_NETWORKS){
    int start = json.indexOf('{', idx);
    if(start < 0) break;
    int end = json.indexOf('}', start);
    if(end < 0) break;
    String entry = json.substring(start+1, end);
    // Extract s and p fields
    int si = entry.indexOf("\"s\":\"");
    int pi = entry.indexOf("\"p\":\"");
    if(si >= 0 && pi >= 0){
      int sstart = si + 5;
      int send = entry.indexOf('"', sstart);
      int pstart = pi + 5;
      int pend = entry.indexOf('"', pstart);
      if(send > sstart && pend > pstart){
        String ssid = entry.substring(sstart, send);
        String pass = entry.substring(pstart, pend);
        strncpy(wifiNetworks[wifiNetworkCount].ssid, ssid.c_str(), 63);
        strncpy(wifiNetworks[wifiNetworkCount].pass, pass.c_str(), 63);
        wifiNetworkCount++;
      }
    }
    idx = end + 1;
  }
  wifiProvisioned = wifiNetworkCount > 0;
}

void wifiSaveNetworks(){
  String json = "[";
  for(int i = 0; i < wifiNetworkCount; i++){
    if(i > 0) json += ",";
    json += "{\"s\":\"";
    json += wifiNetworks[i].ssid;
    json += "\",\"p\":\"";
    json += wifiNetworks[i].pass;
    json += "\"}";
  }
  json += "]";
  Preferences p; p.begin("wifi", false);
  p.putString("networks", json);
  // Clear legacy keys
  p.remove("ssid"); p.remove("pass");
  p.end();
}

void wifiSaveCredentials(const char* ssid, const char* pass){
  // Add network if not already in list, otherwise update password
  for(int i = 0; i < wifiNetworkCount; i++){
    if(strcmp(wifiNetworks[i].ssid, ssid) == 0){
      strncpy(wifiNetworks[i].pass, pass, 63);
      wifiSaveNetworks();
      wifiProvisioned = true;
      return;
    }
  }
  // Add new — shift if at max
  if(wifiNetworkCount >= WIFI_MAX_NETWORKS){
    // Remove oldest (index 0), shift down
    for(int i = 0; i < WIFI_MAX_NETWORKS-1; i++) wifiNetworks[i] = wifiNetworks[i+1];
    wifiNetworkCount = WIFI_MAX_NETWORKS-1;
  }
  strncpy(wifiNetworks[wifiNetworkCount].ssid, ssid, 63);
  strncpy(wifiNetworks[wifiNetworkCount].pass, pass, 63);
  wifiNetworkCount++;
  wifiSaveNetworks();
  wifiProvisioned = true;
}

void wifiRemoveNetwork(int idx){
  if(idx < 0 || idx >= wifiNetworkCount) return;
  for(int i = idx; i < wifiNetworkCount-1; i++) wifiNetworks[i] = wifiNetworks[i+1];
  wifiNetworkCount--;
  wifiSaveNetworks();
  wifiProvisioned = wifiNetworkCount > 0;
}

void wifiClearCredentials(){
  // 19 Oct 2026: forget for real. The ESP32 WiFi stack keeps its own copy of
  // the last network joined (WiFi.persistent is on), so erase that too, and
  // zero the RAM copies of every SSID and password.
  WiFi.disconnect(true, true);          // radio off + erase the stack's stored config
  memset(wifiNetworks, 0, sizeof(wifiNetworks));
  wifiNetworkCount = 0;
  memset(wifiSSID, 0, sizeof(wifiSSID)); memset(wifiPass, 0, sizeof(wifiPass));
  wifiProvisioned = false;
  Preferences p; p.begin("wifi", false);
  p.remove("networks"); p.remove("ssid"); p.remove("pass");
  p.end();
}
