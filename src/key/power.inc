// key/power.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Power: Wi-Fi saving, light sleep, measurements, link diagnostics.

// ── Power management ───────────────────────────────────────────────────────
// CPU runs at 80MHz by default — saves ~60mA vs 240MHz
// Boost to 240MHz for CIPHER and active signing, drop back after.
// WiFi modem sleep enabled in all network modes — saves ~60mA idle.

uint32_t g_pwrBoostMs = 0;   // last pwrBoost(); the loop safety net waits 3 s past it
#if CONFIG_PM_ENABLE
// PM build: the Arduino core's setCpuFrequencyMhz() installs ITS OWN
// esp_pm_configure (with frequency scaling) every call, silently replacing
// the fixed-frequency + light-sleep config from pmInit(). Every pwrBoost /
// pwrIdle therefore re-enabled scaling and the backlight flickered until the
// next reconfigure. Go through esp_pm_configure directly: min = max, sleep on.
// 9n (8 Nov 2026): light sleep only once pmInit() has made its locks. A boost
// in setup() (before pmInit) used to switch naps on with no USB hold in place;
// in the FIDO light-sleep build that could drop the KEY off the PC mid-enumeration.
static bool pmLightSleepActive=false;
static void pwrSetMhz(int mhz){
  // 10v: no light sleep at all while a scan holds the camera (bench 9 Nov:
  // the light-sleep build's scans ran 20-40x slower than the standard build's
  // with the no-sleep locks held; this takes the sleep machinery out entirely).
  esp_pm_config_t pm = { .max_freq_mhz = mhz, .min_freq_mhz = mhz, .light_sleep_enable = pmLightSleepActive && !g_camHold };
  esp_pm_configure(&pm);
}
// 30 Oct 2026: a boost another TASK needs (the FIDO task's public-key
// recovery, ~0.8 s at 240 MHz, 2.4 s at 80) is held against the main loop's
// screens, which call pwrIdle() freely: on silicon the register prompt closing
// dropped the clock under the recovery. pwrBoostHold(ms) keeps 240 MHz until
// the hold ends; pwrIdle() inside it does nothing.
static volatile uint32_t g_pwrHoldUntil = 0;
static bool pwrHeld(){ return (int32_t)(g_pwrHoldUntil - millis()) > 0; }
void pwrBoost()    { pwrSetMhz(240); g_pwrBoostMs = millis(); }
void pwrIdle()     { if(pwrHeld()) return; if(camOwnsClock()){ g_pwrIdleRefused++; return; } pwrSetMhz(80);  }   // 10q: not under a scan
#else
static volatile uint32_t g_pwrHoldUntil = 0;
static bool pwrHeld(){ return (int32_t)(g_pwrHoldUntil - millis()) > 0; }
void pwrBoost()    { setCpuFrequencyMhz(240); g_pwrBoostMs = millis(); }
void pwrIdle()     { if(pwrHeld()) return; if(camOwnsClock()){ g_pwrIdleRefused++; return; } setCpuFrequencyMhz(80);  }   // 10q
#endif
void pwrBoostHold(uint32_t ms){ g_pwrHoldUntil = millis() + ms; pwrBoost(); }
void pwrHoldEnd(){ g_pwrHoldUntil = millis(); }
// 11ez (26 Nov 2026, Josh: "opening passkeys and codes and settings feels
// delayed - boost to 240 for x time after any button press"): every press a
// screen takes holds 240 MHz for 5 s, so the screen it opens (fonts, the
// sprite push, record reads, crypto) runs at full speed; the clock drops back
// to 80 MHz 5 s after the last press. A press while already held only moves
// the end of the hold (no clock change).
void pwrHoldAtLeast(uint32_t ms){
  const uint32_t until = millis() + ms;
  if(pwrHeld() && getCpuFrequencyMhz() >= 240){ if((int32_t)(until - g_pwrHoldUntil) > 0) g_pwrHoldUntil = until; return; }
  pwrBoostHold(ms);
}
#define PRESS_BOOST_MS 5000
void pressBoost(){
  const uint32_t until = millis() + PRESS_BOOST_MS;
  if(pwrHeld() && getCpuFrequencyMhz() >= 240){ if((int32_t)(until - g_pwrHoldUntil) > 0) g_pwrHoldUntil = until; return; }
  pwrBoostHold(PRESS_BOOST_MS);
}
// 2 Oct 2026: the "boost-inversion safety net at the bottom of loop()" that
// several comments rely on did not exist - loop() only LOGGED the clock. Every
// relay sign request (processNip46Request -> pwrBoost) therefore left the chip
// at 240 MHz until the next reboot: +25-60 mA, the "max power in WiFi again
// after a follow" symptom. Drops to 80 MHz once nothing has boosted for 3 s
// and no camera/scan state owns the clock.
// 10q: close the scan record and keep it (PSRAM) for the cable. It prints at
// once too (seen only with the cable in); a scan made on battery prints when
// a monitor is back (pmCensusTick) or on "pm".
static void scanRecEnd(const char* how){
  if(!g_scanRec.on) return;
  g_scanRec.on = false;
  const uint32_t dur = millis() - g_scanRec.t0, naps1 = pmNapCount();
  if(!g_scanReport) g_scanReport = (char*)heap_caps_malloc(1280, MALLOC_CAP_SPIRAM);
  if(!g_scanReport) return;
  const bool onBatt = !batteryCharging();
  char naps[24]; if(naps1 == 0xFFFFFFFFu || g_scanRec.naps0 == 0xFFFFFFFFu) snprintf(naps, sizeof naps, "not counted"); else snprintf(naps, sizeof naps, "%lu", (unsigned long)(naps1 - g_scanRec.naps0));
  int o = snprintf(g_scanReport, 1280,
    "[SCAN] last scan (drop %s), %s, %s: %.1f s, %lu grabs (%lu frames, %lu with none), %.0f ms per grab on average, slowest %lu ms, longest gap between grabs %lu ms\n"
    "[SCAN]   first frame %lu ms after the scan opened | CPU %d to %d MHz | 80 MHz drops refused during it: %lu | light-sleep naps during it: %s | internal RAM low %lu | web requests during it: %lu\n",
    FAVILLA_BENCH_DROP, onBatt ? "on battery" : "cable in", how, dur / 1000.0,
    (unsigned long)g_scanRec.calls, (unsigned long)g_scanRec.frames, (unsigned long)g_scanRec.noFrame,
    g_scanRec.calls ? g_scanRec.callUs / 1000.0 / g_scanRec.calls : 0.0, (unsigned long)g_scanRec.maxCallMs, (unsigned long)g_scanRec.maxGapMs,
    (unsigned long)g_scanRec.firstFrameMs, g_scanRec.minMhz == 9999 ? 0 : g_scanRec.minMhz, g_scanRec.maxMhz, (unsigned long)(g_pwrIdleRefused - g_scanRec.idleRefused), naps,
    (unsigned long)(g_scanRec.minInt == 0xFFFFFFFF ? 0 : g_scanRec.minInt), (unsigned long)(g_httpCount - g_scanRec.http0));
  // 10t: where the scan's time went
  if(o > 0 && o < 1200){
    o += snprintf(g_scanReport + o, 1280 - o, "[SCAN]   waiting for the camera %.0f%% of the scan | camera driver overflow warnings %lu | sensor frames (VSYNC) %lu a second (0: not measured) | PCLK changes seen in 0.5 s %lu | LCD_CAM clock source %lu, divider %lu (want 3 and %lu) | light sleep switched off for the scan: %s | CPU by task:",
                  dur ? 100.0 * (g_scanRec.grabUs / 1000.0) / dur : 0.0, (unsigned long)g_scanRec.ovf,
                  (unsigned long)g_scanRec.vsyncPerSec, (unsigned long)g_scanRec.pclkSeen, (unsigned long)g_scanRec.camClkSel, (unsigned long)g_scanRec.camClkDiv, (unsigned long)(160000000UL / CAM_XCLK_HZ),
#if CONFIG_PM_ENABLE
                  "yes (10v), CPU and APB max locks held (11b)"
#else
                  "no light sleep in this build"
#endif
                  );
    if(o > 0 && o < 1270) o += (int)scanTasksEnd(g_scanReport + o, 1280 - o - 2);
    if(o > 0 && o < 1278){ g_scanReport[o++] = '\n'; g_scanReport[o] = 0; }
  }
  g_scanUnprinted = onBatt;
  Serial.print(g_scanReport);
}
void pwrIdleSafetyNet(){
  if(getCpuFrequencyMhz() <= 80) return;
  if(pmManualHold > 0) return;
  if(currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN || currentState==ST_CIPHER) return;
  if(millis() - g_pwrBoostMs < 3000) return;
  if(pwrHeld()) return;   // 3 Nov 2026 (bench): a hold kept 240 MHz, so pwrIdle() did nothing and this logged every ~12 ms (900 lines during one PWA send)
  pwrIdle();
  LOG_BOOT("[FREQ] safety net: 240 -> 80 MHz (state=%d)\n", (int)currentState);
}
// ── WiFi power-save policy (single owner) ────────────────────────────────────
// EARLIER BUG, fixed here: the rule was "PS_NONE only while a CONFIRMED session
// exists". That left the radio asleep between DTIM beacons during connection
// ESTABLISHMENT — exactly when the PWA is hammering /api/session and /api/info
// trying to get in. Power-save was therefore working against the handshake that
// would have switched it off: an inverted incentive that made first-connect and
// post-reboot reconnect slower and flakier than steady state.
//
// New rule: stay awake while a session is live OR while a client has talked to
// us recently. g_httpStart is stamped by httpReqMark() on EVERY request (see the
// [HTTP] timing block), so "recently" covers the whole connect attempt, not just
// the connected state. Falls back to MIN_MODEM once genuinely idle.
#define WIFI_AWAKE_AFTER_HTTP_MS 6000UL    // 2 Oct 2026: 15 s -> 6 s; a follow is 2-3 requests a second apart, each re-stamps the window

// WIFI_PS_ALWAYS_AWAKE: 1 = never power-save as a station; the receiver stays on
// permanently (WIFI_PS_NONE). Removes ALL beacon-interval latency — no request
// ever waits for the next DTIM — at the cost of roughly 30-40 mA while connected.
// For scale: STA with MIN_MODEM measured ~40 mA and AP mode ~110-120 mA, so an
// always-awake station still draws well under hotspot mode, which already ships.
// Deep-sleep standby is unaffected (the radio is off there either way).
// Set to 0 to restore the recent-HTTP policy below.
// 28 Sep 2026: OFF. Bench (INA232 checked against a meter): 125 mA awake on
// WiFi with PS_NONE. The receiver now dozes between DTIM beacons unless a PWA
// request landed in the last WIFI_AWAKE_AFTER_HTTP_MS. The confirmed-session
// clause was dropped from the policy at the same time: sessions live for the
// whole boot once paired, so it kept PS_NONE on all day and the flag may as
// well have stayed 1. Cost: the first request after a quiet spell waits up to
// one DTIM interval (100-300 ms) for the radio; relay pushes arrive with the
// same delay. fsecSyncPowerMode() in session_sec.h was made a no-op for the
// same reason (it forced PS_NONE behind wifiApplyPs's back).
#define WIFI_PS_ALWAYS_AWAKE 0

static bool g_psAwake = false;        // what we last actually set — avoids re-calling every loop

static bool wifiWantAwake(){
  { uint32_t u = g_bigSendUntil; if (u && (int32_t)(u - millis()) > 0) return true; }   // the PWA shell is being sent
#if WIFI_PS_ALWAYS_AWAKE
  return true;
#else
  // 2 Oct 2026 (Josh): bunker mode is a stationary appliance - it is a remote
  // signer that must never miss a relay push, and it is almost always on USB.
  // Radio fully awake (PS_NONE) the whole time bunker is on; no MIN, no MAX.
  // Portable use (bunker off) keeps the three-state policy below.
  if (bunkerActive) return true;
  if ((int32_t)(g_wifiHoldUntil - millis()) > 0) return true;   // relay-side work in flight
  // Only SEALED requests (sign, decrypt, unlock, follow...) open the window:
  // the app's idle /info poll and the heartbeat must not. g_sessionApiMs is
  // stamped by fsec::apiCheckAuth2 on success. Pairing/session set-up is not
  // sealed yet, so the plain HTTP stamp still counts for a short grace.
  uint32_t last = g_sessionApiMs;
  if (last && (uint32_t)(millis() - last) < WIFI_AWAKE_AFTER_HTTP_MS) return true;
  // Plain (unsealed) requests earn the window ONLY when they are the pairing /
  // session handshake, judged by path. A blanket 5 s grace here kept the radio
  // up 5 s in every 6 against the app's /api/info poll (bench 28 Sep).
  uint32_t plain = g_httpStart;
  if (plain && (uint32_t)(millis() - plain) < WIFI_AWAKE_AFTER_HTTP_MS){
    const char* p = g_httpLastPath;
    if (!strncmp(p, "/api/session", 12) || !strncmp(p, "/api/pair", 9) || !strncmp(p, "/api/pwa-hello", 14)) return true;
  }
  return false;
#endif
}
// force=true re-asserts even if unchanged (used right after a (re)connect, where
// the driver's ps setting is reset by association).
// 2 Oct 2026: three states. Awake = PS_NONE (request in flight). Idle with the
// screen lit = MIN_MODEM (radio wakes every DTIM beacon, ~100 ms on most
// routers; first request waits <= one DTIM). Idle and DIMMED = MAX_MODEM: with
// sta.listen_interval left at 0 the IDF defaults it to 3 beacons, so the radio
// wakes every ~300 ms instead of every 100 - roughly a third of the beacon
// wakes, which were the bulk of the 32 mA dimmed station floor measured with
// light sleep on. Cost: up to ~300 ms extra latency on a request that arrives
// while the screen is dark. The Battery page Sleep row shows "ps MAX" here.
// History: an earlier MAX_MODEM escalation was removed because a wrong gate
// left it on with relay sockets / bunker subscriptions live and they starved
// (see tickWifiIdlePower). This gate is the dim flag only: the first button
// press returns to MIN, a request to NONE. Set WIFI_DIM_MAX_MODEM 0 to revert.
#define WIFI_DIM_MAX_MODEM 1
enum : uint8_t { WPS_AWAKE = 0, WPS_IDLE = 1, WPS_DIM = 2, WPS_UNSET = 0xFF };
static uint8_t g_psState = WPS_UNSET;
static void wifiApplyPs(bool force){
  bool want = wifiWantAwake();
  uint8_t st = want ? WPS_AWAKE : ((WIFI_DIM_MAX_MODEM && dimActive) ? WPS_DIM : WPS_IDLE);
  if (!force && st == g_psState) return;
  esp_wifi_set_ps(st==WPS_AWAKE ? WIFI_PS_NONE : st==WPS_DIM ? WIFI_PS_MAX_MODEM : WIFI_PS_MIN_MODEM);
  if (st != g_psState)
    LINK_LOG("[PWR] wifi ps -> %s  (always=%d session=%d recentHttp=%d)\n",
             st==WPS_AWAKE ? "NONE(awake)" : st==WPS_DIM ? "MAX_MODEM(dimmed)" : "MIN_MODEM(idle)",
             (int)WIFI_PS_ALWAYS_AWAKE,
             (int)fsec::fsecHasConfirmedSession(),
             (int)(g_httpStart && (uint32_t)(millis()-g_httpStart) < WIFI_AWAKE_AFTER_HTTP_MS));
  g_psState = st;
  g_psAwake = want;
}

void pwrWifiSave() {
  // Called on every (re)connect. Re-assert the policy rather than blindly
  // forcing MIN_MODEM — association resets the driver's ps state.
  wifiApplyPs(true);
}

// ── Adaptive WiFi link boost ─────────────────────────────────────────────
// When the station link to the router is weak (low RSSI), push TX power to
// max and disable modem-sleep so the radio stays awake to hold the link.
// When the link is healthy, fall back to modem-sleep to save battery. Only
// meaningful in station mode (NETWORK); AP/hotspot mode is unaffected.
// NOTE (V21.1 bench): boost is aggressive here — max TX + PS_NONE raises
// current draw. Re-tune the threshold / re-enable conservative behaviour
// before shipping on battery (this board browned out earlier in bring-up).
// TX power can only help the device->router (TX) leg; it cannot improve RX
// sensitivity, so a weak-RX board still trails a stronger one at range.
bool wifiBoosted = false;
void wifiAdaptiveLinkTick(){
  // V21.1: DISABLED. The aggressive boost (max TX + PS_NONE) appeared to make
  // PWA loading WORSE on this board — consistent with either current-spike
  // rail sag (max TX) or driving more power into a poorly-matched antenna
  // (raising the noise floor / desensitizing RX). Reverted to stock power
  // behaviour to confirm the PWA loads again. Re-enable selectively only if
  // a controlled test shows it helps. Body left empty intentionally.
  return;
}
__attribute__((unused)) static void wifiAdaptiveLinkTick_DISABLED(){
  // Only when associated as a station. WiFi.RSSI() is the live link RSSI.
  if(WiFi.status()!=WL_CONNECTED) return;
  int rssi = WiFi.RSSI();
  if(rssi==0) return;  // not a valid reading yet

  const int BOOST_ON  = -70;   // weaker than this -> boost
  const int BOOST_OFF = -62;   // stronger than this -> relax (hysteresis gap)

  if(!wifiBoosted && rssi <= BOOST_ON){
    // Was esp_wifi_set_max_tx_power(84) — 21 dBm, which now violates the
    // RF-exposure cap. Re-apply the user's capped level instead; the useful
    // half of this boost is PS_NONE holding the radio awake, not raw power.
    wifiApplyTxPower();
    esp_wifi_set_ps(WIFI_PS_NONE);   // keep radio awake to hold weak link
    wifiBoosted = true;
    LOG_NET("[RFDIAG] link weak (%d dBm) -> TX max + PS_NONE\n", rssi);
  } else if(wifiBoosted && rssi >= BOOST_OFF){
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);  // link recovered -> save battery
    wifiBoosted = false;
    LOG_NET("[RFDIAG] link ok (%d dBm) -> modem-sleep restored\n", rssi);
  }
}

// ── Stage 1: WiFi idle power escalation (NETWORK/station only) ───────────────
// When connected as a station and idle (no buttons, no pending sign request)
// for a short grace period, escalate from MIN_MODEM to MAX_MODEM modem-sleep:
// the radio dozes longer between DTIM beacons for a meaningful idle saving. On
// ANY activity — button press, incoming sign request (pendingApproval), or an
// active scan — immediately drop back to MIN_MODEM for full responsiveness so
// incoming relay traffic / sign requests are serviced promptly.
//
// Gated to true station connections (WiFi.status()==WL_CONNECTED). In hotspot
// (AP) mode this does nothing useful — an AP must stay awake to beacon — so we
// skip it there. Light sleep (the bigger win) is a separate, riskier stage.
#define WIFI_DEEP_IDLE_MS 8000UL   // idle grace before deepening modem-sleep
static bool wifiDeepIdle=false;

// ── Stage 2: automatic light sleep ──────────────────────────────────────────
// Configures the ESP-IDF power-management framework so the core automatically
// drops into light sleep when idle (between FreeRTOS ticks / events), waking on
// GPIO, timers, and WiFi beacon activity. This is the big idle-current lever:
// it halts the core (~30mA) rather than spinning it at 80MHz. WiFi modem-sleep
// (Stage 1) coordinates so buffered packets at the DTIM beacon still wake us,
// so incoming sign requests are still received.
//
// REQUIRES CONFIG_PM_ENABLE + CONFIG_FREERTOS_USE_TICKLESS_IDLE in the build.
// Stock Arduino-ESP32 often ships these OFF, in which case esp_pm_configure
// returns ESP_ERR_NOT_SUPPORTED and nothing changes (safe no-op). We log the
// result so the bench test shows whether light sleep actually engaged — if it
// reports "not supported", the build needs PM enabled (custom sdkconfig) before
// this can help, and no behaviour changed in the meantime.
#if !CONFIG_PM_ENABLE
static bool pmLightSleepActive=false;   // the PM build declares it above pwrSetMhz
#endif
bool pmLightSleepIsActive(){ return pmLightSleepActive; }
// USB-CDC does not survive light sleep (the OTG peripheral loses its clock and
// the host sees a detach). Hold the no-sleep lock while a host has the port
// open; release it the moment the port closes. Polled from loop().
// True while a USB host is enumerated on the USB-Serial/JTAG port. The USJ
// peripheral's SOF frame index advances every 1 ms while a host is present
// and freezes when the cable is pulled, so "changed within the last 50 ms"
// is a physical attached/detached signal. Unlike (bool)Serial it does not
// depend on DTR, does not stick after unplug, and needs no driver — it is one
// register read. Call it from loop() (it needs to be polled to see change).
#ifdef FAVILLA_FIDO_PROBE
extern "C" bool tud_mounted(void);     // TinyUSB (usbd.c)
extern "C" bool tud_suspended(void);
#endif
static bool usbHostAttached(){
#ifdef FAVILLA_FIDO_PROBE
  // FIDO env: USB runs on the OTG controller (TinyUSB), so the USB-Serial/JTAG
  // SOF counter below never moves. 4 Nov 2026 (5w): this used to return true
  // always, which held light sleep off in EVERY mode (36 mA dimmed vs ~15 mA).
  // Ask TinyUSB instead: a host has configured us and the bus is not suspended.
  // On battery the bus goes idle, so suspended (or never mounted) lets it nap.
  // 2 s of hysteresis so a busy loop pass never reads as "host gone".
  // 11cl (bench 22 Nov: "lk1u" on battery after the cable was pulled, 40 mA
  // dark against ~15): without a VBUS sense pin the OTG controller never sees
  // the unplug, so TinyUSB can stay "mounted, not suspended" for good. Also ask
  // the bus itself: a host sends a start-of-frame every 1 ms, and the device
  // status register's frame number (DSTS.SOFFN) moves only while one does.
  // Same 2 s of hysteresis.
  {
    static uint32_t lastSeenMs = 0, lastFn = 0xFFFFFFFF;
    const uint32_t fn = (REG_READ(0x60080808) >> 8) & 0x3FFF;   // USB_DWC dsts_reg.soffn
    const bool frames = (fn != lastFn); lastFn = fn;
    if(frames && tud_mounted() && !tud_suspended()) lastSeenMs = millis();
    return lastSeenMs && (millis() - lastSeenMs) < 2000;
  }
#endif
  static uint32_t lastFrame = 0, lastChangeMs = 0;
  uint32_t f = REG_GET_FIELD(USB_SERIAL_JTAG_FRAM_NUM_REG, USB_SERIAL_JTAG_SOF_FRAME_INDEX);
  if(f != lastFrame){ lastFrame = f; lastChangeMs = millis(); }
  // 300 ms, not 50: a slow loop tick (big JSON, camera frame) must not read as
  // "host gone" for one pass and let a nap drop the USB console.
  return (millis() - lastChangeMs) < 300;
}
// 11is (24 Dec 2026, issue #154): the USB pull-up is on only when a cable is there
// (usb_cable.h says why and how it is judged). Called wherever the KEY polls:
// the light-sleep tick (which also keeps the gauge read) and pumpInputs().
static bool g_usbPullUp = true;            // what the USB controller was last told
static volatile bool g_usbOwnerOff = false;   // BITCOIN > USB data Off: stays off whatever is plugged in
void usbCableTick(){
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_BOARD_V4)
  static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED; static bool busy = false;
  static usbcable::Cable c; static uint32_t lastTick = 0, lastFn = 0xFFFFFFFF;
  const uint32_t now = millis();
  if(now - lastTick < 20) return;
  portENTER_CRITICAL(&mux); const bool mine = !busy; busy = true; portEXIT_CRITICAL(&mux);
  if(!mine) return;
  lastTick = now;
  if(!g_usbOwnerOff){
    usbcable::In in;
    in.now = now;
    const uint32_t fn = (REG_READ(0x60080808) >> 8) & 0x3FFF;   // USB_DWC dsts_reg.soffn, as in usbHostAttached
    in.frames = lastFn != 0xFFFFFFFF && fn != lastFn; lastFn = fn;
    in.gauge = ina.ok; in.amps = battAmps; in.lit = !dimActive;
    in.ampsAge = lastBattRead ? now - lastBattRead : 0xFFFFFFFF;
    const usbcable::Out o = c.step(in);
    if(o.readNow) lastBattRead = 0;   // the next battRead() reads at once
    if(o.pullUp != g_usbPullUp){
      g_usbPullUp = o.pullUp;
      if(o.pullUp) tud_connect(); else tud_disconnect();
      lastFn = 0xFFFFFFFF;
      static uint32_t said = 0; if(now - said > 60000UL || !said){ said = now; LOG_BOOT("[USB] data line %s (%.0f mA from the battery)\n", o.pullUp ? "on" : "off, nothing plugged in", battAmps * 1000.0f); }
    }
  }
  busy = false;
#endif
}
static void pmCensusStart(); static void pmCensusEnd(); static void pmCensusTick(bool usbHost); void pmCensusPrint();   // 9w (below)
bool g_usbHold = false;   // 11cj: the USB / boot-grace light-sleep hold is up
char g_usbHoldWhy[4] = "";   // 11cl: h = a host on the bus, p = charge current, b = first 60 s
void pmUsbSerialTick(){
#if CONFIG_PM_ENABLE
  // 2 Oct 2026: the first PM build bricked the USB link — the chip slept before
  // the host ever opened the port, so the port never enumerated and the
  // "host attached" lock could never engage. Now the lock is held whenever
  // (a) USB POWER is present (charge current seen by the INA / gauge), or
  // (b) the first 60 s after any boot (always a window to flash), or
  // (c) a host has the CDC port open. Light sleep only ever runs on battery.
  // (bool)Serial is NOT used: the HWCDC "host connected" flag can stay true
  // after the cable is pulled (no disconnect event), which held the lock
  // forever and pinned the dimmed floor at 39 mA. VBUS is judged by the
  // charge current the INA sees - a physical signal - plus the boot grace.
  //
  // 2 Oct 2026 (later): charge current is NOT enough. A full battery (charger
  // terminated, +0 mA) on a USB host read power=0, the 60 s grace expired,
  // the chip napped and the console went deaf until the next power cycle —
  // which is why the manufacturing station's `attest` step kept timing out.
  // `attached` is now the USB-Serial/JTAG SOF frame counter (usbHostAttached
  // above): a bus-level signal that ticks only while an enumerated host is on
  // the cable and freezes the moment it is pulled. Nothing to do with DTR.
  static bool& held = g_usbHold;   // 11cj: shown as "u" on the Battery page's Sleep row
  bool attached = usbHostAttached();
  bool usbPower = batteryCharging();
  usbCableTick();   // 11is
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_BOARD_V4)
  // 11is: while the KEY shows itself on USB it must be awake to answer (USB loses
  // its clock in light sleep); on battery in the dark the data line is off.
  if(g_usbPullUp && !g_usbOwnerOff && ina.ok) usbPower = true;
#endif
  bool bootGrace = millis() < 60000UL;
  bool want = attached || usbPower || bootGrace;
  { int k = 0; if(attached) g_usbHoldWhy[k++] = 'h'; if(usbPower) g_usbHoldWhy[k++] = 'p'; if(bootGrace) g_usbHoldWhy[k++] = 'b'; g_usbHoldWhy[k] = 0; }
  if(want && !held){ pmHoldWake(); held = true; LOG_NET("[PWR] light sleep held (usb=%d power=%d boot=%d)\n", (int)attached, (int)usbPower, (int)bootGrace); pmCensusEnd(); }
  else if(!want && held){ pmReleaseWake(); held = false; LOG_NET("[PWR] light sleep released (on battery, no host)\n"); pmCensusStart(); }
  pmCensusTick(attached);
#endif
}
// Always-compiled hold counter for the MANUAL light-sleep path
// (tryOfflineLightSleep / tryNetworkLightSleep). The esp_pm_lock below only
// exists when CONFIG_PM_ENABLE is set, which this build does not set — so
// without this counter every pmHoldWake() call was a no-op while manual light
// sleep carried on regardless.
volatile int pmManualHold=0;
#if CONFIG_PM_ENABLE
static esp_pm_lock_handle_t pmNoSleepLock=nullptr;
static int pmNoSleepDepth=0;
static esp_pm_lock_handle_t pmLitLock=nullptr;     // held while the backlight is on (see pmBacklightTick)
#endif
// ── 9w (8 Nov 2026): the power census ────────────────────────────────────────
// 26 mA dimmed in the NOSTR Bluetooth life, against 15 mA in the old Wi-Fi
// dim, and the radio and the always-on crystal explain only part of it. This
// measures, over each stretch on battery (from "light sleep released" to the
// cable coming back), how much of the time the chip was actually in light
// sleep, how many naps it took and how long they were, what woke it, which
// tasks used the CPU, and how often the screen or a hold kept it awake. The
// report prints when the cable is back and a monitor is listening, and again
// on the console command "pm". Light-sleep build only.
#if CONFIG_PM_ENABLE && CONFIG_PM_LIGHT_SLEEP_CALLBACKS
#include "esp_sleep.h"
static volatile uint32_t s_cnSleeps = 0, s_cnWake[20];
static volatile int64_t  s_cnSleptUs = 0;
static IRAM_ATTR esp_err_t pmCnExit(int64_t us, void*){
  s_cnSleeps++; s_cnSleptUs += us;
  const int c = (int)esp_sleep_get_wakeup_cause(); s_cnWake[c >= 0 && c < 20 ? c : 0]++;
  return ESP_OK;
}
static bool s_cnRegistered = false, s_cnOn = false, s_cnReady = false;
uint32_t pmNapCount(){ return s_cnRegistered ? s_cnSleeps : 0xFFFFFFFFu; }   // 10q
static int64_t s_cnT0 = 0, s_cnT1 = 0; static uint32_t s_cnTicks = 0, s_cnLit = 0, s_cnHeld = 0;
static double s_cnAmpSum = 0; static float s_cnAmpMin = 1e9f, s_cnAmpMax = -1e9f;   // 9z: the INA232's battery current, sampled each tick
static uint32_t s_cnSleeps0; static int64_t s_cnSlept0; static uint32_t s_cnWake0[20];
struct CnTask { char name[16]; uint32_t rt; };
static CnTask* s_cnTask0 = nullptr; static int s_cnN0 = 0; static uint32_t s_cnTot0 = 0;
static char* s_cnReport = nullptr;   // PSRAM, the last finished census
static int cnSnap(CnTask* out, int cap, uint32_t* tot){
  const UBaseType_t n = uxTaskGetNumberOfTasks();
  TaskStatus_t* st = (TaskStatus_t*)heap_caps_malloc(sizeof(TaskStatus_t) * (n + 4), MALLOC_CAP_SPIRAM);
  if(!st) return 0;
  const UBaseType_t got = uxTaskGetSystemState(st, n + 4, tot);
  int k = 0; for(UBaseType_t i = 0; i < got && k < cap; i++){ snprintf(out[k].name, sizeof out[k].name, "%s", st[i].pcTaskName); out[k].rt = st[i].ulRunTimeCounter; k++; }
  heap_caps_free(st); return k;
}
// 10t: the scan's CPU by task (same counters as the census)
static CnTask* s_scTask0 = nullptr; static int s_scN0 = 0; static uint32_t s_scTot0 = 0;
void scanTasksStart(){
  if(!s_scTask0) s_scTask0 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM);
  s_scN0 = s_scTask0 ? cnSnap(s_scTask0, 48, &s_scTot0) : 0;
}
size_t scanTasksEnd(char* out, size_t cap){
  if(!s_scTask0 || !s_scN0 || cap < 8){ if(cap) out[0] = 0; return 0; }
  CnTask* t1 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM); uint32_t tot1 = 0;
  if(!t1){ out[0] = 0; return 0; }
  const int n1 = cnSnap(t1, 48, &tot1);
  struct Row { const char* n; uint32_t d; } rows[48]; int nr = 0; const uint32_t dt = tot1 - s_scTot0;
  for(int i = 0; i < n1; i++){ uint32_t before = 0; for(int j = 0; j < s_scN0; j++) if(!strcmp(s_scTask0[j].name, t1[i].name)){ before = s_scTask0[j].rt; break; } rows[nr++] = { t1[i].name, t1[i].rt - before }; }
  for(int i = 0; i < nr; i++) for(int j = i + 1; j < nr; j++) if(rows[j].d > rows[i].d){ Row x = rows[i]; rows[i] = rows[j]; rows[j] = x; }
  size_t o = 0;
  for(int i = 0; i < nr && i < 8 && o < cap; i++){ int w = snprintf(out + o, cap - o, " %s %.1f%%", rows[i].n, dt ? 100.0 * rows[i].d / dt / 2 : 0.0); if(w < 0) break; o += (size_t)w; }
  if(o >= cap) o = cap - 1;
  heap_caps_free(t1); s_scN0 = 0;
  return o;
}
static void pmCensusStart(){
  if(!s_cnRegistered){
    esp_pm_sleep_cbs_register_config_t c = {}; c.exit_cb = pmCnExit;
    s_cnRegistered = esp_pm_light_sleep_register_cbs(&c) == ESP_OK;
    if(!s_cnRegistered){ LOG_BOOT("[PWR] census: could not hook light sleep\n"); return; }
  }
  if(!s_cnTask0) s_cnTask0 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM);
  if(!s_cnTask0) return;
  s_cnN0 = cnSnap(s_cnTask0, 48, &s_cnTot0);
  s_cnSleeps0 = s_cnSleeps; s_cnSlept0 = s_cnSleptUs; for(int i = 0; i < 20; i++) s_cnWake0[i] = s_cnWake[i];
  s_cnTicks = s_cnLit = s_cnHeld = 0; s_cnAmpSum = 0; s_cnAmpMin = 1e9f; s_cnAmpMax = -1e9f; s_cnT0 = esp_timer_get_time(); s_cnOn = true;
}
static void pmCensusEnd(){
  if(!s_cnOn) return; s_cnOn = false; s_cnT1 = esp_timer_get_time();
  const double win = (s_cnT1 - s_cnT0) / 1e6; if(win < 5) return;
  CnTask* t1 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM); uint32_t tot1 = 0;
  if(!t1) return; const int n1 = cnSnap(t1, 48, &tot1);
  if(!s_cnReport) s_cnReport = (char*)heap_caps_malloc(4096, MALLOC_CAP_SPIRAM);
  if(!s_cnReport){ heap_caps_free(t1); return; }
  char* r = s_cnReport; size_t cap = 4096, o = 0;
  #define CN(...) do{ if(o < cap) o += snprintf(r + o, cap - o, __VA_ARGS__); }while(0)
  const uint32_t ns = s_cnSleeps - s_cnSleeps0; const double slept = (s_cnSleptUs - s_cnSlept0) / 1e6;
  CN("[PWR] census, %.0f s on battery (drop %s):\n", win, FAVILLA_BENCH_DROP);
  if(s_cnTicks) CN("[PWR]   battery current %.1f mA average (INA232, %u samples, %.1f to %.1f mA)%s\n", 1000.0 * s_cnAmpSum / s_cnTicks, (unsigned)s_cnTicks, 1000.0f * s_cnAmpMin, 1000.0f * s_cnAmpMax, s_cnLit ? ", screen lit part of the time" : ", screen dark throughout");
  CN("[PWR]   in light sleep %.1f%% of the time: %u naps, %.1f per s, average %.1f ms\n", 100.0 * slept / win, (unsigned)ns, ns / win, ns ? 1000.0 * slept / ns : 0.0);
  CN("[PWR]   screen lit %.0f%% of the time, a wake hold on %.0f%% (sampled %u times)\n", s_cnTicks ? 100.0 * s_cnLit / s_cnTicks : 0.0, s_cnTicks ? 100.0 * s_cnHeld / s_cnTicks : 0.0, (unsigned)s_cnTicks);
  // 10a: esp_sleep_source_t in ESP-IDF 5.5 (UART1 and UART2 sit before WIFI; 9w had them missing, so "cocpu-trap" was Wi-Fi)
  static const char* wn[] = { "undefined", "all", "ext0", "ext1", "timer", "touch", "ulp", "gpio", "uart0", "uart1", "uart2", "wifi", "cocpu", "cocpu-trap", "bt", "vad", "vbat", "usb", "?", "?" };
  CN("[PWR]   woken by:"); for(int i = 0; i < 20; i++){ const uint32_t d = s_cnWake[i] - s_cnWake0[i]; if(d) CN(" %s %u (%.1f/s)", wn[i], (unsigned)d, d / win); } CN("\n");
  // tasks: CPU share over the window, the busiest first
  struct Row { const char* n; uint32_t d; } rows[48]; int nr = 0; const uint32_t dt = tot1 - s_cnTot0;
  for(int i = 0; i < n1; i++){ uint32_t before = 0; for(int j = 0; j < s_cnN0; j++) if(!strcmp(s_cnTask0[j].name, t1[i].name)){ before = s_cnTask0[j].rt; break; }
    rows[nr++] = { t1[i].name, t1[i].rt - before }; }
  for(int i = 0; i < nr; i++) for(int j = i + 1; j < nr; j++) if(rows[j].d > rows[i].d){ Row x = rows[i]; rows[i] = rows[j]; rows[j] = x; }
  CN("[PWR]   CPU by task (of both cores' time, IDLE is sleep or idle):");
  for(int i = 0; i < nr && i < 10; i++) CN(" %s %.1f%%", rows[i].n, dt ? 100.0 * rows[i].d / dt / 2 : 0.0);
  CN("\n");
  #undef CN
  heap_caps_free(t1); s_cnReady = true;
}
static void pmCensusTick(bool usbHost){
  if(s_cnOn){ s_cnTicks++; s_cnAmpSum += battAmps; if(battAmps < s_cnAmpMin) s_cnAmpMin = battAmps; if(battAmps > s_cnAmpMax) s_cnAmpMax = battAmps; if(!dimActive) s_cnLit++;   /* lit = not idle-dimmed, as pmBacklightTick judges it */ if(pmNoSleepDepth > 0) s_cnHeld++; }
  static uint32_t hostSince = 0;
  if(!usbHost){ hostSince = 0; return; }
  if(!hostSince) hostSince = millis();
  if(s_cnReady && millis() - hostSince > 4000){ s_cnReady = false; pmCensusPrint(); }
  else if(g_scanUnprinted && millis() - hostSince > 4000){ g_scanUnprinted = false; scanRecPrint(); }   // 10q: a scan made off the cable, not printed yet
}
static void scanRecPrint(){ if(g_scanReport) Serial.print(g_scanReport); }   // 10q
void pmCensusPrint(){
  scanRecPrint();
  if(!s_cnReport){ Serial.println("[PWR] census: none yet (unplug, let it run on battery, plug back in)"); return; }
  Serial.print(s_cnReport);
  char* b = (char*)heap_caps_malloc(3072, MALLOC_CAP_SPIRAM);
  if(b){ FILE* f = fmemopen(b, 3072, "w"); if(f){ esp_pm_dump_locks(f); fputc(0, f); fclose(f); b[3071] = 0; Serial.print("[PWR] locks now (cable in):\n"); Serial.print(b); } heap_caps_free(b); }
}
#else
static void pmCensusStart(){} static void pmCensusEnd(){} static void pmCensusTick(bool){}
uint32_t pmNapCount(){ return 0xFFFFFFFFu; }   // 10q
void scanTasksStart(){}
size_t scanTasksEnd(char* out, size_t cap){ if(cap) out[0] = 0; return 0; }
static void scanRecPrint(){ if(g_scanReport) Serial.print(g_scanReport); }
void pmCensusPrint(){ scanRecPrint(); Serial.println("[PWR] census: needs the light-sleep build (favilla_key_fido_pm)"); }
#endif
// ── 11cf (power, 21 Nov 2026): the dark census ─────────────────────────────
// The battery census above covers a whole stretch off the cable and prints on
// a serial monitor, which the vchan builds do not have. This one covers ONE
// dark stretch (screen off to screen on) and is read on the KEY itself: the
// Battery page's second view (ENTER). It answers "where do the dark mA go":
// how much of the time the chip slept, what woke it, which power locks were
// held and for how long (by name, from esp_pm_dump_locks), which tasks ran,
// how long the G0 spent in Stop, and how the accelerometer FIFO did. The
// average current comes from the Battery page's long-average reading while it
// was open in the dark; elsewhere that row is blank.
#if CONFIG_PM_ENABLE && CONFIG_PM_LIGHT_SLEEP_CALLBACKS
static DkLock* s_dkLk0 = nullptr; static int s_dkNLk0 = 0;
static CnTask* s_dkTk0 = nullptr; static int s_dkNTk0 = 0; static uint32_t s_dkTot0 = 0;
static uint32_t s_dkNaps0 = 0; static int64_t s_dkSlept0 = 0; static uint32_t s_dkWake0[20];
static const char* const s_dkWakeName[20] = { "undef", "all", "ext0", "ext1", "timer", "touch", "ulp", "gpio", "uart0", "uart1", "uart2", "wifi", "cocpu", "cocpu-trap", "bt", "vad", "vbat", "usb", "?", "?" };
// Parse esp_pm_dump_locks: "name type arg active count time_us pct%" per lock.
static int dkLockSnap(DkLock* out, int cap){
  char* b = (char*)heap_caps_malloc(3072, MALLOC_CAP_SPIRAM); if(!b) return 0;
  FILE* f = fmemopen(b, 3072, "w"); if(!f){ heap_caps_free(b); return 0; }
  esp_pm_dump_locks(f); fputc(0, f); fclose(f); b[3071] = 0;
  int k = 0; char* save = nullptr;
  for(char* line = strtok_r(b, "\n", &save); line && k < cap; line = strtok_r(nullptr, "\n", &save)){
    char name[16], type[16]; int arg = 0, act = 0, cnt = 0; long long us = 0;
    if(sscanf(line, "%15s %15s %d %d %d %lld", name, type, &arg, &act, &cnt, &us) == 6){ snprintf(out[k].n, sizeof out[k].n, "%s", name); out[k].us = us; k++; }
  }
  heap_caps_free(b); return k;
}
// 11cn: esp_timer_dump with ESP_TIMER_PROFILING: "name period alarm armed
// triggered skipped cb_time" per timer (name is 20 wide, or timer@<addr>).
struct DkTmr { char n[22]; uint32_t trig; };
static int dkTimerSnap(DkTmr* out, int cap){
#if CONFIG_ESP_TIMER_PROFILING
  char* b = (char*)heap_caps_malloc(6144, MALLOC_CAP_SPIRAM); if(!b) return 0;
  FILE* f = fmemopen(b, 6144, "w"); if(!f){ heap_caps_free(b); return 0; }
  esp_timer_dump(f); fputc(0, f); fclose(f); b[6143] = 0;
  int k = 0; char* save = nullptr;
  for(char* line = strtok_r(b, "\n", &save); line && k < cap; line = strtok_r(nullptr, "\n", &save)){
    char name[22]; long long per = 0, alarm = 0; int armed = 0, trig = 0;
    if(sscanf(line, "%21s %lld %lld %d %d", name, &per, &alarm, &armed, &trig) == 5){
      // 11co: many timers share a name (every NimBLE callout is "nimble_timer"),
      // so sum them per name; matching single timers by name mixed them up and
      // the difference wrapped (bench: "nimble_ti 35966130" a second)
      int j = 0; while(j < k && strcmp(out[j].n, name)) j++;
      if(j < k) out[j].trig += (uint32_t)trig;
      else { snprintf(out[k].n, sizeof out[k].n, "%s", name); out[k].trig = (uint32_t)trig; k++; }
    }
  }
  heap_caps_free(b); return k;
#else
  (void)out; (void)cap; return 0;
#endif
}
static DkTmr* s_dkTm0 = nullptr; static int s_dkNTm0 = 0;
static bool pmCnEnsureHook(){
  if(s_cnRegistered) return true;
  esp_pm_sleep_cbs_register_config_t c = {}; c.exit_cb = pmCnExit;
  s_cnRegistered = esp_pm_light_sleep_register_cbs(&c) == ESP_OK;
  return s_cnRegistered;
}
#endif
void darkCensusBegin(){
  g_dk = DarkCensus(); g_dk.on = true; g_dk.t0 = millis();
  g_dk.g0Stop0 = g0_stop_ms(); g_dk.g0Wk0 = g0_wakes(); g_dk.g0Rs0 = g0_courtesy_resleeps();
#ifdef FAVILLA_BOARD_V4
  g_dk.acD0 = accel.batchDrains; g_dk.acS0 = accel.batchSamples; g_dk.acO0 = accel.batchOverruns;
#endif
#if CONFIG_PM_ENABLE && CONFIG_PM_LIGHT_SLEEP_CALLBACKS
  if(pmLightSleepActive && pmCnEnsureHook()){
    if(!s_dkLk0) s_dkLk0 = (DkLock*)heap_caps_malloc(sizeof(DkLock) * 40, MALLOC_CAP_SPIRAM);
    if(!s_dkTk0) s_dkTk0 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM);
    s_dkNLk0 = s_dkLk0 ? dkLockSnap(s_dkLk0, 40) : 0;
    s_dkNTk0 = s_dkTk0 ? cnSnap(s_dkTk0, 48, &s_dkTot0) : 0;
    if(!s_dkTm0) s_dkTm0 = (DkTmr*)heap_caps_malloc(sizeof(DkTmr) * 64, MALLOC_CAP_SPIRAM);   // 11cn
    s_dkNTm0 = s_dkTm0 ? dkTimerSnap(s_dkTm0, 64) : 0;
    s_dkNaps0 = s_cnSleeps; s_dkSlept0 = s_cnSleptUs; for(int i = 0; i < 20; i++) s_dkWake0[i] = s_cnWake[i];
    g_dk.pm = true;
  }
#endif
}
void darkCensusEnd(){
  if(!g_dk.on) return;
  g_dk.on = false; g_dk.t1 = millis();
  if(g_dk.t1 - g_dk.t0 < 5000) return;   // a blink of dark tells nothing; keep the last real one
  g_dk.g0Stop1 = g0_stop_ms(); g_dk.g0Wk1 = g0_wakes(); g_dk.g0Rs1 = g0_courtesy_resleeps();
#ifdef FAVILLA_BOARD_V4
  g_dk.acD1 = accel.batchDrains; g_dk.acS1 = accel.batchSamples; g_dk.acO1 = accel.batchOverruns;
#endif
#if CONFIG_PM_ENABLE && CONFIG_PM_LIGHT_SLEEP_CALLBACKS
  if(g_dk.pm){
    const double win = (g_dk.t1 - g_dk.t0) / 1000.0;
    g_dk.naps = s_cnSleeps - s_dkNaps0; g_dk.sleptS = (s_cnSleptUs - s_dkSlept0) / 1e6;
    // the two commonest wake causes
    for(int r = 0; r < 2; r++){ int best = -1; uint32_t bn = 0;
      for(int i = 0; i < 20; i++){ uint32_t d = s_cnWake[i] - s_dkWake0[i]; bool taken = r == 1 && g_dk.wkN[0] && !strcmp(g_dk.wk[0], s_dkWakeName[i]); if(d > bn && !taken){ bn = d; best = i; } }
      if(best >= 0){ snprintf(g_dk.wk[r], sizeof g_dk.wk[r], "%s", s_dkWakeName[best]); g_dk.wkN[r] = bn; } }
    // the locks held longest in this stretch
    DkLock* l1 = (DkLock*)heap_caps_malloc(sizeof(DkLock) * 40, MALLOC_CAP_SPIRAM);
    if(l1 && s_dkLk0){
      const int n1 = dkLockSnap(l1, 40);
      for(int i = 0; i < n1; i++){ int64_t before = 0; for(int j = 0; j < s_dkNLk0; j++) if(!strcmp(s_dkLk0[j].n, l1[i].n)){ before = s_dkLk0[j].us; break; } l1[i].us -= before; }
      for(int r = 0; r < 3; r++){ int best = -1; int64_t bu = 0; for(int i = 0; i < n1; i++) if(l1[i].us > bu){ bu = l1[i].us; best = i; }
        if(best < 0 || bu < (int64_t)(win * 1e6 * 0.01)) break;   // under 1% is noise
        g_dk.top[r] = l1[best]; l1[best].us = 0; g_dk.nTop = r + 1; }
    }
    if(l1) heap_caps_free(l1);
    // the busiest tasks (not the idle tasks)
    CnTask* t1 = (CnTask*)heap_caps_malloc(sizeof(CnTask) * 48, MALLOC_CAP_SPIRAM); uint32_t tot1 = 0;
    if(t1 && s_dkTk0){
      const int n1 = cnSnap(t1, 48, &tot1); const uint32_t dt = tot1 - s_dkTot0;
      for(int r = 0; r < 2 && dt; r++){ int best = -1; uint32_t bd = 0;
        for(int i = 0; i < n1; i++){ if(!strncmp(t1[i].name, "IDLE", 4)) continue; uint32_t before = 0; for(int j = 0; j < s_dkNTk0; j++) if(!strcmp(s_dkTk0[j].name, t1[i].name)){ before = s_dkTk0[j].rt; break; }
          uint32_t d = t1[i].rt - before; if(r == 1 && !strcmp(g_dk.busy[0], t1[i].name)) continue; if(d > bd){ bd = d; best = i; } }
        if(best >= 0){ snprintf(g_dk.busy[r], sizeof g_dk.busy[r], "%s", t1[best].name); g_dk.busyPct[r] = 100.0f * bd / dt / 2; g_dk.nBusy = r + 1; } }
    }
    if(t1) heap_caps_free(t1);
    // 11cn: the two timers that fired most in this stretch
    DkTmr* m1 = (DkTmr*)heap_caps_malloc(sizeof(DkTmr) * 64, MALLOC_CAP_SPIRAM);
    if(m1 && s_dkTm0){
      const int n1 = dkTimerSnap(m1, 64);
      for(int i = 0; i < n1; i++){ uint32_t before = 0; for(int j = 0; j < s_dkNTm0; j++) if(!strcmp(s_dkTm0[j].n, m1[i].n)){ before = s_dkTm0[j].trig; break; } m1[i].trig = m1[i].trig >= before ? m1[i].trig - before : 0; }   // 11co: a timer deleted in the stretch takes its count with it
      for(int r = 0; r < 2; r++){ int best = -1; uint32_t bt = 0; for(int i = 0; i < n1; i++) if(m1[i].trig > bt){ bt = m1[i].trig; best = i; }
        if(best < 0) break;
        snprintf(g_dk.tmr[r], sizeof g_dk.tmr[r], "%s", m1[best].n); g_dk.tmrN[r] = bt; m1[best].trig = 0; g_dk.nTmr = r + 1; }
    }
    if(m1) heap_caps_free(m1);
  }
#endif
  g_dk.ready = true;
  LOG_NET("[PWR] dark census: %lu s, G0 in Stop %.0f%%, %lu G0 wakes, naps %lu, asleep %.0f%%\n", (unsigned long)((g_dk.t1 - g_dk.t0) / 1000),
          100.0 * (g_dk.g0Stop1 - g_dk.g0Stop0) / (double)(g_dk.t1 - g_dk.t0), (unsigned long)(g_dk.g0Wk1 - g_dk.g0Wk0), (unsigned long)g_dk.naps,
          g_dk.pm ? 100.0 * g_dk.sleptS / ((g_dk.t1 - g_dk.t0) / 1000.0) : 0.0);
}
// 4 Oct 2026: light sleep ONLY while the screen is dark. Rationale: the LEDC
// clock source is global on the S3. Running LEDC from RC_FAST (Thursday's fix
// for backlight flicker during naps) broke the camera - its 20 MHz XCLK comes
// from LEDC timer 0 and RC_FAST (~17.5 MHz) cannot make 20 MHz, so
// esp_camera_init() failed on the PM build. LEDC is back on APB (camera, piezo
// pitch and backlight all as stock) and instead the chip simply never naps
// while the backlight has any duty: all of the measured saving is in the dark
// state anyway (lit ~45-50 mA is backlight + redraws), and dark = duty 0.
// Uses its own esp_pm lock so it does not touch pmManualHold (which gates the
// loop yield and the manual-nap paths).
void pmBacklightTick(){
#if CONFIG_PM_ENABLE
  if(!pmLightSleepActive || !pmLitLock) return;
  static bool held = false;
  // "Lit" = not idle-dimmed. NOT the PWM duty: page dissolves (blDimOut +
  // the async blDimInTask on the way into CIPHER, fadeSwap, the bunker
  // reveal) take the backlight to 0 for 100-400 ms with the screen in use,
  // and a tick landing in that window dropped the lock - the CIPHER menu then
  // napped (PWM pauses = flicker) until the game's frame pacer re-took it.
  bool lit = !dimActive;
  if(lit && !held){ esp_pm_lock_acquire(pmLitLock); held = true; }
  else if(!lit && held){ esp_pm_lock_release(pmLitLock); held = false; }
#endif
}
// Hold off light sleep during timing-critical sections (camera DMA capture,
// signing). Reference-counted so nested/overlapping holds are safe.
void camHoldWake(){
  if(g_camHold) return;
  g_camHold = true; g_camHoldTask = xTaskGetCurrentTaskHandle(); pmHoldWakeTag("cam");
#if CONFIG_PM_ENABLE
  // 11b: test (bench 9 Nov): with power management compiled in, the camera is
  // slow even with no light sleep and the clock fixed (pmb: tickless off,
  // still slow; pmx: power management out, fast). Hold the CPU_FREQ_MAX and
  // APB_FREQ_MAX locks for the scan so the power manager never leaves its
  // top mode (no idle/interrupt mode changes).
  { static esp_pm_lock_handle_t cpuL = nullptr, apbL = nullptr;
    if(!cpuL) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "camCpu", &cpuL);
    if(!apbL) esp_pm_lock_create(ESP_PM_APB_FREQ_MAX, 0, "camApb", &apbL);
    if(cpuL) esp_pm_lock_acquire(cpuL); if(apbL) esp_pm_lock_acquire(apbL);
    g_camPmLocks[0] = cpuL; g_camPmLocks[1] = apbL; }
#endif
  pwrBoost();
  g_scanRec = {}; g_scanRec.on = true; g_scanRec.t0 = millis(); g_scanRec.minInt = 0xFFFFFFFF; g_scanRec.minMhz = 9999;
  g_scanRec.http0 = g_httpCount; g_scanRec.naps0 = pmNapCount(); g_scanRec.idleRefused = g_pwrIdleRefused;
  scanTasksStart();   // 10t
  esp_log_level_set("cam_hal", ESP_LOG_WARN); esp_log_level_set("camera", ESP_LOG_WARN);
  g_prevVprintf = esp_log_set_vprintf(scanLogVprintf);
}
static void camReleaseWake(const char* how){
  if(!g_camHold) return;
  g_camHold = false; pmReleaseWakeTag("cam");
#if CONFIG_PM_ENABLE
  for(int i = 0; i < 2; i++) if(g_camPmLocks[i]) esp_pm_lock_release(g_camPmLocks[i]);   // 11b
#endif
  if(g_prevVprintf){ esp_log_set_vprintf(g_prevVprintf); g_prevVprintf = nullptr; }   // 10t
#if CONFIG_PM_ENABLE
  pwrSetMhz((int)getCpuFrequencyMhz());   // 10v: light sleep allowed again (the locks still decide)
#endif
  scanRecEnd(how);
}
// 11ch (22 Nov 2026, bench: the Battery page lit read "lk1 ... 240M" at 87 mA
// on Bluetooth): the hold count was a plain ++/-- shared by both cores. DISP_LOCK
// takes a hold, and 11cg's moving pages push their ring or ember from a core-1
// task 25 times a second while the main loop draws on core 0, so the two
// read-modify-writes could interleave and lose a decrement. One lost decrement
// leaves pmManualHold at 1 for good: no light sleep ever again, and
// pwrIdleSafetyNet() (which stands aside while any hold is up) never brings the
// clock down from 240 MHz. Both counters and the lock now change together
// inside one spinlock, so they always agree.
static portMUX_TYPE s_pmHoldMux = portMUX_INITIALIZER_UNLOCKED;
// 11ck (bench 22 Nov: "lk1 ... 240M" on battery in every life, after 11ch):
// which hold is up. One slot per tag, counted; a release with no matching
// tag is counted apart (a hold taken in one function and let go in another).
struct PmHoldTag { const char* t; int16_t n; };
static PmHoldTag s_pmTags[16];
static int16_t s_pmUnmatched = 0;
static void pmTagAdd(const char* tag, int d){   // inside s_pmHoldMux
  int freeI = -1;
  for(int i = 0; i < 16; i++){
    if(s_pmTags[i].t && (s_pmTags[i].t == tag || !strcmp(s_pmTags[i].t, tag))){
      if(d < 0 && s_pmTags[i].n <= 0){ s_pmUnmatched++; return; }
      s_pmTags[i].n += d; return;
    }
    if(!s_pmTags[i].t && freeI < 0) freeI = i;
  }
  if(d < 0){ s_pmUnmatched++; return; }
  if(freeI >= 0){ s_pmTags[freeI].t = tag; s_pmTags[freeI].n = 1; }
}
int pmHoldsText(char* out, size_t n){
  int o = 0, k = 0; if(n) out[0] = 0;
  portENTER_CRITICAL_SAFE(&s_pmHoldMux);
  PmHoldTag t[16]; memcpy(t, s_pmTags, sizeof t); const int um = s_pmUnmatched;
  portEXIT_CRITICAL_SAFE(&s_pmHoldMux);
  for(int i = 0; i < 16 && o < (int)n - 1; i++){
    if(!t[i].t || t[i].n <= 0) continue;
    o += snprintf(out + o, n - o, t[i].n > 1 ? "%s%.14s x%d" : "%s%.14s", k ? " " : "", t[i].t, t[i].n); k++;
  }
  if(um && o < (int)n - 1) o += snprintf(out + o, n - o, "%s?%d", k ? " " : "", um);
  if(!k && !um) snprintf(out, n, "none");
  return k;
}
void pmHoldWakeTag(const char* tag){
  portENTER_CRITICAL_SAFE(&s_pmHoldMux);
  pmManualHold++; pmTagAdd(tag, +1);
#if CONFIG_PM_ENABLE
  // inside the spinlock too, so a release on the other core can never land
  // between the count and the lock (esp_pm_lock_* are IRAM, critical-section safe)
  if(pmLightSleepActive && pmNoSleepLock && pmNoSleepDepth++ == 0) esp_pm_lock_acquire(pmNoSleepLock);
#endif
  portEXIT_CRITICAL_SAFE(&s_pmHoldMux);
}
void pmReleaseWakeTag(const char* tag){
  portENTER_CRITICAL_SAFE(&s_pmHoldMux);
  if(pmManualHold>0) pmManualHold--;
  pmTagAdd(tag, -1);
#if CONFIG_PM_ENABLE
  if(pmLightSleepActive && pmNoSleepLock && pmNoSleepDepth > 0 && --pmNoSleepDepth == 0) esp_pm_lock_release(pmNoSleepLock);
#endif
  portEXIT_CRITICAL_SAFE(&s_pmHoldMux);
}
// 11ho (1 Dec 2026, #105): bench census of the receiving KEY after a 15-minute
// BLE RX run on battery: light sleep 61.6 % of the time, "a wake hold on 0 %",
// 25.7 mA average. The RF page's pmHoldWake shares one counted lock with every
// other hold, and something released it unbalanced. The lab page now takes a
// lock of its own that nothing else touches, kept until the KEY restarts.
#if CONFIG_PM_ENABLE
static esp_pm_lock_handle_t pmLabLock = nullptr;
static bool pmLabHeld = false;
#endif
void pmLabHold(){
#if CONFIG_PM_ENABLE
  if(pmLabHeld) return;
  if(!pmLabLock && esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "labpage", &pmLabLock) != ESP_OK){ pmLabLock = nullptr; LOG_NET("[PWR] lab page: could not make its sleep lock\n"); return; }
  if(esp_pm_lock_acquire(pmLabLock) == ESP_OK){ pmLabHeld = true; LOG_NET("[PWR] lab page: light sleep off until restart\n"); }
#endif
}
int pmLabHoldState(){
#if CONFIG_PM_ENABLE
  return pmLabHeld ? 1 : 0;
#else
  return -1;
#endif
}
void pmInit(){
#if CONFIG_PM_ENABLE
  if(pmLightSleepActive) return;   // 9n: the PASSKEY life calls this itself (it never reaches setup()'s call)
  esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "noLS", &pmNoSleepLock);
  esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "lit",  &pmLitLock);
  // 2 Oct 2026 tuning: no DFS (40<->80 switching cost for no gain) — light
  // sleep is the lever. 4 Oct: the RC_FAST domain hold is gone with the RC_FAST
  // LEDC clock (see pmBacklightTick) - naps only happen with the screen dark.
  esp_pm_config_t pm = {
    .max_freq_mhz = 80,
    .min_freq_mhz = 80,
    .light_sleep_enable = true
  };
  esp_err_t r = esp_pm_configure(&pm);
  if(r==ESP_OK){
    pmLightSleepActive=true;
    pmBacklightTick();   // screen is lit at this point: take the lit lock now
    LOG_NET("[PWR] automatic light sleep ENABLED (80MHz, dark-screen only)\n");
  } else {
    LOG_NET("[PWR] esp_pm_configure failed (%d) — light sleep OFF\n",(int)r);
  }
#else
  LOG_NET("[PWR] CONFIG_PM_ENABLE not compiled in — light sleep unavailable\n");
#endif
}
// ── Link diagnostics (LOG_NET) ───────────────────────────────────────────────
// Purpose: answer "why does the PWA keep dropping in and out?" from the DEVICE
// side, which is the only place that knows the CAUSE. The browser console only
// ever sees the symptom ("fetch failed").
//
// Poll-based rather than WiFi.onEvent() deliberately — it uses only calls already
// proven elsewhere in this file, so it cannot take the build down with it. A
// dropout lasts far longer than the 500ms poll, so nothing meaningful is missed.
//
// Emits:
//   [LINK] DOWN   — the moment association is lost, with the ESP-IDF reason code
//   [LINK] UP     — reassociated, with how long the outage lasted, IP, RSSI, ch
//   [LINK] IP CHANGED — DHCP moved us (this alone breaks a PWA with a pinned host)
//   [LINK] status — every 30s while connected: RSSI, IP, heap, live sessions
//
// Correlate the timestamps against the browser console. RSSI sliding before a
// DOWN means signal/contention; a clean DOWN at strong RSSI means the AP kicked
// us; IP CHANGED with no DOWN means a lease change, not a link problem.
static const char* linkReasonName(int r){
  switch(r){
    case 1:  return "UNSPECIFIED";
    case 2:  return "AUTH_EXPIRE";
    case 3:  return "AUTH_LEAVE";
    case 4:  return "ASSOC_EXPIRE";        // AP aged us out (airtime/idle)
    case 5:  return "ASSOC_TOOMANY";       // AP client limit reached
    case 6:  return "NOT_AUTHED";
    case 7:  return "NOT_ASSOCED";
    case 8:  return "ASSOC_LEAVE";         // AP told us to go
    case 15: return "4WAY_HANDSHAKE_TIMEOUT";  // often power-save interaction
    case 16: return "GROUP_KEY_UPDATE_TIMEOUT";
    case 200:return "BEACON_TIMEOUT";      // stopped hearing the AP
    case 201:return "NO_AP_FOUND";
    case 202:return "AUTH_FAIL";
    case 203:return "ASSOC_FAIL";
    case 204:return "HANDSHAKE_TIMEOUT";
    case 205:return "CONNECTION_FAIL";
    case 206:return "AP_TSF_RESET";
    case 207:return "ROAMING";
    default: return "?";
  }
}
// Set to a wifi_err_reason_t by the optional WiFi event hook; -1 = unknown.
// Polling cannot obtain the reason on this core, so it is only populated if the
// event hook is enabled (see DEBUG_LOG_LINK_EVENTS below).
static volatile int g_linkReason = -1;
// OPTIONAL: the WiFi event hook is the only way to get the ESP-IDF disconnect
// REASON on this core. Compiled out by default (#if 0) so it cannot affect the
// build. Flip DEBUG_LOG_LINK_EVENTS to 1 to try it — if it fails to compile
// (the WiFiEvent_t / WiFiEventInfo_t aliases or the ARDUINO_EVENT_* enum name
// differ), just flip it back to 0 and everything else still works. Reason codes
// are the single most diagnostic field: ASSOC_EXPIRE/ASSOC_LEAVE = the AP kicked
// us, BEACON_TIMEOUT = we stopped hearing it, 4WAY_HANDSHAKE_TIMEOUT = often a
// power-save interaction.
#define DEBUG_LOG_LINK_EVENTS 0
#if DEBUG_LOG_LINK_EVENTS
static void linkWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info){
  if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED)
    g_linkReason = (int)info.wifi_sta_disconnected.reason;
}
#endif
static int linkLiveSessions(){
  int n = 0;
  for (int i = 0; i < fsec::MAX_SESSIONS; i++)   // MAX_SESSIONS lives inside namespace fsec
    if (fsec::g_sessions[i].active) n++;
  return n;
}
void tickLinkDiag(){
  static uint32_t nextPoll   = 0;
  static uint32_t nextStatus = 0;
  static bool     wasUp      = false;
  static uint32_t downAt     = 0;
  static long     lastRssi   = 0;
  static char     lastIp[20] = {0};
  static bool     primed     = false;

  uint32_t now = millis();
  if ((int32_t)(now - nextPoll) < 0) return;
  nextPoll = now + 500;

  bool up = (WiFi.status() == WL_CONNECTED);

  // First pass: adopt current state without logging a phantom transition.
  if (!primed){
    primed = true; wasUp = up;
#if DEBUG_LOG_LINK_EVENTS
    WiFi.onEvent(linkWiFiEvent);   // one-time registration
#endif
    if (up) strncpy(lastIp, WiFi.localIP().toString().c_str(), sizeof(lastIp)-1);
    LINK_LOG("[LINK] diag armed  up=%d  reason_codes=%s\n",
             (int)up, DEBUG_LOG_LINK_EVENTS ? "on" : "off");
    return;
  }

  if (wasUp && !up){
    downAt = now;
    // NOTE: this core's WiFiClass has no disconnectReason() getter (only the
    // static disconnectReasonName formatter), so the ESP-IDF reason code is not
    // reachable by polling — it only arrives in the WiFi event payload. See
    // g_linkReason below: it stays -1 unless the optional event hook is wired.
    if (g_linkReason >= 0)
      LINK_LOG("[LINK] DOWN  reason=%d (%s)  lastRSSI=%ld  up_for=%lus\n",
               g_linkReason, linkReasonName(g_linkReason), lastRssi,
               (unsigned long)(now/1000));
    else
      LINK_LOG("[LINK] DOWN  lastRSSI=%ld  up_for=%lus\n",
               lastRssi, (unsigned long)(now/1000));
    g_linkReason = -1;
    wasUp = false;
    return;
  }

  if (!wasUp && up){
    char ip[20]; strncpy(ip, WiFi.localIP().toString().c_str(), sizeof(ip)-1); ip[19]=0;
    LINK_LOG("[LINK] UP    outage=%lums  ip=%s  rssi=%ld  sessions=%d\n",
             (unsigned long)(downAt ? now-downAt : 0), ip,
             (long)WiFi.RSSI(), linkLiveSessions());
    if (lastIp[0] && strcmp(lastIp, ip) != 0)
      LINK_LOG("[LINK] IP CHANGED %s -> %s  (a PWA with the old host pinned will fail)\n", lastIp, ip);
    strncpy(lastIp, ip, sizeof(lastIp)-1); lastIp[19]=0;
    wasUp = true;
    return;
  }

  if (!up) return;

  // Connected: watch for a silent DHCP move (no DOWN at all) and trend RSSI.
  char ip[20]; strncpy(ip, WiFi.localIP().toString().c_str(), sizeof(ip)-1); ip[19]=0;
  if (lastIp[0] && strcmp(lastIp, ip) != 0){
    LINK_LOG("[LINK] IP CHANGED %s -> %s  (no link drop — DHCP lease change)\n", lastIp, ip);
    strncpy(lastIp, ip, sizeof(lastIp)-1); lastIp[19]=0;
  }
  lastRssi = (long)WiFi.RSSI();

  if ((int32_t)(now - nextStatus) >= 0){
    nextStatus = now + 30000;
    static uint32_t lastHttpCount = 0;
    uint32_t reqs = g_httpCount - lastHttpCount; lastHttpCount = g_httpCount;
    wifi_ps_type_t drvPs = WIFI_PS_NONE; esp_wifi_get_ps(&drvPs);
    LINK_LOG("[LINK] status rssi=%ld ip=%s heap=%u sessions=%d ps=%s drv=%s mode=%d cpu=%u http=%lu/30s last=%s from=%s age=%lus hold=%lds\n",
             lastRssi, ip, (unsigned)ESP.getFreeHeap(), linkLiveSessions(),
             g_psAwake ? (((int32_t)(g_wifiHoldUntil - millis()) > 0) ? "NONE(relay hold)" : "NONE(recent http)") : "MIN_MODEM(idle)",
             drvPs==WIFI_PS_NONE ? "NONE" : drvPs==WIFI_PS_MIN_MODEM ? "MIN" : "MAX",
             (int)WiFi.getMode(), (unsigned)getCpuFrequencyMhz(),
             (unsigned long)reqs, g_httpLastPath[0] ? g_httpLastPath : "-", g_httpLastIp[0] ? g_httpLastIp : "-",
             g_httpStart ? (unsigned long)((millis()-g_httpStart)/1000UL) : 9999UL,
             (long)((int32_t)(g_wifiHoldUntil - millis()))/1000L);
#if CONFIG_PM_ENABLE && CONFIG_PM_PROFILING
    // PM build: how much of the last 30 s was spent in light sleep / at each
    // CPU level, and which locks were held. The "Mode stats" table is the
    // number that matters: SLEEP % while dimmed should be well above 50.
    LINK_LOG("[PM] dim=%d\n", (int)dimActive);
    esp_pm_dump_locks(stdout);
#endif
  }
}

// ── Unsolicited mDNS announce while idle (16 Oct 2026) ──────────────────────
// Why: in MIN/MAX_MODEM the station sleeps between beacons, and an AP sends
// multicast and broadcast only after DTIM beacons. With MAX_MODEM (dimmed,
// listen interval 3) the radio skips DTIMs, so the phone's mDNS query for
// favilla-xxxx.local, and its ARP "who has", can go unheard. iOS caches the
// A record for its TTL (120 s) and then has to ask again; a lost ask means
// 1 s, 2 s, 4 s... retries before the PWA can even connect: the "slow after
// it has been sitting" symptom. Fix: the device announces its own A record
// every ANNOUNCE_MS, unsolicited, with the cache-flush bit (RFC 6762 §8.3).
// That packet leaves from us, so it does not depend on us hearing anything,
// and the phone's cache never expires while the KEY is in range. The IDF's
// own periodic gratuitous ARP (LWIP_ESP_GRATUITOUS_ARP, 60 s) already covers
// the ARP side. Station mode only: a SoftAP's receiver is always on.
// Packet: DNS header (ID 0, flags 0x8400 = response + authoritative), one
// answer: <name>.local  IN A (class 0x8001 = IN + cache-flush)  TTL 120  ip.
static WiFiUDP g_mdnsAnnUdp;
static void mdnsAnnounceSelf(){
  if(!currentMdnsName[0] || WiFi.status() != WL_CONNECTED) return;
  IPAddress ip = WiFi.localIP();
  if((uint32_t)ip == 0) return;
  uint8_t pkt[96]; size_t n = 0;
  auto put16 = [&](uint16_t v){ pkt[n++] = v >> 8; pkt[n++] = v & 0xFF; };
  put16(0); put16(0x8400); put16(0); put16(1); put16(0); put16(0);
  size_t nl = strnlen(currentMdnsName, 31);
  pkt[n++] = (uint8_t)nl; memcpy(pkt + n, currentMdnsName, nl); n += nl;
  pkt[n++] = 5; memcpy(pkt + n, "local", 5); n += 5;
  pkt[n++] = 0;
  put16(1); put16(0x8001); put16(0); put16(120); put16(4);
  pkt[n++] = ip[0]; pkt[n++] = ip[1]; pkt[n++] = ip[2]; pkt[n++] = ip[3];
  if(g_mdnsAnnUdp.beginPacket(IPAddress(224,0,0,251), 5353)){
    g_mdnsAnnUdp.write(pkt, n);
    g_mdnsAnnUdp.endPacket();
  }
}
void tickMdnsAnnounce(){
  static uint32_t last = 0;
  const uint32_t ANNOUNCE_MS = 45000UL;   // under iOS's 120 s A-record TTL
  if(millis() - last < ANNOUNCE_MS) return;
  last = millis();
  mdnsAnnounceSelf();
}

void tickWifiIdlePower(){
  tickMdnsAnnounce();
  // MAX_MODEM idle escalation REMOVED (single-mode design). On a portable
  // signer the reliability of held connections (bunker NIP-46 subscriptions,
  // relay sockets, PWA polling) matters far more than the small idle saving
  // MAX_MODEM bought over MIN_MODEM in the one narrow "nothing connected"
  // window. MAX_MODEM also previously starved persistent connections to death
  // when its gating was wrong, so we no longer carry that risk.
  //
  // MIN_MODEM (radio wakes on every DTIM beacon) is kept everywhere as the
  // single power-save mode: large saving vs PS_NONE, fully reachable. If a
  // prior code path ever left the device in MAX_MODEM, restore MIN_MODEM once.
  // Exception: while a confirmed session is live, fsecSyncPowerMode already set
  // WIFI_PS_NONE — don't override it until the session is cleared.
  // One-time cleanup if an older code path left us in MAX_MODEM.
  if(wifiDeepIdle){ wifiDeepIdle=false; LOG_NET("[PWR] leaving MAX_MODEM\n"); }
  // Single owner of the ps setting now — see wifiApplyPs above. Station only;
  // a SoftAP must keep its receiver on regardless, so ps is a no-op there.
  if(WiFi.status() == WL_CONNECTED){
    // Re-assert by force every 30 s as well: after some restarts the driver
    // came up at PS_NONE while g_psAwake said MIN_MODEM, and nothing flipped
    // it until the first request. esp_wifi_set_ps is cheap.
    static uint32_t lastForce = 0;
    bool force = (millis() - lastForce > 30000UL);
    if(force) lastForce = millis();
    wifiApplyPs(force);
  }
}
