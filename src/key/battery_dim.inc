// key/battery_dim.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Low battery, dimming, the battery picture, the home screen footer.

// Called from loop() after battRead(). Returns nothing; may not return at all
// (goSleep deep-sleeps). Cheap: a few float compares on the cached voltage.
void tickLowBattery(){
  // No reading yet, or on the charger → nothing to do. Clear the warn latch
  // once plugged in so it can fire again on the next discharge.
  if(battVoltage < 0.1f) return;
  if(batteryCharging()){ g_battWarned = false; g_battTripStreak = 0; return; }

  // HARD FLOOR: cut now, no matter what. Even mid-signature — losing a half-
  // signed PSBT is safe (it's discarded), but browning out mid-SE-write is not.
  if(battVoltage <= BATT_FLOOR_V){
    LOG_BOOT("[BATT] HARD FLOOR %.3fV — emergency shutdown\n", battVoltage);
    spr.fillSprite(C_BG);
    uiHeader("BATTERY EMPTY", C_RED);
    fSet(F_BODY); spr.setTextColor(C_FG);
    fDrawCentre("Shutting down", 120, 100);
    fDrawCentre("Charge to use", 120, 122);
    fEnd(); dispPush();
    delay(600);
    goSleep(false);   // never returns
    return;
  }

  // TRIP: graceful shutdown, but require a sustained streak (not one dip) and
  // DEFER while a signature/camera capture is in flight (pmManualHold>0) so we
  // never cut mid-SE-write. The hard floor above is the backstop if voltage
  // keeps falling while we defer.
  if(battVoltage <= BATT_TRIP_V){
    if(pmManualHold > 0){
      // Busy signing — don't count this toward the streak; wait for the op to
      // finish. If voltage collapses to FLOOR meanwhile, the floor cut fires.
      return;
    }
    if(++g_battTripStreak >= BATT_TRIP_STREAK){
      LOG_BOOT("[BATT] TRIP %.3fV (streak %d) — graceful shutdown\n", battVoltage, g_battTripStreak);
      spr.fillSprite(C_BG);
      uiHeader("BATTERY LOW", C_EB_BRASS);
      fSet(F_BODY); spr.setTextColor(C_FG);
      fDrawCentre("Shutting down", 120, 100);
      fDrawCentre("Plug in to charge", 120, 122);
      fEnd(); dispPush();
      delay(1200);
      goSleep(false);   // never returns
    }
    return;
  }
  // Above TRIP again → reset the streak (recovered, or noise).
  g_battTripStreak = 0;

  // WARN: one-time low-battery toast. Non-blocking beep + a brief banner; the
  // user keeps working. Re-armed only after a charge (cleared above).
  if(battVoltage <= BATT_WARN_V && !g_battWarned){
    g_battWarned = true;
    LOG_BOOT("[BATT] WARN %.3fV — low battery notice\n", battVoltage);
    buzzerFail();   // distinct from the OK chirp
    spr.fillSprite(C_BG);
    uiHeader("BATTERY LOW", C_EB_BRASS);
    fSet(F_HEAD); spr.setTextColor(C_AMBER);
    fDrawCentre("Charge soon", 120, 96); fEnd();
    fSet(F_SMALL); spr.setTextColor(C_MUTED);
    fDrawCentre("The key will shut down", 120, 132);
    fDrawCentre("safely if it runs low", 120, 148);
    fEnd(); dispPush();
    delay(1600);
    // Repaint whatever screen we were on by nudging a redraw: the main loop's
    // state dispatch repaints on the next tick, and menus repaint themselves.
  }
}

// RGB565 alpha blend — blend fg toward bg by alpha (0=all bg, 255=all fg).
// Defined early so footer/icon code (battDrawInline, the AA logo blitters) can
// all share it.
static inline uint16_t blend565(uint16_t fg, uint16_t bg, uint8_t a){
  uint8_t fr=(fg>>11)&0x1F, fgn=(fg>>5)&0x3F, fb=fg&0x1F;
  uint8_t br=(bg>>11)&0x1F, bgn=(bg>>5)&0x3F, bb=bg&0x1F;
  uint8_t r=(fr*a + br*(255-a))/255;
  uint8_t g=(fgn*a + bgn*(255-a))/255;
  uint8_t b=(fb*a + bb*(255-a))/255;
  return (r<<11)|(g<<5)|b;
}

// Forward decl: 4-bit AA blitter (defined near the logo data further down) so
// the footer mode-icon helpers above it can call it.
static void blitA4(const uint8_t* bits, int W, int H, int rowBytes,
                   int cx, int cy, uint16_t col, uint16_t bg);

uint16_t battColor(){
  // 5 Oct 2026 (single-colour rule): brass is the only accent. Red stays for
  // "low" because that is danger; there is no amber band and no green-when-full.
  if(battPercent<0)  return 0x7BEF;
  if(battPercent<20) return C_RED;
  return C_EB_BRASS;
}

// ── Charging / USB-plugged inference (MAX17048 CRATE 0x16 + VCELL) ──────────
// There's no dedicated VBUS/charger-status GPIO on this board (V2 TODO: route
// BQ24075 PG/CHG or a VBUS divider to a readable pin), so we INFER "USB present"
// from the fuel gauge. CRATE (charge rate, signed, 0.208%/hr per LSB) works well
// mid-charge — a clearly positive %/hr means current is flowing in. But when the
// pack is FULL the charge current tapers to ~0, so CRATE reads ~0 whether USB is
// plugged OR just unplugged — the two states are nearly indistinguishable by rate
// alone. That made the flag sticky: unplugging a full battery left battCharging
// true and the screen never dimmed (observed 88–100%, 4.195V).
//
// Fix: add a voltage signal. A LiPo only sits above ~4.15V while a charger is
// actively holding it at float; off the charger it settles to ~4.0–4.1V and sags
// under load. So treat "charging" as: CRATE clearly positive (mid-charge case)
// OR VCELL above the float threshold (full-on-charger case). This is still an
// INFERENCE, not a VBUS read — a genuinely full pack just unplugged can read high
// for a minute until it settles, briefly suppressing dim. Acceptable: a wrong
// read only changes whether we dim, never anything unsafe. Cache shortened to 2s
// so unplug is noticed promptly.
static bool   battCharging=false;
static unsigned long lastChargeRead=0;
bool batteryCharging(){
#ifdef FAVILLA_BOARD_V4
  battRead();            // throttled internally; battChargingV4 comes from the current sign
  battCharging = battChargingV4;
  return battCharging;
#endif
  if(millis()-lastChargeRead < 2000) return battCharging;
  lastChargeRead = millis();
  bool rateCharging = false;
  I2C_LOCK();
  Wire.beginTransmission(MAX17048_ADDR);
  Wire.write(0x16);                       // CRATE register
  int err = Wire.endTransmission(false);
  int n = Wire.requestFrom(MAX17048_ADDR, 2);
  if(err==0 && n==2){
    int16_t raw = (int16_t)((Wire.read()<<8)|Wire.read());
    float pctPerHr = raw * 0.208f;
    // Clearly gaining charge -> USB present. Threshold above noise.
    rateCharging = (pctPerHr > 1.0f);
  }
  I2C_UNLOCK();
  // Voltage backstop for the full-battery case CRATE can't see. Only a charger
  // holds a single-cell LiPo above ~4.15V; on battery it settles below that.
  bool floatHeld = (battVoltage > 4.15f);
  battCharging = rateCharging || floatHeld;
  return battCharging;
}

// Fade backlight smoothly to 0% (out) or back to full (in). Short blocking
// fades (~250ms) — fine since they only run on the idle transition / wake.
static bool g_panelAsleep = false;
void idleDimFadeOut(){
  for(int d=blTargetDuty(); d>=0; d-=32){ ledcWrite(TFT_BL_PIN, d); delay(8); }
  ledcWrite(TFT_BL_PIN, 0);
  dimActive=true;
  pmBacklightTick();   // dark now: release the lit lock, naps may begin
  // 2 Oct 2026: ST7789 SLEEP IN while dimmed (~5 mA: oscillator + drivers).
  // GRAM is retained and still accepts writes, so repaints while dimmed are
  // harmless; wake does SLPOUT + DISPON before the fade-in.
  tft.writecommand(0x28); delay(5);
  tft.writecommand(0x10);
  g_panelAsleep = true;
#ifdef FAVILLA_BOARD_V4
  accel.batchBegin();   // 11cf: the accelerometer's FIFO holds the dark's samples; drained once a second
#endif
  inaDarkMode(true);    // 11cf: the battery monitor converts only when read
  g_wakeBusLater = false;
  darkCensusBegin();   // 11cf: the Battery page's second view reads it
#ifdef FAVILLA_BLE_KBD
  blek::setDark(true);   // 11cr: the NOSTR Bluetooth life advertises slower in the dark
#endif
  // 2 Oct 2026: G0 -> Stop while the screen is dark (~5 uA vs 2.5-4 mA WFI
  // idle). Any G0 command (a bunker sign while dimmed, the wake below) brings
  // it back transparently - g0_signer retries the first STATUS read. No G0
  // operation can be in flight here: they are all synchronous under the bus
  // lock, and this runs from the same task between them. The SE051 cannot get
  // the same treatment yet - its power-down exits on ANY bus activity and the
  // INA232 is sampled 4x/s while dimmed - that is the ENA pad on the next spin.
#ifdef FAVILLA_EMBERWILL
  // 29 Oct 2026: not while an Emberwill plan is silent. The G0 counts the
  // Afterglow's powered time on SysTick, which stops in Stop mode; on mainnet
  // a dimmed KEY credited a fraction of the real hour and released 17 blocks
  // late instead of ~6.
#if FAVILLA_G0_STOP_ON_DIM
  if(g0_present() && !emwKeepG0Awake() && g0_sleep()) LOG_NET("[PWR] G0 -> Stop (dim)\n");
#else
  LOG_NET("[PWR] G0 stays awake on dim (11j bench: FAVILLA_G0_STOP_ON_DIM 0)\n");
#endif
#else
#if FAVILLA_G0_STOP_ON_DIM
  if(g0_present() && g0_sleep()) LOG_NET("[PWR] G0 -> Stop (dim)\n");
#endif
#endif
  // NOTE: no CPU clock-drop here. Dropping to 40MHz on dim broke camera
  // recovery in OFFLINE mode (the OV2640 XCLK/DMA/SCCB timing depends on the
  // core clock; 40MHz left the camera unable to re-init after sleep), and the
  // measured saving was negligible. The backlight fade is the real, safe win.
}
void idleDimWake(){
  if(!dimActive) return;
  if(g_panelAsleep){
    tft.writecommand(0x11); delay(10);   // SLPOUT: >5 ms before the next command
    tft.writecommand(0x29);              // DISPON
    g_panelAsleep = false;
  }
  dimActive=false; pmBacklightTick();   // take the lit lock BEFORE the fade so no nap chops the ramp
  // 11ki: both of these wait for the bus. With a sign-in on it (the signer starts as the prompt is asked for) the prompt
  // came up only once the signature was made, 2 s later. So then they wait their turn instead (battRead, wakeBusTick).
  bool later = i2cBusyElsewhere();
#ifdef FAVILLA_FIDO_PROBE
  if(fido::g_up.state == 1) later = true;
#endif
  g_wakeBusLater = later;
#ifdef FAVILLA_BOARD_V4
  if(!later) accel.batchEnd();     // 11cf: the last second of samples first (a lift in it still locks), then direct reads
#endif
  darkCensusEnd();     // 11cf
#ifdef FAVILLA_BLE_KBD
  blek::setDark(false);  // 11cr: back to 20-30 ms advertising
#endif
  if(!later) inaDarkMode(false);   // 11cf
  g_wakeRepaint = true; // 11cf: the 2 s repaints stop in the dark; the next loop pass repaints the footer
  for(int d=0; d<=blTargetDuty(); d+=40){ ledcWrite(TFT_BL_PIN, d); delay(6); }
  ledcWrite(TFT_BL_PIN, blTargetDuty());
  dimActive=false;
  lastActivity=millis();
#ifdef FAVILLA_FIDO_PROBE
  if(!later)
#endif
  g0_wake();   // G0 out of Stop now, so the first sign after a wake is not the one paying the wake. 9g: not while a sign-in prompt is up: the FIDO task is using the G0 (it woke it) and holds the bus, and this would hold the prompt back until it finishes
  if(g_apParked) apUnpark();   // hotspot idle-off: the wake press restores the AP
  // Briefly suppress re-dimming and consume the wake press so it doesn't
  // also trigger an action on the underlying screen.
  dimSuppressUntil=millis()+300;
  clearButtonPending();
}
// Called every main-loop iteration. Fades out after DIM_TIMEOUT_MS idle while
// on battery. Wake is handled at the top of loop() (button or sign request).
void tickIdleDim(){
  if(dimActive) return;             // wake is handled at loop top
  if(g_emcHold) return;             // EMC lab hold: never dim
  // 25 Sep 2026 (Josh): idle dim belongs to the NOSTR life only. Onboarding
  // (create/restore, word screens, PIN setup), the ceremony/BTC life and the
  // door fork are all screens you are reading or copying from - dimming them
  // is just in the way.
  // 11cu: the VAULT life's Battery page (g_lifeMenuTick set) dims too; that
  // life dims its own home screen the same way (passkey_life.inc).
  extern void (*g_lifeMenuTick)();
  if(!g_lifeMenuTick && (!wallet.exists || g_doorChoice != DOOR_NOSTR || g_ceremonyBoot || currentState==ST_ONBOARD)) return;
  if(msPending(dimSuppressUntil)) return;
  // Don't dim while charging/USB-plugged, or while the camera screens are up
  // (scanning needs the screen), or if a sign request is pending.
  if(batteryCharging()) return;
  if(currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN) return;
  if(pendingApproval) return;
  if(fidoPromptActive()) return;   // step 3a: never dim a passkey prompt
  // Fade out once idle past the timeout. (30s is well under any auto-sleep
  // interval, so the dim always happens first; goSleep still fires later.)
  if(millis()-lastActivity >= DIM_TIMEOUT_MS){
    idleDimFadeOut();
  }
}

// 2 Oct 2026: a G0 command that lands while the screen is dark (bunker
// auto-sign, NIP-44 decrypt) wakes the G0 and nothing else would put it back.
// While dimmed, re-send SLEEP once the G0 has been quiet for 5 s. Cheap: one
// flag check per loop, one I2C byte per re-sleep.
void g0DimSleepTick(){
  if(!dimActive || !g0_present() || g0_is_asleep()) return;
#ifdef FAVILLA_EMBERWILL
  if(emwKeepG0Awake()) return;   // Emberwill Afterglow clock (see the dim path)
#endif
#if FAVILLA_G0_STOP_ON_DIM
  // 11cf (power, 21 Nov 2026): a battery or accelerometer read in the dark
  // wakes the G0 first (11k), and the 5 s rule below never saw 5 quiet
  // seconds, so the G0 stayed out of Stop for the whole dark stretch. A wake
  // with no G0 command after it goes straight back to Stop.
  if(g0_resleep_if_untouched()) return;
#endif
  if(g0_idle_ms() < 5000) return;   // cheap pre-check; g0_sleep_if_idle judges again under the bus lock
#if FAVILLA_G0_STOP_ON_DIM
  if(g0_sleep_if_idle(5000)) LOG_NET("[PWR] G0 -> Stop (re-sleep after dark-time activity)\n");
#endif
}

// Idle dimming for BLOCKING menu sub-loops (runSettingsMenu, runKeyMenu,
// runNetworkMenu, runDeviceMenu, runSecuritySettings, etc). Those spin their
// own while() loops and never return to loop(), so loop()'s dim/activity logic
// doesn't run — without this, the settings menus never dim. Called once per
// iteration via tickStatusBarInMenu(), BEFORE the loop's isPressed() checks, so
// a wake-press is consumed here and doesn't also fire the menu action beneath.
// Mirrors loop() exactly: (1) while dimmed, any button (or sign request) wakes
// and the press is consumed; (2) otherwise feed lastActivity on real debounced
// activity and run the dimmer (its own gates handle charging/scan/pending).
void (*g_lifeMenuTick)() = nullptr;   // 11ct: a life's own tick, while a main-life page runs inside it
void tickMenuIdleDim(){
  // 11ct: the VAULT life's Battery page (bench builds) runs that life's tick
  // here (its Bluetooth, its Wi-Fi tripwire, its channel), as its own menus do.
  if(g_lifeMenuTick){ static bool in = false; if(!in){ in = true; g_lifeMenuTick(); in = false; } }
  pmBacklightTick();                  // menus never return to loop(); keep the lit/dark lock current here too
  // 11cm (bench 22 Nov: "lk1b" on the Battery page 2.5 min after boot): the USB
  // and first-60-s hold was only ever re-judged from loop() and the passkey
  // life's own tick, so entering any menu inside the first minute (or with the
  // cable in) kept it up until the menu closed: no light sleep, the dark page
  // read ~40 mA. Re-judge it here too.
  pmUsbSerialTick();
#ifdef FAVILLA_BLE_KBD
  // 11cs (bench 22 Nov, NOSTR Bluetooth life, iPhone connected, on the Battery
  // page: the radio woke 33 times a second). blek::tick() asks the phone for the
  // quiet link (linkParams) and slows the advertising, but in this life only
  // loop() called it, and the menus never return to loop(). Run it here too.
  if(g_nostrBtLife) blek::tick();
#endif
  if(g_sleepGestureDimming) return;   // sleep gesture owns the backlight — don't fight its fade
  if(dimActive){
    bool btnWake = (digitalRead(BTN1_GPIO)==LOW || digitalRead(BTN2_GPIO)==LOW ||
                    digitalRead(BTN3_GPIO)==LOW || digitalRead(BTN4_GPIO)==LOW);
    if(btnWake || pendingApproval){
      idleDimWake();   // restores backlight + clearButtonPending() consumes the press
    } else {
      // 2 Oct 2026: the blocking menus (settings pages, Battery page...) never
      // return to loop(), so the offline nap never ran while you sat in one.
      tryOfflineLightSleep();
      g0DimSleepTick();
    }
  } else {
    bool btnActivity =
        (btn1.stable==LOW || btn1.pending) || (btn2.stable==LOW || btn2.pending) ||
        (btn3.stable==LOW || btn3.pending) || (btn4.stable==LOW || btn4.pending);
    if(btnActivity) lastActivity = millis();
    tickIdleDim();
    tickHotspotIdle();
  }
  hapticStandbyTick();
  pwrIdleSafetyNet();
}

// ── Manual light sleep (OFFLINE only, proving ground) ───────────────────────
// When offline, dimmed (confirmed deep-idle), and nothing is happening, halt
// the core with esp_light_sleep_start(). Unlike deep sleep this PRESERVES all
// RAM/state and simply RETURNS into the loop on wake, so the session, keys, and
// UI survive untouched. Wake sources: any button (GPIO low-level) so a press
// wakes instantly, plus a short timer so we periodically return to feed the
// watchdog and re-check conditions (the device naps in ~200ms bursts while
// idle). OFFLINE-only on purpose: no WiFi sockets to keep alive, so this is the
// clean case to prove the mechanism + measure the real core-halt saving before
// risking the networked path.
//
// Works on stock Arduino-ESP32 (esp_light_sleep_start is a plain call, unlike
// the CONFIG_PM_ENABLE automatic framework which this build lacks).
#define LS_NAP_US (200ULL*1000ULL)   // 200ms timer-wake nap window
// USB CDC does not survive esp_light_sleep_start() on the ESP32-S3: the USB-OTG
// peripheral loses its clock, the host sees the device detach, and napping in
// 200ms bursts re-enumerates it faster than any terminal can cope with. Since
// this nap path is OFFLINE-ONLY, the symptom is "serial works on WiFi, dies in
// air-gapped mode". HWCDC's operator bool() is true only while a host actually
// has the port open, so this costs nothing on battery.
static inline bool usbSerialAttached(){
#ifdef FAVILLA_FIDO_PROBE
  // Passkey build (30 Oct 2026): never nap. USB runs on the OTG controller,
  // which loses its clock in light sleep, so every dimmed nap dropped the FIDO
  // device off the PC ("USB device not recognised"). (bool)Serial is only true
  // while a terminal holds the CDC port open, so it let the naps through.
  // A security key must stay enumerated for as long as it is plugged in, and
  // this board has no VBUS pin to tell "plugged in" from "on battery", so the
  // passkey build simply does not light-sleep. The screen still dims.
  return true;
#endif
#if ARDUINO_USB_CDC_ON_BOOT
  return (bool)Serial;
#else
  return false;
#endif
}

// [LS] diagnostic (2 Oct 2026): why is the KEY not napping? Counts naps and
// the gate that refused, printed every 10 s while dimmed. Strip before ship.
static uint32_t g_lsNaps = 0, g_lsRefuse[8] = {0}, g_lsLastLog = 0;
static void lsLog(){
  if(!dimActive || millis() - g_lsLastLog < 10000) return;
  g_lsLastLog = millis();
  LOG_BOOT("[LS] naps=%lu refused: mode=%lu usb=%lu hold=%lu dim=%lu state=%lu pend=%lu supp=%lu\n",
           (unsigned long)g_lsNaps, (unsigned long)g_lsRefuse[0], (unsigned long)g_lsRefuse[1],
           (unsigned long)g_lsRefuse[2], (unsigned long)g_lsRefuse[3], (unsigned long)g_lsRefuse[4],
           (unsigned long)g_lsRefuse[5], (unsigned long)g_lsRefuse[6]);
}
extern bool pmLightSleepIsActive();
void tryOfflineLightSleep(){
  if(pmLightSleepIsActive()) return;          // PM build: the scheduler sleeps for us
  lsLog();
  if(effectiveMode!=MODE_OFFLINE){ g_lsRefuse[0]++; return; }     // proving ground: offline only
  if(usbSerialAttached()){ g_lsRefuse[1]++; return; }             // a host is on the CDC port
  if(pmManualHold>0){ g_lsRefuse[2]++; return; }                  // camera DMA / signing in progress
  if(!dimActive){ g_lsRefuse[3]++; return; }                      // only once the screen is dimmed
  if(currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN){ g_lsRefuse[4]++; return; }
  if(pendingApproval){ g_lsRefuse[5]++; return; }
  if(msPending(dimSuppressUntil)){ g_lsRefuse[6]++; return; }
  g_lsNaps++;

  // Configure wake sources fresh each nap.
  esp_sleep_enable_timer_wakeup(LS_NAP_US);
  esp_sleep_enable_gpio_wakeup();
  gpio_wakeup_enable((gpio_num_t)BTN1_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN2_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN3_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN4_GPIO, GPIO_INTR_LOW_LEVEL);

  esp_light_sleep_start();   // core halts here until a wake source fires

  // Returned from sleep. Why did we wake?
  esp_sleep_wakeup_cause_t cause = esp_sleep_get_wakeup_cause();
  if(cause==ESP_SLEEP_WAKEUP_GPIO){
    // A button woke us — bring the screen back. idleDimWake consumes the press.
    idleDimWake();
  }
  // Timer wake → fall through; the loop re-checks conditions and naps again if
  // still idle. (esp_task_wdt_reset at loop top keeps the watchdog fed.)
}

// ── Manual light sleep (NETWORK / connected-station) ────────────────────────
// The networked counterpart to tryOfflineLightSleep. Harder, because we hold
// persistent TLS WebSocket relay connections that must stay alive — sleep too
// long and the relay drops us and we miss sign requests. So we nap in SHORT
// bursts and pump webSocket.loop() on every wake to service keepalives. The
// WiFi stack (with modem-sleep on) keeps the MAC alive across light sleep and
// wakes the core on the DTIM beacon when a relay actually sends us data, so an
// incoming sign request still arrives — it just may take until the next beacon.
//
// Gated to a true connected STATION (WiFi.status()==WL_CONNECTED), dimmed and
// idle. NEVER in hotspot (an AP must stay awake to beacon — can't light-sleep)
// and never with pending work. The short nap caps the power saving vs offline,
// but reachability is non-negotiable for a signing device.
#define LS_NET_NAP_US (75ULL*1000ULL)   // 75ms nap — short enough that an incoming
                                         // PWA HTTP request gets serviced on the next
                                         // wake before it times out (tunable: longer =
                                         // lower power but slower to catch requests)
// Manual WiFi-mode light sleep is DISABLED for V1 (set to 1 only on a
// CONFIG_PM_ENABLE build). On the stock Arduino build, esp_light_sleep_start()
// in WiFi mode drops incoming packets across each nap — the WiFi/TCP stack
// isn't serviced while the core is halted — so sign requests over relays/PWA
// don't wake the device (confirmed on hardware). Reliable WiFi-RX wake needs
// the PM framework. Until then WiFi modes use modem-sleep (Stage 1) only.
#define LS_NET_ENABLE 0
void tryNetworkLightSleep(){
  if(usbSerialAttached()) return;             // same USB-CDC teardown as above
  if(pmManualHold>0) return;
#if LS_NET_ENABLE
  if(WiFi.status()!=WL_CONNECTED) return;     // connected station only (not AP)
  if(effectiveMode==MODE_HOTSPOT) return;     // never sleep an AP
  if(bunkerActive || wsInitialised || ws2Initialised) return;  // bunker never sleeps, ever
  if(!dimActive) return;                       // only once dimmed
  if(currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN) return;
  if(pendingApproval) return;
  if(msPending(dimSuppressUntil)) return;

  // NOTE: we do NOT call camServer.handleClient() or webSocket.loop() here.
  // Those run in their own FreeRTOS tasks (camServerTask on Core 0, etc.) and
  // the WebServer/WebSocket libs are NOT thread-safe — calling them from this
  // main-loop task races the server task and crashes Core 0. During light sleep
  // BOTH cores halt; on wake the scheduler resumes camServerTask, which does
  // its own handleClient(). The short LS_NET_NAP_US nap is what makes that
  // prompt enough to catch an incoming PWA request before it times out.

  esp_sleep_enable_timer_wakeup(LS_NET_NAP_US);
  esp_sleep_enable_gpio_wakeup();
  gpio_wakeup_enable((gpio_num_t)BTN1_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN2_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN3_GPIO, GPIO_INTR_LOW_LEVEL);
  gpio_wakeup_enable((gpio_num_t)BTN4_GPIO, GPIO_INTR_LOW_LEVEL);

  esp_light_sleep_start();   // core halts; WiFi MAC stays alive via modem-sleep

  esp_sleep_wakeup_cause_t cause = esp_sleep_get_wakeup_cause();
  if(cause==ESP_SLEEP_WAKEUP_GPIO){
    idleDimWake();   // a button woke us → restore the screen, consume the press
  }
  // Timer/WiFi wake → fall through; the server tasks (resumed by the scheduler)
  // service any incoming PWA/relay traffic on their own threads.
#endif // LS_NET_ENABLE
}
// ── Charging indicator (25 Sep 2026) ────────────────────────────────────────
// A static amber bolt beside the shell while on USB; green bolt + green level
// when full. (A rolling pulse was tried on 24 Sep and dropped - it read as
// noise at this size.)
bool battIsChargingNow(){
  extern bool batteryCharging();
  return battPercent >= 0 && batteryCharging();
}
static bool battIsFullNow(){
#ifdef FAVILLA_BOARD_V4
  return battFull;
#else
  return battPercent >= 100;
#endif
}
// Filled bolt glyphs (hand-placed pixels, so they look the same on every
// build): 7x11 for the footer, 5x8 for the status bar. cx,cy = centre.
static const char* BOLT_L[11] = {
  ".....##", "....##.", "...##..", "..##...", ".######", ".#####.",
  "....##.", "...##..", "..##...", ".##....", "##....." };
static const char* BOLT_S[8] = {
  "...##", "..##.", ".###.", "####.", "..##.", ".##..", ".#...", "#...." };
static void drawChargeBolt(int cx, int cy, int h, uint16_t col){
  const char** rows = (h >= 11) ? BOLT_L : BOLT_S;
  int nr = (h >= 11) ? 11 : 8, nc = (h >= 11) ? 7 : 5;
  int x0 = cx - nc/2, y0 = cy - nr/2;
  for(int r = 0; r < nr; r++)
    for(int c = 0; c < nc; c++)
      if(rows[r][c] == '#') spr.drawPixel(x0 + c, y0 + r, col);
}
void battDraw(int x,int y){
  if(battPercent<0) return;
  uint16_t col=battColor();
  bool chg = battIsChargingNow(), full = battIsFullNow();
  if(chg && full) col = C_GREEN;
  spr.fillRect(x-10, y-1, 28, 10, C_BG);   // same ghost fix as battDrawInline (bolt + shell + nub)
  spr.drawRect(x,y,14,8,C_DIM);
  spr.fillRect(x+14,y+2,2,4,C_DIM);
  int fill=(battPercent*12)/100;
  if(fill>0) spr.fillRect(x+1,y+1,fill,6,col);
  if(chg) drawChargeBolt(x-6, y+4, 8, full ? C_GREEN : C_AMBER);
  fSet(F_SMALL); spr.setTextColor(col);
  char buf[16]; snprintf(buf,16,"%d%%",battPercent);
  spr.drawString(buf,x+18,y);
  fEnd();
}

// ── Footer battery — percentage rendered INSIDE the glyph ──────────────────
// A wider, cleaner battery: outline shell + nub, an interior fill bar tinted by
// charge level, and the percentage number centred over it. (x,y) = top-left of
// the shell. Used by the full-bleed main-menu footer.
// Footer colours (16 Dec 2026, Josh: one colour like the Pixel's status bar).
// One grey for the icons and the battery fill, the same grey dimmed for the
// empty part of the pill and for an icon that is waiting.
// 16 Dec 2026 (Josh): the grey is the cards' own unselected icon grey.
#define C_FOOT_INK   C_EB_GREY   // #968A7A, as an unselected card's icon and label
#define C_FOOT_TRACK 0x2944      // #2D2925, that grey at about 30 % on black
#define C_FOOT_DIM   0x5268      // #524C43, that grey at about 55 % on black
#define C_FOOT_CHG   0x362B   // #34C759, charging (the Pixel's green)
// Battery pill (16 Dec 2026, Josh: "simpler like Google's, no digits, one
// colour"): 24 x 11, no outline, no number. The charge is one solid fill; the
// empty part is the same grey dimmed. Red under 15 %, green while charging,
// grey again once full. While charging the pill moves 9 px left and the bolt
// sits on its right, as on the Pixel. rx = the pill's right edge when not
// charging, cy = its centre line. The exact % is on the battery page.
void battDrawInline(int rx, int cy){
  if(battPercent < 0) return;
  const int w = 24, h = 11, r = 5;
  bool chg = battIsChargingNow(), full = battIsFullNow();
  spr.fillRect(rx - w - 12, cy - 7, w + 14, h + 4, C_BG);   // pill + bolt footprint, both positions
  int x = chg ? rx - w - 9 : rx - w, y = cy - h/2;
  int pct = battPercent > 100 ? 100 : battPercent;
  uint16_t fill = chg ? (full ? C_FOOT_INK : C_FOOT_CHG) : (pct < 15 ? C_RED : C_FOOT_INK);
  spr.fillSmoothRoundRect(x, y, w, h, r, C_FOOT_TRACK, C_BG);
  int fw = (w * pct + 50) / 100;
  if(pct > 0 && fw < 2) fw = 2;                            // a sliver still shows at 1-4 %
  if(fw > 0){
    spr.setViewport(x, y, fw, h, false);                    // square cut at the level, like the Pixel
    spr.fillSmoothRoundRect(x, y, w, h, r, fill, C_BG);
    spr.resetViewport();
  }
  if(chg) drawChargeBolt(x + w + 5, cy, 11, full ? C_FOOT_INK : C_FOOT_CHG);
}

// ── Mode indicator icons (footer, left side) — baked 4-bit AA glyphs ────────
// WiFi (network) and Hotspot (AP) are baked; Airgap reuses the WiFi glyph drawn
// dim with a thin red diagonal slash over it. All blit via blitA4.
#define MODE_HOTSPOT_W 20
#define MODE_HOTSPOT_H 20
#define MODE_HOTSPOT_ROWBYTES 10
static const uint8_t MODE_HOTSPOT_A4[] = {
  0x00,0x00,0x00,0x5A,0xDE,0xED,0xA5,0x00,0x00,0x00,0x00,0x00,0x4C,0xFF,
  0xFF,0xFF,0xFF,0xC4,0x00,0x00,0x00,0x08,0xFF,0xC6,0x20,0x02,0x6C,0xFF,
  0x80,0x00,0x00,0x8F,0xF7,0x00,0x46,0x64,0x00,0x7F,0xF8,0x00,0x04,0xFF,
  0x50,0x6D,0xFF,0xFF,0xE6,0x05,0xFF,0x40,0x0C,0xF7,0x09,0xFF,0xB8,0x8B,
  0xFF,0x90,0x7F,0xC0,0x5F,0xD0,0x6F,0xE5,0x00,0x00,0x5E,0xF6,0x0D,0xF5,
  0xAF,0x60,0xEF,0x50,0x01,0x10,0x05,0xFE,0x06,0xFA,0xDF,0x24,0xFC,0x00,
  0x5D,0xD5,0x00,0xCF,0x42,0xFD,0xEF,0x06,0xF8,0x01,0xDF,0xFD,0x10,0x8F,
  0x60,0xFE,0xEF,0x06,0xF8,0x01,0xDF,0xFD,0x10,0x8F,0x60,0xFE,0xDF,0x24,
  0xFC,0x00,0x5D,0xD5,0x00,0xCF,0x42,0xFD,0xAF,0x60,0xEF,0x50,0x01,0x10,
  0x05,0xFE,0x06,0xFA,0x5F,0xD0,0x6F,0xE5,0x00,0x00,0x5E,0xF6,0x0D,0xF5,
  0x0C,0xF7,0x09,0xFF,0xB8,0x8B,0xFF,0x90,0x7F,0xC0,0x04,0xFF,0x50,0x6D,
  0xFF,0xFF,0xD6,0x05,0xFF,0x40,0x00,0x8F,0xF7,0x00,0x46,0x64,0x00,0x7F,
  0xF8,0x00,0x00,0x08,0xFF,0xC6,0x21,0x12,0x6C,0xFF,0x80,0x00,0x00,0x00,
  0x4C,0xFF,0xFF,0xFF,0xFF,0xC4,0x00,0x00,0x00,0x00,0x00,0x5A,0xDE,0xED,
  0xA5,0x00,0x00,0x00,
};

// WiFi fan level variants (full / 2-arc / 1-arc) — same bbox, overlay-aligned.
#define FAN_FULL_W 24
#define FAN_FULL_H 20
#define FAN_FULL_ROWBYTES 12
static const uint8_t FAN_FULL_A4[] = {
  0x00,0x00,0x00,0x15,0x9C,0xDE,0xED,0xC9,0x51,0x00,0x00,0x00,0x00,0x00,
  0x39,0xDF,0xFF,0xFF,0xFF,0xFF,0xFD,0x93,0x00,0x00,0x00,0x19,0xFF,0xFF,
  0xFE,0xCB,0xBC,0xEF,0xFF,0xFF,0x91,0x00,0x03,0xDF,0xFF,0xD8,0x41,0x00,
  0x00,0x14,0x8D,0xFF,0xFD,0x30,0x5E,0xFF,0xD6,0x10,0x00,0x00,0x00,0x00,
  0x01,0x6D,0xFF,0xE5,0xFF,0xFA,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x01,
  0xAF,0xFF,0xBE,0x80,0x00,0x00,0x02,0x56,0x65,0x20,0x00,0x00,0x08,0xEB,
  0x02,0x00,0x00,0x16,0xCF,0xFF,0xFF,0xFC,0x61,0x00,0x00,0x20,0x00,0x00,
  0x04,0xCF,0xFF,0xFF,0xFF,0xFF,0xFC,0x40,0x00,0x00,0x00,0x00,0x5F,0xFF,
  0xEA,0x75,0x57,0xAE,0xFF,0xF5,0x00,0x00,0x00,0x00,0xDF,0xFA,0x20,0x00,
  0x00,0x02,0xAF,0xFD,0x00,0x00,0x00,0x00,0x6D,0x70,0x00,0x00,0x00,0x00,
  0x07,0xD6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x41,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x19,0xEF,0xFE,0x91,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0xCF,0xFF,0xFF,0xFC,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x01,0xDF,0xD7,0x7D,0xFD,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x26,0x01,0x10,0x62,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4F,
  0xF4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xF8,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2D,0xD2,0x00,0x00,0x00,
  0x00,0x00,
};

#define FAN1_W 24
#define FAN1_H 20
#define FAN1_ROWBYTES 12
static const uint8_t FAN1_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x41,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x19,0xEF,0xFE,0x91,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0xCF,0xFF,0xFF,0xFC,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x01,0xDF,0xD7,0x7D,0xFD,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x26,0x01,0x10,0x62,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4F,
  0xF4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xF8,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2D,0xD2,0x00,0x00,0x00,
  0x00,0x00,
};

#define FAN2_W 24
#define FAN2_H 20
#define FAN2_ROWBYTES 12
static const uint8_t FAN2_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x56,0x65,0x20,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x16,0xCF,0xFF,0xFF,0xFC,0x61,0x00,0x00,0x00,0x00,0x00,
  0x04,0xCF,0xFF,0xFF,0xFF,0xFF,0xFC,0x40,0x00,0x00,0x00,0x00,0x5F,0xFF,
  0xEA,0x75,0x57,0xAE,0xFF,0xF5,0x00,0x00,0x00,0x00,0xDF,0xFA,0x20,0x00,
  0x00,0x02,0xAF,0xFD,0x00,0x00,0x00,0x00,0x6D,0x70,0x00,0x00,0x00,0x00,
  0x07,0xD6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x41,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x19,0xEF,0xFE,0x91,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0xCF,0xFF,0xFF,0xFC,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x01,0xDF,0xD7,0x7D,0xFD,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x26,0x01,0x10,0x62,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4F,
  0xF4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xF8,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2D,0xD2,0x00,0x00,0x00,
  0x00,0x00,
};

// NETWORK — WiFi fan. Tinted by mode colour; dim if not actually connected.
void drawModeWifi(int x, int y, int level, uint16_t col){
  // level 1..4 signal strength. The full fan is drawn dim as a "track", then
  // the lit portion is overlaid in colour: L1=dot/dim only, L2=+inner arc,
  // L3=+middle arc, L4=full fan. All variants share one bbox so they align.
  int cx = x + FAN_FULL_W/2, cy = y + FAN_FULL_H/2;
  if(level < 1) level = 1; if(level > 4) level = 4;
  // Dim full-fan track underneath.
  blitA4(FAN_FULL_A4, FAN_FULL_W, FAN_FULL_H, FAN_FULL_ROWBYTES, cx, cy, C_FOOT_TRACK, C_BG);
  // Lit portion in colour on top.
  if(level >= 4)      blitA4(FAN_FULL_A4, FAN_FULL_W, FAN_FULL_H, FAN_FULL_ROWBYTES, cx, cy, col, C_BG);
  else if(level == 3) blitA4(FAN2_A4,     FAN2_W,     FAN2_H,     FAN2_ROWBYTES,     cx, cy, col, C_BG);
  else if(level == 2) blitA4(FAN1_A4,     FAN1_W,     FAN1_H,     FAN1_ROWBYTES,     cx, cy, col, C_BG);
  // level 1: only the dim track shows (weakest) — but light the dot so it reads
  // as connected. FAN1 includes the dot; draw just that in colour faintly.
  else                blitA4(FAN1_A4,     FAN1_W,     FAN1_H,     FAN1_ROWBYTES,     cx, cy, blend565(col, C_BG, 150), C_BG);
}

// HOTSPOT — concentric broadcast rings (the device IS the access point).
void drawModeHotspot(int x, int y, uint16_t col){
  blitA4(MODE_HOTSPOT_A4, MODE_HOTSPOT_W, MODE_HOTSPOT_H, MODE_HOTSPOT_ROWBYTES, x + MODE_HOTSPOT_W/2, y + MODE_HOTSPOT_H/2, col, C_BG);
}

// 9p: NOSTR over Bluetooth: the Bluetooth rune, in the Wi-Fi fan's 24x20 box
// (centred, 10 x 18), 2 px strokes like the air-gap slash.
void drawModeBluetooth(int x, int y, uint16_t col){
  const int cx = x + FAN_FULL_W/2 - 1, top = y + 1, bot = y + FAN_FULL_H - 1, mid = y + FAN_FULL_H/2;
  const int r = cx + 5, l = cx - 5, q = (mid - top) / 2;
  spr.drawWideLine(cx, top, cx, bot, 2, col);              // the spine
  spr.drawWideLine(cx, top, r, top + q, 2, col);           // upper arrow
  spr.drawWideLine(r, top + q, l, mid + q, 2, col);
  spr.drawWideLine(cx, bot, r, bot - q, 2, col);           // lower arrow
  spr.drawWideLine(r, bot - q, l, mid - q, 2, col);
}

// OFFLINE / AIRGAPPED — the WiFi glyph, dimmed, with a thin red slash.
void drawModeAirgap(int x, int y, uint16_t col){
  (void)col;
  int cx = x + FAN_FULL_W/2, cy = y + FAN_FULL_H/2;
  blitA4(FAN_FULL_A4, FAN_FULL_W, FAN_FULL_H, FAN_FULL_ROWBYTES, cx, cy, C_FOOT_DIM, C_BG);
  // Thin (2px) red diagonal slash — clear but not heavy.
  spr.drawWideLine(x + 1, y + 1, x + FAN_FULL_W - 1, y + FAN_FULL_H - 1, 2, C_RED);
}


void uiStatusBar(){
  spr.fillRect(0,218,240,22,C_BG);
  spr.drawFastHLine(0,218,240,C_BORDER);

  // Layout zones (x ranges):
  //   [0..168]   left:  mode dot + IP/state text + relay marker
  //   [170..184] middle: NWC balance text (right-aligned to 184)
  //   [186..234] right:  battery icon + percentage
  // NWC balance is hidden when wider than the middle slot rather than
  // colliding with adjacent zones. Status text is truncated similarly.

  bool scanning = reconnecting;
  bool netBooting = netBootConnecting();   // boot-time STA connect in flight
  bool netSearching = netBootFailed();     // boot connect failed, retrying
  bool conn=wifiConnected&&currentIP[0]!=0&&!scanning;
  bool relay=wsInitialised||ws2Initialised;
  uint16_t dotCol=(effectiveMode==MODE_OFFLINE)?C_MUTED:
                  g_apParked?C_VDIM:
                  (scanning||netBooting||netSearching)?C_AMBER:
                  (conn&&relay?C_GREEN:C_AMBER);
  spr.fillCircle(12,228,4,dotCol);
  fSet(F_SMALL);

  // Left zone: mode label / IP. Truncate to fit before relay indicator.
  const int LEFT_TEXT_X = 22;
  const int LEFT_TEXT_MAX_W = 130; // 22..152 — leaves room for relay marker
  auto drawTruncated = [&](const char* s){
    String t = s;
    while(t.length() > 0 && spr.textWidth(t.c_str()) > LEFT_TEXT_MAX_W){
      t.remove(t.length()-1);
    }
    spr.drawString(t.c_str(), LEFT_TEXT_X, 222);
  };
  if(effectiveMode==MODE_OFFLINE){
    spr.setTextColor(C_MUTED); drawTruncated("air-gapped");
  } else if(scanning){
    spr.setTextColor(C_DIM); drawTruncated(currentIP);
  } else if(netBooting){
    // Background boot connect not yet established — show progress, not a
    // stale/empty IP. The menu is already up; this just tracks connectivity.
    spr.setTextColor(C_DIM); drawTruncated("connecting...");
  } else if(netSearching){
    spr.setTextColor(C_DIM); drawTruncated("searching...");
  } else if(conn){
    spr.setTextColor(C_MUTED); drawTruncated(currentIP);
  } else if(g_apParked){
    spr.setTextColor(C_VDIM); drawTruncated("hotspot off");
  } else if(wifiConnected && effectiveMode==MODE_HOTSPOT){
    spr.setTextColor(C_MUTED); drawTruncated("connecting...");
  }

  // Middle zone: NWC balance. Hide if it would overflow the slot.
  if(nwcBalanceSats >= 0){
    String balStr = String(nwcBalanceSats);
    int balW = spr.textWidth(balStr.c_str()) + 9; // +9 for zap glyph
    const int NWC_MAX_W = 56;       // 184 - 128 (after relay zone)
    const int NWC_RIGHT = 184;
    if(balW <= NWC_MAX_W){
      int bx = NWC_RIGHT - balW;
      int by = 222;
      spr.setTextColor(C_AMBER);
      spr.drawString(balStr.c_str(), bx+9, by);
      spr.drawLine(bx+5,222, bx+2,227, C_AMBER);
      spr.drawLine(bx+2,227, bx+7,226, C_AMBER);
      spr.drawLine(bx+7,226, bx+4,232, C_AMBER);
    }
  }

  // Right zone: battery (icon at 192, percentage to its right).
  battDraw(192, 221);

  // Motion auto-lock ARMED indicator. When armed, show red "ARMED" in the
  // left zone — a security-armed state outranks the IP/mode text there.
  if(accel.ok && accel.mState == AccelDrv::MS_ARMED){
    spr.fillRect(0,218,160,22,C_BG);        // clear left+middle zones
    spr.fillCircle(12,228,4,C_RED);
    fSet(F_SMALL); spr.setTextColor(C_RED);
    spr.drawString("ARMED", 22, 222); fEnd();
  }
  fEnd();
}

// ── New home-screen footer ──────────────────────────────────────────────────
// Slim footer matching the main menu / lock screen: a mode glyph on the left
// (WiFi signal fan in NETWORK, broadcast in HOTSPOT, slashed bars in OFFLINE)
// and the inline battery on the right. No IP, no NWC balance, no status dot,
// no divider line — deliberately quieter than uiStatusBar(). This is the
// canonical footer; uiStatusBar() is retained only where the richer status
// readout (IP/relay/NWC) is actually wanted.
void uiFooter(){
  if(!g_footerHome) return;   // 16 Dec 2026: home grids only
  // 16 Dec 2026: the icon and the battery share one centre line (y 224, 16 px
  // under the grid's 208) and line up with the cards' outer edges (12, 228).
  const int footY = 220;       // ARMED and Emberwill text keep their line
  const int footCY = 224, glyphY = footCY - FAN_FULL_H/2;
  int rm = (effectiveMode == MODE_UNSET) ? deviceMode : effectiveMode;
  uint16_t mcol = C_FOOT_INK;   // 16 Dec 2026: the footer is one grey; brass is for the selected card
  if(rm == MODE_NETWORK){
    // Map RSSI to a 1..4 signal level for the fan icon.
    int level = 1;
    if(wifiConnected){
      long r = WiFi.RSSI();
      level = (r >= -55) ? 4 : (r >= -67) ? 3 : (r >= -78) ? 2 : 1;
    }
    drawModeWifi(12, glyphY, level, wifiConnected ? mcol : C_FOOT_DIM);
  } else if(rm == MODE_HOTSPOT){
    drawModeHotspot(12, glyphY, g_apParked ? C_FOOT_DIM : mcol);   // dim while idle-off has the AP parked
  } else if(g_nostrBtLife){
    spr.fillRect(12, glyphY, FAN_FULL_W, FAN_FULL_H, C_BG);
    drawModeBluetooth(8, glyphY, blekPhoneLinked() ? mcol : C_FOOT_DIM);   // 9p: lit with the phone on, dim while it is away; x 8 puts the rune's left arm near the card edge
  } else {
    // 16 Dec 2026 (Josh): an air-gapped life (BITCOIN, or NOSTR offline) says
    // so in words; the slashed fan read as "Wi-Fi broken".
    spr.fillRect(12, glyphY, 90, FAN_FULL_H, C_BG);
    fSet(F_BRAND_B12); spr.setTextColor(mcol);
    int x = 12; for(const char* q = g_nostrUsbLife ? "USB" : "AIR-GAPPED"; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, footCY - 6); x += spr.textWidth(c) + 1; }
    fEnd();
  }
  // Which door this power-on life is in (5 Oct 2026): mono grey, after the
  // mode glyph. The cipher-hold scramble overdraws this strip and dispMenu
  // repaints it on release, so the two never fight.
  // 11gn (28 Nov 2026, Josh): the door word (NOSTR / BTC) is gone from the
  // footer: the grid itself says which door this is.
  // Motion auto-lock ARMED: red label centred in the footer.
  if(accel.ok && accel.mState == AccelDrv::MS_ARMED){
    uiTrackLabel("ARMED", 120, footY + 2, C_RED, 2);
  }
#ifdef FAVILLA_EMBERWILL
  emwFooter(footY);   // Emberwill: ember + ALIVE/SILENT + days to the window, only while the G0 holds a plan
#endif
  battDrawInline(228, footCY);
}
void uiRule(int y, uint16_t col=C_VDIM){
  spr.drawFastHLine(0, y, 240, col ? col : C_BORDER);
}

// Corner marks — Dieter Rams viewfinder
void uiCornerMarks(int x, int y, int w, int h, int len, uint16_t col){
  spr.drawFastHLine(x,   y,   len, col); spr.drawFastVLine(x,   y, len, col);
  spr.drawFastHLine(x+w-len, y, len, col); spr.drawFastVLine(x+w, y, len, col);
  spr.drawFastHLine(x,   y+h, len, col); spr.drawFastVLine(x,   y+h-len, len, col);
  spr.drawFastHLine(x+w-len, y+h, len, col); spr.drawFastVLine(x+w, y+h-len, len, col);
}

// Hold progress bar
static float lastBarPct=-1.0f;
void drawHoldBar(float pct, const char* label){
  if(fabsf(pct-lastBarPct)<0.02f) return;
  lastBarPct=pct;
  spr.fillRect(0, 200, 240, 22, C_BG);
  if(pct>0.0f){
    fSet(F_SMALL); spr.setTextColor(C_EB_BRASS);   // 5 Oct 2026: brass (non-destructive holds only)
    spr.drawString(label, 10, 203);
    fEnd();
    spr.drawRect(10, 213, 220, 6, C_EB_BRASS);
    int fw=(int)(pct*218);
    if(fw>0) spr.fillRect(11, 214, fw, 4, C_EB_BRASS);
  }
  DISP_LOCK(); spr.pushSprite(0,0); DISP_UNLOCK();
}

// ── CIPHER hold reveal (hidden BACK-hold shortcut) ─────────────────────────
// Replaces the generic amber hold bar for the BACK-hold easter egg into the
// CIPHER game. The word "CIPHER" appears in the FOOTER strip as churning
// random hex glyphs (dim grey, reshuffled every ~80ms) and decrypts one
// letter at a time, left→right, into green as the hold progresses — a cipher
// literally being broken. Each letter locking in plays a rising piezo note.
// Early release repaints the whole menu (footer included) via dispMenu(), so
// no explicit restore pass is needed — just call cipherHoldReset().
static int      cipherHoldResolved  = -1;  // letters locked so far (-1 = idle)
static uint32_t cipherHoldShuffleAt = 0;   // next glyph reshuffle time
void cipherHoldReset(){ cipherHoldResolved = -1; cipherHoldShuffleAt = 0; }
void drawCipherHold(float pct){
  static const char WORD[7] = "CIPHER";
  static const char HEXG[17] = "0123456789ABCDEF";
  int resolved = (int)(pct * 6.0f);
  if(resolved > 6) resolved = 6;
  uint32_t now = millis();
  // Repaint only when a letter locks in or the scramble reshuffles (~80ms) —
  // same spirit as drawHoldBar's 2% delta gate, keeps SPI traffic light.
  if(resolved == cipherHoldResolved && now < cipherHoldShuffleAt) return;
  if(resolved > cipherHoldResolved && cipherHoldResolved >= 0){
    // Progressive decrypt ladder — each letter locking in plays one step
    // higher; the 6th (full word) lands the top note. Piezo only, no haptic:
    // the rising pitch IS the progress feedback. Respects feedback mode.
    static const uint16_t kDecryptHz[6] = {1200, 1450, 1750, 2100, 2500, 3000};
    if(feedbackMode >= FEEDBACK_NORMAL) buzzerTone(kDecryptHz[resolved-1], 18);
  }
  cipherHoldResolved  = resolved;
  cipherHoldShuffleAt = now + 80;

  // Overdraw only the CENTRE of the footer strip, between the mode glyph
  // (left, ends ~x=32) and the battery (right, starts x=190). Both icons stay
  // resident — tickStatusBarInMenu's 2s uiFooter repaint redraws them in
  // place without ever touching the scramble, so the two painters coexist.
  spr.fillRect(40, 210, 145, 30, C_BG);
  fSet(F_MONO);
  char g[2] = {0, 0};
  const int cw = spr.textWidth("0") + 4;     // mono advance + letterspacing
  int x = 120 - (6*cw - 4)/2;
  for(int i = 0; i < 6; i++){
    if(i < resolved){ g[0] = WORD[i]; spr.setTextColor(C_GREEN); }
    else            { g[0] = HEXG[random(16)]; spr.setTextColor(C_DIM); }
    spr.drawString(g, x + i*cw, 218);
  }
  fEnd();
  dispPushRegion(40, 210, 145, 30);          // centre strip only — light SPI
}

// Error screen
// Centred word wrap in the CURRENTLY LOADED font. Returns the y after the last
// line. Words longer than maxW are drawn as they are (rare: hex, URLs).
static int uiWrapCentre(const char* t, int y, int maxW, int lineH, int maxLines){
  char line[64]; int n = 0, lines = 0; const char* p = t;
  while(*p && lines < maxLines){
    n = 0; const char* lastBreak = nullptr; int lastN = 0; const char* q = p;
    while(*q && n < (int)sizeof(line) - 1){
      line[n] = *q; line[n+1] = 0;
      if(spr.textWidth(line) > maxW && n > 0){ break; }
      if(*q == ' '){ lastBreak = q; lastN = n; }
      n++; q++;
    }
    if(*q && lastBreak){ n = lastN; q = lastBreak + 1; }
    line[n] = 0;
    spr.drawString(line, 120 - spr.textWidth(line) / 2, y);
    y += lineH; lines++; p = q;
    while(*p == ' ') p++;
  }
  return y;
}
// The dead ember: the 13-cell diamond gone dark, red at its core (errors).
static void uiDeadEmber(int x, int y, int cell, int gap, uint16_t core){
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
    int d = abs(r-2) + abs(c-2); if(d > 2) continue;
    spr.fillRect(x + c*(cell+gap), y + r*(cell+gap), cell, cell, d == 0 ? core : (uint16_t)0x2104);
  }
}
// 29 Oct 2026 (Emberwill page language): red tracked label, the dead ember,
// the message large if it fits one line, else wrapped (it used to run off its
// red panel), and how to dismiss. No status footer: errors are modal.
void dispError(const char* msg){
  buzzerFail();
  fEnd();
  if(bgSpinnerRunning) bgSpinnerStop();
  spr.fillSprite(C_BG);
  uiTrackLabel("ERROR", 120, 14, C_RED);
  uiDeadEmber(101, 40, 6, 2, C_RED);
  if(!msg) msg = "";
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full);
  spr.setTextColor(C_EB_INK);
  if(spr.textWidth(msg) <= 216){
    spr.drawString(msg, 120 - spr.textWidth(msg) / 2, 100);
  } else {
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13);
    spr.setTextColor(C_EB_INK);
    uiWrapCentre(msg, 96, 210, 18, 5);
  }
  fEndHard();
  uiTrackLabel("ENTER TO CONTINUE", 120, 206, C_EB_GREY);
  dispPush();
}
