// key/sleep.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Sleep and restart.

// ── Sleep ──────────────────────────────────────────────────────────────────
// Deliberate, communicated restart for clean mode transitions. The cam DVP/GDMA
// and the TLS/bunker stack fragment contiguous internal RAM when torn down and
// rebuilt live; a restart returns the heap to a pristine ~122KB so the mode the
// user is entering gets a clean slate (the state where everything is reliable).
// Crucially this must NOT read as a crash: show a worded screen + a haptic tick
// FIRST so the user sees intent, hold long enough to read, then restart. They
// land exactly where they asked to be after a ~2s boot.
// 11kl (the owner, 2 Jan 2027: nothing waits on a still page): the page before every restart. Its ember goes out from
// the edge to the middle, then the light goes down; the start-up animation brings it back. ms is the whole of it, no
// longer than the still page was.
void restartPage(const char* label, const char* head, const char* line, uint32_t ms){
  if(bgSpinnerRunning) bgSpinnerStop();
  // Entropy Ember page language (as the VAULT pages): tracked brass label, small ember, Archivo Bold 28 headline, grey
  // lines under it. The headline falls back to the 13 pt face if it is wider than the page.
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(label, 120, 14, C_EB_BRASS);
  ebMarkSmall(101, 38, 6, 2);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  if(spr.textWidth(head) > 216){ fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); }
  spr.drawString(head, 120 - spr.textWidth(head)/2, 92);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  if(line) uiWrapCentre(line, 134, 210, 18, 3);
  fEndHard();
  if(strcmp(head, "Restarting")) uiTrackLabel("RESTARTING", 120, 202, C_EB_GREY);
  dispPush();
  if(haptic.ok) haptic.play(HAPTIC_FX_CLICK);   // it is deliberate, not a crash
  const uint32_t OUT = 360, DARK = 140;
  delay(ms > OUT + DARK ? ms - OUT - DARK : 0);
  for(uint32_t t0 = millis(), el; (el = millis() - t0) < OUT; delay(16)){ esp_task_wdt_reset();
    for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
      const uint16_t col = ebTarget(r, c); if(col == C_EB_CHAR) continue;
      const float p = ((float)el - (2 - min(2, abs(r - 2) + abs(c - 2))) * 110.0f) / 140.0f;   // outer cells first, the middle last
      if(p > 0) spr.fillRect(101 + c * 8, 38 + r * 8, 6, 6, ebMix(col, C_BG, (uint8_t)(min(p, 1.0f) * 255.0f)));
    }
    dispPushRegion(101, 38, 38, 38);
  }
  spr.fillRect(101, 38, 38, 38, C_BG); dispPushRegion(101, 38, 38, 38);
  const int from = blTargetDuty();
  for(int i = 1; i <= 10; i++){ ledcWrite(TFT_BL_PIN, from * (10 - i) / 10); delay(DARK / 10); }
}
void secureRestart(const char* line1, const char* line2){
  // Wipe session credentials before the reset (same hygiene as goSleep).
  clearKeyCache();
  restartPage("RESTART", line1 ? line1 : "Restarting", line2, 800);
  esp_restart();
}

// Sleep animation (7 Oct 2026, Entropy Ember): the lit ember holds for a beat,
// then fades to black with its SLEEPING label (no moon). Shown on manual
// Sleep-now and auto-sleep; the hold-both-scroll gesture has already dimmed
// the backlight, so it skips this.
static void ebSleepAnim(){
  if(bgSpinnerRunning) bgSpinnerStop();
  const uint32_t HOLD_MS = 350, FADE_MS = 900;
  g_ebMarkOX = 96; g_ebMarkOY = 80;
  uint32_t t0 = millis(), el;
  while((el = millis() - t0) < HOLD_MS + FADE_MS){
    float p = (el <= HOLD_MS) ? 0.0f : (float)(el - HOLD_MS) / (float)FADE_MS;
    if(p > 1.0f) p = 1.0f;
    float k = 1.0f - p * p * (3.0f - 2.0f * p);          // smoothstep 1 -> 0
    uint8_t a = (uint8_t)(k * 255.0f);
    spr.fillSprite(C_BG);
    g_pinMark = { 1.0f, 0.0f, a, false, 0 };
    ebMarkDraw(g_pinMark);
    pinDrawLabel("SLEEPING", 150, ebMix(C_BG, C_EB_GREY, a));
    dispPush();
    esp_task_wdt_reset(); delay(12);
  }
  g_ebMarkOX = 96; g_ebMarkOY = 32;
  spr.fillSprite(C_BG); dispPush();
}
void goSleep(bool alreadyDimmed){
  // Wipe session credentials before sleep
  clearKeyCache();
  ecdhCacheClear();
  // 23 Sep 2026: sleeping from the Bitcoin door is now allowed (deep sleep,
  // not a halt). Deep-sleep wake is an ESP32 reset with the door still saved
  // as BTC, so it lands on the BITCOIN SESSION screen and ENTER re-enters the
  // ceremony — the G0 re-mints the latch from SPENT, so nothing is lost. What
  // MUST not survive into the next boot's RAM image is the sealed-state key
  // and any plaintext Bitcoin state; take it out here, regardless of which
  // path (chord, leave-confirm, ceremonyFinish) called us.
  if(g_ceremonyBoot) btcSleepWipe();
  fav_wipe(pinBuf, sizeof(pinBuf));
  fav_wipe(wallet.priv, 32);
  // Wipe the BIP-39 seed too — same sensitivity as priv, same lifecycle.
  fav_wipe(wallet.seed, 64);
  wallet.hasSeed = false;
  wallet.unlocked=false;
  UV_FORGET();
  // Also wipe any in-flight restore state (user started typing seed words
  // but hadn't entered a PIN yet when device went to sleep).
  memset(pendingRestoreKey, 0, sizeof(pendingRestoreKey));
  fav_wipe(pendingRestoreSeed, sizeof(pendingRestoreSeed));
  mbedtls_platform_zeroize(pendingRestoreEntropy, sizeof(pendingRestoreEntropy)); pendingRestoreMode=0; pendingRestoreWc=0;
  pendingRestoreSeedValid = false;
#ifdef FAVILLA_PK_RESTORABLE
  pkrPendingClear();
#endif
  restoringKey = false;
  g_obWasRestore = false;
  lastActivity=0;

  // Show sleeping screen briefly — UNLESS the caller already faded the screen
  // to black (the hold-both-scroll-to-sleep gesture dims the backlight to 0 as
  // its animation, so a moon screen here would just paint into darkness).
  if(!alreadyDimmed){ ebSleepAnim(); }

  // Blank display
  spr.fillSprite(C_BG); dispPush();

  // V21.1: deep sleep only powers down the ESP32-S3 core — every other chip on
  // the board keeps drawing current unless we explicitly turn it off. This is
  // the ~7mA standby leak. Power down the big consumers before sleeping:
  //  1) TFT backlight (IO8, ESP-controlled, driven HIGH at boot) — biggest
  //     single contributor; blanking the framebuffer does NOT turn the LED off.
  //  2) Camera (OV2640) — drive PWDN high via the TCA9554 so the sensor is off.
  //  3) Haptic (DRV2605L) — drop its EN pin so it fully powers down.
  ledcWrite(TFT_BL_PIN, 0);        // backlight OFF (PWM duty 0)
  // Same float-through-sleep exposure as the haptic EN below: once the digital
  // IO domain powers down, the LEDC peripheral stops driving GPIO8 and the pad
  // floats. Latch it low so the backlight cannot partially conduct while asleep.
  // Released at boot alongside the haptic pad.
  rtc_gpio_init((gpio_num_t)TFT_BL_PIN);
  rtc_gpio_set_direction((gpio_num_t)TFT_BL_PIN, RTC_GPIO_MODE_OUTPUT_ONLY);
  rtc_gpio_set_level((gpio_num_t)TFT_BL_PIN, 0);
  rtc_gpio_hold_en((gpio_num_t)TFT_BL_PIN);
  // ST7789 SLEEP IN (0x10): backlight-off only kills the LED — the panel
  // controller keeps its oscillator/drivers running (~1-3mA). Sleep-in shuts
  // those down. Display OFF (0x28) first, then sleep-in, per the datasheet.
  tft.writecommand(0x28);          // display OFF
  delay(20);
  tft.writecommand(0x10);          // sleep IN
  delay(120);                      // datasheet: >120ms before power changes
  // Camera: V22.7 — the second sanctioned esp_camera_deinit() site. If the
  // driver is resident, cameraRelease() quiesces the sensor, parks the pins
  // (XCLK detached + low — no 20MHz backfeeding a dead sensor through its ESD
  // diodes in sleep), deinits against an idle peripheral, and cuts the rail
  // via the TCA9554 CAM_EN switch. If it was already suspended/released this
  // is nearly a no-op that still guarantees the rail is off.
  cameraRelease();
  // NOTE: rtc_gpio_isolate() on the camera pins (XCLK/SCCB) was tried here to
  // shave sleep current, but the isolation/hold PERSISTS across deep-sleep wake
  // on the ESP32-S3 and left those pins held when cameraPreInit re-ran on the
  // next boot — the camera then failed to init. Removed, and no longer needed:
  // on the favilla board the camera rail is gated by the SGM2553 (TCA9554 P2),
  // which cameraRelease() just switched OFF — the old "camera dominant" ~1.67mA
  // sleep component is gone at the source. (The stale claim that "the rail is
  // permanently fed and firmware can't cut it" described the previous board rev.)
  haptic.enablePin(false);         // DRV2605L EN low — full power-down
  // CRITICAL: digitalWrite() alone is NOT enough. When esp_deep_sleep_start()
  // powers down the digital IO domain, GPIO3 stops being driven and the DRV2605L
  // EN pin floats — its internal pull can take it HIGH again, waking the haptic
  // for the whole sleep (milliamps). rtc_gpio_hold_en() latches the pad at its
  // current level through deep sleep, so EN stays genuinely low.
  // The buttons below already get RTC treatment; this pad needs it too.
  // NOTE: the hold PERSISTS across wake, so boot must release it before the pin
  // can be driven again — see rtc_gpio_hold_dis() in setup().
  rtc_gpio_init((gpio_num_t)HAPTIC_EN_PIN);
  rtc_gpio_set_direction((gpio_num_t)HAPTIC_EN_PIN, RTC_GPIO_MODE_OUTPUT_ONLY);
  rtc_gpio_set_level((gpio_num_t)HAPTIC_EN_PIN, 0);
  rtc_gpio_hold_en((gpio_num_t)HAPTIC_EN_PIN);
  // BMA400: init() leaves the part in NORMAL mode (ODR 100Hz + step-counter
  // engine) and nothing ever moved it out again — it ran at full tilt straight
  // through deep sleep, since deep sleep only powers down the ESP32 core.
  // Drop it to SLEEP mode (config retained). This STOPS step counting while
  // asleep — proof-of-walk can't credit steps taken with the device off, which
  // was already true in practice since the counter is polled from loop().
  // Wake restores NORMAL via accel.wakeMode() in setup().
  // MEASUREMENT NOTE (July 2026): added to quantify the BMA400's share of the
  // ~2mA sleep draw. Measure before/after to attribute it.
  accel.sleepMode();
#ifdef FAVILLA_BOARD_V4
  ina.shutdown();       // ~0.5 uA; battInit() re-configures it on wake
#endif
  // SE051: the rail is fed permanently on this board, so deep sleep leaves the
  // secure element running at idle current indefinitely. Send the T=1 "end of
  // APDU session" S-block to enter Power-down mode (~450uA typ, state retained
  // — SE050 data sheet rev 3.8 §5.1 / Table 12). Close any open PIN session
  // first so the SE isn't left holding authentication state across sleep.
  // The SE wakes on the next I2C edge; after deep sleep the device reboots and
  // se_init() re-runs regardless, so no wake call is needed.
  // Deep Power-down (<5uA) needs the ENA pad + Vin/Vout wiring — V2 board item.
  favilla::se_pin_session_close();
  favilla::se_pin_forget_all();   // PIN mods (15 Dec 2026): the G0 forgets the door secrets before deep sleep (its SLEEP keeps them, for the screen dim)
  // ORDER MATTERS (18 Sep 2026): the G0 must be put to sleep BEFORE the SE is
  // powered down. The SE051's T=1 power-down mode exits on ANY I2C bus
  // activity (that is how the next command wakes it), so a g0_sleep() write
  // to 0x42 issued after se_power_down() woke the SE straight back into normal
  // idle (~2-3 mA) for the whole sleep — measured 2.8 mA total with both FPCs
  // unplugged. Nothing may touch the bus after se_power_down() returns.
#ifdef FAVILLA_SE_ENA
  // 13 Oct 2026, ENA-wired boards: the G0 drops SE051 ENA on its way into
  // Stop (SLEEPDEEP), so the SE is in Deep Power-down (<5 uA, VOUT->VCC cut)
  // for the whole sleep instead of T=1 Power-down (~2 mA on this generic-
  // config part). No se_power_down(): the SE is about to lose VCC, and a T=1
  // frame after the cut would be a dead write. The PIN session was closed
  // above; persistent objects (MODE_PCR latch included) survive DPD. The
  // next boot's g0_se_power_on_early() wakes the G0, which raises ENA.
  // Fallback: no G0 on the bus (or no ACK) -> the old T=1 power-down path.
  if (!g0_sleep_deep()) {
    LOG_NET("[PWR] G0 SLEEPDEEP unavailable - SE051 T=1 power-down fallback\n");
    g0_sleep();
    favilla::se_power_down();
  }
#else
  g0_sleep();                 // G0 -> Stop (~5uA). Fire-and-forget; wakes on next boot's probe
  favilla::se_power_down();   // SE -> power-down. MUST be the last I2C transaction before deep sleep
#endif

  // 18 Sep 2026: the SE051 leaves power-down on ANY I2C START (a falling SDA
  // while SCL is high). When the ESP32 enters deep sleep the I2C peripheral is
  // powered off and GPIO5/6 transition from driven to high-Z — that edge is
  // indistinguishable from a START, so the SE woke straight back into normal
  // idle (~2-3 mA) for the entire sleep. Measured 2.8 mA with the camera rail
  // proven off and the G0 proven in Stop. Fix: end the driver and LATCH SDA and
  // SCL high with the RTC hold (both are RTC-capable pads on the S3) so the
  // lines physically cannot move until we release the hold at boot.
  Wire.end();
  for (int p : {6, 5}) {                       // SDA=6, SCL=5 (main bus)
    rtc_gpio_init((gpio_num_t)p);
    rtc_gpio_set_direction((gpio_num_t)p, RTC_GPIO_MODE_INPUT_ONLY);
    rtc_gpio_pullup_en((gpio_num_t)p);          // input + pull-up: sits high, no drive
    rtc_gpio_pulldown_dis((gpio_num_t)p);
    rtc_gpio_hold_en((gpio_num_t)p);            // freeze that state through deep sleep
  }

  // Configure wake pins with pullups. All four buttons are RTC-capable GPIOs
  // (BTN1=4, BTN2=9, BTN3=1, BTN4=2 — all in the S3's RTC range 0–21), so any
  // of them can serve as an ext1 deep-sleep wake source.
  rtc_gpio_init((gpio_num_t)BTN1_GPIO);
  rtc_gpio_init((gpio_num_t)BTN2_GPIO);
  rtc_gpio_init((gpio_num_t)BTN3_GPIO);
  rtc_gpio_init((gpio_num_t)BTN4_GPIO);
  rtc_gpio_set_direction((gpio_num_t)BTN1_GPIO, RTC_GPIO_MODE_INPUT_ONLY);
  rtc_gpio_set_direction((gpio_num_t)BTN2_GPIO, RTC_GPIO_MODE_INPUT_ONLY);
  rtc_gpio_set_direction((gpio_num_t)BTN3_GPIO, RTC_GPIO_MODE_INPUT_ONLY);
  rtc_gpio_set_direction((gpio_num_t)BTN4_GPIO, RTC_GPIO_MODE_INPUT_ONLY);
  rtc_gpio_pullup_en((gpio_num_t)BTN1_GPIO);
  rtc_gpio_pullup_en((gpio_num_t)BTN2_GPIO);
  rtc_gpio_pullup_en((gpio_num_t)BTN3_GPIO);
  rtc_gpio_pullup_en((gpio_num_t)BTN4_GPIO);
  rtc_gpio_pulldown_dis((gpio_num_t)BTN1_GPIO);
  rtc_gpio_pulldown_dis((gpio_num_t)BTN2_GPIO);
  rtc_gpio_pulldown_dis((gpio_num_t)BTN3_GPIO);
  rtc_gpio_pulldown_dis((gpio_num_t)BTN4_GPIO);

  // Wait for buttons to physically settle HIGH before sleeping
  delay(200);

  // Verify buttons are released before sleeping. ext1 wake is LEVEL-triggered
  // (ANY_LOW), so a button still held at esp_deep_sleep_start() re-wakes us
  // instantly - and the BACK-hold and scroll-chord sleep gestures both call
  // goSleep() with the finger still down. 7 Oct 2026, two defects here:
  //  (1) digitalRead() - the pads were just moved to the RTC mux by
  //      rtc_gpio_init() above, which detaches them from the digital input
  //      register on the S3, so this loop never saw the real pin state;
  //  (2) a 3 s give-up - once (1) made the loop blind, the device slept
  //      after 3.2 s regardless, and anyone still holding BACK at that moment
  //      (the wake-hold gate then PASSES, since the hold is >1 s) saw the KEY
  //      "wake itself up". Read the RTC level, and wait for a genuine release;
  //      the only cap is for a physically stuck button.
  { unsigned long waitStart = millis(); bool logged = false;
    auto anyHeld = [](){
      return rtc_gpio_get_level((gpio_num_t)BTN1_GPIO)==0 || rtc_gpio_get_level((gpio_num_t)BTN2_GPIO)==0 ||
             rtc_gpio_get_level((gpio_num_t)BTN3_GPIO)==0 || rtc_gpio_get_level((gpio_num_t)BTN4_GPIO)==0; };
    while(anyHeld()){
      if(!logged){ LOG_BOOT("[SLEEP] waiting for button release before arming wake\n"); logged = true; }
      if(millis() - waitStart > 30000){ LOG_BOOT("[SLEEP] button held 30 s - sleeping anyway (stuck?)\n"); break; }
      esp_task_wdt_reset(); delay(10);
    }
    // Debounce the release: stay released for 100 ms before arming.
    unsigned long rel = millis();
    while(millis() - rel < 100){ if(anyHeld()){ rel = millis(); } esp_task_wdt_reset(); delay(5); }
  }

  // 7 Oct 2026 - THE "wakes straight back up" bug: wake sources are STICKY in
  // IDF. The light-sleep naps (pmNap / pmNetNap) arm a timer wake of LS_NAP_US
  // and a GPIO wake before every nap and never clear them, and they apply to
  // deep sleep too. After one nap, every goSleep() went down with that timer
  // still armed, woke a fraction of a second later with cause=TIMER, and
  // wakeHoldGate() - which only gates EXT1 wakes - let the boot proceed.
  // Start from a clean slate: the buttons are the ONLY way out of deep sleep.
  esp_sleep_disable_wakeup_source(ESP_SLEEP_WAKEUP_ALL);
  // The wake pins rely on the RTC pull-ups configured above. IDF only keeps the
  // RTC peripheral domain powered through deep sleep when asked; without this
  // the lines can float and ANY_LOW fires on noise.
  esp_sleep_pd_config(ESP_PD_DOMAIN_RTC_PERIPH, ESP_PD_OPTION_ON);
  esp_sleep_enable_ext1_wakeup(
      (1ULL<<BTN1_GPIO)|(1ULL<<BTN2_GPIO)|(1ULL<<BTN3_GPIO)|(1ULL<<BTN4_GPIO),
      ESP_EXT1_WAKEUP_ANY_LOW);
  nvGameFlushNow();   // persist embers/steps before the lights go out
  esp_deep_sleep_start();
}
