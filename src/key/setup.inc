// key/setup.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// setup(): start-up, in order, including the RAM scrub and finding the signer and secure element.

// ── Setup ──────────────────────────────────────────────────────────────────
// ── Hold-to-wake gate (30 Sep 2026) ─────────────────────────────────────────
// ext1 deep-sleep wake is level-triggered in the RTC domain, so ANY press boots
// the ESP32 — the hardware cannot tell a tap from a hold. Gate it in software:
// the button that woke us must still be held WAKE_HOLD_MS later, otherwise we
// go straight back to deep sleep. This runs FIRST in setup(), before Serial,
// NVS, the rtc_gpio_hold_dis() releases, display, I2C — so on the bail-out
// path nothing goSleep() latched (backlight, haptic EN, SDA/SCL) is disturbed
// and the SE/G0/camera never see the false wake. Cost of a tap: ROM bootloader
// + this loop, screen never lights.
// Not triggered by cold boots or ESP.restart() (wake cause is UNDEFINED then).
#define WAKE_HOLD_MS 1000
static void wakeHoldGate(){
  if(esp_sleep_get_wakeup_cause() != ESP_SLEEP_WAKEUP_EXT1) return;
  uint64_t mask = esp_sleep_get_ext1_wakeup_status();
  int btn = -1;
  for(int p : {BTN1_GPIO, BTN2_GPIO, BTN3_GPIO, BTN4_GPIO})
    if(mask & (1ULL<<p)){ btn = p; break; }
  if(btn < 0) return;                     // status unreadable — let the boot proceed
  pinMode(btn, INPUT_PULLUP);
  uint32_t t0 = millis();
  while(millis() - t0 < WAKE_HOLD_MS){
    if(digitalRead(btn) == HIGH){
      // Released early: a tap, not a hold. Settle, re-arm, back to sleep.
      delay(30);
      esp_sleep_disable_wakeup_source(ESP_SLEEP_WAKEUP_ALL);              // buttons only (as goSleep does)
      esp_sleep_pd_config(ESP_PD_DOMAIN_RTC_PERIPH, ESP_PD_OPTION_ON);   // keep the wake pull-ups powered (as goSleep does)
      esp_sleep_enable_ext1_wakeup(
          (1ULL<<BTN1_GPIO)|(1ULL<<BTN2_GPIO)|(1ULL<<BTN3_GPIO)|(1ULL<<BTN4_GPIO),
          ESP_EXT1_WAKEUP_ANY_LOW);
      esp_deep_sleep_start();
    }
    delay(10);
  }
  // Held the full window — fall through to the normal boot.
  g_wakeFromSleep = true;   // buzzerBoot() plays the wake "beep beep" instead of the hum
}

// 7 Oct 2026 (Josh): "I thought secure boot had already happened when we
// power cycled?" - it had. The restart after choosing BITCOIN at the door was
// inherited from the July flow, where a NOSTR session (radio up, RAM full of
// network input) scanned a transaction and had to be reborn radio-free. The
// two-door latch (Sep) closed that path - a Nostr life can never become a
// Bitcoin life - and at the door the device is ALREADY what the restart was
// trying to produce: a fresh, verified boot, before any radio decision. So
// enter the session in place: the same flag the ceremony boot sets at NVS
// mount, the same OFFLINE force, no 5 s of black. ceremonyRequest() remains
// for the PSBT-rescan offer inside a BTC life, where a restart still means
// something (clean RAM after a reject/crash).
// 14 Dec 2026 (the owner: "if coldcard allows then so should we"): USB data in the BITCOIN door is the
// owner's choice, as Coldcard's Settings > Hardware On/Off > USB. On by default (as before, and the bench
// channel runs over it); Off detaches the KEY from the computer for the whole Bitcoin life, so the cable
// only charges. Set in BITCOIN > Settings > USB data. A power cycle brings USB back at the door screen; the
// door re-applies it on every entry (the session screen after a soft reset included).
static bool btcUsbOn(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  const bool on = p.getBool("btcusb", true);
  p.end(); return on;
}
static void btcUsbSave(bool on){
  Preferences p; p.begin("device", false, NVSPART_SEC);
  p.putBool("btcusb", on);
  p.end();
}
static bool btcUsbSwitchable(){
#ifdef FAVILLA_FIDO_PROBE
  return true;     // TinyUSB (USB-OTG): the KEY can drop off the bus and come back
#else
  return false;    // the serial-port JTAG builds: no switch
#endif
}
static void btcUsbApply(bool on){
#ifdef FAVILLA_FIDO_PROBE
  g_usbOwnerOff = !on; g_usbPullUp = on;   // 11is: usbCableTick keeps its hands off while the owner has it off
  const bool ok = on ? tud_connect() : tud_disconnect();
  LOG_BOOT("[BTC] USB data %s in the BITCOIN door (%s)\n", on ? "on" : "off: charging only", ok ? "done" : "NOT SUPPORTED");
#else
  (void)on;
#endif
}
static void ceremonyEnterInPlace(const char* why){
  g_ceremonyBoot = true;
  g_ceremonyStart = millis();
  deviceMode = MODE_OFFLINE; effectiveMode = MODE_OFFLINE;   // every radio bring-up branch keys off this
  g_doorChoice = DOOR_BTC; doorSave(DOOR_BTC);
  LOG_BOOT("[CEREMONY] Bitcoin session entered in place (%s) - radios will not be initialised this boot\n", why);
  if(!btcUsbOn()) btcUsbApply(false);   // 14 Dec 2026: the owner's USB setting
  // 19 Oct 2026: the camera pre-init at boot step 17 runs only when the
  // device is already OFFLINE, and the door is chosen AFTER step 17, so an
  // in-place Bitcoin session started with the driver never initialised. The
  // first scan then cold-inited on the scan screen (~20-30 s, frozen frame;
  // closing and reopening worked via the resume path). Run the same pre-init
  // here: no radio ever comes up in this life and the heap is still clean, the
  // two conditions cameraPreInit() was written for. It ends suspended (rail
  // off), so the first scan is a fast resume.
  if(!cameraHwReady){
    HEAPCK("pre-cameraPreInit (ceremony in place)");
    bool camOk = cameraPreInit();
    LOG_BOOT("[CEREMONY] camera pre-init in place: %s\n", camOk ? "driver resident, suspended" : "FAILED - first scan will cold-init");
  }
}

// ── Boot RAM scrub (19 Oct 2026, review item 3) ─────────────────────────────
// ESP.restart(), a panic/watchdog reset and a deep-sleep wake do NOT clear the
// heap or PSRAM: whatever the previous life freed is still there in this one.
// The onboarding life ends with ESP.restart() into WiFi setup (offerWifiSetup)
// and the offline<->online switch restarts the same way, so String copies of
// mnemonic words, the backup QR buffer, PIN digits and freed task stacks from
// an air-gapped life were readable by anything running in the next, radio-on
// life. Fix: before anything else allocates, take every free block of internal
// heap and PSRAM, zero it, give it back; then zero the unused part of this
// task's own stack. 11fv: on every start, a power-on included (an EN or USB
// reset reports POWERON too, and keeps RAM).
// Cost: ~100-250 ms on a soft boot (8 MB of PSRAM). RTC memory is not heap and
// is left alone (rtcSoc* must survive deep sleep).
size_t   g_scrubInt = 0, g_scrubPs = 0, g_scrubBad = 0;   // not static: g0DoorRadioGuard() (earlier in this file) logs them
uint32_t g_scrubMs = 0;
int      g_scrubBlocks = 0;
// 19 Oct 2026: the radio gate. true = this life may bring up a radio: either
// a power-on (RAM starts blank) or a soft boot whose scrub zeroed both pools
// and read every byte back as 0. Anything else and g0DoorRadioGuard() refuses
// the radio for the whole life. The bench RAM test (ram_test.h) also clears it
// when it finds its canary after a restart.
bool g_scrubOk = false;
bool g_scrubSkippedForTest = false;
static void __attribute__((noinline)) bootScrubStack(){
  UBaseType_t freeWords = uxTaskGetStackHighWaterMark(NULL);
  size_t freeB = (size_t)freeWords * sizeof(StackType_t);
  if(freeB <= 2048) return;
  size_t n = freeB - 1536;                       // leave headroom for this frame + ISRs
  volatile uint8_t* s = (volatile uint8_t*)alloca(n);
  for(size_t i = 0; i < n; i++) s[i] = 0;
}
static void bootRamScrub(){
  // 11fv (26 Nov 2026): no skip on ESP_RST_POWERON. The EN pin and a USB
  // (DTR/RTS) reset also report POWERON, and RAM keeps its contents through
  // them, so those starts used to skip the scrub. Every start is scrubbed now
  // (about 0.1 to 0.25 s); on a true power-on it zeroes RAM that held nothing.
#ifdef FAVILLA_BENCH_PROBES
  // Bench RAM test, CONTROL run only: skip the scrub for this one boot so the
  // test can show what survives without it. One-shot, bench env only. The
  // radio gate then refuses WiFi for this life (g_scrubOk stays false).
  { Preferences p;
    if(p.begin("ramtest", false)){
      bool skip = p.getUChar("skip", 0) == 1;
      if(skip) p.putUChar("skip", 0);
      p.end();
      if(skip){ g_scrubSkippedForTest = true; return; }
    } }
#endif
  uint32_t t0 = millis();
  static void* blk[512];
  int n = 0;
  const uint32_t caps[2] = { MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT, MALLOC_CAP_SPIRAM };
  size_t* tot[2] = { &g_scrubInt, &g_scrubPs };
  // One pool at a time, released straight after, so the USB-CDC / timer tasks
  // already running are starved of internal RAM for about a millisecond only.
  for(int c = 0; c < 2; c++){
    n = 0;
    while(n < 512){
      size_t sz = heap_caps_get_largest_free_block(caps[c]);
      if(sz < 8) break;
      void* p = heap_caps_malloc(sz, caps[c]);
      if(!p && sz > 64){ sz -= 32; p = heap_caps_malloc(sz, caps[c]); }   // allocator overhead on the last block
      if(!p) break;
      memset(p, 0, sz); *tot[c] += sz; blk[n++] = p;
      // read it back: a byte that is not 0 after the memset fails the gate
      { const uint8_t* b = (const uint8_t*)p; size_t i = 0;
        for(; i + 4 <= sz; i += 4) if(*(const uint32_t*)(b + i)) for(int k = 0; k < 4; k++) if(b[i + k]) g_scrubBad++;
        for(; i < sz; i++) if(b[i]) g_scrubBad++; }
    }
    for(int i = 0; i < n; i++) heap_caps_free(blk[i]);
    g_scrubBlocks += n;
  }
  memset(blk, 0, sizeof(blk));
  bootScrubStack();
  g_scrubMs = millis() - t0;
  bool needPs = heap_caps_get_total_size(MALLOC_CAP_SPIRAM) > 0;
  g_scrubOk = (g_scrubInt > 0) && (!needPs || g_scrubPs > 0) && (g_scrubBad == 0);
}

// 2 Nov 2026 (bench, vault relay): mbedTLS large allocations to PSRAM at run
// time. The prebuilt core is configured INTERNAL_MEM_ALLOC, so every TLS record
// buffer (16 KB in, 16 KB out per session) came from internal RAM; after a
// publish left ~2 KB less internal free, every later handshake failed with
// -0x7F00 (SSL memory allocation failed) until a reboot, with 6 MB PSRAM free.
// The CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC fix of 20 Oct only reaches the rebuilt
// favilla_key_pm core. With a non-default allocator the core defines
// MBEDTLS_PLATFORM_MEMORY, so mbedtls_platform_set_calloc_free() exists: every
// mbedTLS allocation goes to PSRAM (internal only if PSRAM is full), the same
// placement as the core's EXTERNAL_MEM_ALLOC option. The 20 Oct note above applies: relay
// traffic is NIP-44 ciphertext, no signing key is on this processor, and the
// boot RAM scrub covers PSRAM.
#include "mbedtls/platform.h"
#if defined(MBEDTLS_PLATFORM_MEMORY) && !defined(MBEDTLS_PLATFORM_CALLOC_MACRO)
static void* tlsCalloc(size_t n, size_t sz){
  if(sz && n > SIZE_MAX / sz) return nullptr;
  if(g_mbedSecretDepth > 0) return heap_caps_calloc(n, sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);   // review 2 Nov: seed / key work stays on-chip
  // Bench 2 Nov 2026 (second pass): ALL sizes to PSRAM. With only >= 4 KB in
  // PSRAM, the handshake's small blocks (contexts, certificate pieces) spread
  // through the camera's freed block and left it at 24-26 KB: the camera then
  // refused to start (needs 34,000 contiguous). This is now exactly what the
  // core's CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC does (the favilla_key_pm build).
  void* p = heap_caps_calloc(n, sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); if(p) return p;
  return heap_caps_calloc(n, sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}
static void tlsFree(void* p){ heap_caps_free(p); }
static void tlsAllocInit(){ int r = mbedtls_platform_set_calloc_free(tlsCalloc, tlsFree); Serial.printf("[TLS] mbedTLS allocations in PSRAM: %s\n", r == 0 ? "on" : "FAILED"); }
#else
static void tlsAllocInit(){ Serial.printf("[TLS] mbedTLS allocator is fixed in this core: buffers stay where the core puts them\n"); }
#endif

// 22 Nov 2026 (#55): the HOTSPOT boot bring-up and its welcome screens. setup()
// only marks it pending; it runs after the G0 door commit (bootRadioNow).
static void bootHotspotNow(){
    LOG_BOOT("[DBG] 18f boot apBringUp (AUTO/HOTSPOT)\n"); Serial.flush();
    apBringUp();
    LOG_BOOT("[DBG] 18g boot apBringUp done\n"); Serial.flush();

    // Welcome screen with SSID + password — only shown for explicit
    // HOTSPOT mode. In AUTO mode the hotspot is a transient fallback
    // while the background recheck looks for saved WiFi; showing
    // credentials the user is never going to type would be misleading,
    // and the 2.5-second hold delays the menu unnecessarily. The status
    // bar will reflect the current mode either way.
    if(deviceMode != MODE_AUTO){
      // Recompute the AP name for the welcome screen — apBringUp doesn't
      // expose it because mid-session transitions don't need to display it.
      uint8_t mac[6] = {0};
      esp_read_mac(mac, ESP_MAC_WIFI_STA);
      char apName[32]; snprintf(apName,sizeof(apName),"FavillaKey-%02X%02X",mac[4],mac[5]);

      // Show the connection details on screen. Same layout as the WiFi
      // setup screen for consistency, but persistent (no auto-sleep
      // timer bar — the device is fully operational, just in AP mode).
      spr.fillSprite(C_BG);
      spr.drawFastHLine(3,52,237,C_VDIM);
      spr.drawFastHLine(3,54,237,C_AMBER);
      fSet(F_HEAD); spr.setTextColor(C_AMBER);
      spr.drawString("Hotspot Mode", 18, 20);
      fEnd();
      fSet(F_BODY); spr.setTextColor(C_DIM);
      spr.drawString("1. Join WiFi network:", 18, 70);
      fEnd();
      fSet(F_HEAD); spr.setTextColor(C_FG);
      spr.drawString(apName, 18, 86);
      fEnd();
      fSet(F_BODY); spr.setTextColor(C_DIM);
      spr.drawString("Password:", 18, 116);
      fEnd();
      fSet(F_BODY); spr.setTextColor(C_FG);
      spr.drawString(apEnsurePass(), 18, 130);
      fEnd();
      fSet(F_BODY); spr.setTextColor(C_DIM);
      spr.drawString("2. Open in browser:", 18, 160);
      fEnd();
      fSet(F_HEAD); spr.setTextColor(C_AMBER);
      {
        char hostBuf[40];
        snprintf(hostBuf, sizeof(hostBuf), "%s.local",
                 currentMdnsName[0] ? currentMdnsName : "favilla");
        spr.drawString(hostBuf, 18, 178);
      }
      fEnd();
      fSet(F_BODY); spr.setTextColor(C_VDIM);
      spr.drawString("(or 192.168.4.1)", 18, 198);
      fEnd();
      dispPush();
      delay(2500);
      // 17 Sep 2026: then the join QR, long enough to scan (8 s) or until any
      // button — the phone joins from the camera app, no typing.
      dispApJoinQr();
      { uint32_t t0 = millis();
        while(millis() - t0 < 8000){
          pumpInputs(); btn4.poll();
          if(btn1.isPressed() || btn2.isPressed() || btn3.isPressed() || btn4.isPressed()) break;
          delay(10);
        } }
    }
}

// 22 Nov 2026 (#55, audit 21 Nov): every boot-time radio waits for the G0 door
// commit. setup() marks what it wants in g_bootRadioPending and this runs it
// right after the commit, where g_netKickPending already ran. The provisioning
// portal never returns, so it goes last.
static void bootRadioNow(){
  uint8_t want = g_bootRadioPending; g_bootRadioPending = 0;
  if(!want) return;
  LOG_BOOT("[BOOT] radios after the G0 door commit:%s%s%s%s\n", (want&BR_AP)?" hotspot":"", (want&BR_SCAN)?" auto-scan":"", (want&BR_BT)?" bluetooth":"", (want&BR_PROV)?" wifi-setup":"");
  if(want & BR_AP)   bootHotspotNow();
  if(want & BR_SCAN) netBootStartScan();
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_PASSKEY_DOOR)
  if(want & BR_BT){   // 23 Nov 2026 (#60 item 2): only once the G0 holds NOSTR; halts on the restart screen otherwise
    // 11fr (bench 26 Nov): Bluetooth went up without the guard's other checks
    // (g0DoorRadioGuard refuses an air-gap life, which the Bluetooth life is by
    // design, so it cannot be called here). The same checks, less that one.
    if(!g_scrubOk){
      LOG_BOOT("[BOOT] Bluetooth refused: boot RAM scrub did not complete clean\n");
      dispRestartForever("RESTART NEEDED", "Memory was not cleared at boot.", "Restart the key.");
    }
    if(g_ceremonyBoot || g_passkeyLife || !g_g0Probed){
      LOG_BOOT("[BOOT] Bluetooth refused: %s\n", g_ceremonyBoot ? "a ceremony boot" : g_passkeyLife ? "a PASSKEY life (its own start)" : "before the G0 probe");
      dispRestartForever("RESTART NEEDED", "Bluetooth cannot start now.", "Restart the key.");
    }
    g0DoorCommitNostrOrHalt();
    blek::startAsync();
  }
#endif
  if(want & BR_PROV){
    dispBoot("WiFi setup");
    startProvisioningAP();
    while(true){ tickProvisioningAP(); delay(10); }
  }
}

void setup(){
  wakeHoldGate();   // must be the very first thing — see comment above
  bootRamScrub();  // 19 Oct 2026: zero what the previous life left in heap/PSRAM (see above)
  // (4 Oct 2026: the PM build no longer moves LEDC to RC_FAST. All LEDC timers
  // on the S3 share one clock source, and the camera's 20 MHz XCLK on timer 0
  // cannot be made from RC_FAST - esp_camera_init() failed. LEDC stays on APB;
  // the backlight flicker is handled by not napping while lit: pmBacklightTick.)
#if defined(FAVILLA_VCHAN) && defined(FAVILLA_BENCH_PROBES)
  // 11u (11 Nov 2026): the channel build keeps its log. Serial is UART0 (no USB
  // serial port here); it runs at 1 Mbaud with the UART's loopback bit set, so
  // every byte the firmware prints comes straight back on RX, and a small task
  // drains RX into the channel's 16 KB PSRAM ring (vchan_hid.h), which the
  // extension's options page pulls. Nothing else reads Serial on this build
  // (the console comes in over the channel: CON_READ). GPIO43 still carries
  // the bytes for a 3.3 V adapter. 1 Mbaud so a burst of lines costs about a
  // tenth of what 115,200 did (8x: each line waited for the UART).
  Serial.setRxBufferSize(2048);
  Serial.begin(1000000);
  uart_set_loop_back(UART_NUM_0, true);
  if(vchan::logBegin()){
    xTaskCreatePinnedToCore([](void*){
      uint8_t b[128];
      for(;;){ size_t n = 0; while(n < sizeof b && Serial.available()){ int c = Serial.read(); if(c < 0) break; b[n++] = (uint8_t)c; }
               // 11cq (dark census 22 Nov: vlog the busiest task): a 5 ms poll is 200 wakes a
               // second. Dark, 100 ms; the 2 KB RX buffer holds a burst of lines meanwhile.
               if(n) vchan::logPut(b, n); else vTaskDelay(pdMS_TO_TICKS(dimActive ? 100 : 5)); } }, "vlog", 2048, nullptr, 3, nullptr, 1);
  }
#elif defined(FAVILLA_VCHAN) && !defined(FAVILLA_UART_LOG)
  // 8x (5 Nov 2026, Josh: "does it have to do this?"): no. The channel build has
  // no USB serial port, so Serial is UART0 on pins nothing reads, and each log
  // line waited for 115,200 baud. Not started here: every Serial write returns
  // at once (the core checks for a UART that was never begun). Add
  // -DFAVILLA_UART_LOG to read it with a 3.3 V adapter on GPIO43 (TX) / GPIO44 (RX).
#else
  Serial.begin(115200);
#endif
  tlsAllocInit();   // 2 Nov 2026: before any TLS (see above)
#ifdef FAVILLA_FIDO_PROBE
  fido::startUsb();          // 10d: the USB side in every life; the FIDO service starts in the PASSKEY life only (passkeyLifeRun)
  fidoRegisterBackend();
#endif
  // Two-door: a cold (power-on) boot re-offers the Select-Mode fork; a soft
  // reset keeps the current door (MODE_PCR persists). esp_reset_reason() gives
  // us cold-vs-warm — UX only; changing the door still needs a PIN (SE-enforced).
  { esp_reset_reason_t rr = esp_reset_reason();
    g_coldBoot = (rr == ESP_RST_POWERON);
    LOG_BOOT("[BOOT] reset reason=%d coldBoot=%d wakeCause=%d ext1Mask=0x%llx\n", (int)rr, (int)g_coldBoot,
             (int)esp_sleep_get_wakeup_cause(), (unsigned long long)esp_sleep_get_ext1_wakeup_status()); }
  if(g_scrubSkippedForTest)
    LOG_BOOT("[BOOT] RAM scrub: SKIPPED for the bench RAM test control run - radios refused this life\n");
  else if(g_scrubMs || g_scrubBlocks)
    LOG_BOOT("[BOOT] RAM scrub: %u KB internal + %u KB PSRAM zeroed in %u blocks, %lu ms, non-zero after: %u -> radios %s\n",
             (unsigned)(g_scrubInt / 1024), (unsigned)(g_scrubPs / 1024), (unsigned)g_scrubBlocks, (unsigned long)g_scrubMs,
             (unsigned)g_scrubBad, g_scrubOk ? "allowed" : "REFUSED");
  else
    LOG_BOOT("[BOOT] RAM scrub: skipped (power-on, RAM starts blank)\n");
#ifdef FAVILLA_BENCH_PROBES
  ramTestBootCheck();   // bench RAM test: scan for last life's canary before any radio
#endif
  // ── Storage isolation (Rule 3): mount nvs_sec + nvs_game FIRST ──────────
  // Must precede every Preferences use (loadDeviceMode below reads "device"
  // from nvs_sec). nvs_sec mount failure = device must not present itself as
  // a working signer. Display isn't up yet, so halt on serial; if you want a
  // rendered fatal screen instead, set a flag here and route after TFT init.
  if (!nvInitPartitions()) {
    while (true) { Serial.println("[FATAL] nvs_sec mount failed - not a functioning signer"); delay(2000); }
  }
  // Wake from sleep: beep beep NOW (needs NVS for the feedback setting, nothing
  // else), before the serial settle below and the rest of the bring-up.
  if (g_wakeFromSleep) wakeBeepEarly();
#ifndef FAVILLA_RELEASE
  delay(500);   // USB-CDC settle so early boot logs are not lost (11kl: not in a customer's build, which prints none)
#endif
  // ── Ceremony flag (one-shot): consume BEFORE any radio decision ──────────
  // Set by ceremonyRequest() in the previous boot. Cleared unconditionally
  // here, so a crash/battery-death mid-ceremony falls back to a NORMAL boot
  // (fail-open to normal, fail-closed on signing — psbtGatedSign refuses
  // outside a ceremony boot).
  { Preferences p; p.begin("sys", false);
    if (p.getUChar("ceremony", 0) == 1) g_ceremonyBoot = true;
    p.remove("ceremony"); p.end();
    if (g_ceremonyBoot) { g_ceremonyStart = millis();
      LOG_BOOT("[CEREMONY] airgap ceremony boot — radios will not be initialized\n"); }
  }
  LOG_BOOT("[BOOT] Free heap: %d, Free PSRAM: %d, Max alloc: %d\n", 
    ESP.getFreeHeap(), ESP.getFreePsram(), ESP.getMaxAllocHeap());
  // Watchdog. 31 Oct 2026: it now RESTARTS the KEY (trigger_panic was false,
  // so a stuck loop only printed a warning on UART0, which nobody sees, and the
  // KEY sat dark until a power cycle). 60 s without a feed; button polls on the
  // main loop feed it (wdtFeedIfLoop), so waiting for the owner is never "stuck".
  // The ISR hook below records what was stuck; the next boot logs it.
  esp_task_wdt_config_t wdt_cfg = {.timeout_ms = 60000, .idle_core_mask = 0, .trigger_panic = true};
  esp_task_wdt_reconfigure(&wdt_cfg);
  esp_task_wdt_add(NULL);
  g_wdtLoopTask = xTaskGetCurrentTaskHandle();
  g_loopTaskHandle = g_wdtLoopTask; g0_set_press_ask_hook(pressAsk);   // U375: VAULT and BITCOIN never reach loop()
  LOG_BOOT("=== FAVILLA KEY %s ===\n", FAVILLA_FW_VERSION);
  { // 3 Nov 2026 (bench): which build is this? Every bench drop printed the same "v21".
    const esp_app_desc_t* d = esp_app_get_description(); char sha[17] = {0};
    for (int i = 0; i < 8; i++) snprintf(sha + 2*i, 3, "%02x", d->app_elf_sha256[i]);
    LOG_BOOT("[BUILD] drop %s, app %s, PWA %s\n", FAVILLA_BENCH_DROP, sha, PWA_BUILD_ID); }   // 11bw (issue #40 B6): no build date or time, see below
  // NO __DATE__/__TIME__ HERE. Those two macros were the ONLY thing making this
  // firmware non-reproducible: two clean builds of identical source differed by
  // exactly four bytes — the minute and second digits of __TIME__, in two copies
  // of this string — and everything else that differed (app_elf_sha256 in the
  // app descriptor at image 0xB0, esptool's appended image hash at the tail) was
  // a hash OF that difference, not a separate cause.
  //
  // The build no longer identifies itself by when it was compiled. It does not
  // need to: with the build reproducible, the firmware hash IS the build id, and
  // unlike a timestamp it can be checked by someone who did not build it.
  //   certutil -hashfile .pio\build\favilla_key\firmware.bin SHA256
  //
  // If a human-readable stamp is wanted back, inject the git commit at build
  // time (-DFW_GIT=\"$(git rev-parse --short HEAD)\" via a pre-build script) —
  // deterministic for a given commit, which a wall-clock time is not.
  LOG_BOOT("[BUILD] v22.2 quiesce+prewarm+gate\n");
#ifdef FAVILLA_BENCH_PROBES
  LOG_BOOT("[BUILD] *** BENCH BUILD (FAVILLA_BENCH_PROBES) - NOT FOR RELEASE ***\n");
#endif
#ifdef FAVILLA_RELEASE
  LOG_BOOT("[BUILD] release build\n");
#endif
#ifdef FAVILLA_RF_TEST
  LOG_BOOT("[BUILD] *** RF TEST BUILD (EMC lab page under Settings > Device > Advanced) - NOT FOR SHIPPING ***\n");
#ifdef FAVILLA_BLE_KBD
  LOG_BOOT("[BUILD] RF test build with Bluetooth: BLE transmit rows and EMC modes F and G\n");
#endif
#endif

  LOG_BOOT("[DBG] 01 setCpu\n"); Serial.flush();
  setCpuFrequencyMhz(80); // start idle, boost only when needed
#if CONFIG_PM_ENABLE
  { // undo the core's scaling config straight away: fixed 80 MHz, no sleep yet
    esp_pm_config_t pm = { .max_freq_mhz = 80, .min_freq_mhz = 80, .light_sleep_enable = false };
    esp_pm_configure(&pm);
  }
#endif

  LOG_BOOT("[DBG] 02 btn pins\n"); Serial.flush();
  pinMode(BTN1_GPIO,INPUT_PULLUP);
  pinMode(BTN2_GPIO,INPUT_PULLUP);
  // V21.1 defensive: a prior firmware build isolated/held the camera pins
  // (XCLK/SCCB) for sleep, and that hold PERSISTS across wake — leaving the
  // camera dead after re-init. Release any such hold at boot so the camera
  // always re-inits cleanly. Harmless on devices that were never isolated.
  rtc_gpio_hold_dis((gpio_num_t)CAM_PIN_XCLK);
  rtc_gpio_hold_dis((gpio_num_t)CAM_PIN_SIOD);
  rtc_gpio_hold_dis((gpio_num_t)CAM_PIN_SIOC);
  // 18 Sep 2026: goSleep() latches the main I2C pins (SDA=6, SCL=5) high with
  // the RTC hold so the SE051 cannot see a START during the sleep transition.
  // Release them here, before any Wire.begin(), or the bus is stuck high.
  rtc_gpio_hold_dis((gpio_num_t)6);
  rtc_gpio_hold_dis((gpio_num_t)5);
  rtc_gpio_deinit((gpio_num_t)6);
  rtc_gpio_deinit((gpio_num_t)5);
  pinMode(BTN3_GPIO,INPUT_PULLUP);
  pinMode(BTN4_GPIO,INPUT_PULLUP);   // V21.1 SCROLL UP
  // Start button polling on core 1 so buttons stay responsive while
  // core 0 is busy with crypto / TLS / NIP-46 work.
  LOG_BOOT("[DBG] 03 btnPollStart\n"); Serial.flush();
  btnPollStart();
  LOG_BOOT("[DBG] 04 buzzerInit\n"); Serial.flush();
  buzzerInit();
  // Note: buzzerBoot() is called later, after Wire/haptic init, so the
  // haptic boot ramp can play alongside the piezo melody.
  
  LOG_BOOT("[DBG] 05 loadRelayPrefs\n"); Serial.flush();
  loadRelayPrefs();
  LOG_BOOT("[DBG] 06 loadSigningMode\n"); Serial.flush();
  loadSigningMode();
  loadReadLimit();   // 11fz
  LOG_BOOT("[DBG] 07 (security mode retired — see motion auto-lock)\n"); Serial.flush();
  LOG_BOOT("[DBG] 08 loadDeviceMode\n"); Serial.flush();
  loadDeviceMode();
  if (g_ceremonyBoot) {
    // CEREMONY: force OFFLINE in memory only (not persisted). Every network
    // bringup branch below keys off deviceMode, so with this set before any
    // of them run, esp_wifi/BT are never initialized this boot. The saved
    // mode is untouched — the post-ceremony reboot restores normal life.
    deviceMode = MODE_OFFLINE;
  }
  LOG_BOOT("[DBG] 08b bpLoad + ensure master token\n"); Serial.flush();
  bpLoad();
  // 19 Oct 2026: only mint here if the SE is already up. At this step it
  // usually is not (it powers up later in setup), and the attempt logged
  // "ensureMasterToken FAILED" after every wipe. The retry after SE init
  // (below, "step 08b ran before the SE was up") mints it.
  if(favilla::se_is_ready()) bpEnsureMasterToken();
  pinLoadFailState();   // restore PIN attempt counter + re-arm any lockout
  // ── Boot escape: BTN1+BTN2 held at boot forces OFFLINE mode ──────────────
  // Recovery from a WiFi-mode boot loop (offline brings up no WiFi, so it
  // always reaches the menu). Read raw GPIO directly — the poll task may not
  // have produced a stable read this early. Both buttons required so it can't
  // trigger accidentally. Persisted so the forced mode survives the next boot.
  if(digitalRead(BTN1_GPIO)==LOW && digitalRead(BTN2_GPIO)==LOW){
    LOG_BOOT("[BOOT] *** ESCAPE: BTN1+BTN2 held -> forcing OFFLINE mode ***\n"); Serial.flush();
    saveDeviceMode(MODE_OFFLINE);   // sets deviceMode and persists to NVS
    buzzerOK();
  }
  // ── No-key first boot: force OFFLINE for this boot ───────────────────────
  // A device with no key stored has nothing to sign and no reason to bring up
  // WiFi — and a first-time user shouldn't be asked to pick a network mode
  // before they even have a wallet. Force OFFLINE in memory (not persisted) so
  // boot is fast and lands straight on onboarding. deviceMode stays whatever
  // was saved (likely UNSET), so once a key is created/restored the user gets
  // the normal mode prompt on the next boot.
  //
  // NOTE: the no-key check is performed AFTER se_init (below), not here — at
  // this point in boot the SE is not yet initialized, so se_object_exists()
  // would return false (g_ready==false) for EVERY boot, falsely forcing
  // MODE_OFFLINE even on a provisioned device (and breaking network-mode boot).
  LOG_BOOT("[DBG] 09 loadAutoSleep\n"); Serial.flush();
  loadAutoSleep();
  loadHotspotIdle();
  loadBootToCipher();
  LOG_BOOT("[DBG] 10 erase legacy profile name\n"); Serial.flush();
  eraseLegacyProfileName();

  LOG_BOOT("[DBG] 11 mutex create\n"); Serial.flush();
  dispMutex=xSemaphoreCreateMutexStatic(&dispMutexBuf);
  signMutex=xSemaphoreCreateMutexStatic(&signMutexBuf);
  i2cMutex =xSemaphoreCreateRecursiveMutexStatic(&i2cMutexBuf);

  // Hand the SE051 driver the shared-I2C-bus mutex so every APDU exchange is
  // atomic w.r.t. the battery gauge / haptics / expander. Closes the race that
  // produced "SW err ... (n=-1)" + repeated 6D00 during signing (another I2C
  // peripheral transacting mid-T=1-frame). Wrappers because the lock is a macro.
  favilla::se_set_bus_lock(
    [](){ if(i2cMutex) xSemaphoreTakeRecursive(i2cMutex, portMAX_DELAY); },
    [](){ if(i2cMutex) xSemaphoreGiveRecursive(i2cMutex); }
  );
  // The G0 shares the same bus and the same lock. It MUST be the same lock:
  // one sign is hash-out + N relayed SE frames + signature-back, and any other
  // I2C traffic landing between those steps desyncs both the SE's T=1 state
  // and the G0's state machine. Recursive, so g0_* may be called from inside
  // an I2C_LOCK() region or from se_signer's own locked paths.
  g0_set_bus_lock(
    [](){ if(i2cMutex) xSemaphoreTakeRecursive(i2cMutex, portMAX_DELAY); },
    [](){ if(i2cMutex) xSemaphoreGiveRecursive(i2cMutex); }
  );

  // ── TFT init — suppress GRAM flash ────────────────────────────────────
  LOG_BOOT("[DBG] 12 TFT_RST setup\n"); Serial.flush();
  pinMode(TFT_RST, OUTPUT);
  digitalWrite(TFT_RST, LOW); delay(20);
  // V1.1: backlight (BL = IO8) is ESP-controlled now (was hardwired on the
  // old board). User_Setup.h leaves TFT_BL undefined so TFT_eSPI doesn't
  // touch it — we must drive it HIGH here or the panel inits but stays dark
  // (classic "screen is black but firmware is running" symptom).
  // TFT_BL_PIN is now defined globally near the button pins.
  // Drive the backlight via LEDC PWM (not plain digitalWrite) so the screen
  // can fade for the idle dimmer. ~12kHz is above audible + flicker range; the
  // ESP32-S3 LEDC matrix can PWM any GPIO, and ledcAttach auto-allocates a
  // channel separate from the buzzer's. 8-bit duty: 0=off, 255=full.
  // Release the deep-sleep RTC latch on the backlight pad BEFORE attaching PWM.
  // goSleep() calls rtc_gpio_hold_en() on it so the pad can't float high while
  // asleep; that hold survives wake, and ledcAttach/ledcWrite cannot drive a
  // held pad. Must happen here, before the attach below.
  rtc_gpio_hold_dis((gpio_num_t)TFT_BL_PIN);
  rtc_gpio_deinit((gpio_num_t)TFT_BL_PIN);
  pinMode(TFT_BL_PIN, OUTPUT);
  // Pin the backlight to LEDC channel 2 -> timer 1 (Arduino: timer = (ch/2)%4), so it
  // never shares a timer with the buzzer (ch4/timer2) or the camera XCLK (ch0/timer0,
  // configured by the camera driver directly). LEDC clock is the stock APB.
  // (4 Oct 2026: the RC_FAST + KEEP_ALIVE flicker fix from 2 Oct is gone - it broke
  // the camera XCLK; see pmBacklightTick for how flicker is prevented now.)
  blLoad();   // 5 Oct 2026: user brightness level, before the first backlight write
  uiColourLoad();   // 11gn: brass or colour grids
  uiLightLoad(); if(g_uiLight) uiLightApply();   // 11hu: light mode, before the first screen
  ledcAttachChannel(TFT_BL_PIN, BL_PWM_FREQ, BL_PWM_RES, 2);
  ledcWrite(TFT_BL_PIN, 0);     // keep BL OFF during panel init (avoid white flash)
  LOG_BOOT("[DBG] 13 (SPI bus owned by TFT_eSPI/HSPI)\n"); Serial.flush();
  // V1.1: do NOT call SPI.begin() here. User_Setup.h sets USE_HSPI_PORT, so
  // TFT_eSPI initialises its OWN HSPI bus on SCLK=16/MOSI=15 inside tft.init().
  // The old board called SPI.begin(9,-1,8,-1) on the default SPI host — that
  // was harmless only because it used unrelated pins. Pointing the default
  // SPI host at 16/15 collides with TFT_eSPI's HSPI on the same pins and
  // breaks the display. Nothing else uses the default SPI object (no SD card),
  // so we simply omit it and let TFT_eSPI manage the bus.
  digitalWrite(TFT_RST, HIGH); delay(20);
  LOG_BOOT("[DBG] 14 tft.init\n"); Serial.flush();
  tft.init();
  LOG_BOOT("[DBG] 15 tft setup\n"); Serial.flush();
  tft.setRotation(0);
  tft.fillScreen(TFT_BLACK);
  tft.fillScreen(TFT_BLACK);
  ledcWrite(TFT_BL_PIN, blTargetDuty());  // BL full-on now that panel is black (no white flash)

  LOG_BOOT("[DBG] 16 sprite create\n"); Serial.flush();
  HEAPCK("pre-sprite");
  spr.setColorDepth(16);
  spr.setAttribute(PSRAM_ENABLE, 1); // force sprite buffer to PSRAM
  spr.createSprite(240,240);
  HEAPCK("post-sprite");   // V21_2 DIAG: did the 240x240 sprite land in PSRAM or internal?
  spr.fillSprite(C_BG);
  spr.pushSprite(0,0);

  LOG_BOOT("[DBG] 17 fontsPreload\n"); Serial.flush();
  fontsPreload();
  // ── Allocate large staging buffers in PSRAM (frees internal heap for TLS) ──
  // These were static .bss arrays in internal RAM, which starved the relay TLS
  // handshake (needs ~40KB contiguous internal). ps_malloc puts them in the 8MB
  // PSRAM instead. All are CPU-only JSON/QR/param staging — no DMA, no ISR — so
  // PSRAM is safe. Falls back to internal malloc if PSRAM somehow unavailable.
  sealBuildRumor    = (char*)ps_malloc(SEAL_RUMOR_SZ);
  sealBuildResult   = (char*)ps_malloc(SEAL_RESULT_SZ);
  wrapDecryptContent= (char*)ps_malloc(WRAP_CONTENT_SZ);
  wrapDecryptResult = (char*)ps_malloc(WRAP_RESULT_SZ);
  globalQrcodeData  = (uint8_t*)ps_malloc(QRCODE_DATA_SZ);
  pendingParams     = (char*)ps_malloc(PENDING_PARAMS_SZ);
  qrResultBuf       = (char*)ps_malloc(QR_RESULT_SZ);
  iosSignEvent      = (char*)ps_malloc(EVENT_JSON_SZ);
  iosSignResult     = (char*)ps_malloc(EVENT_JSON_SZ);
  nip46SignBuf      = (char*)ps_malloc(NIP46_BIG_SZ);   // sized for a full kind:3 over bunker
  // NIP-46 dedup record storage (see REQ_DEDUP_RESULT_SIZE note). Alloc
  // failure here degrades to no-dedup (writers/readers null-guard), it
  // never blocks signing.
  for(int _di=0;_di<REQ_DEDUP_SIZE;_di++){
    reqDedup[_di].lastResult = (char*)ps_malloc(REQ_DEDUP_RESULT_SIZE);
    if(!reqDedup[_di].lastResult) reqDedup[_di].lastResult = (char*)malloc(REQ_DEDUP_RESULT_SIZE);
    if(reqDedup[_di].lastResult) reqDedup[_di].lastResult[0]=0;
  }
  for(int _di=0;_di<CONTENT_DEDUP_SIZE;_di++){
    contentDedup[_di].lastResultInner = (char*)ps_malloc(REQ_DEDUP_RESULT_SIZE);
    if(!contentDedup[_di].lastResultInner) contentDedup[_di].lastResultInner = (char*)malloc(REQ_DEDUP_RESULT_SIZE);
    if(contentDedup[_di].lastResultInner) contentDedup[_di].lastResultInner[0]=0;
  }
  if(!sealBuildRumor||!sealBuildResult||!wrapDecryptContent||!wrapDecryptResult||
     !globalQrcodeData||!pendingParams||!qrResultBuf||
     !iosSignEvent||!iosSignResult||!nip46SignBuf){
    LOG_BOOT("[PSRAM] buffer alloc FAILED — falling back to internal\n");
    if(!sealBuildRumor)    sealBuildRumor    =(char*)malloc(SEAL_RUMOR_SZ);
    if(!sealBuildResult)   sealBuildResult   =(char*)malloc(SEAL_RESULT_SZ);
    if(!wrapDecryptContent)wrapDecryptContent=(char*)malloc(WRAP_CONTENT_SZ);
    if(!wrapDecryptResult) wrapDecryptResult =(char*)malloc(WRAP_RESULT_SZ);
    if(!globalQrcodeData)  globalQrcodeData  =(uint8_t*)malloc(QRCODE_DATA_SZ);
    if(!pendingParams)     pendingParams     =(char*)malloc(PENDING_PARAMS_SZ);
    if(!qrResultBuf)       qrResultBuf       =(char*)malloc(QR_RESULT_SZ);
    if(!iosSignEvent)      iosSignEvent      =(char*)malloc(EVENT_JSON_SZ);
    if(!iosSignResult)     iosSignResult     =(char*)malloc(EVENT_JSON_SZ);
    if(!nip46SignBuf)      nip46SignBuf      =(char*)malloc(NIP46_BIG_SZ);
  }
  // Zero them (the static versions were zero-init; ps_malloc is not).
  if(sealBuildRumor)    sealBuildRumor[0]=0;
  if(sealBuildResult)   sealBuildResult[0]=0;
  if(wrapDecryptContent)wrapDecryptContent[0]=0;
  if(wrapDecryptResult) wrapDecryptResult[0]=0;
  if(globalQrcodeData)  memset(globalQrcodeData,0,QRCODE_DATA_SZ);
  if(pendingParams)     pendingParams[0]=0;
  if(qrResultBuf)       qrResultBuf[0]=0;
  if(iosSignEvent)      iosSignEvent[0]=0;
  if(iosSignResult)     iosSignResult[0]=0;
  if(nip46SignBuf)      nip46SignBuf[0]=0;

  // V1.1/WROOM: initialise the camera NOW — before WiFi/SSL/WebSocket
  // fragment internal RAM — so its DMA buffers grab a clean contiguous
  // block. cameraStart() will then reuse it on-demand without re-init.
  // The camera's reset/power-down lines are on the TCA9554 I2C expander,
  // so the main I2C bus MUST be up first.
  //
  // V21_2: this ENTIRE early camera-I2C block is gated to OFFLINE mode.
  // The camera is offline-only, and the old working firmware had NO early
  // Wire.begin for the camera here — it began I2C only later in the haptic/
  // battery block. Adding this early camera I2C + preinit before WiFi bring-up
  // was the regression that aborted AUTO/HOTSPOT boot. In WiFi modes we skip
  // it entirely; the later haptic-block Wire.begin handles I2C exactly as the
  // old firmware did, and WiFi gets the same clean early environment it used
  // to have. The offline-boundary reboot rule means offline always boots fresh
  // into this path when the camera is actually needed.
  // 11kl (2 Jan 2027, the owner: "at power on does the camera even need to get ready?"): no. It took 1.7 s behind a
  // black screen and a life with Bluetooth threw it away again. The sensor is only held off here; the driver is made
  // ready once the door is known, in the lives with no radio (the Offline branch below; BITCOIN in
  // ceremonyEnterInPlace), while the PIN pad is already up.
  if(deviceMode==MODE_OFFLINE){
    LOG_BOOT("[DBG] 17a I2C up, camera held off until the door is known\n"); Serial.flush();
    Wire.begin(6,5);
    delay(20);
    cameraHoldOff();
    camParkPins(); camPinsParked = false;   // its pins at rest, as cameraRelease leaves them
  } else {
    LOG_BOOT("[DBG] 17ab camera I2C+preinit SKIPPED (WiFi mode)\n"); Serial.flush();
    // We skip the full cameraPreInit() in WiFi mode (it regressed AUTO/HOTSPOT
    // boot when run before WiFi). But skipping it entirely left the TCA9554
    // expander at its power-on default (P0/P1 = inputs/high-Z), so the OV2640
    // PWDN pin floated and the sensor idled POWERED-ON, wasting ~40mA. Do the
    // minimal thing: bring up the main I2C bus and assert camera power-down via
    // the expander. Two register writes — far lighter than the full preinit, so
    // it does not reintroduce the boot regression.
    Wire.begin(6,5);
    delay(20);
    cameraHoldOff();
    camReserveTake("at boot, before WiFi");   // 21 Oct 2026: see camReserveTake
  }

  // Animated brand reveal — same key-mark animation as the PWA's nav,
  // mirrored on device for visual consistency. Blocks ~1.15s.
  LOG_BOOT("[DBG] 18 dispBootKeyAnimation\n"); Serial.flush();
  // Cover mode skips the brand reveal entirely. A FAVILLA animation on boot
  // identifies the device instantly and undoes the whole point of the mode —
  // the game should be the first and only thing anyone sees. BOOT_TO_CIPHER
  // is loaded back at step 09, so it is known by the time we get here.
  if(g_ceremonyBoot){
    // 7 Oct 2026: the airgap (ceremony) boot is the SECOND boot of one user
    // action - "Bitcoin" at the door, or ENTER on the session screen. Playing
    // the brand reveal again read as a glitch, and an interstitial in its
    // place was still chatter (Josh, from video). Stay black: the next thing
    // on screen is the BTC PIN page, which says AIR-GAPPED at the bottom.
    spr.fillSprite(C_BG); dispPush();
    LOG_BOOT("[BOOT] dispBoot SKIPPED (ceremony boot -> straight to the BTC PIN page)\n");
  } else if(!BOOT_TO_CIPHER){
    dispBootKeyAnimation();
    LOG_BOOT("[BOOT] dispBoot done\n");
  } else {
    spr.fillSprite(TFT_BLACK); dispPush();   // black until the game paints
    LOG_BOOT("[BOOT] dispBoot SKIPPED (cover mode)\n");
  }
  LOG_BOOT("[BOOT] wifiLoadCredentials...\n");
  wifiLoadCredentials();
  LOG_BOOT("[BOOT] wifiLoadCredentials done\n");
  wifiTxCapInstall();   // 20 Oct 2026: TX cap on every radio start (before the first one)

  // ── Early wallet-existence probe (fixes network-mode boot) ──────────────
  // The mode-resolution and provisioning-AP decisions below depend on whether
  // a wallet exists, but the full SE init block runs LATER in boot. Querying
  // the SE after that block was too late — so we bring the SE up here (se_init
  // is idempotent: it does its own Wire.begin/setClock and the later block's
  // call is a no-op if already initialized) purely to answer "is there a key?"
  // A device with no key forces OFFLINE for this boot (not persisted) so a
  // first-time user lands on onboarding without a network-mode prompt; a
  // provisioned device keeps its saved mode (network mode now boots correctly).
  {
#ifdef FAVILLA_SE_ENA
    // 13 Oct 2026: on a deep-sleep wake the SE051 is in Deep Power-down (ENA
    // low, held by the G0 in Stop). This must be the FIRST transaction aimed
    // at the SE: wake the G0 (which raises ENA), then wait for the SE to ACK
    // before se_init()'s T=1 sync. Cold boot: SE already up, ~0 ms. Wire is
    // started here (wakeBeepEarly() may or may not have done it already, and
    // se_init calls Wire.begin again - at boot these re-binds are harmless).
    {
      Wire.begin(6,5);
      Wire.setClock(100000);
      uint32_t seMs = 0;
      I2C_LOCK();
      bool seUp = g0_se_power_on_early(&seMs);
      I2C_UNLOCK();
      LOG_BOOT("[BOOT] SE051 power-on: %s (%lu ms)%s\n", seUp ? "up" : "NO ACK", (unsigned long)seMs,
               g_wakeFromSleep ? " [sleep wake]" : "");
    }
#endif
    I2C_LOCK();
    bool seReady = favilla::se_init(6, 5, 100000);
    I2C_UNLOCK();
    // ── SE recovery ladder (16 Oct 2026) ─────────────────────────────────
    // Seen on the bench twice today: the SE ACKs its address, then every T=1
    // RESYNCH times out ("FAIL: t1 sync"), then it stops ACKing at all. Cause:
    // an ESP32 restart (door switch, ceremony, stuck-latch screen, watchdog)
    // that lands mid T=1 frame leaves the SE051's link wedged, and a wedged
    // SE survives our deep sleep because its VCC is never cut. Until now the
    // only cure was a 15 s battery pull. The G0 can cut VCC itself (ENA), so
    // try, in order: (1) I2C bus clear + resync, (2) ENA power cycle + resync.
    // The fault screen stays as the last resort. Both steps are bounded
    // (~0.3 s and ~1.2 s) and only run when the first se_init() failed.
    if(!seReady){
      LOG_BOOT("[BOOT] SE init failed - recovery step 1: I2C bus clear + resync\n"); Serial.flush();
      I2C_LOCK();
      Wire.end();
      pinMode(5, OUTPUT_OPEN_DRAIN); pinMode(6, INPUT_PULLUP);
      for(int i = 0; i < 9; i++){ digitalWrite(5, LOW); delayMicroseconds(5); digitalWrite(5, HIGH); delayMicroseconds(5); }
      pinMode(6, OUTPUT_OPEN_DRAIN); digitalWrite(6, LOW); delayMicroseconds(5); digitalWrite(5, HIGH); delayMicroseconds(5); digitalWrite(6, HIGH);   // STOP
      Wire.begin(6,5); Wire.setClock(100000); Wire.setTimeOut(1500);   // se_init only sets these on its first call
      delay(50);
      seReady = favilla::se_init(6, 5, 100000);
      I2C_UNLOCK();
      LOG_BOOT("[BOOT] recovery step 1: %s\n", seReady ? "SE OK" : "still failing"); Serial.flush();
    }
#ifdef FAVILLA_SE_ENA
    if(!seReady){
      LOG_BOOT("[BOOT] recovery step 2: SE051 ENA power cycle via the G0\n"); Serial.flush();
      uint32_t cyMs = 0;
      I2C_LOCK();
      bool seUp2 = g0_se_power_cycle_early(&cyMs);
      bool ok2 = seUp2 && favilla::se_init(6, 5, 100000);
      I2C_UNLOCK();
      seReady = ok2;
      LOG_BOOT("[BOOT] recovery step 2: %s (%lu ms)\n", seReady ? "SE OK after ENA cycle" : "still failing", (unsigned long)cyMs); Serial.flush();
    }
#endif
    if(seReady) bpEnsureMasterToken();   // step 08b ran before the SE was up and could not mint; retry now that it is
    // v5.1: which SE object generation is live. The G0 is the authority (it
    // stored it at onboarding, behind the same flash page as its keys). Until
    // it answers, every id points at an unused range, so "no key stored"
    // below routes to onboarding rather than trusting an old generation.
    if(seReady){
      uint8_t gen = g0_peek_generation();   // waits out the G0's boot self-test
      favilla::se_set_generation(gen <= favilla::SE_GEN_MAX ? gen : favilla::SE_GEN_NONE);
      if(gen == 0xFE){
        // A silent or pre-v5.1 G0 is a FAULT, not an empty device: routing to
        // onboarding would burn an SE generation and could end at a recovery
        // wipe offered over a wallet the G0 still holds.
        LOG_BOOT("[BOOT] G0 did not report an SE object generation (absent or pre-v5.1 firmware) - halting\n"); Serial.flush();
        dispRestartForever("SIGNER NOT READY", "The signer chip did not answer,", "or its firmware is older than this one.");   // never returns
      }
    }
    // An SE that failed init is a FAULT, not an empty chip: don't route it to
    // onboarding. Force OFFLINE for this boot (no radios on a broken device)
    // and let the later SE block halt on the fault screen.
    if(!seReady){
      LOG_BOOT("[BOOT] SE not ready at early probe -> OFFLINE, will fail closed (not onboarding)\n"); Serial.flush();
      deviceMode = MODE_OFFLINE;
    } else if(!favilla::se_object_exists(favilla::SE_OBJ_NOSTR_SCALAR)){
      LOG_BOOT("[BOOT] no key stored -> OFFLINE boot for onboarding\n"); Serial.flush();
      deviceMode = MODE_OFFLINE;
    } else {
      LOG_BOOT("[BOOT] key present -> honoring saved deviceMode=%d\n",(int)deviceMode); Serial.flush();
      s_bootKeyPresent = true;
      // ── Two-door Select-Mode fork ─────────────────────────────────────
      // On a COLD boot of an onboarded device, present NOSTR vs BITCOIN. The
      // choice sets g_doorChoice; the matching PIN entry (later) commits
      // MODE_PCR in the SE. BITCOIN forces the existing offline connectivity
      // mode (air-gapped QR signing) so all the offline UI applies unchanged.
      // On a SOFT reset we skip the screen and keep the current door — the
      // device just resumes (MODE_PCR persists, PIN re-entry re-affirms it).
      // 24 Sep 2026: the ESP32's reset-reason register is not the authority
      // on "fresh power cycle" — an EN reset or a short battery pull cold-boots
      // the ESP32 while the G0 (the actual witness) keeps running. Ask the G0
      // first: if it already holds a door for this power-on life, resume that
      // door instead of offering a choice it will refuse a few seconds later.
      // Early peek over the bus as it is; unreachable / still self-testing /
      // unset all read as "fresh" and the screen is offered as before.
      uint8_t g0Held = 0xFF;
      if(g_coldBoot && !g_ceremonyBoot){
        Wire.begin(6,5);
        g0Held = g0_peek_door();
        if(g0Held == DOOR_NOSTR || g0Held == DOOR_BTC || g0Held == DOOR_PASSKEY)
          LOG_BOOT("[BOOT] cold ESP32 boot but the G0 already holds %s for this power-on life - resuming it, no mode screen\n", g0Held==DOOR_BTC ? "BTC" : g0Held==DOOR_PASSKEY ? "PASSKEY" : "NOSTR");
      }
#ifdef FAVILLA_PASSKEY_DOOR
      bool g0HeldDoor = (g0Held == DOOR_NOSTR || g0Held == DOOR_BTC || g0Held == DOOR_PASSKEY);
#else
      bool g0HeldDoor = (g0Held == DOOR_NOSTR || g0Held == DOOR_BTC);
#endif
      if(g_coldBoot && !g_ceremonyBoot && !g0HeldDoor && BOOT_TO_CIPHER){
        // Cover mode: no fork on screen. Boot as the Nostr life provisionally
        // (radios, relay - all invisible behind the game) and ask at exit.
        g_coverDoorPending = true;
        g_doorChoice = DOOR_NOSTR;
        // 9p: sys/nbt is a lasting setting now; cover mode just doesn't use it (!g_coverDoorPending below)
        LOG_BOOT("[BOOT] cover mode on a cold boot -> door choice deferred to the exit chord (no SELECT MODE screen)\n");
      } else if(g_coldBoot && !g_ceremonyBoot && !g0HeldDoor){
        // Only offer the fork on a fresh cold boot that is NOT already the
        // ceremony boot (the ceremony boot IS the BTC door — see below).
        g_doorChoice = runDoorSelection();
        // 11gz (Josh, 30 Nov 2026): 11gt's reset to Manual at each new power-on
        // life is off until ENTER is wired to the G0, when #85 is revisited
        // with a G0-held record of the apps the owner confirmed.
        // 10i (Josh, 9 Nov 2026: "the end of the FAVILLA KEY boot animation
        // between door and PIN is weird and needs to go"): the boot animation's
        // hold and fade were still pending from before Select Mode, so the
        // ember and wordmark came back after the door was chosen. Once a door
        // screen has been shown, that tail is cancelled; the PIN pad follows
        // Select Mode directly.
        bootSplashActive = false;
        // 10j: fade Select Mode out while the boot carries on; the first screen
        // after it (the PIN pad) fades in from loop(). The PASSKEY life draws
        // its own screens outside loop(), so it keeps the straight cut.
        bootMarkStart();      // 11gs
        verifyFade();   // 11km: waits for the fade in above, if ENTER came within it. 10l: every door; the next screen pushed fades in (dispPush)
        // 10l: the NOSTR door's next screen is the PIN pad. Put it up now, so it
        // fades in at once and the SE051, G0 door and network start happen
        // underneath it; loop()'s state change redraws it and keeps any press
        // made meanwhile (g_pinPreDrawn).
        if(g_doorChoice == DOOR_NOSTR && pinLockoutRemaining() == 0){
          fav_wipe(pinBuf, sizeof(pinBuf)); pinDigit=0; pinConfirm=false; pinModeNew=false;
          dispPin(); g_pinPreDrawn = true;
          prePinStart(prePinDrawNostr);   // 11w: the pad is live while the boot finishes
        }
        // 10m (Josh: "all the fade-ins for each door to their PIN pages need to
        // be the same"): the BITCOIN and PASSKEY doors put their own PIN pads
        // up the same way. 11w: their pads are live in the gap too (prePinStart);
        // their entry loops adopt what was pressed.
        else if(g_doorChoice == DOOR_BTC){ if(!g_btcPins.spent() && !g_btcPins.left()){ btcSpendPinPreview(); prePinStart(prePinDrawBtc); } }   // issue #139: no pad while the door is waiting or locked
#ifdef FAVILLA_PASSKEY_DOOR
        else if(g_doorChoice == DOOR_PASSKEY){ if(!g_pkPins.spent() && !g_pkPins.left()){ pkPinPadPreview(); prePinStart(prePinDrawVault); } }
#endif
        bootMark("fade to the PIN pad");
        doorSave(g_doorChoice);   // survives the soft resets of this power-on life
        LOG_BOOT("[BOOT] door choice=%d (1=NOSTR,2=BTC,3=PASSKEY)%s\n",(int)g_doorChoice, nbtLoad() ? " over Bluetooth (NOSTR BT)" : "");
        // 3 Nov 2026 (bench, Josh: "a long time from select door to the PIN"): setup
        // runs at 80 MHz ("start idle"), so the G0 door commit, the network kick and
        // the nvs_vault mount (1.2 s more with 194 entries) all ran at a third of
        // the clock: 4.6 s from the door to the PIN pad. Full speed until the PIN
        // pad is up; the loop drops back to 80 MHz once the hold ends.
        pwrBoostHold(8000);
#ifdef FAVILLA_PASSKEY_DOOR
        if(g_doorChoice==DOOR_PASSKEY) passkeyEnterInPlace("door");
#endif
        if(g_doorChoice==DOOR_BTC){
          // BITCOIN door == the existing air-gapped signing ceremony. Reuse it
          // wholesale: ceremonyRequest() sets the one-shot NVS flag and reboots.
          // The device comes back as g_ceremonyBoot (radios never initialized,
          // PSBT-only, spend-PIN seed access, reboots out when done). This is
          // the airgap-only TX doctrine the device already implements; the
          // two-door screen is just the front door onto it. MODE_PCR is set to
          // BTC inside the ceremony's spend-PIN unlock (mode hook, like NOSTR).
          LOG_BOOT("[BOOT] BTC door -> Bitcoin session in place (no restart)\n");
          ceremonyEnterInPlace("door");
        }
        // DOOR_NOSTR (or default): fall through to the normal online-capable
        // boot; the daily-PIN unlock sets MODE_PCR -> NOSTR (already wired).
      } else if(g_ceremonyBoot){
        LOG_BOOT("[BOOT] ceremony boot == BTC door (offline, PSBT signing)\n");
        deviceMode = MODE_OFFLINE; effectiveMode = MODE_OFFLINE;
        if(!btcUsbOn()) btcUsbApply(false);   // 14 Dec 2026: the owner's USB setting
        g_doorChoice = DOOR_BTC;
        doorSave(DOOR_BTC);
      } else {
        // Soft reset: the door was chosen earlier in this power-on life and
        // saved; reload it so the daily unlock below knows whether it may
        // commit NOSTR. DOOR_NONE (nothing saved) commits nothing.
        if(g0HeldDoor){ g_doorChoice = g0Held; doorSave(g_doorChoice); }
        else            g_doorChoice = doorLoad();
        LOG_BOOT("[BOOT] soft reset -> keeping current door=%d (no mode screen)%s\n",(int)g_doorChoice, g0HeldDoor ? " [from the G0]" : "");
#ifdef FAVILLA_PASSKEY_DOOR
        // 30 Oct 2026: a soft reset (or a deep-sleep wake) inside a PASSKEY
        // life stays in it: radios off, the passkey PIN asked again.
        if(g_doorChoice == DOOR_PASSKEY) passkeyEnterInPlace("soft reset");
#endif
        // 17 Sep 2026: a soft reset INSIDE a Bitcoin life (the ceremony's exit
        // reboot, a rejected PSBT, a crash) used to fall through to the normal
        // online boot: radios up, main menu, a daily unlock that cannot commit
        // NOSTR because the latch is SPENT — so it looked like Nostr mode and
        // nothing signed. The door belongs to the power-on life: stay in it.
        // Hold here, radios never initialised, until the user either re-enters
        // the ceremony (ENTER -> same reboot a cold-boot BTC choice does) or
        // restarts the key to switch doors. Runs before any radio decision.
        if(g_doorChoice == DOOR_BTC){
          spr.fillSprite(C_BG);
          uiHeader("BITCOIN SESSION", C_EB_BRASS);
          uiListCard(12, 44, 216, 48, true, C_EB_BRASS, "OPEN WALLET", "Press ENTER", 24);
          uiListCard(12, 98, 216, 48, false, C_EB_BRASS, "USE NOSTR", "Hold both LEFT buttons", 24);
          fSet(F_BODY); spr.setTextColor(C_EB_GREY);
          fDrawCentre("Nostr is locked until a restart", 120, 168);
          fEnd();
          dispPush();
          LOG_BOOT("[BOOT] BTC life soft reset -> holding BITCOIN SESSION screen (radios off)\n");
          clearButtonPending();
          for(;;){
            pumpInputs(); btn3.poll(); btn4.poll();
            if(btn2.isPressed()){ LOG_BOOT("[BOOT] ENTER -> Bitcoin session in place (no restart)\n"); ceremonyEnterInPlace("session screen"); spr.fillSprite(C_BG); dispPush(); break; }
            tickSleepGesture();   // 23 Sep 2026: hold both scroll buttons -> deep sleep (wakes back here)
            delay(20);
          }
        }
      }
    }
  }

  // 9k: the NOSTR Bluetooth life (chosen now, or earlier in this power-on life:
  // a soft reset or a G0-held cold boot keeps it). An air-gap life for Wi-Fi.
#ifdef FAVILLA_BLE_KBD
  if(g_doorChoice == DOOR_NOSTR && !g_ceremonyBoot && !g_coverDoorPending && s_bootKeyPresent && nbtLoad() && blek::settingOn()){
    g_nostrBtLife = true;
    deviceMode = MODE_OFFLINE; effectiveMode = MODE_OFFLINE;   // this life only (not saved): Wi-Fi never starts
    LOG_BOOT("[BOOT] NOSTR Bluetooth life: no Wi-Fi this power-on life; the app reaches the KEY over Bluetooth\n");
  }
#endif
#ifdef FAVILLA_NOSTR_USB
  if(!g_nostrBtLife && g_doorChoice == DOOR_NOSTR && !g_ceremonyBoot && !g_coverDoorPending && s_bootKeyPresent && nusLoad()){   // 11jl (#185)
    g_nostrUsbLife = true;
    deviceMode = MODE_OFFLINE; effectiveMode = MODE_OFFLINE;   // this life only (not saved): no radio starts
    LOG_BOOT("[BOOT] NOSTR USB life: no Wi-Fi and no Bluetooth this power-on life; websites ask over the cable\n");
  }
#endif
  // ── Check for provisioning flag (set from settings menu) ───────────────
#ifdef FAVILLA_BLE_KBD
  blekLifeDecide();   // 4 Nov 2026: the door is known; before any radio bring-up below
#endif
  bootMark("door saved, Bluetooth decided");
  LOG_BOOT("[DBG] 18a provision-flag check\n"); Serial.flush();
  {
    Preferences p; p.begin("device", true, NVSPART_SEC);
    bool doProvision = p.getBool("provision",false);
    p.end();
    LOG_BOOT("[DBG] 18b provision=%d deviceMode=%d\n",(int)doProvision,(int)deviceMode); Serial.flush();
    if(doProvision){
      // Clear the flag then go straight to provisioning portal
      Preferences p2; p2.begin("device", false, NVSPART_SEC); p2.remove("provision"); p2.end();
      dispBoot("WiFi setup");
      LOG_BOOT("[DBG] 18c startProvisioningAP, deferred until after the G0 door commit\n"); Serial.flush();
      g_bootRadioPending |= BR_PROV;   // 22 Nov 2026 (#55): never with the G0 door unset
    }
  }
  LOG_BOOT("[DBG] 18d post-provision\n"); Serial.flush();

  // ── First boot ─────────────────────────────────────────────────────────
  if(deviceMode==MODE_UNSET){
    int chosen=runModeSelection();
    saveDeviceMode(chosen);
    // For NETWORK at first boot, jump straight into provisioning so the
    // user can enter WiFi credentials. For AUTO and HOTSPOT, no
    // provisioning needed — AUTO can fall back to HOTSPOT, HOTSPOT
    // doesn't need any saved networks.
    if(chosen==MODE_NETWORK&&!wifiProvisioned){
      g_bootRadioPending |= BR_PROV;   // 22 Nov 2026 (#55): runs after the G0 door commit
    }
    // No mode-announcement ceremony — quiet restart beat, boots into the mode.
    spr.fillSprite(C_BG);
    fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre("Starting...",120,116); fEnd();
    dispPush();
    delay(600);
    cleanRestart();
  }

  // ── Resolve AUTO mode ──────────────────────────────────────────────────
  // effectiveMode is what we'll actually run as. For non-AUTO modes
  // it just mirrors deviceMode. For AUTO we probe for saved WiFi —
  // if any of them are reachable we resolve to NETWORK (full feature
  // set, bunker available), otherwise we resolve to HOTSPOT (device
  // becomes AP, phone uses cellular for relay traffic).
  LOG_BOOT("[DBG] 18e mode-resolve, deviceMode=%d\n",(int)deviceMode); Serial.flush();
  effectiveMode = deviceMode;
  bool autoBootScanOwnsBringup = false;   // V22: when AUTO defers to the pre-AP scan
  if(deviceMode==MODE_AUTO){
    // V22: AUTO does a fast PRE-AP scan at boot. If a saved network is in
    // range (strongest, ≥-80dBm) it connects straight to NETWORK; if none is
    // seen it brings up AP. This replaces the old "AP first, then flip to
    // NETWORK ~5s later" — no flip-flop when home, no wasted attempt when away.
    // The scan + branch runs in the ANS_BOOT_SCAN state across loop() ticks;
    // netBootStartScan() handles the no-saved-networks case (AP directly), and
    // the ANS_BOOT_SCAN handler brings up AP / connects NETWORK as appropriate.
    // So we MUST skip the synchronous OFFLINE/HOTSPOT/NETWORK bringup below —
    // the async scan path owns all radio bringup for AUTO at boot.
    effectiveMode = MODE_HOTSPOT;   // sane default for status/gates until scan resolves
    autoBootScanOwnsBringup = true;
    g_bootRadioPending |= BR_SCAN;   // 22 Nov 2026 (#55): netBootStartScan after the G0 door commit
  }

  // For AUTO, the pre-AP scan path (ANS_BOOT_SCAN) owns all radio bringup;
  // skip the synchronous per-mode bringup so we don't double-init / pre-empt it.
  if(!autoBootScanOwnsBringup){

  // ── Offline ────────────────────────────────────────────────────────────
  if(effectiveMode==MODE_OFFLINE){
    // 11kl: the camera's driver, in a life with no radio: the heap is still whole and nothing else will want the room.
    // A life with Bluetooth starts it at the scan, as it did.
#ifdef FAVILLA_BLE_KBD
    const bool camNow = !g_btLife;
#else
    const bool camNow = true;
#endif
    if(camNow && !cameraHwReady){
      camReserveRelease("the camera is made ready now");
      const bool camOk = cameraPreInit();
      LOG_BOOT("[BOOT] camera: %s\n", camOk ? "driver resident, suspended" : "not ready, the first scan starts it");
      bootMark("camera driver");
    }
    // In a Bitcoin session the driver was never started, so there is nothing
    // to turn off - and we do not want the Arduino layer touching esp_wifi at
    // all (7 Oct 2026: the tripwire below now verifies NOT_INIT directly).
    if(s_bootKeyPresent && !g_ceremonyBoot && !g_passkeyLife){   // 4 Nov 2026: the air-gap life, latched (see g_airgapLife)
      g_airgapLife = true;
      wifi_mode_t wm0 = WIFI_MODE_NULL; esp_err_t we0 = esp_wifi_get_mode(&wm0);
      LOG_BOOT("[AIRGAP] NOSTR air-gap life: radios refused until power-off | radio check: %s\n", we0 == ESP_ERR_WIFI_NOT_INIT ? "NOT_INIT (driver never initialised)" : esp_err_to_name(we0));
#ifdef FAVILLA_NOSTR_USB
      if(g_nostrUsbLife){ vchan::begin(); LOG_BOOT("[USB] the browser channel is on (internal free %u)\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL)); }   // 11jl: its task runs in this life and VAULT only
#endif
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_PASSKEY_DOOR)
      if(g_nostrBtLife && g_btLife){   // 9k: Bluetooth and the app channel; the /api routes without a web server
        cameraRelease(); camReserveRelease("Bluetooth needs the RAM");   // as the PASSKEY life: Bluetooth gets the largest blocks
        apiServerBegin_register();   // the routes only (camServer.begin never runs: no Wi-Fi)
        blek::setNostrLife(true);
#ifdef FAVILLA_NOSTR_USB
        blek::s_appAlso = vchan::drain;   // 11jm (#185): websites over the cable, beside the phone
        if(!vchan::beginShared(blek::appWake)) LOG_BOOT("[USB] the browser channel could not start (no memory)\n");
#endif
        LOG_BOOT("[BT] before start: internal free %u, largest %u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        ag::init();
        g_bootRadioPending |= BR_BT;   // 22 Nov 2026 (#55): blek::startAsync after the G0 door commit
      }
#endif
    }
    if(!g_ceremonyBoot && !g_passkeyLife && !g_airgapLife){ WiFi.disconnect(true);WiFi.mode(WIFI_OFF); }   // 30 Oct 2026: nor in a PASSKEY life; 4 Nov: nor an air-gap life (never touch the WiFi layer)
    wifiConnected=false;

  // ── Hotspot ────────────────────────────────────────────────────────────
  } else if(effectiveMode==MODE_HOTSPOT){
    // ── HOTSPOT mode: device acts as AP, phone connects to FAVILLA ────
    //
    // Architecture: device starts its own WiFi access point. Phone
    // connects to FavillaKey-XXXX. Phone opens PWA at 192.168.4.1 (or
    // favilla.local via mDNS). The PWA talks to the device over the
    // local AP for pair/sign/etc. Crucially, the phone's modern OS
    // recognises that this AP has "limited connectivity" (via our
    // captive portal probe responses) and continues to use cellular
    // for any traffic destined to public hosts — so PWA→relay
    // WebSocket connections flow phone→cellular→internet→relay,
    // bypassing the device entirely. The device only carries
    // PWA<->device traffic, which is exactly what we want.
    //
    // No upstream WiFi credentials needed. Truly portable. Works
    // anywhere the phone has cellular signal.

    // Shared AP bring-up — same sequence used by mid-session Auto-mode
    // transitions. Sets currentIP, wifiConnected, mDNS, camServer.
    g_bootRadioPending |= BR_AP;   // 22 Nov 2026 (#55): bootHotspotNow() after the G0 door commit
    // Status bar / main menu takes over from here. Don't lock the
    // device into a setup loop — fall through to normal main loop so
    // PIN entry, signing, settings etc all work. The AP keeps running
    // in the background.

  // ── Network ────────────────────────────────────────────────────────────
  } else {
    // No saved networks at all → must provision before NETWORK mode is usable.
    // This is the one case that still blocks at boot (there's nothing to fall
    // through to — the device has no way to be useful in NETWORK mode without
    // credentials). Everything else is now background.
    if(!wifiProvisioned) g_bootRadioPending |= BR_PROV;   // 22 Nov 2026 (#55): runs after the G0 door commit

    // Kick the background connect state machine and FALL THROUGH to the main
    // loop. No blocking wifiConnectBest, no blocking NTP wait, no connecting
    // screen. The menu appears in ~2s; the status bar shows connecting →
    // connected as the SM (ticked from loop()) progresses. mDNS + cam server
    // + NTP all come up in ANS_BOOT_SERVER once associated. If the connect
    // fails, ANS_BOOT_FAILED retries on a backoff — the menu stays fully
    // usable offline throughout (airgap signing, settings, PIN all work).
    // 24 Sep 2026: deferred. The G0 has not been probed yet at this point
    // (g0_init runs after Wire.begin below), and the door memory must be
    // committed to it BEFORE the STA comes up. The kick happens right after
    // the G0 door commit further down; g_netKickPending carries it there.
    LOG_BOOT("[DBG] 18f boot netBootStartConnect (NETWORK) deferred until after the G0 door commit\n"); Serial.flush();
    g_netKickPending = true;
  }
  } // end if(!autoBootScanOwnsBringup) — AUTO defers all radio bringup to ANS_BOOT_SCAN
  bootMark("settings and radio plan");

  Wire.begin(6,5);
  delay(100);
  // 11gs (28 Nov 2026): the PIN pad's helper task (prePinTask) can click the
  // haptic over I2C while this runs, and the haptic, motion sensor and battery
  // monitor set-up below used the bus without the lock (each Wire transfer is
  // atomic, but a driver's multi-register set-up is not). Held from here to
  // battInit, so a click in the gap is skipped (it only tries the lock).
  I2C_LOCK();
  // Haptic init runs after Wire — it's an I2C device. Defensive: if init
  // fails (chip absent / wrong address), haptic.ok stays false and all
  // play() calls become no-ops, so missing haptic doesn't affect boot.
  // Release the deep-sleep RTC latch on the haptic EN pad before touching the
  // driver. goSleep() calls rtc_gpio_hold_en() on it so EN stays low through
  // sleep; that hold SURVIVES wake, so without this the pin is stuck low and
  // haptic.init() would drive it against the latch and fail. (Same trap the
  // camera XCLK/SCCB pins hit — see the note in goSleep().)
  rtc_gpio_hold_dis((gpio_num_t)HAPTIC_EN_PIN);
  rtc_gpio_deinit((gpio_num_t)HAPTIC_EN_PIN);
  if (haptic.ok || haptic.init(true /* LRA */)) {   // .ok already set by wakeBeepEarly() on a sleep wake
    LOG_BOOT("[HAPTIC] DRV2605L OK\n");
  } else {
    LOG_BOOT("[HAPTIC] not detected — falling back to piezo only\n");
  }
  // BMA400 accelerometer — same defensive pattern as haptic. A missing chip,
  // floating SDO, or CS not tied HIGH simply leaves accel.ok=false and every
  // read becomes a no-op, so it can never block boot. Runs here (before WiFi)
  // to keep the I2C bus clean and internal heap unfragmented.
  // Boot I2C diagnostic — see what's actually on the bus before we probe the BMA400.
#if I2C_BOOT_SCAN
  i2cBusScan();
#endif
  if (accel.init()) {
    LOG_BOOT("[ACCEL] OK at 0x%02X\n", accel.addr);
  } else {
    LOG_BOOT("[BMA400] not detected — check CS=HIGH, SDO tied to GND/VDDIO\n");
  }
  loadMotionLock();   // restore motion auto-lock settings from NVS
  qrWhiteLoad();      // restore QR brightness level from NVS
  wifiTxLoad();       // restore WiFi TX power level from NVS (applied on radio start)
  LOG_BOOT("[BMA400] motion-lock: en=%d delay=%lums thresh=%ld\n",
           (int)accel.featureEnabled, (unsigned long)accel.armDelayMs,
           (long)accel.motionThresh);
  feedbackInit();
  // Haptic auto-cal is menu-only (Settings > Device > Advanced > Haptic cal) — a boot-time
  // run buzzed through the flash animation on every boot while it kept failing.
  LOG_BOOT("[HAPTIC] cal %s\n", haptic.calValid ? "loaded" : "none (open-loop fallback if set)");
  // Now that haptic + feedback mode are ready, play the actual boot feedback
  buzzerBoot();
  battInit();
  I2C_UNLOCK();   // 11gs: end of the locked chip set-up
  bootMark("haptic, motion sensor, battery monitor, boot hum");
  // ── SE051 init (migration Stage 1) ──────────────────────────────────────
  // Replaces ECCX08.begin(). se_init() does its own (idempotent) Wire.begin +
  // setClock; we still hold I2C_LOCK because the SE shares the main bus with
  // TCA9554/MAX17048/DRV2605L. V1.1 pin order is SDA=6, SCL=5; main bus runs
  // at the Arduino default 100 kHz. se_init prints "[SE051] OK" on success and
  // "[SE051] FAIL: ..." with the failing stage otherwise.
  //
  // wallet.exists keeps the existing NVS-flag semantics (slotExists) for
  // Stage 1 — migrating identity-existence to se_object_exists(SE_OBJ_NOSTR_
  // SCALAR) is deferred to Stage 3, where the seed/scalar storage actually
  // moves into the SE. Doing it here would query an object that does not yet
  // exist under the new storage layer and false-negative onboarding routing.
  I2C_LOCK();
  bool seOk = favilla::se_init(6, 5, 100000);
  I2C_UNLOCK();
  if(!seOk){
    // Fail closed. Never fall through to the se_object_exists() checks below —
    // on an unreachable SE they all read "absent" and the boot would offer
    // onboarding (or a recovery wipe) on a device that has a wallet.
    dispSeFaultForever();   // never returns
  }
  if(seOk){
    LOG_BOOT("[SE051] OK\n");
    bootMark("secure element start");
    // ── Read-only slot-occupancy probe (diagnostic) ──────────────────────
    // Pure se_object_exists() reads — no writes, no deletes, no PIN counter.
    // Lets you SEE the SE object map at boot: a virgin chip shows all EMPTY;
    // an onboarded chip shows PIN/scalar/wrap PRESENT. Invaluable for telling
    // virgin-vs-provisioned-vs-stuck apart at a glance.
    // 11gs (28 Nov 2026): seven SE reads for the log alone, skipped on a door
    // start-up (the PIN is waiting on it); every other boot still lists them.
    I2C_LOCK();   // 11gs: held across the reads (each APDU already locks itself, see seG0ObjectsLocked)
    if(!g_bootT0){
      LOG_BOOT("[SE051] slot map:\n");
      LOG_BOOT("  USER_PIN     0x70000003 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_USER_PIN)     ? "PRESENT" : "empty");
      LOG_BOOT("  PIN_SPEND    0x70000005 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_PIN_SPEND)    ? "PRESENT" : "empty");
      LOG_BOOT("  NOSTR_SCALAR 0x20000002 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_NOSTR_SCALAR) ? "PRESENT" : "empty");
      LOG_BOOT("  AES_WRAP_SEED  0x20000020 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_AES_WRAP_SEED)  ? "PRESENT" : "empty");
      LOG_BOOT("  AES_WRAP_DAILY 0x20000022 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_AES_WRAP_DAILY) ? "PRESENT" : "empty");
      LOG_BOOT("  PAIR_WRAP    0x20000021 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_PAIR_WRAP)    ? "PRESENT" : "empty");
      LOG_BOOT("  NSEC_IMPORT  0x20000003 : %s\n", favilla::se_object_exists(favilla::SE_OBJ_NSEC_IMPORT)  ? "PRESENT" : "empty");
    }
    wallet.exists=favilla::se_object_exists(favilla::SE_OBJ_NOSTR_SCALAR);
    I2C_UNLOCK();

    // 11eg (24 Nov 2026, the Forge): the device (attestation) key is made by the
    // KEY itself on its first boot, on the chip, once: the same one-time step as
    // the bench `attest provision`, which needed a serial console that release
    // builds do not have. The private key never leaves the SE051; the public key
    // is copied for the USB channel's ATT answer, which the Forge reads
    // (tools/attest_read.py) to put the KEY on the list of genuine KEYs.
    {
      I2C_LOCK();
      bool have = favilla::se_attest_exists();
      if(!have){
        LOG_BOOT("[attest] no device key on this SE: making one (first boot, permanent)\n");
        have = favilla::se_attest_provision();
        LOG_BOOT("[attest] device key %s\n", have ? "made" : "NOT made (the SE refused): the Forge will see state 2");
      }
      uint8_t pk[33], sig[64] = {0};
      // the self-test signature over the fixed vector (se_attest_selftest's), for the Forge's check
      static const uint8_t TV[32] = { 0x96,0x7f,0x3b,0x1c,0x35,0x49,0x9d,0xf8,0x7b,0x57,0x3e,0x26,0x71,0xe0,0x3d,0x29,
                                      0xc5,0x35,0xb6,0xce,0xc2,0x4e,0x39,0x1d,0x58,0xea,0x43,0x7f,0x96,0x71,0xba,0x11 };
      const bool got = have && favilla::se_attest_pubkey(pk) && ::se_attest_sign(TV, sig);
      I2C_UNLOCK();
      if(got) LOG_BOOT("[attest] device key %02x%02x%02x%02x...\n", pk[0], pk[1], pk[2], pk[3]);
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_VCHAN)
      vchan::setAttest(got ? pk : nullptr, got ? sig : nullptr, got ? 1 : 2);
#endif
    }

  } else LOG_BOOT("[SE051] not found\n");
  bootMark("SE slot list and attestation self-test");
  heapIntegrity("post-SE051-init");   // DIAG: did SE051 setup corrupt the heap?

  // ── STM32G0 isolated Nostr signer ─────────────────────────────────────
  // Probe the G0 on the shared bus (after se_init so Wire is up), grow the
  // Wire buffers for relay frames, and install the identity-ECDH hook. If it
  // is absent EVERY Nostr operation fails closed: se_schnorr_sign refuses,
  // nostr_ecdh refuses, provisioning refuses. There is no RAM fallback and
  // there must never be one — see g0_signer.h.
  {
    I2C_LOCK();
    bool g0Ok = g0_init();
    g_g0Probed = true;   // 22 Nov 2026 (#55): the radio guard fails closed before this
    I2C_UNLOCK();
    if(g0Ok && g_nostr_ecdh_hook && g_nostr_ecdh_hook != ecdhCachedHook){
      // Wrap the G0 ECDH in the transport cache (see ecdhCachedHook).
      g_ecdhInner = g_nostr_ecdh_hook;
      g_nostr_ecdh_hook = ecdhCachedHook;
    }
    if(g0Ok){
      LOG_BOOT("[G0] OK — isolated signer present\n");
      g_g0Rdp = g0_rdp_level();   // v19: SELFTEST byte 26
      LOG_BOOT("[G0] readout lock: %s\n", g_g0Rdp == 0 ? "not reported (G0 older than v19)" : g_g0Rdp == 0xCC ? "RDP level 2 (production)" : g_g0Rdp == 0xAA ? "none (DEV UNIT)" : "RDP level 1 (DEV UNIT)");
      if(favilla::se_is_ready())
        LOG_BOOT("[G0] SE auth object %s\n", seG0ObjectsLocked() ? "present" : "absent (not yet onboarded)");   // 11gs: under the lock
    }
    else    { LOG_BOOT("[G0] NOT FOUND at 0x%02X — Nostr signing/DMs DISABLED (fail-closed)\n", G0_I2C_ADDR); }
    // BRICK GUARD (24 Sep 2026): a spent PIN send budget stops here - SE and G0
    // are up, no radio, no API, no PIN screen can offer another attempt. The
    // only way on is the PIN-less recovery wipe through the G0 (v4.1). The
    // counter is only ever incremented by a wrong PIN against an onboarded
    // wallet and is reset by every successful unlock, so a fresh device never
    // trips this.
    bootMark("signer (G0) start and lock level");
    if(pinSendBudgetSpent()) dispPinBudgetSpentForever();   // never returns

#ifdef FAVILLA_SE_FACTORY_RESET
    // ── ONE-SHOT ESCAPE HATCH — build with -DFAVILLA_SE_FACTORY_RESET ────
    // Applet-level DeleteAll: wipes EVERY SE object regardless of policy. Use
    // this to recover a chip left in a partial-wipe state (objects whose delete
    // was refused by a mode gate, or a MODE_PCR that no PIN can remove).
    // Destroys the wallet. Remove the build flag immediately after use.
    {
      I2C_LOCK();
      favilla::se_factory_reset_probe();     // is DeleteAll even possible here?
      bool fr = favilla::se_factory_reset();
      I2C_UNLOCK();
      LOG_BOOT("[SE051] FACTORY RESET (DeleteAll): %s — remove the build flag now\n",
               fr ? "OK, SE is empty" : "FAILED");
      Serial.flush();
      delay(2000);   // give the log time to land before anything else runs
    }
#endif

    // ── G0 door memory (24 Sep 2026) ────────────────────────────────────
    // Tell the G0 which door this power-on life is, BEFORE any PIN, radio,
    // seed work OR the SE-derived latch check below: the G0's own answer is
    // the first gate because it is the one a lying SE cannot influence. NOSTR -> the G0 refuses MODEBTC/DOORKEYS/BTCSIGN until it
    // loses power, whatever the SE reports; BTC -> it refuses Nostr signing.
    // DOOR_NONE (first-ever onboarding) commits nothing: the G0 refuses the
    // Bitcoin side while unset, and the radio guard commits NOSTR the first
    // time a radio is asked for. A refusal means the G0 still holds the other
    // door from earlier in this power-on life: say so and stop.
    if(g0Ok){
      int door = g_ceremonyBoot ? DOOR_BTC : g_doorChoice;
      if(door == DOOR_NOSTR || door == DOOR_BTC || door == DOOR_PASSKEY){
        uint8_t held = 0xFF;
        I2C_LOCK();
        bool ok = g0_door_commit((uint8_t)door, &held);
        I2C_UNLOCK();
        bootMark("G0 door commit");
        if(ok){ if(door == DOOR_NOSTR) g_g0DoorNostrCommitted = true; }
        else if(held == DOOR_NOSTR || held == DOOR_BTC || held == DOOR_PASSKEY){
          LOG_BOOT("[BOOT] G0 door memory holds %d but this boot wants %d - restart required\n", (int)held, door);
          dispRestartForever("RESTART NEEDED",
                             held==DOOR_BTC ? "This key is in its Bitcoin life." : held==DOOR_PASSKEY ? "This key is in its Vault life." : "This key is in its Nostr life.",
                             door==DOOR_BTC ? "Restart to use Bitcoin." : door==DOOR_PASSKEY ? "Restart to use the Vault." : "Restart to use Nostr.");   // never returns
        }
        else if(door == DOOR_PASSKEY){
          // 30 Oct 2026: fail closed. A G0 that cannot hold PASSKEY (absent, or
          // firmware without generic doors) would mint nothing anyway; say so.
          LOG_BOOT("[BOOT] PASSKEY door not confirmed by the G0 - halting (needs the generic-doors G0 image)\n");
          dispRestartForever("SIGNER NOT READY", "The signer did not confirm", "passkey mode. Update the G0.");   // never returns
        }
        // unreachable / pre-v5 G0: logged inside g0_door_commit; continue
      }
    }
    // ── v5.1 Door-1 boot lock ──────────────────────────────────────────
    // The Door-1 PCR is persistent: an unclean power-down (battery pull,
    // brownout, crash) leaves it UNLOCKED. Before any PIN, radio or command,
    // the G0 extends it off the unlocked value over its own SE session. The
    // G0 refuses every Nostr fetch until this has succeeded in its power-on
    // life, so skipping it (a modified ESP32) buys nothing. Only the daily
    // PIN can unlock again. A failure is retried at the next daily PIN entry.
    if(g0Ok && seG0ObjectsLocked()){   // 11gs: the SE read under the lock
      I2C_LOCK();
      bool d1 = g0_door1_lock();
      I2C_UNLOCK();
      bootMark("G0 Door 1 boot lock");
      if(!d1) LOG_BOOT("[BOOT] Door-1 boot lock did not land - Nostr stays off until the daily PIN retries it\n");
    }
    // ── Two-door: the power-cycle witness ──────────────────────────────
    // Ask the G0 to reset the SE mode latch to NEUTRAL. It complies only if
    // its one-shot is still armed, which happens only on a real physical boot
    // — the ESP32 has no path to the G0's NRST, so it cannot manufacture one.
    // On a battery cycle this puts the latch at neutral (both doors open); on
    // a soft reboot it is refused and the latch keeps the door already chosen.
    // MUST run before any PIN entry: a PIN can only extend FROM neutral.
    // Needs the G0 up (g0_init above) and the SE ready, so it lives here.
    if(g0Ok && seG0ObjectsLocked()){   // 11gs: the SE read under the lock
      I2C_LOCK();
      bool mr = g0_mode_reset();
      I2C_UNLOCK();
      bootMark("G0 mode reset");
      // 17 Sep 2026: refused reset (soft reboot) + a latch the chosen door
      // cannot use = stuck until a real power cycle. Say so now, before any
      // PIN screen, instead of letting the unlock "succeed" and every sign fail.
      //   Nostr door opens from NEUTRAL (extend) or NOSTR (same life).
      //   Bitcoin door opens from NEUTRAL, SPENT, BTC or an ARMed value.
      if(!mr){
        uint8_t cls = g0_last_latch_class();
        int door = g_ceremonyBoot ? DOOR_BTC : g_doorChoice;
        bool stuck = false;
        if(cls != 0xFF){
          if(door == DOOR_NOSTR)     stuck = !(cls==1 || cls==2);
          else if(door == DOOR_BTC)  stuck = !(cls==1 || cls==3 || cls==4 || cls==5);
          else if(door == DOOR_PASSKEY) stuck = !(cls==1 || cls==5 || cls==6 || cls==7);   // 30 Oct 2026: NEUTRAL, ARMed, V_3, SPENT_3
          else                       stuck = (cls==0);
        }
        if(stuck) dispLatchStuckForever(cls, door);   // never returns
      }
    }
    if(g_netKickPending){
      g_netKickPending = false;
      g0DoorRadioGuard();
      LOG_BOOT("[DBG] 18f boot netBootStartConnect (NETWORK), after the G0 door commit\n"); Serial.flush();
      netBootStartConnect();
      LOG_BOOT("[DBG] 18g boot netBootStartConnect kicked, state=%d\n",(int)autoNetState); Serial.flush();
    }
    bootRadioNow();   // 22 Nov 2026 (#55): hotspot, AUTO scan, Bluetooth, Wi-Fi setup
  }
#ifdef FAVILLA_ENTROPY_DUMP
  // Radios are NOT up here: confirmed by the boot log on a wiped device
  // ("no key stored -> OFFLINE boot", no netBootStartConnect). That is the
  // exact state seed generation runs in, so it is the state to measure.
  entropyDumpBoot();
#endif
#ifdef FAVILLA_ENTROPY_REBOOT_TEST
  // Draws once and restarts. Never returns until the run completes, so it
  // must sit AFTER SE init (it needs se_random) and before anything that
  // would make the boot slow or stateful.
  entropyRebootTest();
#endif

#ifdef FAVILLA_PASSKEY_DOOR
  if(g_passkeyLife) passkeyLifeRun();   // 30 Oct 2026: the PASSKEY life owns the device from here; never returns
#endif
  updateMenuForMode();
  currentState=(DeviceState)99;
  if(favilla::se_object_exists(favilla::SE_OBJ_NOSTR_SCALAR)){
    if(g_ceremonyBoot){
      // Two-door (11 Sep 2026): a ceremony boot IS the BTC door, and the BTC
      // door is opened by the SPEND PIN alone. The daily PIN unlocks Nostr +
      // watch-only, nothing the ceremony needs — the PSBT input match is
      // seed-free (persisted account xpub + fingerprint), and psbtGatedSign()
      // opens its own spend session, sets MODE_PCR -> BTC and has the G0 sign
      // under it. Asking for the daily PIN here was only ever a route to
      // ST_MENU so the loop() choke point could divert to ST_AIRGAP_SIGN; go
      // there directly. g_ceremonyEntered is set so the first arrival at
      // ST_MENU (BACK, error, signed-QR exit) ends the ceremony as before.
      // The loop() choke point turns the first ST_MENU arrival into the door
      // unlock (spend PIN) + the Bitcoin menu; later arrivals re-open the menu.
      nextState = ST_MENU;
      LOG_BOOT("[CEREMONY] Bitcoin door: spend PIN, then the Bitcoin menu - no daily unlock\n");
    } else {
      fav_wipe(pinBuf, sizeof(pinBuf)); pinDigit=0; pinConfirm=false;
      pinModeNew=false; nextState=ST_PIN_ENTRY;
    }
  } else if(favilla::se_object_exists(favilla::SE_OBJ_USER_PIN)){
    // Orphaned state: a PIN object exists but the scalar is gone — a chip left
    // half-wiped by an interrupted/failed delete. The PIN + wrap key are
    // session-bound (deletable only inside their own authenticated session),
    // so a fresh onboard can't clear them. Route to PIN entry in RECOVERY mode:
    // the user enters their CURRENT pin, we open a session, run the in-session
    // wipe, then reboot to a clean onboard.
    LOG_BOOT("[BOOT] orphaned PIN object (scalar absent) -> recovery wipe via PIN entry\n");
    fav_wipe(pinBuf, sizeof(pinBuf)); pinDigit=0; pinConfirm=false;
    pinModeNew=false; pinRecoveryWipe=true; nextState=ST_PIN_ENTRY;
  } else {
    // No key → first-run onboarding screen (Create / Restore).
    // 23 Sep 2026: onboarding needs the G0's MODERESET one-shot (it puts the
    // latch at the canonical NEUTRAL base part-way through). On a soft reboot
    // the one-shot is already spent, and the flow ran to "G0 mode reset
    // failed" with the PIN objects, seed and G0 keys already written — the
    // next boot saw an orphaned PIN, wiped, soft-rebooted and offered
    // onboarding again, forever. Ask the G0 up front (SELFTEST v4 reports the
    // arm without consuming it) and hold the restart screen instead.
    // Unknown (0xFF: G0 absent or old firmware) falls through to the old
    // behaviour, which fails closed at G0 identity.
    if(g0_present() && g0_reset_armed() == 0){
      LOG_BOOT("[BOOT] no key stored but the G0 one-shot is spent (soft reboot) - onboarding would fail at mode reset; holding the restart screen\n");
      dispRestartForever("RESTART NEEDED", "Setup needs a fresh start.", "Nothing has been set up yet.");   // never returns
    }
    nextState=ST_ONBOARD;
  }
  // Stage 2: enable automatic light sleep in WiFi modes (the big idle-current
  // lever). Skipped in OFFLINE — that mode is camera-centric and already has
  // goSleep for power; we don't risk the camera path with light sleep for V1.
  // If the build lacks CONFIG_PM_ENABLE this is a logged no-op (see pmInit).
  // 2 Oct 2026: offline light sleep is proven on silicon (50 -> 8 mA with the
  // manual nap), so PM runs in every mode. The manual nap stands down when
  // the automatic framework is active (see tryOfflineLightSleep).
  pmInit();
  // Cover mode: hand straight to the game. Everything above still ran, so the
  // device is fully functional underneath — the wallet, signer and network are
  // live, just not on screen. Exiting via the chord drops into the normal
  // state machine, which means the lock screen if the wallet is locked.
  if(BOOT_TO_CIPHER){
    LOG_BOOT("[CIPHER] cover mode - booting to game\n");
    cipherExitRequested = false;
    coverModeActive     = true;
    // Only nextState. runStateMachine()'s switch sits INSIDE
    // if(nextState != currentState), so setting both to ST_CIPHER meant they
    // matched, no transition fired, and runCipherGame() was never called —
    // the device sat in ST_CIPHER (DIMDIAG st=11) with nothing on screen.
    // Force currentState to something different so the transition happens.
    currentState = ST_MENU;
    nextState    = ST_CIPHER;
  }
#ifdef FAVILLA_PK_RESTORABLE
  // 10g (Josh, 9 Nov 2026: "why does it take so long from the door to the PIN
  // page?"): mounting nvs_vault reads every record page, about 1.1 s with 108
  // passwords, and it sat between the door and the PIN screen. Nothing needs the
  // records before the PIN: they are mounted later, from the loop, once unlocked
  // and idle (rkMountTick). Until then the record calls answer "not ready".
  g_rkMountPending = true;
#endif
  LOG_BOOT("Ready\n");
  wdtReportLastRestart();   // 31 Oct 2026: after the USB serial is up, so the line is seen
}
