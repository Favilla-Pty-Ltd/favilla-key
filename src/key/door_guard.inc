// key/door_guard.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The door the signer holds, and keeping the radios off until it is known.

// ── G0 door memory: the radio guard (24 Sep 2026) ───────────────────────────
// The G0 keeps its own record of which door this power-on life is (see
// g0_door_commit). The property we want: in a NOSTR life the G0 has already
// latched NOSTR before any radio exists, so anything that arrives over the
// air finds a G0 that will refuse Bitcoin whatever the SE says. So: EVERY
// radio bring-up commits NOSTR first. In a ceremony boot no radio may come up
// at all (the tripwire in loop() covers the rest). Never returns on refusal.
// Idempotent - a soft reboot re-sends the same door and the G0 accepts it.
static bool g_g0DoorNostrCommitted = false;
extern bool g_scrubOk, g_scrubSkippedForTest;          // boot RAM scrub result (defined by bootRamScrub, before setup)
extern size_t g_scrubInt, g_scrubPs, g_scrubBad;
extern uint32_t g_scrubMs;
void g0DoorRadioGuard();
static bool g_g0Probed = false;          // 22 Nov 2026 (#55): set once setup() has run g0_init()
static bool g_g0Absent = false;          // 23 Nov 2026 (#60): no ACK at the G0 address on repeated probes (not fitted)
static bool g0DoorTryCommitNostr(uint8_t* heldOut);
static void g0DoorCommitNostrOrHalt();
enum { BR_AP = 1, BR_SCAN = 2, BR_BT = 4, BR_PROV = 8 };
static uint8_t g_bootRadioPending = 0;   // boot radios waiting for the G0 door commit
// 7b (4 Nov 2026): the one choke point under every radio path. The link is
// built with -Wl,--wrap=esp_wifi_init (platformio.ini, env:favilla_key, so
// every env), so ANY attempt to create the WiFi driver - a menu, the Arduino
// layer, a bug - lands here first. In a Bitcoin, PASSKEY or air-gap life it is
// refused: the driver never exists, so there is nothing to turn on.
// Found on the bench: the WIFI menu's "connect" path called WiFi.begin()
// without passing g0DoorRadioGuard, and joined a network in an offline life.
extern "C" esp_err_t __real_esp_wifi_init(const wifi_init_config_t* config);
extern "C" esp_err_t __wrap_esp_wifi_init(const wifi_init_config_t* config){
  if(g_ceremonyBoot || g_passkeyLife || g_airgapLife){
    static uint32_t n = 0;
    if(n++ < 5) LOG_BOOT("[RADIO] esp_wifi_init REFUSED: %s life (attempt %lu)\n", g_ceremonyBoot ? "Bitcoin" : g_passkeyLife ? "PASSKEY" : "air-gap", (unsigned long)n);
    return ESP_ERR_NOT_SUPPORTED;
  }
  // 23 Nov 2026 (#60 item 4): no Wi-Fi driver while the G0 door is unset,
  // whichever path asked (one that skipped g0DoorRadioGuard included). Try the
  // commit here; if it does not land, the driver is never created.
  if(!g_g0DoorNostrCommitted && !g_g0Absent){
    uint8_t held = 0xFF;
    if(!g0DoorTryCommitNostr(&held)){
      static uint32_t n = 0;
      if(n++ < 5) LOG_BOOT("[RADIO] esp_wifi_init REFUSED: the G0 door is not committed to NOSTR (held=%u)\n", held);
      return ESP_ERR_NOT_SUPPORTED;
    }
  }
  return __real_esp_wifi_init(config);
}
#ifdef FAVILLA_BLE_KBD
// 4 Nov 2026 (Vault phase 6): Bluetooth's one choke point, as esp_wifi_init's
// above. Every way of starting Bluetooth (NimBLE's port init included) calls
// esp_bt_controller_init; the link wraps it (-Wl,--wrap=esp_bt_controller_init,
// FIDO envs) and it is refused unless this is a Bluetooth PASSKEY life.
extern "C" esp_err_t __real_esp_bt_controller_init(esp_bt_controller_config_t* cfg);
extern "C" esp_err_t __wrap_esp_bt_controller_init(esp_bt_controller_config_t* cfg){
#ifdef FAVILLA_RF_TEST
  if(g_rfBtKept) return __real_esp_bt_controller_init(cfg);   // EMC lab build: the RF test / EMC pages asked for it
#endif
  if(!g_btLife || !(g_passkeyLife || g_nostrBtLife) || g_ceremonyBoot || (g_airgapLife && !g_nostrBtLife)){   // 9k: and the NOSTR Bluetooth life (an air-gap life for Wi-Fi)
    static uint32_t n = 0;
    if(n++ < 5) LOG_BOOT("[RADIO] esp_bt_controller_init REFUSED: not a Bluetooth PASSKEY life (attempt %lu)\n", (unsigned long)n);
    return ESP_ERR_NOT_SUPPORTED;
  }
  // 23 Nov 2026 (#60 item 1): the NOSTR Bluetooth life only once the G0 holds
  // NOSTR (or the G0 is really not fitted). A failed boot commit used to leave
  // the door UNSET with Bluetooth up.
  if(g_nostrBtLife && !g_passkeyLife && !g_g0DoorNostrCommitted && !g_g0Absent){
    static uint32_t n = 0;
    if(n++ < 5) LOG_BOOT("[RADIO] esp_bt_controller_init REFUSED: NOSTR Bluetooth life with the G0 door not committed\n");
    return ESP_ERR_NOT_SUPPORTED;
  }
  return __real_esp_bt_controller_init(cfg);
}
// The Arduino core asks this before setup(): false makes it release the
// Bluetooth controller's memory for good (nothing can start it after that).
// Off (the default): released at once, as before this phase. On: kept until
// the life is known (blekLifeDecide).
#ifdef FAVILLA_RF_TEST
extern "C" bool btInUse(){ return blek::settingOn() || rfBtFlag(); }   // EMC lab build: an armed restart keeps the memory
#else
extern "C" bool btInUse(){ return blek::settingOn(); }
#endif
// 8b: Bluetooth's breadcrumbs and the last crash, kept in RTC memory across a
// restart (not across power-off). The Arduino core already wraps the panic
// handler and offers a hook with the backtrace worked out; the KEY only copies
// it for the next boot (blekCrashHook, registered in blekLifeDecide).
RTC_NOINIT_ATTR BtCrumbs g_btCrumbs;
static void IRAM_ATTR blekCrashHook(arduino_panic_info_t* info, void*){
  if(!info) return;
  // 10b (9 Nov 2026: a crash loop in the NOSTR Wi-Fi life printed nothing): mark
  // the crumbs valid here. Only a Bluetooth start set the magic before, so in a
  // life without Bluetooth the boot check wiped the crash before showing it.
  if(g_btCrumbs.magic != BT_CRUMB_MAGIC){ memset(&g_btCrumbs, 0, sizeof g_btCrumbs); g_btCrumbs.magic = BT_CRUMB_MAGIC; }
  g_btCrumbs.panics++;
  g_btCrumbs.exc = info->core;
  g_btCrumbs.addr = (uint32_t)info->pc;
  int i = 0; const char* r = info->reason;
  if(r) for(; i < 47 && r[i]; i++) g_btCrumbs.reason[i] = r[i];
  g_btCrumbs.reason[i] = 0;
  for(int k = 0; k < 12; k++) g_btCrumbs.pcs[k] = (unsigned)k < info->backtrace_len ? info->backtrace[k] : 0;
}
// Called once the door is known, before any radio decision.
// 8v (bench 5 Nov 2026: the PWA took 21 s to load in a NOSTR life, heap 11-13 KB).
// Linking the Bluetooth stack costs about 7 KB of internal RAM in EVERY life:
// the host's static data and bss (_bt_data, _bt_bss: 400 + 5,988 bytes in this
// build). The core hands back only the controller's part when Bluetooth is not
// in use. In any life where Bluetooth cannot start, give the host's part to the
// heap too. Bluetooth cannot run again until the next power-on (the controller
// init is already refused outside a Bluetooth life). heap_caps_add_region
// refuses a range that overlaps memory the heap already has, so this can never
// hand out the same bytes twice.
#include "esp_heap_caps_init.h"
extern "C" { extern int _bt_bss_start, _bt_bss_end, _bt_data_start, _bt_data_end; }
static void blekReleaseHostMem(){
  static bool done = false; if(done) return; done = true;
  const size_t before = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
  struct { intptr_t a, b; const char* n; } r[2] = {
    { (intptr_t)&_bt_bss_start,  (intptr_t)&_bt_bss_end,  "bss"  },
    { (intptr_t)&_bt_data_start, (intptr_t)&_bt_data_end, "data" } };
  for(auto& x : r){
    const intptr_t a = (x.a + 3) & ~(intptr_t)3, b = x.b & ~(intptr_t)3;
    if(b - a < 64){ LOG_BOOT("[BT] host %s: %d bytes, too small to give back\n", x.n, (int)(b - a)); continue; }
    memset((void*)a, 0, b - a);
    const esp_err_t e = heap_caps_add_region(a, b);
    LOG_BOOT("[BT] host %s 0x%08lx..0x%08lx (%d bytes) to the heap: %s\n", x.n, (unsigned long)a, (unsigned long)b, (int)(b - a), esp_err_to_name(e));
  }
  LOG_BOOT("[BT] not a Bluetooth life: internal free %u -> %u\n", (unsigned)before, (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}
// 8z5 (6 Nov 2026): every failed heap allocation is logged with its size, caps
// and caller, so a "write failed" can be traced to the allocation behind it.
// Runs in the allocating task; ets_printf only (no heap, no locks).
#include "esp_heap_caps.h"
static void IRAM_ATTR allocFailedCb(size_t size, uint32_t caps, const char* fn){
  static volatile uint32_t n = 0;
  if(++n <= 40) ets_printf("[ALLOC] FAILED %u bytes, caps 0x%lx, in %s | internal free %u largest %u\n", (unsigned)size, (unsigned long)caps, fn ? fn : "?",
                           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}
static void blekLifeDecideInner();
static void blekLifeDecide(){ static bool cb = false; if(!cb){ cb = true; heap_caps_register_failed_alloc_callback(allocFailedCb); } blekLifeDecideInner(); if(!g_btLife) blekReleaseHostMem(); }
static void blekLifeDecideInner(){
  const bool on = blek::settingOn();
  // 8b: what happened last time (RTC memory survives a restart, not power-off).
  bool skip = false;
  const esp_reset_reason_t rr = esp_reset_reason();
  set_arduino_panic_handler(blekCrashHook, nullptr);   // from here on, a crash is noted for the next boot
  if(rr == ESP_RST_POWERON || g_btCrumbs.magic != BT_CRUMB_MAGIC){ memset(&g_btCrumbs, 0, sizeof g_btCrumbs); }
  else {
    if(g_btCrumbs.panics){
      LOG_BOOT("[CRASH] last restart was a crash (reset reason %d, drop %s): %s | core %ld, PC 0x%08lx\n", (int)rr, FAVILLA_BENCH_DROP, g_btCrumbs.reason, (long)g_btCrumbs.exc, (unsigned long)g_btCrumbs.addr);
      LOG_BOOT("[CRASH] backtrace:"); for(int i = 0; i < 12 && g_btCrumbs.pcs[i]; i++) LOG_BOOT(" 0x%08lx", (unsigned long)g_btCrumbs.pcs[i]); LOG_BOOT("\n");
    }
    if(g_btCrumbs.stage >= 1 && g_btCrumbs.stage <= 8){
      skip = true;
      LOG_BOOT("[BT] the last Bluetooth start did not finish (stage %lu, reset reason %d): Bluetooth is skipped this life\n", (unsigned long)g_btCrumbs.stage, (int)rr);
    }
    const uint32_t keepStage = g_btCrumbs.stage;
    memset(&g_btCrumbs, 0, sizeof g_btCrumbs);
    if(skip){ g_btCrumbs.magic = BT_CRUMB_MAGIC; g_btCrumbs.stage = 100 + keepStage; }   // remembered for bt status and the home screen
  }
#ifdef FAVILLA_RF_TEST
  if(rfBtFlag()){
    rfBtFlagSet(false);   // used up at this boot
    if(!skip && !g_ceremonyBoot && !g_passkeyLife && !g_nostrBtLife){
      g_rfBtKept = true; g_btLife = true;
      LOG_BOOT("[BT] EMC lab: Bluetooth memory kept this life for the RF test / EMC pages (not a PASSKEY life)\n");
      return;
    }
    LOG_BOOT("[BT] EMC lab: Bluetooth was asked for, but this life %s\n", skip ? "skips Bluetooth after a failed start" : "already decides Bluetooth itself");
  }
#endif
  if(on && skip && (g_passkeyLife || g_nostrBtLife)){
    esp_err_t e = esp_bt_controller_mem_release(ESP_BT_MODE_BTDM);
    LOG_BOOT("[BT] Bluetooth skipped after a failed start; memory released (%s). Power off and on to try again.\n", esp_err_to_name(e));
    return;
  }
  if(on && g_passkeyLife && s_bootKeyPresent && !g_ceremonyBoot){
    g_btLife = true;
    LOG_BOOT("[BT] Bluetooth PASSKEY life: the Bluetooth keyboard may start (setting on at power-on)\n");
  } else if(on && g_nostrBtLife && s_bootKeyPresent && !g_ceremonyBoot){   // 9k
    g_btLife = true;
    LOG_BOOT("[BT] NOSTR Bluetooth life: the app channel only (no keyboard, no Wi-Fi)\n");
  } else if(on){
    esp_err_t e = esp_bt_controller_mem_release(ESP_BT_MODE_BTDM);
    LOG_BOOT("[BT] setting on, but not a PASSKEY life: Bluetooth memory released, it cannot start this life (%s)\n", esp_err_to_name(e));
  }
}
#endif
void g0DoorRadioGuard(){
  // 19 Oct 2026: no radio in a life whose RAM was not proven clean at boot
  // (see bootRamScrub). Every radio bring-up passes through here.
  if(!g_scrubOk){
    LOG_BOOT("[BOOT] radio refused: boot RAM scrub did not complete clean (int=%u ps=%u bad=%u skipped=%d)\n",
             (unsigned)g_scrubInt, (unsigned)g_scrubPs, (unsigned)g_scrubBad, (int)g_scrubSkippedForTest);
    dispRestartForever("RESTART NEEDED", "Memory was not cleared at boot.", "Restart the key.");   // never returns
  }
  if(g_ceremonyBoot){
    LOG_BOOT("[G0] door guard: radio bring-up attempted in a CEREMONY boot - refusing\n");
    dispRestartForever("RESTART NEEDED", "Bitcoin session cannot go online.", "Restart to use Nostr.");   // never returns
  }
  if(g_airgapLife){   // 4 Nov 2026: an air-gap NOSTR life never goes online
    LOG_BOOT("[G0] door guard: radio bring-up attempted in an AIR-GAP life - refusing\n");
    dispRestartForever("RESTART NEEDED", "Air-gap mode cannot go online.", "Change the mode, then restart.");   // never returns
  }
  if(g_passkeyLife){   // 30 Oct 2026: a PASSKEY life never goes online
    LOG_BOOT("[G0] door guard: radio bring-up attempted in a PASSKEY life - refusing\n");
    dispRestartForever("RESTART NEEDED", "Passkey mode cannot go online.", "Restart to use Nostr.");   // never returns
  }
  if(!g_g0Probed){   // 22 Nov 2026 (#55): a radio before the G0 probe could never commit the door
    LOG_BOOT("[G0] door guard: radio bring-up before the G0 probe - refusing\n");
    dispRestartForever("RESTART NEEDED", "Radio asked for before the signer.", "Restart the key.");   // never returns
  }
  g0DoorCommitNostrOrHalt();
}

// 23 Nov 2026 (#60): is the G0 really not fitted? Three raw ACK probes 50 ms
// apart. Any ACK means it is on the bus (a boot probe that failed once is not
// "absent"), so the radios must wait for its door.
static bool g0ReallyAbsent(){
  if(g_g0Absent) return true;
  for(int i = 0; i < 3; i++){
    if(i) delay(50);
    I2C_LOCK(); bool ack = g0_bus_ack(); I2C_UNLOCK();
    if(ack) return false;
  }
  g_g0Absent = true;
  LOG_BOOT("[G0] no ACK at the G0 address on three probes: not fitted, radios run without a door\n");
  return true;
}

// 23 Nov 2026 (#60): commit NOSTR at the G0 without halting. True once the G0
// holds NOSTR (or is really not fitted). A G0 whose boot probe failed but that
// still ACKs is probed again first (fail closed: it is never treated as absent).
static bool g0DoorTryCommitNostr(uint8_t* heldOut){
  if(heldOut) *heldOut = 0xFF;
  if(g_g0DoorNostrCommitted) return true;
  if(!g_g0Probed) return false;
  if(!g0_present()){
    if(g0ReallyAbsent()) return true;   // not fitted: nothing to commit, Nostr signing fails closed without it
    LOG_BOOT("[G0] door: the G0 ACKs but its boot probe failed - probing again before any radio\n");
    I2C_LOCK(); bool again = g0_init(); I2C_UNLOCK();
    if(!again) return false;
  }
  uint8_t held = 0xFF;
  bool ok = false;
  // 19 Oct 2026 (review finding 4): FAIL CLOSED. A radio that comes up with
  // the G0's door unset leaves DOORBTC open to anything that arrives over the
  // air. One retry (the G0 may have been mid-command), then refuse the radio.
  for(int attempt = 0; attempt < 2 && !ok; attempt++){
    if(attempt){ delay(50); }
    held = 0xFF;
    I2C_LOCK();
    ok = g0_door_commit(DOOR_NOSTR, &held);
    I2C_UNLOCK();
    if(held == DOOR_BTC) break;
  }
  if(heldOut) *heldOut = held;
  if(ok) g_g0DoorNostrCommitted = true;
  return ok;
}

// The commit, halting on failure (restart screen). The radio guard and the
// boot Bluetooth start use it.
static void g0DoorCommitNostrOrHalt(){
  uint8_t held = 0xFF;
  if(g0DoorTryCommitNostr(&held)) return;
  if(!g_g0Probed){
    LOG_BOOT("[G0] door guard: radio bring-up before the G0 probe - refusing\n");
    dispRestartForever("RESTART NEEDED", "Radio asked for before the signer.", "Restart the key.");   // never returns
  }
  if(held == DOOR_BTC){
    LOG_BOOT("[G0] door guard: G0 holds BTC for this power-on life - radios refused\n");
    dispRestartForever("RESTART NEEDED", "This key is in its Bitcoin life.", "Restart to use Nostr.");   // never returns
  }
  LOG_BOOT("[G0] door guard: commit not confirmed (held=%u) - radios refused\n", held);
  dispRestartForever("RESTART NEEDED", "Signer did not confirm Nostr mode.", "Restart the key.");   // never returns
}

// ── Latch stuck: power cycle needed (17 Sep 2026) ───────────────────────────
// The SE mode latch only returns to NEUTRAL when the G0 sees a real power
// cycle. If the door chosen for this boot cannot be opened from the latch
// value left by the previous life (Nostr door but the latch is SPENT from a
// Bitcoin session, or the reverse), no PIN can help: the SE would refuse the
// key either way and the user would only find out from the phone ("unlock key
// first"). So say it on the glass, BEFORE any PIN screen, and wait. The user
// restarts with the two left buttons; nothing here returns.
void dispLatchStuckForever(uint8_t cls, int door){
  const char* was = (cls==3||cls==4||cls==5) ? "a Bitcoin session" : (cls==2) ? "a Nostr session"
                  : (cls==6||cls==7) ? "a passkey session" : "the last session";
  char l1[48]; snprintf(l1, sizeof(l1), "The key is still in %s.", was);
  LOG_BOOT("[MODEPCR] STUCK: door=%d latch=%s - holding the restart screen, no PIN offered\n", door, g0_latch_class_name(cls));
  dispRestartForever("RESTART NEEDED", l1,
                     door==DOOR_BTC ? "Bitcoin needs a fresh start." : door==DOOR_PASSKEY ? "The Vault needs a fresh start." : "Nostr needs a fresh start.");
}

// ── Secure element unreachable (18 Sep 2026) ───────────────────────────────
// A dead/hung SE must NEVER look like a fresh device. se_object_exists() on an
// SE that failed init returns false, which the boot logic used to read as
// "empty chip -> onboard" — so a stuck I2C bus (e.g. a target clock-stretching
// SCL) walked the user toward CREATING A NEW WALLET on a device that already
// has one. Fail closed instead: hold this screen and offer only a restart.
void dispSeFaultForever(){
  spr.fillSprite(C_BG);
  uiHeader("SECURE ELEMENT", C_RED);
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre("The secure element did not", 120, 52);
  fDrawCentre("respond, even after a reset.", 120, 70);
  fEnd();
  uiRule(92, C_VDIM);
  fSet(F_HEAD); spr.setTextColor(C_FG);
  fDrawCentre("Remove the battery", 120, 112);
  fDrawCentre("for 15 seconds", 120, 138);
  fEnd();
  fSet(F_BODY); spr.setTextColor(C_DIM);
  fDrawCentre("Your keys are not affected", 120, 166);
  fEnd();
  dispPush();
  LOG_BOOT("[SE051] FAULT: SE unreachable at boot - holding fault screen, NOT onboarding (fail-closed)\n");
  for(;;){ pumpInputs(); btn4.poll(); delay(20); }
}

// 27 Oct 2026 (anti-exfil): a signature came back that does not match the
// nonce the G0 committed to, or does not verify. Either the isolated signer
// is dishonest or it is faulty; both halt loudly, never retry (a retry would
// mask the alarm). The event / PSBT was not signed. Called from the Nostr
// path (se_schnorr_sign) and the Bitcoin path (psbtG0SignInput, message sign).
// Called from whichever task saw the fault (the HTTP task for a PWA sign,
// loopTask for the QR and Bitcoin paths). Paints once, then: on loopTask it
// holds here with the watchdog fed; on any other task it sleeps forever and
// loopTask picks the halt up at the top of loop() (27 Oct 2026, bench: the
// HTTP-task hold spammed task_wdt "task not found" and left loopTask free to
// repaint over the screen).
static void dispAntiExfilFaultPaint();
TaskHandle_t g_loopTaskHandle = nullptr;     // set by loop() on its first pass
void dispAntiExfilFaultForever(){
  dispAntiExfilFaultPaint();
  if (xTaskGetCurrentTaskHandle() == g_loopTaskHandle) {
    for(;;){ esp_task_wdt_reset(); pumpInputs(); btn4.poll(); delay(20); }
  }
  for(;;){ vTaskDelay(pdMS_TO_TICKS(1000)); }   // loopTask halts via g0_antiexfil_faulted() in loop()
}
static void dispAntiExfilFaultPaint(){
  spr.fillSprite(C_BG);
  uiHeader("SIGNER FAULT", C_RED);
  fSet(F_HEAD); spr.setTextColor(C_RED);
  fDrawCentre("Signer failed the", 120, 60);
  fDrawCentre("anti-exfil check", 120, 82);
  fEnd();
  fSet(F_BODY); spr.setTextColor(C_TEXT2);
  fDrawCentre("Nothing was signed.", 120, 116);
  fDrawCentre("Do not use this key.", 120, 134);
  fDrawCentre("Service required.", 120, 160);
  fDrawCentre("Recover from your backup.", 120, 178); fEnd();
  dispPush();
  LOG_BOOT("[G0] ANTI-EXFIL FAULT: holding fault screen (fail-closed, no retry)\n");
}

// ── Boot splash ────────────────────────────────────────────────────────────
static int ebDrawWordmark(int y, uint8_t alpha);   // defined with the Entropy Ember boot below
void dispBoot(const char* subtitle="Starting up"){
  spr.fillSprite(C_BG);

  // ── Wordmark, centered — the brand lockup (Archivo 700 + 300, 4 Oct 2026) ──
  ebDrawWordmark(100, 255);

  // ── Subtitle — sentence case, no rule above ──────────────────────────────
  // Dropped the horizontal rule. It separated nothing useful — the
  // wordmark and subtitle were already 30px apart visually.
  fSet(F_SMALL); spr.setTextColor(C_MUTED);
  spr.drawString(subtitle, 18, 168);
  fEnd();

  // 16 Dec 2026 (Josh): no drop in the corner; it is on Settings > Device > About.

  dispPush();
}

// ── Animated key splash (boot) ────────────────────────────────────────────
// Mirrors the PWA's key-mark animation: bow circle, shaft, two teeth and
// hole each draw themselves in on a staggered timeline. Same visual
// language across web and device.
//
// PWA viewport is 110×50; device version scales 1.3× and centers around
// (120, 168) below the wordmark. Total animation ~1.15s; the function
// blocks for that duration.
// ── Boot splash fade-out (non-blocking) ─────────────────────────────────────
// The draw-on animation (dispBootKeyAnimation) runs blocking in setup() for
// ~1.14s — short and intentional. The old 6s "idle pulse" that followed it
// blocked setup() and, post background-network-refactor, became pure dead time
// (the WiFi connect it used to mask now runs in the background). Replaced with
// this non-blocking fade: setup() returns immediately after the draw-on, and
// loop() fades the fully-drawn key out over the BG before the first real screen
// (PIN entry / menu) paints. Net: ~1.8s of splash instead of 7.14s, key
// dissolves cleanly into the first screen.
//
// The fade runs BEFORE any real screen has drawn, so there's no overlay/
// concurrency hazard — paintBootKeyFrame() owns the whole sprite each frame,
// and the state dispatch in loop() is gated until the fade completes.
// ── Entropy Ember boot (4 Oct 2026) ──────────────────────────────────────────
// The skeleton-key draw-on is retired. The boot is now the brand mark from the
// favillakey.io kit: a 5x5 grid of cells (lifted from the entropy visualiser)
// that starts as noise, locks outside-in to the ember, flashes, then the
// wordmark fades in beneath it. Same lifecycle as before: this blocks for the
// draw-on, then tickBootSplashFade() in loop() holds and dissolves it while
// the rest of setup() (WiFi, NVS) proceeds.
//
// Geometry for the 240x240 panel: cell 24 px, gap 6 px -> 144 px square at
// (48,30). Wordmark baseline area y=186: FAVILLA (Archivo 700 28 px, ink) +
// KEY (Archivo 300 28 px, brass, tracked EB_KEY_TRACK px). Version in F_SMALL,
// grey, centred at y=223.
static const int EB_CELL = 24, EB_GAP = 6, EB_OX = 48, EB_OY = 30;
static const int EB_WORDMARK_Y = 186;
static const int EB_WORD_GAP = 9;        // 0.32 em between FAVILLA and KEY
static const int EB_KEY_TRACK = 5;       // 0.18 em letter-spacing on KEY
// (Entropy Ember palette C_EB_* now lives with the other colour tokens near C_AMBER — 5 Oct 2026)
// Noise palette the unlocked cells flicker through (same list as ember.js)
static const uint16_t EB_NOISE[8] = { 0x0841 /*0A0A0A*/, 0x10A2 /*141414*/, 0x18E3 /*1C1C1C*/, 0x2124 /*262626*/,
                                      0x3164 /*2E2A22*/, 0x41A3 /*3A3020*/, 0x4A04 /*4C4020*/, 0x7AE5 /*7A5C2A*/ };
