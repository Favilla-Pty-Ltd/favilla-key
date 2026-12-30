// key/bench_watchdog.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Bench checks for passkeys, and the watchdog trail.

static String serialBuf="";
#if defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_BENCH_PROBES)
// ── Restorable passkeys bench (30 Oct 2026, spec v0.8 checks 6 and 3) ──────────
// The master is made from the words at onboarding / restore (G0 PKMASTER, seal
// window only), so there is no bench "setup": wipe and restore from words.
// NOSTR life, KEY unlocked.
// pk test   check 6: scrub, register, 5 logins verified against the recovered
//           key, wrong site and forged ID refused, a second credential differs.
//           Saves the first credential + public key in NVS ("pkbench").
// pk again  check 3 (after wipe + restore from the SAME words): sign with the
//           saved credential and verify against the saved public key.
// pk scrub  G0 PKSCRUB.
static void pkrHex(const char* lab, const uint8_t* b, size_t n){
  Serial.printf("[PKR] %s ", lab); for(size_t i=0;i<n;i++) Serial.printf("%02x", b[i]); Serial.println();
}
static int pkrBenchLogin(const uint8_t rp[32], const uint8_t id[34], const uint8_t pub[65], bool* verified, uint32_t* ms){
  uint8_t h[32], der[80], raw[64]; size_t dn = 0; favilla::pkr_timing_t t = {0, 0};
  esp_fill_random(h, 32);
  int r = favilla::pkr_sign(rp, id, h, der, &dn, &t);
  if (ms) *ms = t.g0Ms;
  *verified = (r == 0) && favilla::pkr_der_to_raw(der, dn, raw) && favilla::ecgate_verify_p256(pub, h, raw);
  return r;
}
static void pkrBench(String arg){
  arg.trim();
  Serial.println("========== [PKR] restorable passkeys bench ==========");
  bool master; { I2C_LOCK(); master = favilla::se_pkr_ready(); I2C_UNLOCK(); }
  Serial.printf("[PKR] G0 PKSIGN: %s | master on the SE: %s | KEY unlocked: %s\n",
                g0_pk_present() ? "present" : "ABSENT (flash the v10 G0)",
                master ? "present" : "absent (wipe + restore from words with this firmware)",
                favilla::se_pin_session_is_open() ? "yes" : "no");
  uint8_t rp[32], rpBad[32];
  mbedtls_sha256((const uint8_t*)"example.com", 11, rp, 0);
  mbedtls_sha256((const uint8_t*)"evil.example", 12, rpBad, 0);
  if (arg == "scrub") { uint8_t r; uint16_t w; bool ok = favilla::pkr_scrub(&r, &w);
    Serial.printf("[PKR] scrub: %s (res %02X %s, SW %04X)\n", ok ? "OK" : "FAILED", r, favilla::pkr_res_name(r), w);
    Serial.println("========== [PKR end] =========="); return; }
  if (arg == "again") {
    uint8_t id[34], pub[65]; bool have = false;
    { Preferences p; if (p.begin("pkbench", true)) { have = p.getBytes("id", id, 34) == 34 && p.getBytes("pub", pub, 65) == 65; p.end(); } }
    if (!have) { Serial.println("[PKR] no saved credential (run pk test first, before the wipe)"); Serial.println("========== [PKR end] =========="); return; }
    pkrHex("saved credential ID", id, 34);
    bool v = false; uint32_t ms = 0; int r = pkrBenchLogin(rp, id, pub, &v, &ms);
    Serial.printf("[PKR] login with the saved credential: %02X %s, verified %d (%lu ms)\n", r, favilla::pkr_res_name(r), v, (unsigned long)ms);
    Serial.printf("[PKR] VERDICT: %s\n", (r == 0 && v) ? "the credential made before the wipe signs again after restore from words - check 3 PASSED"
                                                      : "check 3 FAILED (same words? master present?)");
    Serial.println("========== [PKR end] =========="); return;
  }
  if (arg != "test") { Serial.println("[PKR] usage: pk test | pk again | pk scrub"); return; }

  int pass = 0, total = 0;
  #define PKR_CHECK(c, m) do { total++; bool _c = (c); if (_c) pass++; Serial.printf("[PKR] %s %s\n", _c ? "PASS" : "FAIL", m); } while (0)
  uint32_t a0 = millis(); uint8_t r0; uint16_t w0; bool sc = favilla::pkr_scrub(&r0, &w0);
  Serial.printf("[PKR] scrub (first of this G0 life also claims the scratch object): res %02X %s, SW %04X, %lu ms\n",
                r0, favilla::pkr_res_name(r0), w0, (unsigned long)(millis() - a0));
  PKR_CHECK(sc, "scrub: the G0 owns the scratch object and junk is confirmed");

  uint8_t id[34], id2[34], pub[65], pub2[65];
  favilla::pkr_timing_t t = {0, 0};
  int r = favilla::pkr_register(rp, id, pub, &t);
  Serial.printf("[PKR] register example.com: %02X %s | G0+SE %lu ms, recovery %lu ms\n", r, favilla::pkr_res_name(r),
                (unsigned long)t.g0Ms, (unsigned long)t.recoverMs);
  PKR_CHECK(r == 0, "register: credential made, public key recovered");
  if (r != 0) { Serial.println("[PKR] VERDICT: register failed - stopping"); Serial.println("========== [PKR end] =========="); return; }
  pkrHex("credential ID", id, 34); pkrHex("public key   ", pub, 65);
  { Preferences p; if (p.begin("pkbench", false)) { p.putBytes("id", id, 34); p.putBytes("pub", pub, 65); p.end(); } }

  int good = 0; uint32_t sumMs = 0;
  for (int i = 0; i < 5; i++) { bool v = false; uint32_t ms = 0; int rr = pkrBenchLogin(rp, id, pub, &v, &ms);
    sumMs += ms; if (rr == 0 && v) good++; else Serial.printf("[PKR] login %d: %02X %s, verified %d\n", i + 1, rr, favilla::pkr_res_name(rr), v); }
  Serial.printf("[PKR] 5 logins: %d verified against the recovered key, mean %lu ms (G0 + SE, two sessions)\n", good, (unsigned long)(sumMs / 5));
  PKR_CHECK(good == 5, "5 logins sign with the registered key");
  { bool v; int rr = pkrBenchLogin(rpBad, id, pub, &v, nullptr);
    Serial.printf("[PKR] same ID offered by evil.example: %02X %s\n", rr, favilla::pkr_res_name(rr));
    PKR_CHECK(rr == 0xE4, "another site cannot use this credential (tag refused on the G0)"); }
  { uint8_t f[34]; memcpy(f, id, 34); f[33] ^= 1; bool v; int rr = pkrBenchLogin(rp, f, pub, &v, nullptr);
    PKR_CHECK(rr == 0xE4, "a forged ID is refused"); }
  r = favilla::pkr_register(rp, id2, pub2, nullptr);
  PKR_CHECK(r == 0 && memcmp(id, id2, 34) != 0 && memcmp(pub, pub2, 65) != 0, "a second registration on the same site is a different credential");
  { uint8_t r1; uint16_t w1; favilla::pkr_scrub(&r1, &w1); }
  Serial.printf("[PKR] %d/%d passed\n", pass, total);
  Serial.printf("[PKR] VERDICT: %s\n", pass == total ? "restorable passkeys work end to end on silicon (check 6). Saved the first credential: wipe, restore from the same words, then run pk again (check 3)"
                                                     : "see the FAIL lines");
  #undef PKR_CHECK
  Serial.println("========== [PKR end] ==========");
}
#endif

// ── Watchdog breadcrumb (31 Oct 2026) ──────────────────────────────────────
// The panic print goes to UART0 (the USB port is TinyUSB's on the FIDO build),
// so the IDF's own report is invisible. The watchdog ISR calls this hook just
// before it restarts the KEY; it records what was stuck in RTC memory, which
// survives a software reset (not a power loss), and the next boot logs it.
struct WdtCrumb { uint32_t magic; uint32_t count; uint32_t upMs; int32_t state; char i2c[16]; char disp[16]; char cpu1[16]; };
RTC_NOINIT_ATTR static WdtCrumb g_wdtCrumb;
static const uint32_t WDT_CRUMB_MAGIC = 0xFA11D06Bu;
static void wdtCopyName(char dst[16], TaskHandle_t h){
  const char* n = h ? pcTaskGetName(h) : "-";
  int i = 0; for(; n && n[i] && i < 15; i++) dst[i] = n[i]; dst[i] = 0;
}
extern "C" void esp_task_wdt_isr_user_handler(void){
  if(g_wdtCrumb.magic != WDT_CRUMB_MAGIC){ g_wdtCrumb.magic = WDT_CRUMB_MAGIC; g_wdtCrumb.count = 0; }
  g_wdtCrumb.count++;
  g_wdtCrumb.upMs = (uint32_t)(esp_timer_get_time() / 1000);
  g_wdtCrumb.state = (int32_t)currentState;
  wdtCopyName(g_wdtCrumb.i2c,  i2cMutex  ? xSemaphoreGetMutexHolderFromISR(i2cMutex)  : nullptr);
  wdtCopyName(g_wdtCrumb.disp, dispMutex ? xSemaphoreGetMutexHolderFromISR(dispMutex) : nullptr);
  wdtCopyName(g_wdtCrumb.cpu1, xTaskGetCurrentTaskHandleForCore(1));
}
// fromBoot = the boot-time call; false = the `wdt last` serial command, so the
// report can be read after a restart even when the serial monitor missed the boot.
static void wdtReportLastRestart(bool fromBoot = true){
  esp_reset_reason_t rr = esp_reset_reason();   // stays the same for the whole life
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_VCHAN)
  // 25 Nov 2026 (#74): the same report for the channel's WDT request, taken
  // before a power-on clears the crumb
  if(fromBoot) vchan::setWdt((uint8_t)rr, g_wdtCrumb.magic == WDT_CRUMB_MAGIC, g_wdtCrumb.count, g_wdtCrumb.upMs,
                             g_wdtCrumb.state, g_wdtCrumb.i2c, g_wdtCrumb.disp, g_wdtCrumb.cpu1);
#endif
  LOG_BOOT("[BOOT] reset reason %d (%s)\n", (int)rr,
           rr == ESP_RST_POWERON ? "power on" : rr == ESP_RST_SW ? "software restart" : rr == ESP_RST_PANIC ? "panic" :
           rr == ESP_RST_TASK_WDT ? "WATCHDOG: main loop stuck" : rr == ESP_RST_INT_WDT ? "interrupt watchdog" :
           rr == ESP_RST_DEEPSLEEP ? "wake from sleep" : rr == ESP_RST_BROWNOUT ? "brownout" : "other");
  if(rr == ESP_RST_TASK_WDT && g_wdtCrumb.magic == WDT_CRUMB_MAGIC){
    LOG_BOOT("[WDT] the KEY restarted itself: main loop stuck 60 s at uptime %lu s, state %ld | I2C lock held by '%s', display lock by '%s', CPU1 running '%s' | watchdog restarts since power on: %lu\n",
             (unsigned long)(g_wdtCrumb.upMs / 1000), (long)g_wdtCrumb.state, g_wdtCrumb.i2c, g_wdtCrumb.disp, g_wdtCrumb.cpu1,
             (unsigned long)g_wdtCrumb.count);
  } else if(rr == ESP_RST_POWERON){
    if(fromBoot) g_wdtCrumb.magic = 0;   // a power cycle starts the count again
  } else if(!fromBoot && g_wdtCrumb.magic == WDT_CRUMB_MAGIC){
    LOG_BOOT("[WDT] earlier in this power-on: %lu watchdog restart(s), the last stuck at uptime %lu s, state %ld, I2C lock '%s'\n",
             (unsigned long)g_wdtCrumb.count, (unsigned long)(g_wdtCrumb.upMs / 1000), (long)g_wdtCrumb.state, g_wdtCrumb.i2c);
  }
}
#ifdef FAVILLA_BENCH_PROBES
// `bench hang`: reproduce the 31 Oct freeze. A helper task takes the I2C lock
// and never gives it back; the main loop then blocks on it. Expect a restart
// about 60 s later and a [WDT] line naming 'benchHang' as the I2C holder.
static void benchHangTask(void*){ I2C_LOCK(); for(;;) vTaskDelay(pdMS_TO_TICKS(1000)); }
#endif

void handleSerialInput(){
  while(CON_AVAILABLE()){
    char c=(char)CON_READ();
    if(c=='\n'||c=='\r'){
      serialBuf.trim(); if(!serialBuf.length()) continue;

      // ── Attestation commands — the manufacturing station's ATT card drives
      // these over USB serial (attest_station.py), so they stay in production:
      //   attest status     — is the SE attestation key present? (+ chip MAC)
      //   attest provision  — generate the on-chip P-256 key (one-shot; refuses
      //                       when present, so it cannot be re-run in the field)
      //   attest selftest   — sign the fixed test vector, print pubkey+sig hex
      //   attest verify     — run the on-device QR flow (bench convenience)
      // None of them export anything secret: the key never leaves the SE.
      // `wdt last`: why this life started, and what the watchdog last caught
      // (read-only; works on every build). 31 Oct 2026.
      if(serialBuf.startsWith("wdt last")){ wdtReportLastRestart(false); serialBuf=""; continue; }
      if(serialBuf.startsWith("attest")){
        String a=serialBuf.substring(6); a.trim();
        if(a=="status"){
          Serial.printf("[attest] key present: %s\n", favilla::se_attest_exists() ? "YES" : "no");
          { uint8_t m[6]; esp_efuse_mac_get_default(m);   // registry metadata — no esptool reset needed
            Serial.printf("[attest] mac: %02x:%02x:%02x:%02x:%02x:%02x\n", m[0],m[1],m[2],m[3],m[4],m[5]); }
        } else if(a=="provision"){
          if(favilla::se_attest_exists()){
            Serial.println("[attest] already provisioned — refusing (key is permanent)");
          } else {
            Serial.println("[attest] provisioning on-chip P-256 key...");
            bool ok = favilla::se_attest_provision();
            Serial.printf("[attest] provision %s\n", ok ? "OK" : "FAILED");
          }
        } else if(a=="selftest"){
          if(!favilla::se_attest_exists()){
            Serial.println("[attest] no key — run `attest provision` first");
          } else {
            favilla::se_attest_selftest();
          }
        } else if(a=="verify"){
          // Run the full on-device QR flow: scan a FAVC1 challenge from the
          // verify page, SE-sign it, and show the FAVR1 answer QR.
          Serial.println("[attest] starting QR verify flow (BACK to cancel)");
          runAttestFlow();
          nextState=ST_MENU;
        } else {
          Serial.println("[attest] usage: attest status | provision | selftest | verify");
        }
        serialBuf=""; continue;
      }
#ifdef FAVILLA_RELEASE
      // 22 Nov 2026 (audit #58 item 2): a release image takes only the
      // manufacturing commands above (attest, read-only wdt last). Everything
      // below (fido wipe, nostrconnect://, ml off/delay/sens, fido bootloader,
      // vault status ...) changed state from any USB host with no press on the
      // KEY. They are bench and development tools; refuse them here.
      Serial.println("[console] release image: only attest status|provision|selftest|verify and wdt last");
      serialBuf=""; continue;
#endif

#ifdef FAVILLA_BENCH_PROBES
      // 15 Oct 2026: every serial bench probe below is compiled ONLY into the
      // bench env (pio run -e favilla_key_bench). The default and release
      // builds contain none of them: no serial command can wipe, tamper,
      // burn PIN attempts or poke the SE/G0 on a shipped KEY.
      // ── Sealed Bitcoin state bench commands (TEMPORARY — strip before ship) ─
      //   bst status   — is there a sealed blob in nvs_sec, and how big
      //   bst tamper   — flip ONE byte of the ciphertext (offset printed). Next
      //                  BTC life must show "Bitcoin data tampered - reset" and
      //                  log [bst] SEALED STATE REFUSED. Run from a NOSTR life:
      //                  that is exactly the attacker this defends against.
      //   bst wipe     — delete the blob (simulates a hostile erase; next BTC
      //                  life starts empty via the migration path, no refusal)
      // Serial-only, no PIN: this is a bench probe for the tamper test, not a
      // user feature. Nothing here can READ the plaintext — there is no key.
      // ── BENCH PROBES for the brick guard (24 Sep 2026) — strip before ship ──
      //   g0 wipekeys-raw     WIPEKEYS with the relay never pumped: expect ERROR, wallet still works
      //   se pinlock <n>      n wrong verifies straight at the daily PIN object, bypassing the counters
      //   pin fails <n>       set the software send counter (9 = PIN LOCKED at next boot / PIN screen)
      //   recover wipe        run the PIN-less recovery wipe now (G0 WIPEALL over K_RECOVER, then NVS) - for a
      //                       half-provisioned chip that onboarding cannot clear. Ends on the restart screen.
      // ── v5.1 BENCH PROBES (15 Oct 2026) — strip before ship ──
      //   se anondel spend    anonymous DeleteSecureObject on THIS generation's spend PIN:
      //                       v5.1 expects REFUSED. (On a pre-v5.1 wallet it would succeed
      //                       and strand the seed: run it only on a v5.1 test wallet.)
      //   g0 sessiontest      the G0 opens its own session and fetches the Nostr scalar:
      //                       before any PIN after a battery pull, expect FAIL (Door 1 locked)
      // ── RCE SIM (19 Oct 2026) — strip before ship ──
      //   rce run             steps 1-6 of the finding-3/4 attack chain (see rce_sim.h)
      //   rce dec <spendpin>  step 7: spend-PIN DEC of the seed wrap key; locks the wallet after
      //   bench hang          hold the I2C lock in another task so the main loop blocks: the
      //                       watchdog must restart the KEY in ~60 s and log [WDT] (31 Oct 2026)
      //   bench panic         abort() on purpose: with the coredump partition gone the
      //                       device must log the panic and reboot cleanly (19 Oct 2026)
      //   se ecgate           passkey door bench check 1 (29 Oct 2026): does the SE enforce the
      //                       PCR rule on a P-256 SIGN key? Throwaway objects only; closes any
      //                       open PIN session. Look for "[ECGATE] VERDICT".
      //   se ecfill           passkey door bench check 2: how many passkey-shaped P-256 keys fit.
      //                       Fills to the SE's limit (cap 200), then deletes them all.
      //   se ectime           passkey door bench check 4: SE-side timing of 10 passkey logins.
#ifdef FAVILLA_FIDO_PROBE
      //   fido status         passkey door step 1: HID ready, packets in/out, getInfo count
      if(serialBuf.startsWith("fido status")){ fido::status(); serialBuf=""; continue; }
      if(serialBuf == "pm"){ pmCensusPrint(); serialBuf=""; continue; }   // 9w: the power census
      // 11gi: `status`, one block a bench log can quote (read-only, no secrets).
      if(serialBuf == "status"){
        uint8_t stp = 0, stt = 0; g0_selftest_counts(&stp, &stt);
        static const char* doorName[] = {"none", "NOSTR", "BITCOIN", "VAULT"};
        Serial.printf("[STATUS] drop %s, up %lu s, reset reason %d\n", FAVILLA_BENCH_DROP, (unsigned long)(millis() / 1000), (int)esp_reset_reason());
        Serial.printf("[STATUS] life: door %s%s, mode %d%s%s, %s\n",
                      (g_doorChoice >= 0 && g_doorChoice <= 3) ? doorName[g_doorChoice] : "?",
                      g_nostrBtLife ? " (Bluetooth)" : "", (int)deviceMode,
                      g_airgapLife ? ", air-gap" : "", g_btLife ? ", Bluetooth up" : "",
                      wallet.unlocked ? "unlocked" : "locked");
        Serial.printf("[STATUS] G0: self-test v%u %u/%u, readout lock %s\n", g0_selftest_ver(), stp, stt,
                      g_g0Rdp == 0 ? "unknown" : g_g0Rdp == 0xCC ? "level 2" : g_g0Rdp == 0xAA ? "none (dev unit)" : "level 1");
        Serial.printf("[STATUS] boot RAM scrub: %s (internal %u B, PSRAM %u B, bad %u, %lu ms)\n",
                      g_scrubOk ? "ok" : (g_scrubSkippedForTest ? "SKIPPED (test)" : "FAILED"),
                      (unsigned)g_scrubInt, (unsigned)g_scrubPs, (unsigned)g_scrubBad, (unsigned long)g_scrubMs);
        Serial.printf("[STATUS] reading limit %s: %d per 10 min per app\n", g_readLimitOn ? "on" : "off", READ_BURST_MAX);
        for(int i = 0; i < READ_METERS; i++) if(g_rm[i].who[0])
          Serial.printf("[STATUS]   %.16s: %u read%s%s\n", g_rm[i].who, (unsigned)g_rm[i].n,
                        rmLive(g_rm[i].freeUntil) ? ", allowed (no count)" : "", rmLive(g_rm[i].shutUntil) ? ", SHUT OUT" : "");
        Serial.printf("[STATUS] heap: internal free %u, largest %u, PSRAM free %u\n",
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
        printTaskStacks();   // 11gs
        serialBuf=""; continue;
      }
      //   fido wipe           forget every bench passkey (NVS index + SE keys)
      if(serialBuf.startsWith("fido wipe")){ fido::wipe(); serialBuf=""; continue; }
      //   kbd status          phase 4 (3 Nov 2026): the keyboard interface, mounted, reports sent
      if(serialBuf.startsWith("kbd status")){ kbd::status(); serialBuf=""; continue; }
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_VCHAN)
      //   vchan status        phase 5 probe (4 Nov 2026): the Favilla channel interface, endpoints, pings
      if(serialBuf.startsWith("vchan status")){ vchan::status(); serialBuf=""; continue; }
#endif
#ifdef FAVILLA_BENCH_PROBES
      //   kbd test            bench only: after 5 s, types a FIXED test string (never a stored
      //                       password) into whatever field has focus, to check the keyboard,
      //                       the US layout and that FIDO still works next to it. Then the
      //                       layout check on a string with characters the KEY refuses.
      if(serialBuf.startsWith("kbd test")){
        static const char T[] = "Favilla test 0123456789 !$%^&*()-_=+[]{};:,.<>/? @#~|\\\"' `";
        Serial.println("[KBD] test: click into a text field now - typing in 5 s");
        for(int i = 5; i > 0; i--){ Serial.printf("[KBD] %d\n", i); delay(1000); esp_task_wdt_reset(); }
        char bad[24]; uint32_t t0 = millis();
        int r = kbd::type(T, strlen(T), bad, sizeof bad);
        Serial.printf("[KBD] test: result %d, %u characters in %lu ms. Expected on a US host:\n[KBD]   %s\n", r, (unsigned)strlen(T), (unsigned long)(millis() - t0), T);
        static const char U[] = "caf\xC3\xA9\x01pass";
        r = kbd::untypable(U, strlen(U), bad, sizeof bad);
        Serial.printf("[KBD] layout check on a string with a UTF-8 letter and a control byte: %d refused [%s] (expect 2: '?' for the UTF-8 letter and the control byte) - nothing typed\n", r, bad);
        kbd::status();
        serialBuf=""; continue;
      }
#endif
#ifdef FAVILLA_PK_RESTORABLE
      //   vault status   relay backup state. #131: backup and restore run in VAULT mode only (its menu, or the app)
      if(serialBuf.startsWith("vault ")){
        uint8_t p[32], c[8]; bool k = vbKeysLoad(p, c); uint32_t lt = 0; uint16_t ln = 0; bool hl = vbLastLoad(&lt, &ln);
        bool v; { I2C_LOCK(); v = favilla::se_vpub_present(); I2C_UNLOCK(); }
        if(serialBuf.startsWith("vault status")){
          Serial.printf("[VAULT] key %s", k ? "" : "MISSING"); if(k){ for(int i = 0; i < 32; i++) Serial.printf("%02x", p[i]); }
          Serial.printf(" | old daily-PIN copy %s | G0 v31 %s | passkeys %d passwords %d (%d of %d) | dirty %d | restore pending %d | last backup %lu (%u records) | relay %s | opens left this sitting %d (-1 = none used yet) | heap %u internal largest %u\n",
                        v ? "still there (deleted at a daily unlock)" : "none", g0_vsignv_present() ? "yes" : "no", favilla::rk_count(), favilla::rk_pw_count(), favilla::rk_count_all(), favilla::RK_MAX, (int)favilla::rk_dirty(), (int)vbRestorePending(),
                        (unsigned long)(hl ? lt : 0), (unsigned)ln, favilla::VB_RELAY, favilla::rk_open_left(), (unsigned)ESP.getFreeHeap(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        } else if(serialBuf.startsWith("vault backup")){
          Serial.println("[VAULT] backup and restore are in VAULT mode only (issue #131): VAULT menu > Backup, or the Favilla app");
        }
#ifdef FAVILLA_BENCH_PROBES
        // Bench (P5 = C+ check, 2 Nov 2026): "vault opens N" opens the first
        // record N times, dropping the RAM cache before each so every one
        // reaches the G0 and spends an OPEN. Expect 32 ok, then 0xE7 (budget)
        // until a PIN entered on the KEY starts a new sitting (at most 4 per
        // power-on life). Opens nothing a sign-in could not.
        else if(serialBuf.startsWith("vault opens")){
          int want = serialBuf.substring(11).toInt(); if(want < 1) want = 1; if(want > 40) want = 40;
          if(favilla::rk_count() < 1){ Serial.println("[VAULT] opens: no records on this KEY"); }
          else {
            int ok = 0, fail = 0, firstFail = -1, firstErr = 0;
            for(int i = 0; i < want; i++){
              favilla::rk_forget_cache();
              favilla::RkAcct a; int e; { g0_window_batch_begin(); e = favilla::rk_at(0, &a); g0_window_batch_end(); }
              mbedtls_platform_zeroize(&a, sizeof a);
              if(e == 0) ok++; else { fail++; if(firstFail < 0){ firstFail = i + 1; firstErr = e; } }
              esp_task_wdt_reset();
            }
            favilla::rk_forget_cache();
            Serial.printf("[VAULT] opens: %d asked, %d opened, %d refused (first refusal at #%d: %s) | G0 result 0x%02X | opens left this sitting %d\n",
                          want, ok, fail, firstFail, firstFail < 0 ? "-" : favilla::rk_err_name(firstErr), favilla::rk_last_res(), favilla::rk_open_left());
          }
        }
#endif
#ifdef FAVILLA_BENCH_PROBES
        // Bench (phase 4 stage 1, 3 Nov 2026): password entries before the
        // PASSWORDS screens exist. pwadd seals one (SEAL + a TAG: about 15 new
        // sites per sitting until the G0 v15 import window is wired), pwls lists
        // slots without opening anything, pwshow opens one (one OPEN) and prints
        // its fields with the password's LENGTH only, pwdel deletes one.
        else if(serialBuf.startsWith("vault pwadd ")){
          String a = serialBuf.substring(12); a.trim();
          int s1 = a.indexOf(' '), s2 = s1 < 0 ? -1 : a.indexOf(' ', s1 + 1);
          if(s1 < 1 || s2 < 0){ Serial.println("[VAULT] pwadd: vault pwadd <site> <username> <password>"); }
          else {
            favilla::RkPass* e = (favilla::RkPass*)vbAlloc(sizeof(favilla::RkPass));
            if(!e) Serial.println("[VAULT] pwadd: no memory");
            else {
              memset(e, 0, sizeof *e); e->slot = -1;
              String site = a.substring(0, s1), user = a.substring(s1 + 1, s2), pw = a.substring(s2 + 1);
              strlcpy(e->site, site.c_str(), sizeof e->site); strlcpy(e->user, user.c_str(), sizeof e->user); strlcpy(e->pass, pw.c_str(), sizeof e->pass);
              pw = String(); a = String(); serialBuf = String("vault ");   // drop the clear copies we hold
              int slot = -1, r; { g0_window_batch_begin(); r = favilla::rk_pw_save(e, &slot); g0_window_batch_end(); }
              favilla::rk_pw_wipe(e); free(e);
              Serial.printf("[VAULT] pwadd: %s (slot %d) | %d passwords, %d passkeys, %d of %d records | G0 result 0x%02X %s\n", favilla::rk_err_name(r), slot,
                            favilla::rk_pw_count(), favilla::rk_count(), favilla::rk_count_all(), favilla::RK_MAX, favilla::rk_last_res(), r ? favilla::rk_hint() : "");
            }
          }
        } else if(serialBuf.startsWith("vault size")){
          vaultSizeReport();   // 11dr: also from the VAULT life
        } else if(serialBuf.startsWith("vault unfill")){
          vaultUnfill();       // 11dr bench: only the "fill-" test entries
        } else if(serialBuf.startsWith("vault pwls")){
          int n = favilla::rk_pw_count();
          Serial.printf("[VAULT] pwls: %d passwords, %d passkeys, %d of %d records. Password slots:", n, favilla::rk_count(), favilla::rk_count_all(), favilla::RK_MAX);
          for(int i = 0; i < n; i++) Serial.printf(" %d", favilla::rk_pw_slot_at(i));
          Serial.println();
        } else if(serialBuf.startsWith("vault pwlist")){
          // v15 (LABEL): every entry's site and username, no OPENs. One summary
          // line for the batch, then one line per entry (bench only).
          int n = favilla::rk_pw_count(), got = 0, err = 0, firstErr = 0; uint32_t t0 = millis();
          favilla::RkLabel* L = (favilla::RkLabel*)vbAlloc(sizeof(favilla::RkLabel));
          if(!L){ Serial.println("[VAULT] pwlist: no memory"); }
          else {
            for(int i = 0; i < n; i++){
              int r; { g0_window_batch_begin(); r = favilla::rk_pw_label(i, L); g0_window_batch_end(); }
              if(r == 0){ got++; Serial.printf("[VAULT]   %d: slot %d | %s | %s\n", i, L->slot, L->site, L->user[0] ? L->user : "-"); }
              else { err++; if(!firstErr) firstErr = r; }
              esp_task_wdt_reset();
            }
            free(L);
            Serial.printf("[VAULT] LABEL batch: %d entries, %d listed, %d refused (%s) | G0 result 0x%02X %s | labels left this life %d | opens left this sitting %d | %lu ms\n",
                          n, got, err, err ? favilla::rk_err_name(firstErr) : "-", favilla::rk_last_res(), err ? favilla::rk_hint() : "", favilla::rk_label_left(), favilla::rk_open_left(), (unsigned long)(millis() - t0));
          }
        } else if(serialBuf.startsWith("vault pwshow ")){
          int i = serialBuf.substring(13).toInt();
          favilla::RkPass* e = (favilla::RkPass*)vbAlloc(sizeof(favilla::RkPass));
          if(e){
            int r; { g0_window_batch_begin(); r = favilla::rk_pw_open(i, e); g0_window_batch_end(); }
            if(r == 0) Serial.printf("[VAULT] pwshow %d: slot %d | site %s | username %s | password %u characters | note %s | created %lu updated %lu | opens left %d\n",
                                     i, e->slot, e->site, e->user, (unsigned)strlen(e->pass), e->note[0] ? e->note : "-", (unsigned long)e->created, (unsigned long)e->updated, favilla::rk_open_left());
            else Serial.printf("[VAULT] pwshow %d: %s | G0 result 0x%02X %s\n", i, favilla::rk_err_name(r), favilla::rk_last_res(), favilla::rk_hint());
            favilla::rk_pw_wipe(e); free(e);
          }
        } else if(serialBuf.startsWith("vault pwdel ")){
          int s = favilla::rk_pw_slot_at(serialBuf.substring(12).toInt()), r = s;
          if(s >= 0){ g0_window_batch_begin(); r = favilla::rk_delete(s); g0_window_batch_end(); }
          Serial.printf("[VAULT] pwdel: slot %d, %s | %d passwords left\n", s, favilla::rk_err_name(r), favilla::rk_pw_count());
        }
#endif
        else if(serialBuf.startsWith("vault restore")){
          Serial.println("[VAULT] backup and restore are in VAULT mode only (issue #131): VAULT menu > Backup, or the Favilla app");
        }
        // Bench 2 Nov 2026: two commands in a row set nextState = currentState = 99,
        // a state no screen handles, and the KEY stopped responding. Only redraw
        // from a real screen.
        if(currentState != (DeviceState)99){ nextState = currentState; currentState = (DeviceState)99; }
        serialBuf=""; continue;
      }
#endif
      //   fido bootloader     reboot into the ROM loader on the USB-Serial/JTAG port (the
      //                       Forge's normal flashing port). 30 Oct 2026: the OTG route
      //                       stranded a secure-boot unit, see restartToUsjLoader().
      if(serialBuf.startsWith("fido bootloader")){
        fido::restartToUsjLoader();   // never returns
      }
#endif
      //   se ecimport         restorable passkeys bench check 2 (30 Oct 2026): does the SE accept
      //                       an IMPORTED P-256 key, sign with it, delete it? Throwaway object only.
      //   se ecoverwrite      bench check 2b: does the SE take a new key written over an
      //                       existing key object (no delete)? Throwaway object only.
      //   se ecprivonly       bench check 2d: does the SE take a private key alone and give
      //                       back its public key (option B with no curve code on the G0)?
      //   se ecrecover        bench check 2e: recover the public key from two SE signatures
      //                       (registration with private-only keys). Throwaway object only.
      //   pk test / pk again / pk scrub   restorable passkeys bench (30 Oct 2026, checks 6 and 3):
      //                       G0 PKSIGN + PKSCRUB on silicon. NOSTR life, KEY unlocked.
#if defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_BENCH_PROBES)
      if(serialBuf.startsWith("pk ")){
        pkrBench(serialBuf.substring(3));
        serialBuf=""; continue;
      }
#endif
      if(serialBuf.startsWith("se ecrecover")){
        I2C_LOCK();
        favilla::se_bench_ec_recover_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ecprivonly")){
        I2C_LOCK();
        favilla::se_bench_ec_privonly_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ecoverwrite")){
        I2C_LOCK();
        favilla::se_bench_ec_overwrite_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ecimport")){
        I2C_LOCK();
        favilla::se_bench_ec_import_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ectime")){
        I2C_LOCK();
        favilla::se_bench_ec_time_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ecfill")){
        I2C_LOCK();
        favilla::se_bench_ec_fill_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se ecgate")){
        I2C_LOCK();
        favilla::se_bench_ec_gate_probe();
        I2C_UNLOCK();
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("bench hang")){
        Serial.println("[BENCH] holding the I2C lock in another task - the main loop will block; expect a watchdog restart in about 60 s");
        Serial.flush(); delay(50);
        xTaskCreatePinnedToCore(benchHangTask, "benchHang", 2048, nullptr, 1, nullptr, 0);
        delay(200);
        I2C_LOCK();   // blocks for good: the helper never gives it back
        I2C_UNLOCK();
      }
      if(serialBuf.startsWith("bench panic")){
        Serial.println("[BENCH] forcing a panic (abort) - expect a clean reboot and no core dump written");
        Serial.flush(); delay(50);
        abort();
      }
      // ── Emberwill bench (28 Oct 2026): `em help` - see ember_bench.inc ──
#ifdef FAVILLA_EMBERWILL
      if(serialBuf == "em" || serialBuf.startsWith("em ")){ emberBenchSerial(serialBuf); serialBuf=""; continue; }
#endif
      if(serialBuf.startsWith("rce run")){ rceRunChain_serial(); serialBuf=""; continue; }
      if(serialBuf.startsWith("rce dec")){
        String a = serialBuf.substring(7); a.trim();
        rceRunDec_serial(a.c_str());
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se anondel spend")){
        I2C_LOCK();
        bool gone = favilla::se_bench_anon_delete(favilla::SE_OBJ_PIN_SPEND);
        I2C_UNLOCK();
        Serial.printf("[SE-BENCH] anonymous delete of spend PIN 0x%08lX: %s\n", (unsigned long)favilla::SE_OBJ_PIN_SPEND,
                      gone ? "SUCCEEDED - PIN RESET POSSIBLE, v5.1 policy NOT in effect" : "REFUSED (v5.1 policy holds)");
        serialBuf=""; continue;
      }
#ifdef FAVILLA_BENCH_PROBES
      if(serialBuf.startsWith("i2c scan")){   // first boards (g0/u3/FIRST_BOARD.md): every chip on the shared bus, by name
        static const struct { uint8_t a; const char* n; } CH[] = { {0x18,"LIS2DW12 motion"}, {0x20,"TCA9554 expander"}, {0x40,"INA232 battery meter"}, {0x42,"signer"}, {0x48,"SE051"}, {0x5A,"DRV2605 motor"} };
        int ok = 0;
        I2C_LOCK();
        for(const auto& c : CH){ Wire.beginTransmission(c.a); const bool y = Wire.endTransmission() == 0; ok += y; Serial.printf("[I2C] 0x%02X %s: %s\n", c.a, c.n, y ? "answers" : "NO ANSWER"); }
        I2C_UNLOCK();
        Serial.printf("[I2C] scan: %d of 6, %s\n", ok, ok == 6 ? "PASS" : "FAIL");
        serialBuf=""; continue;
      }
#endif
      if(serialBuf.startsWith("press ")){ pressBenchSerial(serialBuf); serialBuf=""; continue; }   // U375 first board: press pins, press test
      if(serialBuf.startsWith("g0 sessiontest")){
        I2C_LOCK();
        bool ok = g0_session_test();
        I2C_UNLOCK();
        Serial.printf("[G0-BENCH] session test: %s\n", ok ? "PASS (scalar readable)" : "FAIL (scalar not readable)");
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("recover wipe")){
        Serial.println("[RECOVER-BENCH] running the recovery wipe (G0 WIPEALL + G0 keys + NVS)");
        recoveryWipeAndHalt();   // never returns
      }
      if(serialBuf.startsWith("g0 wipekeys-raw")){
        I2C_LOCK();
        uint8_t st = g0_bench_raw_cmd(G0_CMD_WIPEKEYS, 6000);
        I2C_UNLOCK();
        Serial.printf("[G0-BENCH] gate %s\n", (st == G0_ST_ERROR) ? "HELD (keys kept)" : (st == G0_ST_IDLE) ? "DID NOT HOLD - keys erased" : "inconclusive (stranded relay frame reset)");
        serialBuf=""; continue;
      }
      if(serialBuf.startsWith("se pinlock")){
        // usage: se pinlock <n> [wrongpin]   (default wrong PIN 191919 - use one that is NOT this wallet's)
        String a = serialBuf.substring(10); a.trim();
        int sp = a.indexOf(' ');
        int n = (sp < 0 ? a : a.substring(0, sp)).toInt(); if(n < 1) n = 1; if(n > 12) n = 12;
        String wrong = (sp < 0) ? String("191919") : a.substring(sp + 1); wrong.trim();
        if(wrong.length() != (size_t)PIN_NEW_LEN){ Serial.println("[SE-BENCH] wrong PIN must be 6 digits"); serialBuf=""; continue; }
        favilla::se_pin_session_close();   // the idempotent open would otherwise reuse a live session
        Serial.printf("[SE-BENCH] sending %d WRONG verifies (%s) at 0x70000003, software counters untouched\n", n, wrong.c_str());
        for(int i=0;i<n;i++){
          I2C_LOCK();
          bool ok = favilla::se_pin_session_open_obj(favilla::SE_OBJ_PIN_DAILY, wrong.c_str());
          if(ok) favilla::se_pin_session_close();
          I2C_UNLOCK();
          Serial.printf("[SE-BENCH]   attempt %d: %s\n", i+1, ok ? "OPENED (that PIN is real?!)" : "refused");
          delay(50);
        }
        serialBuf=""; continue;
      }
#ifdef FAVILLA_BENCH_PROBES
      // 23 Nov 2026 (#57): coin memory proof. "cm lie N": the next PSBT's input N
      // claims 1000 sats less (a lying wallet). "cm off" cancels.
      if(serialBuf.startsWith("cm ")){ cmBenchSerial(serialBuf); serialBuf=""; continue; }
      // 17 Dec 2026 (#87): latest-copy table. "fresh test" = can the SE table be
      // read/written now; "fresh snap" (Bitcoin life) keeps a copy of the saved
      // settings and coin memory; "fresh rollback" (any life) writes it back, as
      // a Nostr-life attacker would; "fresh drop" deletes the live copies.
      if(serialBuf.startsWith("fresh")){ freshBenchSerial(serialBuf); serialBuf=""; continue; }
#endif
      if(serialBuf.startsWith("pin fails")){
        int n = serialBuf.substring(9).toInt(); if(n < 0) n = 0; if(n > PIN_ATTEMPT_MAX) n = PIN_ATTEMPT_MAX;
        pinFailCount = n; pinLockoutSecs = 0; pinLockoutActive = false; pinSaveFailState();
        Serial.printf("[PIN-BENCH] pinFails=%d saved (send budget %s)\n", n, pinSendBudgetSpent() ? "SPENT - PIN LOCKED at next PIN screen/boot" : "open");
        serialBuf=""; continue;
      }
      // 11fk (issue #77): `mem scan <words>`, a throwaway seed's residue anywhere in RAM (memscan.h)
      if(serialBuf.startsWith("mem scan")){
        static char ms[24 * 9 + 8]; snprintf(ms, sizeof ms, "%s", serialBuf.c_str() + 8);
        for(unsigned i = 0; i < serialBuf.length(); i++) serialBuf.setCharAt(i, ' ');   // the typed words leave the String's buffer
        serialBuf = "";
        { char* t = ms; while(*t == ' ') t++; memScanSerial(t); }
        fav_wipe(ms, sizeof ms);
        continue;
      }
      if(serialBuf.startsWith("bst")){
        String a=serialBuf.substring(3); a.trim();
        Preferences p;
        if(a=="status"){
          size_t len=0;
          if(p.begin("btcstate", true, NVSPART_SEC)){ len=p.getBytesLength("blob"); p.end(); }
          Serial.printf("[bst] nvs_sec/btcstate/blob: %s (%u bytes)\n", len ? "present" : "absent", (unsigned)len);
        } else if(a=="tamper"){
          static uint8_t* buf=nullptr; if(!buf) buf=(uint8_t*)ps_malloc(8192);
          size_t len=0;
          if(buf && p.begin("btcstate", false, NVSPART_SEC)){
            len=p.getBytesLength("blob");
            if(len>=40 && len<=8192){
              p.getBytes("blob", buf, len);
              size_t off = 16 + (len-16-16)/2;          // middle of the ciphertext
              buf[off]^=0x01;
              size_t w=p.putBytes("blob", buf, len);
              Serial.printf("[bst] tampered byte %u of %u (%s)\n", (unsigned)off, (unsigned)len, w==len ? "written" : "WRITE FAILED");
            } else Serial.printf("[bst] no blob to tamper (%u bytes)\n", (unsigned)len);
            p.end();
          } else Serial.println("[bst] nvs_sec open failed");
        } else if(a=="wipe"){
          if(p.begin("btcstate", false, NVSPART_SEC)){ p.clear(); p.end(); Serial.println("[bst] blob deleted"); }
        } else {
          Serial.println("[bst] usage: bst status | tamper | wipe");
        }
        serialBuf=""; continue;
      }

#endif  // FAVILLA_BENCH_PROBES

      // ── Motion auto-lock bench commands (strip/keep as you like) ──────────
      //   ml on / ml off       — enable/disable feature (persisted)
      //   ml delay <seconds>    — stillness time before arming (persisted)
      //   ml sens <0-10>        — sensitivity dial, 10=touchiest (persisted)
      //   ml status             — print current state + settings
      if(serialBuf.startsWith("ml ")){
        String a=serialBuf.substring(3); a.trim();
        if(a=="on"){ accel.featureEnabled=true; saveMotionLock();
          if(wallet.unlocked) accel.motionOnUnlock();
          Serial.println("[ml] enabled"); }
        else if(a=="off"){ accel.featureEnabled=false; accel.motionOnLock(); saveMotionLock();
          Serial.println("[ml] disabled"); }
        else if(a.startsWith("delay ")){ accel.armDelayMs=(uint32_t)a.substring(6).toInt()*1000UL;
          saveMotionLock(); Serial.printf("[ml] armDelay=%lums\n",(unsigned long)accel.armDelayMs);
          if(wallet.unlocked&&accel.featureEnabled) accel.motionOnUnlock(); }
        else if(a.startsWith("sens ")){ accel.sensitivity=(uint8_t)a.substring(5).toInt();
          saveMotionLock(); Serial.printf("[ml] sens=%u thresh=%ld\n",accel.sensitivity,(long)accel.motionThresh); }
        else if(a=="status"){ Serial.printf("[ml] en=%d state=%s delay=%lums sens=%u thresh=%ld unlocked=%d\n",
          (int)accel.featureEnabled, accel.motionStateName(),
          (unsigned long)accel.armDelayMs, accel.sensitivity, (long)accel.motionThresh, (int)wallet.unlocked); }
        else Serial.println("[ml] usage: ml on|off|status | ml delay <sec> | ml sens <0-10>");
        serialBuf=""; continue;
      }

      static String accumulated="";
      if(serialBuf.startsWith("nostrconnect://")) accumulated=serialBuf;
      else if(accumulated.length()>0){accumulated+=serialBuf;serialBuf=accumulated;}
      if(serialBuf.startsWith("nostrconnect://")){
        if(!wallet.exists||!wallet.unlocked){accumulated="";serialBuf="";continue;}
        if(parseNostrConnect(serialBuf.c_str())){
          accumulated="";
          if(newAppAsk(ncSession.name) != 1){ mbedtls_platform_zeroize(ncSession.secret, sizeof ncSession.secret); serialBuf=""; nextState=ST_MENU; dispMenu(); continue; }   // 11jh
          ncSession.active = ncSession.allowed = true; bunkerActive = true;
          webSocket.disconnect();wsInitialised=false;
          webSocket2.disconnect();ws2Initialised=false;delay(200);
          nextState=ST_WAITING_CORACLE;
        }
      }
      serialBuf="";
    } else if(serialBuf.length() < 1024) serialBuf+=c;   // 23 Nov 2026 (#62): a line is capped at 1024 bytes (a long nostrconnect:// still fits), the rest dropped
  }
}
