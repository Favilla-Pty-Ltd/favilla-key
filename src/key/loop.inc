// key/loop.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// loop(): the main loop.

// ══════════════════════════════════════════════════════
// ── CIPHER GAME ─────────────────────────────────────
// ══════════════════════════════════════════════════════

// NIP-17 seal-build dispatch. Encrypts rumor + builds + signs kind 13 seal.
// Called from main loop AND from submenu tick handlers — without the latter,
// DM sign requests received while the user is in a submenu would just sit
// pending until they navigated back out.
void tickSealBuild(){
  if (!(sealBuildPending && sealBuildApproved && !sealBuildReady && !sealBuildFailed)) return;
  pwrBoost();

  unsigned long sbT0 = millis();
  bool ok = false;
  do {
    // Parse recipient pubkey to bytes
    uint8_t their[32];
    if (!fromHex(sealBuildRecipient, their, 32)) break;

    // Both crypto steps (ECDH for the encrypt, Schnorr for the seal signature)
    // run on the isolated signer; no key is loaded on this chip.
    unsigned long sbT1 = millis();
    if (!g0_present()) { Serial.println("[seal-build] G0 signer not present"); break; }

    // Step 1: Encrypt rumor → ciphertext
    uint8_t nonce[32]; if (!favillaRandom(nonce, 32)) { Serial.println("[seal-build] no nonce (SE randomness failed)"); break; }
    String ciphertext = nip44_encrypt_bunker(nullptr, their, sealBuildRumor, nonce);
    unsigned long sbT2 = millis();
    Serial.printf("[seal-build] encrypt: %lu ms\n", sbT2 - sbT1);
    if (ciphertext.length() == 0) break;

    // Step 2: Build seal envelope with random created_at within past 2 days
    time_t nowTs; time(&nowTs);
    uint32_t r; esp_fill_random(&r, 4);
    long sealCreatedAt = (long)nowTs - (long)(r % (2 * 24 * 3600));
    char ourPubHex[65]; toHex(wallet.pub, 32, ourPubHex);

    JsonDocument seal;
    seal["kind"] = 13;
    seal["pubkey"] = ourPubHex;
    seal["created_at"] = sealCreatedAt;
    seal["tags"].to<JsonArray>();
    seal["content"] = ciphertext;

    String sealJson;
    serializeJson(seal, sealJson);

    // Step 3: Compute canonical event id and sign it
    uint8_t sealId[32];
    if (!computeEventId(sealJson.c_str(), sealId)) break;
    unsigned long sbT3 = millis();
    Serial.printf("[seal-build] eventId: %lu ms\n", sbT3 - sbT2);
    uint8_t sigBytes[64];
    // Was an in-RAM schnorr_sign(_k, ...) — the one seal path that signed
    // locally. Now the same G0 SIGN path as every other Nostr signature.
    bool signOk = favilla::se_schnorr_sign(sealId, sigBytes);
    unsigned long sbT4 = millis();
    Serial.printf("[seal-build] schnorr_sign: %lu ms\n", sbT4 - sbT3);
    if (!signOk) break;

    // Step 4: Add id + sig to seal, serialize to result buffer
    char sealIdHex[65]; toHex(sealId, 32, sealIdHex);
    char sigHex[129]; toHex(sigBytes, 64, sigHex);
    seal["id"] = sealIdHex;
    seal["sig"] = sigHex;
    size_t written = serializeJson(seal, sealBuildResult, SEAL_RESULT_SZ);
    if (written == 0 || written >= SEAL_RESULT_SZ) break;
    unsigned long sbT5 = millis();
    Serial.printf("[seal-build] serialize: %lu ms · TOTAL: %lu ms\n", sbT5 - sbT4, sbT5 - sbT0);

    ok = true;
  } while (false);

  pwrIdle();

  if (ok) {
    // Trigger auto-sign-display if we were in auto-approve mode (so user
    // sees a brief "DM signed" confirmation on device).
    //
    // When the user is on a submenu, suppress the visual splash so we
    // don't overwrite their UI — give haptic + buzzer feedback instead.
    // Splash will only play on home screens (main menu / bunker status)
    // where it can cleanly redraw afterwards via the autoSignDoneAt
    // logic in the main loop.
    if (!sealBuildNeedsApproval && pendingAutoSignLabel[0]) {
      bool onHome = (currentState == ST_MENU || currentState == ST_BUNKER_STATUS);
      if (onHome) {
        dispAutoSigning((const char*)pendingAutoSignLabel);
        autoSignDoneAt = millis() + 1500;
      } else {
        // Submenu — non-visual feedback only. buzzerOK() handles both
        // the haptic click and an audio confirmation tone (gated by the
        // user's feedback mode setting).
        buzzerOK();
      }
      pendingAutoSignLabel[0] = 0;
    }
    sealBuildReady = true;
  } else {
    sealBuildFailed = true;
    // Clear approval display if it was up
    pendingApproval = false;
    sealBuildNeedsApproval = false;
  }
}

void loop(){
  esp_task_wdt_reset(); // feed watchdog — prevents freeze lockup
#ifdef FAVILLA_BLE_KBD
  if(g_nostrBtLife) blek::tick();   // 9m: the NOSTR Bluetooth life's advertising (fast, then slow) - the PASSKEY life calls it from its own loop
  if(g_nostrBtLife) ag::nudgeTick();   // 11i: the KEY wakes the app over Bluetooth (path B)
  // 10z+ (Josh, 9 Nov: "after cam it kills ble"): a scan pauses Bluetooth to
  // give the camera its memory (cameraStart, 8t), and only the PASSKEY life's
  // loop started it again. The NOSTR Bluetooth life now does the same: once the
  // camera has been off for 2 s, release it, start Bluetooth, and take the
  // camera's block back once Bluetooth is up.
  if(g_nostrBtLife){
    static bool camBack = true;
    if(blek::s_paused && !cameraRunning && millis() - lastCameraStopMs > 2000){
      cameraRelease(); camReserveRelease("Bluetooth back after the scan");
      camBack = false;
      blek::resumeAfterCamera();
    }
    // 11e: no camera reserve while Bluetooth is up. Bench 9 Nov: taking the
    // 36 KB block after Bluetooth restarted left 9,340 bytes of internal RAM
    // free (largest 7,156), under the NIP-46 floor. The camera does not need
    // it in a Bluetooth life: stopping Bluetooth for the scan hands back 45 KB,
    // and since 11c the camera needs about 17.6 KB of it.
    if(!camBack && blek::s_up){ camBack = true;
      LOG_BOOT("[BT] up again after the scan: internal free %u, largest %u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)); }
  }
#endif
  // 29 Oct 2026 DIAG (strip before ship): report any loop pass that held the
  // main loop long enough for buttons to feel dead (presses are only acted on
  // here). Prints the state the slow pass ran in.
  { static uint32_t lastPass = 0; uint32_t t = millis();
    if (lastPass && t - lastPass > 250) LOG_BOOT("[STALL] loop pass took %lu ms (state %d)\n", (unsigned long)(t - lastPass), (int)currentState);
    lastPass = t; }
  if (!g_loopTaskHandle) g_loopTaskHandle = xTaskGetCurrentTaskHandle();
  pressModeTick();   // U375: Auto or Selective needs the signer's own press once
#ifdef FAVILLA_FIDO_PROBE
  fidoUiTick();   // passkey step 3a: prompt overlay when the FIDO task asks for a press (non-blocking)
#ifdef FAVILLA_PK_RESTORABLE
  vaultAutoTick();   // 2 Nov 2026 (phase 3): relay restore after a restore from words, then backups of changes
#ifdef FAVILLA_PASSKEY_DOOR
  vaultApiTick();    // 3 Nov 2026 (phase 4): the PWA password page's approvals, import PIN and window
#endif
#endif
#endif
  if (g0_antiexfil_faulted()) dispAntiExfilFaultForever();   // 27 Oct 2026: a fault seen on another task halts here, never returns

  // ── Ceremony routing (single choke point) ───────────────────────────────
  // In a ceremony boot the menu does not exist. Boot routes normally (PIN
  // entry etc.), but the FIRST arrival at ST_MENU is replaced by the signing
  // flow, and ANY later arrival (signed-QR exit, BACK, any error path — they
  // all route to ST_MENU) ends the session via ceremonyFinish() (deep sleep).
  // An idle ceiling guarantees the device can never be left in ceremony mode.
  if (g_airgapLife) {
    // 4 Nov 2026: the air-gap life's tripwire, the same check as the Bitcoin
    // session's below. The WiFi driver must never have been initialised.
    static uint32_t lastAgCheck = 0;
    if (millis() - lastAgCheck > 2000) {
      lastAgCheck = millis();
      wifi_mode_t wm = WIFI_MODE_NULL; esp_err_t werr = esp_wifi_get_mode(&wm);
      if (werr != ESP_ERR_WIFI_NOT_INIT) {
        LOG_BOOT("[AIRGAP] RADIO TRIPWIRE: WiFi driver present in an air-gap life (err %s, mode %d) - stopping, restart needed\n", esp_err_to_name(werr), (int)wm);
        WiFi.disconnect(true, true); WiFi.mode(WIFI_OFF); esp_wifi_deinit();
        dispRestartForever("RESTART NEEDED", "A radio started in air-gap mode.", "It was stopped. Restart the key.");   // never returns
      }
    }
  }
  if (g_ceremonyBoot) {
    // Radio tripwire (17 Sep 2026). Every bring-up branch is dead in a
    // ceremony boot because deviceMode is forced OFFLINE before any radio
    // decision; this is the independent check of that fact. If the WiFi
    // driver is ever found initialised in a BTC life — by any path, bug or
    // exploit — stop it, log it, and end the ceremony. Cheap (one status
    // call every 2 s); the audit found no path, this makes sure it stays so.
    { static uint32_t lastRadioCheck = 0; static bool radioLogged = false;
      if (millis() - lastRadioCheck > 2000) {
        lastRadioCheck = millis();
        // 7 Oct 2026: ask the IDF, not the Arduino wrapper. esp_wifi_get_mode()
        // answers ESP_ERR_WIFI_NOT_INIT only while esp_wifi_init() has never
        // been called - "mode off" is a weaker statement than "no driver".
        wifi_mode_t wm = WIFI_MODE_NULL;
        esp_err_t werr = esp_wifi_get_mode(&wm);
        if (!radioLogged) { radioLogged = true;
          LOG_BOOT("[CEREMONY] radio check: esp_wifi_get_mode -> %s (mode %d)\n",
                   werr == ESP_ERR_WIFI_NOT_INIT ? "NOT_INIT (driver never initialised)" : esp_err_to_name(werr), (int)wm); }
        if (werr != ESP_ERR_WIFI_NOT_INIT || WiFi.getMode() != WIFI_OFF) {
          LOG_BOOT("[CEREMONY] RADIO TRIPWIRE: WiFi driver present in a BTC life (err %s, mode %d) - stopping + ending session\n", esp_err_to_name(werr), (int)wm);
          WiFi.disconnect(true, true); WiFi.mode(WIFI_OFF); esp_wifi_deinit();
          ceremonyFinish("RADIO ACTIVE IN BTC LIFE");
        }
      } }
    if (millis() - g_ceremonyStart > CEREMONY_TIMEOUT_MS)
      ceremonyFinish("CEREMONY TIMEOUT");
    if (nextState == ST_ONBOARD)
      ceremonyFinish("NO WALLET");
    if (nextState == ST_MENU && currentState != ST_MENU) {
      // Two-door (11 Sep 2026): the ceremony boot is the Bitcoin DOOR. First
      // arrival = open it (spend PIN, latch -> BTC, xpub from the seed), then
      // the Bitcoin menu. Every later arrival (Send done, BACK, error) is
      // just the menu again. Leaving the menu halts on BITCOIN DONE.
      if (!g_ceremonyEntered) {
        g_ceremonyEntered = true;
        // 16 Sep 2026 (Josh, bench): with the G0's SDA/SCL physically off the
        // board, Nostr failed closed but the BITCOIN door still opened and
        // signed — nothing on the BTC path ever asked whether the isolated
        // signer was present. Policy: a KEY whose isolated signer is missing at
        // boot is indistinguishable from a tampered one, and the two-door
        // model assumes both halves exist (MODE_PCR fences a G0 that must be
        // there). Refuse BOTH doors, say why, and point at the seed backup —
        // that is what the backup is for. Checked BEFORE the spend PIN so a
        // faulty unit never even prompts for it.
        if (!g0_present()) {
          spr.fillSprite(C_BG); uiHeader("SIGNER FAULT", C_RED);
          fSet(F_HEAD); spr.setTextColor(C_RED); fDrawCentre("Isolated signer", 120, 60); fDrawCentre("not detected", 120, 82); fEnd();
          fSet(F_BODY); spr.setTextColor(C_TEXT2);
          fDrawCentre("Bitcoin door stays closed.", 120, 116);
          fDrawCentre("Service required.", 120, 134);
          fDrawCentre("Funds are recoverable", 120, 160);
          fDrawCentre("from your seed backup.", 120, 178); fEnd();
          dispPush();
          LOG_BOOT("[CEREMONY] G0 absent at BTC door - refusing (fail-closed on both doors)\n");
          unsigned long t0 = millis();
          while (millis() - t0 < 30000UL) { esp_task_wdt_reset(); delay(20); if (btn2.isPressed() || btn4.isPressed()) break; }
          ceremonyFinish("Signer fault");   // never returns
        }
        if (!btcDoorUnlock()) ceremonyFinish("Door not opened");   // never returns
      }
      // 23 Sep 2026 — SECOND-SIGN JAM. This choke runs BEFORE runStateMachine,
      // so when the scanner's BACK set nextState=ST_MENU we arrived here with
      // currentState STILL ST_AIRGAP_SIGN. The door menu then set
      // nextState=ST_AIRGAP_SIGN — equal to currentState — and the state
      // machine's `if(nextState!=currentState)` never fired: no cameraStart(),
      // no live-preview flag, the tick ran qrScanOnce() against a suspended
      // camera and the device jammed. (First SIGN worked only because
      // currentState was ST_MENU/ST_PIN then.) Same trap as the CIPHER re-entry
      // bug: setting a state is not entering it. Make the door menu genuinely
      // BE the menu state before it runs, with the housekeeping the skipped
      // transition would have done.
      if (currentState != ST_MENU) {
        currentState = ST_MENU;
        g_airgapLivePreview = false; userScanActive = false;
        clearButtonPending();
        LOG_BOOT("[STATE] %d (ceremony door menu)\n", (int)currentState);
      }
      runBtcDoorMenu();                    // returns only with nextState = ST_AIRGAP_SIGN
      if (nextState == ST_MENU) ceremonyFinish("Session closed");
    }
  }


  // ── Game hot-state flush (batched; Rule 4-gated) ────────────────────────
  if (nvGameFlushDue() && !stateIsSecurityUx(currentState)) {
    cipherFlushHot();
    nvGameFlushed();
  }

  // ── Idle-dim wake (must run before input handlers) ─────────────────────
  // While the screen is dimmed, a button press should ONLY wake it (not also
  // trigger the action beneath it), and an incoming sign request must wake the
  // screen so the user sees it. Background work (network/relay/sign-request
  // detection) still needs to run while dimmed, so we DON'T bail the whole
  // loop — we only wake here and let the rest proceed. The wake consumes the
  // press (clearButtonPending) so the input handlers below see nothing.
#ifdef FAVILLA_FIDO_PROBE
  fido::pollLoader();   // 10d: no FIDO task outside the PASSKEY life to act on "reboot to the loader"
#endif
  // 10k: a door hand-off whose next screen never came through loop()'s state
  // change must not leave the panel dark: light it 2 s after the fade-out.
  { static uint32_t pendSince = 0;
    if(g_blFadeInPending){ if(!pendSince) pendSince = millis(); else if(!g_blFadeOutBusy && millis() - pendSince > 2000){ g_blFadeInPending = false; ledcWrite(TFT_BL_PIN, blTargetDuty()); LOG_BOOT("[UI] hand-off fade-in did not come: backlight restored\n"); } }
    else pendSince = 0; }
#ifdef FAVILLA_PK_RESTORABLE
  // 10g: the vault records, mounted once the KEY is unlocked and the user has
  // let it be for 5 s (or the screen has dimmed), so the 1 s read never lands
  // on a key press.
  if(g_rkMountPending && wallet.unlocked){
    static uint32_t since = 0; if(!since) since = millis();
    if(dimActive || (millis() - since > 5000 && millis() - lastButtonPress > 5000)){
      g_rkMountPending = false; const uint32_t t0 = millis();
      if (favilla::rk_mount()) LOG_BOOT("[RK] nvs_vault mounted in %lu ms: %d passwordless passkey record(s), %d password(s)%s\n", (unsigned long)(millis() - t0), favilla::rk_count(), favilla::rk_pw_count(), favilla::rk_ready() ? "" : " (the G0 has no VAULT: records are off)");
    }
  }
#endif
  if(dimActive){
    bool btnWake = (digitalRead(BTN1_GPIO)==LOW || digitalRead(BTN2_GPIO)==LOW ||
                    digitalRead(BTN3_GPIO)==LOW || digitalRead(BTN4_GPIO)==LOW);
    // Wake for ANY incoming sign activity, not just manual approvals: an
    // auto-approved sign sets pendingAutoSignDisplay (not pendingApproval), and
    // without waking here the sign animation draws to a faded backlight — the
    // screen looks frozen/dark until a button press. Also wake on a fresh
    // request so the activity counters repaint live.
    if(btnWake || pendingApproval || pendingAutoSignDisplay){
      idleDimWake();
    }
  }

  // ── Boot splash fade-out (non-blocking) ───────────────────────────────
  // Runs FIRST, before button polling and state dispatch, so the key
  // dissolves cleanly before the first real screen (PIN/menu) paints and no
  // stray press during the fade leaks into PIN entry. Background work kicked
  // in setup() (WiFi connect SM, etc) still advances via the ticks below only
  // after the fade completes — but the fade is ~1.1s and the connect is
  // already in flight from setup(), so nothing is gated meaningfully. Note:
  // tickAutoNetwork is NOT ticked during the fade; the boot connect's first
  // status poll just happens a beat later, which is immaterial.
  if(bootSplashActive){
    tickBootSplashFade();
    delay(16);          // ~60fps fade cadence; also yields to other tasks
    return;
  }

  btn1.poll();btn2.poll();

  // ── PSBT confirmation screen ─────────────────────────────────────────
  // When a PSBT signing request is in flight, drive its UI directly from
  // the main loop. This bypasses the state machine and sub-menu wrappers
  // entirely — buttons, screen draws, and state transitions all happen
  // in main-task context where TFT access is safe. HTTP handler queued
  // the PSBT and returned 202; PWA polls /api/btc/sign_psbt/result.
  if (psbtConfirmActive()) {
    psbtTickDraw();
    psbtTickPoll();
    // DO NOT call camServer.handleClient() here — the WebServer runs in
    // its own FreeRTOS task on Core 0 (camServerTask). Calling it from
    // this main-loop task (Core 1) creates a concurrent call into the
    // non-thread-safe WebServer library and crashes Core 0 with a null
    // pointer deref. Same applies to webSocket.loop().
    delay(5);  // yield to other tasks
    return;
  }

  // ── WiFi dropout recovery (NETWORK and HOTSPOT modes) ─────────────────
  // Non-blocking: cycles through all saved networks until one connects.
  // Status bar updates live. Shows "SCANNING..." while searching.
  static int reconnectIdx = 0;
  static unsigned long reconnectStart = 0;
  static unsigned long reconnectingSince = 0;  // when the current dropout began
  static unsigned long lastStatusUpdate = 0;

  if(effectiveMode==MODE_NETWORK){

    if(wifiConnected && WiFi.status()!=WL_CONNECTED){
      // Don't disrupt WiFi during active signing — wait for it to complete.
      // V22: skip only while ACTIVELY scanning (ST_SCANNING / ST_AIRGAP_SIGN),
      // NOT merely while the camera is warm. Keep-warm now holds the camera
      // resident at the menu in WiFi modes, so the old `cameraRunning` guard
      // would suppress drop-detection FOREVER — AUTO would never notice WiFi
      // dropped, never reconnect, never fall back to AP. Gate on the scan
      // STATE instead, which is only true during an actual scan.
      bool activelyScanning = (currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN);
      if(iosSignPending || pendingAutoSign || activelyScanning) { /* skip — busy */ }
      else {
        // Just dropped
        wifiConnected = false;
        wsInitialised = false; ws2Initialised = false;
        wifiSSID[0] = 0;
        currentIP[0] = 0;
        reconnecting = true;
        reconnectIdx = 0;
        reconnectingSince = millis();
        WiFi.disconnect(false); delay(100);
        LOG_NET("[WiFi] Dropped. Trying %s\n", wifiNetworks[reconnectIdx].ssid);
        WiFi.begin(wifiNetworks[reconnectIdx].ssid, wifiNetworks[reconnectIdx].pass);
        reconnectStart = millis();
      }
    }

    // V22: run the reconnect retry unless ACTIVELY scanning (not merely
    // camera-warm — keep-warm holds it resident at idle, which would otherwise
    // suspend reconnects forever). Re-uses the same scan-state gate as above.
    bool activelyScanning2 = (currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN);
    if(reconnecting && !activelyScanning2){
      if(WiFi.status()==WL_CONNECTED){
        // Wait for valid DHCP lease — localIP can lag behind WL_CONNECTED
        unsigned long ipWait = millis();
        while(WiFi.localIP()[0]==0 && millis()-ipWait < 3000) delay(50);
        // Connected!
        strncpy(wifiSSID, wifiNetworks[reconnectIdx].ssid, 63);
        strncpy(wifiPass, wifiNetworks[reconnectIdx].pass, 63);
        strncpy(currentIP, WiFi.localIP().toString().c_str(), 19); // store confirmed IP
        wifiConnected = true;
        reconnecting = false;
        reconnectingSince = 0;
        pwrWifiSave();
        // V21.1 FIX A: re-begin mDNS after the link + IP are back. The reconnect
        // path previously did NOT rebuild mDNS, so after a Fix A scan (or any
        // dropout) WiFi reconnected but favilla-xxxx.local stopped resolving —
        // the PWA showed "connected" yet couldn't reach the device. Rebuild it
        // here, now that we have a valid IP (mDNS bound before IP binds to
        // nothing). The web server is a one-shot bound to INADDR_ANY and is
        // still running, so it needs no restart.
        // LEAK FIX: MDNS.end() does NOT free its contiguous internal-RAM block
        // (bench-proven: internalLargest unchanged across end), so the following
        // MDNS.begin() grabbed a fresh ~4KB chunk every reconnect — eroding the
        // contiguous block ~4KB/cycle until the camera was starved. Reconnect is
        // to the SAME network with the SAME generated hostname, so the existing
        // responder is still valid: only rebuild mDNS if it isn't already up with
        // this name. This stops the per-cycle leak.
        { char mdnsName[32];
          makeMdnsHostname(mdnsName, sizeof(mdnsName));
          if(strcmp(currentMdnsName, mdnsName) != 0){
            // name changed (or mDNS not up) — (re)build it
            mdnsEnd();
            if(mdnsBegin(mdnsName)){ MDNS.addService("http","tcp",80);
              strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
              currentMdnsName[sizeof(currentMdnsName)-1]=0;
              LOG_NET("[mDNS] reconnect: rebuilt http://%s.local\n", mdnsName); }
          } else {
            LOG_NET("[mDNS] reconnect: responder already up (%s.local) — kept\n", mdnsName);
          }
        }
        LOG_NET("[WiFi] Connected to %s — %s\n", wifiSSID, currentIP);
        // Force status bar redraw so new IP shows immediately
        dispPush();
      } else if(millis()-reconnectStart > 8000){
        // Timed out — move to next network, wrapping around
        WiFi.disconnect(false); delay(100);
        reconnectIdx = (reconnectIdx + 1) % wifiNetworkCount;
        LOG_NET("[WiFi] Trying %s\n", wifiNetworks[reconnectIdx].ssid);
        WiFi.begin(wifiNetworks[reconnectIdx].ssid, wifiNetworks[reconnectIdx].pass);
        reconnectStart = millis();
      }

      // ── Auto mode STA→AP fallback ────────────────────────────────────
      // If the user originally picked AUTO and we've been failing to
      // reconnect for 10 seconds, give up STA and switch to AP. Short
      // threshold because in AUTO the AP is a fully-working alternative
      // — getting the phone back to a working PWA quickly matters more
      // than retrying WiFi exhaustively. If WiFi was just briefly
      // flaky, the background recheck loop reconnects within 90s. If
      // we genuinely walked out of range, AP is up much faster than
      // before. Skip during signing — never tear down WiFi mid-op.
      // BUNKER GUARD: a bunker is a remote signer whose entire job is to stay
      // reachable on the LAN to receive sign requests over relays. Falling back
      // to AP guarantees it CANNOT reach any relay (no upstream route) — the
      // device looks "up" but is silently unreachable until the slow HOTSPOT→STA
      // recheck happens to find the AP again, which is the multi-day-disconnect
      // bug. So while bunkerActive we NEVER demote to AP. The reconnect loop
      // above keeps cycling all saved networks (8s per network, wrapping) for as
      // long as it takes; the moment WL_CONNECTED returns, webSocket.loop()
      // re-establishes the relay on its own.
      if(deviceMode==MODE_AUTO && !bunkerActive && reconnectingSince > 0 &&
         millis() - reconnectingSince > 10000 &&
         !iosSignPending && !pendingAutoSign){
        LOG_NET("[AUTO] STA reconnect failed for 10s, falling to AP\n");
        // The reconnect loop has been hammering WiFi.begin() and
        // there's likely a connection attempt still in flight when we
        // hit this fallback. WiFi.begin() has an internal ~8s timeout
        // — if we transition before that resolves, the pending async
        // callback fires after we've reconfigured the radio and crashes
        // with LoadProhibited (dereferencing a freed lwIP structure).
        //
        // Forcibly halt the WiFi connection state machine using the
        // raw IDF APIs. esp_wifi_disconnect drops any in-flight
        // connection; esp_wifi_stop tears down the WiFi task entirely.
        // The longer 1500ms settle window gives lwIP and the WiFi
        // event loop time to fully drain before we reconfigure.
        reconnecting = false;
        reconnectingSince = 0;
        // Halt the WiFi state machine. These calls are necessarily sync
        // — there's no async equivalent in the IDF, and skipping them
        // risks crashes from stale callbacks. autoNetStartFallback()
        // wraps these and then transitions to ANS_FALLBACK_DRAIN, where
        // the 1500ms drain window runs against millis() instead of
        // blocking the main loop.
        autoNetStartFallback();
        // The state machine takes over from here. ANS_FALLBACK_DRAIN
        // → ANS_FALLBACK_TEAR → ANS_FALLBACK_AP → ANS_IDLE. Total
        // wall-clock about the same as the old sync path, but the
        // main loop keeps spinning throughout.
        return;  // skip rest of this loop iteration cleanly
      }

      // Status footer repaint while scanning. The old footer animated a
      // "Scanning..." string via currentIP; the new uiFooter() shows only the
      // mode glyph + battery and ignores currentIP, so we no longer scribble a
      // status message into currentIP (doing so corrupted the real IP for no
      // visible gain). Skip on full-bleed screens (menu, PIN entry, bunker) —
      // they own their own footer and painting the global one would clobber it.
      // Full-bleed screens own their pixels: menus/PIN plus the entire QR
      // ceremony (scan preview, sign confirm, and the SIGNED-QR display —
      // the QR must be the ONLY thing on screen for reliable phone scanning;
      // no mode glyph, no battery).
      bool fullBleedNow = (currentState==ST_MENU) || (currentState==ST_PIN_ENTRY) || (currentState==ST_BUNKER_STATUS)
                       || (currentState==ST_SHOW_SIGNED_QR) || (currentState==ST_SCANNING)
                       || (currentState==ST_AIRGAP_SIGN)   || (currentState==ST_CONFIRM_EVENT)
                       || (currentState==ST_ONBOARD)
                       || (nextState != currentState);   // 29 Oct 2026: never stamp the footer on an outgoing page
      if(!fullBleedNow && millis()-lastStatusUpdate > 500){
        lastStatusUpdate = millis();
        DISP_LOCK();
        uiFooter();
        spr.pushSprite(0,0);
        DISP_UNLOCK();
      }
    }
  }

  // ── Auto-mode AP→STA recheck ──────────────────────────────────────────
  // While in AP fallback (after Auto resolved to HOTSPOT), periodically
  // scan for saved networks. If a recognised network appears with
  // adequate signal, tear down the AP and connect to it. Only relevant
  // when the user picked AUTO — explicit HOTSPOT users want to stay AP.
  //
  // ── Auto mode HOTSPOT→NETWORK recheck ─────────────────────────────────
  // While running as AP under AUTO mode, periodically scan for any of
  // the user's saved networks. If one appears with usable signal, tear
  // down the AP and reconnect as STA — this is what makes "walking
  // home with the device on" seamless without requiring a power-cycle.
  //
  // Scan strategy: switch to AP_STA briefly, run a passive scan, switch
  // back to pure AP afterward. AP_STA scanning costs us a bit of radio
  // time but doesn't disconnect existing AP clients. Active scan would
  // be faster but more disruptive — passive scan is the right trade.
  //
  // 90-second interval: frequent enough that walking home triggers a
  // transition within a couple of minutes; infrequent enough that
  // the radio overhead is negligible. 60s would feel snappier; 120s
  // would feel sluggish; 90s sits in the sweet spot.
  //
  // Skip during signing or when offline — never disrupt active operations.
  // Also: don't trigger a new scan if the state machine is already busy
  // with one, or if the user just pressed a button (defer-when-active).
  // V22: also skip while the CAMERA is active (ST_SCANNING / ST_AIRGAP_SIGN).
  // An AUTO WiFi scan/promote allocates internal RAM at a semi-random spot;
  // if it lands in the middle of the camera's just-freed DMA region between
  // two scans, it splits the free space so the next esp_camera_init() can't
  // get its contiguous ~37KB block (total free is fine, largest block isn't)
  // → "Insufficient RAM" on the 2nd scan. Holding off WiFi rechecks while the
  // camera is in use keeps that region coalesced.
  // V22.x FIX (scan thrash / identified=0 loop + sign interruption): gate on
  // the WHOLE sign ceremony, not just the instantaneous scan state. The recheck
  // timer was firing in the [STATE] 0 gaps between rapid re-scans AND during the
  // confirm/approval/signed-QR steps (userScanActive is cleared the moment we
  // leave ST_SCANNING for ST_CONFIRM_EVENT), kicking off an async WiFi scan that
  // raced the camera/SE work → "[AUTO] cancel from state 2", torn camera, and a
  // sign step competing with the radio. Hold the recheck off for every state in
  // the scan→confirm→sign→show-QR flow (local + remote/bunker approval), and
  // while userScanActive spans a multi-scan session.
  bool inSignCeremony = (currentState==ST_SCANNING      ||
                         currentState==ST_AIRGAP_SIGN   ||
                         currentState==ST_CONFIRM_EVENT ||
                         currentState==ST_SHOW_SIGNED_QR||
                         currentState==ST_APPROVAL);
  bool camBusyForAuto = (inSignCeremony || userScanActive);
  if(deviceMode==MODE_AUTO && effectiveMode==MODE_HOTSPOT &&
     wifiNetworkCount > 0 && !camBusyForAuto &&
     autoNetIdle() && !autoNetBusy()){
    // First recheck happens 90s after entering this state, not immediately
    // — gives the user time to actually use the AP before we start
    // periodically poking the radio. lastHotspotRecheck is reset to
    // millis() whenever we enter HOTSPOT (boot or transitionToHotspot).
    if(lastHotspotRecheck == 0) lastHotspotRecheck = millis();
    // BUNKER: if we somehow ended up in AP while a bunker is active (e.g. bunker
    // started while already in HOTSPOT, or a pre-guard build's fallback), claw
    // back to STA aggressively — 15s instead of 90s — so the bunker is dark for
    // the minimum possible time. Normal (non-bunker) AUTO keeps the relaxed 90s.
    // 1 Oct 2026: while PARKED (hotspot idle-off) scan every 30 s for the first
    // 5 min - one scan is ~0.12 mAh, and with Auto sleep on the parked window
    // is only ~3 min before deep sleep, so this costs <0.2% of the pack for a
    // ~25 s reconnect. Past 5 min (Auto sleep = Never) drop to 120 s: 3.6 mAh/h.
    unsigned long recheckInterval = bunkerActive ? 15000UL : 90000UL;
    if(g_apParked) recheckInterval = (millis() - g_apParkedMs < 300000UL) ? 30000UL : 120000UL;
    if(millis() - lastHotspotRecheck > recheckInterval){
      lastHotspotRecheck = millis();
      // No defer-when-active: the async state machine doesn't block the
      // UI, so there's no user-flow reason to skip the recheck while the
      // user is pressing buttons. The original sync path needed this
      // guard because the transition froze the UI for 2-9 seconds;
      // without that freeze, just let the scan happen.
      LOG_NET("[AUTO] recheck — kicking off async scan\n");
      autoNetStartScan();
    }
  }

  // Drive the state machine. Cheap no-op when idle.
  tickAutoNetwork();

  // V22: warm-camera idle release. The camera is left RESIDENT on return to the
  // menu (so repeat scans don't deinit→realloc and fragment internal RAM — the
  // AUTO/NETWORK 2nd-scan crash). But it holds ~35KB internal while warm, so if
  // the user sits at the menu (didn't scan again) for CAM_WARM_IDLE_MS, stop it.
  // Re-entering a scan clears camWarmIdleStart (cancels this).
  // V22.7: cameraStop() is now a SUSPEND (driver stays resident, sensor rail
  // off, zero heap traffic), so the old OFFLINE-ONLY gate is gone — the WiFi-
  // mode hazard it guarded against ("idle-release deinit fragments the heap,
  // next init fails") no longer exists because idle-stop never deinits. This
  // now saves the sensor's idle current in EVERY mode, and resume is free.
  if(camWarmIdleStart != 0 && cameraRunning && currentState==ST_MENU
     && (millis() - camWarmIdleStart > CAM_WARM_IDLE_MS)){
    LOG_CAM("[CAM] warm-idle timeout — suspending camera (rail off, driver resident)\n");
    cameraStop();
    camWarmIdleStart = 0;
  }

  // Activity detection for the idle dimmer / auto-sleep timer. We must NOT
  // consume button events here (the UI state machine owns them), so we PEEK the
  // debounced button state instead of calling isPressed().
  //
  // History of this bug: the old version did `digitalRead(BTN1_GPIO)==LOW` —
  // the raw, instantaneous pin level, and only on 2 of the 4 pins. By the time
  // this line ran each loop the press was already released/debounced away, so a
  // press almost never landed on the exact sample → the timer was NEVER reset
  // by buttons (confirmed by [DIMDIAG]: idleMs climbed straight through every
  // press). Scroll buttons (BTN3/BTN4) weren't watched at all.
  //
  // Fix: a button counts as activity if it's currently debounced-down
  // (stable==LOW, true for the whole hold across many loops) OR has an
  // unconsumed fresh press latched (pending). Peeking `pending` does NOT clear
  // it — only isPressed()/isPressedSilent() do — so the UI still gets the event.
  bool btnActivity =
      (btn1.stable==LOW || btn1.pending) ||
      (btn2.stable==LOW || btn2.pending) ||
      (btn3.stable==LOW || btn3.pending) ||
      (btn4.stable==LOW || btn4.pending);
  if(btnActivity){
    lastActivity = millis();
    lastButtonPress = millis();  // separate tracker used by autoNetUserBusy
  }
  if(lastActivity==0) lastActivity=millis();
  // V21_2 FIX: do NOT auto-sleep while actively scanning. In ST_AIRGAP_SIGN /
  // ST_SCANNING the user holds the device at a QR and presses no buttons, so
  // lastActivity never advances and the timer would expire mid-scan — goSleep()
  // then tears down the camera (the 12KB deinit cost) and breaks the airgap
  // session. Treat an active scan as activity by keeping the timer reset.
  // V22.x FIX (seconds-long delay after pressing SIGN on a scanned event): also
  // keep the timer alive on the confirm/approval screens. The user reads the
  // event for a few seconds before pressing ENTER, pressing no buttons, so the
  // timer would count down — letting tickIdleDim/light-sleep nap the core AND
  // (on full AUTO_SLEEP) goSleep() wipe the pre-warmed key cache. The press then
  // had to wake the core and pay the full ~1.8s ATECC re-derivation. Holding the
  // timer here keeps the core awake and the key cache warm through the decision,
  // so the sign stays instant (cache HIT 0ms).
  // Keep the idle timer pinned ONLY while actively scanning — those screens
  // must stay lit (camera/QR visible) and the user holds the device still with
  // no button presses, so without this the dimmer/sleep would fire mid-scan.
  // NOTE: ST_CONFIRM_EVENT / ST_APPROVAL are deliberately NOT pinned here any
  // more. They used to be (to keep the core awake + ATECC key cache warm while
  // the user reads the event before pressing SIGN), but pinning lastActivity
  // ALSO blocked the harmless backlight dim — so those screens never dimmed
  // ("doesn't dim past the main menu"). The dim only fades the backlight (no
  // clock drop, no key wipe — safe), so we let it run. The cache-warm / no-
  // sleep protection is preserved by the sleepHeldByDecision guard below, which
  // blocks auto-sleep and light-sleep on those screens WITHOUT freezing the dim.
  if(currentState==ST_AIRGAP_SIGN || currentState==ST_SCANNING){
    lastActivity=millis();
  }
  // True while the user is mid-decision on a sign/approve screen: keep the core
  // awake and the key cache warm (block sleep) but allow the backlight to dim.
  bool sleepHeldByDecision =
      (currentState==ST_CONFIRM_EVENT || currentState==ST_APPROVAL || pendingApproval);
  // Idle screen dimmer (lighter than goSleep) — fades the backlight out after
  // ~30s idle on battery; any button wakes it. Runs before the auto-sleep
  // check so the screen dims first, then full sleep fires later if enabled.
  tickIdleDim();
  tickHotspotIdle();   // hotspot idle-off (parks the AP once dimmed + idle)
  // Low-battery watchdog: graceful shutdown well above the DW01A cell-cut, so
  // we never brown out mid-write. Reads the cached battVoltage; may not return.
  battRead();          // ensure a fresh-ish reading even on screens with no status bar
  tickLowBattery();
  // After the screen has dimmed, nap the core in light sleep while offline-idle
  // (preserves state, wakes on button/timer). Big core-halt saving; the full
  // goSleep below still fires later if AUTO_SLEEP_MS elapses.
  // Skip naps while the user is mid-decision on a sign screen — a light-sleep
  // nap would slow the response to their button and isn't worth it there.
  if(!sleepHeldByDecision){
    tryOfflineLightSleep();
    // Networked counterpart — short naps that keep relay sockets alive so sign
    // requests still arrive. Does nothing in hotspot or when not connected.
    tryNetworkLightSleep();
  }
  // Auto-sleep on inactivity — but NOT mid-decision: goSleep() would tear down
  // state and wipe the pre-warmed ATECC key cache, so a sign held >AUTO_SLEEP_MS
  // would pay the full ~1.8s re-derivation. Holding here keeps the sign instant.
  // BUNKER OVERRIDE: bunker mode is a remote signer — it MUST stay awake and on
  // the network to receive sign requests. Auto-sleep would deep-sleep the device
  // off the relay entirely. So bunker (active, or a live relay WS session) fully
  // overrides auto-sleep regardless of the user's timeout setting. Otherwise the
  // device sleeps exactly per the user's AUTO_SLEEP_MS — no implicit behaviour.
  bool bunkerKeepsAwake = bunkerActive || wsInitialised || ws2Initialised;
#ifdef FAVILLA_EMBERWILL
  bool emberKeepsAwake = emwKeepG0Awake();   // 29 Oct 2026: a silent plan must keep syncing and keep the G0's clock running
#else
  bool emberKeepsAwake = false;
#endif
  if(AUTO_SLEEP_MS>0 && !sleepHeldByDecision && !bunkerKeepsAwake && !g_emcHold && !emberKeepsAwake
     && millis()-lastActivity>AUTO_SLEEP_MS){
    goSleep();
  }

  if(pendingReturnToMenu){
    pendingReturnToMenu=false;
    // Show pairing-confirmed screen briefly, then force-repaint the menu.
    // We don't go through the state machine here — currentState was already
    // ST_MENU during pairing (the PIN/PAIRED screens are overlays, not states),
    // so setting nextState=ST_MENU is a no-op. Paint the menu directly.
    // Canonical success reveal — same ring/tick cadence as unlock etc.
    // dispSuccessFor includes its own hold; the old delay(1500) is gone.
    dispSuccessFor("Paired", "Your app will connect", C_GREEN);
    nextState=ST_MENU;
    if(currentState==ST_MENU) dispMenu(); // overlay → repaint, state unchanged
  }
  if(pendingApproval){pendingApproval=false;nextState=ST_APPROVAL;}

  // ── Remote scan request from PWA ────────────────────────────────────────
  if(scanApiPending && !scanApiReady && currentState!=ST_SCANNING){
    // Enter normal scan mode — live camera preview on device screen
    scanStart=millis();
    nextState=ST_SCANNING;
  }
  // When scan completes in ST_SCANNING, capture result for API
  if(scanApiPending && !scanApiReady && qrFound && currentState==ST_SCANNING){
    strncpy(scanApiResult, qrResultBuf, sizeof(scanApiResult)-1);
    scanApiReady=true;
    qrFound=false;
    cameraStop(); pwrIdle();
    // Show brief confirmation then return to menu
    spr.fillSprite(C_BG);
    uiNoHeader(); uiBigTick(120, 98, C_GREEN);   // 16 Dec 2026: a tick, no header
    fSet(F_HEAD); spr.setTextColor(C_EB_INK);
    fDrawCentre("Sent to the app",120,120); fEnd();
    uiFooter(); dispPush(); delay(1000);
    nextState=ST_MENU;
  }
  // Timeout or cancel — clear pending
  if(scanApiPending && !scanApiReady && currentState==ST_SCANNING && millis()-scanStart>30000){
    scanApiPending=false; cameraStop(); pwrIdle(); nextState=ST_MENU;
  }

  // ── Signing request timeout — clear stuck pending after 30s ──────────────
  static unsigned long iosSignPendingStart = 0;
  if(iosSignPending && !iosSignApproved && !iosSignRejected){
    if(iosSignPendingStart == 0) iosSignPendingStart = millis();
    else if(millis() - iosSignPendingStart > 10000){
      LOG_SIG("[sign] Request timed out — clearing pending\n");
      iosSignPending=false; iosSignApproved=false; iosSignRejected=false;
      pendingApproval=false; iosSignPendingStart=0;
    }
  } else {
    iosSignPendingStart = 0;
  }

  // Post-approval watchdog. If the user approved on the device but the
  // PWA never polled for the result (user closed tab, network drop, lost
  // focus), iosSignPending stays stuck at true forever — and every
  // subsequent /api/sign call gets 409 Conflict. The pre-approval
  // watchdog above doesn't catch this because !iosSignApproved is false.
  //
  // 15s is a generous window — PWA normally polls every 1-2s. If it
  // hasn't polled in 15s, it's effectively gone, and we'd rather drop
  // this signed result than block all future signs.
  static unsigned long iosSignApprovedAt = 0;
  if(iosSignApproved){
    if(iosSignApprovedAt == 0) iosSignApprovedAt = millis();
    else if(millis() - iosSignApprovedAt > 15000){
      LOG_SIG("[sign] Approved result unclaimed — clearing pending\n");
      iosSignPending=false; iosSignApproved=false; iosSignRejected=false;
      iosPreEventId[0]=0;
      iosSignApprovedAt = 0;
    }
  } else {
    iosSignApprovedAt = 0;
  }
  // Rejected-and-unclaimed (28 Sep 2026): a request the user rejected on the
  // KEY (or that expired into a rejection) whose result the PWA never
  // polled - link dropped, app backgrounded, hotspot parked - left
  // iosSignPending=true forever: neither watchdog above matches (one wants
  // !rejected, the other wants approved), and every later /api/sig and
  // /api/sign answered 409 "Device busy" until a reboot. Josh hit this as
  // "Sending to device... Follow failed" with four instant POSTs in the log.
  static unsigned long iosSignRejectedAt = 0;
  if(iosSignPending && iosSignRejected){
    if(iosSignRejectedAt == 0) iosSignRejectedAt = millis();
    else if(millis() - iosSignRejectedAt > 15000){
      LOG_SIG("[sign] Rejected result unclaimed — clearing pending\n");
      iosSignPending=false; iosSignApproved=false; iosSignRejected=false;
      iosPreEventId[0]=0; iosSignRejectedAt = 0;
    }
  } else {
    iosSignRejectedAt = 0;
  }

  // ── Sig request timeout — clear stuck iosSigPending after 10s ────────────
  static unsigned long iosSigPendingStart = 0;
  if(iosSigPending){                       // pending OR ready-but-unclaimed: both clear after 10 s
    if(iosSigPendingStart == 0) iosSigPendingStart = millis();
    else if(millis() - iosSigPendingStart > 10000){
      LOG_SIG("[sig] Request timed out / unclaimed — clearing\n");
      iosSigPending=false; iosSigReady=false; iosSigHash[0]=0; iosSigPendingStart=0;
    }
  } else {
    iosSigPendingStart = 0;
  }

  // ── Raw hash signing (/api/sig) — runs on main loop to avoid cross-task issues
  if(iosSigPending && !iosSigReady){
    uint8_t msg[32];
    if(fromHex(iosSigHash, msg, 32)){
      pwrBoost();
      uint8_t sig[64];
      bool ok = favilla::se_schnorr_sign(msg,sig);
      pwrIdle();
      if(ok){ toHex(sig,64,iosSigResult); iosSigReady=true; }
      else { iosSigPending=false; iosSigHash[0]=0; }
    } else { iosSigPending=false; }
  }

  // ── NIP-17 seal-build (encrypt+sign in one pass) — runs on main loop ─────
  tickSealBuild();

  // ── Seal-build timeout — clear if stuck pending without approval >60s ────
  static unsigned long sealBuildPendingStart = 0;
  if (sealBuildPending) {
    if (sealBuildPendingStart == 0) sealBuildPendingStart = millis();
    else if (millis() - sealBuildPendingStart > 60000) {
      // User didn't approve in time
      sealBuildFailed = true;
      sealBuildPending = false;
      sealBuildApproved = false;
      sealBuildNeedsApproval = false;
      pendingApproval = false;
      sealBuildPendingStart = 0;
    }
  } else {
    sealBuildPendingStart = 0;
  }

  // ── NIP-17 wrap-decrypt — both stages in one main-loop pass ──────────────
  // 11fw: buttons first. A gift-wrap decrypt holds this pass for over a
  // second (two G0 layers); none starts within 2 s of a press, so moving
  // through a menu during a DM backlog stays quick. The page waits on the
  // result (20 s timeout), so a short hold costs nothing.
  if (wrapDecryptPending && !wrapDecryptReady && !wrapDecryptFailed && (millis() - g_lastPressMs) < 2000UL && g_lastPressMs) {
    static uint32_t heldLog = 0; if (millis() - heldLog > 5000) { heldLog = millis(); Serial.println("[wrap-dec] held 2 s after a button press (buttons first)"); }
  } else
  if (wrapDecryptPending && !wrapDecryptReady && !wrapDecryptFailed) {
    // Reset watchdog before starting work. Bursts of wrap-decrypts (a
    // user scrolling into a DM thread with a long history) can keep
    // loopTask hot for many seconds in a row — the per-iteration
    // watchdog reset elsewhere in loop() is enough for normal use,
    // but sustained crypto bursts benefit from an explicit reset
    // here to give an extra 30s of headroom before the *next* wdt cycle.
    esp_task_wdt_reset();
    pwrBoost();
    unsigned long wdT0 = millis();

    bool ok = false;
    do {
      // Parse outer wrap pubkey
      uint8_t wrapPub[32];
      if (!fromHex(wrapDecryptPubkey, wrapPub, 32)) break;

      // Both decrypts run their ECDH on the isolated signer (two G0 ECDH
      // round trips); no key is loaded on this chip.
      unsigned long wdT1 = millis();
      if (!g0_present()) { Serial.println("[wrap-dec] G0 signer not present"); break; }

      // Stage 1: outer decrypt → kind:13 seal JSON
      String sealJson = nip_decrypt(nullptr, wrapPub, wrapDecryptContent);
      unsigned long wdT2 = millis();
      Serial.printf("[wrap-dec] outer: %lu ms\n", wdT2 - wdT1);
      if (sealJson.length() == 0) break;

      // Parse seal — extract pubkey + content for inner decrypt
      JsonDocument sealDoc;
      if (deserializeJson(sealDoc, sealJson)) break;
      int sealKind = sealDoc["kind"] | -1;
      const char* sealPubHex = sealDoc["pubkey"] | "";
      const char* sealContent = sealDoc["content"] | "";
      if (sealKind != 13 || strlen(sealPubHex) != 64 || strlen(sealContent) == 0) break;
      uint8_t sealPub[32];
      if (!fromHex(sealPubHex, sealPub, 32)) break;
      // 11bl (issue #45): signed by its pubkey, and NIP-44 only (see nip17_unwrap).
      if (strstr(sealContent, "?iv=") || !nostrEventVerify(sealDoc.as<JsonVariantConst>(), sealJson.length())) {
        Serial.println("[wrap-dec] seal signature check failed: refused");
        break;
      }

      // Self-copy recovery: if this seal was authored by US, the inner
      // content was encrypted via ECDH(us, recipient) — we cannot decrypt it
      // with ECDH(us, us). Use the recipient hint (from the wrap's
      // 'recipient' tag, supplied by the PWA) as the inner ECDH peer.
      uint8_t innerPub[32];
      memcpy(innerPub, sealPub, 32);
      char ourPubHex[65]; toHex(wallet.pub, 32, ourPubHex);
      if (strcmp(sealPubHex, ourPubHex) == 0 && strlen(wrapDecryptRecipHint) == 64) {
        uint8_t hintPub[32];
        if (fromHex(wrapDecryptRecipHint, hintPub, 32)) {
          memcpy(innerPub, hintPub, 32);
          Serial.println("[wrap-dec] self-copy: using recipient hint for inner ECDH");
        }
      }

      // Stage 2: inner decrypt → kind:14 rumor JSON
      String rumorJson = nip_decrypt(nullptr, innerPub, sealContent);
      unsigned long wdT3 = millis();
      Serial.printf("[wrap-dec] inner: %lu ms\n", wdT3 - wdT2);
      if (rumorJson.length() == 0) break;

      // Validate rumor parses and has a kind. Per NIP-17, kind:14 (chat),
      // kind:15 (file), and kind:7 (reactions) are all valid rumor kinds.
      // Don't filter here — the PWA does kind validation in its receive
      // path so unknown kinds get a clean error rather than silent drop.
      JsonDocument rumorDoc;
      if (deserializeJson(rumorDoc, rumorJson)) break;
      int rumorKind = rumorDoc["kind"] | -1;
      if (rumorKind < 0) break; // not a valid event at all

      // Store rumor JSON directly into result buffer; seal_pubkey separately.
      // Re-serialize the parsed rumor so PWA sees clean JSON.
      size_t written = serializeJson(rumorDoc, wrapDecryptResult, WRAP_RESULT_SZ);
      if (written == 0 || written >= WRAP_RESULT_SZ) break;
      strncpy(wrapDecryptSealPub, sealPubHex, 64);
      wrapDecryptSealPub[64] = 0;
      Serial.printf("[wrap-dec] TOTAL: %lu ms\n", millis() - wdT0);

      ok = true;
    } while (false);

    pwrIdle();

    if (ok) wrapDecryptReady = true;
    else wrapDecryptFailed = true;
  }

  // ── Wrap-decrypt housekeeping (10 Oct 2026) ──────────────────────────────
  // A decrypt still running after 20 s is given up as failed; a result (ok or
  // failed) nobody collected within 45 s is dropped so the next request is
  // not refused. Before this the 15 s timeout set `failed` but left `pending`
  // true, which wedged the endpoint until the next reboot.
  if (wrapDecryptPending && wrapDecryptStartedMs) {
    unsigned long age = millis() - wrapDecryptStartedMs;
    if (!wrapDecryptReady && !wrapDecryptFailed && age > 20000) {
      Serial.printf("[wrap-dec] %s timed out after %lu ms\n", wrapDecryptId, age);
      wrapDecryptFailed = true;
    } else if ((wrapDecryptReady || wrapDecryptFailed) && age > 45000) {
      Serial.printf("[wrap-dec] dropping uncollected result %s\n", wrapDecryptId);
      wrapDecryptReady = false; wrapDecryptFailed = false; wrapDecryptPending = false;
      wrapDecryptResult[0] = 0; wrapDecryptSealPub[0] = 0; wrapDecryptId[0] = 0;
    }
  }

  // ── Stale approved-sign sweep — approved but never fetched ───────────────
  // See iosSignApprovedAt. 15 min > the PWA's 10-min poll window, so a live
  // poller can never be cut off; only a truly abandoned result is dropped.
  if(iosSignApproved && iosSignPending && iosSignApprovedAt &&
     millis() - iosSignApprovedAt > 900000UL){
    LOG_SIG("[sign] approved result never fetched (15 min) — clearing stale sign state\n");
    iosSignApproved=false; iosSignPending=false;
    iosPreEventId[0]=0; iosSignApprovedAt=0;
  }

  // ── pendingAutoSign timeout — clear if stuck for >10s ────────────────────
  static unsigned long pendingAutoSignStart = 0;
  if(pendingAutoSign){ if(pendingAutoSignStart==0) pendingAutoSignStart=millis(); else if(millis()-pendingAutoSignStart>10000){ pendingAutoSign=false; iosSignPending=false; pendingAutoSignStart=0; } } else pendingAutoSignStart=0;

  if(pendingAutoSign){
    pendingAutoSign=false;
    pwrBoost();
    bool ok=signNostrEvent(iosSignEvent,iosSignResult,EVENT_JSON_SZ);
    pwrIdle();
    if(ok){
      iosSignApproved=true;
      iosSignApprovedAt=millis();
      // Keep iosSignPending=true until PWA polls and gets the result
      // Otherwise !iosSignPending causes handleApiSignResult to return "expired"
      // before the approved result is consumed
      dispAutoSigning((const char*)pendingAutoSignLabel);
      autoSignDoneAt=millis()+1500;
    } else {
      iosSignPending=true;
      pendingApproval=true;
      buzzerSignRequest();
    }
  }
  // Return to appropriate home screen after auto-sign display timeout.
  // If bunker mode is active, return to ST_BUNKER_STATUS so the user
  // sees the request count tick up. Otherwise (transient nostrconnect
  // or PWA flow) return to main menu. Mirrors the manual approve path.
  if(autoSignDoneAt>0 && !msPending(autoSignDoneAt)){   // 11gv: wrap-safe
    autoSignDoneAt=0;
    if(bunkerActive){
      nextState=ST_BUNKER_STATUS;
      dispBunkerStatus();
    } else {
      nextState=ST_MENU;
      dispMenu();
    }
  }
  if(pendingAutoSignDisplay){
    pendingAutoSignDisplay=false;
    dispAutoSigning((const char*)pendingAutoSignLabel);
    // dispSuccessFor inside dispAutoSigning has its own hold phase.
    // Repaint the destination screen explicitly — without this the tick
    // stays on screen until the user presses a button (the next-state
    // dispatch doesn't redraw if state hasn't changed).
    if(bunkerActive){
      nextState=ST_BUNKER_STATUS;
      dispBunkerStatus();
    } else {
      nextState=ST_MENU;
      dispMenu();
    }
  }

  // ── BMA400 Stage 2 — motion auto-lock ────────────────────────────────────
  // Runs the shared tick (also called from tickStatusBarInMenu so it stays
  // alive inside blocking submenus). Covers all unlock/lock paths via edge
  // detection inside motionLockTick().
  motionLockTick();
  lockChordTick();   // 11bz: the lock shortcut

  // ── PWA remote lock/unlock screen sync ───────────────────────────────────
  // Mirrors motionLockTick's role for the /api/lock and /api/unlock paths:
  // the web-server task flipped wallet.unlocked; this drives the TFT to match.
  remoteLockTick();
  tickLinkDiag();     // [LINK] serial diagnostics for connection dropouts
  pairPromoteTick();  // Option A: render "Paired ✓" once possession is proven
  sasConfirmTick();   // Option B: render + resolve the SAS code-confirm modal
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  newAppTick();       // 11jg (#182): NEW APP, from the phone
  scannedAppTick();   // 11js (#183): a scanned code, finished through the phone
#endif

  static uint32_t lastHeapLog=0;
  if(millis()-lastHeapLog>15000){
    lastHeapLog=millis();
    LOG_BOOT("Heap: %u free\n",ESP.getFreeHeap());
  }

  // DIAG (strip before ship): report CPU clock + current state every 2s so we
  // can confirm the device actually rests at 80MHz when network-idle (vs being
  // stuck boosted at 240MHz). state= identifies WHICH state we're resting in.
  pwrIdleSafetyNet();
  hapticStandbyTick();
  g0DimSleepTick();         // G0 back to Stop after a dark-time sign/decrypt
  pmBacklightTick();        // PM build: no light sleep while the screen is lit (LEDC on APB)
  pmUsbSerialTick();        // PM build: no light sleep on USB power / first 60 s
  tryOfflineLightSleep();   // stock build only; offline + dimmed + no USB host
#if CONFIG_PM_ENABLE
  // 2 Oct 2026: loop() is a free-running spin, so the scheduler never saw an
  // idle gap on the menu and tickless idle could not sleep there. Yield 20 ms
  // per pass when nothing is in flight; buttons, HTTP and relays run in their
  // own tasks so the UI loop pausing is not felt.
  // Dark cadence (2 Oct 2026, from the PM dump: 25,767 naps in 218 s = ~120
  // wakes/s averaging 6 ms, with the fixed sleep/wake overhead eating a few
  // mA): while dimmed and not a bunker, yield 100 ms so the core naps in
  // 50-100 ms stretches. Wake paths are unaffected - buttons have their own
  // task, pendingApproval is checked at the top of the next pass.
  if(!pendingApproval && pmManualHold == 0 &&
     currentState != ST_SCANNING && currentState != ST_AIRGAP_SIGN && currentState != ST_CIPHER)
    vTaskDelay(pdMS_TO_TICKS((dimActive && !bunkerActive) ? 100 : 20));
#endif
  static uint32_t lastFreqLog=0;
  if(millis()-lastFreqLog>2000){
    lastFreqLog=millis();
    LOG_BOOT("[FREQ] cpu=%uMHz state=%d\n",(unsigned)getCpuFrequencyMhz(),(int)currentState);
    // DIM DIAG (strip before ship): why isn't the screen dimming? Logs the
    // exact inputs to tickIdleDim. If idleMs never climbs past ~2000, something
    // is resetting lastActivity every loop. b1/b2 = raw level of the two GPIOs
    // the loop activity-check watches (0=pressed/LOW). chg=charging (dim is
    // suppressed while charging). dimA=already dimmed. supp=ms left in the
    // post-wake suppress window.
    long idleMs=(long)(millis()-lastActivity);
    LOG_BOOT("[DIMDIAG] idleMs=%ld b1=%d b2=%d chg=%d dimA=%d supp=%ld st=%d\n",
      idleMs, digitalRead(BTN1_GPIO), digitalRead(BTN2_GPIO),
      (int)batteryCharging(), (int)dimActive,
      (long)((long)dimSuppressUntil-(long)millis()), (int)currentState);
  }
  // SAFETY NET for stuck CPU boost. pwrBoost()/pwrIdle() are manually paired, so
  // any code path that boosts then returns without pwrIdle() leaves the CPU at
  // 240MHz indefinitely (CIPHER's title-screen exit did exactly this). Rather
  // than hunt every early-return, detect the symptom: if we're boosted but NOT
  // in a state/operation that legitimately needs full speed, drop back to 80MHz.
  // Defined by INVERSION — list the boost-worthy conditions; anything else idle.
  // This auto-covers future states too. It can never fight a real boost because
  // it excludes every active path (camera scan, airgap sign, CIPHER, approvals,
  // and all in-flight signing flags).
  if(getCpuFrequencyMhz() > 80){
    bool boostNeeded =
        currentState==ST_SCANNING   || currentState==ST_AIRGAP_SIGN ||
        currentState==ST_CIPHER     || currentState==ST_CONFIRM_EVENT ||
        currentState==ST_APPROVAL   ||
        pendingApproval || pendingAutoSign || pendingAutoSignDisplay ||
        iosSignPending  || iosSigPending   || sealBuildPending;
    if(!boostNeeded) pwrIdle();
  }
  battRead();
  outboxTick();
#ifdef FAVILLA_EMBERWILL
  if(!fidoPromptActive() && !g_vaultOverlay) emwTick();   // Emberwill: header sync (heir path) + Pulse after unlock (owner path); no-op without a plan. Waits while a passkey prompt is up (step 3a).
#endif
  tickKeyCache();
  handleSerialInput();
  // When the reconnect-approve screen is active, sasConfirmTick() owns the
  // display. Skip runStateMachine() so it doesn't repaint the menu on top.
  // Same for the passkey prompt overlay (step 3a): fidoUiTick owns the display.
  if(!g_rcApprove.active && !g_vaultOverlay && !fidoPromptActive()) runStateMachine();

  // ── Periodic status bar refresh ────────────────────────────────────────
  // Safety: if in scanning state but neither a PWA API scan (scanApiPending)
  // nor a user-initiated scan (userScanActive) is in flight, force stop. This
  // catches a stale ST_SCANNING with no owner; it must NOT fire for the
  // top-level Scan / scoped sub-menu scans, which set userScanActive.
  // BACK cancels a running scan. Device convention: ENTER opens, BACK closes —
  // never the same button for both, which is what made a single press open the
  // camera and immediately shut it again. The restore/airgap scan loops already
  // cancel on btn4; the main scan had NO button exit at all (only a decoded QR,
  // the 30s timeout, or the orphan check below), so this also removes a dead end.
  if(currentState==ST_SCANNING && btn4.isPressed()){
    LOG_CAM("[CAM] scan cancelled by BACK\n");
    g_airgapLivePreview=false;
    cameraStop(); pwrIdle();
    userScanActive=false; scanApiPending=false; scanApiReady=false;
    nextState=ST_MENU;
  }
  if(currentState==ST_SCANNING && !scanApiPending && !scanApiReady && !userScanActive){
    cameraStop(); pwrIdle(); nextState=ST_MENU;
  }

  // Skip during camera/scanning states to avoid overwriting camera UI, and
  // during modal SIGN screens (ST_APPROVAL Nostr sign, PSBT confirm) where the
  // status bar would paint over the scrollable content — these screens are
  // modal and intentionally show no battery/IP strip while signing.
  static unsigned long lastBarRefresh = 0;
  bool cameraActive = (currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN);
  bool modalSign    = (currentState==ST_APPROVAL) || (currentState==ST_CONFIRM_EVENT) || psbtConfirmActive();
  // ST_BUNKER_STATUS is a FULL-BLEED screen with no footer — it paints and
  // pushes its own frame on its own cadence. The global status bar must NOT
  // push over it, or the footer strip flashes in and out every 2s.
  // 29 Oct 2026: onboarding pages have no footer (page language), and a pending
  // screen change must not get the footer stamped on the outgoing page: ENTER
  // on "TWO PINS" returned to loop() with currentState still ST_ONBOARD, so
  // this repaint flashed the footer onto it before the PIN screen drew.
  bool fullBleed    = (currentState==ST_BUNKER_STATUS) || (currentState==ST_MENU) || (currentState==ST_PIN_ENTRY)
                   || (currentState==ST_ONBOARD) || (nextState != currentState);
  if(g_rcApprove.active || g_vaultOverlay || fidoPromptActive()){
    // RECONNECT-APPROVE OVERLAY (and the passkey prompt overlay, step 3a). Same shape as the pairing PIN noted below: it
    // sits ON TOP of whatever state is current (usually ST_MENU) rather than
    // being a state of its own, so every periodic repaint in this block would
    // clobber it — which is exactly the "menu flashes back every 2 seconds"
    // symptom. sasConfirmTick() owns the display while this is up. Keep the
    // WiFi housekeeping running on its normal cadence, but paint NOTHING.
    if(millis()-lastBarRefresh > 2000){
      lastBarRefresh = millis();
      wifiAdaptiveLinkTick();
      tickWifiIdlePower();
    }
  } else if(!cameraActive && !modalSign && !fullBleed && (millis()-lastBarRefresh > 2000 || g_wakeRepaint)){
    lastBarRefresh = millis(); g_wakeRepaint = false;
    wifiAdaptiveLinkTick();   // V21.1: adjust TX power / modem-sleep to link strength
    tickWifiIdlePower();      // Stage 1: deepen modem-sleep when idle, shallow on activity
    // 11cf (power, 21 Nov 2026): not while dark. Each repaint pushed the whole
    // 115 KB frame to a panel in sleep-in, every 2 s, and held light sleep off
    // for it (DISP_LOCK). The wake sets g_wakeRepaint, so the footer is fresh
    // on the next pass, while the backlight is still fading in.
    if(!dimActive){
      DISP_LOCK();
      uiFooter();
      spr.pushSprite(0,0);
      DISP_UNLOCK();
    }
  } else if(fullBleed && (millis()-lastBarRefresh > 2000 || g_wakeRepaint)){
    g_wakeRepaint = false;
    // Still run the periodic WiFi power housekeeping that normally piggybacks
    // on the status-bar refresh — just don't paint the global bar.
    lastBarRefresh = millis();
    wifiAdaptiveLinkTick();
    tickWifiIdlePower();
    // Keep the full-bleed menu's own footer (battery/mode) live by repainting
    // it. A 2s full repaint of a static grid is invisible (identical pixels)
    // and cheap. The bunker status screen drives its own faster repaint loop,
    // so only do this for ST_MENU. BUT NOT while the pairing PIN overlay is up —
    // the PIN sits on top of ST_MENU (it's an overlay, not a state), so this
    // periodic repaint was clobbering it and bouncing the user back to the menu.
    if(dimActive){ /* 11cf: no repaint into a dark, sleeping panel (see above) */ }
    else if(currentState==ST_MENU && nextState==ST_MENU) dispMenu();
    // PIN entry uses the same menu-matched footer (WiFi fan + battery, no
    // status bar). Repaint it on the 2s tick so battery/mode stay live —
    // EXCEPT while a commit pulse is animating (the FX tick owns redraws then,
    // and a 2s repaint mid-pulse would stutter it) or during onboarding entry.
    else if(currentState==ST_PIN_ENTRY && pinFxMs==0) dispPin();
  }

  delay(10);
}
