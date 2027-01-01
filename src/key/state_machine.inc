// key/state_machine.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// runStateMachine(): what each state does.

// ── State machine ──────────────────────────────────────────────────────────
void runStateMachine(){
  if(tickSleepGesture()) return;   // both scroll buttons held 5s → sleep (global)

  if(relay1Enabled) webSocket.loop();
  if(relay2Enabled) webSocket2.loop();
  nip46ReplyPump();   // 20 Oct 2026: replies built by the worker task go out here
  if(nostrCarried()) btbPump();   // 10p (issue #11): a request the phone brought over Bluetooth
  if(g_nostrBtLife) cgDayPumpPhone();   // 11bu: CIPHER's day block the app sent on connect
  // EOSE-liveness failover. A relay can accept the TLS/WebSocket connection but
  // never send EOSE for our subscription (observed: relay.primal.net connecting
  // but silently not confirming the REQ — connect "succeeds" yet no client
  // requests ever arrive, ncSession stays inactive, the bunker client times out).
  // Disconnect-based failover can't catch this because the socket stays UP. So:
  // if bunker is active and the active relay has been CONNECTED for >8s without
  // EOSE, treat it as a dead relay and rotate to the next one in the pool. This
  // runs every loop iteration (runStateMachine is the per-loop service tick),
  // unlike pumpInputs which only runs inside blocking sub-loops.
  if(bunkerActive && wsInitialised && !signerEoseReceived && _relayConnectedAt){
    if(millis() - _relayConnectedAt > 8000){
      LOG_WS("[FAILOVER] relay[%d] connected but no EOSE in 8s — rotating\n", activeRelayIdx);
      _relayConnectedAt = 0;   // prevent immediate re-trigger before reconnect
      relayFailover();
    }
  }
  // Lazy-bring-up relay 2 after relay 1. See connectRelay2IfNeeded().
  // Doing this here (not in initWS) prevents the back-to-back TLS
  // handshakes that were doubling perceived activate latency.
  connectRelay2IfNeeded();

  // Motion auto-lock fired while a submenu was up: that submenu has now
  // broken out (via subMenuShouldYieldForApi) and may have forced
  // nextState=ST_MENU on its way out. Override it — a security lock must
  // win over the menu's exit target. Clear the flag here, once.
  if(motionLockFired){
    motionLockFired = false;
    nextState = ST_PIN_ENTRY;
  }

  // Remote (PWA) lock fired while a submenu was up: same override as motion —
  // the submenu has broken out (via subMenuShouldYieldForApi) and may have set
  // nextState=ST_MENU on exit; a remote lock must win and force the PIN screen.
  if(remoteLockFired){
    remoteLockFired = false;
    nextState = ST_PIN_ENTRY;
  }


  if(nextState!=currentState){
    // 10l: the PIN pad drawn during the door hand-off is the same screen: the
    // presses made on it while the boot finished are kept.
    const bool keepPresses = g_pinPreDrawn && nextState == ST_PIN_ENTRY; g_pinPreDrawn = false;
    if(!keepPresses) g_inputGateUntil = millis() + INPUT_GATE_MS;   // new screen: drop presses queued against the old one
    currentState=nextState;
    LOG_BOOT("[STATE] %d\n",(int)currentState);
    if(!keepPresses) clearButtonPending();  // V21_2: drop presses queued during the transition so they don't leak into the new screen
    if(currentState!=ST_SCANNING&&currentState!=ST_AIRGAP_SIGN){
      if(g_airgapLivePreview){ qrDiagFlush(); qrDumpFlush(); }  // V22.x: just left a scan — dump diag + frame now
                                              // (resident camera won't call cameraStop)
      g_airgapLivePreview=false;  // V21_2: stop drawing the live view off the scan path
      userScanActive=false;       // V22: user smart-scan session ended
      // V22: keep the camera RESIDENT when returning to the MENU, in ALL modes
      // (was OFFLINE-only). The AUTO/NETWORK "Insufficient RAM on 2nd scan" bug
      // is caused by the deinit→realloc cycle: live network services (mDNS /
      // web server / STA) allocate small internal-RAM chunks into the camera's
      // freed DMA region between scans, so the next init can't get its
      // contiguous ~37KB block. If the camera never frees that block (stays
      // warm across the menu trip), there is no freed region to fragment, so
      // repeat scans always succeed. A warm-idle timer in loop() stops the
      // camera after a few seconds at the menu so it doesn't hold RAM when the
      // user has actually walked away (see camWarmIdleStart handling).
      // Still stops on a Fix-A teardown scan (scanStoppedWifi) so WiFi rebuild
      // has a clean heap.
      // V22.x: keep the camera RESIDENT across the WHOLE post-scan ceremony, not
      // just ST_MENU. Tearing it down on the hot path (e.g. → ST_CONFIRM_EVENT)
      // calls esp_camera_deinit(), which on this S3 board hangs ~8s (GDMA torn
      // down while the LCD_CAM/XCLK is still clocking) and reclaims nothing — the
      // root cause of slow smart-scan + the "Insufficient RAM" on the next scan.
      // The airgap path is fast precisely because it NEVER deinits mid-session;
      // we extend that model to every scan path. The framebuffer + quirc are in
      // PSRAM (WiFi doesn't fragment that), and the resident camera already holds
      // its internal DMA block, so repeat scans reuse it with no re-init. WiFi
      // stays up throughout. The camera is released only at the menu via the
      // warm-idle timer (loop), or on sleep (goSleep) — neither of which is on a
      // hot path, so their deinit runs against an idle sensor and doesn't hang.
      // Resting states where the camera should stay warm (the sign ceremony +
      // menu). scanStoppedWifi still forces a real stop so a Fix-A WiFi rebuild
      // (if ever re-enabled) gets a clean heap.
      bool camResidentState = (currentState==ST_MENU ||
                               currentState==ST_CONFIRM_EVENT ||
                               currentState==ST_SHOW_SIGNED_QR ||
                               currentState==ST_APPROVAL ||
                               currentState==ST_PAIR_CONFIRM);
      bool keepCamWarm = (camResidentState && !scanStoppedWifi);
      if(!keepCamWarm){
      qrFound=false;cameraStop();
      // V21.1 FIX A: a device scan fully deinited WiFi for a clean camera heap.
      // Rebuild the SAME mode we tore down (captured in scanWifiRestoreMode).
      if(scanStoppedWifi){
        LOG_CAM("[CAM] FixA: scan done, restoring WiFi (mode=%d)\n", scanWifiRestoreMode);
        if(scanWifiRestoreMode==MODE_HOTSPOT){
          // apBringUp() re-inits the stack as AP via the Arduino WiFi layer
          // (which calls esp_wifi_init internally after our deinit) and also
          // restarts the cam server + mDNS. Fully self-contained.
          apBringUp();
        } else {
          // NETWORK: bring the STA stack back and hand off to the normal
          // reconnect machinery, which already does association -> waits for
          // DHCP/IP -> begins mDNS in the right order (see ANS_PROMOTE_WAIT).
          // Do NOT begin mDNS here: before re-association there is no IP, so it
          // would bind to nothing. The web server was never stopped (one-shot,
          // survives interface changes) so it needs no restart — it serves again
          // automatically once the link + IP return.
          g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
          WiFi.mode(WIFI_STA);
          wifiConnected = false;   // force maintenance loop to reconnect
          reconnecting  = true;    // loop sets its own reconnectIdx/Since
          // Do NOT MDNS.end() here: it frees no contiguous RAM (the leak we
          // fixed) and tearing the responder down only forces the leaky rebuild
          // on reconnect. The responder survives the WiFi cycle; the reconnect
          // path keeps it if the hostname is unchanged. currentMdnsName stays
          // accurate so that guard works.
        }
        scanStoppedWifi = false;
        scanWifiRestoreMode = -1;
      }
      camWarmIdleStart = 0;   // camera stopped — not warm-idle
      } else {
        // Camera kept warm at the menu — start the idle timer so loop() stops
        // it after CAM_WARM_IDLE_MS if the user doesn't scan again soon.
        if(cameraRunning) camWarmIdleStart = millis();
      }
    }
    switch(currentState){
      case ST_MENU:        if(menuIndex<0||menuIndex>3)menuIndex=0; btn1.resetHold();btn2.resetHold();btn4.resetHold();dispMenu(); break;
      case ST_ONBOARD:     runOnboarding();break;
      case ST_RELAYS:      dispRelays();break;
      case ST_PIN_ENTRY:   if(pinLockoutRemaining()>0) dispLockoutWait(); dispPin(); break;
      case ST_WAITING_CORACLE:
        if(bunkerActive){ nextState=ST_MENU; break; } // background mode — no dedicated screen
        dispWaiting();if(!wsStarted)initWS();break;
      case ST_APPROVAL:    dispApproval();break;
      case ST_PAIR_CONFIRM: btn2.resetHold(); btn4.resetHold();
                            g_pairCfSawRel = (btn2.stable == HIGH); g_pairCfLast = 0.0f;
                            buzzerOK(); dispPairConfirm(); break;
      case ST_BUNKER_STATUS:
        // Reset hold trackers so a leftover press doesn't immediately
        // transition us out. Initial draw; refreshed in the runtime loop.
        btn1.resetHold(); btn2.resetHold();
        dispBunkerStatus();
        break;
      case ST_SCANNING:
        heapIntegrity("scan-entry");   // DIAG: is the heap already corrupt before we touch the camera?
        pwrBoost(); // camera + QR decode needs full speed
        camHoldWake(); // camera DMA capture can't tolerate light sleep (10q: the scan's own hold)
        // V21.1 FIX A — On-demand WiFi deinit "refresh". The camera's DMA line
        // buffers need ~35KB CONTIGUOUS internal RAM. WiFi+webserver permanently
        // carve internal RAM down to a fragmented ~51KB that does not recover
        // until reboot — which is exactly why the ONLY manual workaround was
        // "offline + sleep + boot + scan". This automates that: fully
        // esp_wifi_deinit() to give WiFi's ~40KB back so internal RAM coalesces
        // toward the fresh-boot ~118KB, init the camera into that clean block,
        // scan, then re-init WiFi on scan exit.
        //
        // Gated to DEVICE-INITIATED scans only (scanApiPending=false): a PWA
        // remote scan needs WiFi up for the phone to receive the result, so it
        // cannot use this path (that path needs Fix B / JPEG, deferred).
        // Fires for BOTH network and hotspot (both have WiFi up fragmenting RAM);
        // we remember which so the exit restores the SAME mode (STA vs AP).
        // Gate on wifiConnected (ground truth: the radio is actually up and
        // fragmenting internal RAM) rather than effectiveMode, which can be
        // MODE_UNSET or stale if an AUTO->NETWORK promotion hasn't logged yet.
        // Capture the mode for the restore, defaulting to NETWORK (STA) if the
        // mode var is unset but WiFi is up as a station.
        // V22: Fix A (WiFi teardown for a clean camera heap) is RETIRED. The
        // address-book scan proved camera scanning works with WiFi fully up:
        // the framebuffer (fb_location=PSRAM) and the persistent quirc both
        // live in PSRAM, which WiFi does NOT fragment. Internal RAM only needs
        // the small camera DMA line buffers, which fit in the fragmented ~45KB
        // that remains online. So we scan IN PLACE — no WiFi.mode(OFF), no
        // reconnect, no dropped connection, no slow down/up cycle. The old
        // teardown also never actually coalesced internal RAM (internalLargest
        // stayed ~49KB before AND after WiFi off — "Fix A premise false"), so
        // it bought nothing but latency and a dropped link.
        //
        // SMART TEARDOWN: scan in place when there's enough contiguous internal
        // RAM (framebuffer + quirc are in PSRAM; only the camera DMA line buffers
        // need internal). Only when WiFi has fragmented internal RAM below the
        // camera's need do we tear WiFi down for a clean block, then restore it on
        // scan exit. Device-initiated scans only (a PWA scan needs WiFi up).
        // (Braced so the local decls don't cross later case labels in this switch.)
        {
        // Device-initiated scan with WiFi/bunker up needs a clean contiguous
        // internal-RAM block for the camera DMA. Two-step reclaim:
        //  1. If a bunker/WS TLS session is live, close it FIRST — its mbedTLS
        //     buffers (partly internal RAM) are NOT freed by WiFi.mode(OFF) alone,
        //     and a live session also keeps fragmenting RAM (the "camera won't
        //     work after bunker mode" symptom). Closing it ends the bunker session
        //     for this scan (fine: user is at the device scanning, not mid-remote-
        //     sign); they re-activate bunker afterward if needed.
        //  2. Re-check contiguous internal. If still below the camera's need, drop
        //     WiFi entirely for a clean block, then restore the same mode on exit.
        // SCAN-IN-PLACE (V22.x): the camera inits and runs reliably at the
        // ~31732 contiguous internal RAM available with WiFi up (bench-proven
        // across many cycles). The WiFi teardown never raised internalLargest
        // (it freed internalFree but not the contiguous block), so it bought no
        // RAM — and the repeated WiFi off/on cycling destabilised the network
        // stack (bunker hang after many scans). So we now scan IN PLACE in all
        // modes: no WiFi teardown, no bunker drop, no reconnect churn. The two
        // teardown branches below are gated off (false &&) but kept for reference.
        // MUTUAL EXCLUSION (V22.x): cam and bunker can't share contiguous RAM, so
        // starting a scan tears down any live bunker/WS session first. This frees
        // the TLS buffers so the camera gets its block. Bunker does NOT auto-resume
        // after the scan — the user re-activates it (they're physically at the
        // device scanning, not mid-remote-sign). WiFi itself stays up (scan-in-place).
        if(!scanApiPending && (bunkerActive || wsInitialised || ws2Initialised)){
          LOG_CAM("[CAM] mutual-excl: closing bunker/WS session before scan\n");
          webSocket.disconnect();
          webSocket2.disconnect();
          wsInitialised=false; ws2Initialised=false; wsStarted=false;
          bunkerActive=false;
          bunkerClearSignState();
          delay(50);   // let the TLS teardown free its buffers
        }
        size_t _contigForScan = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
        (void)_contigForScan;  // only referenced by the dormant teardown branch below
        const size_t CAM_SCAN_MIN_CONTIG = 34000;   // (dormant — see scan-in-place note)
        if(false && !scanApiPending && wifiConnected && effectiveMode!=MODE_OFFLINE
           && _contigForScan < CAM_SCAN_MIN_CONTIG){
          LOG_CAM("[CAM] FixA: contig %u < %u — tearing down WiFi for clean camera heap\n",
                  (unsigned)_contigForScan, (unsigned)CAM_SCAN_MIN_CONTIG);
          HEAPCK("before wifi teardown");
          int restoreMode = (effectiveMode==MODE_HOTSPOT) ? MODE_HOTSPOT : MODE_NETWORK;
          LOG_CAM("[CAM] FixA: WiFi OFF for clean camera heap (effMode=%d restore=%d)\n",
            (int)effectiveMode,(int)restoreMode);
          scanWifiRestoreMode = restoreMode;     // remember for the exit restore
          // Do NOT stop camServer: it is a one-shot (started once at boot), binds
          // INADDR_ANY, and is designed to survive interface changes — its task
          // keeps running and will serve again once the link returns. Stopping it
          // here left nothing on port 80 after the scan (the PWA-unreachable bug).
          // Do NOT MDNS.end() here either: bench-proven it frees no contiguous
          // RAM, and ending it forces the reconnect path to rebuild (which leaked
          // ~4KB/cycle — the camera-starvation bug). The mDNS responder allocation
          // is persistent across the WiFi off/on cycle; we keep currentMdnsName so
          // the reconnect guard leaves it in place. The interface is restored as
          // the same STA so the responder resumes serving once the link is back.
          // WiFi.mode(WIFI_OFF) deinits the WiFi stack THROUGH the Arduino layer
          // (calls esp_wifi_deinit underneath) — freeing the same ~40KB internal
          // RAM as a raw deinit, but keeping Arduino's WiFi state coherent so the
          // restore (WiFi.mode(STA)/apBringUp) re-inits cleanly. This is exactly
          // the path offline mode uses — i.e. the proven manual workaround,
          // automated. A raw esp_wifi_deinit() here would desync the Arduino
          // layer and make the restore unreliable.
          WiFi.disconnect(true);
          WiFi.mode(WIFI_OFF);
          delay(150);              // let frees coalesce
          HEAPCK("after wifi OFF");
          scanStoppedWifi = true;
        }
        }  // end smart-teardown local scope
        LOG_CAM("[CAM] Free heap: %d, Free PSRAM: %d\n", ESP.getFreeHeap(), ESP.getFreePsram());
        camWarmIdleStart=0;   // re-entering scan — cancel warm-idle stop
        qrDiagReset();        // V22.x: start a fresh deferred-diag tally for this scan
        qrDumpReset();        // V22.x: arm a fresh frame-dump capture for this scan
        pwrBoost();           // V22.x: match ST_AIRGAP_SIGN — the grab+quirc decode
                              // is heavy and MUST run at 240MHz. Smart-scan had no
                              // boost, so it ran at whatever clock it inherited
                              // (80MHz after a pwrIdle), cutting the effective frame
                              // rate to ~1/3. Dense/fast animated QRs (Blue Wallet)
                              // then only caught torn frames -> id=1 ECC fail; lower-
                              // density (Sparrow) tolerated the slow loop. This is
                              // the regression that broke Blue Wallet PSBT scanning.
        cameraStart();qrFound=false;
        // V22.x: flush stale frames. The camera is now kept RESIDENT between scans
        // (warm-idle), so the fb_count=1 buffer still holds the LAST frame from the
        // previous scan — the QR we just scanned. Without this, the first
        // qrScanOnce() grabs that stale frame and can RE-DECODE the old QR. Drain a
        // few frames (return each — fb_count=1 starves if not returned) with small
        // delays so a fresh capture replaces the leftover before the scan loop runs.
        if(cameraRunning){
          for(int _f=0; _f<4; _f++){
            camera_fb_t* _sf=esp_camera_fb_get();
            if(_sf) esp_camera_fb_return(_sf);
            vTaskDelay(pdMS_TO_TICKS(25));
          }
        }
        qrResultBuf[0]=0;   // clear any leftover decode result so a stale frame can't re-route
        g_airgapLivePreview=true; g_airgapUrGot=0; g_airgapUrTotal=0;  // V22: live camera feed via qrScanOnce (lets the user aim)
        spr.fillSprite(C_BG);
        uiHeader("SCAN QR");
        fSet(F_HEAD); spr.setTextColor(C_TEXT2);
        fDrawCentre("Starting camera...", 120, 108); fEnd();
        dispPush();break;
      case ST_SHOW_BUNKER_QR: {
        // Two-QR pager: https-wrapped (favillakey.io/bunker autofill) + raw
        // bunker:// (third-party apps). Blocking; handles its own input loop.
        // Don't log the URI — it embeds the live one-time pairing token in
        // the fragment. Length is enough to confirm it was built.
        LOG_WS("[BUNKER] HTTPS URI built (len=%d) — showing QR pager\n",
               (int)bunkerHttpsURI().length());
        bool normalExit = showBunkerQrPager();
        drainButtonsAfterTransition();
        if(normalExit) nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
        // else: a pairing PIN is pending — leave nextState alone so
        // runStateMachine's pendingDisplayMsg handler paints the overlay.
        return;
      }
      case ST_AIRGAP_SIGN: {
        pwrBoost(); // camera + QR decode needs full speed
        camHoldWake(); // camera DMA capture can't tolerate light sleep (10q)
        // V21_2: airgap scanning is OFFLINE-ONLY. Entry is gated to MODE_OFFLINE
        // in the Nostr submenu, so WiFi is never up here and there is nothing to
        // tear down — the camera always inits into the clean ~90KB contiguous
        // block. No airgapRestoreWifi() anywhere in this path: the device never
        // auto-transitions offline->online (going online is a manual menu action
        // only), so the WiFi heap-fragmentation that forced "reboot to scan
        // again" can never occur. Invariant guard below catches any future caller
        // that reaches this state in a non-offline mode.
        // Online signing is allowed (user's choice), but only an OFFLINE
        // session is a true airgap. Label honestly: "Airgap Sign" (green) when
        // the radio is actually off; "Sign" (amber) when online. We never tell
        // the user they're airgapped while WiFi is up.
        bool trueAirgap = (effectiveMode==MODE_OFFLINE);
        camWarmIdleStart=0;   // re-entering scan — cancel warm-idle stop
        // SMOOTH HANDOFF: when smart-scan (ST_SCANNING) detects a UR/PSBT and
        // routes here, the camera is already RESIDENT and a first UR frame is
        // carried in qrResultBuf. In that case there is no cameraStart() wait and
        // no reason to flash a static black "Scan unsigned event QR" splash — it
        // just interrupts the live view for one frame. Detect the warm handoff and
        // skip straight into the live preview so the camera feed continues
        // uninterrupted. A COLD entry (from the menu, camera not yet warm) still
        // gets the brief splash because cameraStart() genuinely takes a moment.
        bool warmHandoff = (lastState==ST_SCANNING && cameraRunning);
        cameraStart();qrFound=false;
        // V22.x: flush stale frames (resident camera holds the last frame). NOTE:
        // do NOT clear qrResultBuf here — the ST_SCANNING->ST_AIRGAP_SIGN handoff
        // carries the first UR frame in it; the UR decoder is idempotent on repeat
        // part indices, so flushing the camera buffer is safe and avoids a stale view.
        if(cameraRunning){
          for(int _f=0; _f<4; _f++){
            camera_fb_t* _sf=esp_camera_fb_get();
            if(_sf) esp_camera_fb_return(_sf);
            vTaskDelay(pdMS_TO_TICKS(25));
          }
        }
        g_airgapLivePreview=true; g_airgapUrGot=0; g_airgapUrTotal=0;  // V21_2: continuous live view + progress footer
        if(!warmHandoff){
          // Cold entry only: brief static frame while the camera warms. The live
          // preview (drawn by qrScanOnce via dispAirgapPreviewFrame) replaces it
          // on the very next decode cycle. No "BACK cancel" hint — matches the
          // no-hints UI; BACK still cancels.
          spr.fillSprite(C_BG);
          uiHeader(g_ceremonyBoot ? "AIRGAP CEREMONY"
                                  : (trueAirgap?"Airgap Sign":"Sign"),
                   trueAirgap?C_GREEN:C_EB_BRASS);
          fSet(F_HEAD); spr.setTextColor(C_TEXT2);
          fDrawCentre(g_ceremonyBoot ? "Scan transaction QR"
                                     : "Scan unsigned event QR", 120, 108);
          fEnd();
          dispPush();
        }
        drainButtonsAfterTransition();  // drop presses queued during cameraStart() so they don't leak into the scan loop
        break;
      }
      case ST_CIPHER:
        runCipherGame();
        drainButtonsAfterTransition();
        // In cover mode the game is the shell: dying or quitting restarts it.
        // ONLY the exit chord reveals the device, and it lands on the normal
        // state machine so a locked wallet still demands the PIN.
        if(coverModeActive && !cipherExitRequested){
          // currentState is ST_CIPHER right now, so nextState=ST_CIPHER would
          // NOT re-trigger the switch. Bounce through ST_MENU so the next tick
          // sees a real transition and re-enters the game.
          currentState = ST_MENU;
          nextState    = ST_CIPHER;
          break;
        }
        // Leaving COVER MODE specifically: lock first, then demand the PIN.
        // Landing on the menu was wrong — in cover mode the device was never
        // unlocked to begin with, so an exit that reveals the menu hands the
        // whole device to anyone who discovers the gesture. The game is only
        // camouflage; the PIN is the actual security, and a gesture must
        // never be a substitute for it. Wiping the key material here also
        // means a wallet unlocked BEFORE cover mode was entered does not stay
        // unlocked across the exit.
        if(cipherExitRequested){
          cipherExitRequested = false;
          coverModeActive     = false;   // cover is over for this session
          if(g_coverDoorPending){
            // The fork we skipped at cold boot, now that the cover is off.
            g_coverDoorPending = false;
            // No blDimOut() here: runDoorSelection() blocks until a choice is
            // made, so dimming first left the fork waiting on a black screen.
            g_doorChoice = runDoorSelection(false);   // cover exit: already an online life, PASSKEY not offered
            bootSplashActive = false;   // 10i: no boot-animation tail after a door screen
            doorSave(g_doorChoice);
            LOG_BOOT("[BOOT] cover exit: door choice=%d (1=NOSTR,2=BTC)\n",(int)g_doorChoice);
            if(g_doorChoice==DOOR_BTC){
              LOG_BOOT("[BOOT] BTC door -> requesting airgap ceremony boot\n");
              ceremonyRequest();   // reboots; never returns
            }
          }
          if(wallet.exists){
            clearKeyCache();
            fav_wipe(pinBuf, sizeof(pinBuf));
            fav_wipe(wallet.priv, 32);
            fav_wipe(wallet.seed, 64);
            wallet.hasSeed = false;
            wallet.unlocked = false; UV_FORGET();
            LOG_BOOT("[CIPHER] cover exit - locked, PIN required\n");
            blDimOut();
            currentState = ST_CIPHER;   // force a real transition into PIN entry
            nextState    = ST_PIN_ENTRY;
            dispPin();
            blDimIn();
            break;
          }
          // No key on the device: nothing to unlock, so the menu is correct.
        }
        // Dissolve back out: fade down over the game's last frame, paint the
        // menu while dark, fade back up. Deterministic — no async needed here.
        blDimOut();
        dispMenu();
        blDimIn();
        nextState=ST_MENU;
        break;
      default:break;
    }
    }
  switch(currentState){

    case ST_MENU:
      // 2×2 grid, CLOCKWISE ring index (0=Scan TL, 1=Nostr TR, 2=BTC BR,
      // 3=Settings BL). BTN1 = clockwise, BTN3 = anticlockwise.
      if(btn1.isPressed()){            // CLOCKWISE
        menuIndex=(menuIndex+1)%4;
        dispMenu();
      }
      else if(btn3.isPressed()){       // ANTICLOCKWISE
        menuIndex=(menuIndex+3)%4;     // -1 mod 4
        dispMenu();
      }
      else if(btn2.isPressed()){       // ENTER / SELECT
        switch(menuIndex){
          case 0: // SCAN → universal QR router (ST_SCANNING handles + routes)
            // V22 FIX: cancel any in-flight AUTO network transition before
            // scanning. An AUTO promote/fallback allocates large chunks of
            // internal RAM; if the camera inits its ~37KB contiguous DMA block
            // mid-transition they collide and the scan crashes. The user asked
            // to scan, so their intent takes the radio.
            autoNetCancel();
            scanRouterMode = SCAN_UNIVERSAL;
            userScanActive = true;
            lastHotspotRecheck = millis();  // reset the 90s recheck window on scan entry
            scanStart = millis();           // start the 30s scan timeout fresh
            nextState=ST_SCANNING;
            break;
          case 1: // NOSTR → Nostr sub-menu
            runNostrMenu();
            if(nextState==ST_MENU){ drainButtonsAfterTransition(); dispMenu(); }
            break;
#ifdef FAVILLA_RF_TEST
          case 2: // 11gb: the lab hub (lab build): Wi-Fi, Bluetooth, camera + screen
            runLabMode();
            if(nextState==ST_MENU){ drainButtonsAfterTransition(); dispMenu(); }
            break;
#else
          case 2: // CIPHER — the game, as a front tile (23 Sep 2026).
            // Replaces the BTC tile: in a Nostr life Bitcoin lives behind its
            // own door, so that tile could only open the "power off and choose
            // Bitcoin" explainer (which still fires when a PSBT is scanned
            // here). Same dissolve as the BACK-hold shortcut, which stays.
            // coverModeActive is NOT set, so exiting returns to the menu.
            cipherHoldReset();
            blDimOut();
            spr.fillSprite(C_BG); dispPush();
            blDimInAsync();
            drainButtonsAfterTransition();
            nextState = ST_CIPHER;
            break;
#endif
          case 3: // SETTINGS
            runSettingsMenu();
            if(nextState==ST_MENU){ drainButtonsAfterTransition(); dispMenu(); }
            break;
        }
      }
      else {
        // BTN4 (BACK) — at the top of the tree a SHORT press does nothing; the
        // 2 s hold-to-sleep is global (backHoldTick), so nothing to do here.
        if(btn4.isPressed()){ dispMenu(); }
      }
      break;

    case ST_RELAYS:
      if(currentState!=lastState){
        // One-time flush on entry — the ENTER press that selected "Relays" in
        // the Network menu can otherwise leak into this handler and instantly
        // toggle relay 0 before the screen is even shown. Drain all pending
        // edges + reset holds on the first frame, then take no action this pass.
        clearButtonPending();
        btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
        break;
      }
      // Real up/down now that the list is variable length — the old code
      // wrapped modulo 2 and treated UP as another DOWN, which was fine for
      // exactly two fixed rows and wrong for anything else.
      if(btn1.isPressed()){                                                   // DOWN
        if(relayCount>0) relaySelIdx=(relaySelIdx+1)%relayCount;
        dispRelays();
      }
      else if(btn3.isPressed()){                                              // UP
        if(relayCount>0) relaySelIdx=(relaySelIdx+relayCount-1)%relayCount;
        dispRelays();
      }
      else if(btn4.isPressed()){              // BACK → Settings (not home)
        // Reset the state BEFORE re-entering the grid. Otherwise currentState
        // stays ST_RELAYS the whole time we're back in the grid, so selecting
        // Relays again sets nextState=ST_RELAYS == currentState — the transition
        // (and thus dispRelays()) is skipped, leaving the relays page live in
        // code but never painted (stale screen shown).
        currentState = ST_MENU;
        nextState    = ST_MENU;
        runSettingsMenu();                    // re-enter the grid we came from
        if(nextState==ST_MENU){ drainButtonsAfterTransition(); dispMenu(); }
        break;
      }
      else if(btn2.isPressed()){
        if(relaySelIdx>=0 && relaySelIdx<relayCount){
          relayList[relaySelIdx].enabled = !relayList[relaySelIdx].enabled;
          saveRelayPrefs();
          // Disabling the relay we are CURRENTLY connected on must drop that
          // socket, or the device keeps using a relay the user just switched
          // off. Failover then picks the next enabled entry on reconnect.
          const char* activeNow = bunkerRelayForIdx(activeRelayIdx);
          if(!relayList[relaySelIdx].enabled && wsStarted && activeNow &&
             strcmp(activeNow, relayList[relaySelIdx].url)==0){
            LOG_BOOT("[RELAY] disabled the active relay - dropping socket\n");
            webSocket.disconnect();
            activeRelayIdx = 0;
          }
        }
        dispRelays();
      }
      break;

    case ST_PIN_ENTRY:
      if(currentState!=lastState){
        // One-time flush on entry to prevent button leakage. All four engines
        // now drive this screen (scroll up/down, enter, back), so drain all
        // four pending flags and reset hold timers.
        clearButtonPending();
        btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
        // 6-digit PINs (V1.x): all PINs are exactly PIN_NEW_LEN (6) digits —
        // both daily and spend, both setting and unlocking. (The legacy
        // variable-length / 4-digit path was dropped: a pre-existing wallet is
        // wiped on the OLD firmware before flashing this build, so the new
        // build never has to accept a non-6-digit PIN.) Arming happens only
        // when all 6 digits are entered (submit block below). PIN_MIN_LEN /
        // PIN_MAX_LEN remain defined for the SE which accepts variable lengths,
        // but the on-device entry UI is fixed at 6.
        pinTargetLen = PIN_NEW_LEN;
        {   // 11w: digits entered on the pad while the boot finished are kept
          char pp[9]; int pd = 0; bool pa = false, ps = false;
          if(!pinModeNew && prePinStop(pp, &pd, &pa, &ps)){
            memcpy(pinBuf, pp, PIN_NEW_LEN); pinBuf[PIN_NEW_LEN] = 0; pinDigit = pd; pinConfirm = pa; pinFxMs = 0;
            if(pa && !ps){ pinConfirm = false; pinDigit = pinTargetLen-1; g_pinAutoAt = pinAutoStart(); }   // 11gv: still in the sixth digit's wait
            mbedtls_platform_zeroize(pp, sizeof pp);
            dispPin();
            if(ps){ btn2.pending = true; btn2.pressEdge = millis(); btn2.armed = true; }   // submitted in the gap: the ENTER below runs now
            break;
          }
        }
        // Initialise the entry buffer to pinTargetLen zeros + NUL (pinBuf is
        // PIN_MAX_LEN+1 wide). Reset cursor/arm so a fresh entry always starts
        // clean regardless of which reset path led here.
        for(int _i=0;_i<pinTargetLen;_i++) pinBuf[_i]='0';
        pinBuf[pinTargetLen]=0;
        pinDigit=0; pinConfirm=false;
        pinFxMs=0;   // clear any stale commit pulse on fresh entry
        dispPin();
        break;
      }
      // ── Commit-pulse animation tick (effect E) ───────────────────────────
      // Non-blocking: while a pulse is active, redraw each loop pass so the
      // ring expands + the glyph flare ramps against the existing poll cadence
      // (~10ms → ~30 frames over PIN_FX_DUR). Buttons still poll below every
      // iteration, so the animation never stalls input. dispPin() self-clears
      // pinFxMs when the window elapses (one final clean frame).
      if(pinFxMs != 0 && !pinConfirm){
        dispPin();
      }
      // ── Four-button PIN entry (V21_2) ─────────────────────────────────────
      // Engine→physical mapping (see "Button scheme" at top of file): the
      // legacy two-button engine objects are repointed onto physical pins, so
      // here btn1=physical SCROLL DOWN, btn3=physical SCROLL UP, btn2=physical
      // ENTER, btn4=physical BACK.
      //   BTN3/BTN4 (btn3/btn1) : scroll current digit up / down (0–9 wrap)
      //   BTN1      (btn2)       : lock+advance; on 4th digit arms pinConfirm,
      //                           a 2nd press submits (existing submit block)
      //   BTN2      (btn4)       : back one digit to correct a mistake; while
      //                           armed (pinConfirm) it un-arms back to digit 4;
      //                           no-op on digit 1.
      // ENTER + BACK together = verify the device before typing the PIN.
      // (no local variable here: this is a switch case, and a later case label
      // may not jump past an initialised declaration)
      if(pinVerifyChord()){ dispPin(); break; }
      if(g_pinAutoAt && pinDigit != pinTargetLen-1) g_pinAutoAt = 0;   // 11gv: only ever for the sixth digit on screen
      if(pinAutoDue(g_pinAutoAt)) pinConfirm = true;                  // 11gv (#96): the queued ENTER below submits
      if(btn3.isPressed()){            // physical BTN4 = SCROLL UP
        if(!pinConfirm && !g_pinAutoAt){pinBuf[pinDigit]=((pinBuf[pinDigit]-'0'+1)%10)+'0';dispPin();}
      } else if(btn1.isPressed()){     // physical BTN3 = SCROLL DOWN
        if(!pinConfirm && !g_pinAutoAt){pinBuf[pinDigit]=((pinBuf[pinDigit]-'0'+9)%10)+'0';dispPin();}
      } else if(!pinChordDefer() && btn4.isPressed()){     // physical BTN2 = BACK
        if(g_pinAutoAt){ g_pinAutoAt = 0; dispPin(); }   // 11gv: BACK stops the wait
        else if(pinConfirm){
          // Un-arm: come back out of the "ready to submit" state to re-edit
          // the last digit.
          pinConfirm=false; pinDigit=pinTargetLen-1; dispPin();
        } else if(pinDigit>0){
          pinDigit--; dispPin();
        }
        // pinDigit==0 and not armed → no-op (stay on first digit).
      } else if(!pinChordDefer() && btn2.isPressed()){     // physical BTN1 = ENTER
        if(g_pinAutoAt){ g_pinAutoAt = 0; pinConfirm = true; }   // 11gv: a second ENTER in the wait submits at once
        if(!pinConfirm){
          // Stamp the commit pulse for the digit that just locked in (effect
          // E): ring expands from the hero-digit centre + brief glyph flare.
          pinFxDigit = pinBuf[pinDigit];
          pinFxMs    = millis(); if(pinFxMs == 0) pinFxMs = 1;  // 0 = idle sentinel
          if(++pinDigit==pinTargetLen){pinDigit=pinTargetLen-1; g_pinAutoAt=pinAutoStart();}   // 11gv (#96): the digit stays (its commit pulse plays) and goes in after PIN_AUTO_MS
          dispPin();
        }
        else{
          if(pinModeNew){
            // ── Two-door 4-phase PIN capture (V1.x) ───────────────────────
            // Each PIN is entered twice (confirm). We only fall through to the
            // SE provisioning below once BOTH PINs are captured + confirmed
            // (PINPHASE_DONE). A mismatched confirm restarts just THAT PIN.
            if(pinPhase != PINPHASE_DONE){
              // Helper: reset the entry UI for the next phase entry.
              auto resetEntryForNextPhase = [&](){
                for(int _i=0;_i<pinTargetLen;_i++) pinBuf[_i]='0';
                pinBuf[pinTargetLen]=0; pinDigit=0; pinConfirm=false;
              };
              if(pinPhase==PINPHASE_DAILY_SET){
                memcpy(dailyPinBuf,pinBuf,sizeof(pinBuf));
                pinPhase=PINPHASE_DAILY_CONFIRM; resetEntryForNextPhase(); dispPin(); break;
              }
              if(pinPhase==PINPHASE_DAILY_CONFIRM){
                if(memcmp(dailyPinBuf,pinBuf,pinTargetLen)!=0){
                  dispError("PINs did not match"); errorPause();
                  fav_wipe(dailyPinBuf, sizeof(dailyPinBuf));
                  pinPhase=PINPHASE_DAILY_SET; resetEntryForNextPhase(); dispPin(); break;
                }
                // Daily confirmed. Show the spend-PIN explainer once, then enter.
                pinPhase=PINPHASE_SPEND_SET; resetEntryForNextPhase();
                if(!spendExplainerShown){
                  spendExplainerShown=true;
                  // 29 Oct 2026 (page language): one headline, two grey
                  // lines, the action as a tracked footer. Was green, five
                  // lines and a lime pill, with the status footer underneath.
                  spr.fillSprite(C_BG);
                  uiTrackLabel("BTC PIN", 120, 14, C_EB_BRASS);
                  ebMarkSmall(101, 38, 6, 2);
                  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                  spr.drawString("Moves Bitcoin", 120 - spr.textWidth("Moves Bitcoin")/2, 92);
                  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                  spr.drawString("A second PIN, only for spending.", 120 - spr.textWidth("A second PIN, only for spending.")/2, 134);
                  spr.drawString("Make it different from Nostr.", 120 - spr.textWidth("Make it different from Nostr.")/2, 152);
                  fEndHard();
                  uiTrackLabel("ENTER TO SET IT", 120, 202, C_EB_BRASS);
                  dispPush();
                  { bool d=false; while(!d){ btn1.poll();btn2.poll();btn3.poll();btn4.poll();
                      if(btn2.isPressed())d=true; esp_task_wdt_reset(); delay(20);} }
                  clearButtonPending();
                }
                dispPin(); break;
              }
              if(pinPhase==PINPHASE_SPEND_SET){
                memcpy(spendPinBuf,pinBuf,sizeof(pinBuf));
                pinPhase=PINPHASE_SPEND_CONFIRM; resetEntryForNextPhase(); dispPin(); break;
              }
              if(pinPhase==PINPHASE_SPEND_CONFIRM){
                if(memcmp(spendPinBuf,pinBuf,pinTargetLen)!=0){
                  dispError("PINs did not match"); errorPause();
                  fav_wipe(spendPinBuf, sizeof(spendPinBuf));
                  pinPhase=PINPHASE_SPEND_SET; resetEntryForNextPhase(); dispPin(); break;
                }
                // Both PINs captured + confirmed. Optional soft note if equal —
                // no nag, never block (spec §8 Q2).
                if(memcmp(dailyPinBuf,spendPinBuf,pinTargetLen)==0){
                  LOG_BOOT("[onboard] note: daily == spend PIN (allowed, separate-secret protection forfeit)\n");
                  // 25 Sep 2026: say it on the screen too. Still allowed, still
                  // no block - but the user should know what they gave up.
                  // 29 Oct 2026: the default is now CHANGE IT (the old
                  // screen kept the same PIN on ENTER, and its "BACK change"
                  // was not even wired: DOWN changed it). Keeping it takes a
                  // deliberate DOWN then ENTER.
                  int ssel = 0; bool keep = false;
                  clearButtonPending();
                  for(;;){
                    spr.fillSprite(C_BG);
                    uiTrackLabel("SAME PIN TWICE", 120, 14, C_EB_BRASS);
                    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK);
                    spr.drawString("With one PIN, anyone who learns it", 120 - spr.textWidth("With one PIN, anyone who learns it")/2, 44);
                    spr.drawString("can open Nostr and move Bitcoin.", 120 - spr.textWidth("can open Nostr and move Bitcoin.")/2, 62);
                    fEndHard();
                    ppCard(96, 58, "CHANGE IT", "Recommended", ssel==0, C_EB_BRASS, ppIconRedo);
                    ppCard(162, 58, "KEEP SAME PIN", "One PIN for both doors", ssel==1, C_EB_BRASS, ppIconLock);
                    dispPush();
                    bool decided = false;
                    while(!decided){
                      pumpInputs(); btn3.poll(); btn4.poll(); esp_task_wdt_reset();
                      if(btn1.isPressed() || btn3.isPressed()){ ssel = ssel ? 0 : 1; break; }
                      if(btn2.isPressed()){ keep = (ssel == 1); decided = true; }
                      if(btn4.isPressed()){ keep = false; decided = true; }   // BACK = change it
                      delay(10);
                    }
                    if(decided) break;
                  }
                  clearButtonPending();
                  if(!keep){
                    fav_wipe(spendPinBuf, sizeof(spendPinBuf));
                    pinPhase=PINPHASE_SPEND_SET; resetEntryForNextPhase(); dispPin(); break;
                  }
                }
#ifdef FAVILLA_PASSKEY_DOOR
                // 30 Oct 2026 (passkey door spec v1.0 s.5): a third PIN, made
                // in the same onboarding as the other two, so its object
                // exists before MODE_PCR's policy names it.
                pinPhase=PINPHASE_PASSKEY_SET; resetEntryForNextPhase();
                spr.fillSprite(C_BG);
                uiTrackLabel("VAULT PIN", 120, 14, C_EB_BRASS);
                ebMarkSmall(101, 38, 6, 2);
                fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                spr.drawString("Signs you in", 120 - spr.textWidth("Signs you in")/2, 92);
                fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                spr.drawString("For passkeys, passwords and codes.", 120 - spr.textWidth("For passkeys, passwords and codes.")/2, 134);
                spr.drawString("Asked once each time you use them.", 120 - spr.textWidth("Asked once each time you use them.")/2, 152);
                fEndHard();
                uiTrackLabel("ENTER TO SET IT", 120, 202, C_EB_BRASS);
                dispPush();
                { bool d=false; while(!d){ btn1.poll();btn2.poll();btn3.poll();btn4.poll();
                    if(btn2.isPressed())d=true; esp_task_wdt_reset(); delay(20);} }
                clearButtonPending();
                dispPin(); break;
              }
              if(pinPhase==PINPHASE_PASSKEY_SET){
                memcpy(passkeyPinBuf,pinBuf,sizeof(pinBuf));
                pinPhase=PINPHASE_PASSKEY_CONFIRM; resetEntryForNextPhase(); dispPin(); break;
              }
              if(pinPhase==PINPHASE_PASSKEY_CONFIRM){
                if(memcmp(passkeyPinBuf,pinBuf,pinTargetLen)!=0){
                  dispError("PINs did not match"); errorPause();
                  fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf));
                  pinPhase=PINPHASE_PASSKEY_SET; resetEntryForNextPhase(); dispPin(); break;
                }
                if(memcmp(passkeyPinBuf,dailyPinBuf,pinTargetLen)==0 || memcmp(passkeyPinBuf,spendPinBuf,pinTargetLen)==0)
                  LOG_BOOT("[onboard] note: passkey PIN equals another PIN (allowed)\n");
                pinPhase=PINPHASE_DONE;
                // Fall through to provisioning below.
              }
#else
                pinPhase=PINPHASE_DONE;
                // Fall through to provisioning below. pinBuf still holds the
                // (matching) spend PIN; provisioning uses dailyPinBuf/spendPinBuf.
              }
#endif
            }
            // (Legacy "key already in wallet.priv, just store" quick-branch
            //  removed in the SE051 migration — wallet.priv is never populated
            //  with key material under the no-key-in-RAM model, so the branch
            //  was unreachable. v22 dropped it as well.)
            if(restoringKey){
              restoringKey=false;
              g_obWasRestore=true;   // bench 2 Nov 2026: pkrPendingStore() below needs to know (relay restore pending)
              dispEmberWorking("Saving","SEALING KEY",nullptr);
              bool restoreOk = false;           // 15 Oct 2026 (N11): carried out of the spinner scope
              const char* restoreWhy = nullptr;
              {
                // Live spinner during the ATECC encrypt + NVS writes. Scoped so
                // it stops before the "Key restored" verification screen paints.
                BgSpin _spin(C_GREEN);
                // ── SE051 provisioning — TWO-DOOR (V1.x) ─────────────────
                // Words restore (pendingRestoreSeedValid): full two-door — seed
                // wrapped under SPEND, scalar under DAILY. nsec-import (no seed):
                // Nostr-only wallet, so only the daily-bound scalar is written;
                // the spend PIN object is still provisioned for a uniform object
                // map but guards nothing until the user re-onboards with words.
                bool obOk=true;
                // v5.1: every wallet lives on a fresh SE object generation (no
                // PIN or auth object is ever deleted, so a new wallet cannot
                // reuse the old ids). Must precede every object below.
                if(!favilla::se_begin_new_generation()){
                  LOG_BOOT("[onboard] WARN: no free SE object generation\n"); obOk=false;
                }
                if(obOk) forgetLinkedDevicesForNewWallet();   // 11fs/11ft: the new wallet knows no phone (only once its generation is taken)
                if(obOk && !favilla::se_provision_recovery_auth()){
                  LOG_BOOT("[onboard] WARN: recovery auth object failed\n"); obOk=false;   // v4.1: must precede every policied object
                }
                // PIN mods (13 Dec 2026, #128): S, then the G0's keys, BEFORE the PIN
                // objects - the SE holds the G0's stand-ins, made from K_G0.
                if(obOk && !favilla::mode_btc_secret_begin()){
                  LOG_BOOT("[onboard] WARN: BTC secret generation failed\n"); obOk=false;
                }
                if(obOk && !favilla::se_g0_deliver_keys()){
                  LOG_BOOT("[onboard] WARN: G0 keys not delivered\n"); obOk=false;
                }
                if(!obOk) restoreWhy = favilla::se_space_full() ? "The secure chip is full." : favilla::se_generations_full() ? "All 63 setup slots are used." : "An old setup is still on it.";
                if(obOk && !favilla::se_pin_provision_obj(favilla::SE_OBJ_PIN_DAILY,(const uint8_t*)dailyPinBuf,PIN_NEW_LEN)){
                  LOG_BOOT("[onboard] WARN: SE daily PIN provision failed\n"); obOk=false;
                } else if(obOk && !favilla::se_pin_provision_obj(favilla::SE_OBJ_PIN_SPEND,(const uint8_t*)spendPinBuf,PIN_NEW_LEN)){
                  // 15 Oct 2026: "obOk &&" added. Without it a failed recovery
                  // object fell through to here and re-created the spend PIN
                  // on top of a half-provisioned chip.
                  LOG_BOOT("[onboard] WARN: SE spend PIN provision failed\n"); obOk=false;
                }
#ifdef FAVILLA_PASSKEY_DOOR
                if(obOk && !favilla::se_passkey_pin_provision((const uint8_t*)passkeyPinBuf,PIN_NEW_LEN)){   // 30 Oct 2026: before MODE_PCR names it
                  LOG_BOOT("[onboard] WARN: SE passkey PIN provision failed\n"); obOk=false;
                }
                if(obOk) pkFailsClear();
#endif
                if(obOk) g_btcPins.forget();   // a new BTC PIN starts with no wrong tries
                // Spend session: only MODE_PCR needs to exist before the seed key
                // policy references it (only if a seed exists).
                if(obOk && pendingRestoreSeedValid){
                  if(!favilla::se_pin_session_open_obj(favilla::SE_OBJ_PIN_SPEND,spendPinBuf)){
                    LOG_BOOT("[onboard] WARN: SE spend session failed\n"); obOk=false;
                  } else if(!favilla::mode_pcr_ensure_exists()){   // two-door: PCR must exist for the key policy
                    LOG_BOOT("[onboard] WARN: MODE_PCR create failed\n"); obOk=false;
                  }
                  // 17 Dec 2026 (#87): the latest-copy table, in this fresh generation,
                  // before anything else can plant an object at its id.
                  // Not fatal: without it the KEY works as before (copies untracked).
                  if(obOk && !favilla::se_fresh_create("onboarding")){
                    LOG_BOOT("[onboard] WARN: latest-copy table create failed (continuing: copies not tracked)\n");
                  }
                  favilla::se_pin_session_close();   // close spend session
                }
                // Seed wrap key + seed store + daily wrap key + pair-wrap + scalar
                // under the DAILY session (seed key is daily-written since 11 Sep —
                // see se_provision_wrap_key_core, same-object entries not OR'd).
                if(obOk){
                  if(!favilla::se_pin_session_open_obj(favilla::SE_OBJ_PIN_DAILY,dailyPinBuf)){
                    LOG_BOOT("[onboard] WARN: SE daily session failed\n"); obOk=false;
                  } else {
                    // PIN mods: S was generated and delivered with the G0's keys
                    // before the PIN objects (above); not again here.
                    // Isolated signer FIRST (its auth object is referenced by the
                    // seed key (v3), daily key + scalar policies, seed_store()
                    // needs the G0's keys for the inner wrap (SEEDSEAL), and the
                    // G0 needs K_SE before it can open its own SCP03 session
                    // for the reset below).
                    if(obOk && !favilla::se_provision_g0_identity()){
                      LOG_BOOT("[onboard] WARN: G0 identity provision failed\n"); obOk=false;
                    }
#ifdef FAVILLA_PK_RESTORABLE
                    if(obOk) pkrPendingSeal();   // before the seed store closes the G0's seal window
#endif
                    if(obOk && pendingRestoreSeedValid){
                      if(!favilla::se_provision_aes_wrap_key_seed()){
                        LOG_BOOT("[onboard] WARN: SE seed wrap key failed\n"); obOk=false;
                      } else if(!(pendingRestoreMode==PP_MODE_SESSION
                                    ? favilla::seed_store_entropy(pendingRestoreEntropy, pendingRestoreWc)
                                    : favilla::seed_store(pendingRestoreSeed))){
                        LOG_BOOT("[onboard] WARN: SE seed store failed\n"); obOk=false;
                      }
                    }
                    // Two-door: the G0 puts the latch at the canonical NEUTRAL
                    // base (a freshly created PCR reads neutral but extends from
                    // a different base). Only the G0 may reset; its one-shot is
                    // still armed because onboarding follows a real boot.
                    if(obOk){
                      I2C_LOCK();          // recursive mutex — safe to nest
                      bool mr = g0_mode_reset();
                      I2C_UNLOCK();
                      if(!mr){ LOG_BOOT("[onboard] WARN: G0 mode reset failed\n"); obOk=false; }
                    }
                    // Extend NEUTRAL -> NOSTR so the MODE==NOSTR-gated daily key works.
                    if(obOk && !favilla::mode_pcr_set_nostr_in_open_session()){
                      LOG_BOOT("[onboard] WARN: mode->NOSTR failed\n"); obOk=false;
                    }
                    if(obOk && !favilla::se_provision_aes_wrap_key_daily()){
                      LOG_BOOT("[onboard] WARN: SE daily wrap key failed\n"); obOk=false;
                    }
                    if(!favilla::se_provision_pair_wrap_key()){
                      LOG_BOOT("[onboard] WARN: SE pair wrap key provision failed (remote cold-unlock unavailable until next on-device unlock)\n");
                    }
                    if(!favilla::se_provision_nostr_scalar(pendingRestoreKey)){
                      LOG_BOOT("[onboard] WARN: SE Nostr scalar provision failed\n"); obOk=false;
                    }
                    // 11fu (#78): the DM key, from the same Nostr key (restorable). Not
                    // fatal: without it the DM cache uses the old route until the next setup.
                    if(obOk && !favilla::se_provision_dm_key(pendingRestoreKey)){
                      LOG_BOOT("[onboard] WARN: DM key not made (the DM cache falls back to the G0 route)\n");
                    }
#ifdef FAVILLA_PK_RESTORABLE
                    if(obOk) pkrPendingStore(); else pkrPendingClear();
#endif
                  }
                }
                memset(pendingRestoreKey,0,32);  // wipe pending key
                PKR_OB_WIPE();                   // restorable passkeys: nothing pending survives onboarding
                fav_wipe(dailyPinBuf, sizeof(dailyPinBuf)); fav_wipe(spendPinBuf, sizeof(spendPinBuf)); fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf));
                restoreOk = obOk;
                if(!obOk){
                  // N11: nothing below may claim success. Wipe what RAM holds
                  // and let the failure screen offer the recovery wipe.
                  favilla::se_pin_session_close();
                  fav_wipe(pendingRestoreSeed, 64);
                  mbedtls_platform_zeroize(pendingRestoreEntropy, sizeof(pendingRestoreEntropy)); pendingRestoreMode=0;
                  pendingRestoreSeedValid = false;
                  LOG_BOOT("[onboard] RESTORE FAILED - nothing was saved as a usable wallet; offering the recovery wipe\n");
                } else {
                wallet.exists=true; wallet.unlocked=true;
                }

                // Two-door: do NOT mirror the seed into wallet.seed. A restored
                // wallet is unlocked on Door 1 (Nostr + watch-only); spending
                // requires a spend session at TX time. Just flag that a seed
                // exists (wrapped) so BTC views know to read the cached xpub.
                if (pendingRestoreSeedValid) {
                  wallet.hasSeed = true;
                  LOG_KEY("[RESTORE] Seed wrapped under spend PIN (not resident)\n");
                  // Capture the watch-only account xpub while the restored seed
                  // is still in RAM (it is wiped immediately below).
                  // 15 Oct 2026: persists nothing now; clears any old copy.
                  btc_erase_persisted();
                  if(!btc_persist_account_xpub(pendingRestoreSeed)){
                    LOG_BOOT("[onboard] WARN: account xpub persist failed (watch-only will need seed)\n");
                  }
                  fav_wipe(pendingRestoreSeed, 64);
                  mbedtls_platform_zeroize(pendingRestoreEntropy, sizeof(pendingRestoreEntropy)); pendingRestoreMode=0;
                  pendingRestoreSeedValid = false;
                }
              }
              if(!restoreOk) dispSetupFailedForever(restoreWhy);   // N11: never returns
              // NSEC EXPORT REMOVED — the key cannot leave the device.
              //
              // This used to show the imported nsec as a QR "for backup". That
              // is no longer possible, and deliberately so: the scalar is sealed
              // under K_G0 inside the isolated signer, so this processor cannot
              // recover it. Restoring the feature would require a signer command
              // that returns the plaintext key — and any such command is callable
              // by a compromised ESP32, which would defeat the entire isolation.
              //
              // No user loses a backup path. An nsec-import user supplied the key
              // and still holds wherever they got it from; a BIP-39 user has the
              // seed phrase, which re-derives the Nostr key via NIP-06. What
              // changes is that the device is no longer a second copy.
              if(keyIsNsecImport){
                keyIsNsecImport=false;
                obFinishPage("NOSTR KEY", "Key restored", "Keep your original nsec safe.",
                             "This KEY can never export it.", "ENTER TO CONTINUE", C_EB_INK);
              } else {
                // Clean completion screen — matches the keygen "ALL SET" close.
                // No key shown: the full npub exports via QR/PWA, and a hex
                // fragment isn't the npub a client displays, so it'd only
                // mislead. Just confirm the wallet is back.
                obFinishPage("ALL SET", "KEY ready", "Restored from your words.",
                             nullptr, "ENTER TO START");
              }
              offerWifiSetup();   // optional WiFi step (reboots if accepted)
              nextState=ST_MENU; break;
            }
            dispEmberWorking("Generating","GATHERING ENTROPY",nullptr); { BgSpin _s(C_EB_BRASS); delay(480); }
            // ── BIP39 key generation ──────────────────────────
            // Word count selection screen
            prefer24Words=true;      // 24 is the default — see uiBox comment below
            { bool wc_done=false;
              while(!wc_done){
                spr.fillSprite(C_BG);
                uiAsk("Recovery words", "Both are equally secure");
                // 24 FIRST and default. Measured on this codebase: BIP-39's
                // checksum is 4 bits at 12 words and 8 at 24, so 94.2% of
                // single-word typos are caught at 12 vs 99.6% at 24. A 12-word
                // owner has roughly a 6% chance that one mistyped word restores
                // a valid-looking WRONG wallet with no error at all. The default
                // should not sit on that.
                ppCard32(56, 84, "24 WORDS", "Traditional",       prefer24Words,  C_GREEN, ppIconWords24_32);
                ppCard32(148,84, "12 WORDS", "Easier to back up", !prefer24Words, C_GREEN, ppIconWords12_32);
                dispPush();
                while(true){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  // Engine→physical: btn1=SCROLL DOWN, btn3=SCROLL UP (both
                  // just toggle the two options), btn2=ENTER (confirm). btn4
                  // (BACK) is intentionally a no-op — the PIN is already set
                  // and the key is about to be derived; there is no clean
                  // back target from here.
                  if(btn1.isPressed() || btn3.isPressed()){ prefer24Words=!prefer24Words; break; }
                  if(btn2.isPressed()){ wc_done=true; break; }
                  delay(10);
                }
                delay(200);
              }
            }

            int entropy_len = prefer24Words ? 32 : 16;
            uint8_t entropy[32]={0};

            // ── Entropy source: two chips, or verifiable Dice ────────────────
            // OVERLAY: board = SE051 grid XOR camera grid, entropy =
            //       SHA-256(board). Both layers are shown and the board is the
            //       hash pre-image, so the owner can redo the arithmetic
            //       off-device. Neither chip vendor can determine the key alone:
            //       the SE051 is on I2C and never sees a camera frame, the
            //       camera never sees the SE051's output, so a backdoor in
            //       either part cannot cancel the other. The camera layer is
            //       refused below 128 bits, which is what keeps that claim true
            //       rather than decorative.
            // Dice: SHA-256(ascii rolls) ONLY — the standard Coldcard/SeedSigner
            //       construction the owner can reproduce off-device to verify the
            //       KEY didn't cheat. Trusts the dice, not the device, for this
            //       seed. The only path that survives a fully compromised device.
            //
            // The old SE-ONLY option is deliberately GONE. It was strictly
            // dominated: the same 256 asserted bits when the SE051 is healthy,
            // and nothing at all if it is not. generateSeedEntropy() stays in
            // the tree because seed_entropy.h is still host-tested and other
            // callers use the mix, but onboarding no longer offers it. As of
            // this change generateSeedEntropy() has NO remaining callers —
            // seed_entropy.h is kept for its host-tested pure mix and its KAT
            // vectors, not because anything on the device runs it.
            // Abandoning a source returns HERE, to the choice — not to an
            // error screen and the main menu. Backing out of 99 dice rolls is
            // a change of mind, not a failure, and "Not enough dice rolls" +
            // dumped to the menu made it read like one. The PIN is already
            // set by this point, so there is no clean exit backwards; the loop
            // ends when a source actually produces entropy.
            bool haveEntropy=false;
            bool useDice=false;
            static bool sel=false;   // false=Dice (top), true=Sensors. Remembered
                                     // across retries so a second pass starts
                                     // where the user left off.
            while(!haveEntropy){
            { bool src_done=false;
              while(!src_done){
                spr.fillSprite(C_BG);
                uiAsk("Seed source", "Where your randomness comes from");
                // Dice FIRST, which also makes it the highlighted default —
                // the selector always starts on the top box. Named by the
                // PROPERTY each path buys plus its cost in time; "SE051" is a
                // part number and means nothing to a first-time owner.
                char dsub[40];
                snprintf(dsub,sizeof dsub,"BEST  -  %d real rolls",
                         prefer24Words?99:50);
                ppCard32(56, 84, "DICE",    dsub,                          !sel, C_GREEN, ppIconDice32);
                ppCard32(148,84, "SENSORS", "Two chips, about a minute",   sel, C_AMBER, ppIconCpu32);
                dispPush();
                while(true){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  if(btn1.isPressed() || btn3.isPressed()){ sel=!sel; break; }
                  if(btn2.isPressed()){ src_done=true; break; }
                  delay(10);
                }
                delay(200);
              }
              useDice=!sel;   // dice is the TOP box now
            }

            if(useDice){
              // ── The ask, before the work ────────────────────────────────
              // 99 rolls is several minutes of a person's life and the whole
              // value of it collapses if they invent the numbers. Say that
              // plainly, once, before they start — not as a warning buried in
              // the roll screen.
              {
                bool ok=false, quit=false;
                while(!ok && !quit){
                  spr.fillSprite(C_BG);
                  uiAsk("Roll them for real", "This only works if you do");
                  ppIconDice32(104, 56, C_GREEN, C_BG);
                  fSet(F_BODY); spr.setTextColor(C_TEXT2);
                  fDrawCentre("Use a real die and enter",       120, 108);
                  fDrawCentre("exactly what it shows.",         120, 128);
                  fEnd();
                  fSet(F_BODY); spr.setTextColor(C_MUTED);
                  fDrawCentre("Invented numbers make",          120, 160);
                  fDrawCentre("an invented key.",               120, 180);
                  fEnd();
                  dispPush();
                  while(true){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                    if(btn2.isPressed()){ ok=true; break; }
                    if(btn4.isPressed()){ quit=true; break; }
                    esp_task_wdt_reset(); delay(10); }
                  delay(200);
                }
                if(quit) continue;          // back to the source choice
              }
              // ── DICE PATH: entropy = SHA-256(ascii rolls)[:len]. No SE, no tag. ──
              runDiceRoll(prefer24Words ? 99 : 50);
              if(!g_diceRollValid){
                // Exited before enough rolls — FAIL CLOSED, never a weak seed.
                // Not an error: they changed their mind. Straight back to the
                // choice, no scolding, no trip to the main menu.
                mbedtls_platform_zeroize(g_diceEntropy, sizeof(g_diceEntropy));
                continue;
              }
              memcpy(entropy, g_diceEntropy, entropy_len);
              mbedtls_platform_zeroize(g_diceEntropy, sizeof(g_diceEntropy));
              g_diceRollValid=false;
              haveEntropy=true;
              LOG_KEY("[KEY] entropy source: DICE (verifiable, SHA-256 of rolls)\n");
            } else {
              // ── OVERLAY PATH: entropy = SHA-256(SE051 grid XOR camera grid) ──
              // runEntropyOverlay() is THE function — there is no separate
              // "verify mode", because a device that can tell it is being
              // audited can behave differently in the path that matters. The
              // hex for both layers, the board and the entropy is always shown;
              // the owner is free to ignore it.
              //
              // Fail closed, same doctrine as the dice path: it returns false
              // if the SE051 does not respond, if both layers are constant, or
              // if the camera layer is under 128 bits. Do NOT add a fallback to
              // the SE alone — proceeding on one source is exactly the defect
              // that cost Coldcard Mk3 users their coins.
              if(!runEntropyOverlay()){
                // Backed out, or refused (SE051 silent, camera under 128 bits).
                // Same treatment as dice: back to the choice.
                mbedtls_platform_zeroize(entropy, sizeof(entropy));
                continue;
              }
              memcpy(entropy, g_ovlEntropy, entropy_len);
              mbedtls_platform_zeroize(g_ovlEntropy, sizeof(g_ovlEntropy));
              g_ovlValid=false;
              haveEntropy=true;
              LOG_KEY("[KEY] entropy source: OVERLAY (SE051 xor camera, verifiable)\n");
            }
            }   // end while(!haveEntropy)
            // SECURITY: never log raw entropy — it derives the seed phrase
            // and full private key. Anyone reading the USB-CDC stream during
            // key generation could reconstruct the wallet.
            LOG_KEY("[KEY] entropy generated: %d bytes\n", entropy_len);

            char bwords[24][12]={};
            int word_count=0;
            uint8_t priv[32]={0}, pub[32]={0};

            dispEmberWorking("Generating","DERIVING SEED",nullptr);

            char mnemonic[300]={0};
            uint8_t seed[64]={0};
            uint8_t seedWords[64]={0}, fpWords[4]={0}, fpFinal[4]={0};
            char pass[PP_MAX+1]={0}; bool hasPass=false;
            {
              // Live spinner during the heavy derive (PBKDF2 + NIP-06 +
              // pubkey). break on any failure unwinds this scope, which stops
              // the spinner via the guard's destructor, then exits the case.
              BgSpin _spin(C_GREEN);
              if(!bip39_entropy_to_words(entropy,entropy_len,bwords,&word_count)){
                mbedtls_platform_zeroize(entropy, sizeof(entropy));
                dispError("BIP39 words failed");errorPause(); nextState=ST_MENU; break;
              }
              // F3: raw seed entropy is dead the moment the words exist. Do
              // not leave it on the stack through word display, confirmation
              // and SE provisioning.
              mbedtls_platform_zeroize(entropy, sizeof(entropy));
              for(int w=0;w<word_count;w++){ if(w>0) strcat(mnemonic," "); strcat(mnemonic,bwords[w]); }
              if(!bip39_mnemonic_to_seed(mnemonic,"",seed)){
                dispError("Key setup failed (E1)");errorPause(); nextState=ST_MENU; break;
              }
#ifdef FAVILLA_PK_RESTORABLE
              pkrPendingFromSeed(seed);   // words-only seed: restorable passkeys never depend on a passphrase
#endif
              // Words-only fingerprint for the WRITE THESE DOWN footer and the
              // fingerprint screen. The seed derived here IS the wallet unless
              // a passphrase is added after the quiz (below), in which case it
              // is re-derived and this one is only shown as "words only".
              if(!ppMasterFingerprint(seed,fpWords)){
                dispError("Fingerprint failed");errorPause(); nextState=ST_MENU; break;
              }
              memcpy(seedWords, seed, 64);
            }

            // NOTE (passphrase drop, 24 Sep 2026): the SE is NOT touched yet.
            // Provisioning moved below the word-verify quiz so that (a) the
            // optional passphrase can change the seed after the words are
            // backed up, and (b) nothing is written to the SE or the G0 until
            // the owner has proven the backup exists. Until then the device
            // holds only words + PIN buffers in RAM.


            // Show seed phrase pages (4 words per page). Words rendered at
            // F_HEAD (Inter-Semibold 16px) — larger and bolder than the old
            // F_BODY 12px so they're easy to transcribe accurately. Paging:
            // BTN4 (scroll up) pages back to re-read; BTN1 advances (and
            // finishes past the last page). BTN2 also advances.
            // Outer do/while lets the "written it down?" gate send the user
            // back to re-read the words (sets seedPagesShowAgain) before they
            // proceed to verification.
            // ── Explainer: what the recovery words are & why to guard them ──
            // Shown once before the words. A signing device's whole security
            // model rests on the user understanding this screen, so it's worth
            // a deliberate beat: the words ARE the wallet, anyone who sees them
            // controls it, and there's no recovery if lost. Enter to continue.
            {
              bool explDone=false;
              while(!explDone){
                // 29 Oct 2026 (page language): one red label, one headline,
                // one line, and the words appear only on a 1.5 s hold of ENTER,
                // so a stray tap can't put them on screen.
                spr.fillSprite(C_BG);
                uiTrackLabel("BEFORE YOU LOOK", 120, 14, C_RED);
                fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                spr.drawString("These words", 120 - spr.textWidth("These words")/2, 52);
                spr.drawString("are your keys", 120 - spr.textWidth("are your keys")/2, 84);   // 29 Oct 2026: was "money" (Josh)
                fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                spr.drawString("Paper only. Anyone who sees them", 120 - spr.textWidth("Paper only. Anyone who sees them")/2, 128);
                spr.drawString("can take everything.", 120 - spr.textWidth("can take everything.")/2, 146);
                fEndHard();
                uiHoldFooter("HOLD ENTER TO SHOW", "Somewhere private", 0.0f);
                dispPush();
                unsigned long shown = millis(); float last = 0;
                drainButtonsAfterTransition();
                while(!explDone){
                  btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  esp_task_wdt_reset();
                  btn2.isPressed();
                  float hp = holdSince(btn2, shown, 1500);
                  if(hp >= 1.0f){ btn2.resetHold(); explDone = true; break; }
                  if(hp > 0 || last > 0){ uiHoldFooter("HOLD ENTER TO SHOW", hp > 0 ? "Let go to stop" : "Somewhere private", hp);
                                          dispPushRegion(0, 196, 240, 44); last = hp; }
                  delay(15);
                }
              }
            }

            bool seedPagesShowAgain=false;
            do {
            seedPagesShowAgain=false;
            {
              int totalPages = word_count/4;
              int pg = 0;
              bool seedPagesDone = false;
              while(!seedPagesDone){
                spr.fillSprite(C_BG);
                // Caution lives in the HEADER now. As a body line it was a
                // fifth piece of text competing with the four words for the
                // same vertical space.
                // 29 Oct 2026 (board O3): four words large in Archivo Bold 28,
                // each number in brass beside it (a number is as important as
                // the word), "words 5 to 8 of 24", the fingerprint, page dots.
                uiTrackLabel("WRITE THESE DOWN", 120, 12, C_EB_GREY);
                for(int w=0;w<4;w++){
                  int idx=pg*4+w, y=38+w*36;
                  char num[4]; snprintf(num,4,"%d",idx+1);
                  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full);
                  spr.setTextColor(C_EB_BRASS); spr.drawString(num, 62 - spr.textWidth(num), y);
                  spr.setTextColor(C_EB_INK);   spr.drawString(bwords[idx], 76, y);
                }
                fEndHard();
                { char l[32]; snprintf(l, sizeof l, "words %d to %d of %d", pg*4+1, pg*4+4, word_count);
                  spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                  spr.drawString(l, 120 - spr.textWidth(l)/2, 184); fEndHard(); }
                { char fps[16]; snprintf(fps,sizeof fps,"FP %02x%02x%02x%02x",
                                         fpWords[0],fpWords[1],fpWords[2],fpWords[3]);
                  fSet(F_MONO); spr.setTextColor(C_EB_GREY);
                  fDrawCentre(fps,120,202); fEnd(); }
                { int k = totalPages, wdt = k*5 + (k-1)*7, x = 120 - wdt/2;
                  for(int i = 0; i < k; i++) spr.fillRect(x + i*12, 226, 5, 5, i == pg ? C_EB_BRASS : C_EB_LINE); }
                dispPush();
                // Paging model: scroll DOWN = next page, and on the last page
                // it advances to the gate. Scroll UP = previous page (stays on
                // page 1 at the top — it's a review control). Enter also
                // advances, mirroring scroll-down, so either works.
                bool acted=false;
                while(!acted){
                  btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  esp_task_wdt_reset();
                  if(btn1.isPressed() || btn2.isPressed()){   // DOWN / ENTER → next / advance
                    if(pg<totalPages-1){ pg++; } else { seedPagesDone=true; }
                    acted=true;
                  } else if(btn3.isPressed()){                // UP → previous (review)
                    if(pg>0){ pg--; } acted=true;
                  }
                  delay(20);
                }
                delay(150);
              }
            }

            // ── Gate: "have you written them down?" ───────────────────────
            // Make the user explicitly affirm they've recorded the seed, with
            // an easy path back to re-read. EITHER scroll direction returns to
            // the seed pages; only BTN1 (Enter) accepts and moves to verify.
            {
              bool gateDone=false;
              while(!gateDone){
                spr.fillSprite(C_BG);
                // 29 Oct 2026 (page language): no pill, no status footer.
                uiTrackLabel("BACKUP", 120, 14, C_EB_GREY);
                fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                spr.drawString("All written down?", 120 - spr.textWidth("All written down?")/2, 70);
                fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                spr.drawString("We'll check a few words next.", 120 - spr.textWidth("We'll check a few words next.")/2, 112);
                spr.drawString("UP or DOWN to read them again.", 120 - spr.textWidth("UP or DOWN to read them again.")/2, 130);
                fEndHard();
                uiTrackLabel("ENTER TO CHECK", 120, 204, C_EB_BRASS);
                dispPush();
                bool acted=false;
                while(!acted){
                  btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  esp_task_wdt_reset();
                  if(btn2.isPressed()){
                    // ENTER (physical BTN1 = btn2 engine) → accept, verify.
                    gateDone=true; acted=true;
                  } else if(btn1.isPressed() || btn3.isPressed()){
                    // EITHER scroll direction (btn1=DOWN, btn3=UP) → back to
                    // the seed pages to re-read.
                    seedPagesShowAgain=true; gateDone=true; acted=true;
                  }
                  delay(20);
                }
              }
            }
            // (do/while now closes after the verification block below, so a
            // "preview seed again" choice during verify also re-runs the seed
            // display.)

            // ── Spot-check verification ───────────────────────────────────
            // Verify a handful of random positions (standard wallet practice —
            // a spot check confirms the user actually recorded the seed without
            // the tedium of all 24, which just trains people to screenshot).
            // Each question: the correct word + 2 decoys pulled from the full
            // BIP-39 list (leaks nothing about which words are in the seed),
            // shuffled. BTN3/BTN4 move the highlight, BTN1 selects. A wrong
            // pick reshuffles that same position and asks again.
            {
              const int VERIFY_COUNT = 4;   // positions to test (12 or 24 words)
              // Outer loop: the WHOLE test restarts on any wrong answer (with
              // fresh random positions + decoys each run). This is the anti-
              // brute-force guard — with 3 options per question, per-question
              // retry alone lets a user spam ENTER and luck through (~1/3 per
              // tap). Restarting the entire run on any miss makes guessing
              // statistically and practically infeasible (you'd need a clean
              // sweep of all VERIFY_COUNT in one go), which is the friction
              // that nudges a genuine user to go check their written copy.
              bool testPassed=false;
              int failCount=0;             // wrong answers this run-through
              const int FAILS_BEFORE_OFFER=3;  // after this many, offer a re-read
              while(!testPassed){
                bool verifyRestart=false;   // set true by a wrong answer
                bool showOffer=false;        // set true by BACK (offer re-read)

                // Pick VERIFY_COUNT distinct random positions in [0,word_count).
                int positions[4];
                for(int i=0;i<VERIFY_COUNT;i++){
                  bool dup; int p;
                  do{ dup=false; p=esp_random()%word_count;
                      for(int j=0;j<i;j++) if(positions[j]==p){dup=true;break;}
                  }while(dup);
                  positions[i]=p;
                }

                for(int q=0; q<VERIFY_COUNT && !verifyRestart; q++){
                  int pos = positions[q];
                  bool wordOK=false;
                  while(!wordOK && !verifyRestart){
                    // Build 3 options: correct word + 2 distinct decoys from the
                    // full wordlist that differ from the correct word.
                    const char* opts[3];
                    opts[0]=bwords[pos];
                    for(int d=1; d<3; d++){
                      const char* cand; bool clash;
                      do{ clash=false;
                          cand=BIP39_WORDS[esp_random()%2048];
                          for(int e=0;e<d;e++) if(strcmp(opts[e],cand)==0){clash=true;break;}
                      }while(clash);
                      opts[d]=cand;
                    }
                    // Shuffle the 3 options (Fisher–Yates) so the correct slot
                    // isn't predictable; track where the correct word landed.
                    for(int i=2;i>0;i--){ int j=esp_random()%(i+1);
                      const char* t=opts[i]; opts[i]=opts[j]; opts[j]=t; }
                    int correctSlot=0;
                    for(int i=0;i<3;i++) if(strcmp(opts[i],bwords[pos])==0){correctSlot=i;break;}

                    int sel=0;            // highlighted option
                    bool picked=false;
                    while(!picked){
                      spr.fillSprite(C_BG);
                      // 29 Oct 2026 (board O4): "Which is word 8?" large, three
                      // options, the chosen one brass-filled, check dots below.
                      uiTrackLabel("CHECK YOUR BACKUP", 120, 14, C_EB_GREY);
                      char hd[32]; snprintf(hd,sizeof hd,"Word %d is",pos+1);
                      fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                      spr.drawString(hd, 120 - spr.textWidth(hd)/2, 38); fEndHard();
                      for(int i=0;i<3;i++){
                        int oy=82+i*44;
                        bool hot=(i==sel);
                        if(hot){ spr.fillRoundRect(24,oy,192,38,8,C_EB_BRASS); }
                        else   { spr.drawRoundRect(24,oy,192,38,8,C_EB_LINE); }
                        spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(hot ? C_BG : C_EB_INK);
                        int tw=spr.textWidth(opts[i]);
                        spr.drawString(opts[i],120-tw/2,oy+8);   // 29 Oct 2026: +3 px, the words sat high in the 38 px card (photo) fEndHard();
                      }
                      { int k = VERIFY_COUNT, wdt = k*5 + (k-1)*7, x = 120 - wdt/2;
                        for(int i = 0; i < k; i++) spr.fillRect(x + i*12, 222, 5, 5, i == q ? C_EB_BRASS : (i < q ? C_EB_BRASS2 : C_EB_LINE)); }
                      dispPush();
                      // Input: btn3=UP, btn1=DOWN (move highlight), btn2=SELECT,
                      // btn4=BACK → bring up the "show words again?" offer at any
                      // time (set verifyRestart so we leave the q-loop, and
                      // showOffer so the offer runs instead of an immediate
                      // restart).
                      bool acted=false;
                      while(!acted){
                        btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                        esp_task_wdt_reset();
                        if(btn3.isPressed()){ sel=(sel+2)%3; acted=true; }      // up
                        else if(btn1.isPressed()){ sel=(sel+1)%3; acted=true; } // down
                        else if(btn2.isPressed()){ picked=true; acted=true; }   // select
                        else if(btn4.isPressed()){ showOffer=true; verifyRestart=true; acted=true; } // back → offer
                        delay(20);
                      }
                      if(showOffer) break;   // leave pick loop immediately
                      if(picked){
                        if(sel==correctSlot){ wordOK=true; buzzerOK(); }
                        else {
                          // Wrong — redraw with the SELECTED pill turned red and
                          // its label replaced by "WRONG! TRY AGAIN", hold briefly,
                          // then RESTART THE WHOLE TEST (fresh positions/decoys).
                          buzzerFail();
                          failCount++;
                          // 29 Oct 2026 (page language): the same page as the
                          // question, the wrong card outlined red with the word
                          // left in place (so you see what you picked), and a
                          // red NOT THAT ONE label above the dots. No header,
                          // no footer, no pill.
                          spr.fillSprite(C_BG);
                          uiTrackLabel("CHECK YOUR BACKUP", 120, 14, C_EB_GREY);
                          fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                          spr.drawString(hd, 120 - spr.textWidth(hd)/2, 38); fEndHard();
                          for(int i=0;i<3;i++){
                            int oy=82+i*44;
                            bool bad=(i==sel);
                            spr.drawRoundRect(24,oy,192,38,8,bad ? C_RED : C_EB_LINE);
                            if(bad) spr.drawRoundRect(25,oy+1,190,36,7,C_RED);
                            spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(bad ? C_RED : C_EB_GREY);
                            int tw=spr.textWidth(opts[i]);
                            spr.drawString(opts[i],120-tw/2,oy+8);   // 29 Oct 2026: +3 px, the words sat high in the 38 px card (photo) fEndHard();
                          }
                          uiTrackLabel("NOT THAT ONE", 120, 216, C_RED);
                          dispPush();
                          delay(1400);
                          // Discard any presses the user spammed during the
                          // 1400ms hold — the background poll task keeps setting
                          // pending flags while we delay(), and without this the
                          // queued taps would fire instantly on the next screen
                          // (offer / next question), causing accidental picks.
                          clearButtonPending();
                          picked=true;          // exit pick loop
                          verifyRestart=true;   // bail out of q-loop → outer while re-runs
                        }
                      }
                    }
                  }
                }

                // Completed the q-loop without a restart → all words correct.
                if(!verifyRestart){ testPassed=true; break; }

                // Show the "re-read seed?" offer if the user pressed BACK
                // during a question (showOffer), OR after repeated wrong
                // answers (so a stuck user isn't left guessing forever). The
                // offer is a two-pill selector: scroll up/down moves the
                // highlight, ENTER accepts the highlighted option.
                if(showOffer || failCount >= FAILS_BEFORE_OFFER){
                  failCount=0;   // reset so the offer recurs every N misses
                  bool offerDone=false; bool wantsPreview=false;
                  int osel=0;    // 0 = "Show words again", 1 = "Keep trying"
                  // Drain anything queued before the offer takes input.
                  clearButtonPending();
                  while(!offerDone){
                    // 29 Oct 2026 (page language): matches CHECK YOUR BACKUP.
                    // Two cards instead of an amber pill and a ghost pill.
                    spr.fillSprite(C_BG);
                    uiTrackLabel("CHECK YOUR BACKUP", 120, 14, C_EB_GREY);
                    fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                    spr.drawString("Missed one?", 120 - spr.textWidth("Missed one?")/2, 38);
                    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                    spr.drawString("Look at your words again and", 120 - spr.textWidth("Look at your words again and")/2, 76);
                    spr.drawString("check what you wrote down.", 120 - spr.textWidth("check what you wrote down.")/2, 94);
                    fEndHard();
                    ppCard(122, 54, "SEE THE WORDS",    "Then check again",     osel==0, C_EB_BRASS, ppIconWords);
                    ppCard(182, 54, "KEEP TRYING",      "Ask me another word",  osel==1, C_EB_BRASS, ppIconRedo);
                    dispPush();
                    bool acted=false;
                    while(!acted){
                      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                      esp_task_wdt_reset();
                      // btn3=UP, btn1=DOWN move the highlight between the two
                      // pills; btn2=ENTER accepts the highlighted option.
                      if(btn3.isPressed()){ osel=(osel+1)%2; acted=true; }      // up
                      else if(btn1.isPressed()){ osel=(osel+1)%2; acted=true; } // down (2 items → toggle)
                      else if(btn2.isPressed()){
                        wantsPreview=(osel==0); offerDone=true; acted=true;
                      }
                      delay(20);
                    }
                  }
                  if(wantsPreview){
                    seedPagesShowAgain=true;  // enclosing do/while re-shows seed
                    break;                    // leave the verify while-loop
                  }
                  // else: fall through, outer while re-runs the test fresh
                }
              }
            }
            // Close the seed-display loop: re-runs the whole seed pages + gate
            // sequence if the gate's scroll-back OR the verify "show words
            // again" offer requested it. Verify only proceeds to the QR on a
            // clean pass (seedPagesShowAgain stays false).
            } while(seedPagesShowAgain);

            // ── Passphrase (optional) + fingerprint, then seal ──────────────
            // After the quiz: offer a BIP-39 passphrase (NONE first and
            // highlighted). If one is added the seed is re-derived and the
            // fingerprint screen shows both numbers; either way the owner
            // sees the wallet fingerprint before anything is sealed. BACK on
            // the fingerprint screen returns to the passphrase choice.
            int ppMode = PP_MODE_NONE;
            while(true){
              bool rehearsed=false;
              int m = ppCollectMode(pass, sizeof pass, false, &rehearsed);
              ppMode = (m<0) ? PP_MODE_NONE : m;
              hasPass = (ppMode==PP_MODE_BAKED) || (ppMode==PP_MODE_SESSION && rehearsed);
              if(hasPass){
                dispEmberWorking("Generating","APPLYING PASSPHRASE",nullptr);
                bool okp;
                { BgSpin _spin(C_GREEN);
                  okp = bip39_mnemonic_to_seed(mnemonic,pass,seed) && ppMasterFingerprint(seed,fpFinal); }
                if(!okp){ dispError("Key setup failed (E1)");errorPause(); mbedtls_platform_zeroize(pass,sizeof pass); continue; }
              } else {
                memcpy(seed, seedWords, 64); memcpy(fpFinal, fpWords, 4);
              }
              LOG_KEY("[PASS] create: passphrase=%s fp=%02x%02x%02x%02x\n",
                      hasPass?"yes":"no", fpFinal[0],fpFinal[1],fpFinal[2],fpFinal[3]);
              if(ppFingerprintConfirm(fpWords, fpFinal, hasPass, false)) break;
              mbedtls_platform_zeroize(pass,sizeof pass);
              mbedtls_platform_zeroize(seed,64);
            }
            // The passphrase is consumed: the derived seed is what gets
            // sealed. It is never stored anywhere.
            mbedtls_platform_zeroize(pass,sizeof pass);
            // v4: per-session wallet — Nostr from the words alone, and the
            // provisioning below seals the ENTROPY (rebuilt from the words),
            // not this seed. The rehearsal passphrase is already gone.
            if(ppMode==PP_MODE_SESSION) memcpy(seed, seedWords, 64);
            mbedtls_platform_zeroize(seedWords,64);

            dispEmberWorking("Securing","SEALING YOUR KEYS",nullptr);
            {
              // Live spinner through NIP-06 + the SE/G0 provisioning below.
              // break on any failure unwinds this scope (stopping the
              // spinner) and exits the case with nextState=ST_MENU, as before.
              BgSpin _spin(C_GREEN);
              if(!nostr_key_from_seed(seed, false, priv)){   // 11fo: a new wallet always takes the standard NIP-06 path
                dispError("Key setup failed (E2)");errorPause(); nextState=ST_MENU; break;
              }
              if(!curve_xonly_key(priv,pub)){
                dispError("Key setup failed (E3)");errorPause(); nextState=ST_MENU; break;
              }

              // Keep the spinner running through the ATECC encrypt + slot/seed
              // writes too — these include ECCX08.begin() settle delays (~120ms)
              // that previously ran AFTER the guard closed, leaving the dots
              // frozen at the end of generation. Now they animate the whole way.
              memcpy(wallet.pub,pub,32);
              fav_wipe(wallet.priv, 32);  // key lives in the SE only
              wallet.exists=true; wallet.unlocked=true;

              // ── SE051 provisioning — TWO-DOOR order (V1.x) ────────────────
              // The seed wrap key binds to the SPEND PIN, the scalar wrap key
              // to the DAILY PIN. Each key must be written inside a session
              // against its bind PIN. So the choreography is:
              //   1. provision DAILY PIN object
              //   2. provision SPEND PIN object
              //   3. open SPEND session → seed wrap key (spend-bound) → store
              //      the seed (wrapped under spend) → close spend session
              //   4. open DAILY session → daily wrap key → pair-wrap → scalar
              //      (scalar wrapped under daily)
              //   5. NO seed mirror into wallet.seed — Door-1 unlock must never
              //      hold the seed; it is unwrapped transiently only at TX time
              //      inside a spend session.
              // Any failure bails to menu; the wipe net (Delete Key) can recover
              // a partial provision (v5.1: by wiping its secrets; the next onboarding runs on a fresh SE object generation).
              #define OB_FAIL(msg) do{ dispError(msg); errorPause(); \
                  favilla::se_pin_session_close(); \
                  fav_wipe(priv, 32); fav_wipe(seed, 64); PKR_OB_WIPE(); \
                  fav_wipe(dailyPinBuf, sizeof(dailyPinBuf)); fav_wipe(spendPinBuf, sizeof(spendPinBuf)); fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf)); \
                  nextState=ST_MENU; }while(0)
              // v4.1 BRICK GUARD: the recovery credential goes in FIRST - every
              // object written below names it (DELETE only) in its policy.
              // v5.1: a fresh SE object generation for this wallet (no PIN or
              // auth object is ever deleted, so the old ids are never reused).
              if(!favilla::se_begin_new_generation()){
                OB_FAIL(favilla::se_space_full() ? "The secure chip is full. Wiping does not free it." : favilla::se_generations_full() ? "All 63 setup slots are used. Wiping does not free one." : "An old setup is still on it."); break;
              }
              forgetLinkedDevicesForNewWallet();   // 11fs/11ft: the new wallet knows no phone (only once its generation is taken)
              if(!favilla::se_provision_recovery_auth()){
                OB_FAIL("Recovery key failed"); break;
              }
              // PIN mods (13 Dec 2026, #128): S, then the G0's keys, BEFORE the PIN
              // objects - the SE holds the G0's stand-ins, made from K_G0.
              if(!favilla::mode_btc_secret_begin()){
                OB_FAIL("BTC secret failed"); break;
              }
              if(!favilla::se_g0_deliver_keys()){
                OB_FAIL("G0 keys failed"); break;
              }
              if(!favilla::se_pin_provision_obj(favilla::SE_OBJ_PIN_DAILY,(const uint8_t*)dailyPinBuf,PIN_NEW_LEN)){
                OB_FAIL("Nostr PIN failed"); break;
              }
              if(!favilla::se_pin_provision_obj(favilla::SE_OBJ_PIN_SPEND,(const uint8_t*)spendPinBuf,PIN_NEW_LEN)){
                OB_FAIL("BTC PIN failed"); break;
              }
#ifdef FAVILLA_PASSKEY_DOOR
              if(!favilla::se_passkey_pin_provision((const uint8_t*)passkeyPinBuf,PIN_NEW_LEN)){   // 30 Oct 2026: before MODE_PCR names it
                OB_FAIL("Vault PIN failed"); break;
              }
              pkFailsClear();
#endif
              g_btcPins.forget();   // a new BTC PIN starts with no wrong tries
              // Spend session → seed wrap key + seed store.
              if(!favilla::se_pin_session_open_obj(favilla::SE_OBJ_PIN_SPEND,spendPinBuf)){
                OB_FAIL("Spend session failed"); break;
              }
              // Two-door: create MODE_PCR now (no mode set). The seed wrap key's
              // policy REFERENCES this PCR by id, so it must exist before the
              // key is provisioned. No mode transition is needed here: the seed
              // key grants ENCRYPT with no mode clause (only DECRYPT is gated on
              // MODE==BTC), so the seed wrap below works from any mode. That is
              // what lets onboarding need just ONE transition (-> NOSTR below),
              // which the G0's single per-boot reset can supply.
              if(!favilla::mode_pcr_ensure_exists()){
                OB_FAIL("MODE_PCR create failed"); break;
              }
              // 17 Dec 2026 (#87): the latest-copy table, in this fresh generation.
              // Not fatal: without it the KEY works as before (copies untracked).
              if(!favilla::se_fresh_create("onboarding")){
                LOG_BOOT("[onboard] WARN: latest-copy table create failed (continuing: copies not tracked)\n");
              }
              favilla::se_pin_session_close();   // close spend session
              // Daily session → seed wrap key + seed store + daily wrap key +
              // pair-wrap + scalar. Since 11 Sep the SEED key is WRITTEN and the
              // seed WRAPPED from the DAILY session: the daily PIN holds
              // ENC|WRITE|DELETE on that key and the spend PIN holds DEC gated on
              // MODE==BTC (same-object policy entries are not OR'd on this
              // applet — see se_provision_wrap_key_core). ENC has no mode clause,
              // so this works before the latch is touched.
              if(!favilla::se_pin_session_open_obj(favilla::SE_OBJ_PIN_DAILY,dailyPinBuf)){
                OB_FAIL("Daily session failed"); break;
              }
              // PIN mods: S was generated and delivered with the G0's keys before
              // the PIN objects (above); not again here.
              // v3 (16 Sep 2026): G0 identity BEFORE the seed key and the seed
              // store. The seed key's DEC entry now names the G0 auth object,
              // and seed_store() asks the G0 (SEEDSEAL) for the inner wrap
              // layer, which needs the G0's keys (SETKEYS) to be in place.
              // Isolated signer FIRST: the seed key's, the daily wrap key's and
              // the scalar's policies all reference the G0 auth object, so it
              // must exist before any of them is written — AND the G0 must
              // hold K_SE before it can open its own SCP03 session below.
              if(!favilla::se_provision_g0_identity()){
                OB_FAIL("G0 identity failed"); break;
              }
#ifdef FAVILLA_PK_RESTORABLE
              pkrPendingSeal();   // before the seed store closes the G0's seal window
#endif
              if(!favilla::se_provision_aes_wrap_key_seed()){
                OB_FAIL("Seed wrap key failed"); break;
              }
              {
                bool stored;
                if(ppMode==PP_MODE_SESSION){
                  const char* wp[24]; for(int w=0;w<word_count;w++) wp[w]=bwords[w];
                  uint8_t ent[32]={0}; int elen=0;
                  stored = bip39_words_to_entropy(wp, word_count, ent, &elen)
                           && favilla::seed_store_entropy(ent, word_count);
                  mbedtls_platform_zeroize(ent, sizeof(ent));
                } else {
                  stored = favilla::seed_store(seed);
                }
                if(!stored){ OB_FAIL("Seed store failed"); break; }
              }
              // Two-door: now walk through the NOSTR door. Resets MODE_PCR to
              // neutral and extends to NOSTR on this daily session (gated to
              // the daily PIN), so the MODE==NOSTR-gated daily wrap key below
              // is usable, and the device ends onboarding in NOSTR mode.
              // Two-door: now that the G0 has its identity, have IT reset the
              // mode latch to the canonical NEUTRAL base. This is required, not
              // cosmetic: a freshly CREATED PCR reads neutral but extends from a
              // different internal base, so extending it directly would land on
              // a value matching no gate. Only the G0 can produce the canonical
              // base (PINs no longer hold the reset right), and its one-shot is
              // still armed because onboarding follows a real boot.
              {
                I2C_LOCK();          // recursive mutex — safe to nest here
                bool mr = g0_mode_reset();
                I2C_UNLOCK();
                if(!mr){ OB_FAIL("G0 mode reset failed"); break; }
              }
              // Extend NEUTRAL -> NOSTR on this daily session, so the
              // MODE==NOSTR-gated daily wrap key below is usable and the device
              // ends onboarding in NOSTR mode.
              if(!favilla::mode_pcr_set_nostr_in_open_session()){
                OB_FAIL("Mode->NOSTR failed"); break;
              }
              if(!favilla::se_provision_aes_wrap_key_daily()){
                OB_FAIL("Daily wrap key failed"); break;
              }
              // Path-A: NO-AUTH device-identity wrap key for cold remote unlock.
              // Non-fatal — remote cold-unlock just stays unavailable until the
              // lazy-migration hook creates it on a later on-device unlock.
              if(!favilla::se_provision_pair_wrap_key()){
                LOG_BOOT("[onboard] WARN: SE pair wrap key provision failed (remote cold-unlock unavailable until next on-device unlock)\n");
              }
              if(!favilla::se_provision_nostr_scalar(priv)){
                OB_FAIL("Scalar provision failed"); break;
              }
              // 11fu (#78): the DM key, from the same Nostr key (restorable). Not
              // fatal: without it the DM cache uses the old route until the next setup.
              if(!favilla::se_provision_dm_key(priv)){
                LOG_BOOT("[onboard] WARN: DM key not made (the DM cache falls back to the G0 route)\n");
              }
#ifdef FAVILLA_PK_RESTORABLE
              pkrPendingStore();
#endif
              #undef OB_FAIL
              fav_wipe(priv, 32); // scalar now in SE; zero the RAM copy
              // Two-door: do NOT mirror the seed into wallet.seed. The device is
              // unlocked on Door 1 (daily session open), which grants Nostr +
              // watch-only BTC only. Spending requires a fresh spend session at
              // TX time. Cache the account xpub for watch-only viewing elsewhere.
              wallet.hasSeed = true;   // a seed EXISTS (wrapped); not resident
              // 15 Oct 2026: the account xpub is NOT stored on this chip any
              // more (a Nostr life must hold no Bitcoin information). The G0
              // hands it over at every Bitcoin door. This call only clears any
              // copy an older firmware left behind.
              btc_erase_persisted();
              if(!btc_persist_account_xpub(seed)){
                LOG_BOOT("[onboard] WARN: account xpub persist failed (watch-only will need seed)\n");
              }
              fav_wipe(seed, 64);
              // Zero the captured PINs now that provisioning succeeded.
              fav_wipe(dailyPinBuf, sizeof(dailyPinBuf)); fav_wipe(spendPinBuf, sizeof(spendPinBuf)); fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf));
            }

            // ── Backup checked (29 Oct 2026, page language) ──────────────────
            // Was a green ring + tick, a green pill and "One last step: save the
            // backup QR", which contradicted the QR page's own "Don't photograph
            // or save this". Now: the ember resolves (same as every success on
            // the KEY), then one plain page. Nothing says "save" anywhere.
            dispEmberResolve("Words confirmed", "WORDS CONFIRMED", nullptr, true);
            obFinishPage("BACKUP CHECKED", "Words confirmed", "Keep the paper somewhere safe.",
                         "Nobody else should ever see it.", "ENTER TO CONTINUE");

            // ── Seed QR: clone to a second Favilla Key ────────────────────
            // This QR is a plain space-separated BIP-39 mnemonic. The restore
            // path scans it verbatim into bip39_mnemonic_to_seed, so a second
            // Favilla Key can read it directly to become an identical backup
            // device. It is NOT SeedQR/UR/BBQr, so it's Favilla-to-Favilla
            // only — wording stays specific so users don't try third-party
            // wallets. Framed as "scan into another Key now", never "save the
            // image", to steer away from the screenshot trap.
            // 29 Oct 2026: OPTIONAL, and off by default. The QR is the whole
            // mnemonic in plain text; it used to appear for everyone, framed
            // as a required "last step". Most owners have no second KEY, and
            // putting the seed on screen for nothing is pure risk (a camera in
            // the room, a screen recording). Now: ask, default NOT NOW; COPY
            // NOW needs a 1.5 s hold of ENTER before the QR appears.
            bool showClone = false;
            { int csel = 0; clearButtonPending();
              while(true){
                spr.fillSprite(C_BG);
                uiTrackLabel("SECOND KEY", 120, 14, C_EB_GREY);
                fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                spr.drawString("Copy to a KEY?", 120 - spr.textWidth("Copy to a KEY?")/2, 38);
                fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                spr.drawString("Only with a second Favilla KEY", 120 - spr.textWidth("Only with a second Favilla KEY")/2, 74);
                spr.drawString("in your hand, right now.", 120 - spr.textWidth("in your hand, right now.")/2, 92);
                fEndHard();
                ppCard(118, 54, "NOT NOW",  "Finish setup",                  csel==0, C_EB_BRASS, ppIconTick);
                ppCard(178, 54, "COPY NOW", "QR for the other KEY",   csel==1, C_EB_BRASS, ppIconQr);
                dispPush();
                bool decided = false;
                while(true){
                  btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                  if(btn1.isPressed() || btn3.isPressed()){ csel = csel ? 0 : 1; break; }
                  if(btn2.isPressed()){ decided = true; break; }
                  esp_task_wdt_reset(); delay(10);
                }
                if(!decided){ delay(150); continue; }
                if(csel == 0) break;
                // Deliberate: the seed is about to be on screen.
                spr.fillSprite(C_BG);
                uiTrackLabel("YOUR WORDS AS A QR", 120, 14, C_RED);
                fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
                spr.drawString("Words on screen", 120 - spr.textWidth("Words on screen")/2, 52);
                fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
                spr.drawString("Anyone who scans it gets your keys.", 120 - spr.textWidth("Anyone who scans it gets your keys.")/2, 96);
                spr.drawString(hasPass ? "Give it the same passphrase too." : "No phones or cameras nearby.",
                               120 - spr.textWidth(hasPass ? "Give it the same passphrase too." : "No phones or cameras nearby.")/2, 114);
                fEndHard();
                uiHoldFooter("HOLD ENTER TO SHOW", "BACK goes back", 0.0f, C_RED);
                dispPush();
                { unsigned long shown = millis(); float last = 0; drainButtonsAfterTransition();
                  bool go = false, back = false;
                  while(!go && !back){
                    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
                    esp_task_wdt_reset();
                    if(btn4.isPressed()){ back = true; break; }
                    btn2.isPressed();
                    float hp = holdSince(btn2, shown, 1500);
                    if(hp >= 1.0f){ btn2.resetHold(); go = true; break; }
                    if(hp > 0 || last > 0){ uiHoldFooter("HOLD ENTER TO SHOW", hp > 0 ? "Let go to stop" : "BACK goes back", hp, C_RED);
                                            dispPushRegion(0, 196, 240, 44); last = hp; }
                    delay(15);
                  }
                  if(go){ showClone = true; break; }
                }
                clearButtonPending();
              }
            }
            if(showClone){
            spr.fillSprite(C_BG);
            uiTrackLabel("SCAN WITH OTHER KEY", 120, 8, C_EB_BRASS);
            // 29 Oct 2026: up to version 10. A 24-word mnemonic is up to 215
            // bytes (8-letter words); version 7 holds 154, so long seeds hit
            // "QR too large to render". Version 9 (230 bytes) covers every case.
            { QRCode qrB; uint8_t qrBuf[qrcode_getBufferSize(10)];
              int qrV=4;
              while(qrV<=10&&qrcode_initText(&qrB,qrBuf,qrV,ECC_LOW,mnemonic)!=0) qrV++;
              if(qrV<=10){
                // Largest integer module scale in the band y 28..212 (quiet
                // zone included); modules stay square for the scanner.
                const int BAND=176, BAND_Y=30;
                int sc=(BAND-8)/(int)qrB.size; if(sc<1) sc=1;
                int dim=qrB.size*sc;
                int ox=(240-dim)/2, oy=BAND_Y+(BAND-dim)/2;
                int q=sc*2; if(q>8) q=8;
                spr.fillRoundRect(ox-q,oy-q,dim+2*q,dim+2*q,q,C_QR_WHITE);
                for(int y=0;y<(int)qrB.size;y++) for(int x=0;x<(int)qrB.size;x++)
                  if(qrcode_getModule(&qrB,x,y)) spr.fillRect(ox+x*sc,oy+y*sc,sc,sc,C_QR_DARK);
              } else {
                fSet(F_BODY); spr.setTextColor(C_RED);
                fDrawCentre("QR too large to render",120,120); fEnd();
              }
            }
            uiTrackLabel("ENTER WHEN DONE", 120, 222, C_EB_GREY);
            dispPush();
            // Enter leaves; scroll buttons ignored so a stray press can't skip.
            { bool d=false; while(!d){ btn1.poll();btn2.poll();btn3.poll();btn4.poll();
                if(btn2.isPressed()) d=true; esp_task_wdt_reset(); delay(20);} }
            }

            // Wipe sensitive data
            fav_wipe(mnemonic, sizeof(mnemonic)); fav_wipe(bwords, sizeof(bwords));
            fav_wipe(entropy, sizeof(entropy)); fav_wipe(seed, sizeof(seed));

            // Final screen — the true "all set" close. Wallet is fully set up
            // and backed up at this point. No key shown: a full hex pubkey is
            // useless to read off-device (nobody transcribes it), and the npub
            // is exported via the QR / PWA pairing, not by hand. Keep it clean.
            obFinishPage("ALL SET", "KEY ready", "Set up, backed up and checked.",
                         nullptr, "ENTER TO START");
            offerWifiSetup();   // optional WiFi step (reboots if accepted)
            nextState=ST_MENU;
          } else {
            // Loading screen — duration roughly matches the real ATECC
            // decrypt + key derivation time (~150-250ms) rather than
            // adding artificial dwell on top of the actual work.
            // Paint the loading screen once (static), then animate the spinner
            // from core 1 via the BgSpin guard WHILE the blocking ATECC decrypt
            // + key derivation + seed load run on core 0. The guard stops the
            // spinner automatically on every exit path (including the wrong-PIN
            // early break), so it can never leak onto the next screen.
            // Unified unlock screen: the confirm padlock now morphs in place
            // through working-arc → tick (replaces the old "Decrypting" spinner
            // screen + separate "Unlocked" tick screen). Sweep a short arc as a
            // visual "starting" beat, then run the real (brief, ~150-250ms) SE
            // work, then complete the arc into the tick. No BgSpin here — the
            // Unified unlock: brief indeterminate spinner WHILE the (blocking,
            // ~150-250ms) SE work runs, then ONE continuous arc 0→100% that
            // flows straight into the tick — no frozen-arc pause, because all
            // the crypto is finished before the determinate sweep begins.
            // Indeterminate beat: a short rotating arc segment so the screen
            // isn't static during the SE call. We can't animate *during* the
            // blocking call (single-threaded), so we show one spin frame, do
            // the work, then the smooth sweep. The work is brief enough that a
            // single frame reads fine.
            pinAnimSetup("Nostr PIN", -1, "UNLOCKING", "UNLOCKED", true);
            pinAnimWorking();   // noise frame while the SE/G0 work runs
            // BRICK GUARD (24 Sep 2026): never send the SE its tenth wrong PIN.
            // At PIN_SEND_MAX the screen closes for good on this wallet. The
            // SE keeps one attempt in reserve; a PIN-less recovery path (G0-
            // driven wipe) is the follow-up that turns this into a restore.
            if(pinSendBudgetSpent()){
              dispPinBudgetSpentForever();   // never returns
            }
            {
              BgSpin _unlockSpin(C_EB_BRASS);   // 5 Oct 2026: animates the noise armed by pinAnimWorking(); any fail/other screen stops it
              // PIN check in SE051 silicon — opens the session signing needs.
              pinCountBeforeSend(false);   // 31 Oct 2026: counted and saved BEFORE the SE sees it
              bool _pinOk = favilla::se_pin_session_open(pinBuf);
              if(_pinOk){ pinResetFailState(); LOG_BOOT("[PIN] daily PIN accepted by the SE: count cleared\n"); pwrBoostHold(6000); }   // 3 Nov 2026: the unlock after it (3.5 s at 80 MHz) at full speed   // right PIN: clear the count straight away
              if(!_pinOk){
                // 25 Sep 2026: the SE answers 6986 at CreateSession when the PIN
                // object is LOCKED (ten wrong verifies - an RCE, not this user,
                // since the send budget above never lets the buttons get there).
                // "Wrong PIN" would be a lie forever; spend the budget and go
                // straight to the recovery screen instead.
                if(favilla::se_pin_object_locked() || favilla::g_pinkey_last_rc == 0xE2 || favilla::g_pinkey_last_rc == 0xE4){   // PIN mods: the G0 refuses (10 tries, or a wallet made before the PIN mods)
                  LOG_BOOT("[PIN] SE reports the daily PIN object LOCKED (6986 at CreateSession) - offering recovery\n");
                  pinFailCount = PIN_SEND_MAX; pinLockoutSecs = 0; pinLockoutActive = false; pinSaveFailState();
                  dispPinBudgetSpentForever();   // never returns
                }
                // Software attempt counter (mirrors the SE's real 10-strike
                // wipe): counted and its lockout tier armed before the send
                // (pinCountBeforeSend); the wait runs from now.
                pinRefusedAfterCount();
                dispUnlockFail("WRONG PIN");   // red shake + "N attempts left"
                if(pinSendBudgetSpent()) dispPinBudgetSpentForever();   // the 9th: PIN LOCKED now, as the other doors
                // If a lockout is now in force, block on the countdown before
                // letting the user try again.
                if(pinLockoutRemaining() > 0) dispLockoutWait();
                // Wipe the secret, then RE-FILL with ASCII '0' (not null bytes):
                // the entry UI displays pinBuf[pinDigit] and scrolls via -'0',
                // so a 0x00 buffer renders a blank hero digit. Match fresh-entry
                // init exactly.
                fav_wipe(pinBuf, sizeof(pinBuf));
                for(int _i=0;_i<pinTargetLen;_i++) pinBuf[_i]='0';
                pinBuf[pinTargetLen]=0;
                pinDigit=0; pinConfirm=false;
                dispPin(); break;
              }
              // RECOVERY WIPE: session is now open with the correct (old) PIN.
              // Clear the orphaned PIN + wrap key in-session, then reboot to a
              // clean onboarding. se_pin_destroy reuses this open session.
              if(pinRecoveryWipe){
                favilla::se_pin_destroy(pinBuf);   // deletes PIN + wrap (+scalar if present) in-session
                { Preferences p; p.begin("fvkey", false, NVSPART_SEC); p.clear(); p.end(); }
                btc_erase_persisted();   // wipe watch-only xpub + recv index too
                favilla::seed_erase_from_nvs();
                wipeWalletLinkedState(); // 19 Oct 2026 (N10)
                fav_wipe(pinBuf, sizeof(pinBuf));
                memset(&wallet,0,sizeof(wallet));
                pinRecoveryWipe=false;
                // 23 Sep 2026: a wipe must be followed by a REAL power cycle
                // (the G0's one-shot is spent by now, and the next onboarding
                // needs it). ESP.restart() here was the other half of the
                // wipe/onboard loop. Hold the restart screen instead.
                LOG_BOOT("[BOOT] recovery wipe done - holding the restart screen (power cycle before onboarding)\n");
                dispRestartForever("KEY CLEARED", "The key has been wiped.", "Restart before setting up again.");   // never returns
              }
              // BENCH (two-door): daily unlock == Door 1 (NOSTR). Set the mode
              // latch to NOSTR on this live session so the SE will (once wired)
              // gate Nostr assets to MODE==NOSTR and refuse the spend PIN. This
              // is the P2 proof on real hardware. REMOVE the log/verify when the
              // gating is wired for real; the set itself becomes permanent.
              // Two-door: the daily PIN unlock commits the latch to NOSTR —
              // EXCEPT on a ceremony boot. There the daily PIN is being used to
              // UNLOCK THE DEVICE, not to choose the Nostr door: the ceremony
              // reaches ST_MENU (which requires an unlock) and is then diverted
              // into ST_AIRGAP_SIGN, where the SPEND PIN sets the latch to BTC
              // and the G0 signs. Committing NOSTR here would slam the door
              // the ceremony is about to walk through — the seed key is gated on
              // MODE==BTC, so the spend would be refused for the whole power
              // cycle and the ceremony could never succeed. Observed on silicon
              // as "no inputs match this wallet" (the input match needs seed-
              // derived data the SE was refusing to produce).
              // Since 11 Sep: the commit is gated on the DOOR, not just on
              // g_ceremonyBoot. A soft reset inside a BTC power-on life (e.g.
              // the ceremony rejecting a PSBT and rebooting out) comes back as
              // a normal boot with the BTC door still chosen; the daily PIN
              // there is still "unlock the device", not "choose Nostr".
              if (!g_ceremonyBoot && g_doorChoice == DOOR_NOSTR) {
                favilla::mode_pcr_set_nostr_in_open_session();
              } else if (g_ceremonyBoot) {
                LOG_KEY("[MODEPCR] ceremony boot - latch left NEUTRAL for the BTC door\n");
              } else {
                LOG_KEY("[MODEPCR] door=%d (not NOSTR) - latch left as is\n",(int)g_doorChoice);
              }

              // PIN verified by the SE. The pubkey comes from the isolated
              // signer (G0 PUBKEY); no scalar is needed on this chip and no
              // plaintext pubkey is persisted under the SE storage model.
              if(!g0_get_pubkey(wallet.pub)){
                LOG_BOOT("[unlock] WARN: G0 pubkey fetch failed\n");
              }
              fav_wipe(wallet.priv, 32);  // no key in RAM
              wallet.exists=true; wallet.unlocked=true;
              pinResetFailState();   // correct PIN → clear attempt counter + any lockout
#ifdef FAVILLA_FIDO_PROBE
              uvNotePin(pinBuf);     // 31 Oct 2026: the daily PIN, entered on the KEY: user verification for 10 minutes
#endif

              // ── Path-A lazy migration ────────────────────────────────────
              // Devices provisioned before Path-A have no SE_OBJ_PAIR_WRAP key,
              // so dev_pair_pub cannot be derived cold and remote-unlock-while-
              // locked is unavailable. A PIN session is open RIGHT HERE (the
              // user just unlocked on-device), which is the one moment we are
              // allowed to mint it. Create it once; usable-while-locked forever
              // after. Non-fatal: if it fails the device behaves exactly as
              // before (on-device unlock still required) and we retry next time.
              //
              // IMPORTANT: provisioning the pair-wrap key changes the device
              // identity (dev_pair_pub moves from the v1 wrap-key derivation to
              // the v2 pair-key derivation). g_devIdReady is reset so the next
              // /api/session handshake recomputes the identity from the new key;
              // all previously paired phones must re-pair ONCE after this.
              if (!favilla::se_pair_wrap_exists()) {
                LOG_BOOT("[UNLOCK] Path-A: pair-wrap absent -> minting now\n");
                if (favilla::se_provision_pair_wrap_key()) {
                  fsec::g_devIdReady = false;   // force identity recompute from new key
                  LOG_BOOT("[UNLOCK] Path-A pair-wrap key minted (one-time re-pair required)\n");
                } else {
                  LOG_BOOT("[UNLOCK] WARN: pair-wrap mint failed (remote cold-unlock still unavailable)\n");
                }
              } else {
                LOG_BOOT("[UNLOCK] Path-A: pair-wrap already present (no mint needed)\n");
              }

              // Two-door (V1.x): this unlock opens a DAILY session. Door 1
              // grants Nostr + watch-only BTC ONLY — it must NOT load the seed.
              // The seed stays wrapped under the SPEND key and is unwrapped
              // transiently at TX time inside a spend session. So we deliberately
              // do NOT call seed_unwrap_to_ram here. wallet.hasSeed reflects
              // whether a (wrapped) seed exists, for watch-only/xpub routing.
              if (favilla::seed_is_provisioned()) {
                wallet.hasSeed = true;   // seed exists (wrapped, spend-bound) — not resident
                fav_wipe(wallet.seed, 64);   // ensure no stale seed lingers
                LOG_KEY("[UNLOCK] Door 1 (daily): Nostr + watch-only; seed NOT loaded (spend-bound)\n");
              } else {
                wallet.hasSeed = false;
                LOG_KEY("[UNLOCK] No seed in NVS (legacy or nsec wallet)\n");
              }
              LOG_KEY("[SECURITY] wallet.priv after unlock (should be 00): %s\n",
                (wallet.priv[0]==0&&wallet.priv[1]==0&&wallet.priv[2]==0) ? "PASS" : "FAIL");

              char h[65];toHex(wallet.pub,32,h);
              // Crypto done. Clear PIN entry state NOW so nothing can repaint a
              // fresh entry frame, then play resolve -> burst -> hold (blocking,
              // ~1.3 s, haptic at the burst). The lit ember is the last thing
              // shown on this screen before the menu.
              pinConfirm=false; pinDigit=0; pinFxMs=0;
              fav_wipe(pinBuf, sizeof(pinBuf));
              for(int _i=0;_i<pinTargetLen;_i++) pinBuf[_i]='0'; pinBuf[pinTargetLen]=0;
              bgSpinnerStop();
              pinAnimSuccess();
              nextState=ST_MENU;
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
              // 23 Nov 2026: onboarding chose Bluetooth: PAIR A PHONE opens now. 27 Dec: and it asks at each PIN until
              // a phone is paired or the owner says Not now (a missed 90 s window used to be the only offer).
              if(g_nostrBtLife){ btPairAtNostrUnlock(); drainButtonsAfterTransition(); }
#endif
            }
          }
        }
      }
      break;

    case ST_SCANNING:
      // V22: timeout / cancel exits also keep the camera WARM in WiFi modes
      // (only deinit offline). Deiniting here and re-initing on the next scan is
      // exactly what fails on a fragmented AP_STA/STA heap. Leaving it resident
      // lets the keepCamWarm-at-menu logic + warm-idle timer govern it.
      if(millis()-scanStart>30000){
        // V22.x: do NOT cameraStop() on the hot exit path — esp_camera_deinit()
        // hangs ~8s (GDMA teardown) and that was the 8-second offline exit delay.
        // Behave like WiFi mode: leave the camera RESIDENT and arm the warm-idle
        // timer; loop()'s warm-idle release (offline-enabled) stops it later at
        // the menu, off the hot path. Re-scanning within CAM_WARM_IDLE_MS cancels.
        if(effectiveMode==MODE_OFFLINE && cameraRunning) camWarmIdleStart=millis();
        g_airgapLivePreview=false; pwrIdle(); nextState=ST_MENU; break;
      }
      if(btn2.isPressed()){
        // V22.x: leave camera resident + arm warm-idle instead of the 8s cameraStop()
        if(effectiveMode==MODE_OFFLINE && cameraRunning) camWarmIdleStart=millis();
        g_airgapLivePreview=false; pwrIdle();
        if(scanApiPending){scanApiPending=false;scanApiReady=false;}
        nextState=ST_MENU;break;
      }
      static unsigned long lastQRAttempt=0;
      // V22: synchronous qrScanOnce() on the main loop — same proven scanner as
      // the airgap path and the address book. The old triggerQRScan()/qrScanTask
      // BACKGROUND-task path hits the FB-SIZE:0 wall (cross-core fb_get race)
      // and corrupts the heap when internal RAM is tight (i.e. online, ~45KB).
      // qrScanOnce keeps framebuffer + quirc in PSRAM and owns the camera in the
      // one context where fb_get works, so it scans safely with WiFi up.
      // 90ms cadence (matches address book): safe now that autoNetCancel() on
      // scan entry prevents the camera init from colliding with an AUTO network
      // transition (the real cause of the earlier fast-poll crashes).
      if(!qrFound&&(millis()-lastQRAttempt>QR_AIRGAP_SCAN_INTERVAL_MS)){
        lastQRAttempt=millis();
        qrScanOnce();   // sets qrFound + fills qrResultBuf on a successful decode
      }
      if(!qrTaskRunning&&qrFound){
        // If this scan was triggered by the API, don't process as Nostr event
        // — the loop() handler above will pick it up via qrFound flag
        if(scanApiPending){ break; }
        clearButtonPending();  // drop presses queued during the blocking scan so they don't fire on the next screen
        // V22: do NOT deinit the camera here in WiFi modes. AUTO runs AP_STA
        // (required: phone auto-joins the FK hotspot, STA gives the device
        // internet), and that dual stack fragments internal RAM so a FRESH
        // camera init can't get its ~37KB contiguous block on the 2nd scan
        // ("Insufficient RAM"). Keeping the camera RESIDENT across scans means
        // it grabs its block ONCE (on the clean post-boot heap) and never has
        // to re-init from the fragmented heap. The state-transition logic
        // (keepCamWarm) holds it at the menu and a warm-idle timer releases it
        // after CAM_WARM_IDLE_MS if the user stops scanning. Offline has a roomy
        // heap with no WiFi fragmentation, so there a normal stop is fine.
        qrFound=false;
        g_airgapLivePreview=false;   // stop preview now; routed handlers draw their own screens
        // V22.x: do NOT cameraStop() here — the 8s esp_camera_deinit() hang was
        // stalling the post-decode handoff (incl. the redirect to ST_AIRGAP_SIGN,
        // which re-uses the camera anyway). Leave it resident + arm warm-idle so
        // loop() reclaims it at the menu if the routed destination is static.
        if(effectiveMode==MODE_OFFLINE && cameraRunning) camWarmIdleStart=millis();
        // V22.x FIX (multi-second stall before the scanned-event screen): do NOT
        // drop to 80MHz here. pwrIdle() ran at router entry, so the camera deinit
        // + JSON preview + sprite render that follow all executed at 1/3 clock —
        // turning a ~few-hundred-ms teardown into seconds. Boost for the heavy
        // post-decode work; the per-screen handlers / sleep tick return us to
        // idle once we're parked on a static screen.
        pwrBoost();
        const char* p=qrResultBuf;
        unsigned long _rt0 = millis();
        LOG_BOOT("[SCANDIAG] decode OK, entering router (len=%u)\n", (unsigned)strlen(p));

        // ── Universal scan router ─────────────────────────────────────────
        // Dispatch by content type, most-specific prefix first. Scoped modes
        // (SCAN_BTC_ONLY / SCAN_NOSTR_ONLY) reject types outside their domain
        // so a sub-menu scan can't act on unexpected content. Each branch
        // hands off to an existing flow; the router never signs/acts itself.
        bool allowBtc   = (scanRouterMode==SCAN_UNIVERSAL || scanRouterMode==SCAN_BTC_ONLY);
        bool allowNostr = (scanRouterMode==SCAN_UNIVERSAL || scanRouterMode==SCAN_NOSTR_ONLY);

        // ── FAVC1: attestation challenge (from the verify page) ───────────
        // The verify page shows "FAVC1:<b64url(cbor)>". Sign it in the SE and
        // display the FAVR1: answer QR. Allowed in any scan scope — attestation
        // signs a device-identity key, never the Nostr/BTC keys, so it's safe
        // regardless of SCAN_BTC_ONLY / SCAN_NOSTR_ONLY.
        if(strncmp(p,"FAVC1:",6)==0){
          if(attestHandleScanned(p)){ qrFound=false; nextState=ST_MENU; break; }
          dispError("Bad verify QR"); errorPause(); nextState=ST_MENU; break;
        }

        // ── FCD1: CIPHER's daily block (11bs, issue #39 stage 3) ──────────
        // favillakey.io/cipher shows "FCD1:<height>:<80-byte header hex>". The
        // KEY checks the proof of work itself (cipher_block.h), so the QR needs
        // no trust; it is public data and signs nothing. Any scan scope.
        if(strncmp(p,"FCD1:",5)==0){
          cameraStop(); camWarmIdleStart=0;
          if(cgDayOffer(p)){ dispSuccessFor("CIPHER", "Today's block is set"); }
          else { dispError("Not today's block"); errorPause(); }
          qrFound=false; nextState=ST_MENU; break;
        }

        // ── FK1: phone pairing QR (one-way scan, Option A) ────────────────
        // The phone shows "FK1:<b64url(phone_static||phone_eph)>". Over HTTP the
        // phone can't use its camera, so pairing is one-way: the KEY scans the
        // phone, shows the phone's pubkey FINGERPRINT for a visual match, and on
        // Confirm enrols the phone's static pubkey. The phone then connects via
        // /api/session (only the holder of the matching private key can). No PIN,
        // no device-QR-back, no network pairing endpoint.
        if(strncmp(p,"FK1:",4)==0){
          // Pairing works in any connected mode. Physical presence is enforced
          // by this camera scan + the on-device fingerprint confirm, and
          // possession by the sealed handshake bound to the scanned pubkey —
          // hotspot-only added a reboot per pairing for no additional guarantee.
          uint8_t phStatic[32], phEph[32];
          if(!pq_decode_fk1(String(p), phStatic, phEph)){
            dispError("Bad pairing QR"); errorPause(); nextState=ST_MENU; break;
          }
          memcpy(g_pairScanPhonePub, phStatic, 32);       // enrol this on Confirm
          // fingerprint = first 4 hex chars of the phone static pubkey
          char fph[5]; snprintf(fph,sizeof(fph),"%02x%02x", phStatic[0], phStatic[1]);
          memcpy(g_pairScanCode, fph, 5);
          g_pairScanReady = true;
          nextState=ST_PAIR_CONFIRM;
          break;
        }

        // PSBT (ur:crypto-psbt) — Bitcoin signing. Route into the airgap/UR
        // collector state, which owns the multi-frame decode + confirm+sign.
        // NOTE: the SIGN screen labels itself honestly (airgap only when the
        // radio is actually off); online signing is allowed but not called
        // "airgap". See ST_AIRGAP_SIGN entry.
        if(strncmp(p,"ur:",3)==0 || strncmp(p,"UR:",3)==0){
          if(!allowBtc){ dispError("Not a Bitcoin QR"); errorPause(); nextState=ST_MENU; break; }
          if(!wallet.exists||!wallet.unlocked){dispError("Unlock keys first");errorPause();nextState=ST_MENU;break;}
          if(!g_ceremonyBoot){
            // V23 doctrine: transactions are signed ONLY in a ceremony boot.
            // This boot has (or could bring up) a network stack — never sign
            // here. Offer the reboot; on decline, back to the menu. The PSBT
            // is deliberately NOT carried across the reboot — it re-enters
            // via camera inside the clean room, or not at all.
            if (g_doorChoice == DOOR_BTC) ceremonyOffer("TRANSACTION DETECTED");   // BTC life (e.g. after a crash): the ceremony can still run
            else ceremonyExplainNostrMode();   // NOSTR life: no PIN or reboot can reach BTC - say so
            nextState=ST_MENU; break;
          }
          // Re-enter the airgap collector with this first frame pending. The
          // ST_AIRGAP_SIGN handler re-grabs frames and feeds the UR decoder;
          // it already handles single- and multi-part UR. Carry the first
          // frame by leaving it in qrResultBuf and letting that state re-scan.
          nextState=ST_AIRGAP_SIGN;
          break;
        }
        // bunker:// — a remote-signer advertisement. Your device GENERATES
        // these for clients to scan; it doesn't connect TO another signer. So
        // scanning one here has no action — tell the user which direction it
        // goes. (nostrconnect:// below is the one the device consumes.)
        if(strncmp(p,"bunker://",9)==0){
          dispError("Share bunker URI, don't scan");
          errorPause(); nextState=ST_MENU; break;
        }
        // nsec import is intentionally NOT handled here — bringing a private
        // key onto the device has a proper home in onboarding (parse → PIN →
        // encrypt+save). A scanned nsec at the universal scan just reports
        // that and points the user to onboarding, rather than duplicating the
        // sensitive save flow.
        if(strncmp(p,"nsec1",5)==0 || strncmp(p,"NSEC1",5)==0){
          dispError("Import keys via onboarding");
          errorPause(); nextState=ST_MENU; break;
        }
        // npub — public key. View it / offer to save as a Nostr contact.
        if(strncmp(p,"npub1",5)==0 || strncmp(p,"NPUB1",5)==0){
          if(!allowNostr){ dispError("Not a Bitcoin QR"); errorPause(); nextState=ST_MENU; break; }
          scanShowNpub(p);
          nextState=ST_MENU;
          break;
        }
        // Bitcoin address (BIP-21 URI or bare bech32) — offer to save to book.
        if(strncmp(p,"bitcoin:",8)==0 || strncmp(p,"BITCOIN:",8)==0 ||
           strncmp(p,"bc1",3)==0 || strncmp(p,"BC1",3)==0){
          if(!allowBtc){ dispError("Not a Nostr QR"); errorPause(); nextState=ST_MENU; break; }
          scanSaveBtcAddress(p);
          nextState=ST_MENU;
          break;
        }

        if(strncmp(p,"nostrconnect://",15)==0){
          if(!allowNostr){ dispError("Not a Bitcoin QR"); errorPause(); nextState=ST_MENU; break; }
          if(!wallet.exists||!wallet.unlocked){dispError("Unlock keys first");errorPause();nextState=ST_MENU;break;}
          if(g_nostrUsbLife){ dispFailureFor("Needs Bluetooth", "Or Wi-Fi: Change mode"); nextState=ST_MENU; break; }   // 11jl
          if(g_nostrBtLife){   // 11js (#183): no relay here; the owner says yes now and the phone finishes it (scannedAppTick)
            scannedApp(p); nextState=ST_MENU; break; }
          if(parseNostrConnect(p)){
            const int yes = newAppAsk(ncSession.name);   // 11jh: the owner's word first, as from the phone
            if(yes != 1){ mbedtls_platform_zeroize(ncSession.secret, sizeof ncSession.secret); nextState=ST_MENU; dispMenu(); break; }
            ncSession.active = ncSession.allowed = true;
            LOG_NIP46("[NIP46] Parsed nostrconnect OK\n");
            LOG_NIP46("[NIP46] clientPubkey: %s\n", ncSession.clientPubkey);
            LOG_NIP46("[NIP46] relay1: %s\n", ncSession.relay1);
            LOG_NIP46("[NIP46] secret: fp=%s (len=%d)\n",
                      secretFp(ncSession.secret), (int)strlen(ncSession.secret));
            spr.fillSprite(C_BG);uiNoHeader();   // 16 Dec 2026: the words say it
            fSet(F_HEAD); spr.setTextColor(C_EB_INK);
            fDrawCentre("Connecting", 120, 108); fEnd();
            dispPush();
            // Fully reinitialise WebSocket to session relay
            webSocket.disconnect();
            webSocket2.disconnect();
            wsInitialised=false; ws2Initialised=false; wsStarted=false;
            delay(300);
            // Immediately connect to the session relay (not default)
            { char host[128],path[128];
              parseWssUrl(ncSession.relay1,host,path);
              LOG_NIP46("[NIP46] Connecting to session relay: %s%s\n",host,path);
              activeRelayIdx=0; _relayReconnectFails=0;  // sync failover to session relay list
              webSocket.onEvent(wsEvent);
              tlsReserveDrop("session relay connect");   // 2 Nov 2026
              webSocket.beginSSL(host,443,path);
              webSocket.setReconnectInterval(5000);
              webSocket.enableHeartbeat(20000,15000,3);  // see note at the setup call site
              wsStarted=true;
            }
            bunkerActive = true;   // 11jh: the app's requests are answered from now on
            nextState=ST_BUNKER_STATUS; bunkerConnected=false; memset(bunkerClientPubkey,0,65); dispBunkerStatus();
          } else{
            LOG_NIP46("[NIP46] parseNostrConnect FAILED for: %s\n", p);
            dispError("Bad nostrconnect URI");errorPause();nextState=ST_MENU;
          }
        } else {
          // Fallback: treat as an unsigned Nostr event (JSON). Guard against
          // Bitcoin-scoped scans and obviously-non-event content so a stray QR
          // doesn't land on the sign screen.
          if(!allowNostr){ dispError("Not a Bitcoin QR"); errorPause(); nextState=ST_MENU; break; }
          if(p[0] != '{'){ dispError("Unrecognized QR"); errorPause(); nextState=ST_MENU; break; }
          strncpy(json_buf,p,MAX_JSON_SIZE-1);
          // V22.x: use the SAME scrollable sign UI as the PWA/bunker/airgap paths.
          // Parse the scanned event, build the full scrollable body (kind + full
          // content + tags), and render via dispApprovalScroll so scanned Nostr
          // events look and behave identically to remote ones.
          {
            JsonDocument _cedoc;
            if(deserializeJson(_cedoc,json_buf)){ dispError("Bad QR: not JSON"); errorPause(); nextState=ST_MENU; break; }
            buildApprovalLines(_cedoc.as<JsonVariantConst>());
          }
          g_approval_scroll=0;
          g_apv_shown_ms = millis();
          dispApprovalScroll(g_approval_scroll);
          LOG_BOOT("[SCANDIAG] confirm screen shown, total=%lums\n", millis()-_rt0);
          pwrIdle();   // heavy work done; static screen — drop to 80MHz while the
                       // user reads/decides (button poll task is unaffected)
          pressArmEvent(json_buf);   // U375: the signer waits for this very event
          nextState=ST_CONFIRM_EVENT;
        }
      }
      // No else/dispPreview here: qrScanOnce() draws the live camera feed
      // itself each grab (g_airgapLivePreview set on entry), same as airgap.
      break;

    case ST_CONFIRM_EVENT:
      // V22.x: scrollable sign UI (matches ST_APPROVAL / PSBT). Buttons:
      //   BTN2 (ENTER) = SIGN,  BTN4 (BACK/IO9) = CANCEL
      //   BTN1 = scroll down,   BTN3 = scroll up
      {
        int maxScroll = g_approval_content_h - APV_VIEW_H;
        if(maxScroll < 0) maxScroll = 0;
        const int STEP = APV_VIEW_H * 3 / 4;
        if(btn3.isPressed()){
          if(g_approval_scroll>0){ g_approval_scroll-=STEP; if(g_approval_scroll<0)g_approval_scroll=0; dispApprovalScroll(g_approval_scroll); }
          break;
        }
        if(btn1.isPressed()){
          if(maxScroll>0){ g_approval_scroll+=STEP; if(g_approval_scroll>maxScroll)g_approval_scroll=maxScroll; dispApprovalScroll(g_approval_scroll); }
          break;
        }
      }
      if(apvHoldTick(g_apv_shown_ms)){   // 29 Oct 2026: hold ENTER 1.5 s (was a tap)
        unsigned long _t0 = millis();
        LOG_BOOT("[SIGNDIAG] ENTER held, starting sign\n");
        // Paint loading + live core-1 spinner BEFORE the blocking sign (the
        // old code signed first with the previous screen frozen, then animated
        // 180ms after the fact). Guard scope stops the spinner before the
        // success/QR screens.
        dispSignWorking("Computing signature...");
        unsigned long _t1 = millis();
        bool _ce_ok;
        { BgSpin _spin(C_GREEN);
          _ce_ok = signNostrEvent(json_buf,signedJsonBuffer,MAX_JSON_SIZE); }
        unsigned long _t2 = millis();
        LOG_BOOT("[SIGNDIAG] dispLoading=%lums sign=%lums ok=%d\n",
                 _t1-_t0, _t2-_t1, (int)_ce_ok);
        if(_ce_ok){
          dispSignSuccessFor("Approved", "Event signed");
          delay(200);
          unsigned long _t3 = millis();
          showCompactSignedQR(signedJsonBuffer);
          LOG_BOOT("[SIGNDIAG] success+QR=%lums total=%lums\n",
                   millis()-_t3, millis()-_t0);
          nextState=ST_SHOW_SIGNED_QR;
        } else{dispError("Sign failed");errorPause();nextState=ST_MENU;}
      } else if(btn4.isPressed())nextState=ST_MENU;
      break;

    case ST_SHOW_SIGNED_QR:
      if(btn1.isPressed()||btn2.isPressed())nextState=ST_MENU;break;

    case ST_SHOW_BUNKER_QR:
      // Handled entirely in the entry-paint block above (showBunkerQrPager is
      // blocking and sets nextState then returns). Nothing to do here.
      break;

    case ST_AIRGAP_SIGN:
      {
        static unsigned long lastAirgapQR=0;
        // V21_2 TEMP DIAG removed: per-second AIRDIAG heartbeat print fired during
        // active scanning; serial during scan contends with camera DMA.
        // BACK -> menu. V21_2 left the camera UP here because cameraStop() then
        // meant esp_camera_deinit() and a ~12KB internal-RAM leak per cycle.
        // Since V22.7 cameraStop() is a SUSPEND (driver resident, rail off, no
        // deinit), so the leak reason is gone and leaving the sensor streaming
        // into a single DMA buffer that nobody drains just overflows the
        // pipeline (cam_hal: FB-OVF) and stalls it — the next Send then shows
        // the last frame of the previous scan. Suspend on exit; re-entry resumes.
        if(btn4.isPressed()){urAirgapFree();qrFound=false;if(!QR_SCAN_LEGACY){g_airgapLivePreview=false;cameraStop();}nextState=ST_MENU;break;}
        // V21_2: synchronous scan on the MAIN loop — no task. qrScanOnce()
        // owns the camera in the one context where fb_get is proven to work
        // (the warmup grab). Eliminates the task-create failure, the stack-size
        // guesswork, the cross-core fb_get race, and the FB-SIZE:0 wall in one
        // move. quirc decode is ~tens of ms; the loop stays responsive enough
        // (button poll + UR feed run right after each grab).
        if(!qrFound&&(millis()-lastAirgapQR>QR_AIRGAP_SCAN_INTERVAL_MS)){
          bool got=qrScanOnce(); (void)got;
          // V22.2: stamp AFTER the scan, not before. The interval is meant to give
          // the OV2640 DVP/DMA pipeline idle time between grabs; measuring from scan
          // START let the heavy quirc_end+close run back-to-back and flooded VSYNC
          // (cam_hal: EV-VSYNC-OVF -> crash). From scan END = true inter-scan gap.
          lastAirgapQR=millis();
          delay(5);   // brief yield so the camera ISR/DMA can quiesce before next grab
          // (per-scan AIRDIAG serial prints removed: serial during scan contends
          //  with camera DMA and lowers decode yield — see scan-path comments.)
        }
      }
      if(!qrTaskRunning&&qrFound){
        // A QR just decoded after a blocking scan. Drain presses the user made
        // DURING scanning — the background poll task latched them and they would
        // otherwise leak into whichever post-scan screen follows (UR/PSBT/Nostr
        // confirm, error) and fire as fake input. Single choke point.
        clearButtonPending();
        // ── V22: UR (ur:crypto-psbt) detection — airgap Bitcoin ──────────────
        // Multipart UR needs MANY frames. We keep the camera running and feed the
        // decoder frame by frame in the clean-heap (offline) camera mode, only
        // stopping the camera once the whole sequence is collected. WiFi is never
        // raised here at all (airgap is offline-only), so the heap stays
        // unfragmented for back-to-back scans.
        if(strncmp(qrResultBuf,"ur:",3)==0 || strncmp(qrResultBuf,"UR:",3)==0){
          if(!g_ceremonyBoot){
            // V23: a UR/PSBT reached the collector in a normal boot (e.g. via
            // the Nostr airgap entry). Same rule as the router: offer the
            // ceremony, never collect/sign here.
            urAirgapFree(); qrFound=false;
            if (g_doorChoice == DOOR_BTC) ceremonyOffer("TRANSACTION DETECTED");   // BTC life (e.g. after a crash): the ceremony can still run
            else ceremonyExplainNostrMode();   // NOSTR life: no PIN or reboot can reach BTC - say so
            nextState=ST_MENU; break;
          }
          if(!urAirgapEnsure()){ dispError("UR: no memory");errorPause();qrFound=false;nextState=ST_MENU;break; }
          // Airgap UR staging buffers live in PSRAM, not internal .bss. They're
          // ~15KB total and used ONLY here (offline airgap), but as static .bss
          // they permanently starved the bunker TLS/AES handshake of internal
          // RAM. Lazily ps_malloc on first airgap use; never freed (reused).
          static char*    urline  = nullptr;
          static uint8_t* urMsg   = nullptr;
          static uint8_t* urPsbt  = nullptr;
          static uint8_t* urFinal = nullptr;
          static char   (*urFrags)[640] = nullptr;
          if(!urline){
            // Multisig PSBTs are bigger: a 2-in 2-of-3 P2WSH PSBT carrying a
            // cosigner's partial sigs is ~1.7KB, and our return leg passes the
            // WHOLE original through with our sigs added rather than emitting a
            // minimal finalized tx. Every buffer is UR_MAX_MESSAGE now; the
            // encode fragment array follows UR_MAX_ENCODE_PARTS (PSRAM, cheap)
            // while the decoder pool keeps UR_MAX_PARTS (internal-RAM cost).
            urline = (char*)ps_malloc(1024);
            urMsg  = (uint8_t*)ps_malloc(UR_MAX_MESSAGE);
            urPsbt = (uint8_t*)ps_malloc(UR_MAX_MESSAGE);
            urFinal= (uint8_t*)ps_malloc(UR_MAX_MESSAGE);
            urFrags= (char(*)[640])ps_malloc(UR_MAX_ENCODE_PARTS*640);
            if(!urline||!urMsg||!urPsbt||!urFinal||!urFrags){
              dispError("UR: no memory");errorPause();qrFound=false;nextState=ST_MENU;break;
            }
          }
          if(!urAirgapActive){ ur_decoder_reset(urAirgapDec); urAirgapActive=true; }
          // ur_feed mutates the string (lowercases) — copy out of qrResultBuf.
          strncpy(urline,qrResultBuf,1023); urline[1023]=0;
          qrFound=false;  // consume this frame, keep camera running
          int fr=ur_feed(urAirgapDec,urline);
          LOG_CAM("[UR] feed rc=%d got=%u/%llu err=%d\n",fr,(unsigned)urAirgapDec->n_got,
                  (unsigned long long)urAirgapDec->seqLen,(int)urAirgapDec->err);
          // V21_2: feed the live-preview footer progress bar.
          // MONOTONIC + LATCHED. DVP tearing occasionally delivers a UR fragment
          // that parses but carries corrupt metadata; the BC-UR decoder then
          // discards its in-progress sequence and restarts, so n_got/seqLen
          // momentarily read 0/false. That made the footer bar collapse to blank
          // and snap back — the flicker. Fountain collection only ever moves
          // forward within a scan, so we display progress monotonically: never
          // downgrade got or total to a lower value (incl. 0) mid-scan. They are
          // reset to 0 only on ST_AIRGAP_SIGN entry (new scan) and urAirgapFree().
          {
            int ng = (int)urAirgapDec->n_got;
            if(ng > g_airgapUrGot) g_airgapUrGot = ng;     // never go backward
            if(urAirgapDec->have_meta && (int)urAirgapDec->seqLen > 0){
              int ns = (int)urAirgapDec->seqLen;
              if(ns > g_airgapUrTotal) g_airgapUrTotal = ns;  // latch high-water
            }
            // got can never exceed total once total is known
            if(g_airgapUrTotal>0 && g_airgapUrGot>g_airgapUrTotal)
              g_airgapUrGot = g_airgapUrTotal;
          }
          if(fr<0 && urAirgapDec->err){
            // splice/metadata violation or corrupt — abort this sequence.
            urAirgapFree();qrFound=false;g_airgapLivePreview=false;
            dispError("Bad UR sequence");errorPause();nextState=ST_MENU;break;
          }
          if(fr==1){
            // V21_2 FIX (12KB/scan leak): do NOT cameraStop here. The measured
            // root cause of multi-scan "Insufficient RAM" is esp_camera_deinit()
            // returning ~12KB less internal RAM than init took, every cycle. By
            // keeping the camera initialized for the whole airgap session and
            // only tearing it down on EXIT (BACK / error), repeated scan+sign
            // works without reinit. Airgap has no WiFi, so a live camera between
            // scans is an acceptable power trade. urAirgapActive reset so the
            // next sequence starts clean.
            // 14 Sep 2026: the above predates V22.7, where cameraStop() became a
            // SUSPEND with the driver resident (no deinit, no leak). Keeping the
            // sensor streaming through confirm + PIN + the signed-QR display
            // overflowed the one DMA buffer (FB-OVF) and stalled the pipeline,
            // so the next Send showed the previous scan's last frame. Suspend
            // now; the ST_AIRGAP_SIGN entry path resumes with a fresh warm-up.
            urAirgapActive=false;
            scanBarFinish();
            if(!QR_SCAN_LEGACY){ g_airgapLivePreview=false; cameraStop(); }
            // Two-door (11 Sep 2026): in a ceremony boot there has been NO daily
            // unlock, so wallet.exists/unlocked/hasSeed are all still false —
            // they are the daily door's UX flags. The ceremony's only gate is
            // the spend session inside psbtGatedSign() (fail-closed: wrong PIN,
            // no seed object or a non-BTC latch all refuse there). Ask the SE
            // directly for the one fact that matters here: is a wrapped seed
            // provisioned at all.
            if(g_ceremonyBoot){
              if(!favilla::seed_is_provisioned()){dispError("No BIP-39 seed");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
            } else {
              if(!wallet.exists||!wallet.unlocked){dispError("Unlock keys first");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
              if(!wallet.hasSeed){dispError("No BIP-39 seed");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
            }
            int mlen=ur_decoder_result(urAirgapDec,urMsg,UR_MAX_MESSAGE);
            // MULTISIG: a ur:bytes sequence here is a WALLET CONFIG, not a
            // transaction (Sparrow: Export -> Keystone Multisig -> Show QR).
            // Register it and return to the menu; no signing is involved.
            if(mlen>0 && strcmp(urAirgapDec->ur_type,"bytes")==0){
              urAirgapFree(); qrFound=false;
              msImportFromUrBytes(urMsg,(size_t)mlen);
              nextState=ST_MENU; break;
            }
            int plen=(mlen>0)?ur_extract_psbt(urMsg,mlen,urPsbt,UR_MAX_MESSAGE):-1;
            if(plen<0){dispError("UR not a PSBT");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
#ifdef FAVILLA_EMBERWILL
            // 28 Oct 2026: the EMBERWILL door card asked for this scan. The PSBT
            // becomes a plan (review, seal on the G0); nothing is signed as a
            // spend and no QR comes back.
            if(emwScanPlanTake()){ emwPlanFromPsbt(urPsbt,(size_t)plen); urAirgapFree(); qrFound=false; nextState=ST_MENU; break; }
#endif
            // Confirm + sign + finalize on-device (reuses the network PSBT UI).
            char urErr[48]={0};
            int flen=airgapPsbtConfirmAndSign(urPsbt,(size_t)plen,urFinal,UR_MAX_MESSAGE,urErr);
            // V21_2: no WiFi restore — stay offline. This is the call whose removal
            // fixes "reboot to scan again": WiFi never fragments the heap, so the
            // return-QR display and any subsequent scan run from the clean block.
            if(flen<0){dispError(urErr[0]?urErr:"Declined");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
            // Encode finalized PSBT as animated UR and display for the coordinator.
            int nf=ur_encode_psbt(urFinal,(size_t)flen,urFrags,640,UR_MAX_ENCODE_PARTS);
            if(nf<0){dispError("UR encode failed");errorPause();urAirgapFree();qrFound=false;nextState=ST_MENU;break;}
            // 5 Oct 2026: the SIGNED burst + dissolve already played inside the
            // PIN step (pinAnimSuccess); the ring-and-tick page that followed
            // was a duplicate between it and the QR. Straight to the QR.
            delay(120);
            // Animate frames until the user presses a button to exit. 500ms
            // per frame (was 400ms) — slightly slower gives the coordinator
            // (Sparrow / Blue Wallet) more capture attempts per frame, which
            // makes the read more reliable on lower-frame-rate phone cameras.
            // Still comfortably within any coordinator's capture cadence.
            // The ENTER that submitted the last spend-PIN digit (and any press
            // made during the sign) is still latched by the poll task; without
            // a drain the exit test below fires on the FIRST iteration, the QR
            // never paints and the ceremony reboots — "it signed but never
            // showed the QR" (seen on silicon 11 Sep 2026). Drain, reset the
            // hold timers, and only leave on a press made AFTER the QR is up.
            clearButtonPending();
            btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
            int fi=0; unsigned long lastFrame=0; const unsigned long qrShownAt=millis();
            while(true){
              if(btn1.isPressedFresh(qrShownAt)||btn2.isPressedFresh(qrShownAt)||btn4.isPressedFresh(qrShownAt))break;
              if(millis()-lastFrame>500){
                lastFrame=millis();
                qrDisp.showUrFrame(urFrags[fi],fi,nf);
                fi=(fi+1)%nf;
              }
              esp_task_wdt_reset();
              delay(15);
            }
            // Post-spend relock: airgapPsbtConfirmAndSign() did a SOFT relock
            // (seed wiped, wallet.unlocked=false) but deliberately did NOT
            // reboot, so the signed QR above could be displayed — that QR is
            // the only way the signed tx leaves the device. Now that the user
            // has dismissed it, complete the relock with the secure restart so
            // we land on a clean lock screen / clean heap, exactly like the
            // network path. Free the UR decoder first (it lives in PSRAM and
            // survives the reboot screen's brief delay otherwise).
            urAirgapFree(); qrFound=false;
            nextState=ST_MENU; break;   // back to the Bitcoin door menu (choke point re-opens it)
          }
          // V21_2: progress now shows in the live-preview footer bar (drawn by
          // qrScanOnce from the same frame it decodes) — no screen swap here.
          break;  // remain in ST_AIRGAP_SIGN, camera still up, live view continues
        }
        // ── Non-UR: existing Nostr JSON airgap path (offline-only, no WiFi) ───
        // V23: not in a ceremony boot — the ceremony signs TRANSACTIONS only.
        // A non-UR decode there gets a brief notice and the scan continues;
        // Nostr airgap signing stays a normal-boot feature.
        if(g_ceremonyBoot){
          // 15 Oct 2026: BIP-137 message signing. Either a Coldcard-style
          // "signmessage <path> ascii:<text>" QR, or plain text (the message
          // an exchange shows), after which the user scans the address.
          if(btcMsgIsRequestPublic(qrResultBuf)){
            static char msgQr[512];
            strncpy(msgQr, qrResultBuf, sizeof msgQr - 1); msgQr[sizeof msgQr - 1] = 0;
            urAirgapFree(); qrFound=false;
            if(!QR_SCAN_LEGACY){ g_airgapLivePreview=false; cameraStop(); }
            btcSignMessageFromQr(msgQr);
            nextState=ST_MENU; break;   // back to the Bitcoin door menu
          }
          dispError("Scan a transaction, or a message first"); errorPause();
          qrFound=false; break;   // remain in ST_AIRGAP_SIGN, camera stays up
        }
        // V21_2: keep the camera UP (no cameraStop) — Nostr airgap signing is
        // frequent, so reinit-per-sign would hit the 12KB/cycle camera leak.
        // Camera is torn down only on exit to menu (cancel / error / BACK).
        qrFound=false;pwrIdle();
        if(!wallet.exists||!wallet.unlocked){dispError("Unlock keys first");errorPause();qrFound=false;nextState=ST_MENU;break;}
        JsonDocument doc;
        if(deserializeJson(doc,qrResultBuf)){dispError("Bad QR: not JSON");errorPause();qrFound=false;urAirgapFree();nextState=ST_MENU;break;}
        if(!doc.containsKey("pubkey")){char ph[65];toHex(wallet.pub,32,ph);doc["pubkey"]=String(ph);}
        if(!doc.containsKey("created_at")||(long)doc["created_at"]==0){time_t now;time(&now);doc["created_at"]=(long)now;}
        if(!doc.containsKey("tags"))doc["tags"].to<JsonArray>();
        if(!doc.containsKey("kind")){dispError("Bad QR: no kind");errorPause();qrFound=false;urAirgapFree();nextState=ST_MENU;break;}
        serializeJson(doc,iosSignEvent,EVENT_JSON_SZ);
        // V22.x: use the SAME scrollable sign UI as the PWA/bunker path. Build the
        // full body (kind + full content + tags) and render via dispApprovalScroll
        // so scanned (airgap) Nostr events look and behave identically to remote
        // ones — scrollable content, DECLINE/ACCEPT pills, same buttons.
        buildApprovalLines(doc.as<JsonVariantConst>());
        g_approval_scroll = 0;
        dispApprovalScroll(g_approval_scroll);
        pressArmEvent(iosSignEvent);
        bool signed_ok=false;
        // Drain presses queued DURING the scan, AND gate SIGN on a fresh press:
        // a button tapped while qrScanOnce() was running is latched with an old
        // pressStart, so isPressedFresh() ignores it — accidental auto-sign from
        // a scan-time tap is impossible. Belt-and-suspenders with the drain.
        unsigned long confirmShownAt = millis();
        drainButtonsAfterTransition();
        while(true){
          // BTN3 = scroll up, BTN1 = scroll down (same as the remote sign screen)
          {
            int maxScroll = g_approval_content_h - APV_VIEW_H;
            if(maxScroll < 0) maxScroll = 0;
            const int STEP = APV_VIEW_H * 3 / 4;
            if(btn3.isPressed()){
              if(g_approval_scroll>0){ g_approval_scroll-=STEP; if(g_approval_scroll<0)g_approval_scroll=0; dispApprovalScroll(g_approval_scroll); }
              esp_task_wdt_reset(); delay(20); continue;
            }
            if(btn1.isPressed()){
              if(maxScroll>0){ g_approval_scroll+=STEP; if(g_approval_scroll>maxScroll)g_approval_scroll=maxScroll; dispApprovalScroll(g_approval_scroll); }
              esp_task_wdt_reset(); delay(20); continue;
            }
          }
          if(apvHoldTick(confirmShownAt)){   // 29 Oct 2026: hold ENTER 1.5 s, begun on this screen
            pwrBoost();
            dispSignWorking("Computing signature...");
            { BgSpin _spin(C_GREEN);
              if(signNostrEvent(iosSignEvent,iosSignResult,EVENT_JSON_SZ))signed_ok=true; }
            pwrIdle();
            break;
          }
          if(btn4.isPressed())break;      // BTN4 BACK/IO9 = CANCEL/DECLINE
          esp_task_wdt_reset();
          delay(20);
        }
        if(signed_ok){
          // Confirm success with the animated tick before swapping to QR.
          dispSignSuccessFor("Approved", "Event signed");
          delay(200);
          showCompactSignedQR(iosSignResult);
          drainButtonsAfterTransition();  // don't let the sign-press (or a tap during signing) instantly dismiss the QR
          while(!btn1.isPressed()&&!btn2.isPressed()){esp_task_wdt_reset();delay(20);}
          // V21_2: after signing, return to the MAIN MENU. Camera left UP for
          // instant leak-free re-entry; torn down only on mode change / WiFi.
          qrFound=false; nextState=ST_MENU;
        } else{ dispError("Cancelled");delay(800); nextState=ST_MENU; }
      } else {
        // NOTE: the airgap live preview is drawn by qrScanOnce() ->
        // dispAirgapPreviewFrame() (which includes the UR progress bar). We must
        // NOT also call dispPreview(true) here: that is the generic scan preview
        // with NO progress-bar footer, so alternating the two repainted the screen
        // bar / no-bar every loop iteration — the "footer flashing" bug. There is
        // also nothing else to draw on the no-decode path; qrScanOnce already
        // painted this frame's preview. So this branch is intentionally empty.
      }
      break;

    case ST_WAITING_CORACLE:
      if(btn1.isPressed()||btn2.isPressed()){
        bunkerActive=false;
        webSocket.disconnect();wsInitialised=false;
        webSocket2.disconnect();ws2Initialised=false;
        wsStarted=bootstrapDone=false;bunkerConnected=false;memset(bunkerClientPubkey,0,65);nextState=ST_MENU;
      } else {
        // Full repaint every 2s catches WiFi/relay status changes.
        // Between repaints, spinner ticks region-push only (~5KB SPI vs 115KB).
        static uint32_t lastFullPaint = 0;
        if(millis() - lastFullPaint > 2000){
          lastFullPaint = millis();
          dispWaiting();
        } else if(spinTick()){
          spinnerTickWaiting();
        }
      }
      break;

    case ST_BUNKER_STATUS:
      // Hand off to approval screen if a sign request comes in
      if(pendingApproval){
        nextState = ST_APPROVAL;
        break;
      }
      // BTN1 → move the selection between the two QR cards (Favilla / Nostr App).
      if(btn1.isPressed()){ bunkerStatusSel = (bunkerStatusSel + 1) % 2; dispBunkerStatus(); break; }
      // BTN3 → also cycle the card selection (scroll up/back). Pairings now lives
      // under Favilla → Pairings, so BTN3 stays a plain scroll key as users expect.
      if(btn3.isPressed()){ bunkerStatusSel = (bunkerStatusSel + 1) % 2; dispBunkerStatus(); break; }
      // BTN2 → open the selected card's QR directly (0 = Phone, 1 = App).
      if(btn2.isPressed()){
        bool normalExit = showSingleBunkerQr(bunkerStatusSel);
        drainButtonsAfterTransition();
        if(!normalExit){ nextState = ST_MENU; return; }  // pairing PIN pending
        dispBunkerStatus();
        break;
      }
      // BTN4 (BACK) → deactivate the bunker and return to the main menu
      // directly. No mini-menu: leaving this screen means you're done with
      // remote signing, so we tear the bunker down cleanly on the way out.
      if(btn4.isPressed()){
        // setReconnectInterval to a large value before disconnect so the
        // WebSocketsClient library doesn't auto-reconnect ~5s later. Restored
        // on next activate.
        webSocket.setReconnectInterval(0xFFFFFFFFUL);
        webSocket2.setReconnectInterval(0xFFFFFFFFUL);
        bunkerActive = false;
        wsStarted = false;
        webSocket.disconnect(); wsInitialised = false;
        webSocket2.disconnect(); ws2Initialised = false;
        bunkerLastClientResponseMs = 0;
        bunkerRequestCount = 0;
        bunkerSignedCount = 0;
        signerEoseReceived = false;
        bunkerClearSignState();   // don't leak sign/approval flags into PWA mode
        LOG_WS("[BUNKER] Deactivated (BACK)\n");
        drainButtonsAfterTransition();
        // WHY A REBOOT HERE (proven, not laziness): the ESP32-S3 internal RAM is
        // several SEPARATE hardware heap regions (heap_caps_dump showed three bases:
        // ~0x3fcc2928, ~0x3fce9710, ~0x3fcf0000). The largest free block is capped
        // at whichever single bank has the most free space (~31-37K) — it can never
        // exceed a bank's size. The other ~60K free is scattered as tiny holes
        // between HUNDREDS of permanent WiFi/lwIP control allocations (the dump
        // showed ~510 allocated blocks). Those persist while the WiFi STACK is up;
        // a relay disconnect frees only the session, not the stack. So nothing at
        // runtime coalesces a 40K block for the next scan — measured every way
        // (camera deinit, AP drop, TLS free all moved the number 0 bytes). The ONLY
        // reliable defrag is tearing the whole WiFi stack down and rebuilding it,
        // i.e. a reboot, which returns internalLargest to a pristine 126964.
        // secureRestart() renders a deliberate full-screen transition + haptic so
        // this reads as an intentional "disconnecting" action, not a crash.
        // 2 Nov 2026 (Josh): always restart on leaving the bunker. A no-restart
        // exit was built and bench-tested (fix9 to fix13): it held after
        // connect-only sessions, but a session that signs leaves small
        // long-lived internal allocations (the NIP-46 worker stack, network
        // pieces) in the camera's block, and the camera then cannot start. A
        // restart is the one clean state; it also wipes the session from RAM
        // and locks the KEY.
        secureRestart("Disconnecting", "Bunker closed. Unlock again after the restart.");
        return;   // not reached — secureRestart() reboots
      } else {
        // Periodic refresh. While connecting, repaint fast so the spinner
        // animates smoothly; once connected/idle, 500ms is plenty for the
        // activity ticker.
        // 5 Oct 2026: full repaint every 500 ms (counters, relay state); the
        // ember cell alone is pushed every 60 ms so the noise / breathing is
        // smooth without a 115 KB frame each time.
        static uint32_t lastBStatusPaint = 0, lastBMarkTick = 0;
        if(millis() - lastBStatusPaint > 500){
          lastBStatusPaint = millis(); lastBMarkTick = millis();
          dispBunkerStatus();
        } else if(millis() - lastBMarkTick > 60){
          lastBMarkTick = millis();
          bunkerMarkTick();
        }
      }
      break;

    case ST_PAIR_CONFIRM:
      // QR pairing confirm. We scanned the phone's FK1 QR; the phone shows the
      // same 4-character fingerprint. HOLD ENTER 1 s = pair (arms the pending
      // enrolment), BACK = cancel. No seed/SE access — lowest-stakes door.
      //
      // IMPORTANT: pairing is a ONE-SHOT scan, not a repeat-scan workflow. The
      // scan router left the camera RESIDENT (so this confirm screen appeared
      // instantly), but in WiFi mode the warm-idle release NEVER fires (it's
      // offline-only), so without an explicit stop the camera stays wedged —
      // holding ~35KB internal RAM and starving the loop. That caused the
      // post-pair symptoms: /api/session not completing until reboot, and laggy
      // menu scrolling. So we cameraStop() explicitly on BOTH exits. The stop is
      // fast now (~60ms power-down + clean deinit; the old 8s hang is fixed), and
      // a later Pair/Scan re-inits normally via ST_SCANNING.
      {
        // 9 Oct 2026: HOLD ENTER 1 s to pair. Non-blocking: one slice per loop
        // tick, redrawn only when the fill moves, so the web server keeps
        // running while the screen is up.
        if(btn2.stable == HIGH){ g_pairCfSawRel = true; btn2.pending = false; }
        float pct = g_pairCfSawRel ? btn2.holdProgress(1000) : 0.0f;
        if(fabsf(pct - g_pairCfLast) >= 0.02f){ g_pairCfLast = pct; dispPairConfirmPct(pct); }
        if(pct >= 1.0f){
          buzzerOK();
          // Option A (possession-proof pairing): do NOT enrol the scanned pubkey
          // here. Arm it as PENDING; it becomes trusted only when the browser
          // completes the sealed /api/session handshake, which cryptographically
          // proves it holds the matching private key. handleApiSession() then
          // sets fsec::g_pairPromoted and the poll below shows the success reveal.
          fsec::pendingPairArm(g_pairScanPhonePub);
          g_pairScanReady=false; g_pairScanQR2=String();
          memset(g_pairScanPhonePub,0,32); memset(g_pairScanPid,0,8); memset(g_pairScanCode,0,7);
          cameraStop();            // release the resident camera (frees RAM + loop)
          camWarmIdleStart=0;
          clearButtonPending();
          // "Waiting for the app to connect" — the terminal success is deferred
          // to promotion (see the g_pairPromoted poll in the main loop). This
          // screen self-exits to the menu; if the app connects, the promotion
          // poll overwrites it with "Paired ✓".
          g_pairCfSawRel = false; g_pairCfLast = -1.0f;
          dispEmberWorking("Confirmed","CONFIRMED","Finishing on your phone..."); { BgSpin _s(C_EB_BRASS); delay(1200); }
          nextState=ST_MENU; dispMenu();
          break;
        }
      }
      if(btn4.isPressed()){
        g_pairCfSawRel = false; g_pairCfLast = -1.0f;
        g_pairScanReady=false; g_pairScanQR2=String();
        memset(g_pairScanPhonePub,0,32);
        fsec::pendingPairClear();   // Option A: cancel voids any armed pending pair
        cameraStop();            // release the resident camera (frees RAM + loop)
        camWarmIdleStart=0;
        clearButtonPending();
        nextState=ST_MENU; dispMenu();
        break;
      }
      break;

    case ST_APPROVAL:
      // V22.x: scrollable sign screen (PSBT-style layout). Button mapping uses
      // THIS hardware's physical roles (not PSBT's logical btn1):
      //   BTN2        = APPROVE / sign
      //   BTN4 (IO9)  = DECLINE / reject  (BACK key — single press)
      //   BTN1 (IO1)  = scroll down
      //   BTN3        = scroll up
      {
        int maxScroll = g_approval_content_h - APV_VIEW_H;
        if(maxScroll < 0) maxScroll = 0;
        const int STEP = APV_VIEW_H * 3 / 4;
        // BTN3 = scroll up
        if(btn3.isPressed()){
          if(g_approval_scroll > 0){
            g_approval_scroll -= STEP;
            if(g_approval_scroll < 0) g_approval_scroll = 0;
            dispApprovalScroll(g_approval_scroll);
          }
          break;
        }
        // BTN1 = scroll down
        if(btn1.isPressed()){
          if(maxScroll > 0){
            g_approval_scroll += STEP;
            if(g_approval_scroll > maxScroll) g_approval_scroll = maxScroll;
            dispApprovalScroll(g_approval_scroll);
          }
          break;
        }
      }
      if(apvHoldTick(g_apv_shown_ms)){   // 29 Oct 2026: hold ENTER 1.5 s (was a tap)
        buzzerOK(); // success haptic + (if NORMAL/LOUD) piezo
        pwrBoost();
        // 11au: READ REQUEST approved. A LAN request just gets the window
        // (the phone is retrying); a held NIP-46 request runs now.
        if (g_readPending) {
          pendingApproval = false;
          if (g_readPendingNip46) { dispSignWorking("Decrypting..."); BgSpin _rs(C_GREEN); handleNip46Approval(); }
          else { readGateGrant(); g_readPending = false; }
          pwrIdle();
          dispSignSuccessFor("Approved", "Reading allowed 10 min");
          delay(200);
          drainButtonsAfterTransition();
          nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
          break;
        }
        // Seal-build approval — let main loop do the crypto, just flip the flag
        if (sealBuildPending && sealBuildNeedsApproval) {
          sealBuildApproved = true;
          sealBuildNeedsApproval = false;
          pendingApproval = false;
          dispSignWorking("Encrypting message..."); delay(180);
          dispSignSuccessFor("Approved", "Sending message");
          delay(200);
          drainButtonsAfterTransition();
          pwrIdle();
          nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
          break;
        }
        // Static paint + live core-1 spinner DURING the real sign, instead of
        // a fixed 180ms pre-animation that then froze while schnorr_sign ran.
        dispSignWorking("Computing signature...");
        {
          BgSpin _spin(C_GREEN);
          bool wasIos=iosSignPending;
          if(wasIos){
            // Detect sign-hash mode: iosSignEvent empty + pre_id present.
            // Sign the precomputed hash directly without calling signNostrEvent
            // (which expects a full JSON event body to canonicalize).
            bool isHashMode = (iosSignEvent[0] == 0) && (strlen(iosPreEventId) == 64);
            bool ok = false;
            if (isHashMode) {
              uint8_t msg[32];
              if (fromHex(iosPreEventId, msg, 32)) {
                uint8_t sig[64]; ok = favilla::se_schnorr_sign(msg, sig);
                if (ok) {
                  char sig_hex[129];
                  toHex(sig, 64, sig_hex);
                  strncpy(iosSignSigHex, sig_hex, 128); iosSignSigHex[128] = 0;
                  iosSignResult[0] = 0; // no signed event body for sign-hash
                }
              }
            } else {
              ok = signNostrEvent(iosSignEvent, iosSignResult, EVENT_JSON_SZ);
            }
            if(ok){ iosSignApproved=true; iosSignApprovedAt=millis(); /* keep iosSignPending=true until PWA polls */ }
            else { iosSignPending=false; } // failed — clear so PWA gets expired
          } else handleNip46Approval();
        }
        pwrIdle();
        // Animate success
        dispSignSuccessFor("Approved", "Event signed & sent");
        delay(200);
        btn1.resetHold();btn2.resetHold();
        // Return to whichever screen makes sense. If bunker mode is on,
        // the dedicated bunker status screen is the right home — stay
        // there so the user sees the request count tick up. Otherwise
        // (transient nostrconnect or PWA flow) return to main menu.
        drainButtonsAfterTransition();
        nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
      } else if(btn4.isPressedSilent()){   // V22.x BTN4 (IO9/BACK) = DECLINE
        g0_press_cancel();   // U375: a press that was let go is not kept
        buzzerFail(); // error haptic + (if NORMAL/LOUD) piezo
        // 11au: READ REQUEST refused
        if (g_readPending) {
          pendingApproval = false; g_readPending = false; readGateRefuse();   // 11fz: one app only, at its reading limit
          if (g_readPendingNip46) { g_readPendingNip46 = false; sendNip46Response(g_readHeldId,"null",g_readHeldFrom,"reading refused on the KEY"); }
          dispFailureFor("Rejected", "Reading refused");
          delay(200);
          drainButtonsAfterTransition();
          nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
          break;
        }
        // Seal-build rejection
        if (sealBuildPending && sealBuildNeedsApproval) {
          sealBuildFailed = true;
          sealBuildNeedsApproval = false;
          pendingApproval = false;
          dispFailureFor("Rejected", "DM cancelled");
          delay(200);
          drainButtonsAfterTransition();
          nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
          break;
        }
        bool wasIos=iosSignPending;
        if(wasIos){iosSignRejected=true;iosSignPending=false;}
        else sendNip46Response(pendingId,"\"rejected\"",pendingFrom);
        dispFailureFor("Rejected", "Request denied.");
        delay(200);
        drainButtonsAfterTransition();
        nextState = bunkerActive ? ST_BUNKER_STATUS : ST_MENU;
      }
      break;
  }
  lastState=currentState;
  
}
