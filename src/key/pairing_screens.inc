// key/pairing_screens.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Screens for pairing the phone and joining the hotspot.

// ── Guided LOCAL pairing: the app download and step 2 (11ew, 26 Nov 2026) ──
// The KEY sends the app (the ~870 KB gzip shell) from its own flash, in
// pieces (bigSendP). handleRoot counts the bytes it has handed to Wi-Fi here,
// so the pairing page can show the download: SENDING THE APP n%, then
// OPENING THE APP until the app's hello. Written by the HTTP task, read by the
// pairing loop: plain 32-bit stores, nothing else shared. A phone that already
// holds this build gets a 304 and no download, so the page goes straight on.
volatile uint32_t g_shellLen = 0, g_shellSent = 0, g_shellStartAt = 0, g_shellEndAt = 0;
static void uiCornerAnswers(const char* decline, const char* accept);   // defined with the corner words
// SENDING THE APP / OPENING THE APP: the ember, the per cent, a brass bar.
void dispShellProgress(int pct, bool done){
  if(pct < 0) pct = 0;
  if(pct > 100) pct = 100;
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(done ? "OPENING THE APP" : "SENDING THE APP", 120, 14, C_EB_BRASS);
  ebMarkSmall(101, 38, 6, 2);
  char t[8]; snprintf(t, sizeof t, "%d%%", pct);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  spr.drawString(t, 120 - spr.textWidth(t) / 2, 88);
  fEndHard();
  spr.fillRect(40, 134, 160, 2, C_EB_LINE);
  spr.fillRect(40, 134, 160 * pct / 100, 2, C_EB_BRASS);
  spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { const char* a = done ? "Waiting for your phone" : "To your phone over Wi-Fi"; spr.drawString(a, 120 - spr.textWidth(a) / 2, 150); }
  { const char* b = "Keep the page open"; spr.drawString(b, 120 - spr.textWidth(b) / 2, 168); }
  fEndHard();
  dispPush();
}
// Step 2: Add to Home Screen. Guidance, not a gate: ENTER always goes on.
// SCAN opens the camera for the phone's pairing QR; DONE when the phone said
// it is already paired (there is nothing to scan).
void dispPairAddHome(bool paired){
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel("PHONE CONNECTED", 120, 14, C_EB_BRASS);
  ebMarkSmall(101, 38, 6, 2);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
  { const char* h = "Add to Home Screen"; spr.drawString(h, 120 - spr.textWidth(h) / 2, 88); }
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { const char* a = "Share menu, then"; spr.drawString(a, 120 - spr.textWidth(a) / 2, 124); }
  { const char* b = "Add to Home Screen"; spr.drawString(b, 120 - spr.textWidth(b) / 2, 142); }
  spr.setTextColor(C_EB_INK);
  { const char* c = "Optional. You can skip it."; spr.drawString(c, 120 - spr.textWidth(c) / 2, 170); }
  fEndHard();
  uiCornerAnswers("BACK", paired ? "DONE" : "SCAN");
  dispPush();
}

// ── Input/network pump ────────────────────────────────────────────────────
// Standardised pump for blocking sections. Polls buttons, runs WebSocket
// loops (so NIP-46 requests don't queue), feeds the watchdog. Use inside
// any `while(...)` that waits for user input.
inline void pumpInputs(){
  btn1.poll(); btn2.poll();
  esp_task_wdt_reset();
  usbCableTick();   // 11is: screens that never return to loop()
  if(wsStarted){ webSocket.loop(); webSocket2.loop(); nip46ReplyPump(); }
}

// Acknowledge an auto-sign while the user is inside a sub-menu without
// disrupting their current screen. The full tick animation (handled in
// the main loop dispatch) would be jarring inside Settings/Network/etc;
// here we just buzz and clear the flag. The sign already happened in
// the API handler — this is purely user-feedback.
inline void tickAutoSignSubMenu(){
  // Drive seal-build dispatch from submenus — without this, DM sign
  // requests received while the user is in Settings/Network/etc would
  // sit pending until they navigated back to the main menu.
  tickSealBuild();
  if(pendingAutoSignDisplay){
    pendingAutoSignDisplay = false;
    buzzerOK();
  }
}

// Check if a pending API event needs the main loop to handle it (PIN
// display, "Paired" splash). These are rendered in the main loop only,
// so sub-menus must break out when set. Returns true if the caller
// should break/return from its menu loop. Caller should set
// nextState=ST_MENU after returning.
// Set true by motionLockTick() when a motion auto-lock fires while a blocking
// submenu owns the screen. Folded into the yield check below so every submenu
// breaks out; the main loop's dispatch then routes to PIN entry and clears it.
volatile bool motionLockFired = false;

// Set by the remote /api/unlock and /api/lock handlers (web-server task, Core 0)
// to tell the main loop (Core 1) that wallet.unlocked changed out from under it
// and the on-device screen needs to follow. Consumed by remoteLockTick().
volatile bool g_remoteLockDirty = false;
// Set true when a remote LOCK needs the submenu/ceremony to break out to PIN
// entry (mirrors motionLockFired's role for the motion path).
volatile bool remoteLockFired = false;

inline bool subMenuShouldYieldForApi(){
  // Also yield when the reconnect-approve screen is active — menu loops must
  // exit so loop() can run sasConfirmTick() as the sole display owner.
  return pendingDisplayMsg || pendingReturnToMenu || motionLockFired || remoteLockFired
         || g_rcApprove.active || g_vaultOverlay || fidoPromptActive();
}

// Full tick animation, intended for use on the main menu (idle home).
// Pass a callback that repaints the screen after the animation, since
// dispAutoSigning paints over whatever's there.
inline void tickAutoSignMainMenu(std::function<void()> redraw){
  tickSealBuild();
  if(pendingAutoSignDisplay){
    pendingAutoSignDisplay = false;
    dispAutoSigning((const char*)pendingAutoSignLabel);
    if(redraw) redraw();
  }
}

// Pause after an error: dismisses on any button press OR after timeoutMs.
// Replaces the dispError + delay(2000) anti-pattern. Pumps inputs
// so the device stays responsive and doesn't drop relay events.
// Returns true if dismissed by button, false on timeout.
bool g_errDismissedByBack=false;   // set by errorPause when BTN4 dismissed it
bool errorPause(uint32_t timeoutMs){
  // Drain any stale presses queued during whatever just failed
  btn1.resetHold(); btn2.resetHold(); btn4.resetHold();
  g_errDismissedByBack=false;
  uint32_t start = millis();
  // Tiny grace period so users don't accidentally dismiss with a held button
  while(millis() - start < 150) { pumpInputs(); btn4.poll(); delay(5); }
  while(millis() - start < timeoutMs){
    pumpInputs();
    btn4.poll();   // BTN4 = BACK/exit — dismiss the error immediately on press
    if(btn4.isPressed()){ g_errDismissedByBack=true; return true; }
    if(btn1.isPressed() || btn2.isPressed()) return true;
    delay(10);
  }
  return false;
}

// ══════════════════════════════════════════════════════════════════════════
// ── SCREENS ───────────────────────────────────────────────────────────────
// ══════════════════════════════════════════════════════════════════════════

// ── IP Address screen ──────────────────────────────────────────────────────
void dispIPScreen(){
  spr.fillSprite(C_BG);
  String url, ipStr;
  if(effectiveMode==MODE_OFFLINE){
    url="https://favillakey.io/air";   // 11ed: the air-gapped signing page, at a Favilla address (forwards to the current page until its rework lands)
  } else {
    ipStr=effectiveMode==MODE_HOTSPOT?(wifiConnected?String(currentIP):"Waiting..."):
          (wifiConnected?String(currentIP):
           netBootConnecting()?"Connecting...":
           netBootFailed()?"Searching...":"Not connected");
    // Use mDNS hostname for QR — unique per device, survives IP changes.
    // Both NETWORK and HOTSPOT modes advertise via mDNS so favilla.local
    // works in either case.
    if((effectiveMode==MODE_NETWORK || effectiveMode==MODE_HOTSPOT) && wifiConnected && currentMdnsName[0]!=0){
      url="http://"+String(currentMdnsName)+".local";
    } else {
      url="http://"+ipStr;
    }
  }
  QRCode qr; uint8_t qrData[qrcode_getBufferSize(5)];
  if(qrcode_initText(&qr,qrData,3,ECC_LOW,url.c_str())==0){
    // Full-bleed, centred QR — no header/footer/overlays/hints. A single small
    // dim line under the QR carries the device address (useful for manual
    // entry; the QR itself encodes the same URL).
    const int BORDER=8;
    int sc=(200)/(int)qr.size; if(sc<1)sc=1; if(sc>6)sc=6;
    int dim=(int)qr.size*sc;
    int ox=(240-dim)/2, oy=(240-dim)/2 - 6;   // nudge up slightly to leave room for the address line
    spr.fillRoundRect(ox-BORDER,oy-BORDER,dim+BORDER*2,dim+BORDER*2,8,C_QR_WHITE);
    for(int y=0;y<(int)qr.size;y++)
      for(int x=0;x<(int)qr.size;x++)
        if(qrcode_getModule(&qr,x,y)) spr.fillRect(ox+x*sc,oy+y*sc,sc,sc,C_QR_DARK);
    // Address line under the QR (offline shows nothing — the URL is fixed).
    if(effectiveMode!=MODE_OFFLINE){
      fSet(F_BODY); spr.setTextColor(C_MUTED);
      fDrawCentre(ipStr.c_str(), 120, oy+dim+BORDER+8); fEnd();
    }
  }
  dispPush();
}

// ── Hotspot join QR (17 Sep 2026) ───────────────────────────────────────────
// The standard "WIFI:" payload every phone camera app understands (the same
// format on a router's sticker): scan it and the phone offers to join the
// KEY's hotspot — no typing the SSID or the per-device password. The SSID and
// password alphabets contain none of ; , : " \ so no escaping is needed.
const char* apEnsurePass();   // defined with the AP code further down (declaration-order rule)
void apJoinQrString(char* out, size_t cap){
  uint8_t mac[6] = {0};
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(out, cap, "WIFI:T:WPA;S:FavillaKey-%02X%02X;P:%s;;", mac[4], mac[5], apEnsurePass());
}
// Full-screen join QR with the SSID and password printed small beneath it,
// for anyone whose camera app can't read WIFI: codes.
void dispApJoinQr(){
  char payload[72]; apJoinQrString(payload, sizeof(payload));
  uint8_t mac[6] = {0}; esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char ssid[24]; snprintf(ssid, sizeof(ssid), "FavillaKey-%02X%02X", mac[4], mac[5]);
  spr.fillSprite(C_BG);
  QRCode qr; uint8_t qrData[qrcode_getBufferSize(5)];
  // ~45 chars -> version 3 (ECC_LOW holds 53) fits; version 4 as headroom.
  if(qrcode_initText(&qr, qrData, 4, ECC_LOW, payload) == 0){
    const int BORDER = 8;
    int sc = 176 / (int)qr.size; if(sc < 1) sc = 1; if(sc > 6) sc = 6;
    int dim = (int)qr.size * sc;
    int ox = (240 - dim) / 2, oy = 14;
    spr.fillRoundRect(ox-BORDER, oy-BORDER, dim+BORDER*2, dim+BORDER*2, 8, C_QR_WHITE);
    for(int y=0; y<(int)qr.size; y++)
      for(int x=0; x<(int)qr.size; x++)
        if(qrcode_getModule(&qr,x,y)) spr.fillRect(ox+x*sc, oy+y*sc, sc, sc, C_QR_DARK);
    int ty = oy + dim + BORDER + 6;
    fSet(F_BODY); spr.setTextColor(C_MUTED);
    fDrawCentre("Scan with your camera to join", 120, ty); fEnd();
    fSet(F_BODY); spr.setTextColor(C_FG);
    { char line[48]; snprintf(line, sizeof(line), "%s   %s", ssid, apEnsurePass());
      fDrawCentre(line, 120, ty + 18); }
    fEnd();
  } else {
    fSet(F_BODY); spr.setTextColor(C_FG);
    fDrawCentre(ssid, 120, 100); fDrawCentre(apEnsurePass(), 120, 124); fEnd();
  }
  dispPush();
}

// ── Restart required: animated button guide (23 Sep 2026) ──────────────────
// Every "power cycle needed" situation ends here. The G0 (and with it the SE
// mode latch) only starts fresh when the board actually loses power, and the
// user's way to do that is the two LEFT buttons held together. Rather than a
// paragraph, show it: the device in plan view, the two left buttons pulsing,
// arrows nudging in toward them. Same geometry and colour language as
// obButtons() so it reads as the same object. Never returns.
//   title  — header strip, amber
//   l1/l2  — two short lines of why (F_SMALL), either may be NULL
// BRICK GUARD (24 Sep 2026): the PIN send budget is spent. Static halt; the
// counter is in nvs_sec so a reboot lands here again. Not a wipe: the SE still
// holds one attempt and the objects, so a PIN-less recovery can be added later
// without losing anything.
static void dispRestartForever(const char* title, const char* l1, const char* l2);   // defined below
// v4.1: the recovery wipe itself. No PIN: the G0 deletes every SE object over
// its recovery credential (keys first, PINs last), then the NVS state goes.
// Ends on the restart screen; the next real boot offers onboarding.
// clearOwnerTraces: 19 Oct 2026. True only from the PIN-budget-spent screen,
// the stolen-KEY path. The setup-failed screen (the owner's own failed
// restore) and the bench "recover wipe" keep WiFi, relays and profile name.
static void recoveryWipeAndHalt(bool clearOwnerTraces = false){
#ifdef FAVILLA_PASSKEY_DOOR
  pkFailsClear();   // 30 Oct 2026
#endif
  spr.fillSprite(C_BG); uiHeader("RECOVERY", C_EB_BRASS);
  fSet(F_HEAD); spr.setTextColor(C_FG); fDrawCentre("Wiping...", 120, 108); fEnd();
  dispPush();
  uint16_t done = 0, missing = 0; bool wall = false; uint8_t wrc = 0xFF;
  I2C_LOCK();
  esp_task_wdt_reset();
  wall = g0_wipe_all(&done, &missing, &wrc);
  esp_task_wdt_reset();
  if(wrc == 0xD1 || wrc == 0xD2){   // 2b: 0xD2 = a passkey key survived (same rule as the seed key)
    // 19 Oct 2026: the G0 stopped because the seed wrap key would not delete.
    // It kept the latch and the recovery object on purpose, so keep NVS and
    // the G0's keys too: the wipe can be retried after a restart.
    I2C_UNLOCK();
    LOG_BOOT("[recover] WIPEALL stopped: seed wrap key still present (done=%04X) - nothing else cleared\n", done);
    dispRestartForever("RECOVERY FAILED", "Seed key could not be removed.", "Restart and try again.");   // never returns
  }
  if(wall || done) g0_wipe_keys();
  esp_task_wdt_reset();
  if((wall || done) && favilla::se_generation() != favilla::SE_GEN_NONE) favilla::se_space_reclaim(favilla::se_generation(), favilla::se_generation());   // 25 Dec 2026: the DM key and the latest-copy table, which no wipe removed
  esp_task_wdt_reset();
  I2C_UNLOCK();
  LOG_BOOT("[recover] WIPEALL %s done=%04X missing=%04X\n", wall ? "ok" : "FAILED", done, missing);
  favilla::seed_erase_from_nvs();
  { Preferences p; if(p.begin("fvkey", false, NVSPART_SEC)){ p.clear(); p.end(); } }
  { Preferences p; if(p.begin("btcstate", false, NVSPART_SEC)){ p.clear(); p.end(); } }
  { Preferences p; if(p.begin("btc", false)){ p.clear(); p.end(); } }
  { Preferences p; if(p.begin("device", false, NVSPART_SEC)){ p.remove("pinFails"); p.remove("pinRFails"); p.remove("pinLockS"); p.remove("spFails"); p.end(); } }
  wipeWalletLinkedState();   // 19 Oct 2026 (N10)
  // 19 Oct 2026: on the stolen-KEY path (PIN budget spent, owner not here)
  // nothing that points back to the owner survives: saved WiFi networks and
  // passwords and the relay list (it can name the owner's own relay).
  // Delete Key, which the owner runs on purpose, keeps them;
  // WiFi > Forget all is there for a handover.
  if(clearOwnerTraces){
    wifiClearCredentials();
    relaySeedDefaults(); saveRelayPrefs();
    LOG_BOOT("[recover] owner traces cleared: WiFi networks, relay list\n");
  }
  pinFailCount = 0; pinRemoteFails = 0; pinLockoutSecs = 0; pinLockoutActive = false;
  if(!wall && !done){
    // Nothing was deleted: G0 absent, or a wallet made before v4.1 whose
    // objects never granted the recovery credential. Say so; do not pretend.
    dispRestartForever("RECOVERY FAILED", "Signer could not wipe the SE.", "Restart and try again.");
  }
  dispRestartForever("WIPED", "Restart the key, then", "restore from your words.");
}

// BRICK GUARD (24 Sep 2026): the PIN send budget is spent. Not a wipe by
// itself - it offers one. Hold ENTER for 5 s to run the PIN-less recovery
// wipe (v4.1); anything else just sits here. The counter is in nvs_sec so a
// reboot lands here again.
// 11hd (Josh, 30 Nov 2026): PIN LOCKED and SETUP FAILED share one screen: what
// happened, why, and the red hold bar (5 s, the falling tick per 13th kept).
// Drawn once; the hold moves only the bar. Never returns.
static void wipeHoldForever(const char* title, const char* big, const char* l1, const char* l2, const char* l3, bool fromPinLock){
  HoldBar hb; holdBarBegin(hb, "HOLD ENTER TO WIPE", C_RED);
  spr.fillSprite(C_BG);
  uiHeader(title, C_RED);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
  spr.drawString(big, 120 - spr.textWidth(big) / 2, 58);
  fEndHard();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  int y = 96;
  for(const char* l : { l1, l2, l3 }) if(l && *l){ fDrawCentre(l, 120, y); y += 17; }
  fEnd();
  uiHoldFooter("HOLD ENTER TO WIPE", "Hold for 5 seconds", 0.0f, C_RED);
  dispPush(); holdBarDrawn(hb);
  clearButtonPending();
  int lastOut = 0;
  for(;;){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    const float h = btn2.holdProgress(5000);
    if(h >= 1.0f){ holdBarTick(hb, 1.0f, "Hold for 5 seconds", "Let go to cancel"); holdBarLog(hb, title, "wipe"); delay(400); recoveryWipeAndHalt(fromPinLock); }   // never returns
    int out = (int)(h * EB_HOLD_CELLS + 0.0001f); if(out > EB_HOLD_CELLS) out = EB_HOLD_CELLS;
    if(out != lastOut && out > 0 && feedbackMode >= FEEDBACK_NORMAL) buzzerTone(1800 - (uint32_t)(out * 92), 18);
    lastOut = out;
    holdBarTick(hb, h, "Hold for 5 seconds", "Let go to cancel");
    esp_task_wdt_reset(); delay(5);
  }
}
static void dispPinBudgetSpentForever(){
  clearButtonPending();
  wipeHoldForever("PIN LOCKED", "Too many wrong PINs",
                  "This wallet is closed on this", "device for safety. Your words", "still restore it.", true);
}
// 15 Oct 2026 (N11): onboarding could not finish (an SE/G0 step failed, most
// often because a previous wallet's objects were never fully wiped). Never
// report success over it. Offer the same PIN-less recovery wipe as the PIN
// lock: hold ENTER 5 s. Never returns.
static void dispSetupFailedForever(const char* why){
  clearButtonPending();
  wipeHoldForever("SETUP FAILED", "Your key was not saved",
                  why ? why : "A setup step failed.", "Wipe, then restart and set", "up again from your words.", false);
}
static void dispRestartForever(const char* title, const char* l1, const char* l2){
  const int BX = 112, BY = 78, BW = 80, BH = 80;   // body shifted right: arrows come in from the left
  const int dxL = BX + 6, dxR = BX + BW - 6;
  const int dyT = BY + 6, dyB = BY + BH - 6;
  uint32_t t0 = millis();
  int lastPhase = -1;
  for(;;){
    // 8 phases per 1.2 s cycle: 0..4 press in, 5..7 release. Redraw only when
    // the phase changes so the loop spends its time polling, not painting.
    int phase = (int)(((millis() - t0) % 1200) / 150);
    if(phase != lastPhase){
      lastPhase = phase;
      float k = (phase <= 4) ? (phase / 4.0f) : ((7 - phase) / 3.0f);   // 0 → 1 → 0
      int nudge = (int)(k * 10.0f + 0.5f);                              // arrow travel, px
      int r     = 3 + (int)(k * 4.0f + 0.5f);                           // left dots swell 3 → 7
      bool lit  = k > 0.5f;

      spr.fillSprite(C_BG);
      uiHeader(title, C_EB_BRASS);
      fSet(F_BODY); spr.setTextColor(C_MUTED);
      if(l1) fDrawCentre(l1, 120, 40);
      if(l2) fDrawCentre(l2, 120, 58);
      fEnd();

      // Device in plan view. Left buttons carry the message; right ones stay dim.
      spr.drawRoundRect(BX, BY, BW, BH, 10, C_BORDER2);
      spr.fillRoundRect(BX + 12, BY + 12, BW - 24, BH - 24, 4, C_PANEL);
      spr.fillSmoothCircle(dxR, dyT, 3, C_VDIM, C_BG);
      spr.fillSmoothCircle(dxR, dyB, 3, C_VDIM, C_BG);
      if(lit){   // halo ring at full press
        spr.drawCircle(dxL, dyT, r + 3, C_AMBER_DIM);
        spr.drawCircle(dxL, dyB, r + 3, C_AMBER_DIM);
      }
      spr.fillSmoothCircle(dxL, dyT, r, C_AMBER, C_BG);
      spr.fillSmoothCircle(dxL, dyB, r, C_AMBER, C_BG);

      // Two arrows, one per left button, sliding in toward the dot.
      for(int i = 0; i < 2; i++){
        int y  = i ? dyB : dyT;
        int tip = dxL - 14 + nudge;         // arrowhead apex
        int tail = tip - 34;
        uint16_t col = lit ? C_AMBER : C_DIM;
        spr.drawWideLine(tail, y, tip - 8, y, 3, col);
        spr.fillTriangle(tip, y, tip - 10, y - 6, tip - 10, y + 6, col);
      }

      fSet(F_HEAD); spr.setTextColor(C_FG);
      fDrawCentre("Hold both LEFT buttons", 120, 172); fEnd();
      fSet(F_BODY); spr.setTextColor(C_DIM);
      fDrawCentre("together to restart the key", 120, 198); fEnd();
      dispPush();
    }
    pumpInputs(); btn3.poll(); btn4.poll(); esp_task_wdt_reset();
#ifdef FAVILLA_BENCH_PROBES
    // 11fq (issue #77): the life that only shows this screen (after onboarding's
    // restart, before the power cycle) takes `mem scan <words>` and nothing else,
    // so the boot scrub of exactly this life can be checked.
    { static char ln[24 * 9 + 16]; static size_t n = 0;
      while(Serial.available()){
        const int c = Serial.read();
        if(c == '\n' || c == '\r'){
          ln[n] = 0;
          if(n && !strncmp(ln, "mem scan", 8)){ char* t = ln + 8; while(*t == ' ') t++; memScanSerial(t); }
          else if(n) Serial.println("[RESTART] this screen takes only 'mem scan <words>' (bench builds)");
          fav_wipe(ln, sizeof ln); n = 0;
        } else if(n < sizeof ln - 1) ln[n++] = (char)c;
        else { fav_wipe(ln, sizeof ln); n = 0; }
      } }
#endif
    tickSleepGesture();   // hold both scroll buttons -> deep sleep; wake returns to this screen
    delay(20);
  }
}
