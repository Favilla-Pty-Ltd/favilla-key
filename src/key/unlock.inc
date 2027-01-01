// key/unlock.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The unlock screen and the wait after wrong PINs.

// ── Unified unlock screen ────────────────────────────────────────────────
// Collapses the old three screens (PIN-ready → "Decrypting" spinner →
// "Unlocked" tick) into ONE screen whose centre element morphs through the
// unlock lifecycle. The filled dot row (top) and the menu-matched footer
// (WiFi fan + battery) stay fixed throughout; only the ~32px-radius centre
// circle changes. Continuity with the entry screen: the centre sits on the
// same INK_CY the digit occupied, so the last-digit commit visually resolves
// into this element rather than cutting to a different screen.
//
// Phases (driven by the submit handler):
//   UF_READY    — closed padlock in a dim track ring; label "PRESS TO UNLOCK".
//                 NOTE: the padlock stays CLOSED here — the key is not yet
//                 unlocked (SE PIN check hasn't run), so showing it open would
//                 misrepresent state. The "opening" is the tick at the end.
//   UF_WORKING  — padlock fades out; an accent arc sweeps the track while the
//                 real SE pin-session-open / scalar-derive runs; "UNLOCKING".
//   UF_DONE     — arc completes to a full ring; the tick draws inside it;
//                 label "UNLOCKED". Brief hold, then the menu.
enum UnlockPhase { UF_READY, UF_WORKING, UF_DONE };
#define UF_CX     120
#define UF_CY     PIN_INK_CY // matches the entry screen's INK_CY
#define UF_R      36         // track / ring radius
#define UF_T      3          // ring thickness

// Draw the fixed chrome (header, filled dots, footer) shared by every phase.
// ── Ember PIN animation, shared by every PIN screen ──────────────────────
// The Nostr unlock, the BTC door and the BTC per-signature prompt all run the
// same sequence on the same chrome; only the words differ. Set up once per
// use (pinAnimSetup), paint the noise frame before the blocking SE/G0 work
// (pinAnimWorking), then pinAnimSuccess() (resolve + burst + hold, ~1.3 s,
// haptic at the burst) or pinAnimFail() (ember out + shake).
static const char* g_ufLabel        = "Nostr PIN";
static int         g_ufLen          = -1;          // -1 = pinTargetLen
static const char* g_ufWorkingText  = "UNLOCKING";
static const char* g_ufDoneText     = "UNLOCKED";
static bool        g_ufAttemptsLine = true;        // "N attempts left" under WRONG PIN
static const int*  g_ufFails        = &pinFailCount;   // whose count it shows (issue #139: every door has one)
static uint8_t     g_ufAlpha        = 255;         // whole-screen fade for the exit dissolve
void pinAnimSetup(const char* label, int len, const char* working, const char* done, bool attemptsLine){
  g_ufLabel = label; g_ufLen = len; g_ufWorkingText = working; g_ufDoneText = done; g_ufAttemptsLine = attemptsLine; g_ufFails = &pinFailCount;
}
// A wrong PIN at the BITCOIN or VAULT door: the line shows that door's own count.
static void pinAnimTriesOf(const DoorPinGuard& g){ g_ufAttemptsLine = true; g_ufFails = &g.fails; }
static void ufDrawChrome(uint16_t accent){
  // Same chrome as the entry screen, all positions filled (PIN complete).
  pinDrawChrome(g_ufLabel, accent, g_ufLen < 0 ? pinTargetLen : g_ufLen, -1, g_ufLen);
  if(g_ufAlpha < 255){   // exit dissolve: re-draw the grey label at the faded level
    spr.fillRect(0, 92, 240, 14, C_BG);
    pinDrawLabel(uiHeaderCaps(g_ufLabel), 96, ebMix(C_BG, C_EB_GREY, g_ufAlpha));
  }
}

// Closed padlock icon — BAKED 4-bit anti-aliased bitmap (same technique as the
// menu icons: designed as a glyph, exported to A4, blitted via blitA4). This
// avoids drawSmoothArc orientation pitfalls entirely; the shape is correct by
// construction. Single source of truth — used by the entry-screen confirm READY
// state and the unified unlock screen.
#define LOCK_LOGO_W 32
#define LOCK_LOGO_H 40
#define LOCK_LOGO_ROWBYTES 16
static const uint8_t LOCK_LOGO_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x03,0x7B,0xEF,0xFE,0xC8,0x40,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xAE,0xFF,0xFF,0xFF,0xFF,0xFB,0x40,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xF9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x09,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xB1,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFB,0x00,0x00,0x00,0x00,0x00,0x05,0xFF,
  0xFF,0xFF,0xFB,0x75,0x56,0xAF,0xFF,0xFF,0xFF,0x80,0x00,0x00,0x00,0x00,
  0x1D,0xFF,0xFF,0xFD,0x40,0x00,0x00,0x03,0xCF,0xFF,0xFF,0xF2,0x00,0x00,
  0x00,0x00,0x6F,0xFF,0xFF,0xD2,0x00,0x00,0x00,0x00,0x0B,0xFF,0xFF,0xF9,
  0x00,0x00,0x00,0x00,0xBF,0xFF,0xFF,0x30,0x00,0x00,0x00,0x00,0x01,0xDF,
  0xFF,0xFE,0x10,0x00,0x00,0x01,0xEF,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,
  0x00,0x7F,0xFF,0xFF,0x40,0x00,0x00,0x03,0xFF,0xFF,0xF5,0x00,0x00,0x00,
  0x00,0x00,0x00,0x2F,0xFF,0xFF,0x60,0x00,0x00,0x04,0xFF,0xFF,0xF3,0x00,
  0x00,0x00,0x00,0x00,0x00,0x1E,0xFF,0xFF,0x70,0x00,0x00,0x05,0xFF,0xFF,
  0xF2,0x00,0x00,0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,0x80,0x00,0x00,0x05,
  0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,0x80,0x00,
  0x00,0x05,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,
  0x80,0x00,0x00,0x05,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,0x00,0x00,0x0D,
  0xFF,0xFF,0x80,0x00,0x03,0xAD,0xFF,0xFF,0xFC,0xCC,0xCC,0xCC,0xCC,0xCC,
  0xCC,0xCF,0xFF,0xFF,0xDA,0x40,0x4F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF4,0xCF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,0xEF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
  0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xD9,0x8C,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,0x10,
  0x00,0x9F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xF3,0x00,0x00,0x1E,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xE1,0x00,0x00,0x0C,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xF3,0x00,0x00,0x1E,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
  0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,0x10,0x01,0xAF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x80,0x05,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x90,0x06,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x90,
  0x06,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0x80,0x06,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0x90,0x06,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xEF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xE5,0x4C,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
  0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFE,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFE,0xDF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFD,0x6F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF6,0x06,0xDF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFD,0x60,
};

void drawClosedPadlock(int cx, int cy, uint16_t col){
  blitA4(LOCK_LOGO_A4, LOCK_LOGO_W, LOCK_LOGO_H, LOCK_LOGO_ROWBYTES, cx, cy, col, C_BG);
}


// Render the whole unified screen at a given phase / progress.
//   ringPct : 0..1 arc sweep (WORKING shows a moving partial arc; DONE = 1.0)
//   tickPct : 0..1 tick draw (DONE only)
//   lockA   : padlock alpha 0..255 (READY=255, fading during WORKING start)
void dispUnlockFrame(UnlockPhase phase, float ringPct, float tickPct, uint8_t lockA){
  // Entropy Ember unlock (5 Oct 2026): no padlock, no ring, no tick.
  //   READY    complete ember, armed (dim)
  //   WORKING  ringPct 0..1 -> the ember RESOLVES from noise, outside-in
  //            (the first frame, lockA=80, ringPct=0, is pure noise while the
  //            SE call runs)
  //   DONE     tickPct 0..1 -> white burst rolls out from the centre, then the
  //            ember sits complete. "UNLOCKED".
  (void)lockA;
  const uint16_t accent = ebMix(C_BG, C_EB_BRASS, g_ufAlpha);
  const uint8_t  markA  = (uint8_t)((uint16_t)(phase == UF_READY ? 150 : 255) * g_ufAlpha / 255);
  if(phase == UF_READY)        g_pinMark = { 1.0f,    0.0f,    markA, false, 0 };
  else if(phase == UF_WORKING) g_pinMark = { ringPct, 0.0f,    markA, false, 0 };
  else                         g_pinMark = { 1.0f,    tickPct, markA, false, 0 };
  ufDrawChrome(accent);
  const char* label = (phase == UF_READY)   ? "ENTER TO UNLOCK"
                    : (phase == UF_WORKING)  ? g_ufWorkingText
                                             : g_ufDoneText;
  // 29 Oct 2026: tracked caps, same element as the PIN screen's confirm prompt
  { char up[32]; uiTrackLabel(uiUpper(label, up, sizeof up), 120, 172, phase == UF_DONE ? ebMix(C_BG, C_EB_INK, g_ufAlpha) : accent); }
  dispPush();
}

// ── Wrong-PIN failure (unified visual language) ──────────────────────────
// Same screen as unlock: filled dots, menu footer, the closed padlock in the
// centre ring — but RED, and the padlock + ring do a damped horizontal SHAKE
// (the universal "no" gesture) to read as the lock refusing to open. No jarring
// swap to a different layout, no static red X on the old screen. Self-contained
// + blocking (like dispSuccessFor), then returns so the caller resets PIN entry.
//   xoff : horizontal pixel offset for the shake (applied to ring + lock only;
//          the chrome dots/header/footer stay put).
static void dispUnlockFailFrame(const char* label, int xoff){
  // The ember goes OUT: cells pulled to red, centre extinguished, shaken by xoff.
  g_pinMark = { 1.0f, 0.0f, 255, true, xoff };
  ufDrawChrome(C_RED);   // squares in red
  fSet(F_HEAD); spr.setTextColor(C_RED);
  fDrawCentre(label, 120, 170);
  fEnd();
  // Remaining-attempts line — shown from the first failure. Escalates to a
  // brighter/heavier read in the last 3 (the danger zone before the SE wipe).
  if(!g_ufAttemptsLine){ dispPush(); return; }
  int remain = PIN_SEND_MAX - *g_ufFails;
  if(remain < 0) remain = 0;
  char ra[28];
  if(remain == 1) snprintf(ra, sizeof(ra), "1 ATTEMPT LEFT");
  else            snprintf(ra, sizeof(ra), "%d attempts left", remain);
  bool urgent = (remain <= 3);
  fSet(F_BODY);
  spr.setTextColor(urgent ? C_RED : blend565(C_RED, C_BG, 150));
  fDrawCentre(ra, 120, 196);
  fEnd();
  dispPush();
}

void dispUnlockFail(const char* label){
  // Damped horizontal shake: ~3 oscillations decaying to zero over SHAKE_MS,
  // then a brief hold so the red state registers. buzzerFail() fires once at
  // the start (the moment of refusal).
  const uint32_t SHAKE_MS = 420;
  const float    AMP      = 9.0f;     // px, peak shake amplitude
  buzzerFail();
  uint32_t t0 = millis(), el;
  while((el = millis() - t0) < SHAKE_MS){
    float p = (float)el / (float)SHAKE_MS;
    float amp = AMP * (1.0f - p);                 // linear decay
    int xoff = (int)(amp * sinf(p * (float)M_PI * 6.0f));   // ~3 cycles
    dispUnlockFailFrame(label, xoff);
    delay(8);
  }
  dispUnlockFailFrame(label, 0);                  // settle centred
  uint32_t hold = millis();
  while(millis() - hold < 650) delay(8);          // hold so it registers
}
void pinAnimFail(const char* label){ dispUnlockFail(label); }
// Noise frame to show while the blocking SE/G0 work runs (single-threaded, so
// one frame is all we get).
void pinAnimWorking(){ dispUnlockFrame(UF_WORKING, 0.0f, 0.0f, 80); emberWorkingArm(32); }   // a BgSpin around the SE/G0 call keeps the noise moving
// Resolve 0->1 (320 ms, ease-out), burst (600 ms, haptic at its start), then
// hold the lit ember 350 ms by repainting (never a blind delay, so no stray
// repaint can show through). Blocking.
void pinAnimSuccess(){
  const uint32_t ARC_MS  = 320;
  const uint32_t TICK_MS = 600;
  const uint32_t TOTAL   = ARC_MS + TICK_MS;
  uint32_t t0 = millis(), el;
  bool buzzed = false;
  while((el = millis() - t0) < TOTAL){
    if(el < ARC_MS){
      float pr = (float)el / (float)ARC_MS;
      pr = 1.0f - (1.0f - pr) * (1.0f - pr);
      dispUnlockFrame(UF_WORKING, pr, 0.0f, 0);
    } else {
      if(!buzzed){ buzzerOK(); buzzed = true; }
      float tp = (float)(el - ARC_MS) / (float)TICK_MS;
      if(tp > 1.0f) tp = 1.0f;
      dispUnlockFrame(UF_DONE, 1.0f, tp, 0);
    }
    esp_task_wdt_reset();
    delay(8);
  }
  uint32_t hb = millis();
  while(millis() - hb < 350){ dispUnlockFrame(UF_DONE, 1.0f, 1.0f, 0); esp_task_wdt_reset(); delay(16); }
  // Exit dissolve: fade the whole screen to black (~250 ms), then leave the
  // backlight OFF and ramp it back asynchronously (120 ms grace + ~50 ms
  // ramp) so whatever the caller paints next — menu, Bitcoin door, passphrase
  // prompt — fades in rather than cutting in. Any intermediate "working"
  // screens the caller paints in that window are simply never seen.
  for(int a = 255; a >= 0; a -= 24){
    g_ufAlpha = (uint8_t)(a < 0 ? 0 : a);
    dispUnlockFrame(UF_DONE, 1.0f, 1.0f, 0);
    esp_task_wdt_reset(); delay(16);
  }
  g_ufAlpha = 255;
  ledcWrite(TFT_BL_PIN, 0);
  spr.fillSprite(C_BG); dispPush();
  blDimInAsync();
}

// ── Lockout countdown ────────────────────────────────────────────────────
// After enough wrong attempts the device imposes an escalating wait before the
// next try. Same red unified language as the failure: closed padlock in the
// ring, but with a live countdown below. Blocks (refusing entry) until the
// lockout elapses. Format: <1h shows mm:ss; >=1h shows "Nh Mm".
static void fmtLockout(char* out, size_t n, uint32_t secs){
  if(secs >= 3600){
    uint32_t h = secs / 3600, m = (secs % 3600) / 60;
    snprintf(out, n, "%luh %02lum", (unsigned long)h, (unsigned long)m);
  } else {
    uint32_t m = secs / 60, s = secs % 60;
    snprintf(out, n, "%02lu:%02lu", (unsigned long)m, (unsigned long)s);
  }
}
static void dispLockoutFrame(uint32_t remain){
  g_pinMark = { 1.0f, 0.0f, 255, true, 0 };   // extinguished ember, static
  ufDrawChrome(C_RED);
  char cd[16]; fmtLockout(cd, sizeof(cd), remain);
  // Countdown — the focal text, in the red accent.
  fSet(F_TITLE); spr.setTextColor(blend565(C_RED, C_BG, 235));
  fDrawCentre(cd, 120, 162);
  fEnd();
  // Sub-label.
  fSet(F_BODY); spr.setTextColor(blend565(C_RED, C_BG, 150));
  fDrawCentre("LOCKED", 120, 196);
  fEnd();
  dispPush();
}
// Blocks until the active lockout elapses, updating the countdown ~4x/sec.
// Returns when the wait is over (caller then allows a fresh entry).
void dispLockoutWait(){
  uint32_t remain;
  uint32_t lastSave = millis();
  // Persist the remaining time every ~10s while counting down, so a power loss
  // at any point resumes from roughly where it was (never restarts the full
  // wait, never credits offline time).
  while((remain = pinLockoutRemaining()) > 0){
    esp_task_wdt_reset();   // 31 Oct 2026: a lockout can last 24 h with no button polled; waiting, not stuck
    dispLockoutFrame(remain);
    if(millis() - lastSave >= 10000UL){ pinPersistRemaining(); lastSave = millis(); }
    // Poll responsively but cheaply; the countdown only needs ~250ms cadence.
    for(int i=0;i<25;i++){ delay(10); }
  }
  // Lockout elapsed — clear the remaining (count stays) so the next try is live.
  pinLockoutActive = false; pinLockoutSecs = 0; pinSaveFailState();
}
// After a refusal: is the PIN locked in the chip itself (as the NOSTR screen
// checks)? 0xE2 = the G0's own ten tries, 0xE4 = a wallet from before the PIN
// mods, 6986 at CreateSession = the SE's.
static bool doorPinClosedInChip(){ const int rc = favilla::g_pinkey_last_rc; return rc == 0xE2 || rc == 0xE4 || (rc == 0 && favilla::se_pin_object_locked()); }
// The same for the BITCOIN and VAULT doors (issue #139): PIN LOCKED when the
// tries are used up (never returns), else the same countdown screen until the
// wait is over. Called before a PIN pad goes up. tick: what the life must keep
// running meanwhile (VAULT: the app link and the radio check).
static void doorPinHold(DoorPinGuard& g, const char* label, void (*tick)() = nullptr){
  if(g.spent()){ LOG_BOOT("[PIN] %s: %d wrong in a row - PIN LOCKED\n", label, g.fails); dispPinBudgetSpentForever(); }   // never returns
  if(!g.left()){ if(g.waitS){ g.waitS = 0; g.save(); } return; }
  LOG_BOOT("[PIN] %s: %d of %d used, %lu s to wait\n", label, g.fails, PIN_SEND_MAX, (unsigned long)g.left());
  pinAnimSetup(label, PIN_NEW_LEN, "", "", false);
  uint32_t lastSave = millis(), remain;
  while((remain = g.left()) > 0){
    dispLockoutFrame(remain);
    if(millis() - lastSave >= 10000UL){ g.keepLeft(); lastSave = millis(); }
    for(int i = 0; i < 25; i++){ esp_task_wdt_reset(); if(tick) tick(); delay(10); }
  }
  g.waitS = 0; g.save();   // the count stays; the next try is live
  clearButtonPending();
}

void dispWaiting(){
  spr.fillSprite(C_BG);
  // Header label tracks reality: "Bunker Active" only when bunker mode is
  // actually on (long-lived listener for any client). Without bunker mode
  // we're waiting on a transient nostrconnect session, which is a
  // different thing — calling it "Bunker Active" misleads the user into
  // thinking any client can sign with their key.
  uiHeader(bunkerActive ? "Bunker Active" : "Waiting", C_GREEN);
  ebBreatheDraw(WAIT_MARK_OY);   // 5 Oct 2026: the lit ember breathes while we listen (was a green ring)
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre(bunkerActive ? "Listening for requests"
                           : "Waiting for connection", 120, 132);
  fEnd();
  spr.drawFastHLine(0,148,240,C_BORDER);
  // Labels were hardcoded to nsec.app / primal, which stopped being true the
  // moment the pool became ordered and failover-capable — ws1 connects to
  // whichever pool entry is ACTIVE, so a fixed label reports the wrong relay
  // and makes this screen actively misleading during a failover.
  const char* activeName = bunkerRelayForIdx(activeRelayIdx);
  if(!activeName) activeName = "relay";
  struct { bool ok; const char* label; } rows[]={
    {wifiConnected,  "WiFi"},
    {wsInitialised,  activeName},
    {ws2Initialised, "share/publish"},
  };
  for(int i=0;i<3;i++){
    int y=156+i*18;
    spr.fillCircle(18,y+6,4,rows[i].ok?C_GREEN:C_VDIM);
    fSet(F_BODY);
    spr.setTextColor(rows[i].ok?C_TEXT2:C_DIM);
    spr.drawString(rows[i].label, 28, y+2);
    spr.setTextColor(rows[i].ok?C_GREEN:C_VDIM);
    fDrawRight(rows[i].ok?"ok":"...", 232, y+2);
    fEnd();
  }
  uiFooter();
  dispPush();
}

// ── Bunker status screen ──────────────────────────────────────────────────
// The bunker home. Replaces the empty post-activate display. Visible state
// for what's happening: connection, recent activity, counters. Refreshes
// every ~250ms while bunker is active, driven by runStateMachine.
// 5 Oct 2026 (Entropy Ember): the ember IS the status element - noise while
// connecting, lit and breathing while listening, extinguished when off. Under
// it the state in tracked caps and the relay in mono. Two black tiles for the
// QR cards (accent on selection), then the three counters on a hairline, no
// box. Battery top-right. No header: the mark is the title.
#define BK_MARK_OY 20
#define BK_LABEL_Y 78
static void bunkerMarkDraw(){
  bool relay = wsInitialised || ws2Initialised;
  if(!bunkerActive){
    g_ebMarkOX = 96; g_ebMarkOY = BK_MARK_OY;
    PinMarkState m = { 1.0f, 0.0f, 90, false, 0 };   // dim, off
    ebMarkDraw(m);
    g_ebMarkOX = 96; g_ebMarkOY = 32;
  } else if(relay && signerEoseReceived){
    ebBreatheDraw(BK_MARK_OY);                        // listening
  } else {
    g_ebMarkOX = 96; g_ebMarkOY = BK_MARK_OY;
    PinMarkState m = { 0.0f, 0.0f, 255, false, 0 };   // connecting: noise
    ebMarkDraw(m);
    g_ebMarkOX = 96; g_ebMarkOY = 32;
  }
}
// Region tick for the state loop between full repaints.
void bunkerMarkTick(){ bunkerMarkDraw(); dispPushRegion(96, BK_MARK_OY, 48, 48); }
// Activity footer: the last signature (kind + how long ago) on the left,
// battery on the right. Replaces the three-counter row (5 Oct 2026).
static void bunkerFooter(){
  const int footY = 220;
  spr.fillRect(0, footY - 2, 240, 22, C_BG);
  fSet(F_SMALL); spr.setTextColor(C_EB_GREY);
  if(g_signHistN){
    char ago[8]; fmtAgo(ago, sizeof(ago), g_signHist[0].atMs);
    char line[40]; snprintf(line, sizeof(line), "%s %s  %s", ebSignKindWord(g_signHist[0].kind), g_signHist[0].manual ? "SIGNED" : "AUTO-SIGNED", ago);
    spr.drawString(line, 12, footY + 3);
  } else {
    spr.drawString(bunkerActive ? "NO SIGNATURES YET" : "", 12, footY + 3);
  }
  fEnd();
  battDrawInline(228, 224);
}
void dispBunkerStatus(){
  spr.fillSprite(C_BG);
  const int MX = 12, MW = 216;
  bool relay = wsInitialised || ws2Initialised;
  bool listening = bunkerActive && relay && signerEoseReceived;

  bunkerMarkDraw();
  pinDrawLabel(!bunkerActive ? "OFF" : listening ? "LISTENING" : "CONNECTING", BK_LABEL_Y,
               listening ? C_EB_BRASS : C_EB_GREY);
  {
    const char* rn = bunkerRelayForIdx(activeRelayIdx);
    if(!rn) rn = "relay";
    fSet(F_SMALL); spr.setTextColor(C_EB_GREY);
    fDrawCentre(rn, 120, 96);
    fEnd();
  }

  // ── Transient remote-pairing banner (slave minted / revoked) ────────────
  int y = 116;
  if(bunkerBannerText[0] && (long)(bunkerBannerUntilMs - millis()) > 0){
    bool isRevoke = (strncmp(bunkerBannerText, "Revoked", 7) == 0);
    uint16_t bcol = isRevoke ? C_RED : C_EB_BRASS;
    spr.drawRoundRect(MX, 112, MW, 20, 6, bcol);
    fSet(F_SMALL); spr.setTextColor(bcol);
    fDrawCentre(bunkerBannerText, 120, 116);
    fEnd();
    y = 138;
  } else if(bunkerBannerText[0]) {
    bunkerBannerText[0] = 0;
  }

  // ── Two QR tiles: FAVILLA | NOSTR APP ───────────────────────────────────
  {
    const int gap = 8;
    const int cw = (MW - gap) / 2;
    const int ch = 208 - y;             // down to the footer
    for(int i=0;i<2;i++){
      int cx = MX + i*(cw+gap);
      bool sel = (bunkerStatusSel == i);
      uint16_t accent = uiAcc((i==0) ? C_EB_BRASS : C_PURPLE);   // 11gn
      int icx, icy;
      uiGridTile(cx, y, cw, ch, sel, accent, (i==0) ? "FAVILLA" : "NOSTR APP", &icx, &icy);
      uint16_t icol = sel ? accent : C_EB_GREY;
      if(i==0) drawIconPhone(icx, icy + 2, icol);
      else     drawIconQrGlyph(icx, icy + 2, icol);
    }
  }
  bunkerFooter();
  dispPush();
}
// In-place auto-sign (5 Oct 2026): while the Apps page is up, a signature
// does NOT open the sign screen - the ember already on screen bursts, the
// label says what was signed, the footer updates, and the page carries on
// listening. Blocking ~1.5 s with region pushes only.
void bunkerSignFlash(int kind){
  char done[24]; snprintf(done, sizeof(done), "%s SIGNED", ebSignKindWord(kind));
  const uint32_t BURST_MS = 600, HOLD_MS = 800;
  buzzerOK();
  auto label = [&](const char* txt, uint16_t col){
    spr.fillRect(0, BK_LABEL_Y - 4, 240, 20, C_BG);
    pinDrawLabel(txt, BK_LABEL_Y, col);
    dispPushRegion(0, BK_LABEL_Y - 4, 240, 20);
  };
  label(done, C_EB_INK);
  bunkerFooter(); dispPushRegion(0, 218, 240, 22);
  uint32_t t0 = millis(), el;
  while((el = millis() - t0) < BURST_MS && !signWorkQueued()){   // 11ju: the next request does not wait for this
    float tp = (float)el / (float)BURST_MS; if(tp > 1.0f) tp = 1.0f;
    g_ebMarkOX = 96; g_ebMarkOY = BK_MARK_OY;
    PinMarkState m = { 1.0f, tp, 255, false, 0 };
    ebMarkDraw(m);
    g_ebMarkOX = 96; g_ebMarkOY = 32;
    dispPushRegion(96, BK_MARK_OY, 48, 48);
    esp_task_wdt_reset(); delay(8);
  }
  uint32_t h0 = millis();
  while(millis() - h0 < HOLD_MS && !signWorkQueued()){ bunkerMarkTick(); esp_task_wdt_reset(); delay(40); }
  label("LISTENING", C_EB_BRASS);
}
