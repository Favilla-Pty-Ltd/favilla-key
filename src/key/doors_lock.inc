// key/doors_lock.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The three door cards, locking and unlocking together with the phone, loading and success screens.

// ── 11w (11 Nov 2026, Josh: "the 3 doors to the pin page feels so clunky
// because it pauses before you can enter pins") ──────────────────────────────
// After Select Mode each door's PIN pad goes up at once (10l/10m), but the
// boot carries on underneath it for seconds (SE051, G0 door, nvs_vault mount,
// Bluetooth) and nothing polls the buttons until the real pad loop starts, so
// presses made on the pad in that time were lost. Now a small task owns the
// pad for that gap: it polls the buttons, keeps the digits (same grammar as
// every pad: UP +1, DOWN -1, ENTER next, BACK back, ENTER again submits) and
// redraws through the door's own draw function. The real pad adopts the state
// when it starts (prePinStop); a PIN fully entered and submitted in the gap is
// checked straight away. The task never touches the I2C bus except a click
// when the bus is free (a haptic write under the SE's T=1 frame would break
// it); the door's draw function pushes under DISP_LOCK itself. Cancel and the
// sleep chord are left to the real pad.
// 11gs (28 Nov 2026, Josh: "laggy sometimes and even crashes" between the door
// and the PIN): every start-up step from the door to the PIN check logs its time,
// so the slow parts are fixed with real numbers. bootMark("x") prints
// "[BOOT-T] +total ms | x took n ms"; the clock starts at the door (bootMarkStart).
static uint32_t g_bootT0 = 0, g_bootTLast = 0;
static void bootMarkStart(){ g_bootT0 = g_bootTLast = millis(); LOG_BOOT("[BOOT-T] +0 ms | door chosen, timing the start-up to the PIN check\n"); }
static void bootMark(const char* what){
  if(!g_bootT0) return;
  const uint32_t now = millis();
  LOG_BOOT("[BOOT-T] +%lu ms | %s took %lu ms\n", (unsigned long)(now - g_bootT0), what, (unsigned long)(now - g_bootTLast));
  g_bootTLast = now;
}
static void bootMarkEnd(const char* what){ bootMark(what); g_bootT0 = 0; }
// 11gs: every task's stack headroom (bytes never used at its deepest point),
// lowest first, for `status` (and `stacks` in VAULT mode).
static void printTaskStacks(){
  const UBaseType_t n = uxTaskGetNumberOfTasks();
  TaskStatus_t* ts = (TaskStatus_t*)malloc(sizeof(TaskStatus_t) * (n + 4));
  if(!ts){ Serial.println("[STATUS] stacks: no memory to list them"); return; }
  const UBaseType_t got = uxTaskGetSystemState(ts, n + 4, nullptr);
  for(UBaseType_t a = 0; a < got; a++) for(UBaseType_t b = a + 1; b < got; b++)
    if(ts[b].usStackHighWaterMark < ts[a].usStackHighWaterMark){ TaskStatus_t t = ts[a]; ts[a] = ts[b]; ts[b] = t; }
  Serial.printf("[STATUS] stacks (bytes never used, lowest first):");
  for(UBaseType_t a = 0; a < got; a++) Serial.printf(" %s %u%s", ts[a].pcTaskName, (unsigned)ts[a].usStackHighWaterMark, ts[a].usStackHighWaterMark < 512 ? " LOW" : "");
  Serial.printf("\n");
  free(ts);
}
// 11gs, corrected 11gt: the SE library already holds the bus lock for each
// whole APDU exchange (se_set_bus_lock -> sendAPDU), so these reads were safe
// one by one. Holding I2C_LOCK across them as well is harmless (recursive)
// and keeps the start-up reads together.
static bool seG0ObjectsLocked(){ I2C_LOCK(); const bool r = favilla::se_is_ready() && favilla::se_g0_objects_present(); I2C_UNLOCK(); return r; }
struct PrePin { volatile bool on, running; char pin[9]; int digit; bool armed, submitted; void (*draw)(const char* pin, int digit, bool armed); uint32_t presses, stackLeft, autoAt; };   // autoAt: 11gv (#96)
static PrePin g_prePin = {};
static void prePinClick(){ if(!i2cMutex || xSemaphoreTakeRecursive(i2cMutex, 0) != pdTRUE) return; buzzerClick(); xSemaphoreGiveRecursive(i2cMutex); }
static void prePinTask(void*){
  PrePin& P = g_prePin;
  while(P.on){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    bool redraw = false;
    if(!P.submitted){
      // 11gv (#96): the sixth digit goes in by itself after PIN_AUTO_MS
      if(P.autoAt && (int32_t)(millis() - P.autoAt) >= 0){ P.autoAt = 0; P.armed = true; P.submitted = true; }
      else if(btn3.isPressedSilent()){ if(!P.armed && !P.autoAt){ P.pin[P.digit] = ((P.pin[P.digit]-'0'+1)%10)+'0'; redraw = true; } }
      else if(btn1.isPressedSilent()){ if(!P.armed && !P.autoAt){ P.pin[P.digit] = ((P.pin[P.digit]-'0'+9)%10)+'0'; redraw = true; } }
      else if(btn4.isPressedSilent()){ if(P.autoAt){ P.autoAt = 0; redraw = true; } else if(P.armed){ P.armed = false; P.digit = PIN_NEW_LEN-1; redraw = true; } else if(P.digit > 0){ P.digit--; redraw = true; } }
      else if(btn2.isPressedSilent()){
        if(P.autoAt){ P.autoAt = 0; P.armed = true; P.submitted = true; }   // a second ENTER in the wait: at once
        else if(!P.armed){ if(++P.digit == PIN_NEW_LEN){ P.digit = PIN_NEW_LEN-1; P.autoAt = pinAutoStart(); } redraw = true; }
        else P.submitted = true;   // the real pad checks it the moment it starts
      }
    }
    // The draw functions push through dispPush, which takes DISP_LOCK itself (a
    // plain mutex, not re-entrant): taking it here as well deadlocked the task
    // on the first press and froze every door's pad (bench, 11 Nov 2026).
    if(redraw){ lastActivity = millis(); P.presses++; if(P.draw) P.draw(P.pin, P.digit, P.armed); prePinClick(); }
    vTaskDelay(pdMS_TO_TICKS(10));
  }
  P.stackLeft = uxTaskGetStackHighWaterMark(nullptr);   // 11gs: bytes never used at the deepest point
  P.running = false;
  g_prePinTaskH = nullptr;
  vTaskDelete(nullptr);
}
static void prePinStart(void (*draw)(const char*, int, bool)){
  PrePin& P = g_prePin;
  if(P.on) return;
  memset(&P, 0, sizeof P);
  for(int i = 0; i < PIN_NEW_LEN; i++) P.pin[i] = '0'; P.pin[PIN_NEW_LEN] = 0;
  P.draw = draw; P.on = true; P.running = true;
  clearButtonPending();
  // 11gs: 3072 -> 6144 bytes. Each press redraws the whole pad (ember, squares,
  // smooth fonts) on this task; a stack overflow here would panic the KEY only
  // when a press lands in the gap, which fits the rare crash. prePinStop logs
  // how much was actually used.
  if(xTaskCreatePinnedToCore(prePinTask, "prepin", 6144, nullptr, 2, &g_prePinTaskH, 1) != pdPASS){ P.on = false; P.running = false; g_prePinTaskH = nullptr; }
}
// Ends the gap. true when the pad was touched: pin, digit, armed and submitted
// are the user's; false when nothing was pressed (start clean as before).
static bool prePinStop(char pin[9], int* digit, bool* armed, bool* submitted){
  PrePin& P = g_prePin;
  if(!P.on && !P.running) return false;
  P.on = false;
  const uint32_t t0 = millis(); while(P.running && millis() - t0 < 200) vTaskDelay(1);
  bool touched = P.digit != 0 || P.armed || P.submitted || P.autoAt;
  for(int i = 0; !touched && i < PIN_NEW_LEN; i++) if(P.pin[i] != '0') touched = true;
  LOG_BOOT("[PREPIN] real pad takes over: %lu press(es) in the gap%s, pad task stack %lu of 6144 bytes never used\n",
           (unsigned long)P.presses, P.submitted ? ", PIN already confirmed" : "", (unsigned long)(P.running ? 0 : P.stackLeft));
  bootMark(P.submitted ? "start-up until the real pad (PIN waiting)" : "start-up until the real pad");
  if(g_doorChoice != DOOR_PASSKEY) g_bootT0 = 0;   // NOSTR and BITCOIN: their timing ends here; VAULT carries on to the open vault
  if(touched){ memcpy(pin, P.pin, 9); *digit = P.digit; *armed = P.armed || P.autoAt != 0; *submitted = P.submitted; }   // 11gv: a sixth digit still in its wait counts as armed; each pad restarts the wait
  mbedtls_platform_zeroize(&P, sizeof P);
  return touched;
}
// the three doors' draw functions for the gap
static void prePinDrawNostr(const char* pin, int digit, bool armed){
  memcpy(pinBuf, pin, PIN_NEW_LEN); pinBuf[PIN_NEW_LEN] = 0; pinDigit = digit; pinConfirm = armed; pinFxMs = 0;
  dispPin();
}
static void prePinDrawBtc(const char* pin, int digit, bool armed);   // bitcoin_menu.inc
#ifdef FAVILLA_PASSKEY_DOOR
static void prePinDrawVault(const char* pin, int digit, bool armed);   // passkey_life.inc
#endif

// ── Motion auto-lock tick (shared by loop() and blocking submenus) ──────────
// Edge-detects the unlock state (covers all unlock/lock paths) and advances
// the BMA400 motion state machine. On a motion-triggered lock it wipes key
// material and navigates to the PIN entry screen — identical to the on-device
// lock flow. Called from loop() every iteration AND from tickStatusBarInMenu()
// so the SM keeps arming/firing while the user sits in a submenu.
void motionLockTick(){
#ifdef FAVILLA_BOARD_V4
  accel.stepTick();   // software pedometer: runs whenever the loop runs (awake), like the BMA400 engine did
#endif
  static bool prevUnlocked = false;
  if(!accel.ok) return;

  if(wallet.unlocked && !prevUnlocked)      accel.motionOnUnlock();
  else if(!wallet.unlocked && prevUnlocked) accel.motionOnLock();
  prevUnlocked = wallet.unlocked;

  if(wallet.unlocked && accel.tickMotion()){
    clearKeyCache();
    fav_wipe(wallet.seed, 64);
    wallet.hasSeed=false;
    wallet.unlocked=false;
    UV_FORGET();
    fav_wipe(pinBuf, sizeof(pinBuf));
    for(int _i=0;_i<6;_i++) pinBuf[_i]='0'; pinBuf[6]=0;  // displayable '0's (not null)
    pinDigit=0; pinConfirm=false; pinModeNew=false; restoringKey=false;
    prevUnlocked=false;
    clearButtonPending();
    buzzerSignRequest();
    nextState=ST_PIN_ENTRY; dispPin();
    motionLockFired=true;   // make any blocking submenu break out to PIN entry
    LOG_BOOT("[BMA400] motion auto-lock complete → PIN entry\n");
  }
}

// ── 11bz: the lock shortcut ─────────────────────────────────────────────────
// ENTER + SCROLL DOWN (the two right-hand buttons; the scroll pair is the sleep
// chord, ENTER + BACK the verify chord on the PIN screens) pressed together
// while unlocked locks at once (11ca: instant, was a 1 s hold), exactly as motion-lock does: key cache and seed
// wiped, the SE signer locked, PIN entry. Runs where motion-lock runs (loop()
// and every blocking menu). Not on a signing approval, where ENTER means
// approve. Settings > Security > Lock shortcut, on by default.
void lockChordTick(){
  static uint32_t t0 = 0;
  if(!g_lockChordOn || !wallet.unlocked || pendingApproval || currentState == ST_APPROVAL || currentState == ST_PIN_ENTRY){ t0 = 0; return; }
  if(!(btn1.stable == LOW && btn2.stable == LOW)){ t0 = 0; return; }
  btn1.pending = false; btn2.pending = false;   // neither finger is a scroll or a select
  (void)t0;   // 11ca: instant (Josh): locks as soon as both are down, no hold
  unsigned long w = millis();   // wait for release so the lifting fingers act on nothing
  while((btn1.stable == LOW || btn2.stable == LOW) && millis() - w < 3000){ esp_task_wdt_reset(); delay(10); }
  clearKeyCache();
  fav_wipe(wallet.seed, 64);
  wallet.hasSeed=false;
  wallet.unlocked=false;
  UV_FORGET();
  fav_wipe(pinBuf, sizeof(pinBuf));
  for(int _i=0;_i<6;_i++) pinBuf[_i]='0'; pinBuf[6]=0;
  pinDigit=0; pinConfirm=false; pinModeNew=false; restoringKey=false;
  clearButtonPending();
  buzzerSignRequest();
  nextState=ST_PIN_ENTRY; dispPin();
  motionLockFired=true;   // blocking submenus break out to PIN entry, as for motion-lock
  LOG_BOOT("[LOCK] lock shortcut (ENTER + DOWN) -> PIN entry\n");
}

// ── Remote (PWA) lock/unlock screen sync ────────────────────────────────────
// The /api/unlock and /api/lock handlers run in the web-server task (Core 0)
// and flip wallet.unlocked, but they cannot safely touch the TFT (it's owned
// by the main loop on Core 1). They set g_remoteLockDirty; this tick — called
// from loop() every iteration AND from tickStatusBarInMenu() so it fires even
// while the user sits in a blocking submenu — observes the flag and drives the
// on-device screen to match. The transitions mirror the on-device paths:
//   locked → unlocked  ⇒  ST_MENU      (same as on-device PIN unlock)
//   unlocked → locked  ⇒  ST_PIN_ENTRY (same as motion auto-lock)
void remoteLockTick(){
  if(!g_remoteLockDirty) return;
  g_remoteLockDirty=false;

  if(wallet.unlocked){
    // Remote UNLOCK: go to the unlocked home screen. Don't clobber a more
    // specific screen the user may already be on while unlocked (e.g. an
    // approval) — only redraw if we're currently on the lock screen.
    if(currentState==ST_PIN_ENTRY || nextState==ST_PIN_ENTRY){
      pinDigit=0; pinConfirm=false; pinModeNew=false; restoringKey=false;
      clearButtonPending();
      buzzerOK();
      nextState=ST_MENU; dispMenu();
      LOG_BOOT("[API] remote unlock → ST_MENU\n");
    }
  } else {
    // Remote LOCK: drop to the PIN entry (lock) screen. Mirror the motion-lock
    // reset so PIN entry starts clean and any open submenu breaks out.
    pinDigit=0; pinConfirm=false; pinModeNew=false; restoringKey=false;
    fav_wipe(pinBuf, sizeof(pinBuf));
    for(int _i=0;_i<6;_i++) pinBuf[_i]='0'; pinBuf[6]=0;  // displayable '0's (not null)
    clearButtonPending();
    buzzerSignRequest();
    nextState=ST_PIN_ENTRY; dispPin();
    remoteLockFired=true;   // make any blocking submenu break out to PIN entry
    LOG_BOOT("[API] remote lock → ST_PIN_ENTRY\n");
  }
}

// Option A pairing: handleApiSession() (web-server task, Core 0) promotes a
// pending pubkey to trusted once the sealed handshake proves possession, and
// sets fsec::g_pairPromoted. It can't touch the TFT, so this tick — called from
// loop() and from tickStatusBarInMenu() like remoteLockTick() — observes the
// flag on Core 1 and shows the canonical "Paired ✓" reveal. This is the moment
// the user's confirmation is bound to the cryptographic proof, not to the raw
// scan they approved a few seconds earlier.
void pairPromoteTick(){
  if(!fsec::g_pairPromoted) return;
  fsec::g_pairPromoted=false;
  // 9 Oct 2026: the ember resolve + burst (the burst carries the success beep),
  // matching the reconnect approve. Safe from any non-signing screen; if the
  // user has since navigated elsewhere it briefly overlays then returns to menu.
  dispEmberResolve("Paired", "PAIRED", "Phone connected", true);
  nextState=ST_MENU; dispMenu();
  LOG_BOOT("[PAIR] pending → trusted promoted; success shown\n");
}


// ── Relays ─────────────────────────────────────────────────────────────────
void dispRelays(){
  spr.fillSprite(C_BG);
  uiHeader("RELAYS", C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  { char sub[40];
    snprintf(sub,sizeof(sub),"%d of %d enabled", relayEnabledCount(), relayCount);
    spr.drawString(sub, 14, 36); }
  fEnd();

  if(relayCount == 0){
    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    fDrawCentre("No relays", 120, 110);
    fDrawCentre("Add them from the app", 120, 132);
    fEnd(); uiFooter(); dispPush(); return;
  }

  // Scrolling window — the list can hold up to RELAY_MAX and the screen fits
  // four rows, so keep the selection in view rather than paging.
  const int ROWS = 4, RH = 38;
  int first = relaySelIdx - (ROWS-1);
  if(first < 0) first = 0;
  if(first > relayCount-ROWS) first = relayCount-ROWS;
  if(first < 0) first = 0;

  for(int r=0; r<ROWS && (first+r)<relayCount; r++){
    int i = first + r;
    int y = 54 + r*RH;
    bool sel = (relaySelIdx == i);
    bool en  = relayList[i].enabled;

    // Entropy Ember: black card, brass frame + wash when selected; the state
    // is a pill (ON = filled brass, OFF = hollow grey), centred on the card.
    const int CHh = RH - 6;
    spr.fillRoundRect(12,y,216,CHh,8, sel ? ebMix(C_BG, C_EB_BRASS, 28) : C_BG);
    spr.drawRoundRect(12,y,216,CHh,8, sel ? C_EB_BRASS : C_EB_LINE);
    const int PW = 38, PH = 16, PX = 228 - 10 - PW, PY = y + (CHh - PH) / 2;
    if(en) spr.fillRoundRect(PX, PY, PW, PH, 8, C_EB_BRASS);
    else   spr.drawRoundRect(PX, PY, PW, PH, 8, C_EB_GREY);
    fSet(F_BODY); spr.setTextColor(en ? C_BG : C_EB_GREY);
    { const char* lb = en ? "ON" : "OFF"; int tw = spr.textWidth(lb);
      spr.drawString(lb, PX + (PW - tw) / 2, PY); }
    fEnd();

    // Host, trimmed to fit. Long relay names are common and an overflow would
    // run straight through the pill.
    fSet(F_BODY); spr.setTextColor(sel?C_EB_INK:C_EB_GREY);
    { char nm[32];
      strncpy(nm, relayList[i].url, sizeof(nm)-1); nm[sizeof(nm)-1]=0;
      while(strlen(nm) > 3 && spr.textWidth(nm) > 150) nm[strlen(nm)-1] = 0;
      spr.drawString(nm, 22, y+9); }
    fEnd();
  }

  if(relayCount > ROWS){
    fSet(F_BODY); spr.setTextColor(C_DIM);
    { char pos[16]; snprintf(pos,sizeof(pos),"%d/%d", relaySelIdx+1, relayCount);
      fDrawCentre(pos, 120, 206); }
    fEnd();
  }
  uiFooter();
  dispPush();
}

// ── Waiting / bunker ────────────────────────────────────────────────────────
// Spinner cadence: 60 frames per rotation, ticked every 16ms = 960ms/rotation
// (close enough to the design target of 1.0s).
//
// All call sites should advance via spinTick() which respects the 16ms gate,
// or via dispLoadingFor() which handles ticking + repaint for fake-animation
// contexts. Manual `spinFrame=(spinFrame+1)%N` is deprecated.
static uint8_t spinFrame=0;
static unsigned long lastSpinMs=0;
// Spinner frame advances as a deterministic function of millis(), not
// as a "step on each call". This guarantees the spinner rotates at the
// same visual speed regardless of how often spinTick() is called or how
// long each call site's outer loop takes.
//
// Cadence: 60 frames per rotation, one full rotation per 960ms,
// → frame index = (millis() / 16) % 60.
//
// Returns true if the frame index actually changed since last call (so
// callers that conditionally redraw on tick can avoid wasted SPI
// pushes), false otherwise.
bool spinTick(){
  uint8_t newFrame = (uint8_t)((millis() / 16) % 60);
  if(newFrame == spinFrame) return false;
  spinFrame = newFrame;
  lastSpinMs = millis();
  return true;
}

// Dot-trail spinner: 8 dots distributed across a 180° arc trailing behind
// a leading position. Leading dot is largest and brightest; each trailing
// dot shrinks and dims. Cheap to render — 8× fillCircle per frame, no
// per-pixel arc math. Designed for ST7789 16-bit + 60-frame cadence.
//
// Pre-computed colour ramps avoid per-frame arithmetic. Indices 0..7 where
// 0 = leading (bright) and 7 = tail (dim). Five distinct stops; the dimmest
// trail dots collapse to a single near-black colour the LCD can resolve.
static const uint16_t SPIN_RAMP_AMBER[8] = {
  C_AMBER,   // 0 — leading: #F09000
  0xC480,    // 1
  0x9420,    // 2
  0x6300,    // 3
  0x4200,    // 4
  0x3180,    // 5
  0x2100,    // 6
  0x18C0     // 7 — tail (just above C_VDIM)
};
static const uint16_t SPIN_RAMP_GREEN[8] = {
  C_GREEN,   // 0 — leading: #80CC00
  0x6580,    // 1
  0x4500,    // 2
  0x3460,    // 3
  0x2420,    // 4
  0x1BC0,    // 5
  0x1340,    // 6
  0x0AE0     // 7 — tail
};
static const uint8_t SPIN_DOT_R[8] = {3, 3, 2, 2, 2, 1, 1, 1}; // px radius

void drawDotSpinner(int cx, int cy, int r, const uint16_t* ramp){
  // Leading angle: clockwise from 12 o'clock, one full turn per 60 frames.
  float head = -((float)spinFrame / 60.0f) * 2.0f * PI - PI/2.0f;
  const float arcSpan = PI; // 180° trail
  for(int i = 0; i < 8; i++){
    // Distribute 8 dots evenly across the trailing arc
    float a = head - (i / 7.0f) * arcSpan;
    int dx = cx + (int)(r * cos(a));
    int dy = cy + (int)(r * sin(a));
    spr.fillCircle(dx, dy, SPIN_DOT_R[i], ramp[i]);
  }
}

void drawSpinnerRing(int cx,int cy,int r,int dotR){
  drawDotSpinner(cx, cy, r, SPIN_RAMP_AMBER);
}

void drawSpinnerRingGreen(int cx,int cy,int r,int dotR){
  drawDotSpinner(cx, cy, r, SPIN_RAMP_GREEN);
}

// Animated loading screen — call repeatedly while waiting
// col: C_AMBER for neutral, C_GREEN for crypto ops
void dispLoading(const char* title, const char* line1, const char* line2, uint16_t col){
  g_signWorkingArmed = false;   // a ring screen follows: never animate the ember over it
  spr.fillSprite(C_BG);
  uiHeader(title, col);
  if(col==C_GREEN) drawSpinnerRingGreen(120,106,28,5);
  else drawSpinnerRing(120,106,28,5);
  fSet(F_HEAD); spr.setTextColor(C_MUTED);
  fDrawCentre(line1, 120, 150);
  fEnd();
  if(line2){
    fSet(F_BODY); spr.setTextColor(C_VDIM);
    fDrawCentre(line2, 120, 174);
    fEnd();
  }
  dispPush();
}

// ── Success / failure rendering ────────────────────────────────────────────
// The success tick is rendered using TFT_eSPI's anti-aliased primitives
// (drawSmoothArc, drawWideLine, fillSmoothCircle) which compute sub-pixel
// coverage and blend against the background colour. This costs more per
// frame than the hard-edged drawCircle/drawLine, but for a one-shot success
// screen the visual jump is significant — proper smooth curves and round
// caps instead of stair-stepped diagonals.
//
// Geometry (matches the reference image — bold tick, thin ring frame):
//   Ring:  centre (120, 110), outer r=46, thickness 2px
//   Tick:  shortStart (96, 112) → elbow (113, 130) → longEnd (145, 92)
//          stroke 7px wide, round caps via fillSmoothCircle at endpoints
//   Halo:  matched dim outer band, draws first so bright sits on top

#define SUCC_CX        120
#define SUCC_CY        110
#define SUCC_RING_R    46     // outer radius
#define SUCC_RING_T    2      // ring thickness (px)
#define SUCC_TICK_W    7      // tick stroke width
#define SUCC_TICK_HALO 9      // halo width (1px wider each side)
#define SUCC_TICK_SX   96
#define SUCC_TICK_SY   112
#define SUCC_TICK_EX   113    // elbow
#define SUCC_TICK_EY   130
#define SUCC_TICK_LX   145
#define SUCC_TICK_LY   92

// Halo colour — green ramp 600 (#3B6D11), provides soft outer band against
// the pure-black background. RGB565 = 0x3B68 (approx).
#define C_GREEN_HALO   0x3B68

// Render a single frame of the success animation.
//   ringPct : 0..1 — circle sweep progress (0=invisible, 1=full ring)
//   tickPct : 0..1 — tick stroke progress (0=invisible, 0.5=short leg done,
//                                          1.0=both legs done)
// At ringPct=1, tickPct=1 this is the final static success frame.
__attribute__((unused)) static void paintSuccessFrame(const char* title, const char* msg, uint16_t col,
                              float ringPct, float tickPct){
  spr.fillSprite(C_BG);
  uiHeader(title, col);

  // ── Ring sweep ─────────────────────────────────────────────────────────
  // drawSmoothArc takes degrees, 0 = top (12 o'clock), clockwise.
  // We sweep from 0 to (360 * ringPct).
  if(ringPct > 0.0f){
    int endAngle = (int)(360.0f * ringPct);
    if(endAngle < 1) endAngle = 1;
    if(endAngle > 360) endAngle = 360;
    int outerR = SUCC_RING_R;
    int innerR = SUCC_RING_R - SUCC_RING_T;
    // Halo pass: 1px outside the bright ring
    spr.drawSmoothArc(SUCC_CX, SUCC_CY, outerR + 1, outerR,
                      0, endAngle, C_GREEN_HALO, C_BG, true);
    // Bright core
    spr.drawSmoothArc(SUCC_CX, SUCC_CY, outerR, innerR,
                      0, endAngle, col, C_BG, true);
  }

  // ── Tick stroke ────────────────────────────────────────────────────────
  if(tickPct > 0.0f){
    // Compute the current end of the tick path
    int sx = SUCC_TICK_SX, sy = SUCC_TICK_SY;
    int ex = SUCC_TICK_EX, ey = SUCC_TICK_EY;
    int lx = SUCC_TICK_LX, ly = SUCC_TICK_LY;

    int curX, curY;
    bool drawShortLeg = true;
    bool drawElbow    = false;
    bool drawLongLeg  = false;

    if(tickPct <= 0.5f){
      // Short leg in progress
      float t = tickPct / 0.5f;
      curX = sx + (int)((ex - sx) * t);
      curY = sy + (int)((ey - sy) * t);
    } else {
      // Short leg complete, long leg in progress
      drawElbow   = true;
      drawLongLeg = true;
      float t = (tickPct - 0.5f) / 0.5f;
      curX = ex + (int)((lx - ex) * t);
      curY = ey + (int)((ly - ey) * t);
    }

    // ── Halo pass — wider, dim, drawn first so bright sits on top
    // Round cap at start (always)
    spr.fillSmoothCircle(sx, sy, SUCC_TICK_HALO/2, C_GREEN_HALO, C_BG);

    if(drawShortLeg && tickPct <= 0.5f){
      // Halo line from start to current. Note: bg_color OMITTED so the
      // AA edges read existing pixels and blend correctly. If we passed
      // C_BG explicitly, the AA fringe would paint dark pixels where the
      // line touches anything that's already been drawn — producing a
      // visible seam where the two legs meet.
      spr.drawWideLine(sx, sy, curX, curY, SUCC_TICK_HALO, C_GREEN_HALO);
      spr.fillSmoothCircle(curX, curY, SUCC_TICK_HALO/2, C_GREEN_HALO, C_BG);
    } else {
      // Both legs as separate drawWideLine calls. Critically, bg_color
      // is OMITTED on both — TFT_eSPI reads existing pixels and blends
      // AA against them. Where the long leg's start-cap overlaps the
      // short leg's end-cap, both legs are green so the blend is green
      // on green, no dark seam.
      spr.drawWideLine(sx, sy, ex, ey, SUCC_TICK_HALO, C_GREEN_HALO);
      if(drawLongLeg){
        spr.drawWideLine(ex, ey, curX, curY, SUCC_TICK_HALO, C_GREEN_HALO);
        spr.fillSmoothCircle(curX, curY, SUCC_TICK_HALO/2, C_GREEN_HALO, C_BG);
      }
    }

    // ── Bright pass — narrower, on top
    spr.fillSmoothCircle(sx, sy, SUCC_TICK_W/2, col, C_BG);

    if(drawShortLeg && tickPct <= 0.5f){
      spr.drawWideLine(sx, sy, curX, curY, SUCC_TICK_W, col);
      spr.fillSmoothCircle(curX, curY, SUCC_TICK_W/2, col, C_BG);
    } else {
      // Same trick: bg_color omitted so the AA reads existing pixels.
      // The bright pass blends against the halo where it overlaps,
      // producing a soft green→halo→bg gradient at edges instead of
      // green→bg with a dark fringe in between.
      spr.drawWideLine(sx, sy, ex, ey, SUCC_TICK_W, col);
      if(drawLongLeg){
        spr.drawWideLine(ex, ey, curX, curY, SUCC_TICK_W, col);
        spr.fillSmoothCircle(curX, curY, SUCC_TICK_W/2, col, C_BG);
      }
    }
  }

  // ── Caption + status ───────────────────────────────────────────────────
  fSet(F_HEAD); spr.setTextColor(C_TEXT2);
  fDrawCentre(msg, 120, 176);
  fEnd();
  uiFooter();
  dispPush();
}

// ── Connecting (waiting) frame ───────────────────────────────────────────
// Same ring geometry as paintSuccessFrame, but drawn as a rotating partial
// arc so the ring "spins" while we wait. `phase` 0..1 rotates the arc once per
// cycle. No tick is drawn here — on success the caller hands off to
// dispSuccessFor(), which sweeps the full ring in and animates the tick, so
// the two screens read as one continuous visual.
__attribute__((unused)) static void paintConnectingFrame(const char* title, const char* msg,
                                 uint16_t col, float phase){
  spr.fillSprite(C_BG);
  uiHeader(title, col);

  const int ARC_LEN = 100;                 // degrees of the lit sweep
  int start = (int)(phase * 360.0f) % 360;
  int end   = start + ARC_LEN;
  int outerR = SUCC_RING_R;
  int innerR = SUCC_RING_R - SUCC_RING_T;

  // Dim full-circle track underneath so the spinner reads against a ghost ring.
  spr.drawSmoothArc(SUCC_CX, SUCC_CY, outerR, innerR, 0, 360, C_BORDER2, C_BG, true);

  // Lit arc — split if it wraps past 360.
  auto litArc = [&](int a0, int a1){
    spr.drawSmoothArc(SUCC_CX, SUCC_CY, outerR + 1, outerR, a0, a1, C_GREEN_HALO, C_BG, true);
    spr.drawSmoothArc(SUCC_CX, SUCC_CY, outerR, innerR, a0, a1, col, C_BG, true);
  };
  if(end <= 360){
    litArc(start, end);
  } else {
    litArc(start, 360);
    litArc(0, end - 360);
  }

  fSet(F_BODY); spr.setTextColor(C_TEXT2);
  fDrawCentre(msg, 120, 178);
  fEnd();
  uiFooter();
  dispPush();
}

// Final success frame — used wherever dispSuccess was called before.
// This is a static snapshot; for the animated reveal, use dispSuccessFor()
// which sweeps the ring and draws the tick over ~640ms.
static void ebSignFrame(const char* title, const char* label, const char* msg, float lockP, float flashP, uint8_t alpha, uint16_t labelCol);
void dispSuccess(const char* title, const char* msg, uint16_t col){
  (void)col;   // Entropy Ember: success is the lit ember, never a green tick
  char lab[32];
  ebSignFrame(title, uiUpper(title, lab, sizeof lab), msg, 1.0f, 0.0f, 255, C_EB_INK);
}

// Draw failure X (for wrong PIN etc) — kept simple, hard-edged.
// Failures don't need polish; users want them gone, not dwelt on.
void dispFailure(const char* title, const char* msg){
  spr.fillSprite(C_BG);
  uiHeader(title, C_RED);
  spr.drawSmoothCircle(120, 108, 32, C_RED, C_BG);
  // X using two wide anti-aliased lines
  spr.drawWideLine(100, 88, 140, 128, 5, C_RED, C_BG);
  spr.drawWideLine(140, 88, 100, 128, 5, C_RED, C_BG);
  fSet(F_HEAD); spr.setTextColor(C_TEXT2);
  fDrawCentre(msg, 120, 156);
  fEnd();
  uiFooter();
  dispPush();
}

// ── Animated screen helpers ───────────────────────────────────────────────
// These replace the manual `for(int f=0; f<N; f++){ spinFrame=...; disp...; delay(60); }`
// blocks. Each ticks at 16ms cadence so the spinner stays smooth.
void dispLoadingFor(uint32_t ms, const char* title, const char* line1,
                    const char* line2, uint16_t col){
  uint32_t start = millis();
  // Full paint on first frame so the static UI is in the buffer.
  dispLoading(title, line1, line2, col);
  while(millis() - start < ms){
    if(spinTick()){
      // Subsequent frames: region push only — ~23× less SPI traffic.
      spinnerTickLoading(col);
    }
    delay(2);
  }
}
// Fixed timing for all success/failure animations. Every operation that
// completes successfully feels the same — same reveal cadence, same
// hold time. Callers don't pick a duration; this is the contract.
//
//   Phase 1 (0..350ms):   ring sweeps in (eased)
//   Phase 2 (350..750ms): tick strokes in (linear)
//   Phase 3 (750..1150ms): completion beat — eye registers the success
#define SUCC_RING_MS    200
#define SUCC_TICK_MS    240
#define SUCC_HOLD_MS    160
#define SUCC_TOTAL_MS   (SUCC_RING_MS + SUCC_TICK_MS + SUCC_HOLD_MS)

// Entropy Ember success: the noise resolves into the lit ember, bursts white,
// holds, dissolves (same as the PIN unlock and signing). Replaces the old green
// ring + tick everywhere; the colour argument is ignored by design.
void dispSuccessFor(const char* title, const char* msg, uint16_t col){
  (void)col;
  char lab[32];
  dispEmberResolve(title, uiUpper(title, lab, sizeof lab), msg, true);
}
void dispFailureFor(const char* title, const char* msg){
  // Failure uses the same overall timing as success for consistency.
  // The X is static (not animated) — failure should be readable, not dwelt on.
  dispFailure(title, msg);
  uint32_t start = millis();
  while(millis() - start < SUCC_TOTAL_MS){
    spinTick();
    delay(8);
  }
}

// ── Contextual sign-success ───────────────────────────────────────────────
// For selected Nostr event kinds the success screen shows an icon that
// REPRESENTS the action (zap bolt / heart / note / repost) instead of a
// generic tick, so the confirmation feels recognised. Reveal mirrors the tick:
// the ring sweeps in, then the icon POPS in with a slight overshoot. Unknown
// kinds fall back to the normal tick (dispSuccessFor).
// Kinds with a custom icon: 1 note, 6 repost, 7 reaction/like, 9734 zap.
static bool signKindHasIcon(int k){
  return (k==1 || k==6 || k==7 || k==9734);
}

// Per-kind accent colour. Zaps use AMBER (Lightning/sats belong to the device's
// Bitcoin/amber world — systematic, not decorative). Everything else uses the
// standard success GREEN so the colour system stays coherent. Red is reserved
// for failure, so likes do NOT use it.
static uint16_t signIconColor(int kind){
  return (kind == 9734) ? C_AMBER : C_GREEN;
}

// Zap bolt — BAKED 4-bit AA bitmap from the supplied artwork (better shape
// than primitive triangles; blitA4 like the menu icons).
#define ZAP_ICON_W 28
#define ZAP_ICON_H 42
#define ZAP_ICON_ROWBYTES 14
static const uint8_t ZAP_ICON_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0xC0,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9F,0xB0,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1B,0xFF,0x30,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0xDF,0xFB,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4E,0xFF,0xF3,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0xFF,0xFF,0xA0,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xFF,0xFF,0x30,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x09,0xFF,0xFF,0xF9,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0xBF,0xFF,0xFF,0xF2,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2D,0xFF,0xFF,0xFF,0x90,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x04,0xEF,0xFF,0xFF,0xFF,0x20,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x6F,0xFF,0xFF,0xFF,0xF9,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x08,0xFF,0xFF,0xFF,0xFF,0xE2,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0xAF,0xFF,0xFF,0xFF,0xFF,0x80,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x1B,0xFF,0xFF,0xFF,0xFF,0xFE,0x10,0x00,0x00,0x00,
  0x00,0x00,0x00,0x03,0xDF,0xFF,0xFF,0xFF,0xFF,0xF8,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x4E,0xFF,0xFF,0xFF,0xFF,0xFF,0xE1,0x00,0x00,0x00,0x00,
  0x00,0x00,0x06,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x70,0x00,0x00,0x00,0x00,
  0x00,0x00,0x8F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA8,0x65,0x32,0x10,0x00,
  0x00,0x0A,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xED,0xBA,
  0x02,0xCF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,
  0x3C,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA0,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF8,0x00,
  0x56,0x89,0xAB,0xCD,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x60,0x00,
  0x00,0x00,0x00,0x01,0x12,0xDF,0xFF,0xFF,0xFF,0xFF,0xFF,0xE4,0x00,0x00,
  0x00,0x00,0x00,0x00,0x05,0xFF,0xFF,0xFF,0xFF,0xFF,0xFD,0x20,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,0xFF,0xFF,0xFF,0xB1,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x6F,0xFF,0xFF,0xFF,0xFF,0xF9,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x01,0xDF,0xFF,0xFF,0xFF,0xFF,0x70,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x07,0xFF,0xFF,0xFF,0xFF,0xF5,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x1E,0xFF,0xFF,0xFF,0xFD,0x30,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x8F,0xFF,0xFF,0xFF,0xC2,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x02,0xEF,0xFF,0xFF,0xF9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x08,0xFF,0xFF,0xFF,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x2E,0xFF,0xFF,0xF6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x9F,0xFF,0xFE,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x02,0xFF,0xFF,0xC2,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x0A,0xFF,0xFB,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x3F,0xFF,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0xBF,0xF7,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x04,0xFE,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x08,0xE3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};

// Draw the per-kind icon centred at (cx,cy), scaled by s (1.0 = full size),
// in colour col. Shapes are sized for a ~46px ring (matches SUCC_RING_R).
static void drawSignIcon(int kind, int cx, int cy, float s, uint16_t col){
  if(s <= 0.01f) return;
  auto SX=[&](float v){ return cx + (int)lroundf(v*s); };
  auto SY=[&](float v){ return cy + (int)lroundf(v*s); };
  if(kind == 9734){
    // Zap — baked bolt bitmap. blitA4 can't scale, so we FADE it in using s as
    // alpha (clamped 0..1) so it still appears in time with the others' pop.
    float a = s; if(a > 1.0f) a = 1.0f; if(a < 0.0f) a = 0.0f;
    uint16_t zc = blend565(col, C_BG, (uint8_t)(a * 255.0f));
    blitA4(ZAP_ICON_A4, ZAP_ICON_W, ZAP_ICON_H, ZAP_ICON_ROWBYTES, cx, cy, zc, C_BG);
  } else if(kind == 7){
    // Heart — two lobes (filled circles) + a triangle base, like.
    int lobeR = (int)lroundf(9*s);
    spr.fillCircle(SX(-7), SY(-6), lobeR, col);
    spr.fillCircle(SX(7),  SY(-6), lobeR, col);
    spr.fillTriangle(SX(-15),SY(-2), SX(15),SY(-2), SX(0),SY(18), col);
  } else if(kind == 6){
    // Repost — two curved arrows forming a cycle (approximate with arcs + heads).
    int w = (int)lroundf(3*s); if(w<2) w=2;
    spr.drawSmoothArc(cx, cy, (int)lroundf(15*s), (int)lroundf(15*s)-w, 30, 200, col, C_BG, true);
    spr.drawSmoothArc(cx, cy, (int)lroundf(15*s), (int)lroundf(15*s)-w, 210, 380, col, C_BG, true);
    // arrowheads
    spr.fillTriangle(SX(14),SY(-6), SX(8),SY(-10), SX(8),SY(-1), col);
    spr.fillTriangle(SX(-14),SY(6), SX(-8),SY(10), SX(-8),SY(1), col);
  } else {
    // Note (kind 1) — three text lines.
    int w = (int)lroundf(3*s); if(w<2) w=2;
    spr.drawWideLine(SX(-13),SY(-9), SX(13),SY(-9), w, col);
    spr.drawWideLine(SX(-13),SY(0),  SX(13),SY(0),  w, col);
    spr.drawWideLine(SX(-13),SY(9),  SX(4),SY(9),   w, col);
  }
}

// Paint one frame of the contextual sign-success: ring (ringPct) + icon
// (iconScale, with overshoot handled by the caller's easing).
// ── Entropy Ember signing (5 Oct 2026) ───────────────────────────────────────
// Manual and auto signing share one screen built on the brand mark, the same
// grammar as the unlock:
//   WORKING  the ember is noise while the signature is computed (the core-1
//            task keeps it flickering during the blocking schnorr/G0 call)
//   DONE     it resolves outside-in (320 ms), bursts white from the centre
//            (600 ms, buzzerOK at the start), holds, then dissolves
//   zap      a double white strobe before the burst - the strike
// The kind is said in words, not an icon: "NOTE SIGNED", "ZAP SIGNED"...
#define SIGN_MARK_OY 56
static const char* ebSignKindWord(int kind){
  switch(kind){
    case 1:    return "NOTE";
    case 1111: return "COMMENT";
    case 6: case 16: return "REPOST";
    case 7:    return "LIKE";
    case 9734: return "ZAP";
    case 4: case 14: case 1059: return "MESSAGE";
    case 3:    return "FOLLOWS";
    case 0:    return "PROFILE";
    case 5:    return "DELETE";
    case 1984: return "REPORT";
    case 10000:return "MUTE LIST";
    case 10002:return "RELAYS";
    case 30000: case 30003: return "LIST";
    case 30023:return "ARTICLE";
    case 30078:return "APP DATA";    // NIP-78: a client syncing its own settings under your key
    case 22242:return "RELAY AUTH";  // NIP-42
    case 27235:return "HTTP AUTH";   // NIP-98: signed token for an upload / API call
    case 24133:return "CONNECT";     // NIP-46 envelope (never user content)
    default:   return "EVENT";
  }
}
static void ebSignLabel(const char* txt, int y, uint16_t col){ pinDrawLabel(txt, y, col); }
// Full frame. lockP/flashP/alpha drive the mark; label under it; msg in body.
static void ebSignFrame(const char* title, const char* label, const char* msg, float lockP, float flashP, uint8_t alpha, uint16_t labelCol){
  g_ebMarkOX = 96; g_ebMarkOY = SIGN_MARK_OY;
  g_pinMark = { lockP, flashP, alpha, false, 0 };
  spr.fillSprite(C_BG);
  // 29 Oct 2026: the header used to repeat the label ("SIGNED" twice). Only
  // draw it when it says something the label does not.
  { char up[32]; if(title && strcmp(uiUpper(title, up, sizeof up), label ? label : "") != 0) uiHeader(title, ebMix(C_BG, C_EB_BRASS, alpha)); }
  ebMarkDraw(g_pinMark);
  ebSignLabel(label, 120, ebMix(C_BG, labelCol, alpha));
  if(msg && *msg){ fSet(F_BODY); spr.setTextColor(ebMix(C_BG, C_MUTED, alpha)); fDrawCentre(msg, 120, 150); fEnd(); }
  uiFooter();
  dispPush();
  g_ebMarkOX = 96; g_ebMarkOY = 32;   // back to the PIN screen's origin
}
// Arm the next BgSpin to animate ember noise at (96, oy) instead of the ring.
// Whatever is on screen stays; only the 48x48 mark cell is repainted by core 1.
static volatile int g_emberWorkOY = SIGN_MARK_OY;
void emberWorkingArm(int oy){ g_emberWorkOY = oy; g_signWorkingArmed = true; }
// Generic "working" screen on the ember: title header, noise mark, tracked
// caps label, optional body line. Call before a BgSpin around the blocking
// work (signing, G0 wallet derivation, SE door open...).
void dispEmberWorking(const char* title, const char* label, const char* msg){
  ebSignFrame(title, label, msg, 0.0f, 0.0f, 255, C_EB_BRASS);
  emberWorkingArm(SIGN_MARK_OY);
}
void dispSignWorking(const char* msg){ dispEmberWorking("Signing", "SIGNING", msg); }
// The working screen's ending: the noise RESOLVES into the lit ember (320 ms),
// optional burst, short hold, dissolve to black. Call right after the BgSpin
// scope closes so the wait never just cuts to the next page.
void dispEmberResolve(const char* title, const char* label, const char* msg, bool burst){
  if(bgSpinnerRunning) bgSpinnerStop();
  const uint32_t ARC_MS = 320, BURST_MS = 600, HOLD_MS = 320, FADE_MS = 220;
  uint32_t t0 = millis(), el;
  while((el = millis() - t0) < ARC_MS){
    float pr = (float)el / (float)ARC_MS; pr = 1.0f - (1.0f - pr) * (1.0f - pr);
    ebSignFrame(title, label, msg, pr, 0.0f, 255, C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  if(burst){
    buzzerOK();
    uint32_t b0 = millis();
    while((el = millis() - b0) < BURST_MS){
      float tp = (float)el / (float)BURST_MS; if(tp > 1.0f) tp = 1.0f;
      ebSignFrame(title, label, msg, 1.0f, tp, 255, C_EB_INK);
      esp_task_wdt_reset(); delay(8);
    }
  }
  uint32_t h0 = millis();
  while(millis() - h0 < HOLD_MS){ ebSignFrame(title, label, msg, 1.0f, 1.0f, 255, C_EB_INK); esp_task_wdt_reset(); delay(16); }
  uint32_t f0 = millis();
  while((el = millis() - f0) < FADE_MS){
    float p = (float)el / (float)FADE_MS; if(p > 1.0f) p = 1.0f;
    ebSignFrame(title, label, msg, 1.0f, 1.0f, (uint8_t)((1.0f - p * p) * 255.0f), C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  spr.fillSprite(C_BG); dispPush();
}
// The burst half of dispEmberResolve for callers whose mark is ALREADY lit
// (the reconnect hold fills the ember, then this fires it).
void dispEmberBurst(const char* title, const char* label, const char* msg){
  if(bgSpinnerRunning) bgSpinnerStop();
  const uint32_t BURST_MS = 600, HOLD_MS = 320, FADE_MS = 220;
  uint32_t el;
  buzzerOK();
  uint32_t b0 = millis();
  while((el = millis() - b0) < BURST_MS){
    float tp = (float)el / (float)BURST_MS; if(tp > 1.0f) tp = 1.0f;
    ebSignFrame(title, label, msg, 1.0f, tp, 255, C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  uint32_t h0 = millis();
  while(millis() - h0 < HOLD_MS){ ebSignFrame(title, label, msg, 1.0f, 1.0f, 255, C_EB_INK); esp_task_wdt_reset(); delay(16); }
  uint32_t f0 = millis();
  while((el = millis() - f0) < FADE_MS){
    float p = (float)el / (float)FADE_MS; if(p > 1.0f) p = 1.0f;
    ebSignFrame(title, label, msg, 1.0f, 1.0f, (uint8_t)((1.0f - p * p) * 255.0f), C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  spr.fillSprite(C_BG); dispPush();
}
// Failure hold on the ember: red header, the mark extinguished (cells pulled
// to red, core out), red label, body line; buzzerFail once; blocks holdMs.
void dispEmberFail(const char* title, const char* label, const char* msg, uint32_t holdMs){
  if(bgSpinnerRunning) bgSpinnerStop();
  g_ebMarkOX = 96; g_ebMarkOY = SIGN_MARK_OY;
  g_pinMark = { 1.0f, 0.0f, 255, true, 0 };
  spr.fillSprite(C_BG);
  uiHeader(title, C_RED);
  ebMarkDraw(g_pinMark);
  ebSignLabel(label, 120, C_RED);
  if(msg && *msg){ fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre(msg, 120, 150); fEnd(); }
  uiFooter();
  dispPush();
  g_ebMarkOX = 96; g_ebMarkOY = 32;
  buzzerFail();
  uint32_t t0 = millis();
  while(millis() - t0 < holdMs){ esp_task_wdt_reset(); delay(16); }
}
// The lit ember breathing (alpha 170..255 on a ~1.8 s sine): the idle
// "listening" state - alive, not working.
void ebBreatheDraw(int oy){
  float ph = (float)(millis() % 1800) / 1800.0f;
  uint8_t a = (uint8_t)(212.0f + 43.0f * sinf(ph * 2.0f * (float)M_PI));
  g_ebMarkOX = 96; g_ebMarkOY = oy;
  PinMarkState m = { 1.0f, 0.0f, a, false, 0 };
  ebMarkDraw(m);
  g_ebMarkOX = 96; g_ebMarkOY = 32;
}
// Core-1 tick: redraw only the mark's 48x48 cell at the armed origin.
void ebSignWorkingTick(){
  int oy = g_emberWorkOY;
  g_ebMarkOX = 96; g_ebMarkOY = oy;
  PinMarkState m = { 0.0f, 0.0f, 255, false, 0 };
  ebMarkDraw(m);
  dispPushRegion(96, oy, 48, 48);
  g_ebMarkOX = 96; g_ebMarkOY = 32;
}
void bunkerSignFlash(int kind);   // Apps page in-place burst (defined with dispBunkerStatus)
// 11he (#52 bench, 30 Nov 2026): the success animation blocks the main loop
// for about 1.9 s ([STALL] after every auto-sign), and bunker and app
// requests wait behind it. When more signing work is already queued, the
// KEY shows the finished frame at once (one push) with the usual beep, and
// the caller's autoSignDoneAt timer takes it back to the home screen.
// 11ju (#185 bench, 1 Jan 2027): looked at on every frame, not only at the
// start. A website sends its next request the moment it has the last answer,
// so it came just after the check and waited out the whole animation.
static bool signWorkQueued(){
  return (int32_t)(g_btbTaken - g_btbDone) > 0 || g_btbJobs > 0 ||
         (g_nip46JobQ && uxQueueMessagesWaiting(g_nip46JobQ) > 0) || pendingAutoSign;
}
void dispSignSuccessFor(const char* title, const char* msg){
  g_signWorkingArmed = false;
  const int kind = g_signKind;
  if(currentState == ST_BUNKER_STATUS && bunkerActive){ bunkerSignFlash(kind); return; }   // 5 Oct 2026: no page change while listening
  char done[24]; snprintf(done, sizeof(done), "%s SIGNED", ebSignKindWord(kind));
  bool beeped = false;
  auto cut = [&]() -> bool {   // more signing work has come: the burst's last frame at once, and back to the loop
    if(!signWorkQueued()) return false;
    g_ebMarkWhite = false;
    if(!beeped) buzzerOK();
    ebSignFrame(title, done, msg, 1.0f, 1.0f, 255, C_EB_INK);
    LOG_BOOT("[UI] signed with more work queued: animation left out or cut short\n");
    return true;
  };
  if(cut()) return;
  const uint32_t ARC_MS = 320, BURST_MS = 600, HOLD_MS = 450, FADE_MS = 280;
  uint32_t t0 = millis(), el;
  // resolve from noise
  while((el = millis() - t0) < ARC_MS){
    if(cut()) return;
    float pr = (float)el / (float)ARC_MS; pr = 1.0f - (1.0f - pr) * (1.0f - pr);
    ebSignFrame(title, "SIGNING", msg, pr, 0.0f, 255, C_EB_BRASS);
    esp_task_wdt_reset(); delay(8);
  }
  // zap: the strike - two white flashes with the mark blinking out between
  if(kind == 9734){
    struct Step { bool white; uint8_t a; uint32_t ms; };
    static const Step STRIKE[] = { {false,0,40}, {true,255,45}, {false,0,55}, {true,255,35}, {false,0,60} };
    for(unsigned i = 0; i < sizeof(STRIKE)/sizeof(STRIKE[0]); i++){
      g_ebMarkWhite = STRIKE[i].white;
      uint32_t st = millis();
      while(millis() - st < STRIKE[i].ms){ if(cut()) return; ebSignFrame(title, done, msg, 1.0f, 0.0f, STRIKE[i].a ? 255 : 0, C_EB_INK); esp_task_wdt_reset(); delay(8); }
    }
    g_ebMarkWhite = false;
  }
  // burst
  buzzerOK(); beeped = true;
  uint32_t b0 = millis();
  while((el = millis() - b0) < BURST_MS){
    if(cut()) return;
    float tp = (float)el / (float)BURST_MS; if(tp > 1.0f) tp = 1.0f;
    ebSignFrame(title, done, msg, 1.0f, tp, 255, C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  uint32_t h0 = millis();
  while(millis() - h0 < HOLD_MS){ if(cut()) return; ebSignFrame(title, done, msg, 1.0f, 1.0f, 255, C_EB_INK); esp_task_wdt_reset(); delay(16); }
  // dissolve
  uint32_t f0 = millis();
  while((el = millis() - f0) < FADE_MS){
    if(cut()) return;
    float p = (float)el / (float)FADE_MS; if(p > 1.0f) p = 1.0f;
    uint8_t a = (uint8_t)((1.0f - p * p) * 255.0f);
    ebSignFrame(title, done, msg, 1.0f, 1.0f, a, C_EB_INK);
    esp_task_wdt_reset(); delay(8);
  }
  spr.fillSprite(C_BG); dispPush();
}
