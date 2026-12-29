// key/buttons.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Buttons: reading, debouncing, holding, and draining presses between screens.

// ── Buttons ────────────────────────────────────────────────────────────────
// INPUT GATE (25 Sep 2026). The poll task latches a press the instant the
// button goes down, so a press landing while a screen is changing sits in
// `pending` and the NEXT screen consumes it ("spam ENTER on the menu and the
// page you land on also gets an ENTER"). clearButtonPending() only empties
// the queue at the moment it runs. So every screen change also opens a short
// gate: any press whose down-edge is earlier than g_inputGateUntil is dropped
// inside isPressed() itself, and no screen has to remember to do it.
static volatile unsigned long g_inputGateUntil = 0;
// 11ex (26 Nov 2026, Josh: "takes more than 1 press, especially ENTER"): 250 ms
// after a screen appears was long enough to eat a deliberate press from
// someone who knows the next screen. Presses queued against the old screen are
// already dropped by disarm() (pending cleared) and must be released first;
// this window only has to cover the paint. 100 ms.
#define INPUT_GATE_MS 100
// And a press-following gate: once a press is DELIVERED, press-edges for the
// next INPUT_REPEAT_MS are dropped device-wide. Screens that change without
// calling clear/drain (the onboarding cards) are covered by this one, because
// the press that caused the change also opens the gate. 6 presses/s still
// get through, which is faster than anyone taps a menu on purpose; holds are
// untouched (they read pressStart, not pending).
// 11ex: counted from the delivered press's own down-edge, not from when the
// screen got round to reading it. It used to be millis() at delivery, so a
// loop that read the press late (a redraw, an I2C call to the G0 or the SE)
// pushed the gate past the NEXT press and dropped it: the missed second ENTER
// in the vault and the missed digit taps on the PIN pad.
#define INPUT_REPEAT_MS 160
static inline void inputDelivered(unsigned long edge){ unsigned long t = edge + INPUT_REPEAT_MS; if(t > g_inputGateUntil) g_inputGateUntil = t; pressBoost(); }   // 11ez: and the screen it opens runs at full speed
struct Button;
static void backHoldTick(Button* b);   // global hold-BACK-2s -> sleep (defined after the button instances)
// 31 Oct 2026: the watchdog restarts the KEY when the main loop is STUCK, not
// when it is WAITING. Every screen that waits for the owner polls the buttons,
// so a button poll on the main loop counts as alive. A loop blocked on a lock,
// the I2C bus or a peripheral never gets here, and the watchdog fires
// (the 31 Oct freeze: blocked on the I2C lock, dark until a power cycle).
static TaskHandle_t g_wdtLoopTask = nullptr;   // set where loopTask joins the watchdog (setup)
static inline void wdtFeedIfLoop(){
  if(g_wdtLoopTask && xTaskGetCurrentTaskHandle() == g_wdtLoopTask) esp_task_wdt_reset();   // other tasks are not subscribed
}
// 11fw (26 Nov 2026): the time of the last button press (btnPollTask and the
// in-line polls), for the decrypt pause in loop() (buttons first).
static volatile uint32_t g_lastPressMs = 0;
struct Button {
  int pin;
  int lastRaw=HIGH, stable=HIGH;
  unsigned long lastDB=0, pressStart=0;
  unsigned long pressEdge=0;   // set ONLY at the down-edge; resetHold() moves pressStart, never this
  bool pending=false;
  // ── Press bleed-through guard ────────────────────────────────────────────
  // A single physical press was firing on TWO screens: it triggers the
  // transition, and the button is still physically DOWN when the next screen
  // starts, so its release bounce lands there as a fresh press. Classic case:
  // NEXT opens the camera and the same press immediately closes it.
  // clearButtonPending() alone can't fix that — it clears the flag at the
  // moment of transition, before the offending edge even exists.
  //
  // So a button must be SEEN RELEASED before it can fire again. armDisarm()
  // is called on every screen change; poll() re-arms only when the pin reads
  // HIGH. A press that arrives while disarmed is discarded, not queued —
  // queuing it would just delay the same bug by one screen.
  bool armed=true;
  // disarm() clears any queued press but must NOT un-arm a button: the old
  // version set armed=(stable==HIGH), so a disarm() that landed while the
  // button was still physically DOWN (ENTER causes most screen changes, so it
  // is usually still held at the transition) forced armed=false — and if the
  // release edge was then missed, the button stayed disarmed and swallowed
  // every later press (the intermittent-ENTER/BTN1 bug; pull-up + GPIO4 fine).
  // Now disarm() only drops pending; re-arming is owned solely by poll() on a
  // confirmed release, which a transition cannot undo.
  void disarm(){ pending=false; }
  void poll() {
    wdtFeedIfLoop();
    int r=digitalRead(pin);
    if(r!=lastRaw){lastDB=millis();lastRaw=r;}
    if((millis()-lastDB)>20){
      if(r==LOW&&stable==HIGH){stable=LOW;pressStart=millis();pressEdge=pressStart;pending=armed;g_lastPressMs=pressStart;}
      if(r==HIGH&&stable==LOW){ stable=HIGH; armed=true; }   // released → armed
    }
    // Watchdog self-heal: pin read a clean released HIGH for >200ms forces
    // armed, so a missed release edge or stray disarm() can never leave a
    // button permanently dead. Double-fire guard intact (a press while
    // stable==LOW cannot re-fire).
    if(stable==HIGH && (millis()-lastDB)>200) armed=true;
    backHoldTick(this);
  }
  bool gated(){ wdtFeedIfLoop(); backHoldTick(nullptr); if(pending && pressEdge < g_inputGateUntil){ pending=false; return true; } return false; }   // stale press: drop it
  bool isPressed(){if(gated())return false;if(pending){pending=false;inputDelivered(pressEdge);buzzerClick();return true;}return false;}
  // Race-proof gate for high-stakes screens (e.g. SIGN confirm): only honor a
  // press that actually occurred AFTER the screen appeared. A press latched
  // during a prior blocking op (scan/sign) has an older pressStart, so it can
  // never auto-trigger the action — regardless of background-poll timing.
  bool isPressedFresh(unsigned long since){
    if(gated()) return false;
    if(pending && pressStart>=since){ pending=false; inputDelivered(pressEdge); buzzerClick(); return true; }
    return false;
  }
  // 11iq: isPressedFresh without its click: the caller acts on the press first
  // and clicks after, so a busy I2C bus can never sit between ENTER and its effect.
  bool isPressedFreshSilent(unsigned long since){
    if(gated()) return false;
    if(pending && pressStart>=since){ pending=false; inputDelivered(pressEdge); return true; }
    return false;
  }
  // Same as isPressed but skips the auto-click haptic. Use for high-stakes
  // actions where the action's own feedback (success/fail) is the canonical
  // signal — chaining click+OK feels stuttery.
  bool isPressedSilent(){if(gated())return false;if(pending){pending=false;inputDelivered(pressEdge);return true;}return false;}
  void resetHold(){pressStart=millis();}
  float holdProgress(unsigned long threshold=2500){
    if(stable!=LOW) return 0.0f;
    float p=(float)(millis()-pressStart)/(float)threshold;
    return p>1.0f?1.0f:p;
  }
};
// btn1 = NEXT/scroll-down engine (physical BTN3/IO1)
// btn2 = CONFIRM/enter engine    (physical BTN1/IO4)
// btn3 = SCROLL UP               (physical BTN4/IO2)  — V21.1
// btn4 = BACK/DECLINE            (physical BTN2/IO9)  — V21.1
Button btn1={BTN_ENGINE_NEXT_GPIO}, btn2={BTN_ENGINE_CONFIRM_GPIO};
Button btn3={BTN_ENGINE_UP_GPIO},   btn4={BTN_ENGINE_BACK_GPIO};
// 11gv (#96, Josh 28 Nov 2026: new users sat at the PIN screen after the sixth
// digit, expecting it to go in): ENTER on the sixth digit no longer arms the
// entry for a second ENTER. The digit stays on screen as entered for
// PIN_AUTO_MS, then the pad submits it exactly as a second ENTER did, by
// queueing that press (the pad's own submit branch runs, with its click).
// While the wait runs, UP and DOWN do nothing, BACK cancels it, and a second
// ENTER (the old habit) submits at once.
// A wait more than a second overdue (the pad was left, a sleep) is dropped
// rather than submitted, so a stale timer can never send a reset PIN.
#define PIN_AUTO_MS 500
static inline uint32_t pinAutoStart(){ const uint32_t t = millis() + PIN_AUTO_MS; return t ? t : 1; }
static inline bool pinAutoDue(uint32_t& at){
  if(!at) return false;
  const int32_t late = (int32_t)(millis() - at);
  if(late < 0) return false;
  at = 0;
  if(late > 1000) return false;
  btn2.pressStart = btn2.pressEdge = millis(); btn2.pending = true;
  return true;
}
static float holdSince(Button& b, unsigned long since, unsigned long ms){
  if(b.stable != LOW || b.pressStart < since) return 0.0f;
  return b.holdProgress(ms);
}

// ── Global hold-BACK-for-2s sleep (7 Oct 2026) ──────────────────────────────
// Holding BACK on ANY screen — onboarding, PIN, Bitcoin, menus — for 2 s shows
// the ember sleep page and sleeps the device (goSleep wipes keys first).
// Hooked into Button::poll() because every blocking loop in the firmware polls
// its buttons; the background poll task only tracks the hold (it must never
// run goSleep itself). Not a chord: BACK held with ENTER (verify / CIPHER exit)
// or either scroll button is ignored for the whole hold. The 2 s counts from the
// physical press, so holding BACK through a page that BACK closes still sleeps.
static bool g_backHoldTaint = false;
static void backHoldTick(Button* b){
  if(b && b->pin != BTN_ENGINE_BACK_GPIO) return;
  if(btn4.stable != LOW){ g_backHoldTaint = false; return; }
  if(btn2.stable == LOW || btn1.stable == LOW || btn3.stable == LOW){ g_backHoldTaint = true; return; }
  if(g_backHoldTaint || dimActive) return;
  if(b && xTaskGetCurrentTaskHandle() == btnPollTask) return;   // main context only
  if(!b && xTaskGetCurrentTaskHandle() == btnPollTask) return;
  if(g_prePinTaskH && xTaskGetCurrentTaskHandle() == g_prePinTaskH) return;   // 11w: the real pad owns the sleep hold
  if(millis() - btn4.pressEdge < 2000) return;
  g_backHoldTaint = true;                                       // one shot
  btn4.pending = false;
  LOG_BOOT("[SLEEP] BACK held 2 s -> sleep\n");
  goSleep(false);                                               // ember sleep page, then deep sleep
}

// ── Global sleep gesture ───────────────────────────────────────────────────
// Hold BOTH scroll buttons (btn1 + btn3) together for 1.2 s to sleep, from any
// screen (30 Sep 2026: was 2.5 s — too long, people let go thinking it had
// not taken; now paired with the 1 s hold-to-wake). Tracks when the pair first
// became held simultaneously (their individual pressStart differ, so we need
// our own timer). The animation IS the backlight: the screen fades smoothly to
// black over the hold; at 0 it sleeps. Releasing early snaps the backlight
// back to full. A single scroll press never triggers it (fade only begins
// after ~200 ms of holding both).
// Returns true if it fired (goSleep doesn't return until wake). Forward-declared
// up near tickStatusBarInMenu so the menu loops can call it.
static unsigned long g_sleepGestureStart = 0;
static bool          g_sleepGestureDimming = false;
bool tickSleepGesture(){
  const unsigned long SLEEP_HOLD_MS = 1200;
  bool both = (btn1.stable == LOW && btn3.stable == LOW);
  if(both){
    // (The btnPollTask already swallows btn1/btn3 press edges while both are
    // held, so the menu underneath never registers a scroll bounce.)
    if(g_sleepGestureStart == 0) g_sleepGestureStart = millis();
    unsigned long held = millis() - g_sleepGestureStart;
    float pct = (float)held / (float)SLEEP_HOLD_MS;
    if(pct > 1.0f) pct = 1.0f;
    // Animation IS the backlight: fade the screen toward black as the hold
    // progresses. Start the fade only after ~200ms so a quick accidental
    // double-scroll-press doesn't visibly flicker the brightness.
    if(held > 200){
      int duty = (int)(blTargetDuty() * (1.0f - pct));   // 1023 → 0 over the hold
      if(duty < 0) duty = 0;
      ledcWrite(TFT_BL_PIN, duty);
      g_sleepGestureDimming = true;
    }
    if(held >= SLEEP_HOLD_MS){
      g_sleepGestureStart = 0; g_sleepGestureDimming = false;
      ledcWrite(TFT_BL_PIN, 0);                     // ensure fully dark
      btn1.resetHold(); btn3.resetHold();
      goSleep(true);                                // already faded — skip moon
      return true;
    }
  } else {
    // Released before sleep — snap the backlight back to full and reset.
    if(g_sleepGestureStart != 0){
      g_sleepGestureStart = 0;
      if(g_sleepGestureDimming){ ledcWrite(TFT_BL_PIN, blTargetDuty()); g_sleepGestureDimming = false; }
    }
  }
  return false;
}

// Drain any pending button events after a menu transition. Without this,
// holding BTN2 a fraction too long when navigating between menus can
// cause the press to leak into the new menu's input loop and register
// as a spurious tap — e.g. cursor jumps from "Show URL" to "Deactivate"
// when entering the bunker mini-menu.
//
// Waits up to maxWaitMs for both buttons to be observed HIGH continuously
// for stableMs, then drains pending flags. If user is still holding a
// button at the end of the wait window, drains anyway and returns —
// better to lose one held press than to hang the UI.
//
// Call after returning from any submenu, or after any state-machine
// transition where the user might still be touching a button.
// V21_2: lightweight, non-blocking pending-press clear. Discards any latched
// 'pending' edge on all four buttons WITHOUT waiting for settle or firing the
// click haptic (unlike drainButtonsAfterTransition). Call on every state
// transition so a press queued/leaked during the change isn't consumed as a
// spurious tap by the next screen. Does NOT touch 'stable', so a button the
// user is genuinely still holding will re-register a fresh edge only on its
// next HIGH->LOW, not from the stale latch.
void clearButtonPending(){
  // Disarm rather than merely clearing: a button still held from the previous
  // screen must be released before it counts again. Any button already up is
  // left armed, so a genuine new press on the next screen is never swallowed.
  btn1.disarm(); btn2.disarm(); btn3.disarm(); btn4.disarm();
  g_inputGateUntil = millis() + INPUT_GATE_MS;   // and presses arriving during the paint are dropped too
}


// Held ENTER+BACK for 3s inside the game returns to the real device. Chosen
// because no game reason exists to hold both, the duration makes an accidental
// trigger essentially impossible, and it does not collide with the sleep chord
// (btn1+btn3). Deliberately NOT surfaced anywhere in the game UI — a visible
// "Exit" would defeat the entire point.
#define CIPHER_EXIT_HOLD_MS 3000
unsigned long cipherExitHoldStart = 0;
bool cipherExitRequested = false;
// Call from the game's input tick. Returns true when the chord completes.
bool cipherCheckExitChord(){
  if(btn2.stable==LOW && btn4.stable==LOW){
    if(cipherExitHoldStart==0) cipherExitHoldStart = millis();
    if(millis()-cipherExitHoldStart >= CIPHER_EXIT_HOLD_MS){
      cipherExitHoldStart = 0;
      cipherExitRequested = true;
      LOG_BOOT("[CIPHER] exit chord held - leaving cover mode\n");
      return true;
    }
  } else {
    cipherExitHoldStart = 0;   // must be a continuous hold
  }
  return false;
}


// ── Vertical pill selector ──────────────────────────────────────────────────
// Reusable single-choice menu matching the onboarding/verify UX:
//   • scroll UP (btn3) / DOWN (btn1) move the highlight (wraps)
//   • ENTER (btn2) chooses the highlighted pill
//   • BACK (btn4) returns -1 (caller treats as "go back")
// The highlighted pill is filled in `accent`; the rest are ghost outlines.
// Renders title (with accent dot via uiHeader) + optional subtitle, then up to
// 4 pills evenly placed in the content band. Returns the chosen index, or -1.
int uiPillSelect(const char* title, const char* subtitle, uint16_t accent,
                 const char* const* labels, int count, bool allowBack=true){
  if(count<1) return -1;
  if(count>4) count=4;
  int sel=0;
  clearButtonPending();   // don't let a leaked press auto-pick
  // Vertical layout: pills sized/spaced to fill the band under the subtitle.
  const int top = subtitle ? 84 : 70;
  const int avail = 210 - top;            // up to status bar zone
  const int gap = 12;
  int ph = (avail - gap*(count-1)) / count;
  if(ph>44) ph=44; if(ph<32) ph=32;
  while(true){
    spr.fillSprite(C_BG);
    uiHeader(title, accent);
    if(subtitle){
      fSet(F_BODY); spr.setTextColor(C_MUTED);
      fDrawCentre(subtitle,120,52); fEnd();
    }
    int totalH = ph*count + gap*(count-1);
    int y0 = top + ( (210-top) - totalH )/2;
    for(int i=0;i<count;i++){
      int py = y0 + i*(ph+gap);
      if(i==sel) uiPill(16,py,208,ph,accent,C_BG,labels[i]);
      else       uiPill(16,py,208,ph,C_BG,C_DIM,labels[i],true,C_BORDER2);
    }
    uiFooter(); dispPush();
    bool acted=false;
    while(!acted){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      esp_task_wdt_reset();
      if(btn3.isPressed()){ sel=(sel-1+count)%count; acted=true; }   // up
      else if(btn1.isPressed()){ sel=(sel+1)%count; acted=true; }    // down
      else if(btn2.isPressed()){ return sel; }                       // enter
      else if(allowBack && btn4.isPressed()){ return -1; }           // back
      delay(20);
    }
  }
}

void drainButtonsAfterTransition(unsigned long stableMs = 80,
                                 unsigned long maxWaitMs = 400){
  unsigned long start = millis();
  unsigned long allHighSince = 0;
  while(millis() - start < maxWaitMs){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();   // V21.1 all four
    if(btn1.stable == HIGH && btn2.stable == HIGH &&
       btn3.stable == HIGH && btn4.stable == HIGH){
      if(allHighSince == 0) allHighSince = millis();
      if(millis() - allHighSince >= stableMs) break;
    } else {
      allHighSince = 0;
    }
    delay(5);
  }
  // Drain whatever's pending — leaked bounces from entry, or the genuine
  // press that brought us here, or both. None of it should be treated
  // as fresh input by the next caller of isPressed().
  // Consume what is queued WITHOUT the click a real press makes, and open the
  // gate so anything that lands during the new screen's paint is dropped too.
  btn1.disarm(); btn2.disarm(); btn3.disarm(); btn4.disarm();
  g_inputGateUntil = millis() + INPUT_GATE_MS;
}

// ── Verify-device chord on the PIN screens (7 Oct 2026) ─────────────────────
// ENTER + BACK held together (the two non-scroll buttons; the scroll pair is
// the sleep chord) opens the attestation flow BEFORE the PIN is typed: scan the
// verify page's challenge, the SE signs it, the reply QR is shown. The point is
// to prove the device is genuine before trusting it with a PIN.
// Wired into: the NOSTR unlock/PIN-setup screen (ST_PIN_ENTRY) and the three
// BTC PIN loops. It signs nothing of the user's: the attestation key is the
// device identity, challenges are domain-separated, and no PIN or seed is read.
bool runAttestFlow(bool firstRun = false);   // attest_flow.inc (included far below). true = the reply was shown
static unsigned long g_vChordT0 = 0;
// Call once per pass of a PIN-entry loop BEFORE the normal button handling.
// true = the chord ran and returned; the caller redraws its screen and skips
// the rest of this pass.
static bool pinVerifyChord(){
  const unsigned long HOLD_MS = 250;     // deliberate, not a fumbled double press
  if(btn2.stable == LOW && btn4.stable == LOW){
    btn2.pending = false; btn4.pending = false;       // neither press is a digit action
    if(!g_vChordT0) g_vChordT0 = millis();
    if(millis() - g_vChordT0 < HOLD_MS) return false;
    g_vChordT0 = 0;
    unsigned long w = millis();          // wait for release so the lifting fingers can't act as ENTER/BACK
    while((btn2.stable == LOW || btn4.stable == LOW) && millis() - w < 3000){
      btn2.poll(); btn4.poll(); esp_task_wdt_reset(); delay(10);
    }
    clearButtonPending();
    LOG_BOOT("[PIN] verify-device chord -> attestation flow\n");
    runAttestFlow();
    clearButtonPending();
    drainButtonsAfterTransition();
    return true;
  }
  g_vChordT0 = 0;
  return false;
}
// A lone ENTER/BACK press is held back for 70 ms so a slightly-early finger of
// the chord cannot trigger a digit action first. true = defer this pass.
static bool pinChordDefer(){
  const unsigned long WIN = 70;
  if(btn2.pending && btn4.stable == HIGH && millis() - btn2.pressEdge < WIN) return true;
  if(btn4.pending && btn2.stable == HIGH && millis() - btn4.pressEdge < WIN) return true;
  return false;
}

// btnPollTaskFn body — start function and forward decl up near bgSpinner.
static void btnPollTaskFn(void* arg){
  for(;;){
    btn1.poll();
    btn2.poll();
    btn3.poll();   // SCROLL UP
    btn4.poll();   // BACK/DECLINE
    // Sleep-chord guard: when BOTH scroll buttons are held (the hold-to-sleep
    // gesture), swallow their press edges here — in the 5ms poll task, which
    // runs far faster than any menu loop — so neither leaks to the menu as a
    // scroll. This kills the selection "bounce" at the start of the gesture
    // even when the two presses land a poll-cycle apart.
    if(btn1.stable==LOW && btn3.stable==LOW){
      btn1.pending=false; btn3.pending=false;
    }
    // Adaptive cadence: poll fast (5ms) normally so taps are never missed, but
    // when the screen is dimmed (confirmed deep-idle) stretch to 40ms so the
    // core gets longer light-sleep windows. The dim WAKE itself is handled at
    // the top of loop() via raw digitalRead, so a slow poll here can't miss the
    // wake press — and once awake we're back to 5ms before any real input.
#if CONFIG_PM_ENABLE
    // 10a (census, 9 Nov 2026: 37 timer wakes a second while dark): dark, 1 s.
    // Every loop that runs while the screen is dark polls the buttons itself
    // (loop() reads the pins raw at its top; the PASSKEY home loop polls all four
    // each pass), so this task adds nothing then but a wake every 100 ms.
    vTaskDelay(pdMS_TO_TICKS(dimActive ? 1000 : 30));  // PM: every poll is a wake; 30 ms is still instant to a thumb
#else
    vTaskDelay(pdMS_TO_TICKS(dimActive ? 40 : 5));
#endif
  }
}
