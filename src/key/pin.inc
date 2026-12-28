// key/pin.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// PIN entry and the count of wrong PINs.

// ── PIN entry ──────────────────────────────────────────────────────────────
char pinBuf[9]="000000";
int pinDigit=0;
// 6-digit PINs (V1.x): pinTargetLen is the length the current entry expects.
// All PINs (daily + spend, set + unlock) are fixed at PIN_NEW_LEN (6). A
// pre-existing wallet is wiped on the OLD firmware before flashing this build,
// so the new build never needs to accept a non-6-digit PIN. PIN_MIN_LEN /
// PIN_MAX_LEN are retained only to document the SE's variable-length support
// and to size pinBuf; the on-device entry UI does not use them.
constexpr int PIN_NEW_LEN = 6;   // length of every PIN set/entered on-device
constexpr int PIN_MIN_LEN = 4;   // SE accepts down to this; UI does not use it
constexpr int PIN_MAX_LEN = 8;   // SE accepts up to this; pinBuf is sized to it
int pinTargetLen = PIN_NEW_LEN;  // set on each PIN-entry (see ST_PIN_ENTRY)

// ── PIN attempt counter + escalating lockout (UI/UX guard) ──────────────────
// The SE051 enforces the REAL backstop: 10 wrong PINs in a row wipes the device
// in silicon. This software layer mirrors that count so the user can SEE where
// they are, and imposes an escalating delay between attempts so a child mashing
// buttons (or a casual thief) can't burn through all 10 quickly. It is NOT a
// security boundary — the SE wipe is. Persisted to NVS so a power-cycle doesn't
// reset the count or skip a lockout (a reboot during a lockout restarts the
// wait from full — rebooting never helps an attacker).
constexpr int PIN_ATTEMPT_MAX = 10;   // the SE's own counter on the PIN object (PIN_MAX_ATTEMPTS)
// 24 Sep 2026 — BRICK GUARD. The SE locks the daily PIN object for good at its
// tenth wrong verify, and a locked daily PIN cannot be deleted (its policy is
// self-only), so the chip can never be re-onboarded: that is a brick, not a
// wipe. Honest firmware must therefore NEVER send the tenth attempt. Budgets:
//   remote (/api/unlock, a paired phone)   PIN_REMOTE_MAX = 3, then the API is
//                                          refused until an on-device unlock
//   total sent to the SE, any path         PIN_SEND_MAX   = 9, then the PIN
//                                          screen closes: restore from words
// A remote attacker can spend at most 3 of the SE's 10; the owner keeps the
// rest, and one attempt always stays in reserve on the SE.
constexpr int PIN_SEND_MAX   = 9;
constexpr int PIN_REMOTE_MAX = 3;
// Delay (seconds) imposed AFTER each consecutive failure, indexed by failCount.
// failCount 1..3 → instant; 4 → 1min; 5 → 5min; 6 → 10min; 7 → 30min; 8 → 1hr;
// 9 → PIN LOCKED at once (was a 24 h wait first, with nothing left to try after
// it; issue #139). Index 0 unused. The other doors: door_pin_guard.h.
static const uint32_t PIN_LOCKOUT_SECS[PIN_ATTEMPT_MAX+1] = {
  0, 0, 0, 0, 60, 300, 600, 1800, 3600, 0, 0
};
static_assert(PIN_SEND_MAX == DOOR_PIN_SEND_MAX, "every door closes at the same try");
int      pinFailCount   = 0;     // wrong attempts SENT to the SE since the last success, any path
int      pinRemoteFails = 0;     // of those, how many came over the API
uint32_t pinLockoutSecs = 0;     // current lockout duration (s); 0 = none
uint32_t pinLockoutStart= 0;     // millis() when this boot's countdown baseline was set
bool     pinLockoutActive = false;

// Load/save the consecutive-fail count + lockout REMAINING seconds across
// reboots. Stored in the "device" namespace. We persist the seconds STILL TO
// WAIT (not the original duration), and resume the countdown from there on
// boot — so a power blip mid-lockout doesn't restart the full wait, but also
// doesn't credit offline time (no RTC to measure it). Rebooting therefore
// never helps an attacker: the remaining time only ever resumes where it was.
static void pinLoadFailState(){
  Preferences p;
  if(p.begin("device", true, NVSPART_SEC)){
    pinFailCount   = p.getInt("pinFails", 0);
    pinRemoteFails = p.getInt("pinRFails", 0);
    pinLockoutSecs = p.getUInt("pinLockS", 0);   // remaining seconds at last save
    p.end();
  }
  if(pinFailCount < 0) pinFailCount = 0;
  if(pinFailCount > PIN_ATTEMPT_MAX) pinFailCount = PIN_ATTEMPT_MAX;
  if(pinRemoteFails < 0) pinRemoteFails = 0;
  if(pinRemoteFails > pinFailCount) pinRemoteFails = pinFailCount;
  // Resume the countdown from the persisted remaining value (baseline = now).
  if(pinLockoutSecs > 0){
    pinLockoutActive = true;
    pinLockoutStart  = millis();
  }
}
static void pinSaveFailState(){
  Preferences p;
  if(p.begin("device", false, NVSPART_SEC)){
    p.putInt("pinFails", pinFailCount);
    p.putInt("pinRFails", pinRemoteFails);
    p.putUInt("pinLockS", pinLockoutSecs);
    p.end();
  }
}
// Seconds remaining in the current lockout (0 if none / elapsed). Computed as
// the stored baseline minus the time elapsed since the baseline was set.
static uint32_t pinLockoutRemaining(){
  if(!pinLockoutActive || pinLockoutSecs == 0) return 0;
  uint32_t el = (millis() - pinLockoutStart) / 1000UL;
  if(el >= pinLockoutSecs) return 0;
  return pinLockoutSecs - el;
}
// Persist the CURRENT remaining time as the new baseline, so a reboot resumes
// from here. Called periodically while counting down. Re-anchors start = now.
static void pinPersistRemaining(){
  uint32_t r = pinLockoutRemaining();
  pinLockoutSecs  = r;
  pinLockoutStart = millis();
  pinSaveFailState();
}
// Clear lockout + counter on a successful unlock.
static void pinResetFailState(){
  pinFailCount = 0; pinRemoteFails = 0; pinLockoutSecs = 0; pinLockoutActive = false; pinLockoutStart = 0;
  pinSaveFailState();
}
// True once honest firmware must stop sending PINs to the SE (see PIN_SEND_MAX).
static bool pinSendBudgetSpent(){ return pinFailCount >= PIN_SEND_MAX; }
// 31 Oct 2026: COUNT BEFORE SEND (as the passkey PIN already does). The
// attempt is counted, its lockout tier armed and both saved BEFORE the PIN
// reaches the SE. Counted after, a power cut between the SE's decrement and
// our save left the SE an attempt ahead of the brick guard, and skipped the
// lockout: rebooting helped. A right PIN clears it all again straight away
// (pinResetFailState). The only cost: a power cut during a RIGHT PIN's check
// leaves one counted attempt and its wait, which the next right PIN clears.
static void pinCountBeforeSend(bool remote){
  if(pinFailCount < PIN_ATTEMPT_MAX) pinFailCount++;
  if(remote) pinRemoteFails++;
  uint32_t lk = PIN_LOCKOUT_SECS[pinFailCount];
  if(lk > 0){ pinLockoutSecs = lk; pinLockoutActive = true; pinLockoutStart = millis(); }
  pinSaveFailState();
  LOG_BOOT("[PIN] daily PIN attempt counted and saved before the SE check: %d of %d%s\n",
           pinFailCount, PIN_SEND_MAX, remote ? " (remote)" : "");
}
// The SE refused it: the attempt is already counted; the wait runs from now.
static void pinRefusedAfterCount(){
  if(pinLockoutActive && pinLockoutSecs > 0) pinLockoutStart = millis();
  pinSaveFailState();
  LOG_BOOT("[PIN] daily PIN refused by the SE: %d of %d used, wait %lu s\n",
           pinFailCount, PIN_SEND_MAX, (unsigned long)pinLockoutRemaining());
}

// Two-door onboarding PIN capture (V1.x). Setting up a new wallet now collects
// TWO PINs, each entered TWICE (confirm). The ST_PIN_ENTRY submit handler walks
// these phases; only after PINPHASE_DONE does provisioning run. pinPhase is
// meaningful only while pinModeNew is true; normal unlock ignores it.
enum PinPhase {
  PINPHASE_DAILY_SET = 0,   // enter daily PIN
  PINPHASE_DAILY_CONFIRM,   // re-enter daily PIN, must match
  PINPHASE_SPEND_SET,       // enter spend PIN (explainer shown first)
  PINPHASE_SPEND_CONFIRM,   // re-enter spend PIN, must match
  PINPHASE_PASSKEY_SET,     // 30 Oct 2026: enter passkey PIN (FAVILLA_PASSKEY_DOOR builds; explainer first)
  PINPHASE_PASSKEY_CONFIRM, // re-enter passkey PIN, must match
  PINPHASE_DONE             // all captured + confirmed → provision
};
int  pinPhase = PINPHASE_DAILY_SET;
char dailyPinBuf[9] = {0};   // captured daily PIN (first entry, held for confirm + provision)
char spendPinBuf[9] = {0};   // captured spend PIN
char passkeyPinBuf[9] = {0}; // 30 Oct 2026: captured passkey PIN (FAVILLA_PASSKEY_DOOR builds)
bool spendExplainerShown = false;  // show the spend-PIN explainer once per spend-set
bool pinConfirm=false, pinModeNew=true;
static uint32_t g_pinAutoAt = 0;   // 11gv (#96): the sixth digit's wait on the NOSTR/BTC door pad (pinAutoStart)
// ── PIN digit-commit pulse (effect E) ───────────────────────────────────────
// When a digit locks in (ENTER advances the cursor), a thin amber ring expands
// outward from the hero-digit centre and fades, with a brief brightness flare
// on the glyph underneath. Non-blocking: the commit handler stamps pinFxMs and
// the main loop's tickPinCommitFx() drives the frames against the existing
// ~10ms poll cadence, so buttons keep polling throughout. pinFxDigit holds the
// glyph that was committed so the flare redraws the right value.
uint32_t pinFxMs   = 0;     // millis() at commit; 0 = idle
char     pinFxDigit= '0';   // digit value that committed (for the flare redraw)
constexpr uint32_t PIN_FX_DUR = 300;   // ms — full ring expand + fade
// Recovery: set when boot detects an orphaned PIN object (PIN present but
// scalar absent — a half-wiped chip). PIN entry then verifies the OLD pin to
// open a session and runs the in-session wipe to clear PIN+wrap, instead of
// unlocking. Cleared after use.
bool pinRecoveryWipe=false;

// ── NIP-46 pending ─────────────────────────────────────────────────────────
char pendingId[128]="", pendingFrom[65]="", pendingMethod[64]="";
#define PENDING_PARAMS_SZ NIP46_BIG_SZ  // was 2048, then 16384 — a kind:3 contact
                                 // list signed over NIP-46 arrives as a full event
                                 // string in the RPC params. 16 KB (~200 follows)
                                 // truncated real lists; now sized to NIP46_BIG_SZ
                                 // (PSRAM, ps_malloc at boot). See that define.
char* pendingParams = nullptr;   // NIP-46 request params (PSRAM, ps_malloc at boot)
char* nip46SignBuf  = nullptr;   // NIP-46 signed-event output (PSRAM, ps_malloc at boot, EVENT_JSON_SZ).
                                 // Replaces the old per-branch char sbX[MAX_JSON_SIZE] STACK buffers,
                                 // which truncated any signed event >2KB — long notes signed through
                                 // third-party bunker clients came back as sig-only stubs those clients
                                 // can't use. A single shared buffer is safe: NIP-46 request processing
                                 // is serialized on one task (same model as pendingParams).
char approvalLine1[48]="", approvalLine2[48]="";
// Carries the kind of the event currently being approved/signed from the
// approval-line builder through to the success animation, so the success
// screen can show a CONTEXTUAL icon (zap bolt / heart / note) instead of a
// generic tick. -1 = unknown → falls back to the tick.
int g_signKind = -1;
// ── Sign history (5 Oct 2026) ──────────────────────────────────────────────
// Last signatures made in this power-on life, newest first: kind, when, and
// whether a person pressed the button or a policy auto-approved it. Feeds the
// Apps page's activity line and the Favilla > History screen. RAM only.
#define SIGN_HIST_N 24
struct SignHist { uint32_t atMs; int kind; bool manual; };
static SignHist g_signHist[SIGN_HIST_N];
static int g_signHistN = 0;
static void signHistAdd(int kind, bool manual){
  for(int i = (g_signHistN < SIGN_HIST_N ? g_signHistN : SIGN_HIST_N - 1); i > 0; i--) g_signHist[i] = g_signHist[i-1];
  g_signHist[0] = { millis(), kind, manual };
  if(g_signHistN < SIGN_HIST_N) g_signHistN++;
}
static void fmtAgo(char* out, size_t n, uint32_t atMs){
  unsigned long ago = millis() - atMs;
  if(ago < 2000)         snprintf(out, n, "now");
  else if(ago < 60000)   snprintf(out, n, "%lus", ago/1000);
  else if(ago < 3600000) snprintf(out, n, "%lum", ago/60000);
  else                   snprintf(out, n, "%luh", ago/3600000);
}
// V22.x: full scrollable detail for the redesigned Nostr sign screen (mirrors
// the PSBT confirm screen). approvalBody holds the complete human-readable
// content (full note text, tags, etc.) rendered word-wrapped in a scrolled
// window. Scroll state + measured content height mirror g_psbt_scroll /
// g_psbt_content_h exactly so the two screens behave identically.
#define APPROVAL_BODY_SZ 4096   // was 1024 — with the 2KB event cap gone, long notes must
                                 // still be readable in full on the sign screen (truncating what
                                 // the user approves undermines what-you-see-is-what-you-sign)
char* approvalBody = (char*)psBootCalloc(APPROVAL_BODY_SZ);   // 2 Nov 2026: PSRAM (see psBootCalloc)
// 11hb (Josh, 30 Nov 2026): the sign screen says what the tags DO. Up to three
// grey lines under the title, in the KEY's own words ("to a note, 2 people,
// #bitcoin"), drawn above the rule where the note's text can never reach; a
// line starting "+" is brass (tags it has no words for). The raw tags move to
// a grey DETAILS section after the text. Screens that are not built from an
// event clear both with approvalExtrasClear().
char approvalSub[3][56] = {"", "", ""};
#define APPROVAL_DET_SZ 2600
char* approvalDetails = (char*)psBootCalloc(APPROVAL_DET_SZ);
static void approvalExtrasClear(){
  for(int i = 0; i < 3; i++) approvalSub[i][0] = 0;
  if(approvalDetails) approvalDetails[0] = 0;
}
static int g_approval_scroll=0;
static int g_approval_content_h=0;
int pendingSocket=0;
bool bunkerConnected=false;
bool bunkerActive=false; // true when bunker mode is enabled
char bunkerClientPubkey[65]={0};
char bunkerSecret[32]={0};  // secret echoed back in connect response
