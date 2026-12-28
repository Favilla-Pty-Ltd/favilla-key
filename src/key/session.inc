// key/session.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// What a wallet wipe must forget, the encrypted phone session, pairing by QR.

// ── 19 Oct 2026 (N10): everything a wallet wipe must forget beyond the keys ──
// Until now every wipe path cleared the SE objects, fvkey, btcstate, btc and
// the PIN counters, but left: the trusted-phone list (a phone paired to the
// OLD wallet stayed trusted by the next one), the live sessions, the bunker
// (NIP-46) client allowlist + tokens (a remote app paired to the old wallet
// stayed allowed), the NWC string (the old wallet's spend credential) and the
// S-derived BTC latch value. Called from all three wipe paths: Delete Key
// (deleteSlot), the PIN recovery wipe and the PIN-less recovery wipe. Never
// from inside an HTTP handler (it zeroes the session keys that seal replies).
static bool (*g_appForgetAllHook)() = nullptr;   // 11ah: ag::forgetAll (ble_app.inc, included later), set by its Reg
// Every phone, app and remote app the KEY knows: the Bluetooth bonds (with a
// new Bluetooth address and name), the paired app installs, the trusted
// phones and their live sessions, the bunker (NIP-46) pairings and the NWC
// string. Part of every wipe, and (11fs) run again as each new wallet is born.
void forgetLinkedDevices(){
  // 11ah (issue #22): the Bluetooth bonds and the paired app installs go too.
  // Until now a wipe kept both and regenerated the pairing identity under
  // them, so the next wallet's phone was half paired three different ways.
  // After a wipe the KEY knows no phone: the app sees "not paired" and shows
  // one instruction (PAIR A PHONE).
  if(g_appForgetAllHook) g_appForgetAllHook();
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_BLE_KBD)
  blek::forgetAll();
#endif
  { Preferences p; if(p.begin("sys", false)){ p.remove("pairno"); p.end(); } }   // 27 Dec 2026: a new wallet is asked to pair again
  fsec::phonesClearAll();      // trusted phones + any half-finished pairing
  fsec::sessionsWipeAll();     // live sealed sessions
  { Preferences p; if(p.begin("bpair", false, NVSPART_SEC)){ p.clear(); p.end(); } }
  memset(bpTokens, 0, sizeof(bpTokens));
  memset(bpClients, 0, sizeof(bpClients));
  memset(g_bk, 0, sizeof(g_bk)); bkForget();   // 11hf: the bunker keys went with the namespace
  ecdhCacheClear();
  memset(bpGrace, 0, sizeof(bpGrace));
  { Preferences p; if(p.begin("nwc", false, NVSPART_SEC)){ p.clear(); p.end(); } }
}
// 11fs (26 Nov 2026, the pair-twice bench): a new wallet starts knowing no
// phone, whichever way the KEY reached onboarding. The wipe paths already did
// this; a KEY whose G0 was erased (readout lock undone, or reflashed) came to
// onboarding without a wipe, kept the old wallet's phones and Bluetooth name,
// and the first PAIR A PHONE after setup got no connection. Called once the
// new wallet's SE generation is taken (11ft: not before, so a refused
// generation forgets nothing), on both routes (new words and restore).
// Nothing onboarding itself sets is touched.
void forgetLinkedDevicesForNewWallet(){
#if defined(FAVILLA_FIDO_PROBE) && defined(FAVILLA_BLE_KBD)
  const int bonds = blek::peersCount();
  const int apps = blek::s_appCount ? blek::s_appCount() : 0;
#else
  const int bonds = 0, apps = 0;
#endif
  forgetLinkedDevices();
  LOG_BOOT("[ONBOARD] new wallet: every phone forgotten (%d Bluetooth, %d app installs were left from before)\n", bonds, apps);
  (void)bonds; (void)apps;   // release builds log nothing
}
void wipeWalletLinkedState(){
#ifdef FAVILLA_PASSKEY_DOOR
  pkFailsClear();   // 30 Oct 2026: the passkey PIN's count goes with the wallet
#endif
  g_btcPins.forget();   // issue #139: and the BTC PIN's, now that it carries a wait
  forgetLinkedDevices();
  { Preferences p; if(p.begin("coinmem", false, NVSPART_SEC)){ p.clear(); p.end(); } }   // 23 Nov 2026 (#57): coin memory goes with the wallet
  favilla::mode_btc_value_erase();
#ifdef FAVILLA_PK_RESTORABLE
  { Preferences p; if (p.begin("pkr", false)) { p.clear(); p.end(); } }   // the one-time warning is asked again for the next wallet
  g_pkrMasterSeen = -1;
  favilla::rk_wipe_all();   // 2 Nov 2026: passwordless passkey records go with the wallet
  pk2bWipeAll();            // 2 Nov 2026 (2b): the pending inner layer and the gate wish
#endif
  LOG_BOOT("[wipe] linked state cleared: Bluetooth bonds, paired apps, trusted phones, sessions, bunker pairings, NWC, BTC latch value\n");
}
#include "pair_qr.h"

// ── Pairing confirm screens (redesigned 9 Oct 2026) ─────────────────────────
// ONE layout for both pair checks, so the user learns it once:
//   * the code is the hero: one tile per character, JetBrains Mono Bold 24,
//     ink on charcoal, uppercase (the app shows it the same way);
//   * the question is plain words ("Your phone should show"), and the way out
//     for a mismatch is stated before the action;
//   * the action is a HOLD, not a tap: "Hold ENTER to pair" in brass with a
//     fill bar under it, and the tile edges warm to brass as it fills. Same
//     gesture as the reconnect approve, so consent is never a reflex;
//   * no footer: the battery/mode row is noise while comparing codes.
// ASCII only (no middle dots - the .vlw subsets have no U+00B7).
static void pairCodeTiles(const char* code, int n, int split, uint16_t edge){
  const int tw  = (n <= 4) ? 44 : 30;           // 4 tiles: 44 px; 6 tiles: 30 px
  const int gap = (n <= 4) ? 8  : 5;
  const int mid = split ? 16 : gap;             // wider gap between 3+3 groups
  int total = n * tw + (n - 1) * gap + (split ? (mid - gap) : 0);
  int x = (240 - total) / 2;
  const int y = 60, h = 56;
  fSet(F_TITLE); spr.setTextColor(C_EB_INK);
  for(int i = 0; i < n; i++){
    if(split && i == split) x += mid - gap;
    spr.fillRoundRect(x, y, tw, h, 8, C_EB_CHAR);
    spr.drawRoundRect(x, y, tw, h, 8, edge);
    char c = code[i] ? code[i] : ' ';
    if(c >= 'a' && c <= 'z') c = c - 'a' + 'A';
    char cs[2] = { c, 0 };
    int w = spr.textWidth(cs);
    spr.drawString(cs, x + (tw - w) / 2, y + 16);
    x += tw + gap;
  }
  fEnd();
}
static void pairConfirmFrame(const char* code, int n, int split, float pct, const char* foot){
  if(pct < 0.0f) pct = 0.0f;
  if(pct > 1.0f) pct = 1.0f;
  const bool holding = pct > 0.02f;
  spr.fillSprite(C_BG);
  uiHeader("PAIR PHONE", C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre("Your phone should show", 120, 38); fEnd();
  uint16_t edge = holding ? blend565(C_EB_BRASS, C_EB_LINE, (uint8_t)(55 + pct * 200.0f)) : C_EB_LINE;
  pairCodeTiles(code, n, split, edge);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre("Different code? Press BACK.", 120, 126); fEnd();
  spr.drawFastHLine(24, 152, 192, C_EB_LINE);
  fSet(F_HEAD); spr.setTextColor(holding ? C_EB_INK : C_EB_BRASS);
  fDrawCentre(pct >= 1.0f ? "Pairing" : holding ? "Keep holding" : "Hold ENTER to pair", 120, 162); fEnd();
  spr.fillRoundRect(40, 188, 160, 6, 3, C_EB_LINE);
  int fw = (int)(pct * 160.0f);
  if(fw >= 6) spr.fillRoundRect(40, 188, fw, 6, 3, C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre(foot && *foot ? foot : "BACK to cancel", 120, 206); fEnd();
  dispPush();
}

// ── QR pairing confirm (ST_PAIR_CONFIRM) ───────────────────────────────────
// Reached after the scan router decodes an FK1 phone QR (g_pairScanReady set).
// The 4-character code is the phone's pubkey fingerprint: it confirms the KEY
// scanned YOUR phone, not a substituted QR. HOLD ENTER 1 s = pair, BACK = cancel.
void dispPairConfirmPct(float pct){ pairConfirmFrame(g_pairScanCode, 4, 0, pct, nullptr); }
void dispPairConfirm(){ dispPairConfirmPct(0.0f); }
// ── Option B: SAS confirmation screen ───────────────────────────────────────
// Shown when a first-pair handshake completes: both the device and the app
// derive the same 6-digit code from the session key. Matching codes prove no
// key was substituted anywhere in the handshake - a MITM cannot make both
// sides derive the same sk. Same layout as the QR pair confirm, digits 3+3.
void dispSasConfirmPct(const char* code, float pct, uint32_t secsLeft){
  char foot[40];
  snprintf(foot, sizeof foot, "BACK to cancel. %us left", (unsigned)secsLeft);
  pairConfirmFrame(code, 6, 3, pct, foot);
}
void dispSasConfirm(const char* code){ dispSasConfirmPct(code, 0.0f, 90); }

// Option B modal. handleApiSession (web-server task, Core 0) arms
// fsec::g_sasState = SAS_WAITING after a pending-key handshake; it can't touch
// the TFT, so this tick — polled from loop() and tickStatusBarInMenu() like
// pairPromoteTick() — observes it on Core 1, renders the code, and blocks on
// the user's decision. Blocking here is safe: the web server and WebSockets
// run on their own tasks, and pumpInputs() feeds the task watchdog. Core 1 is
// the SOLE resolver (including timeout), so sasResolve never races.
// ── Confirm-on-reconnect approve screen ─────────────────────────────────────
// Shown when a TRUSTED phone re-establishes a session and the single-session /
// confirm-on-reconnect policy is ON (fsec::g_sasIsReconnect). Unlike first-pair
// SAS there is no code to compare — the phone is already enrolled and the device
// key is pinned client-side, so the security is PHYSICAL PRESENCE. Approve is a
// deliberate LONG-PRESS on ENTER (a reflexive tap can't consent); BACK declines.
// Green hold bar fills as ENTER is held.
static HoldBar g_rcHold;
static uint32_t g_rcFullAt = 0;
static bool g_rcDrawn = false;
static void dispReconnectApproveFull(){
  spr.fillSprite(C_BG);
  uiHeader("CONNECTION", C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  { const char* t = "Paired phone"; spr.drawString(t, 120 - spr.textWidth(t) / 2, 72); }
  fEndHard();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre("wants to start a session.", 120, 114); fEnd();
  uiHoldFooter("HOLD ENTER TO APPROVE", "BACK declines", 0.0f);
  dispPush();
  holdBarDrawn(g_rcHold); g_rcFullAt = millis();
}
// 11hd (Josh, 30 Nov 2026): the sign screen's hold bar, not the ember. The
// whole screen is drawn when the question comes up, and again each half
// second while ENTER is up (this runs inside submenus too, whose own repaints
// it has to cover); while ENTER is held only the bar moves.
void dispReconnectApprove(float pct){
  if(!g_rcDrawn){ holdBarBegin(g_rcHold, "HOLD ENTER TO APPROVE", C_EB_BRASS); g_rcDrawn = true; dispReconnectApproveFull(); }
  else if(pct <= 0.0f && millis() - g_rcFullAt > 500) dispReconnectApproveFull();
  holdBarTick(g_rcHold, pct, "BACK declines", "Let go to stop");
}
static void dispReconnectApproveEnd(const char* how){ if(g_rcDrawn){ holdBarLog(g_rcHold, "reconnect", how); g_rcDrawn = false; } }
