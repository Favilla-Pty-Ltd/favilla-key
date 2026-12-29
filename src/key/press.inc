// key/press.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// ── No touch, no signature (29 Dec 2026, the U375 signer; owner's ruling) ─────
// The signer feels ENTER on its own pin and lets go only what that press was for
// (g0/src/press_glue.inc). So the item is named (armed) when its screen goes up,
// and the owner's one press is felt by both chips. Where a screen could not name
// its item beforehand, the signer refuses, this page asks, and the call goes on.
// On a KEY with the G0 signer none of this runs.
extern int signingMode;   // signing_settings.inc
static bool g_pressAsking = false;
static bool pressAsk(const G0PressItem* it, int n){
  if(!it || n < 1 || xTaskGetCurrentTaskHandle() != g_loopTaskHandle){ LOG_BOOT("[PRESS] needed, and this task cannot ask: refused\n"); return false; }   // only the screen's own task can ask
  if(g_pressAsking) return false;
  g_pressAsking = true;
  const bool spin = bgSpinnerRunning; if(spin) bgSpinnerStop();
  const char *tag = "APPROVE", *big = "Press ENTER", *l1 = "", *l2 = "";
  switch(it[0].kind){
    case G0_PR_BTC:    tag = "BITCOIN";   l1 = "to sign the payment"; l2 = "you just checked."; break;
    case G0_PR_MSG:    tag = "BITCOIN";   l1 = "to sign the message"; l2 = "you just read."; break;
    case G0_PR_NOSTR:  tag = "NOSTR";     l1 = "to sign this with"; l2 = "your Nostr key."; break;
    case G0_PR_PKSIGN: tag = "SIGN IN";   l1 = "to sign in with"; l2 = "your passkey."; break;
    case G0_PR_PKNEW:  tag = "PASSKEY";   l1 = "to make the"; l2 = "new passkey."; break;
    case G0_PR_OPEN:   tag = "VAULT";     l1 = n > 2 ? "to open the next logins" : "to open this login"; l2 = n > 2 ? "for this job." : "or code."; break;
    case G0_PR_FOLDER: tag = "SEALED FOLDER"; l1 = "to open it on"; l2 = "your phone."; break;
    case G0_PR_MODE:   tag = "NOSTR";     l1 = "to let this KEY sign"; l2 = "without asking you."; break;
  }
  if(dimActive) idleDimWake();
  bool ok = false;
  if(g0_press_arm(it, n)){
    fEnd(); spr.fillSprite(C_BG);
    uiTrackLabel(tag, 120, 14, C_EB_BRASS);
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
    spr.drawString(big, 120 - spr.textWidth(big) / 2, 84);
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    spr.drawString(l1, 120 - spr.textWidth(l1) / 2, 128); spr.drawString(l2, 120 - spr.textWidth(l2) / 2, 146);
    fEndHard();
    uiCornerAnswers("BACK", "APPROVE");
    dispPush(); clearButtonPending();
    const uint32_t t0 = millis();
    for(;;){
      pumpInputs(); btn3.poll(); btn4.poll(); esp_task_wdt_reset(); lastActivity = millis();
      btn1.isPressed(); btn3.isPressed();
      if(btn4.isPressed() || millis() - t0 > 60000UL) break;
      if(btn2.isPressed() && g0_press_wait(300)){ ok = true; break; }   // the signer is asked, not told
      delay(10);
    }
    if(!ok) g0_press_cancel();
    clearButtonPending();
  }
  LOG_BOOT("[PRESS] asked for %d item(s) of kind %d: %s\n", n, it[0].kind, ok ? "pressed" : "no");
  if(spin) bgSpinnerStart(C_EB_BRASS);
  g_pressAsking = false;
  return ok;
}
// The Nostr screens: name the event while the owner reads it.
static void pressArmEvent(const char* json){
  uint8_t id[32];
  if(!g0_press_present() || !json || !json[0] || !computeEventId(json, id)) return;
  g0_press_arm1(G0_PR_NOSTR, id);
}
// What dispApproval is showing, whichever way it came in.
static void pressArmApproval(){
  if(!g0_press_present()) return;
  if(g_readPending || sealBuildPending) return;   // reading signs nothing; a message is sealed after the press, so it is asked for then
  if(iosSignPending){
    uint8_t id[32];
    if(iosSignEvent[0] == 0){ if(strlen(iosPreEventId) == 64 && fromHex(iosPreEventId, id, 32)) g0_press_arm1(G0_PR_NOSTR, id); }
    else pressArmEvent(iosSignEvent);
    return;
  }
  if(pendingParams && strcmp(pendingMethod, "sign_event") == 0){
    JsonDocument pd(&g_psramJson); if(deserializeJson(pd, pendingParams)) return;
    pressArmEvent(pd[0].as<const char*>());
  }
}
// The sign-in screens: the login and, if it has one, its two-step code, on the one press.
static void pressArmSlots(int a, int b){
  if(!g0_press_present()) return;
  G0PressItem it[2]; int n = 0;
  if(a >= 0 && favilla::rk_press_item_slot(a, it[n].item)) it[n++].kind = G0_PR_OPEN;
  if(b >= 0 && favilla::rk_press_item_slot(b, it[n].item)) it[n++].kind = G0_PR_OPEN;
  if(n) g0_press_arm(it, n);
}
static void pressArmFolder(const uint8_t* req, size_t n){
  if(!g0_press_present()) return;
  uint8_t h[32]; mbedtls_sha256(req, n, h, 0); g0_press_arm1(G0_PR_FOLDER, h);
}
// Auto and Selective sign without a press: the signer has to be told so once, with
// a press it feels itself, and keeps it. Going back to Manual needs none.
static void pressModeTick(){
  static int told = -1;
  if(signingMode == told || !wallet.unlocked || !g0_press_present()) return;
  const bool want = signingMode != 0 /* SIGN_MANUAL */, is = g0_press_free();
  told = signingMode;                                   // asked once a mode and a power-on; a refusal leaves the signer asking every time
  if(want == is) return;
  if(!want){ g0_press_set_free(false); return; }
  G0PressItem it; it.kind = G0_PR_MODE; g0_press_mode_item(it.item);
  if(pressAsk(&it, 1)) g0_press_set_free(true);
}
#ifdef FAVILLA_BENCH_PROBES
// First U375 boards (g0/u3/FIRST_BOARD.md), serial, bench builds only.
//   press pins   20 s: counts the presses of ENTER each chip feels on its own wire. The two must agree.
//   press test   NOSTR, unlocked, signing mode Manual: this chip tries to get a signature with no press (as malware
//                would), then with one, then the same again on the spent press. Signs random bytes, nothing is sent.
static void pressBenchSerial(const String& s){
  if(!g0_press_present()){ Serial.println("[PRESS] this signer has no press rule (STM32G0, or not answering)"); return; }
  if(s.startsWith("press pins")){
    Serial.println("[PRESS] pins: press ENTER as often as you like for 20 s, a quarter second each");
    int mine = 0, its = 0, bad = 0; bool m0 = false, i0 = false; const uint32_t t0 = millis();
    while(millis() - t0 < 20000UL){
      const bool m = digitalRead(BTN1_GPIO) == LOW; const int e = g0_press_enter(); if(e < 0) bad++;
      if(m && !m0) mine++;
      if(e == 1 && !i0) its++;
      m0 = m; if(e >= 0) i0 = e == 1;
      esp_task_wdt_reset(); lastActivity = millis(); delay(5);
    }
    clearButtonPending();
    Serial.printf("[PRESS] pins: main chip %d, signer %d, no answer %d: %s\n", mine, its, bad, mine > 0 && mine == its && !bad ? "PASS" : mine ? "FAIL" : "no press seen, try again");
    return;
  }
  if(!s.startsWith("press test")) { Serial.println("[PRESS] press pins | press test"); return; }
  if(!wallet.unlocked || g0_press_free()){ Serial.println("[PRESS] test: open NOSTR, enter the PIN, and set Settings > Signing to Manual first"); return; }
  uint8_t h[32], sig[64]; esp_fill_random(h, 32); bool ok = true;
  auto step = [&](const char* what, bool want){ const bool got = g0_schnorr_sign(h, sig); const bool good = got == want; ok = ok && good;
    Serial.printf("[PRESS] test: %s: %s - %s\n", what, got ? "signed" : "refused", good ? "right" : "WRONG"); };
  g0_set_press_ask_hook(nullptr);          // no page: the bare signer is what is tested
  g0_press_cancel();                 step("no press, not named", false);
  g0_press_arm1(G0_PR_NOSTR, h);     step("named, no press", false);
  Serial.println("[PRESS] test: now press ENTER once (15 s)");
  g0_press_arm1(G0_PR_NOSTR, h);
  const uint32_t t0 = millis(); bool felt = false;
  while(!felt && millis() - t0 < 15000UL){ felt = g0_press_state() == 2; esp_task_wdt_reset(); lastActivity = millis(); delay(20); }
  if(!felt){ ok = false; Serial.println("[PRESS] test: the signer felt no press - WRONG"); }
  else { step("named and pressed", true); step("the same again, press already spent", false); }
  g0_press_cancel(); g0_set_press_ask_hook(pressAsk); clearButtonPending();
  Serial.printf("[PRESS] test: %s\n", ok ? "PASS" : "FAIL");
}
#else
static void pressBenchSerial(const String&){}
#endif
