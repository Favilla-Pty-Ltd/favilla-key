// key/approval.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// What the owner sees and approves before a Nostr signature.

// ── Approval ───────────────────────────────────────────────────────────────
// ── Nostr sign-request screen — mirrors the PSBT confirm screen ─────────────
// Same layout language: fixed header + footer bands, a scrolled content window
// in between, a scrollbar when content overflows, and DECLINE/ACCEPT pills at
// the bottom. Button model matches PSBT: BTN1 tap = scroll down, BTN1 hold =
// decline, BTN2 = approve, BTN3 = scroll up (handled in the ST_APPROVAL case).
#define APV_HEADER_H  30
#define APV_FOOTER_H  44
#define APV_VIEW_TOP  APV_HEADER_H
#define APV_VIEW_BOT  (240 - APV_FOOTER_H)
#define APV_VIEW_H    (APV_VIEW_BOT - APV_VIEW_TOP)

// Bunker "Connected" confirmation + dissolve into the live status screen.
// Called once when a client completes the NIP-46 connect/ack. Shows the shared
// animated success reveal (ring sweep + tick draw) with the word "Connected",
// then dissolves into dispBunkerStatus() via the backlight: ramp BL down, swap
// the frame to the live screen while dark (no visible hard cut), ramp BL back
// up. The reveal plays exactly once on connect — afterwards the live screen
// repaints only on real state changes, so there is no idle animation burning
// cycles. Total ~1s, then the device is listening and signable.
void bunkerConnectedReveal(){
  // Animated check + "Connected" (shared success component; on-brand with
  // "Unlocked"/"Saved"). Empty msg keeps it clean per the design choice.
  dispSuccessFor("Connected", "", C_GREEN);

  // Backlight dissolve into the live screen. Ramp down fast, render the live
  // bunker screen into the sprite while dark, push it, then ramp back up.
  for(int d=blTargetDuty(); d>=0; d-=64){ ledcWrite(TFT_BL_PIN, d); delay(6); }
  ledcWrite(TFT_BL_PIN, 0);
  dispBunkerStatus();                         // render the live frame while dark
  for(int d=0; d<=blTargetDuty(); d+=48){ ledcWrite(TFT_BL_PIN, d); delay(6); }
  ledcWrite(TFT_BL_PIN, blTargetDuty());
}

// Word-wrap a string into the content column, drawing each line. Returns the
// y after the last line. Lines that fall outside the view window are still
// advanced (cheap) so total content height is measured correctly for scroll.
static int apvDrawWrapped(const char* text, int x, int y, int maxW, int lineH){
  if(!text || !text[0]) return y;
  String word, line;
  const char* p = text;
  auto flush = [&](){
    if(line.length()){ spr.drawString(line.c_str(), x, y); }
    y += lineH; line = "";
  };
  while(*p){
    char c = *p++;
    if(c=='\n'){
      // hard newline
      if(word.length()){ if(line.length()) line += " "; line += word; word=""; }
      flush();
      continue;
    }
    if(c==' '){
      if(word.length()){
        String trial = line.length() ? line + " " + word : word;
        if(spr.textWidth(trial.c_str()) > maxW){ flush(); line = word; }
        else line = trial;
        word = "";
      }
      continue;
    }
    word += c;
    // very long unbroken token: hard-break it
    if(spr.textWidth(word.c_str()) > maxW){
      if(line.length()) flush();
      // break the token across lines
      while(spr.textWidth(word.c_str()) > maxW && word.length() > 1){
        int cut = word.length();
        while(cut>1 && spr.textWidth(word.substring(0,cut).c_str()) > maxW) cut--;
        spr.drawString(word.substring(0,cut).c_str(), x, y); y += lineH;
        word = word.substring(cut);
      }
    }
  }
  if(word.length()){ if(line.length()) line += " "; line += word; }
  if(line.length()) flush();
  return y;
}

void dispApprovalScroll(int scroll){
  spr.fillSprite(C_BG);

  const int x = 12;
  const int contentW = 240 - x - 14;   // leave room for scrollbar
  const int lineH = 16;
  int y = APV_VIEW_TOP + 8 - scroll;

  // 29 Oct 2026 (board S1): what is being signed, large and centred, then
  // the content. Kind in Archivo Bold 28 when it fits, else tracked caps.
  uiTrackLabel("SIGNING", 120, y, C_EB_GREY);
  y += 20;
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  const bool hasSub = approvalSub[0][0] || approvalSub[1][0] || approvalSub[2][0];
  if(spr.textWidth(approvalLine1) <= 216){ spr.drawString(approvalLine1, 120 - spr.textWidth(approvalLine1)/2, y); fEndHard(); y += hasSub ? 36 : 40; }
  else { fEndHard(); char up[48]; uiTrackLabel(uiUpper(approvalLine1, up, sizeof up), 120, y + 4, C_EB_BRASS, 2); y += 28; }

  // 11hb: what the tags do, in the KEY's words, centred above the rule (the
  // event's own text only ever starts below it). "+..." lines are brass.
  if(hasSub){
    fSet(F_BODY);
    for(int i = 0; i < 3; i++){
      if(!approvalSub[i][0]) continue;
      char ln[64]; snprintf(ln, sizeof ln, "%s", approvalSub[i]);
      for(size_t L = strlen(ln); L > 4 && spr.textWidth(ln) > 216; ){ L--; ln[L] = 0; if(L > 3) memcpy(ln + L - 3, "...", 3); }
      spr.setTextColor(ln[0] == '+' ? C_EB_BRASS : C_EB_GREY);
      spr.drawString(ln, 120 - spr.textWidth(ln)/2, y);
      y += 16;
    }
    fEnd();
    y += 6;
  }

  // separator
  spr.drawFastHLine(x, y, contentW, C_EB_LINE); y += 12;

  fSet(F_BODY); spr.setTextColor(C_FG);
  y = apvDrawWrapped(approvalBody, x, y, contentW, lineH);
  fEnd();
  // 11hb: DETAILS, grey, after the text: kind, tag count, every tag.
  if(approvalDetails && approvalDetails[0]){
    y += 14;
    uiTrackLabel("DETAILS", x + uiTrackWidth("DETAILS", 3) / 2, y, C_EB_GREY);
    y += 20;
    fSet(F_BODY); spr.setTextColor(C_EB_GREY);
    y = apvDrawWrapped(approvalDetails, x, y, contentW, lineH);
    fEnd();
  }
  y += 8;

  // record content height for scroll clamping (mirror g_psbt_content_h)
  g_approval_content_h = (y + scroll) - APV_VIEW_TOP;

  // ── Fixed bands on top (mask scrolled content) ──
  spr.fillRect(0, 0, 240, APV_HEADER_H, C_BG);
  uiHeader("SIGN REQUEST", C_EB_BRASS);   // 29 Oct 2026: was red; red is for danger
  spr.fillRect(0, APV_VIEW_BOT, 240, APV_FOOTER_H, C_BG);

  // ── Scrollbar ──
  bool overflow = g_approval_content_h > APV_VIEW_H;
  if(overflow){
    int trackX = 240 - 5, trackY = APV_VIEW_TOP + 2, trackH = APV_VIEW_H - 4;
    spr.fillRoundRect(trackX, trackY, 3, trackH, 1, C_BORDER);
    int maxScroll = g_approval_content_h - APV_VIEW_H;
    if(maxScroll < 1) maxScroll = 1;
    int thumbH = trackH * APV_VIEW_H / g_approval_content_h;
    if(thumbH < 14) thumbH = 14;
    int thumbY = trackY + (trackH - thumbH) * scroll / maxScroll;
    spr.fillRoundRect(trackX, thumbY, 3, thumbH, 1, C_EB_BRASS);
  }

  // ── Footer (29 Oct 2026): HOLD ENTER TO SIGN, BACK declines ──
  // Was DECLINE / ACCEPT pills and a tap of ENTER. Same rule as Bitcoin now.
  uiHoldFooter("HOLD ENTER TO SIGN", overflow ? "BACK declines   DOWN for more" : "BACK declines", 0.0f);

  dispPush();
}

// Hold-to-sign for every Nostr approval screen (29 Oct 2026). `since` is when
// the screen appeared: a press that began before it can't sign. Taps are
// swallowed. Returns true once ENTER has been held 1.5 s.
static unsigned long g_apv_shown_ms = 0;
static bool apvHoldTick(unsigned long since){
  static float last = 0.0f;
  btn2.isPressed();
  float hp = holdSince(btn2, since, 1500);
  if(hp >= 1.0f){ btn2.resetHold(); last = 0.0f; return true; }
  if(hp > 0.0f || last > 0.0f){
    bool more = g_approval_content_h > APV_VIEW_H;
    uiHoldFooter("HOLD ENTER TO SIGN", hp > 0.0f ? "Let go to stop" : (more ? "BACK declines   DOWN for more" : "BACK declines"), hp);
    dispPushRegion(0, 196, 240, 44); last = hp;
  }
  return false;
}
void dispApproval(){
  g_apv_shown_ms = millis();
  dispApprovalScroll(g_approval_scroll);
  pressArmApproval();
}

// 11jg (30 Dec 2026, #182, the owner's ruling): the phone asks to let one more of its
// apps sign (NIP-55). One press of ENTER lets it in; BACK or 60 s does not. The name is
// the phone's word for the app. Returns 1 allowed, 0 declined (or the KEY locked), -1 nobody answered.
int newAppAsk(const char* name, bool web){   // web (11jl, #185): a website, through the browser over USB
  if(dimActive) idleDimWake();
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(web ? "NEW WEBSITE" : "NEW APP", 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full);
  int y = 78;
  if(spr.textWidth(name) > 216){ fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); y = 83; }
  if(spr.textWidth(name) > 216){ fEndHard(); fSet(F_BRAND_B12); y = 88; }
  char cut[chan::MINT_NAME_MAX + 1]; snprintf(cut, sizeof cut, "%s", name);
  for(size_t l = strlen(cut); l > 4 && spr.textWidth(cut) > 216; ){ l--; snprintf(cut + l - 3, 4, "..."); }   // 23 of the widest letters
  name = cut;
  spr.setTextColor(C_EB_INK);
  spr.drawString(name, 120 - spr.textWidth(name) / 2, y);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  const char *l1 = web ? "wants to sign as you." : "wants to sign as you and", *l2 = web ? "It cannot read your messages." : "read your messages.";
  spr.drawString(l1, 120 - spr.textWidth(l1) / 2, 128); spr.drawString(l2, 120 - spr.textWidth(l2) / 2, 146);
  fEndHard();
  uiCornerAnswers("DECLINE", "ALLOW");
  dispPush(); clearButtonPending();
  int got = -1; const uint32_t t0 = millis();
  while(millis() - t0 < 60000UL){
    pumpInputs(); btn3.poll(); btn4.poll(); esp_task_wdt_reset(); lastActivity = millis();
    btn1.isPressed(); btn3.isPressed();
    if(millis() - t0 < 800UL){ clearButtonPending(); continue; }   // a press meant for the page that was up is not an answer
    if(btn4.isPressed() || !wallet.unlocked){ got = 0; break; }
    if(btn2.isPressed()){ got = 1; break; }
    delay(10);
  }
  clearButtonPending();
  return got;
}
