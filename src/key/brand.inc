// key/brand.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Drawing: brand colours, corners, the splash.

// Blend two RGB565 colours, t255 = 0 -> a, 255 -> b.
static inline uint16_t ebMix(uint16_t a, uint16_t b, uint8_t t255){
  uint8_t ar=(a>>11)&0x1F, ag=(a>>5)&0x3F, ab=a&0x1F;
  uint8_t br=(b>>11)&0x1F, bg=(b>>5)&0x3F, bb=b&0x1F;
  uint8_t r=(ar*(255-t255)+br*t255)/255;
  uint8_t g=(ag*(255-t255)+bg*t255)/255;
  uint8_t bl=(ab*(255-t255)+bb*t255)/255;
  return (r<<11)|(g<<5)|bl;
}
// The ember: Manhattan distance from the centre picks the colour.
static inline uint16_t ebTarget(int r, int c){
  int d = abs(r-2) + abs(c-2);
  if(d == 0) return C_EB_INK;
  if(d == 1) return C_EB_BRASS;
  if(d == 2) return (r != 2 && c != 2) ? C_EB_BRASS2 : C_EB_BRASS3;
  return C_EB_CHAR;
}
static inline void ebCell(int r, int c, uint16_t col){
  spr.fillRect(EB_OX + c*(EB_CELL+EB_GAP), EB_OY + r*(EB_CELL+EB_GAP), EB_CELL, EB_CELL, col);
}
// The ember at any size: 5x5 cells of `cell` px with `gap` px between, top-left
// at (x,y). Used by the header lockup (cell 3, gap 1 -> 19 px).
static void ebMarkSmall(int x, int y, int cell, int gap){
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
    uint16_t col = ebTarget(r, c);
    if(col == C_EB_CHAR) continue;   // corners stay panel-black at this size
    spr.fillRect(x + c*(cell+gap), y + r*(cell+gap), cell, cell, col);
  }
}
// The ember going out, cell by cell, for a destructive hold (DELETE KEY).
// 13 lit cells die outside-in - the reverse of the boot draw-on - so the mark
// is extinguished from its edges and the ink core is the last thing left.
// pct 0..1 of the hold. Returns how many cells are out, so the caller can tick
// once per cell. Geometry matches the PIN mark (cell 8, gap 2, 48 px).
__attribute__((unused)) static int ebMarkExtinguish(int ox, int oy, float pct){   // 11hd: no hold uses it now
  // outside-in order: d=2 ring (8 cells) clockwise, then d=1 (4), then centre
  static const int8_t order[EB_HOLD_CELLS][2] = {
    {0,2},{1,3},{2,4},{3,3},{4,2},{3,1},{2,0},{1,1},   // d == 2
    {1,2},{2,3},{3,2},{2,1},                            // d == 1
    {2,2} };                                            // core
  int out = (int)(pct * EB_HOLD_CELLS + 0.0001f); if(out > EB_HOLD_CELLS) out = EB_HOLD_CELLS;
  bool dead[5][5] = {};
  for(int i = 0; i < out; i++) dead[order[i][0]][order[i][1]] = true;
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
    uint16_t col = ebTarget(r, c);
    if(dead[r][c]) col = C_EB_CHAR;
    spr.fillRect(ox + c*10, oy + r*10, 8, 8, col);
  }
  return out;
}
// ── Brand header (5 Oct 2026) ────────────────────────────────────────────────
// 28 px strip: small ember (19 px) + "FAVILLA" (Archivo 700 12, ink) + "KEY"
// (Archivo 300 12, brass, tracked 2 px) on the left; an optional right-aligned
// mono label (the door: NOSTR / BTC) in grey; charcoal rule under it. Replaces
// the coloured-dot uiHeader on the main menu first; other screens follow.
static void uiBrandHeader(const char* right){
  spr.fillRect(0, 0, 240, HEADER_H, C_BG);   // no rule: spacing separates, lines are noise on 240 px
  ebMarkSmall(10, 4, 3, 1);
  int x = 36;
  fSet(F_BRAND_B12); spr.setTextColor(C_EB_INK);
  spr.drawString("FAVILLA", x, 8);
  x += spr.textWidth("FAVILLA") + 4;
  fSet(F_BRAND_L12); spr.setTextColor(C_EB_BRASS);
  for(const char* q = "KEY"; *q; q++){ char ch[2] = {*q, 0}; spr.drawString(ch, x, 8); x += spr.textWidth(ch) + 2; }
  if(right && *right){
    fSet(F_MONO); spr.setTextColor(C_EB_GREY);
    int w = spr.textWidth(right);
    spr.drawString(right, 230 - w, 8);
  }
  fEnd();
}
// Tracked caps label, centred on cx (Archivo 700 14, +1 px tracking).
// ── Page-language helpers (29 Oct 2026) ─────────────────────────────────────
// The Emberwill pages' vocabulary, shared by the rest of the device:
//   uiTrackLabel  tracked caps (Archivo Bold 12, +3 px), centred on cx
//   uiHoldFooter  the "HOLD ENTER TO ..." band at the bottom of an action
//                 screen: tracked label, a progress underline that fills while
//                 ENTER is held, and one grey line saying how to decline.
//                 Draws y 196..239; push it alone with dispPushRegion(0,196,240,44).
//   holdSince     hold progress that ignores a press begun before `since`, so
//                 a press carried in from the previous screen can't act.
static int uiTrackWidth(const char* t, int track){
  fSet(F_BRAND_B12); int w = 0;
  for(const char* q = t; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + track; }
  return w > 0 ? w - track : 0;
}
// 11cv (Josh, 22 Nov 2026): "less is more". A consent screen's two answers sit
// in the bottom corners over their buttons: BACK is bottom-left, ENTER
// bottom-right. Decline grey, accept brass, tracked caps, nothing else.
static void uiCornerAnswers(const char* decline, const char* accept){
  fSet(F_BRAND_B12);
  int x = 12;
  spr.setTextColor(C_EB_GREY);
  if(decline) for(const char* q = decline; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 216); x += spr.textWidth(c) + 3; }
  int w = 0; for(const char* q = accept; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + 3; } w -= 3;
  x = 228 - w; spr.setTextColor(C_EB_BRASS);
  for(const char* q = accept; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 216); x += spr.textWidth(c) + 3; }
  fEnd();
}
// 11er (Josh, 25 Nov 2026): the top buttons' words, in their corners (UP top-left,
// DOWN top-right), grey, on the same 12 px margin as the bottom ones. Either may be null.
static void uiCornerTop(const char* left, const char* right){
  fSet(F_BRAND_B12); spr.setTextColor(C_EB_GREY);
  if(left){ int x = 12; for(const char* q = left; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 16); x += spr.textWidth(c) + 3; } }
  if(right){ int w = 0; for(const char* q = right; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + 3; } w -= 3;
    int x = 228 - w; for(const char* q = right; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 16); x += spr.textWidth(c) + 3; } }
  fEnd();
}
static void uiTrackLabel(const char* t, int cx, int y, uint16_t col, int track){
  // 11cz (Josh, 22 Nov 2026: "so many places not doing the button text thing"):
  // the old two-line footers become corner words everywhere, at the source.
  // A centred "ENTER TO X" / "ENTER FOR X" / "ENTER: X" / "HOLD ENTER TO X" on
  // the footer line (y 190-199) draws as X (HOLD TO X) in ENTER's corner,
  // bottom-right; a "BACK TO X" / "BACK: X" on the bottom line (y 210-220) as X
  // in BACK's corner, bottom-left. Colours as the caller gave them.
  if(cx == 120){
    char b[40]; const char* r = nullptr; const char* l = nullptr;
    if(y >= 190 && y <= 199){
      if(!strncmp(t, "ENTER TO ", 9)) r = t + 9;
      else if(!strncmp(t, "ENTER FOR ", 10)) r = t + 10;
      else if(!strncmp(t, "ENTER: ", 7)) r = t + 7;
      else if(!strncmp(t, "HOLD ENTER TO ", 14)){ snprintf(b, sizeof b, "HOLD TO %s", t + 14); r = b; }
    } else if(y >= 210 && y <= 220){
      if(!strncmp(t, "BACK TO ", 8)) l = t + 8;
      else if(!strncmp(t, "BACK: ", 6)) l = t + 6;
      if(l){ snprintf(b, sizeof b, "%s", l); size_t L = strlen(b);
        if(L > 3 && !strcmp(b + L - 3, " IT")) b[L - 3] = 0; else if(L > 5 && !strcmp(b + L - 5, " THEM")) b[L - 5] = 0;   // KEEP IT / KEEP THEM -> KEEP
        l = b; }
    }
    if(r || l){
      fSet(F_BRAND_B12); spr.setTextColor(col);
      const char* s = r ? r : l; int w = 0;
      for(const char* q = s; *q; q++){ char c[2] = {*q, 0}; w += spr.textWidth(c) + 3; } w -= 3;
      int x = r ? 228 - w : 12;
      for(const char* q = s; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, 216); x += spr.textWidth(c) + 3; }
      return;
    }
  }
  int x = cx - uiTrackWidth(t, track) / 2;
  fSet(F_BRAND_B12); spr.setTextColor(col);
  for(const char* q = t; *q; q++){ char c[2] = {*q, 0}; spr.drawString(c, x, y); x += spr.textWidth(c) + track; }
}
static void uiHoldFooter(const char* action, const char* sub, float p, uint16_t col){
  spr.fillRect(0, 196, 240, 44, C_BG);
  uiTrackLabel(action, 120, 202, col);
  int w = uiTrackWidth(action, 3), x0 = 120 - w / 2;
  if(p < 0) p = 0;
  if(p > 1) p = 1;
  spr.fillRect(x0, 218, w, 2, C_EB_LINE);
  if(p > 0) spr.fillRect(x0, 218, (int)(w * p), 2, col);
  if(sub && *sub){ fSet(F_SMALL); spr.setTextColor(C_EB_GREY); fDrawCentre(sub, 120, 225); }
}
// 11hd (Josh, 30 Nov 2026: "i just want that bar animation smooth as butter"):
// every hold on the KEY is this bar now; the ember is no longer a hold meter.
// The screen is drawn once (its footer included, empty bar) and pushed whole;
// after that a hold sends only the bar's two rows, each time it grows by a
// pixel (about 0.3 ms over SPI, so it keeps up with the loop), and the footer
// band (44 rows) only when the hold starts or stops, for the line under it.
// An idle screen sends nothing. [HOLD] reports what was sent.
static void holdBarBegin(HoldBar& h, const char* action, uint16_t col){
  h = { action, col, 0, false, millis(), 0, 0, 0, 0, 0 };
}
// The caller has just drawn and pushed the whole screen, footer at 0.
static void holdBarDrawn(HoldBar& h){ h.fulls++; h.lastFill = 0; if(h.lastHeld && h.heldAt){ h.heldMs += millis() - h.heldAt; h.heldAt = 0; } h.lastHeld = false; }
static void holdBarTick(HoldBar& h, float p, const char* sub, const char* heldSub){
  if(p < 0) p = 0;
  if(p > 1) p = 1;
  const bool held = p > 0;
  const int w = uiTrackWidth(h.action, 3), x0 = 120 - w / 2, fill = (int)(w * p);
  if(held != h.lastHeld){
    if(held) h.heldAt = millis(); else if(h.heldAt){ h.heldMs += millis() - h.heldAt; h.heldAt = 0; }
    uiHoldFooter(h.action, held ? heldSub : sub, p, h.col);
    dispPushRegion(0, 196, 240, 44);
  } else if(fill != h.lastFill){
    spr.fillRect(x0, 218, w, 2, C_EB_LINE);
    if(fill > 0) spr.fillRect(x0, 218, fill, 2, h.col);
    dispPushRegion(x0, 218, w, 2);
  } else return;
  h.pushes++; if(held) h.heldPushes++;
  h.lastHeld = held; h.lastFill = fill;
}
static void holdBarLog(HoldBar& h, const char* what, const char* how){
  if(h.heldAt){ h.heldMs += millis() - h.heldAt; h.heldAt = 0; }
  const unsigned long fps = h.heldMs ? (unsigned long)((uint64_t)h.heldPushes * 1000 / h.heldMs) : 0;
  LOG_BOOT("[HOLD] %s %s: up %lu ms, %lu whole screen%s, %lu bar pushes (%lu while held over %lu ms, %lu a second)\n",
           what, how, (unsigned long)(millis() - h.shownAt), (unsigned long)h.fulls, h.fulls == 1 ? "" : "s",
           (unsigned long)h.pushes, (unsigned long)h.heldPushes, (unsigned long)h.heldMs, fps);
}
// ENTER + BACK held on a PIN screen (buttons.inc says what for). 11jd: the page comes up
// as soon as both are down and the bar fills, as on every other hold; it used to show
// nothing until the buttons were let go. Let go early and the PIN screen comes back.
// 11je: it fades in and out as the doors do (blHandoffFadeOut: 0.15 s down, and the next
// page pushed comes up by itself), instead of cutting.
#define VERIFY_SHOW_MS 100
#define VERIFY_HOLD_MS 850
static void verifyFade(){ for(int i = 0; g_blFadeOutBusy && i < 60; i++) delay(5); blHandoffFadeOut(); }   // never two ramps at once
static void blitA4(const uint8_t* a4, int w, int h, int rowBytes, int cx, int cy, uint16_t fg, uint16_t bg);
static void verifyHoldIcon(float p){
  spr.fillRect(100, 104, 40, 40, C_BG);
  blitA4(MENU_ICON_32_VERIFY, 32, 32, 16, 120, 124, ebMix(C_EB_GREY, C_EB_BRASS, (uint8_t)(255 * p)), C_BG);
}
static bool pinVerifyChord(){
  static unsigned long t0 = 0;
  if(btn2.stable != LOW || btn4.stable != LOW){ t0 = 0; return false; }
  btn2.pending = false; btn4.pending = false;       // neither press is a digit action
  if(!t0) t0 = millis();
  if(millis() - t0 < VERIFY_SHOW_MS) return false;  // deliberate, not a fumbled double press
  t0 = 0;
  verifyFade();
  if(btn2.stable != LOW || btn4.stable != LOW){ clearButtonPending(); return true; }   // let go in the fade: the PIN comes back up
  spr.fillSprite(C_BG);
  uiTrackLabel("VERIFY DEVICE", 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  { const char* q = "Is it genuine?"; spr.drawString(q, 120 - spr.textWidth(q)/2, 48); } fEndHard();
  verifyHoldIcon(0);
  HoldBar hb; holdBarBegin(hb, "KEEP HOLDING", C_EB_BRASS); uiHoldFooter(hb.action, "", 0, hb.col);
  dispPush(); holdBarDrawn(hb);
  const unsigned long from = millis(); int step = 0; bool full = false;
  while(btn2.stable == LOW && btn4.stable == LOW){
    const float p = (float)(millis() - from) / VERIFY_HOLD_MS;
    if(p >= 1.0f){ holdBarTick(hb, 1.0f, "", ""); full = true; break; }
    holdBarTick(hb, p, "", "");
    if((int)(p * 12) != step){ step = (int)(p * 12); verifyHoldIcon(p); dispPushRegion(100, 104, 40, 40); }
    btn2.poll(); btn4.poll(); esp_task_wdt_reset(); delay(4);
  }
  clearButtonPending();                             // still held: neither counts again until it is let go
  if(full){
    verifyHoldIcon(1.0f); dispPushRegion(100, 104, 40, 40);
    LOG_BOOT("[PIN] verify-device chord -> attestation flow\n");
    verifyFade();
    runAttestFlow();
  }
  drainButtonsAfterTransition();
  verifyFade();
  clearButtonPending();
  return true;                                      // the caller draws its PIN screen again
}
static void uiBrandLabel(const char* s, int cx, int y, uint16_t col){
  fSet(F_BRAND_B14); spr.setTextColor(col);
  int w = 0;
  // 11gb: a lone space measures 0 px at this size (as uiHeader, 11cf): 5 px.
  auto adv = [](char c){ if(c == ' ') return 5; char ch[2] = {c, 0}; return (int)spr.textWidth(ch) + 1; };
  for(const char* q = s; *q; q++) w += adv(*q);
  int x = cx - (w - 1) / 2;
  for(const char* q = s; *q; q++){ if(*q != ' '){ char ch[2] = {*q, 0}; spr.drawString(ch, x, y); } x += adv(*q); }
  fEnd();
}
// One 2x2 grid tile, the way every grid on the device draws it (main menu,
// Settings): black, hairline frame; the SELECTED tile carries its accent as
// frame + a low-alpha wash + ink label, idle tiles grey. Returns the fill so
// the caller can blend its icon against it; icon centre is (*icx,*icy).
static inline uint16_t uiTileBg(uint16_t accent){ return g_uiTint ? ebMix(C_BG, accent, 28) : C_BG; }   // 16 Dec 2026: TILE TINT
static uint16_t uiGridTile(int x, int y, int w, int h, bool sel, uint16_t accent, const char* label, int* icx, int* icy){
  uint16_t bg = sel ? uiTileBg(accent) : C_BG;
  spr.fillRoundRect(x, y, w, h, 8, bg);
  spr.drawRoundRect(x, y, w, h, 8, sel ? accent : C_EB_LINE);
  *icx = x + w/2; *icy = y + h/2 - 12;
  uiBrandLabel(label, *icx, y + h - 26, sel ? C_EB_INK : C_EB_GREY);
  return bg;
}
// Entropy Ember LIST card (7 Oct 2026): the runNostrMenu row, made shared so
// every stacked-choice screen (onboarding, passphrase, Bitcoin door) is the
// same object. Black card, 8 px radius, hairline C_EB_LINE; the selected row
// gets the accent frame + a 28 % wash; name in tracked caps (ink / grey),
// description in F_BODY (muted / grey). Icons are the caller's: draw them at
// the left in `sel ? accent : C_EB_GREY` on the returned background.
// nameCol overrides the name colour (explainer cards that are all "selected").
// Card names are tracked caps; settings pickers hand over mixed-case names.
static const char* uiUpper(const char* s, char* buf, size_t n){
  size_t i = 0; for(; s[i] && i + 1 < n; i++) buf[i] = (s[i] >= 'a' && s[i] <= 'z') ? s[i] - 32 : s[i];
  buf[i] = 0; return buf;
}
static uint16_t uiListCard(int x, int y, int w, int h, bool sel, uint16_t accent,
                           const char* name, const char* desc, int textX, uint16_t nameCol = 0){
  // 11cz: drawn as a row (the plain-rows language): no box, no fill; the
  // selected row a brass bar at its left edge, a hairline under every row.
  const uint16_t bg = C_BG;
  spr.fillRect(x, y, w, h, C_BG);
  if(sel) spr.fillRect(x, y + 6, 2, h - 12, accent);
  spr.drawFastHLine(x + 10, y + h + 1, w - 10, C_EB_LINE);
  bool hasDesc = desc && *desc;
  // Name (14 px caps) + 10 px gap + desc (12 px) = 36 px block, centred in the card.
  int nameY = hasDesc ? y + (h - 37) / 2 : y + h/2 - 7;
  fSet(F_BRAND_B14); spr.setTextColor(nameCol ? nameCol : (sel ? C_EB_INK : C_EB_GREY));
  { int tx = textX; for(const char* q = name; *q; q++){ if(*q == ' '){ tx += 5; continue; } char cs[2] = {*q, 0}; spr.drawString(cs, tx, nameY); tx += spr.textWidth(cs) + 1; } }   // 11gb: a space is 5 px (it measured 0, as uiHeader 11cf)
  fEnd();
  if(hasDesc){ fSet(F_BODY); spr.setTextColor(sel ? C_MUTED : C_EB_GREY); spr.drawString(desc, textX, nameY + 21); fEnd(); }
  return bg;
}
// ── 11cy (Josh, 22 Nov 2026: "do 3"): plain rows ────────────────────────────
// Every menu as rows instead of cards: up to five at a time, the name on the
// left (Archivo Bold 14, a space 5 px), the status on the right (Archivo 13)
// when it fits beside the name, hairlines between rows. The selected row: a
// brass bar at the left edge, the name in ink, its status in brass; when its
// status is too long for the row it shows as one line under the list instead.
// The answers sit in the corners (BACK bottom-left, ENTER bottom-right).
// off is the caller's scroll position (kept between draws).
static const char* g_rowsYes = "OPEN";   // ebCardChoice says CHOOSE
static void uiRows(const char* title, const char* const* names, const char* const* vals, int n, int sel, int& off,
                   const char* no = "LEAVE", int checkIdx = -1, int dangerIdx = -1, bool titleDone = false,
                   const uint8_t* icons = nullptr){   // 26 Dec 2026: an icon a row (enum MenuIcon), the words beside it
  // 11db (Josh, 22 Nov 2026: "the double line looks best, the hint in the
  // second line, do that for everything"): two-line rows, the name and its
  // line under it, three in view (uiListCard's row form), the corners below.
  if(!titleDone){ spr.fillSprite(C_BG); uiTrackLabel(title, 120, 14, C_EB_BRASS); }
  const int VIS = 3, Y0 = 44, PITCH = 48, CH = 44;
  if(n <= VIS) off = 0;
  else { if(sel < off) off = sel; if(sel >= off + VIS) off = sel - VIS + 1; if(off > n - VIS) off = n - VIS; if(off < 0) off = 0; }
  for(int r = 0; r < VIS && off + r < n; r++){
    const int i = off + r, y = Y0 + r * PITCH; const bool a = (i == sel), danger = (i == dangerIdx);
    // 11go (28 Nov 2026, Josh): names in tracked caps, as the NOSTR page and the
    // other caps lists. A name whose caps would run into the tick or the scroll
    // bar keeps the case it was given.
    char up[48]; const char* nm = names[i];
    { uiUpper(names[i], up, sizeof up);
      fSet(F_BRAND_B14); int w = 0; for(const char* q = up; *q; q++){ if(*q == ' '){ w += 5; continue; } char cs[2] = {*q, 0}; w += spr.textWidth(cs) + 1; } fEnd();
      if(w <= (i == checkIdx ? 176 : 204) && strlen(names[i]) < sizeof up) nm = up; }
    const char* val = vals ? vals[i] : nullptr; char vb[52];
    if(icons){
      // The words start at 60 and stop short of the scroll bar. A name too long for that (a wallet's own)
      // keeps the case it was given, and is cut if that is still too long; so is the line under it.
      const int room = i == checkIdx ? 140 : 172;
      fSet(F_BRAND_B14);
      snprintf(up, sizeof up - 2, "%s", names[i]);
      { char caps[46]; uiUpper(up, caps, sizeof caps); if(uiCapsWidth(caps, 1, 5) <= room) snprintf(up, sizeof up, "%s", caps); else uiFitCaps(up, 1, 5, room); }
      nm = up;
      if(val){ snprintf(vb, sizeof vb - 2, "%s", val); fSet(F_BODY); size_t n = strlen(vb);
        if(spr.textWidth(vb) > 172) while(n > 1){ n--; vb[n] = '.'; vb[n+1] = '.'; vb[n+2] = 0; if(spr.textWidth(vb) <= 172) break; }
        val = vb; }
      fEnd();
    }
    uiListCard(12, y, 216, CH, a, danger ? C_RED : C_EB_BRASS, nm, val, icons ? 60 : 24,
               danger ? (a ? C_RED : ebMix(C_BG, C_RED, 150)) : 0);
    if(icons) uiMenuIcon(icons[i], 35, y + CH / 2, danger ? (a ? C_RED : ebMix(C_BG, C_RED, 150)) : a ? C_EB_BRASS : C_EB_GREY, false);
    if(i == checkIdx){ const uint16_t cc = a ? C_EB_BRASS : C_EB_GREY; const int cx = 210, cy = y + CH / 2;
      spr.drawWideLine(cx - 5, cy - 1, cx - 1, cy + 4, 3, cc); spr.drawWideLine(cx - 1, cy + 4, cx + 7, cy - 7, 3, cc); }
  }
  if(n > VIS){ const int TX = 236, TY = Y0 + 2, TH = VIS * PITCH - 6; int thumb = TH * VIS / n; if(thumb < 8) thumb = 8;
    int ty = TY + (TH - thumb) * off / (n - VIS); spr.drawFastVLine(TX, TY, TH, C_EB_LINE); spr.fillRect(TX - 1, ty, 3, thumb, C_EB_BRASS); }
  uiCornerAnswers(no, g_rowsYes);
}
// Title header for sub-screens (5 Oct 2026): small ember + tracked caps title
// in the section's accent. Replaces the coloured-dot uiHeader where adopted.
static void uiTitleHeader(const char* title, uint16_t accent){ uiHeader(title, accent); }   // same thing now
// Wordmark + version at a given alpha (255 = full). FAVILLA in F_DISPLAY
// (Archivo Bold), KEY in F_DISPLAY_LT (Archivo Light) drawn glyph by glyph so
// it carries the brand's 0.18 em tracking (TFT_eSPI has no letter-spacing).
// Draw the brand wordmark centred at y, returns its total width. Used by the
// boot splash, dispBoot() and the first-run welcome so there is one wordmark.
static int ebDrawWordmark(int y, uint8_t alpha){
  static const char* KEY = "KEY";
  fSet(F_DISPLAY);
  int wF = spr.textWidth("FAVILLA");
  fSet(F_DISPLAY_LT);
  int wK = 0;
  for(const char* p = KEY; *p; p++){ char ch[2] = {*p, 0}; wK += spr.textWidth(ch); if(p[1]) wK += EB_KEY_TRACK; }
  int total = wF + EB_WORD_GAP + wK;
  if(alpha == 0){ fEnd(); return total; }
  int x = (240 - total) / 2;
  fSet(F_DISPLAY);
  spr.setTextColor(ebMix(C_BG, C_EB_INK, alpha));
  spr.drawString("FAVILLA", x, y);
  x += wF + EB_WORD_GAP;
  fSet(F_DISPLAY_LT);
  spr.setTextColor(ebMix(C_BG, C_EB_BRASS, alpha));
  for(const char* p = KEY; *p; p++){ char ch[2] = {*p, 0}; spr.drawString(ch, x, y); x += spr.textWidth(ch) + EB_KEY_TRACK; }
  fEnd();
  return total;
}
// v19 (13 Nov 2026, docs/DOOR_KEY_RULE.md section 5): the G0's readout lock, from
// SELFTEST byte 26 (0 = an older G0 that does not say). A production KEY is
// locked at RDP level 2 on the Forge; anything else is a development or audit unit.
static uint8_t g_g0Rdp = 0;
// 16 Dec 2026: the red "DEV UNIT" banner left the splash and the Device header;
// Settings > Device > About says it (0xAA unlocked, else level 1).
static bool devUnitUnlocked(){ return g_g0Rdp != 0 && g_g0Rdp != 0xCC; }
static void ebWordmark(uint8_t alpha){
  if(alpha == 0) return;
  ebDrawWordmark(EB_WORDMARK_Y, alpha);
  // 16 Dec 2026 (Josh): the splash is the mark alone. The drop and the dev-unit
  // warning moved to Settings > Device > About (dispAbout).
}

// Splash-fade lifecycle. bootSplashActive is set true by dispBootKeyAnimation()
// when it finishes the draw-on (so the fade takes over in loop()); cleared once
// the fade completes. bootSplashFadeStart delays the fade start so the finished
// mark sits for a beat before dissolving.
bool bootSplashActive = false;
static unsigned long bootSplashFadeStart = 0;
static const unsigned long BK_HOLD_MS = 400;   // beat on the finished mark
static const unsigned long BK_FADE_MS = 700;   // dissolve duration
void tickBootSplashFade();

// Paint the COMPLETED ember + wordmark at a given alpha (255 = full, 0 = gone).
// Owns the whole sprite. Name kept from the key era: tickBootSplashFade() and
// the draw-on hand-off both call it.
static void paintBootKeyFrame(uint8_t alpha){
  spr.fillSprite(C_BG);
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++) ebCell(r, c, ebMix(C_BG, ebTarget(r, c), alpha));
  ebWordmark(alpha);
}

// Non-blocking fade tick, called from the top of loop() while bootSplashActive.
// Holds the finished ember for BK_HOLD_MS, then fades it to BG over BK_FADE_MS.
// Returns with bootSplashActive=false once done; loop() then proceeds to paint
// the first real screen.
void tickBootSplashFade(){
  if(!bootSplashActive) return;
  unsigned long now = millis();
  if(bootSplashFadeStart == 0){
    bootSplashFadeStart = now;            // first tick — start the hold timer
  }
  unsigned long elapsed = now - bootSplashFadeStart;
  if(elapsed < BK_HOLD_MS){
    return;                               // holding on the finished key
  }
  unsigned long fadeT = elapsed - BK_HOLD_MS;
  if(fadeT >= BK_FADE_MS){
    // Done — clear to BG so the first real screen paints onto black.
    spr.fillSprite(C_BG);
    DISP_LOCK(); spr.pushSprite(0,0); DISP_UNLOCK();
    bootSplashActive = false;
    return;
  }
  // Smoothstep alpha 255→0 across the fade.
  float p = (float)fadeT / (float)BK_FADE_MS;
  float eased = p * p * (3.0f - 2.0f * p);
  uint8_t alpha = (uint8_t)((1.0f - eased) * 255.0f);
  paintBootKeyFrame(alpha);
  DISP_LOCK(); spr.pushSprite(0,0); DISP_UNLOCK();
}

void dispBootKeyAnimation(){
  // ── Entropy Ember draw-on ──
  // Timeline (ms). Cold boot runs the full sequence (~1.8 s, then the
  // 400 ms hold + 700 ms fade in loop()). A wake from deep sleep runs the
  // short form (~1.3 s): same shape, the flash lands where the wake
  // "beep beep" already played, and the user is back on the menu quickly.
  // 11dt (Josh, 23 Nov 2026): cold boot tightened from 2.9 s to 1.8 s. It
  // blocks start-up (the SE and G0 checks wait behind it), so it was 1.1 s of
  // dead time on every power-on. Same sequence, same proportions.
  const bool  shortForm = g_wakeFromSleep;
  const uint32_t T_NOISE      = shortForm ?  250 :  500;   // pure noise until here
  const uint32_t T_SETTLE_END = shortForm ?  700 : 1100;   // last outer cell locks by here
  const uint32_t T_CENTRE     = shortForm ?  750 : 1150;   // centre cell lights
  const uint32_t T_FLASH      = shortForm ?  850 : 1300;   // white wave starts
  const uint32_t T_FLASH_DUR  = shortForm ?  400 :  450;
  const uint32_t T_WM         = shortForm ?  900 : 1350;   // wordmark fade-in
  const uint32_t T_WM_END     = shortForm ? 1200 : 1750;
  const uint32_t T_END        = shortForm ? 1300 : 1800;

  // Per-cell lock time: outer ring first, inner later, with jitter so no two
  // boots look alike (esp_random, hardware RNG). Centre is fixed.
  uint32_t lockAt[5][5];
  uint16_t cur[5][5];
  const uint32_t settleSpan = T_SETTLE_END - T_NOISE;
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
    int d = abs(r-2) + abs(c-2);
    if(d == 0) lockAt[r][c] = T_CENTRE;
    else       lockAt[r][c] = T_NOISE + (uint32_t)((4 - d) * (settleSpan / 4)) + (esp_random() % (settleSpan / 3 + 1));
    cur[r][c] = EB_NOISE[esp_random() & 7];
  }

  uint32_t start = millis(), lastFlicker = 0;
  while(true){
    uint32_t t = millis() - start;
    if(t > T_END) break;
    bool flickerStep = (t - lastFlicker) >= 50; if(flickerStep) lastFlicker = t;
    // noise slows as the settle progresses: probability of a cell changing
    // per 50 ms step falls from 100% to 30%
    float slow = (t <= T_NOISE) ? 0.0f : (t >= T_SETTLE_END ? 1.0f : (float)(t - T_NOISE) / (float)settleSpan);
    uint32_t keepPct = (uint32_t)(70.0f * slow);          // 0..70 % chance to KEEP the old colour

    spr.fillSprite(C_BG);
    for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
      uint16_t col;
      if(t >= lockAt[r][c]){
        col = ebTarget(r, c);
        if(t >= T_FLASH && t < T_FLASH + T_FLASH_DUR){
          // white wave rolling outward from the centre, fading as it goes
          float ft   = (float)(t - T_FLASH) / (float)T_FLASH_DUR;
          float wave = ft * 3.2f;
          float dd   = sqrtf((float)((r-2)*(r-2) + (c-2)*(c-2)));
          float g    = expf(-((dd - wave) * (dd - wave)) / 0.35f);
          float k    = 0.85f * g * (1.0f - 0.35f * ft);
          if(k > 0.004f) col = ebMix(col, C_EB_INK, (uint8_t)(k * 255.0f));
        }
      } else {
        if(flickerStep && (esp_random() % 100) >= keepPct)
          cur[r][c] = ((esp_random() % 100) < 4) ? C_EB_BRASS : EB_NOISE[esp_random() & 7];
        col = cur[r][c];
      }
      ebCell(r, c, col);
    }
    // wordmark fades in under the mark
    uint8_t wm = 0;
    if(t >= T_WM_END) wm = 255;
    else if(t > T_WM)  wm = (uint8_t)(255UL * (t - T_WM) / (T_WM_END - T_WM));
    ebWordmark(wm);

    dispPush();
    esp_task_wdt_reset();
    delay(16);
  }

  // ── Hand off to the non-blocking hold + fade in loop() (unchanged) ──
  paintBootKeyFrame(255);          // clean completed frame
  dispPush();
  bootSplashActive = true;
  bootSplashFadeStart = 0;          // tickBootSplashFade arms its timer on first call
}

// ── Mode splash ────────────────────────────────────────────────────────────
void showModeSplash(int mode, const char* subtitle){
  spr.fillSprite(C_BG);
  uint16_t col=modeColor(mode);
  // Header with the mode's accent dot — no full-height left bar.
  uiNoHeader();   // 16 Dec 2026: the mode name is the hero; everything up 6 px
  // Mode name as the hero, centred and large in its colour.
  fSet(F_TITLE); spr.setTextColor(col);
  fDrawCentre(modeName(mode), 120, 64); fEnd();
  // One-line description.
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre(modeDesc(mode), 120, 100); fEnd();
  // Divider, then the status subtitle ("Starting...", etc.).
  uiRule(134, C_VDIM);
  fSet(F_BODY); spr.setTextColor(col);
  fDrawCentre(subtitle, 120, 150); fEnd();
  dispPush();
}

// ── Mode selection ─────────────────────────────────────────────────────────
// Returns one of MODE_AUTO / MODE_NETWORK / MODE_HOTSPOT / MODE_OFFLINE.
// Display order: Auto first (recommended default), then Network, Hotspot,
// Offline. Returned value is mapped from screen-position index to the
// actual MODE_* constant before returning so the caller doesn't need to
// know the layout order.
// allowBack: when true, BTN4 cancels and returns -1 (caller treats as "no
// change"). Defaults false for the mandatory first-boot / post-WiFi-setup
// callers, where a mode MUST be committed and there's nothing to go back to.
// ── Two-door Select-Mode screen ─────────────────────────────────────────────
// Cold-boot fork: NOSTR (online, Nostr identity + watch-only BTC) or BTC
// (offline air-gapped spending). Returns DOOR_NOSTR or DOOR_BTC. Mirrors
// runModeSelection's button model (btn1 down, btn3 up, btn2 enter). No BACK —
// on a cold boot with a wallet, a door MUST be chosen to proceed.
// The logo blitters are defined further down (baked A4 masks); declared here
// so the select-mode cards can use the SAME artwork as the main-menu tiles.
void drawNostrLogo(int cx, int cy, uint16_t col, uint16_t bg);
void drawBtcLogo(int cx, int cy, uint16_t col, uint16_t bg);
// 9 Nov 2026 (11n, Josh): the PASSKEY door is now the VAULT door (passkeys,
// passwords and one-time codes live behind it).
// 19 Nov 2026 (11bp, Josh): the card icon is the Favilla Vault mark: a shield
// with the Entropy Ember cells cut out of it (favilla-vault-icon.svg, our own
// art). Rendered from the SVG at 10x and box-filtered to 44x44 (viewBox
// cropped to 2..62 so the shield is 43 px tall, the height of the NOSTR and
// BITCOIN masks), quantised to 4-bit alpha, two pixels per byte.
#define PASSKEY_ICON_W 44
#define PASSKEY_ICON_H 44
#define PASSKEY_ICON_ROWBYTES 22
static const uint8_t PASSKEY_ICON_A4[968] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27,
  0xCF, 0xFC, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x03, 0x7C, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0xDF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFD, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x8D, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xD8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x38, 0xDF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFD,
  0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2D, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xD2, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0x88, 0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00,
  0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00, 0x00, 0xEF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
  0x00, 0x00, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00, 0x00, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3,
  0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x55, 0x55, 0xEF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xEC,
  0xCC, 0xDF, 0xCC, 0xCC, 0xFD, 0xCC, 0xCE, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00,
  0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x3E, 0x00, 0x00, 0xE3, 0x00, 0x0A, 0xFF, 0xFF, 0xFF,
  0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x3E, 0x00, 0x00,
  0xE3, 0x00, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF,
  0xFF, 0xA0, 0x00, 0x3E, 0x00, 0x00, 0xE3, 0x00, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00,
  0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xA1, 0x11, 0x4E, 0x11, 0x11, 0xE4, 0x11, 0x1A, 0xFF,
  0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF,
  0xF7, 0x22, 0x28, 0xB2, 0x22, 0x5F, 0xFF, 0xFF, 0xF5, 0x22, 0x2B, 0x82, 0x22, 0x7F, 0xFF, 0xF3,
  0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xF6, 0x00, 0x08, 0xA0, 0x00, 0x3F, 0xFF, 0xFF, 0xF3, 0x00,
  0x0A, 0x80, 0x00, 0x6F, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xF6, 0x00, 0x08, 0xA0,
  0x00, 0x3F, 0xFF, 0xFF, 0xF3, 0x00, 0x0A, 0x80, 0x00, 0x6F, 0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00,
  0x3F, 0xFF, 0xF6, 0x00, 0x08, 0xA0, 0x00, 0x3F, 0xFF, 0xFF, 0xF3, 0x00, 0x0A, 0x80, 0x00, 0x6F,
  0xFF, 0xF3, 0x00, 0x00, 0x00, 0x00, 0x2F, 0xFF, 0xFD, 0xCC, 0xCD, 0xEC, 0xCC, 0xCF, 0xFF, 0xFF,
  0xFC, 0xCC, 0xCE, 0xDC, 0xCC, 0xDF, 0xFF, 0xF2, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xFF, 0xFF, 0xFF,
  0xFF, 0xC6, 0x66, 0x8E, 0x66, 0x66, 0xE8, 0x66, 0x6C, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0, 0x00, 0x00,
  0x00, 0x00, 0x0D, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x3E, 0x00, 0x00, 0xE3, 0x00, 0x0A, 0xFF,
  0xFF, 0xFF, 0xFF, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x3E,
  0x00, 0x00, 0xE3, 0x00, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x06, 0xFF,
  0xFF, 0xFF, 0xFF, 0xA0, 0x00, 0x3E, 0x00, 0x00, 0xE3, 0x00, 0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0x60,
  0x00, 0x00, 0x00, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x77, 0x9F, 0x77, 0x77, 0xF9, 0x77,
  0x7C, 0xFF, 0xFF, 0xFF, 0xFF, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xAA, 0xAA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFB, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x4F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00, 0x00, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xF4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00, 0x00,
  0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFE, 0x00, 0x00, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x30, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x9F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x33, 0x33, 0xEF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xF9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x02, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x20, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3E, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xE3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xEF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x3D, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xD3, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFB, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x07, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2B, 0xFF, 0xFF, 0xFF, 0xFF, 0xB2, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4C,
  0xFF, 0xFF, 0xC4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4B, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static void drawPasskeyGlyph(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4(PASSKEY_ICON_A4, PASSKEY_ICON_W, PASSKEY_ICON_H, PASSKEY_ICON_ROWBYTES, cx, cy, col, bg);
}
int runDoorSelection(bool offerPasskey = true){
  // 30 Oct 2026: PASSKEY is offered only on a FAVILLA_PASSKEY_DOOR build, only
  // where the caller can enter that life (not the cover-mode exit, which is
  // already an online Nostr life), and only on a unit onboarded with a passkey
  // PIN (otherwise the G0 would commit a door that can never sign).
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  // 9p (Josh, 8 Nov 2026): one NOSTR door. Wi-Fi or Bluetooth is a lasting
  // choice in Network > Change mode; the NOSTR card says which one it opens.
  const bool nostrBt = offerPasskey && blek::settingOn() && nbtLoad();
  const bool nostrUsb = offerPasskey && nusLoad();   // 11jl
#else
  const bool nostrBt = false, nostrUsb = false;
#endif
#ifdef FAVILLA_PASSKEY_DOOR
  if(offerPasskey){ I2C_LOCK(); offerPasskey = favilla::se_passkey_ready(); I2C_UNLOCK(); }
#else
  (void)offerPasskey;
#endif
  // The doors offered, in order: NOSTR, BITCOIN, PASSKEY
  int doors[4]; int NDOOR = 0;
  doors[NDOOR++] = DOOR_NOSTR;
  doors[NDOOR++] = DOOR_BTC;
#ifdef FAVILLA_PASSKEY_DOOR
  if(offerPasskey) doors[NDOOR++] = DOOR_PASSKEY;
#endif
  int sel = 0;                      // NOSTR (default)
  clearButtonPending();
  auto draw=[&](){
    spr.fillSprite(C_BG);
    // 16 Dec 2026 (Josh): no SELECT MODE header; the cards take the whole screen. Three high:
    // 70 px cards, 6 px apart, centred (y = 9 / 85 / 161, bottom 231). Two high: 100 px, 8 apart
    // (y = 16 / 124). Icons (44 px) and text stay centred on each card's middle.
    // 23 Sep 2026 (mockup A): the Nostr-menu card pattern — icon block on the
    // left at X+34, caps title, one-line description bright on BOTH cards.
    // Selection is carried by the border + title colour only; the unselected
    // card stays fully readable. Icons are the baked main-menu masks, tinted
    // the accent when selected and C_DIM otherwise. Accents match the main
    // menu tiles: NOSTR purple, BITCOIN amber. Two 86px cards at y=44 / 140.
    // 5 Oct 2026 (Entropy Ember): same grid chrome as every other card on the
    // device - black, hairline; the selected door carries its accent on the
    // frame, wash and icon, with the NAME in ink and the description muted.
    // The unselected door is grey throughout until it is selected.
    // 30 Oct 2026: with the PASSKEY door the same card, three high: 58 px
    // cards (the 44 px icons keep a 7 px margin), 6 px apart, y = 40 / 104 /
    // 168. Same title and description fonts, same left edge.
    // 9k: a fourth door (NOSTR BT) shows the three-high cards, three in view,
    // scrolling with the selection, and the scroll bar the lists use.
    struct DD { const char* name; const char* desc; uint16_t col; };
    auto dd = [nostrBt, nostrUsb](int door) -> DD {
      switch(door){
        case DOOR_NOSTR:    return { "NOSTR",   nostrBt ? "Over Bluetooth" : nostrUsb ? "Over USB" : "Online identity", C_PURPLE };
        case DOOR_BTC:      return { "BITCOIN", "Offline signing", C_AMBER };   // Bitcoin orange (C_BTC_ACCENT is defined later, in bitcoin_menu.inc)
        case DOOR_PASSKEY:  return { "VAULT",   "Passkeys and passwords", C_CYAN };    // the header's accent; no radio in this life either
        default:            return { "NOSTR",   "Online identity", C_PURPLE };
      }
    };
    const int VIS = NDOOR > 3 ? 3 : NDOOR;
    const int X = 12, W = 216, H = (VIS == 3) ? 70 : 100;
    const int Y0 = (VIS == 3) ? 9 : 16, PITCH = (VIS == 3) ? 76 : 108;
    int off = 0; if(NDOOR > VIS){ off = sel - 1; if(off < 0) off = 0; if(off > NDOOR - VIS) off = NDOOR - VIS; }
    if(NDOOR > VIS){ const int TX = 235, TY = Y0 + 2, TH = VIS * PITCH - 10; const int thumb = TH * VIS / NDOOR; const int ty = TY + (TH - thumb) * off / (NDOOR - VIS);
      spr.drawFastVLine(TX, TY, TH, C_EB_LINE); spr.fillRect(TX - 1, ty, 3, thumb, C_EB_BRASS); }
    for(int r=0;r<VIS;r++){
      const int i = off + r;
      int y = Y0 + r*PITCH;
      bool active=(i==sel);
      const DD Di = dd(doors[i]);
      uint16_t col=Di.col;
      uint16_t cardBg = active ? uiTileBg(col) : C_BG;
      spr.fillRoundRect(X,y,W,H,8,cardBg);
      spr.drawRoundRect(X,y,W,H,8, active ? col : C_EB_LINE);
      int icx = X + 34, icy = y + H/2;
      uint16_t icol = active ? col : C_EB_GREY;
      if(doors[i]==DOOR_NOSTR || doors[i]==DOOR_NOSTR_BT) drawNostrLogo(icx, icy, icol, cardBg);
      else if(doors[i]==DOOR_BTC) drawBtcLogo  (icx, icy, icol, cardBg);
      else          drawPasskeyGlyph(icx, icy, icol, cardBg);
      fSet(F_BRAND_B14); spr.setTextColor(active ? C_EB_INK : C_EB_GREY);
      { int x = X+62; for(const char* q = Di.name; *q; q++){ char cs[2] = {*q, 0}; spr.drawString(cs, x, y+H/2-20); x += spr.textWidth(cs) + 1; } }
      fEnd();
      fSet(F_BODY);
      spr.setTextColor(active ? C_MUTED : C_EB_GREY);
      spr.drawString(Di.desc, X+62, y+H/2+6);
      fEnd();
    }
    dispPush();
  };
  // 11km (the owner, 2 Jan 2027): at power on the logo fades out and the doors fade in, as a door does to its PIN pad.
  if(bootSplashActive) blHandoffFadeOut();
  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); delay(5);
    if(btn1.isPressed()){ sel=(sel+1)%NDOOR; draw(); }
    else if(btn3.isPressed()){ sel=(sel+NDOOR-1)%NDOOR; draw(); }
    else if(btn2.isPressed()) return doors[sel];
    delay(10);
  }
}

int runModeSelection(bool allowBack=false, bool offerBt=false, bool offerUsb=false){
  // Display order: index into this array gives the MODE_* constant. 9p: Bluetooth
  // (the NOSTR Bluetooth life) last, only from Network > Change mode and only
  // where Bluetooth can start (a Bluetooth build with the setting on).
  int modeOrder[6] = { MODE_AUTO, MODE_NETWORK, MODE_HOTSPOT, MODE_OFFLINE, 0, 0 };
  int N = 4; const int VIS = 4;
  if(offerBt) modeOrder[N++] = MODE_BLUETOOTH;
  if(offerUsb) modeOrder[N++] = MODE_USB;   // 11jl (#185)
  // The mode in use: in the Bluetooth life deviceMode reads Offline (Wi-Fi never
  // starts), so the mark goes on Bluetooth instead.
  const int inUse = g_nostrBtLife ? MODE_BLUETOOTH : g_nostrUsbLife ? MODE_USB : deviceMode;
  int sel = 0;  // start on Auto (index 0), the recommended default
  clearButtonPending();
  // Local checkmark (square-capped) — marks the currently-active mode, matching
  // the Signing/Feedback screens. Defined here since fbkDrawCheck is later.
  auto modeCheck=[&](int cx,int cy,uint16_t col){
    spr.drawWideLine(cx-5, cy-1, cx-1, cy+4, 3, col);
    spr.drawWideLine(cx-1, cy+4, cx+7, cy-7, 3, col);
  };
  auto draw=[&](){
    spr.fillSprite(C_BG);
    uiHeader("SELECT MODE", C_CYAN);
    // 4 cards, 46 px on a 49 px pitch from y=40 (bottom 232). 7 Oct 2026 (Entropy
    // Ember): the shared list card, each in its mode colour. 9p: a fifth card
    // (Bluetooth) scrolls, four in view, with the scroll bar the door screen uses.
    int off = 0; if(N > VIS){ off = sel - (VIS - 1); if(off < 0) off = 0; }
    if(N > VIS){ const int TX = 235, TY = 42, TH = VIS * 49 - 7; const int thumb = TH * VIS / N; const int ty = TY + (TH - thumb) * off / (N - VIS);
      spr.drawFastVLine(TX, TY, TH, C_EB_LINE); spr.fillRect(TX - 1, ty, 3, thumb, C_EB_BRASS); }
    for(int r=0;r<VIS && off + r < N;r++){
      const int i = off + r;
      int y=40+r*49;
      bool active=(i==sel);
      int m=modeOrder[i];
      bool current=(m==inUse);   // the mode currently in use
      uint16_t col=modeColor(m);
      char nm[16];
      uiListCard(12, y, 216, 46, active, col, uiUpper(modeName(m), nm, sizeof nm), modeDesc(m), 24);
      // Checkmark on the currently-active mode (in its colour).
      if(current) modeCheck(210, y+23, active ? col : C_EB_GREY);
    }
    dispPush();
  };
  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
    tickAutoSignSubMenu(); if(subMenuShouldYieldForApi()){ nextState=ST_MENU; break; } if(pendingApproval){ nextState=ST_APPROVAL; dispApproval(); break; }
    if(btn1.isPressed()){ sel=(sel+1)%N; draw(); }        // scroll down
    else if(btn3.isPressed()){ sel=(sel+N-1)%N; draw(); } // scroll up
    else if(btn2.isPressed()) return modeOrder[sel];      // enter
    else if(allowBack && btn4.isPressed()) return -1;     // BACK → cancel
    delay(10);
  }
  return allowBack ? -1 : modeOrder[sel];   // left for the API or an approval: no change
}
