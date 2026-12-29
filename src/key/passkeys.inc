// key/passkeys.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Passkeys and the vault: the hooks from FIDO to the signer, the site plate, backup, the open limit; includes passkey_life.inc and vault_api.inc.

#ifdef FAVILLA_FIDO_PROBE
// ── Passkey step 2 glue (30 Oct 2026, FIDO env) ─────────────────────────────
// The FIDO task (fido_hid.h) runs on its own; these hand it the SE under the
// shared I2C lock, and the main loop draws the confirm screen it asks for.
#ifdef FAVILLA_PASSKEY_DOOR
// Step 3b (30 Oct 2026): the real door. The held passkey PIN is read under the
// I2C lock, and the lock path (passkeyLock) wipes it under the same lock, so a
// login never sees half a PIN.
static bool fidoBeKeygen(uint32_t obj, uint8_t pub65[65], uint16_t* sw){
  I2C_LOCK(); bool ok = g_pkPinHeld && favilla::se_passkey_keygen(obj, pub65, sw); I2C_UNLOCK(); return ok; }
static bool fidoBeSign(uint32_t obj, const uint8_t h[32], uint8_t* der, size_t* derN, uint16_t* sw){
  I2C_LOCK(); bool ok = g_pkPinHeld && favilla::se_passkey_sign(obj, g_pkPin, h, der, derN, sw); I2C_UNLOCK(); return ok; }
static void fidoBeDel(uint32_t obj){ I2C_LOCK(); favilla::se_passkey_delete(obj); I2C_UNLOCK(); }
static int  fidoBeFree(){ I2C_LOCK(); int f = favilla::se_passkey_free(); I2C_UNLOCK(); return f; }
static bool fidoBeDoorOpen(){ return g_passkeyLife && g_pkPinHeld; }
static uint8_t fidoBeGen(){ return favilla::se_generation(); }
// ── User verification (31 Oct 2026, Vault spec D3) ─────────────────────────────
// UV = the PIN of the open life, entered ON THE KEY, within 10 minutes. This chip
// keeps only the TIME of that entry; nothing that could check a PIN offline.
// The re-ask is checked by:
//   NOSTR life: the G0 (UVSET at the on-KEY unlock stores HMAC(K_G0, PIN) in the
//     G0's RAM; UVCHECK compares; 3 wrong wipe it). Silicon 31 Oct: the SE051
//     will not verify the daily PIN in a second session while the unlock session
//     is open (verify failed, CloseSession 6985), so the SE is not used here and
//     its PIN counter is never touched.
//   PASSKEY life: the passkey PIN that door already holds in RAM by design.
// 3 wrong in a row turn UV off until the owner locks and unlocks on the KEY.
// A phone unlock never counts and resets it.
static const int64_t  UV_WINDOW_US = 10LL * 60LL * 1000000LL;   // shared with the Enterprise Passkey Door spec; 64-bit, never wraps
static const uint8_t  UV_MAX_WRONG = 3;
static bool     g_uvSet = false;
static int64_t  g_uvAtUs = 0;
static uint8_t  g_uvWrong = 0;
void uvNotePin(const char* pin){
  g_uvWrong = 0;
#ifdef FAVILLA_PK_RESTORABLE
  favilla::rk_budget_refilled();   // 25 Nov 2026: a PIN on the KEY starts a new vault sitting (the G0 refills)
#endif
  if(g_passkeyLife){
    g_uvSet = true; g_uvAtUs = esp_timer_get_time();
    if(g0_pk2b_present()) g0_uv_set(pin);   // 2b (P5 = C+): a PIN on the KEY starts a new vault sitting on the G0 too
    return;
  }
  g_uvSet = g0_uv_present() && g0_uv_set(pin);
  if(g_uvSet) g_uvAtUs = esp_timer_get_time();
  else LOG_BOOT("[FIDO] UV: the G0 could not keep the PIN check (G0 self-test < v11?) - sites asking for UV will be refused\n");
}
static void uvForget(){ g_uvSet = false; }
void uvForgetPin(){
  ecdhCacheClear();   // 11al: the per-peer conversation keys go with the PIN
  uvForget(); g_uvWrong = 0; if(g0_uv_present()) g0_uv_clear();
#ifdef FAVILLA_PK_RESTORABLE
  favilla::rk_forget_cache();   // 2 Nov 2026 (P3): opened passkey records stay in RAM only until the KEY locks
#endif
}
// 1 accepted, 0 wrong, -1 could not check.
static int uvCheckPin(const char* pin){
  if(g_passkeyLife){
    if(!g_pkPinHeld) return -1;
    I2C_LOCK();
    uint8_t d = 0; for(int i = 0; i < PIN_NEW_LEN; i++) d |= (uint8_t)(g_pkPin[i] ^ pin[i]);
    I2C_UNLOCK();
    if(d == 0 && g0_pk2b_present()) g0_uv_set(pin);   // 2b (C+): the PIN re-ask also starts a new sitting
#ifdef FAVILLA_PK_RESTORABLE
    if(d == 0) favilla::rk_budget_refilled();
#endif
    return d == 0 ? 1 : 0;
  }
  uint8_t left = 0;
  int r = g0_uv_check(pin, &left);
#ifdef FAVILLA_PK_RESTORABLE
  if(r == 1) favilla::rk_budget_refilled();   // a right UVCHECK refills on the G0 too
#endif
  if(r == 0 && left == 0) g_uvWrong = UV_MAX_WRONG - 1;   // the G0 has wiped its reference: the next wrong below ends it here too
  return r;
}
static bool fidoBeUvFresh(){
  bool lifeOpen = g_passkeyLife ? g_pkPinHeld : wallet.unlocked;
  return g_uvSet && lifeOpen && (esp_timer_get_time() - g_uvAtUs) < UV_WINDOW_US;
}

#ifdef FAVILLA_PK_RESTORABLE
// Restorable passkeys (30 Oct 2026): the NOSTR life, KEY unlocked (the daily
// PIN session is open), a master on the SE, a G0 with PKSIGN. The G0 refuses
// PKSIGN in any other life, so this check is about not offering, not safety.
// The pkr_* calls take the bus themselves (no I2C lock held here). The
// public-key recovery runs with the bus free, except in a PASSKEY life inside
// a window batch (2 Nov 2026), where the whole request holds it.
int8_t g_pkrMasterSeen = -1;   // cached: -1 unknown, 0 absent, 1 present. Reset by onboarding and the wipe.
int8_t g_pkrMasterSeenP = -1;   // 2b: the PASSKEY copy, same caching
static bool fidoBePkrOpen(){
  if (!g0_pk_present() || !g0_pk2b_present()) return false;   // 2b: a v13 G0 reads the K_PK / K_PKN copies
  // 2 Nov 2026 (2b): the PASSKEY life signs restorable passkeys from its own copy,
  // inside a passkey window per G0 op (g0_set_window_hooks).
  if (g_passkeyLife) {
    if (!g_pkPinHeld) return false;
    if (g_pkrMasterSeenP < 0) { I2C_LOCK(); g_pkrMasterSeenP = favilla::se_pkr_ready_passkey() ? 1 : 0; I2C_UNLOCK(); }
    return g_pkrMasterSeenP == 1;
  }
  // 30 Oct 2026 (silicon): straight after onboarding or a restore there is no
  // Select Mode, so g_doorChoice stays DOOR_NONE although the life is NOSTR
  // (the latch was set to NOSTR in the daily session). Accept NONE too; BTC
  // lives are excluded here, and the G0 refuses PKSIGN in them anyway.
  // 2b: in the NOSTR life the copy exists only while the NOSTR gate is open.
  if (g0_doorpin_present()) return false;   // v19 (one door, one PIN): passkeys sign only in VAULT mode; the G0 refuses PKSIGN elsewhere
  if ((g_doorChoice != DOOR_NOSTR && g_doorChoice != DOOR_NONE) || !wallet.unlocked) return false;
  if (!favilla::se_pin_session_is_open()) return false;
  if (g_pkrMasterSeen < 0) { I2C_LOCK(); g_pkrMasterSeen = favilla::se_pkr_ready() ? 1 : 0; I2C_UNLOCK(); }
  return g_pkrMasterSeen == 1;
}
static int fidoBePkrRegister(const uint8_t rp[32], uint8_t id[34], uint8_t pub[65]){
  favilla::pkr_timing_t t = {0, 0};
  int r = favilla::pkr_register(rp, id, pub, &t);
  LOG_BOOT("[FIDO] restorable register: %02X %s | G0+SE %lu ms, recovery %lu ms\n", r, favilla::pkr_res_name((uint8_t)r), (unsigned long)t.g0Ms, (unsigned long)t.recoverMs);
  return r;
}
static int fidoBePkrSign(const uint8_t rp[32], const uint8_t id[34], const uint8_t h[32], uint8_t* der, size_t* derN){
  favilla::pkr_timing_t t = {0, 0};
  const int r = favilla::pkr_sign(rp, id, h, der, derN, &t);
  if (r) LOG_BOOT("[FIDO] restorable sign: %02X %s | G0 %lu ms\n", r, favilla::pkr_res_name((uint8_t)r), (unsigned long)t.g0Ms);
  else LOG_BOOT("[FIDO] restorable sign: ok | G0 %lu ms\n", (unsigned long)t.g0Ms);   // 9e: G0 v16 signs P-256 itself (~0.75 s expected)
  return r;
}
// The one-time warning, remembered per SE object generation (a new wallet asks again).
static bool fidoBePkrAcked(){
  Preferences p; uint8_t g = 0xFF;
  if (p.begin("pkr", true)) { g = p.getUChar("ack", 0xFF); p.end(); }
  return g != 0xFF && g == favilla::se_generation();
}
static void fidoBePkrAck(){
  Preferences p; if (p.begin("pkr", false)) { p.putUChar("ack", favilla::se_generation()); p.end(); }
}
// Passwordless passkeys (2 Nov 2026): records sealed by the G0 in nvs_vault.
static bool fidoBeRkReady(){ return favilla::rk_ready() && g0_pk2b_present(); }   // 2b: records in the PASSKEY life too (D5 replaced, Vault spec 1a)
static int  fidoBeRkRoom(const char* site, size_t n, const uint8_t* h, size_t hn){ return favilla::rk_room(site, n, h, hn); }
static int  fidoBeRkCount(){ return favilla::rk_count(); }
static int  fidoBeRkFind(const char* site, size_t n, favilla::RkAcct* out, int max){
  int r = favilla::rk_find(site, n, out, max);
  LOG_BOOT("[FIDO] records for %.*s: %d%s | record opens left this sitting: %d\n", (int)n, site, r < 0 ? 0 : r, r < 0 ? " (error)" : "", favilla::rk_open_left());
  return r;
}
static int  fidoBeRkSave(const char* site, size_t n, const uint8_t* h, size_t hn, const char* nm, size_t nn, const char* dp, size_t dn, const uint8_t id34[34]){
  return favilla::rk_save(site, n, h, hn, nm, nn, dp, dn, id34);
}
#endif
static void fidoRegisterBackend(){
  fido::Backend b = {};
  b.keygen = fidoBeKeygen; b.sign = fidoBeSign; b.del = fidoBeDel; b.freeBytes = fidoBeFree; b.doorOpen = fidoBeDoorOpen; b.gen = fidoBeGen;
#ifdef FAVILLA_PK_RESTORABLE
  b.pkrOpen = fidoBePkrOpen; b.pkrRegister = fidoBePkrRegister; b.pkrSign = fidoBePkrSign; b.pkrAcked = fidoBePkrAcked; b.pkrAck = fidoBePkrAck;
  b.rkReady = fidoBeRkReady; b.rkCount = fidoBeRkCount; b.rkFind = fidoBeRkFind; b.rkSave = fidoBeRkSave; b.rkRoom = fidoBeRkRoom;
#endif
  b.uvFresh = fidoBeUvFresh;   // 31 Oct 2026: built-in UV (the PIN on the KEY)
#ifdef FAVILLA_PK_RESTORABLE
  b.batchBegin = g0_window_batch_begin; b.batchEnd = g0_window_batch_end;   // 2 Nov 2026: one passkey window per request (no-ops outside the PASSKEY life)
#endif
  b.refused = [](){ if(!g_passkeyLife){ g_fidoRefusedAt = millis(); g_fidoRefusedReq = true; } };   // 2 Nov 2026: the KEY says why (the PASSKEY life never runs loop(), so never there)
  fido::setBackend(b);
}
#else
static bool fidoBeKeygen(uint32_t obj, uint8_t pub65[65], uint16_t* sw){
  I2C_LOCK(); bool ok = favilla::se_fido_keygen(obj, pub65, sw); I2C_UNLOCK(); return ok; }
static bool fidoBeSign(uint32_t obj, const uint8_t h[32], uint8_t* der, size_t* derN, uint16_t* sw){
  I2C_LOCK(); bool ok = favilla::se_fido_sign(obj, h, der, derN, sw); I2C_UNLOCK(); return ok; }
static void fidoBeDel(uint32_t obj){ I2C_LOCK(); favilla::se_fido_delete(obj); I2C_UNLOCK(); }
static int  fidoBeFree(){ I2C_LOCK(); int f = favilla::se_fido_free(); I2C_UNLOCK(); return f; }
static bool fidoBeDoorOpen(){ return true; }   // step 2 bench door: any life
static uint8_t fidoBeGen(){ return favilla::se_generation(); }
static void fidoRegisterBackend(){
  fido::Backend b = { fidoBeKeygen, fidoBeSign, fidoBeDel, fidoBeFree, fidoBeDoorOpen, fidoBeGen };
  fido::setBackend(b);
}
#endif
// User presence: one press of ENTER approves, BACK refuses.
// Step 3a (30 Oct 2026): an OVERLAY, not a blocking loop. The step 2 version
// held loop() until the press (a 3 s [STALL] was logged); now loop() keeps
// running underneath with the state machine, footers and Emberwill held off
// (fidoPromptActive), and this tick draws the prompt once per request and
// checks ENTER / BACK on every pass.
static bool     g_fidoShown = false;
static uint32_t g_fidoShownSeq = 0;
static unsigned long g_fidoShownAt = 0;
// Kind 3 (2 Nov 2026): the account picker for a sign-in with no username. The
// prompt's own chrome and type scale (tracked brass PASSKEY label, the site in
// the 13 px body face, the two tracked footer labels) around the house list
// cards (uiListCard: 14 px name, 12 px second line), three visible.
static int g_pickSel = 0;
// Cut s (a buffer of cap bytes) to fit maxW px in the current font, with "..."
// when cut. Measures whole UTF-8 characters, never writes past cap (review
// 2 Nov 2026: the old version could write two bytes past a 48-byte buffer).
static void pkFitText(char* s, size_t cap, int maxW, bool tracked){
  auto w = [&](const char* t){ int x = 0; for(const char* q = t; *q; ){ size_t l = 1; while(q[l] && (((uint8_t)q[l]) & 0xC0) == 0x80 && l < 4) l++; char c[5] = {0}; memcpy(c, q, l); x += spr.textWidth(c) + (tracked ? 1 : 0); q += l; } return x; };
  if(cap < 4 || cap > 100 || w(s) <= maxW) return;
  size_t n = strlen(s); if(n > cap - 4) n = cap - 4;   // room for "..." and the NUL
  while(n > 0 && (((uint8_t)s[n]) & 0xC0) == 0x80) n--;
  for(;;){
    char t[104]; memcpy(t, s, n); memcpy(t + n, "...", 4);   // n <= cap - 4 <= 96
    if(n == 0 || w(t) <= maxW){ memcpy(s, t, n + 4); return; }
    n--; while(n > 0 && (((uint8_t)s[n]) & 0xC0) == 0x80) n--;
  }
}

// ── The site plate (19 Dec 2026, the owner: "you barely notice the site, which
// is the important part") ────────────────────────────────────────────────────
// The website a passkey is asked for, as dark type on a solid brass plate: the
// one thing on these screens nothing else looks like. The plate is inset 12 px
// with round corners, so its ends never show where the lit panel stops inside
// the black glass. The name is never shortened from its end: Bold 28 on one
// line, else Bold 20 on one line, else Bold 20 wrapped at its dots and hyphens
// (3 lines at most), else Bold 14 wrapped. A name too long even for that keeps
// its END (the part that says whose site it is) after a leading "...".
// Widths and heights checked against the VLW fonts before the build.
struct SiteLn { char t[64]; };
static SiteLn g_siteLn[12];
// Into g_siteLn, in the loaded font. Whole labels (up to and including a '.' or
// '-') per line, a label wider than a line by character. Lines are filled from
// the END of the name, so its last labels (whose site it is) stay together on
// the last line: "accounts." / "google.com", never "accounts.google." / "com".
// More than 12 lines: the first ones are dropped (the caller marks that).
static int siteWrap(const char* dom, int W){
  static uint8_t ps[128], pl[128]; int np = 0;   // pieces: start, length (a DNS name is at most 253 bytes)
  const int n = (int)strnlen(dom, 255);
  for(int i = 0; i < n && np < 128; ){
    int e = i; while(e < n && e - i < 62){ const char c = dom[e++]; if(c == '.' || c == '-') break; }
    while(i < e && np < 128){   // one label, cut by character only if it alone is wider than a line
      int k = e - i; char t[64];
      for(;;){ memcpy(t, dom + i, k); t[k] = 0; if(k <= 1 || spr.textWidth(t) <= W) break; k--; }
      ps[np] = (uint8_t)i; pl[np] = (uint8_t)k; np++; i += k;
    }
  }
  static uint8_t ls[12], ll[12]; int nl = 0;     // lines, last first
  for(int e = np; e > 0 && nl < 12; ){
    int a = e - 1; char t[64];
    while(a > 0){
      const int from = ps[a - 1], len = ps[e - 1] + pl[e - 1] - from;
      if(len > 63) break;
      memcpy(t, dom + from, len); t[len] = 0;
      if(spr.textWidth(t) > W) break;
      a--;
    }
    ls[nl] = ps[a]; ll[nl] = (uint8_t)(ps[e - 1] + pl[e - 1] - ps[a]); nl++; e = a;
  }
  for(int i = 0; i < nl; i++){ const int j = nl - 1 - i; memcpy(g_siteLn[i].t, dom + ls[j], ll[j]); g_siteLn[i].t[ll[j]] = 0; }
  return nl;
}
// Draws the plate with its top at y (draw false: only works its height out). maxH is the room it
// may take. Returns its height.
static int uiSitePlate(const char* dom, int y, int maxH, bool draw = true){
  const int PX = 12, PW = 216, PAD = 11, W = PW - 16;
  int nl = 1, pitch = 34, asc = 20, desc = 6; bool b14 = false;
  fEnd(); fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full);
  if(strlen(dom) < 64 && spr.textWidth(dom) <= W) snprintf(g_siteLn[0].t, 64, "%s", dom);
  else {
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); pitch = 26; asc = 15; desc = 4;
    if(strlen(dom) < 64 && spr.textWidth(dom) <= W) snprintf(g_siteLn[0].t, 64, "%s", dom);
    else {
      nl = siteWrap(dom, W);
      if(nl > 3 || 2 * PAD + asc + desc + pitch * (nl - 1) > maxH){ fEndHard(); fSet(F_BRAND_B14); b14 = true; pitch = 18; asc = 11; desc = 3; nl = siteWrap(dom, W); }
    }
  }
  if(nl < 1){ nl = 1; g_siteLn[0].t[0] = 0; }   // no name at all: an empty plate, never a crash
  int first = 0;
  { int fit = (maxH - 2 * PAD - asc - desc) / pitch + 1; if(fit < 1) fit = 1;
    if(nl > fit){   // keep the end of the name, say plainly that the start is not shown
      first = nl - fit; nl = fit;
      char t[72]; snprintf(t, sizeof t, "...%s", g_siteLn[first].t);
      const char* q = g_siteLn[first].t;
      while(spr.textWidth(t) > W && *q){ q++; snprintf(t, sizeof t, "...%s", q); }
      snprintf(g_siteLn[first].t, 64, "%s", t);
    } }
  const int h = 2 * PAD + asc + desc + pitch * (nl - 1);
  if(draw){
    spr.fillRoundRect(PX, y, PW, h, 8, C_EB_BRASS);
    spr.setTextColor(C_BG);
    for(int i = 0; i < nl; i++){ const char* t = g_siteLn[first + i].t; spr.drawString(t, 120 - spr.textWidth(t) / 2, y + PAD + i * pitch); }
  }
  if(b14) fEnd(); else fEndHard();
  return h;
}

// 11iq (23 Dec 2026, bench: "I press ENTER, nothing happens, I press again and it
// works"): a computer or phone that asks twice for one sign-in got the same
// screen twice, which looks exactly like a press that was not taken. The
// second ask for a site within 15 s of an approved one now says so on the
// screen. Each ask still needs its own press.
static char g_fidoOkRp[sizeof(fido::g_up.rp)] = ""; static char g_fidoOkWhat[sizeof(fido::g_up.what)] = "";
static uint32_t g_fidoOkAt = 0;
static bool fidoAskedAgain(){
  if(strncmp((const char*)fido::g_up.what, "Sign in", 7)) return false;   // sign-ins only
  return g_fidoOkAt && millis() - g_fidoOkAt < 15000UL && !strcmp(g_fidoOkRp, (const char*)fido::g_up.rp) && !strcmp(g_fidoOkWhat, (const char*)fido::g_up.what);
}
// The owner's ENTER on a prompt, in both lives: the answer first, the click after.
static void fidoApprove(unsigned long shownAt){
  const uint32_t t0 = millis();
  const bool again = fidoAskedAgain();
  snprintf(g_fidoOkRp, sizeof g_fidoOkRp, "%s", (const char*)fido::g_up.rp); snprintf(g_fidoOkWhat, sizeof g_fidoOkWhat, "%s", (const char*)fido::g_up.what);
  g_fidoOkAt = t0 ? t0 : 1;
  if(fido::g_up.kind == 3) fido::g_pick.sel = (uint8_t)g_pickSel;
  const uint32_t seq = fido::g_up.seq;
  fido::g_up.state = 2;
  buzzerClick();
  LOG_BOOT("[FIDO] ENTER taken: request %lu%s, down %lu ms after the screen, read %lu ms later, click %lu ms\n", (unsigned long)seq, again ? " (same site asked again)" : "",
           (unsigned long)(btn2.pressEdge - shownAt), (unsigned long)(t0 - btn2.pressEdge), (unsigned long)(millis() - t0));
}
static void fidoDrawPicker(){
  // 19 Dec 2026: the site on its plate first, the accounts under it. One
  // account (the usual case) is shown large and centred; several are rows.
  const int n = fido::g_pick.n, CH = 42, PITCH = 46;
  if(g_pickSel >= n) g_pickSel = n - 1;
  if(g_pickSel < 0) g_pickSel = 0;
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(fidoAskedAgain() ? "SIGN IN TO, AGAIN" : "SIGN IN TO", 120, 14, C_EB_BRASS);   // 11iq
  const int PY = 30;
  const int ph = uiSitePlate(fido::g_up.rp, PY, n > 1 ? 112 - PY : 132 - PY);   // room kept for two rows, or for the one account
  const int Y0 = PY + ph + 8;
  if(n == 1){
    char nm[48], sb[48];
    strncpy(nm, fido::g_pick.name[0], sizeof nm); nm[sizeof nm - 1] = 0;
    strncpy(sb, fido::g_pick.sub[0], sizeof sb);  sb[sizeof sb - 1] = 0;
    const int mid = Y0 + (204 - Y0) / 2;   // the account block is centred between the plate and the corner answers
    const bool hasSub = sb[0] != 0;
    const int blockH = 13 + 8 + 19 + (hasSub ? 6 + 13 : 0);
    int y = mid - blockH / 2;
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    { const char* a = "Account"; spr.drawString(a, 120 - spr.textWidth(a) / 2, y); }
    y += 13 + 8;
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
    pkFitText(nm, sizeof nm, 216, false); spr.drawString(nm, 120 - spr.textWidth(nm) / 2, y);
    y += 19 + 6;
    if(hasSub){ fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY); pkFitText(sb, sizeof sb, 216, false); spr.drawString(sb, 120 - spr.textWidth(sb) / 2, y); }
    fEndHard();
  } else {
    int VIS = (206 - Y0) / PITCH; if(VIS < 1) VIS = 1; if(VIS > 3) VIS = 3;
    int off = 0; if(n > VIS){ off = g_pickSel - (VIS > 1 ? 1 : 0); if(off < 0) off = 0; if(off > n - VIS) off = n - VIS; }
    for(int r = 0; r < VIS && off + r < n; r++){
      int i = off + r, y = Y0 + r * PITCH;
      char nm[48], sb[48];
      strncpy(nm, fido::g_pick.name[i], sizeof nm); nm[sizeof nm - 1] = 0;
      strncpy(sb, fido::g_pick.sub[i], sizeof sb);  sb[sizeof sb - 1] = 0;
      fSet(F_BRAND_B14); pkFitText(nm, sizeof nm, 216 - 24 - 14, true); fEnd();
      fSet(F_BODY);      pkFitText(sb, sizeof sb, 216 - 24 - 14, false); fEnd();
      uiListCard(12, y, 216, CH, i == g_pickSel, C_EB_BRASS, nm, sb[0] ? sb : nullptr, 24);
    }
    if(n > VIS){
      const int TX = 237, TY = Y0 + 2, TH = VIS * PITCH - 8;
      int thumb = TH * VIS / n; if(thumb < 8) thumb = 8;
      int ty = TY + (TH - thumb) * off / (n - VIS);
      spr.drawFastVLine(TX, TY, TH, C_EB_LINE); spr.fillRect(TX - 1, ty, 3, thumb, C_EB_BRASS);
    }
  }
  uiCornerAnswers("DECLINE", "SIGN IN");   // 11cw
  dispPush();
}
// Settings > Device > Advanced > Passkeys (2 Nov 2026, ruling P4). One record per screen,
// opened only when shown: each open costs one of the G0's 32 per power-on life
// and stays cached until the KEY locks, so paging back and forth is free.
// SCROLL moves, a held ENTER (2 s, a brass bar fills) deletes, BACK leaves.
// Deleting the record does not remove the passkey from the site: the screen
// says so. Same chrome as the passkey prompt.
static void pkPageMsg(const char* label, const char* l1, const char* l2){
  wp::stop();   // 11cg: a moving wait page ends here too
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(label, 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK);
  int y = uiWrapCentre(l1, 92, 210, 18, 3);
  if(l2){ spr.setTextColor(C_EB_GREY); uiWrapCentre(l2, y + 8, 210, 18, 3); }
  fEndHard();
  uiTrackLabel("BACK TO LEAVE", 120, 216, C_EB_GREY);
  dispPush();
}
static void runPasskeysPage(){
  auto waitBack = [](){ clearButtonPending(); for(;;){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll(); tickStatusBarInMenu(false); if(subMenuShouldYieldForApi()) return; if(btn4.isPressed() || btn2.isPressed()) return; delay(10); } };
  // 2b: the page works in the PASSKEY life too (each record open runs in a passkey window).
  const bool open = g_passkeyLife ? g_pkPinHeld : wallet.unlocked;
  if(!open || !favilla::rk_ready() || !g0_pk2b_present()){
    pkPageMsg("PASSKEYS", !favilla::rk_ready() ? "No-username passkeys are off on this KEY." : !g0_pk2b_present() ? "The signer chip needs the v13 firmware." : "Unlock the KEY to see them.",
              !favilla::rk_ready() ? "The G0 needs VAULT and the partition table needs nvs_vault." : nullptr);
    waitBack(); return;
  }
  int idx = 0;
  for(;;){
    int n = favilla::rk_count();
    if(n == 0){ pkPageMsg("PASSKEYS", "No no-username passkeys on this KEY.", "A site saves one when you register with a passkey and no username."); waitBack(); return; }
    if(idx >= n) idx = n - 1;
    // Review 2 Nov 2026: in a PASSKEY life the FIDO task takes the bus (window
    // batch) before the record lock; take them in the same order here, or the
    // two tasks deadlock. A no-op in other lives.
    // 11fc: the site, name and display name from the site index after an unlock
    // (no OPEN, no passkey window); a record not indexed yet is opened once.
    favilla::RkAcct a; memset(&a, 0, sizeof a); int e;
    { g0_window_batch_begin(); e = favilla::rk_pk_label(idx, a.site, sizeof a.site, a.name, sizeof a.name, a.disp, sizeof a.disp, &a.slot); g0_window_batch_end(); }
    // Review 2 Nov 2026: a record that can never be opened (sealed under another
    // wallet's words, or altered in flash) can still be deleted, by slot.
    const bool bad = (e == favilla::RK_E_FORMAT) || (e == favilla::RK_E_G0 && favilla::rk_last_res() == 0xE6);
    if(e != 0) { memset(&a, 0, sizeof a); a.slot = favilla::rk_slot_at(idx); a.site[0] = 0; }
    char count[24]; snprintf(count, sizeof count, "%d OF %d", idx + 1, n);
    auto draw = [&](float hold){
      fEnd(); spr.fillSprite(C_BG);
      uiTrackLabel("PASSKEYS", 120, 14, C_EB_BRASS);
      uiTrackLabel(count, 120, 34, C_EB_GREY);
      if(e == 0){
        fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
        if(spr.textWidth(a.site) <= 216) spr.drawString(a.site, 120 - spr.textWidth(a.site) / 2, 70);
        else { fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK); uiWrapCentre(a.site, 74, 210, 18, 2); }
        fEndHard(); spr.loadFont(FONT_Archivo_Regular_13);
        char l[72];
        snprintf(l, sizeof l, "%s", a.name[0] ? a.name : "(no name)"); pkFitText(l, sizeof l, 210, false);
        spr.setTextColor(C_EB_INK); spr.drawString(l, 120 - spr.textWidth(l) / 2, 118);
        if(a.disp[0] && strcmp(a.disp, a.name)){ snprintf(l, sizeof l, "%s", a.disp); pkFitText(l, sizeof l, 210, false); spr.setTextColor(C_EB_GREY); spr.drawString(l, 120 - spr.textWidth(l) / 2, 138); }
        fEndHard();
        uiTrackLabel("HOLD ENTER TO DELETE", 120, 196, C_EB_BRASS);
        if(hold > 0){ int w = (int)(176 * (hold > 1 ? 1 : hold)); spr.fillRect(32, 210, 176, 2, C_EB_LINE); spr.fillRect(32, 210, w, 2, C_EB_BRASS); }
        else uiTrackLabel("BACK TO LEAVE", 120, 216, C_EB_GREY);
      } else {
        fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK);
        uiWrapCentre(e == favilla::RK_E_BUDGET ? "The vault limit needs your PIN. Lock and unlock the KEY to see more."
                     : bad ? "This record cannot be opened: another wallet sealed it, or it was altered. It only takes a place."
                           : "This record could not be opened.", 82, 210, 18, 4);
        fEndHard();
        if(bad){
          uiTrackLabel("HOLD ENTER TO DELETE", 120, 196, C_EB_BRASS);
          if(hold > 0){ int w = (int)(176 * (hold > 1 ? 1 : hold)); spr.fillRect(32, 210, 176, 2, C_EB_LINE); spr.fillRect(32, 210, w, 2, C_EB_BRASS); }
          else uiTrackLabel("BACK TO LEAVE", 120, 216, C_EB_GREY);
        } else uiTrackLabel("BACK TO LEAVE", 120, 216, C_EB_GREY);
      }
      dispPush();
    };
    draw(0);
    clearButtonPending();
    bool moved = false, deleted = false; float lastHold = 0;
    while(!moved && !deleted){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      tickStatusBarInMenu(false);
      if(subMenuShouldYieldForApi()){ mbedtls_platform_zeroize(&a, sizeof a); return; }
      if(btn4.isPressed()){ mbedtls_platform_zeroize(&a, sizeof a); return; }
      if(n > 1 && btn1.isPressed()){ idx = (idx + 1) % n; moved = true; }
      else if(n > 1 && btn3.isPressed()){ idx = (idx + n - 1) % n; moved = true; }
      else if(e == 0 || (bad && a.slot >= 0)){
        float h = btn2.holdProgress(2000);
        if(h >= 1.0f){
          int slot = a.slot; char site[favilla::RK_SITE_MAX + 1]; strcpy(site, a.site);
          int de; { g0_window_batch_begin(); de = favilla::rk_delete(slot); g0_window_batch_end(); }   // same lock order as rk_at above
          char msg[300]; snprintf(msg, sizeof msg, site[0] ? "Also remove it in your %s account settings: the site still accepts it." : "%sThe record was unreadable, so the site is unknown.", site);
          pkPageMsg("PASSKEYS", de == 0 ? "Deleted from this KEY." : "Could not delete it.", de == 0 ? msg : favilla::rk_err_name(de));
          LOG_BOOT("[RK] Settings: delete slot %d: %s\n", slot, favilla::rk_err_name(de));
          while(btn2.stable == LOW){ btn2.poll(); delay(5); }
          waitBack(); deleted = true;
        } else if((h > 0) != (lastHold > 0) || (h - lastHold) > 0.04f){ lastHold = h; draw(h); }
        btn2.isPressed();   // a tap is not a delete: drop it
      }
      delay(10);
    }
    mbedtls_platform_zeroize(&a, sizeof a);
    if(subMenuShouldYieldForApi()) return;
  }
}
// ── Vault phase 3 (2 Nov 2026): relay backup of the passkey records ───────────
// Vault spec section 4. One kind 30078 event per vault on the vault relay
// (favilla::VB_RELAY, its own name, never in the Nostr relay list), signed by
// k_pub on the G0 (anti-exfil). A backup first takes the relay's copy and
// merges it, so a KEY that missed a change never publishes over it. Nothing is
// opened at any step.
// Issue #131 (19 Dec 2026, the owner: "vault only, for UX"): backup and restore
// live in VAULT mode and only there. The signature is made in the VAULT life
// (G0 v31, VAULT op VSIGN, the VAULT PIN in), the paired Favilla app is the
// courier over Bluetooth, and the NOSTR life has no part in it: its Wi-Fi link
// to the vault relay, its page and the publishing key copy under the daily PIN
// are gone.
// The numbers are the app's too (docs/BLE_PASSKEY_PROTOCOL.md): never renumber.
// 2 (NOVPUB) now means "not in VAULT mode"; 5 (NOWIFI) "the app is not connected".
enum { VBR_OK = 0, VBR_NOKEYS, VBR_NOVPUB, VBR_NOG0, VBR_LOCKED, VBR_NOWIFI, VBR_NOCLOCK, VBR_EXPORT, VBR_SIGN,
       VBR_RELAY, VBR_REFUSED, VBR_NOTFOUND, VBR_BADEVENT, VBR_OTHERVAULT, VBR_PASS, VBR_MERGE, VBR_MEM, VBR_BUSY, VBR_PARTIAL, VBR_OLDER, VBR_TOOBIG };   // v19: 19 = older than the last backup this KEY published; 11dr: 20 = too much for one backup
static char g_vbOkMsg[96] = {0};
static char* g_vbEvt = nullptr; static size_t g_vbEvtN = 0;   // the event being checked (PSRAM)
static void* vbAlloc(size_t n){
#ifdef MALLOC_CAP_SPIRAM
  void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); if(p) return p;
#endif
  return malloc(n);
}
static void vbEvtFree(){ if(g_vbEvt){ free(g_vbEvt); g_vbEvt = nullptr; } g_vbEvtN = 0; }
// Check and merge the event in g_vbEvt. VBR_OK / VBR_BADEVENT / VBR_OTHERVAULT / VBR_PASS / VBR_MERGE / VBR_MEM.
static int vbMergeEvt(const uint8_t pub[32], const uint8_t chk[8], favilla::RkImport* st){
  const char* ct = nullptr; size_t cn = 0; uint32_t at = 0;
  int e = favilla::vb_event_check(g_vbEvt, g_vbEvtN, pub, &ct, &cn, &at);
  if(e){ LOG_BOOT("[VAULT] the relay's backup event failed its checks (%d) - ignored\n", e); return VBR_BADEVENT; }
  // v19 rollback guard (docs/DOOR_KEY_RULE.md section 4): a copy older than the
  // last backup a relay accepted from this KEY is a replay or a stale relay. It
  // is never merged; a publish then goes ahead over it.
  { uint32_t lt = 0; uint16_t ln = 0;
    if(vbLastLoad(&lt, &ln) && at < lt){ LOG_BOOT("[VAULT] the relay's backup (%lu) is older than this KEY's last one (%lu, %u records) - not merged\n", (unsigned long)at, (unsigned long)lt, (unsigned)ln); return VBR_OLDER; } }
  size_t cap = cn / 4 * 3 + 4, rn = 0;
  uint8_t* raw = (uint8_t*)vbAlloc(cap); if(!raw) return VBR_MEM;
  int r = VBR_OK;
  if(mbedtls_base64_decode(raw, cap, &rn, (const uint8_t*)ct, cn)) r = VBR_BADEVENT;
  else {
    const uint8_t* body; size_t bn;
    int pe = favilla::vb_blob_parse(raw, rn, chk, &body, &bn);
    if(pe == favilla::VB_E_PASS) r = VBR_PASS;
    else if(pe == favilla::VB_E_CHECK) r = VBR_OTHERVAULT;
    else if(pe) r = VBR_BADEVENT;
    else if(favilla::rk_import(body, bn, st)) r = VBR_MERGE;
    else LOG_BOOT("[VAULT] relay backup of %lu merged\n", (unsigned long)at);
  }
  mbedtls_platform_zeroize(raw, cap); free(raw);
  return r;
}
static bool vpLinkUp();   // the paired Favilla app is connected over Bluetooth, in the VAULT life (#131)
volatile int g_hbWant = 0;   // 11s: "Check all": opens the loops should spend on health now (the G0's 32 per sitting is the hard limit; 8 kept back for sign-ins)
volatile int g_hbDoneNow = 0;
volatile int g_hbTotal = 0;                 // 16 Dec 2026: how many this Check breaches asked for, for the KEY's own progress screen
volatile uint32_t g_hbBucketAt = 0;         // 16 Dec 2026: when the last leak list arrived from the app
volatile int g_hbBuckets = 0;               //   and how many this sitting
volatile uint32_t g_hbAskAt = 0;            // 22 Dec 2026 (#142): when the app last sent anything of a breach check (the life holds the fast Bluetooth link meanwhile)
volatile int g_hbOneSlot = -1;   // 11ax (issue #30): ASSESS_ONE: this slot first, then the usual backfill
// 11ax: run a pending ASSESS_ONE (one OPEN, on the loop that owns the G0). Both
// lives' backfill blocks call this first. True if it ran.
static bool hbAssessOneTick(){
  const int s = g_hbOneSlot; if(s < 0) return false;
  g_hbOneSlot = -1;
  int r; { g0_window_batch_begin(); r = favilla::rk_health_assess_slot(s); g0_window_batch_end(); }
  LOG_BOOT("[PW] assess one (app): slot %d %s\n", s, r == 1 ? "assessed" : r == 0 ? "already known" : r == -1 ? "is not a password" : favilla::rk_err_name(r));
  return true;
}
// Issue #131 (19 Dec 2026): the NOSTR life's only part in the backup now is to
// clear away what the old design left under the daily PIN: the publishing key
// copy in the secure element (SE_OBJ_VPUB) and the sealed bytes that were
// waiting to become one ("vseal"). Once per unlock, inside the daily session.
static uint32_t g_vpubTriedEpoch = 0xFFFFFFFFu;
static void vpubRetireTick(){
  const uint32_t epoch = favilla::rk_lock_epoch();
  if(epoch == g_vpubTriedEpoch || !wallet.unlocked || g_passkeyLife) return;
  g_vpubTriedEpoch = epoch;
  if(vpubSealPending()){ vpubSealErase(); LOG_BOOT("[VAULT] sealed publishing key left by an older build: erased\n"); }
  bool have, gone = false;
  I2C_LOCK();
  have = favilla::se_vpub_present();
  if(have && favilla::se_pin_session_is_open()) gone = favilla::se_vpub_delete_in_session();
  I2C_UNLOCK();
  if(have) LOG_BOOT("[VAULT] publishing key copy under the daily PIN (older design): %s\n", gone ? "deleted" : "NOT deleted (tried again at the next unlock)");
}
// Every backup job starts here. VAULT life only; a signature also needs the
// VAULT PIN in, a G0 that signs there (v31) and a clock.
static int vbCommonChecks(uint8_t pub[32], uint8_t chk[8], char pubHex[65], bool needSign){
  if(!g_passkeyLife) return VBR_NOVPUB;
  if(!favilla::rk_ready()) return VBR_NOG0;
  if(!vbKeysLoad(pub, chk)) return VBR_NOKEYS;
  if(!vpLinkUp()) return VBR_NOWIFI;
  if(!g_pkPinHeld) return VBR_LOCKED;   // a merge writes records and a backup signs: both with the VAULT PIN in
  if(needSign){
    if(!g0_vsignv_present()) return VBR_NOG0;
    time_t now = time(nullptr);
    if(now < 1700000000 || now > 4102444800L) return VBR_NOCLOCK;   // review: never publish with a clock that is unset or absurd
  }
  for(int i = 0; i < 32; i++) sprintf(pubHex + 2 * i, "%02x", pub[i]);
  return VBR_OK;
}
// =============================================================================
// 11q (10 Nov 2026, Josh): vault backup and restore over Bluetooth, the phone
// as the relay courier. #131 (19 Dec 2026): in the VAULT life, the only way a
// backup travels. The app channel carries 40 KB per answer and
// a vault event can be 140 KB, so the frame travels in chunks:
//   KEY -> app  R_NUDGE third byte: bit0 "back up now", bit1 "restore now"
//   app -> KEY  VAULT_PUT 0x42 [total u32][offset u32][bytes]  the relay's newest
//               event (JSON object), total 0 = the relay has none; the KEY
//               checks and merges it on the main loop and answers the result
//   app -> KEY  VAULT_GET 0x40 [offset u32]  offset 0 stages (exports, signs)
//               the ["EVENT",...] frame; each answer carries one chunk
//   app -> KEY  VAULT_DONE 0x41 [ok][relay message]  the relay's OK; only then
//               does the KEY record "last backup" and clear dirty
// A backup = PUT (merge the relay's copy first), GET
// until the end, publish, DONE. A restore = PUT alone. Jobs that touch the
// records or the G0 (stage, merge) run on the VAULT life's home loop and its
// Backup page (vpPumpRun), never on the Bluetooth task and never under another
// page (a merge can add and remove records); the handlers wait on them
// briefly and otherwise say busy.
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
namespace ag { static bool nudgeNow(); static bool appLinkUp(); static bool appLinkHere(); }
static bool vpLinkUp(){ return g_passkeyLife && ag::appLinkHere(); }
static bool vpNudge(){ return ag::nudgeNow(); }
#else
static bool vpLinkUp(){ return false; }
static bool vpNudge(){ return false; }
#endif
static SemaphoreHandle_t g_vpMx = nullptr;
static char* g_vpFrame = nullptr; static size_t g_vpFrameN = 0; static uint32_t g_vpFrameAt = 0;   // staged frame (PSRAM)
static uint32_t g_vpCreated = 0, g_vpGen = 0; static int g_vpNrec = 0;
static char* g_vpIn = nullptr; static size_t g_vpInN = 0, g_vpInTotal = 0; static uint32_t g_vpInAt = 0;   // event being put (PSRAM)
static volatile uint8_t g_vpWant = 0;        // nudge bits: 1 back up, 2 restore
static volatile int g_vpJob = 0;             // 1 stage, 2 merge (set by the handler, run by vpPump)
static volatile int g_vpStageR = -1;         // result of the last stage job (VBR_*), -1 = none
static volatile uint32_t g_vpStagedAt = 0;   // 11ii: when the last stage job finished well (0 = none, or already handed to the app)
static volatile int g_vpMergeR = -1;         // result of the last merge job (VBR_*), -1 = none
static favilla::RkImport g_vpMergeSt = {};
static volatile int g_vpDone = -1;           // VAULT_DONE: 0 ok, 1 refused, 2 the app could not reach the relay; -1 none
static volatile uint32_t g_vpSentTo = 0;     // 11cg: bytes of the staged frame the app has collected (VAULT_GET off + n), for the KEY's bar
static char g_vpDoneMsg[96] = {0};
static uint32_t g_vpAskedAt = 0;             // when the page or the tick asked the phone
static void vpLock(){ if(!g_vpMx) g_vpMx = xSemaphoreCreateMutex(); xSemaphoreTake(g_vpMx, portMAX_DELAY); }
static void vpUnlock(){ xSemaphoreGive(g_vpMx); }
static void vpFrameFree(){ vpLock(); if(g_vpFrame){ mbedtls_platform_zeroize(g_vpFrame, g_vpFrameN); free(g_vpFrame); g_vpFrame = nullptr; } g_vpFrameN = 0; g_vpStagedAt = 0; vpUnlock(); }
static void vpInFree(){ vpLock(); if(g_vpIn){ free(g_vpIn); g_vpIn = nullptr; } g_vpInN = g_vpInTotal = 0; vpUnlock(); }
// Export, sign, keep the frame for the app. Main loop only.
static int vpStage(){
  uint8_t pub[32], chk[8]; char ph[65];
  int r = vbCommonChecks(pub, chk, ph, true); if(r) return r;
  if(vbRestorePending()) return VBR_BUSY;
  uint32_t t0 = millis();
  uint8_t* body = (uint8_t*)vbAlloc(favilla::VB_BLOB_MAX); uint8_t* blob = (uint8_t*)vbAlloc(favilla::VB_BLOB_MAX);
  size_t b64cap = favilla::VB_BLOB_MAX / 3 * 4 + 8; char* b64 = (char*)vbAlloc(b64cap);
  size_t jcap = b64cap + 600; char* frame = (char*)vbAlloc(jcap + 16);
  if(!body || !blob || !b64 || !frame){ free(body); free(blob); free(b64); free(frame); return VBR_MEM; }
  size_t bn = 0, bl = 0; int nrec = 0, ntomb = 0; uint32_t gen = 0;
  r = VBR_OK;
  { const int xe = favilla::rk_export(body, favilla::VB_BLOB_MAX - favilla::VB_HDR, &bn, &nrec, &ntomb, &gen); if(xe) r = xe == favilla::RK_E_SIZE ? VBR_TOOBIG : VBR_EXPORT; }   // 11dr
  if(!r){ size_t blobN = favilla::vb_blob(chk, body, bn, blob); if(mbedtls_base64_encode((unsigned char*)b64, b64cap, &bl, blob, blobN)) r = VBR_EXPORT; }
  size_t jn = 0; uint32_t created = 0;
  if(!r){
    created = (uint32_t)time(nullptr); uint8_t id[32], sig[64];
    favilla::vb_event_id(ph, created, b64, bl, id);
    if(!g0_vault_sign(id, pub, sig)){ r = VBR_SIGN; vbFixSet(true); }
    else {
      memcpy(frame, "[\"EVENT\",", 9);
      jn = favilla::vb_event_json(frame + 9, jcap, id, ph, created, b64, bl, sig);
      if(!jn) r = VBR_EXPORT; else if(10 + jn > favilla::VB_EVENT_MAX) r = VBR_TOOBIG; else { frame[9 + jn] = ']'; frame[10 + jn] = 0; }   // 11dr
    }
    mbedtls_platform_zeroize(sig, 64);
  }
  mbedtls_platform_zeroize(body, favilla::VB_BLOB_MAX); free(body); free(blob); free(b64);
  if(r){ free(frame); return r; }
  vpLock();
  if(g_vpFrame){ mbedtls_platform_zeroize(g_vpFrame, g_vpFrameN); free(g_vpFrame); }
  g_vpFrame = frame; g_vpFrameN = 10 + jn; g_vpFrameAt = millis(); g_vpCreated = created; g_vpGen = gen; g_vpNrec = nrec;
  g_vpStagedAt = millis() | 1;
  vpUnlock();
  LOG_BOOT("[VAULT] staged for the phone: %d records + %d tombstones, %u bytes (%lu ms)\n", nrec, ntomb, (unsigned)g_vpFrameN, (unsigned long)(millis() - t0));
  return VBR_OK;
}
// Check and merge the event the app put. Main loop only.
static int vpMerge(favilla::RkImport* st){
  uint8_t pub[32], chk[8]; char ph[65];
  int r = vbCommonChecks(pub, chk, ph, false); if(r) return r;
  vpLock(); char* ev = g_vpIn; size_t n = g_vpInN; g_vpIn = nullptr; g_vpInN = g_vpInTotal = 0; vpUnlock();
  if(!ev) return VBR_NOTFOUND;   // total 0: the relay holds no backup by this key
  // author, kind, tags, id and signature over the raw bytes (vb_event_check), then the blob
  const char* a = (const char*)memchr(ev, '{', n); const char* z = ev + n; while(z > a && *(z - 1) != '}') z--;
  if(!a || z <= a){ free(ev); return VBR_BADEVENT; }
  vbEvtFree(); g_vbEvt = ev; g_vbEvtN = (size_t)(z - a); memmove(ev, a, g_vbEvtN); ev[g_vbEvtN] = 0;
  r = vbMergeEvt(pub, chk, st);
  vbEvtFree();
  LOG_BOOT("[VAULT] the phone's copy of the relay backup: %d (%d added, %d removed)\n", r, st->added, st->removed);
  return r;
}
static void vaultNamesAfterImport();   // passkey_life.inc
// One job per call, from loop() and from the menu tick.
static void vpPumpRun(){
  if(!g_passkeyLife){ if(g_vpJob){ if(g_vpJob == 1) g_vpStageR = VBR_NOVPUB; else g_vpMergeR = VBR_NOVPUB; g_vpJob = 0; } return; }
  const int job = g_vpJob; if(!job) return;
  if(job == 1){ g_vpStageR = vpStage(); }
  else if(job == 2){ vpFrameFree();   // 11ii: a merge changes the records, so a frame staged before it is stale
    favilla::RkImport st{}; g_vpMergeR = vpMerge(&st); g_vpMergeSt = st; if(g_vpMergeR == VBR_OK || g_vpMergeR == VBR_NOTFOUND) vbRestorePendingSet(false);
    if(st.added) vaultNamesAfterImport(); }   // the names of what came back: read from now
  g_vpJob = 0;
}
// Ask the phone. want: 1 back up, 2 restore.
static bool vpAsk(uint8_t want){
  if(!vpLinkUp()) return false;
  g_vpWant = want; g_vpDone = -1; g_vpMergeR = -1; g_vpStageR = -1; g_vpAskedAt = millis(); g_vpSentTo = 0;
  const bool sent = vpNudge();
  LOG_BOOT("[VAULT] asked the phone: %s (nudge %s)\n", want == 2 ? "restore" : "back up", sent ? "sent" : "NOT sent");
  return sent;
}
// A frame the app never collected, or a put the app never finished, is dropped after 2 minutes.
static void vpTidy(){
  const uint32_t now = millis();
  if(g_vpFrame && now - g_vpFrameAt > 120000UL) vpFrameFree();
  if(g_vpIn && now - g_vpInAt > 120000UL) vpInFree();
  if(g_vpWant && now - g_vpAskedAt > 120000UL) g_vpWant = 0;
}
// The NOSTR life's blocking menus still call this (tickStatusBarInMenu). No job
// runs there: a VAULT_PUT or VAULT_GET is refused before it gets this far.
static void vpPump(){ if(!g_passkeyLife && g_vpJob) vpPumpRun(); }
static void vbResultText(int r, bool restore, const favilla::RkImport* st, int nrec, char* l1, size_t n1, char* l2, size_t n2){
  l2[0] = 0;
  switch(r){
    case VBR_OK:
      if(restore){ snprintf(l1, n1, "Restored."); snprintf(l2, n2, "%d added or updated, %d removed. %d passkeys and %d passwords on this KEY.", st ? st->added : 0, st ? st->removed : 0, favilla::rk_count(), favilla::rk_pw_count()); }
      else { snprintf(l1, n1, "Backed up."); snprintf(l2, n2, "%d entries on %s.", nrec, favilla::VB_RELAY); }
      break;
    case VBR_NOKEYS:     snprintf(l1, n1, "Backups are not set up on this KEY."); snprintf(l2, n2, "Set the KEY up again on this firmware."); break;
    case VBR_NOVPUB:     snprintf(l1, n1, "Backups are in VAULT mode."); snprintf(l2, n2, "Restart the KEY and choose VAULT."); break;
    case VBR_NOG0:       snprintf(l1, n1, g0_caps_known() ? "The signer chip needs the v31 firmware." : "The signer chip's version was not read at boot. Try again, or restart the KEY."); break;
    case VBR_LOCKED:     snprintf(l1, n1, "Unlock the KEY first."); break;
    case VBR_NOWIFI:     snprintf(l1, n1, "Open the Favilla app on your phone."); snprintf(l2, n2, "It carries the backup to the relay."); break;
    case VBR_NOCLOCK:    snprintf(l1, n1, "The KEY does not know the time yet."); snprintf(l2, n2, "Try again in a minute."); break;
    case VBR_SIGN:       snprintf(l1, n1, "The signer did not sign the backup."); break;
    case VBR_RELAY:      snprintf(l1, n1, "The Favilla app did not finish it."); snprintf(l2, n2, "Open the app on the phone and try again."); break;
    case VBR_REFUSED:    snprintf(l1, n1, "The relay refused the backup."); snprintf(l2, n2, "%s", g_vbOkMsg); break;
    case VBR_NOTFOUND:   snprintf(l1, n1, "No backup found for these words."); break;
    case VBR_BADEVENT:   snprintf(l1, n1, "The backup on the relay failed its checks."); snprintf(l2, n2, "Nothing was changed."); break;
    case VBR_OTHERVAULT: snprintf(l1, n1, "That backup belongs to other words."); snprintf(l2, n2, "Nothing was imported."); break;
    case VBR_PASS:       snprintf(l1, n1, "That backup needs a vault passphrase."); snprintf(l2, n2, "This firmware cannot ask for one yet. Nothing was imported."); break;
    case VBR_BUSY:       snprintf(l1, n1, "Restore first."); snprintf(l2, n2, "This KEY has not fetched its backup yet."); break;
    case VBR_OLDER:      snprintf(l1, n1, "That backup is older than this KEY's last one."); snprintf(l2, n2, "Nothing was imported. Back up again to replace it."); break;
    case VBR_TOOBIG:     snprintf(l1, n1, "Not backed up."); snprintf(l2, n2, "Too much for one backup (%d entries). They are all safe on this KEY.", favilla::rk_count_all()); break;   // 11dr
    case VBR_PARTIAL:    snprintf(l1, n1, "Not backed up."); snprintf(l2, n2, "The relay backup holds entries this KEY cannot keep (newer firmware, or more than %d). Nothing was overwritten.", favilla::RK_MAX); break;
    default:             snprintf(l1, n1, "Something went wrong (%d).", r); snprintf(l2, n2, "Nothing was changed."); break;
  }
}
// The NOSTR lives: password health backfill on a quiet home screen (11s), a few
// OPENs per sitting for entries the KEY has never assessed. #131: no backup here.
static void vaultAutoTick(){
  if(g_passkeyLife) return;
  uint32_t now = millis();
  vpPump();
  static uint32_t hbAt = 0, hbEpoch = 0; static int hbN = 0;
  if(hbEpoch != favilla::rk_lock_epoch()){ hbEpoch = favilla::rk_lock_epoch(); hbN = 0; }
  if(wallet.unlocked && favilla::rk_ready() && g0_v15_present() && fidoBePkrOpen() && !fidoPromptActive() && hbAssessOneTick()){ }   // 11ax: ASSESS_ONE first
  const bool asked = g_hbWant > 0;   // Check all from the PWA: no idle wait, one per 200 ms
  if(wallet.unlocked && (asked || hbN < 6) && favilla::rk_ready() && g0_v15_present() && fidoBePkrOpen() && currentState == ST_MENU && nextState == currentState &&
     !fidoPromptActive() && (asked || (uint32_t)(now - lastActivity) > 20000UL) && now - hbAt > (asked ? 200UL : 5000UL)){
    hbAt = now; bool did; { g0_window_batch_begin(); did = favilla::rk_health_backfill_one(); g0_window_batch_end(); }
    if(did){ hbN++; if(asked){ g_hbWant--; g_hbDoneNow++; } LOG_BOOT("[PW] health backfill: one entry assessed (%d this sitting)\n", hbN); }
    else { hbN = 6; g_hbWant = 0; } }
}
// ── #131 (19 Dec 2026): the automatic backup, in the VAULT life ───────────────
// From the VAULT home loop. A restore from the words is followed by a relay
// restore; a change is followed by a backup. The paired app is the courier and
// in VAULT mode its link is there only while the owner uses it, so:
//  - a change made in this sitting becomes due a random 1 to 30 minutes later
//    (D2), a change carried over from an earlier sitting (and a pending relay
//    restore) after 5 s;
//  - once due, the KEY asks the app the moment its link is up and nothing else
//    is being asked of the owner. VAULT_INFO says the same to an app that looks.
// Nothing is drawn: the app does the relay work, the KEY merges and signs.
static uint32_t g_vbDueAt = 0, g_vbCheckAt = 0, g_vbEpoch = 0xFFFFFFFFu; static bool g_vbDirty = false, g_vbPend = false, g_vbCarried = false;
// True when it has just asked the app.
static bool vaultAutoTickVault(bool quiet){
  if(!g_passkeyLife) return false;
  vpPumpRun(); vpTidy();
  const uint32_t now = millis();
  if(!g_pkPinHeld || !favilla::rk_ready()){ g_vbDueAt = 0; return false; }
  const bool fresh = g_vbEpoch != favilla::rk_lock_epoch();
  if(fresh || !g_vbCheckAt || now - g_vbCheckAt > 30000){
    g_vbCheckAt = now ? now : 1; g_vbDirty = favilla::rk_dirty(); g_vbPend = vbRestorePending();
    if(fresh){ g_vbEpoch = favilla::rk_lock_epoch(); g_vbCarried = g_vbDirty; g_vbDueAt = 0; }
    if(!g_vbDirty) g_vbCarried = false;
  }
  if(!(g_vbPend || (g_vbDirty && g0_vsignv_present()))){ g_vbDueAt = 0; return false; }
  if(!g_vbDueAt){
    const uint32_t d = (g_vbPend || g_vbCarried) ? 5000 : 60000 + (esp_random() % 1740000UL);
    g_vbDueAt = (now + d) | 1;
    LOG_BOOT("[VAULT] %s due in %lu s (then at the app's next visit)\n", g_vbPend ? "relay restore" : "backup", (unsigned long)(d / 1000));
    return false;
  }
  if((int32_t)(now - g_vbDueAt) < 0) return false;
  if(!quiet || g_vpWant || g_vpJob || !vpLinkUp()) return false;   // waits for the app; one ask at a time (vpTidy drops a stale one)
  const bool asked = vpAsk(g_vbPend ? 2 : 1);
  LOG_BOOT("[VAULT] automatic %s: %s\n", g_vbPend ? "restore" : "backup", asked ? "asked the app" : "the app did not take the ask");
  g_vbDueAt = (now + 600000UL) | 1; g_vbCheckAt = 0;   // again in 10 minutes unless the app finishes it (dirty clears, rpend clears)
  return asked;
}

// 2 Nov 2026 (Vault phase 2b): Settings > Device > Advanced > Passkeys in the NOSTR life.
// v19 (13 Nov 2026, one door one PIN): the NOSTR door opens no vault key, so the
// page says where the passkeys and passwords are. #131 (19 Dec 2026): and where
// their backup is. Nothing of the vault runs from here.
static void runPasskeysNostr(){
  bool keys = false;
  if(g0_pk2b_present() && wallet.unlocked){ I2C_LOCK(); keys = favilla::se_pk2b_keys_present(); I2C_UNLOCK(); }
  if(!keys){ runPasskeysPage(); return; }
  auto msg = [](const char* l1, const char* l2){
    pkPageMsg("PASSKEYS", l1, l2); clearButtonPending();
    for(;;){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll(); tickStatusBarInMenu(false); if(subMenuShouldYieldForApi()) return; if(btn4.isPressed() || btn2.isPressed()) return; delay(10); } };
  int sel = 0;
  for(;;){
    auto draw = [&](){
      fEnd(); spr.fillSprite(C_BG);
      uiTrackLabel("PASSKEYS", 120, 14, C_EB_BRASS);
      uiListCard(12, 52, 216, 42, sel == 0, C_EB_BRASS, "Passkeys and passwords", "In VAULT mode only", 24);
      uiListCard(12, 98, 216, 42, sel == 1, C_EB_BRASS, "Backup and restore", "In VAULT mode only", 24);   // #131
      uiTrackLabel("ENTER TO OPEN", 120, 196, C_EB_BRASS);
      uiTrackLabel("BACK TO LEAVE", 120, 216, C_EB_GREY);
      dispPush();
    };
    draw(); clearButtonPending();
    int choice = -1;
    while(choice < 0){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll(); tickStatusBarInMenu(false);
      if(subMenuShouldYieldForApi()) return;
      if(btn4.isPressed()) return;
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; draw(); }
      if(btn2.isPressed()) choice = sel;
      delay(10);
    }
    if(choice == 1){ msg("Backups are made in VAULT mode.", "Restart, choose VAULT, then Backup in its menu."); if(subMenuShouldYieldForApi()) return; continue; }
    msg("Each door opens only its own keys.", "Restart, choose VAULT, enter the passkey PIN.");
    if(subMenuShouldYieldForApi()) return;
  }
}
static void fidoDrawPrompt(){
  if (fido::g_up.kind == 3) { fidoDrawPicker(); return; }
  fEnd();
  spr.fillSprite(C_BG);
  if (fido::g_up.kind == 1) {
    // Restorable passkeys (30 Oct 2026, spec section 5): the one-time warning
    // before a wallet's first restorable registration. Same type scale as the
    // normal prompt: tracked brass label, 13 px body, tracked footer labels.
    uiTrackLabel("RESTORABLE PASSKEY", 120, 14, C_EB_BRASS);
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK);
    int y = uiWrapCentre("Your words now also unlock every site you register this way.", 48, 210, 18, 3);
    y = uiWrapCentre("Anyone who learns your words can sign in as you.", y + 8, 210, 18, 3);
    spr.setTextColor(C_EB_GREY);
    uiWrapCentre("Your device-bound passkeys are not affected.", y + 8, 210, 18, 2);   // ends by ~y 172, clear of the footer at 196
    fEndHard();
    uiCornerAnswers("DECLINE", "ACCEPT");   // 11cw
    dispPush();
    return;
  }
  // 19 Dec 2026: what is asked in tracked brass caps, then the site on its
  // brass plate (uiSitePlate, defined above the picker), the two answers in the
  // corners. The label and the plate are centred as one block between the top
  // edge and the corner answers. No other text.
  { char up[28]; uiUpper(fido::g_up.what, up, sizeof up);
    if(fidoAskedAgain() && strlen(up) + 7 < sizeof up) strcat(up, ", AGAIN");   // 11iq
    const int ph = uiSitePlate(fido::g_up.rp, 0, 150, false);
    const int blockH = 12 + 12 + ph;                 // the label's caps, a gap, the plate
    const int top = 8 + (204 - 8 - blockH) / 2;
    uiTrackLabel(up, 120, top, C_EB_BRASS);
    uiSitePlate(fido::g_up.rp, top + 12 + 12, 150); }
  uiCornerAnswers("DECLINE", "ACCEPT");
  dispPush();
}
// Kind 2: the PIN on the KEY for a site asking for user verification. Blocks
// the loop while the owner types (as the step 2 prompt did); gives up the
// moment the website withdraws or times out (state leaves 1, or a new seq).
// BACK on the first digit cancels. Returns the state to hand the FIDO task:
// 2 verified, 3 cancelled, 5 too many wrong PINs.
#ifdef FAVILLA_PASSKEY_DOOR
static void pkSerialTick();   // passkey_life.inc (included below)
static void pkTripwire();
#endif
static uint8_t uvPinPrompt(uint32_t seq){
  char pin[PIN_NEW_LEN + 1]; for(int i = 0; i < PIN_NEW_LEN; i++) pin[i] = '0'; pin[PIN_NEW_LEN] = 0;
  int digit = 0; bool armed = false; bool wrong = false; uint32_t autoAt = 0;   // 11gv (#96)
  char label[40];
  auto draw = [&](){
    // Same chrome and type scale as every PIN screen (tracked grey label over the
    // squares). A site name can be long, so it is not in the label: it sits
    // under the squares in the 13 px body face, as on the passkey prompt.
    if(wrong) snprintf(label, sizeof label, "WRONG PIN, %d LEFT", (int)(UV_MAX_WRONG - g_uvWrong));
    else      snprintf(label, sizeof label, "VERIFY PIN");
    g_pinMark = { 1.0f, 0.0f, (uint8_t)(armed ? 150 : 255), false, 0 };
    pinDrawChrome(label, wrong ? C_RED : C_EB_BRASS, armed ? PIN_NEW_LEN : digit, armed ? -1 : digit, PIN_NEW_LEN);
    if(armed){ fSet(F_HEAD); spr.setTextColor(C_EB_BRASS); fDrawCentre("PRESS TO CONFIRM", 120, 170); fEnd(); }
    else { const int DIGIT_IN_BOX = 15; fSet(F_TITLE); spr.setTextColor(C_EB_INK); char ch[2] = { pin[digit], 0 }; fDrawCentre(ch, 120, PIN_INK_CY - DIGIT_IN_BOX); fEnd(); }
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    uiWrapCentre(fido::g_up.rp, 200, 210, 18, 1);   // which site is asking
    fEndHard();
    dispPush();
  };
  if(!g_uvSet){ LOG_BOOT("[FIDO] UV: no PIN entered on the KEY in this unlock (phone unlock, or 3 wrong) - lock and unlock on the KEY\n"); return 5; }
  clearButtonPending();
  draw();
  for(;;){
    if(fido::g_up.state != 1 || fido::g_up.seq != seq){ mbedtls_platform_zeroize(pin, sizeof pin); return 0; }   // withdrawn
    lastActivity = millis();
    pumpInputs(); btn3.poll(); btn4.poll();
#ifdef FAVILLA_PASSKEY_DOOR
    if(g_passkeyLife){ pkSerialTick(); pkTripwire(); }   // the PASSKEY life's guards keep running while the PIN is typed
#endif
    if(pinAutoDue(autoAt)) armed = true;   // 11gv (#96): the queued ENTER below submits
    if(btn3.isPressed()){ if(!armed && !autoAt){ pin[digit] = ((pin[digit]-'0'+1)%10)+'0'; draw(); } }
    else if(btn1.isPressed()){ if(!armed && !autoAt){ pin[digit] = ((pin[digit]-'0'+9)%10)+'0'; draw(); } }
    else if(btn4.isPressed()){
      if(autoAt){ autoAt = 0; draw(); }
      else if(armed){ armed = false; digit = PIN_NEW_LEN-1; draw(); }
      else if(digit > 0){ digit--; draw(); }
      else { mbedtls_platform_zeroize(pin, sizeof pin); return 3; }   // BACK on the first digit: cancel
    }
    else if(btn2.isPressed()){
      if(autoAt){ autoAt = 0; armed = true; }   // 11gv: a second ENTER in the wait submits at once (the old habit)
      if(!armed){ if(++digit == PIN_NEW_LEN){ digit = PIN_NEW_LEN-1; autoAt = pinAutoStart(); } draw(); }
      else {
        int r = uvCheckPin(pin);
        mbedtls_platform_zeroize(pin, sizeof pin);
        if(r == 1){ g_uvAtUs = esp_timer_get_time(); g_uvWrong = 0; LOG_BOOT("[FIDO] UV: PIN verified on the KEY (%s)\n", g_passkeyLife ? "passkey PIN" : "daily PIN, checked by the G0"); return 2; }
        if(r < 0){ LOG_BOOT("[FIDO] UV: the PIN could not be checked (no G0 reference: 3 wrong, or no PIN on the KEY this unlock)\n"); uvForget(); return 5; }
        if(++g_uvWrong >= UV_MAX_WRONG){ uvForget(); LOG_BOOT("[FIDO] UV: %d wrong PINs - UV off until the KEY is locked and unlocked\n", (int)UV_MAX_WRONG); return 5; }
        LOG_BOOT("[FIDO] UV: wrong PIN (%d left)\n", (int)(UV_MAX_WRONG - g_uvWrong));
        for(int i = 0; i < PIN_NEW_LEN; i++) pin[i] = '0';
        digit = 0; armed = false; wrong = true; draw();
      }
    }
    delay(10);
  }
}
#ifdef FAVILLA_PK_RESTORABLE
// ── The vault limit (25 Nov 2026) ───────────────────────────────────────────
// The G0 can hold a sitting to N record opens and N site tags (every save makes
// one); a PIN entered on the KEY starts a new sitting, at most 4 times per
// power-on. 11ep (G0 v24): N is the owner's, Settings > Open limit (8 to 128,
// or no limit, the default); before v24 it was a fixed 32. Until now a request that hit the limit just failed ("lock and
// unlock"), and an iPhone change of password could reach the site and then
// fail to save. Now the KEY asks for the PIN on the spot and the same request
// carries on: vaultLimitPin() is the pad, RK_PIN(call) runs a vault call and,
// if the limit stopped it, asks once and runs it again.
// 1 = a right PIN (the G0 refilled), 0 = BACK, -1 = it cannot be refilled here
// (no PIN entered on the KEY in this unlock, 3 wrong, or no G0 reference).
static bool g_vlPinShowing = false;
static volatile bool g_vlAskPin = false;   // GEN_PW (app) found no room to save: the PASSKEY loop asks
static int vaultLimitPin(const char* why, char* keepPin = nullptr){   // keepPin: PIN_NEW_LEN + 1, the right PIN (11ep, Settings)
  if(g_vlPinShowing) return 0;   // never two pads at once
  if(!g_passkeyLife && !g_uvSet){ LOG_BOOT("[VAULT] limit: no PIN entered on the KEY in this unlock - lock and unlock on the KEY\n"); return -1; }
  g_vlPinShowing = true;
  char pin[PIN_NEW_LEN + 1]; for(int i = 0; i < PIN_NEW_LEN; i++) pin[i] = '0'; pin[PIN_NEW_LEN] = 0;
  int digit = 0; bool armed = false, wrong = false; char label[40]; uint32_t autoAt = 0;   // 11gv (#96)
  auto draw = [&](){
    if(wrong) snprintf(label, sizeof label, "WRONG PIN, %d LEFT", (int)(UV_MAX_WRONG - g_uvWrong));
    else      snprintf(label, sizeof label, "PIN TO CONTINUE");
    g_pinMark = { 1.0f, 0.0f, (uint8_t)(armed ? 150 : 255), false, 0 };
    pinDrawChrome(label, wrong ? C_RED : C_EB_BRASS, armed ? PIN_NEW_LEN : digit, armed ? -1 : digit, PIN_NEW_LEN);
    if(armed){ fSet(F_HEAD); spr.setTextColor(C_EB_BRASS); fDrawCentre("PRESS TO CONFIRM", 120, 170); fEnd(); }
    else { const int DIGIT_IN_BOX = 15; fSet(F_TITLE); spr.setTextColor(C_EB_INK); char ch[2] = { pin[digit], 0 }; fDrawCentre(ch, 120, PIN_INK_CY - DIGIT_IN_BOX); fEnd(); }
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    uiWrapCentre(why && *why ? why : "Vault limit reached", 200, 210, 18, 1);
    fEndHard();
    dispPush();
  };
  LOG_BOOT("[VAULT] limit reached (%s): asking for the PIN on the KEY\n", why ? why : "");
  if(dimActive) idleDimWake();
  clearButtonPending(); draw();
  int res = 0;
  for(;;){
    lastActivity = millis();
    pumpInputs(); btn3.poll(); btn4.poll();
#ifdef FAVILLA_PASSKEY_DOOR
    if(g_passkeyLife){ pkSerialTick(); pkTripwire(); }
#endif
    if(pinAutoDue(autoAt)) armed = true;   // 11gv (#96): the queued ENTER below submits
    if(btn3.isPressed()){ if(!armed && !autoAt){ pin[digit] = ((pin[digit]-'0'+1)%10)+'0'; draw(); } }
    else if(btn1.isPressed()){ if(!armed && !autoAt){ pin[digit] = ((pin[digit]-'0'+9)%10)+'0'; draw(); } }
    else if(btn4.isPressed()){
      if(autoAt){ autoAt = 0; draw(); }
      else if(armed){ armed = false; digit = PIN_NEW_LEN-1; draw(); }
      else if(digit > 0){ digit--; draw(); }
      else { res = 0; break; }   // BACK on the first digit
    }
    else if(btn2.isPressed()){
      if(autoAt){ autoAt = 0; armed = true; }   // 11gv: a second ENTER in the wait submits at once (the old habit)
      if(!armed){ if(++digit == PIN_NEW_LEN){ digit = PIN_NEW_LEN-1; autoAt = pinAutoStart(); } draw(); }
      else {
        int r = uvCheckPin(pin);
        if(r == 1){ g_uvAtUs = esp_timer_get_time(); g_uvWrong = 0; res = 1; if(keepPin) memcpy(keepPin, pin, PIN_NEW_LEN + 1); break; }
        if(r < 0){ uvForget(); res = -1; break; }
        if(++g_uvWrong >= UV_MAX_WRONG){ uvForget(); res = -1; break; }
        for(int i = 0; i < PIN_NEW_LEN; i++) pin[i] = '0';
        digit = 0; armed = false; wrong = true; draw();
      }
    }
    delay(10);
  }
  mbedtls_platform_zeroize(pin, sizeof pin);
  clearButtonPending();
  g_vlPinShowing = false;
  LOG_BOOT("[VAULT] limit PIN: %s\n", res == 1 ? "right, a new sitting" : res == 0 ? "BACK" : "cannot refill here");
  return res;
}
template<typename F> static int rkWithPin(F op, const char* why){
  int r = op();
  if(r == favilla::RK_E_BUDGET && vaultLimitPin(why) == 1) r = op();
  for(int i = 0; i < 4 && r == favilla::RK_E_PRESS; i++){   // U375: no touch, no password. Asked here only when the screen before could not name the record
    G0PressItem it; if(!favilla::rk_press_item(&it.kind, it.item) || !g0_press_ask(&it, 1)) break;
    r = op();
  }
  return r;
}
// one vault call inside a window batch, asked again after a PIN if the limit stopped it
#define RK_PIN(call) rkWithPin([&]()->int{ g0_window_batch_begin(); int _rk = (call); g0_window_batch_end(); return _rk; }, nullptr)
// Before something that must be able to save (a new or changed password): room
// for `saves` saves and `opens` opens, or the PIN first. False = no room.
static bool vaultRoomOrPin(int saves, int opens, const char* why){
  if(favilla::rk_save_room(saves, opens)) return true;
  return vaultLimitPin(why) == 1 && favilla::rk_save_room(saves, opens);
}
// 11eu (G0 v25): Settings > Readout lock. The PIN was typed on the pad already
// (kept by vaultLimitPin), the owner then held LOCK. Now the G0's own PIN check
// (it arms only the very next VAULT op) and RDPLOCK. 0 = the G0 answered (out
// holds its result, now and next), 2 = the PIN check or the call failed.
static int vaultRdpLock(const char* pin, uint8_t level, uint8_t out[3]){
  uint8_t left = 0;
  int c = g0_uv_check(pin, &left);
  if(c != 1 && g0_uv_set(pin)) c = g0_uv_check(pin, &left);   // no reference on the G0: set it from the PIN just typed
  if(c != 1){ LOG_BOOT("[RDP] lock: the G0 PIN check did not pass (%d)\n", c); return 2; }
  const int r = favilla::rk_rdp_lock(level, out);   // straight after the right UVCHECK: nothing in between
  LOG_BOOT("[RDP] lock level %u: %s, G0 0x%02X, result 0x%02X, now 0x%02X, next 0x%02X\n", (unsigned)level, favilla::rk_err_name(r), favilla::rk_last_res(),
           r ? 0 : out[0], r ? 0 : out[1], r ? 0 : out[2]);
  return r ? 2 : 0;
}
// 11ep: Settings > Open limit. The PIN on the KEY, then the G0's own PIN check
// (it arms only the very next VAULT op), then SETLIM. 0 set, 1 BACK, 2 failed.
static int vaultLimitSet(uint8_t lim, favilla::RkLimit* out){
  char pin[PIN_NEW_LEN + 1] = {0};
  const int p = vaultLimitPin("To change the open limit", pin);
  if(p != 1){ mbedtls_platform_zeroize(pin, sizeof pin); return p == 0 ? 1 : 2; }
  uint8_t left = 0;
  int c = g0_uv_check(pin, &left);
  if(c != 1 && g0_uv_set(pin)) c = g0_uv_check(pin, &left);   // no reference on the G0: set it from the PIN just typed
  mbedtls_platform_zeroize(pin, sizeof pin);
  if(c != 1){ LOG_BOOT("[VAULT] open limit: the G0 PIN check did not pass (%d)\n", c); return 2; }
  const int r = favilla::rk_limit_set(lim, out);   // straight after the right UVCHECK: nothing in between
  LOG_BOOT("[VAULT] open limit set to %u: %s, G0 0x%02X\n", (unsigned)lim, favilla::rk_err_name(r), favilla::rk_last_res());
  return r ? 2 : 0;
}
#endif

// 2 Nov 2026: why a passkey request was refused. Up to 5 s, or until a button.
static unsigned long g_fidoNoticeAt = 0;
static void fidoNoticeClose(){
  g_fidoNoticeOn = false;
  clearButtonPending();
  if(nextState != currentState) { }
  else if(currentState == ST_MENU) dispMenu();
  else if(currentState != (DeviceState)99) { nextState = currentState; currentState = (DeviceState)99; }
}
static unsigned long g_fidoNoticeLast = 0;
static bool fidoNoticeTick(){
  if(g_fidoRefusedReq && fido::g_up.state != 1){
    g_fidoRefusedReq = false;
    // Review 2 Nov 2026: never over a PIN pad, onboarding, an approval or a
    // pending screen change (re-entering those resets them), and at most once
    // per 30 s, so a page cannot keep pushing the owner off the screen.
    if(millis() - g_fidoRefusedAt > 10000UL || stateIsSecurityUx(currentState) || currentState == ST_ONBOARD || nextState != currentState || !wallet.exists
       || (g_fidoNoticeLast && millis() - g_fidoNoticeLast < 30000UL)){
      LOG_BOOT("[FIDO] refusal not shown on screen (state %d)\n", (int)currentState);
      return false;
    }
    g_fidoNoticeLast = millis();
    if(dimActive) idleDimWake();
    lastActivity = millis();
    const char* l1; const char* l2 = nullptr;
    bool keys = false;
#ifdef FAVILLA_PK_RESTORABLE
    if(g0_pk2b_present()){ I2C_LOCK(); keys = favilla::se_pk2b_keys_present(); I2C_UNLOCK(); }
#endif
    if(g_doorChoice == DOOR_BTC){ l1 = "Passkeys are not open in BTC mode."; l2 = "Restart to switch."; }
    else if(!wallet.unlocked){ l1 = "Unlock the KEY to use passkeys."; }
    else if(keys){ l1 = "Passkeys are in VAULT mode. Restart to switch."; l2 = "To use them here too, allow them in NOSTR mode from the VAULT menu."; }
    else { l1 = "Passkeys are not open in this mode."; l2 = "Restart and choose VAULT."; }
    pkPageMsg("PASSKEYS", l1, l2);
    g_fidoNoticeOn = true; g_fidoNoticeAt = millis();
    clearButtonPending();
    LOG_BOOT("[FIDO] refusal shown: %s\n", l1);
    return true;
  }
  if(!g_fidoNoticeOn) return false;
  if(fido::g_up.state == 1){ g_fidoNoticeOn = false; return false; }   // a real prompt takes the screen
  lastActivity = millis();
  if(millis() - g_fidoNoticeAt > 5000 || btn1.isPressed() || btn2.isPressed() || btn3.isPressed() || btn4.isPressed()) fidoNoticeClose();
  return true;
}
static void fidoUiTick(){
  if(fidoNoticeTick()) return;
  uint8_t st = fido::g_up.state;
  uint32_t seq = fido::g_up.seq;
  if(st == 1 && fido::g_up.kind == 2 && (!g_fidoShown || seq != g_fidoShownSeq)){
    if(dimActive) idleDimWake();
    lastActivity = millis();
    g_fidoShown = true; g_fidoShownSeq = seq; g_fidoShownAt = millis();
    LOG_BOOT("[FIDO] PIN asked over state %d for %s\n", (int)currentState, fido::g_up.rp);
    uint8_t r = uvPinPrompt(seq);
    if(r && fido::g_up.state == 1 && fido::g_up.seq == seq) fido::g_up.state = r;
    st = fido::g_up.state;   // falls through to the close-out below
  }
  if(st == 1 && (!g_fidoShown || seq != g_fidoShownSeq)){
    if(dimActive) idleDimWake();       // a request lights the screen
    lastActivity = millis();
    g_fidoShown = true; g_fidoShownSeq = seq; g_fidoShownAt = millis();
    clearButtonPending();              // a press made before the prompt never counts
    g_pickSel = 0;
    fidoDrawPrompt();
    LOG_BOOT("[FIDO] prompt shown over state %d: %s %s\n", (int)currentState, fido::g_up.what, fido::g_up.rp);
    return;
  }
  if(!g_fidoShown) return;
  if(st == 1){
    lastActivity = millis();           // keep the screen lit while asking
    if(fido::g_up.seq != g_fidoShownSeq) return;   // a newer request replaced the one on screen: redraw first
    if(fido::g_up.kind == 3){
      if(!wallet.unlocked){ fido::g_up.state = 3; st = 3; }   // locked while the picker was up: refuse, the names leave the screen now
      else { const int pn = fido::g_pick.n;                     // one read (review: no divide by a zeroed count)
        if(pn > 1 && btn1.isPressed()){ g_pickSel = (g_pickSel + 1) % pn; fidoDrawPicker(); return; }
        if(pn > 1 && btn3.isPressed()){ g_pickSel = (g_pickSel + pn - 1) % pn; fidoDrawPicker(); return; } }
    }
    if(st == 3){ /* refused above */ }
    else if(btn2.isPressedFreshSilent(g_fidoShownAt)) { fidoApprove(g_fidoShownAt); st = 2; }   // 11iq
    else if(btn4.isPressedFresh(g_fidoShownAt)) { fido::g_up.state = 3; st = 3; }
    else return;
  }
  g_fidoShown = false;
  LOG_BOOT("[FIDO] prompt closed: %s\n", st == 2 ? "approved" : st == 3 ? "refused" : st == 5 ? "UV blocked (the site gets 0x3C)" : "withdrawn by the host / timeout");
  clearButtonPending();
  if(nextState != currentState) { /* a screen change is already pending (a menu that yielded): it draws itself */ }
  else if(currentState == ST_MENU) dispMenu();
  else { nextState = currentState; currentState = (DeviceState)99; }   // re-enter the screen we covered
}
#endif
#ifdef FAVILLA_PASSKEY_DOOR
#if defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_BENCH_PROBES)
static void vaultSizeReport(){
  // 11dr (RK_MAX 400 bench): how full the vault is, what it costs in RAM, and
  // how big a backup of it would be. Opens nothing, signs nothing.
  if(!favilla::rk_ready()){ Serial.println("[VAULT] size: the vault is not mounted yet (it mounts a few seconds after the PIN): try again shortly"); return; }   // bench 23 Nov: asked too early read as "would NOT fit"
  nvs_stats_t st; memset(&st, 0, sizeof st); const bool sok = nvs_get_stats("nvs_vault", &st) == ESP_OK;
  const esp_partition_t* vp = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, "nvs_vault");
  Serial.printf("[VAULT] size: %d of %d records (%d passwords, %d passkeys, %d codes) | nvs_vault %u KB: %s%u of %u entries used, %u free\n",
                favilla::rk_count_all(), favilla::RK_MAX, favilla::rk_pw_count(), favilla::rk_count(), favilla::rk_totp_count(),
                vp ? (unsigned)(vp->size / 1024) : 0u, sok ? "" : "(stats failed) ", (unsigned)st.used_entries, (unsigned)st.total_entries, (unsigned)st.free_entries);
  Serial.printf("[VAULT] size: internal free %u, lowest since boot %u, largest %u | PSRAM free %u, largest %u\n",
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM));
  uint8_t* body = (uint8_t*)vbAlloc(favilla::VB_BLOB_MAX);
  if(!body) Serial.println("[VAULT] size: no memory for the backup estimate");
  else {
    size_t bn = 0; int nrec = 0, ntomb = 0; uint32_t gen = 0;
    const int xe = favilla::rk_export(body, favilla::VB_BLOB_MAX - favilla::VB_HDR, &bn, &nrec, &ntomb, &gen);
    mbedtls_platform_zeroize(body, favilla::VB_BLOB_MAX); free(body);
    if(xe) Serial.printf("[VAULT] size: backup would NOT fit: %s (more than %u KB of records)\n", favilla::rk_err_name(xe), (unsigned)(favilla::VB_BLOB_MAX / 1024));
    else { const size_t ev = (favilla::VB_HDR + bn + 2) / 3 * 4 + 600;
      Serial.printf("[VAULT] size: backup of %d records + %d tombstones: blob %u bytes, event about %u bytes of %u allowed (%u%%) | average record %u bytes\n",
                    nrec, ntomb, (unsigned)(favilla::VB_HDR + bn), (unsigned)ev, (unsigned)favilla::VB_EVENT_MAX, (unsigned)(ev * 100 / favilla::VB_EVENT_MAX),
                    nrec ? (unsigned)((bn - (size_t)ntomb * 12) / (size_t)nrec) : 0u); }
  }
}
#endif
#if defined(FAVILLA_PK_RESTORABLE) && defined(FAVILLA_BENCH_PROBES)
// 11dr bench: delete the test entries the 400 bench imported (site names that
// start with "fill-"), nothing else. Needs the KEY unlocked so the names are
// known; an entry whose name is not known yet is left alone and counted.
static void vaultUnfill(){
  favilla::RkRow* rows = (favilla::RkRow*)vbAlloc(sizeof(favilla::RkRow) * favilla::RK_MAX);
  int* sl = (int*)vbAlloc(sizeof(int) * favilla::RK_MAX); uint8_t (*ids)[8] = (uint8_t (*)[8])vbAlloc(8 * favilla::RK_MAX);
  if(!rows || !sl || !ids){ free(rows); free(sl); free(ids); Serial.println("[VAULT] unfill: no memory"); return; }
  const int n = favilla::rk_pw_rows(rows, favilla::RK_MAX); int m = 0, unknown = 0;
  for(int i = 0; i < n; i++){
    if(!rows[i].nameKnown){ unknown++; continue; }
    if(strncmp(rows[i].site, "fill-", 5)) continue;
    sl[m] = rows[i].slot; memcpy(ids[m], rows[i].id8, 8); m++;
  }
  mbedtls_platform_zeroize(rows, sizeof(favilla::RkRow) * favilla::RK_MAX); free(rows);
  int done = 0, skipped = 0, r = 0;
  if(m) r = favilla::rk_delete_many(sl, ids, m, &done, &skipped);
  free(sl); free(ids);
  Serial.printf("[VAULT] unfill: %d test entries found, %d deleted, %d skipped (%s) | %d entries with no name yet left alone | %d of %d records now\n",
                m, done, skipped, r ? favilla::rk_err_name(r) : "ok", unknown, favilla::rk_count_all(), favilla::RK_MAX);
  if(!m && unknown) Serial.println("[VAULT] unfill: the site names are not open in this mode - run it in VAULT mode, unlocked");   // bench 23 Nov: NOSTR mode had no names open
}
#endif
#include "passkey_life.inc"   // 30 Oct 2026 (step 3b): the PASSKEY life - door entry, PIN, home screen, prompt
#ifdef FAVILLA_PK_RESTORABLE
#include "vault_api.inc"      // 3 Nov 2026 (Vault phase 4): the PWA password page, KEY side
#endif
#endif
