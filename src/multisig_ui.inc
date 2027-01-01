// ============================================================================
// multisig_ui.inc — the MULTISIG screens behind the BITCOIN door.
//
// Included from bitcoin_menu.inc just before the door menu (needs everything
// above it: spr, fonts, uiHeader, psbtDrawAddrWrapped, showQR, qrDisp, camera,
// g_ms, g_ms_our_*). Nothing here opens an SE session: the door is already
// open, our BIP-48 xpub was derived at entry, and signing lives in
// psbtGatedSign() like every other signature.
//
// Screens
//   MULTISIG        list of registered wallets + "Import wallet" + "Export key"
//   Import wallet   camera: animated ur:bytes (Sparrow -> Export -> Keystone
//                   Multisig -> Show QR) or a single-QR Coldcard text file.
//                   Confirms name / policy / every cosigner fingerprint (ours
//                   marked) before saving. Refuses configs we are not part of.
//   <wallet>        Receive, Cosigners, Delete
//   Receive         address browser at the wallet's bookmark: up/down = index,
//                   ENTER = scan-to-verify, BACK = leave (bookmark saved)
//   Check an address  camera: scan an address QR from Sparrow/BlueWallet, search
//                   both chains outward from the bookmark, verdict screen.
//   Export key      page 0: animated UR crypto-account (wpkh m/84 + wsh m/48/2)
//                   page 1: text [fp/48h/0h/0h/2h]xpub...  (up/down toggles)
//
// Conventions: ASCII only (the .vlw fonts have no middle dot), no footer hints
// (Josh's rule), every loop feeds the watchdog and refreshes the ceremony
// idle timer on any press.
// ============================================================================

// ── Camera helpers ─────────────────────────────────────────────────────────
// Scan until ONE decoded QR string lands in qrResultBuf, or timeout/BACK.
// Returns true with qrResultBuf valid. Same qrScanOnce() pattern as
// ab_scan_to_add(): synchronous, live preview, camera torn down on exit.
static bool msScanOneQr(const char* header, const char* prompt, unsigned long timeoutMs) {
  spr.fillSprite(C_BG);
  uiHeaderIcon(header, C_BTC_ACCENT, MI_SCAN);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre(prompt, 120, 108); fEnd();
  dispPush(); delay(600);
  pwrBoost(); autoNetCancel();
  g_airgapLivePreview = true; g_airgapUrGot = 0; g_airgapUrTotal = 0;
  cameraStart(); qrFound = false;
  unsigned long ns = millis(), lastQR = 0; bool got = false;
  while (millis() - ns < timeoutMs) {
    esp_task_wdt_reset();
    btn4.poll();
    if (btn4.isPressed()) break;
    if (!qrFound && millis() - lastQR > QR_AIRGAP_SCAN_INTERVAL_MS) { lastQR = millis(); qrScanOnce(); }
    if (qrFound) { qrFound = false; got = true; break; }
  }
  g_airgapLivePreview = false; cameraStop(); pwrIdle();
  clearButtonPending(); drainButtonsAfterTransition();
  g_ceremonyStart = millis();
  return got;
}

// Scan an animated UR (any type) OR a plain-text QR into `out`. Returns the
// byte length, 0 on cancel/timeout, -1 on a bad sequence. `type_out` receives
// the UR type ("bytes", "crypto-psbt", ...) or "text" for a non-UR QR.
static int msScanUrOrText(const char* header, const char* prompt, uint8_t* out, size_t out_cap,
                          char type_out[24], unsigned long timeoutMs) {
  type_out[0] = 0;
  if (!urAirgapEnsure()) { dispError("UR: no memory"); errorPause(); return -1; }
  ur_decoder_reset(urAirgapDec);
  spr.fillSprite(C_BG);
  uiHeaderIcon(header, C_BTC_ACCENT, MI_SCAN);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre(prompt, 120, 108); fEnd();
  dispPush(); delay(600);
  pwrBoost(); autoNetCancel();
  g_airgapLivePreview = true; g_airgapUrGot = 0; g_airgapUrTotal = 0;
  cameraStart(); qrFound = false;
  static char* line = nullptr;
  if (!line) { line = (char*)ps_malloc(1024); if (!line) line = (char*)malloc(1024); }
  if (!line) { g_airgapLivePreview = false; cameraStop(); pwrIdle(); dispError("No memory"); errorPause(); return -1; }
  unsigned long ns = millis(), lastQR = 0; int result = 0;
  while (millis() - ns < timeoutMs) {
    esp_task_wdt_reset();
    btn4.poll();
    if (btn4.isPressed()) break;
    if (!qrFound && millis() - lastQR > QR_AIRGAP_SCAN_INTERVAL_MS) { lastQR = millis(); qrScanOnce(); }
    if (!qrFound) continue;
    qrFound = false;
    if (strncmp(qrResultBuf, "ur:", 3) == 0 || strncmp(qrResultBuf, "UR:", 3) == 0) {
      strncpy(line, qrResultBuf, 1023); line[1023] = 0;
      int fr = ur_feed(urAirgapDec, line);
      { int ng = (int)urAirgapDec->n_got; if (ng > g_airgapUrGot) g_airgapUrGot = ng;
        if (urAirgapDec->have_meta && (int)urAirgapDec->seqLen > g_airgapUrTotal) g_airgapUrTotal = (int)urAirgapDec->seqLen;
        if (g_airgapUrTotal > 0 && g_airgapUrGot > g_airgapUrTotal) g_airgapUrGot = g_airgapUrTotal; }
      if (fr < 0 && urAirgapDec->err) { result = -1; break; }
      if (fr == 1) {
        int mlen = ur_decoder_result(urAirgapDec, out, out_cap);
        if (mlen <= 0) { result = -1; break; }
        strncpy(type_out, urAirgapDec->ur_type, 23); type_out[23] = 0;
        result = mlen; break;
      }
      ns = millis();   // a good part resets the patience timer
    } else {
      size_t n = strlen(qrResultBuf);
      if (n == 0 || n >= out_cap) { result = -1; break; }
      memcpy(out, qrResultBuf, n); strcpy(type_out, "text");
      result = (int)n; break;
    }
  }
  if (result > 0) scanBarFinish();
  g_airgapLivePreview = false; cameraStop(); pwrIdle();
  clearButtonPending(); drainButtonsAfterTransition();
  g_ceremonyStart = millis();
  return result;
}

// ── Small drawing helpers ──────────────────────────────────────────────────
static void msFpStr(const uint8_t fp[4], char out[9]) {
  snprintf(out, 9, "%02x%02x%02x%02x", fp[0], fp[1], fp[2], fp[3]);
}
static void msPolicyStr(const ms_wallet_t* w, char* out, size_t cap) {
  snprintf(out, cap, "%u of %u", (unsigned)w->m, (unsigned)w->n);
}

// Wait for ENTER (true) / BACK (false) with a timeout. Feeds the watchdog.
static bool msWaitEnterBack(unsigned long timeoutMs) {
  drainButtonsAfterTransition();
  unsigned long t0 = millis();
  while (millis() - t0 < timeoutMs) {
    esp_task_wdt_reset(); delay(10);
    if (btn2.isPressed()) { g_ceremonyStart = millis(); return true; }
    if (btn4.isPressed()) { g_ceremonyStart = millis(); return false; }
  }
  return false;
}

// Cosigner list screen shared by Import-confirm and "Cosigners".
// 29 Oct 2026: paged, 6 fingerprints a page. The old single page stopped
// drawing at y 190, so a wallet with more than 7 cosigners could be registered
// without every key on screen. `foot` draws the hold footer (Register) or a
// plain BACK line.
#define MS_CS_PER_PAGE 6
static int msCosignerPages(const ms_wallet_t* w){ return (w->n + MS_CS_PER_PAGE - 1) / MS_CS_PER_PAGE; }
static void msDrawCosignersPage(const ms_wallet_t* w, const char* header, uint16_t accent, int page,
                                const char* holdAction, const char* sub, float hp) {
  spr.fillSprite(C_BG);
  uiHeaderIcon(header, accent, holdAction ? MI_KEYRING : MI_COSIGNERS);
  char pol[16]; msPolicyStr(w, pol, sizeof(pol));
  fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre(w->name, 120, 34); fEnd();
  int pages = msCosignerPages(w);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  { char l[48];
    if (pages > 1) snprintf(l, sizeof(l), "%s multisig   keys %d-%d of %u", pol, page * MS_CS_PER_PAGE + 1,
                            (page + 1) * MS_CS_PER_PAGE < w->n ? (page + 1) * MS_CS_PER_PAGE : w->n, (unsigned)w->n);
    else snprintf(l, sizeof(l), "Any %s can spend", pol);   // 26 Dec 2026: said "2 of 3 multisig, P2WSH"
    fDrawCentre(l, 120, 54); } fEnd();
  int y = 78;
  for (int i = page * MS_CS_PER_PAGE; i < w->n && i < (page + 1) * MS_CS_PER_PAGE; i++) {
    char fp[9]; msFpStr(w->cs[i].fp, fp);
    bool ours = (i == w->our_index);
    fSet(F_MONO); spr.setTextColor(ours ? C_EB_INK : C_EB_GREY);
    char row[16]; snprintf(row, sizeof(row), "%2d  %s", i + 1, fp);
    spr.drawString(row, 40, y); fEnd();
    if (ours) uiTrackLabel("THIS KEY", 178, y + 1, accent, 2);
    y += 18;
  }
  if (w->our_index == 0xFF) {
    fSet(F_BODY); spr.setTextColor(C_RED); fDrawCentre("This KEY is not one of its keys", 120, w->n <= 5 ? 174 : 184); fEnd();   // 26 Dec 2026: at 186 the footer cut it in half
  } else if (holdAction && w->n <= 5) {   // the check that matters before adding it; there is room up to five keys
    fSet(F_BODY); spr.setTextColor(C_EB_INK); fDrawCentre("Same codes in the app?", 120, 174); fEnd();
  }
  if (holdAction) uiHoldFooter(holdAction, sub, hp, accent);
  else { spr.fillRect(0, 200, 240, 40, C_BG); fSet(F_SMALL); spr.setTextColor(C_EB_GREY); fDrawCentre(sub ? sub : "BACK to leave", 120, 214); }
  dispPush();
}
// Read-only cosigner pages (COSIGNERS, NOT A COSIGNER). UP/DOWN page, ENTER or BACK leaves.
static void msShowCosigners(const ms_wallet_t* w, const char* header, uint16_t accent) {
  int page = 0, pages = msCosignerPages(w);
  msDrawCosignersPage(w, header, accent, page, nullptr, pages > 1 ? "DOWN for more   BACK to leave" : "BACK to leave", 0);
  drainButtonsAfterTransition();
  unsigned long t0 = millis();
  while (millis() - t0 < 60000UL) {
    esp_task_wdt_reset(); delay(10);
    if (btn4.isPressed() || btn2.isPressed()) { g_ceremonyStart = millis(); return; }
    int np = page;
    if (btn1.isPressed() && page < pages - 1) np = page + 1;
    else if (btn3.isPressed() && page > 0) np = page - 1;
    if (np != page) { page = np; t0 = millis(); g_ceremonyStart = millis();
      msDrawCosignersPage(w, header, accent, page, nullptr, page < pages - 1 ? "DOWN for more   BACK to leave" : "BACK to leave", 0); }
  }
}
// Register confirm: every page must be seen before the hold can register.
// Hold ENTER (1.5 s) registers, BACK cancels. Returns true to register.
static bool msConfirmRegister(const ms_wallet_t* w) {
  int page = 0, pages = msCosignerPages(w), seen = 0;
  auto draw = [&](float hp){
    bool all = (seen >= pages - 1);
    msDrawCosignersPage(w, "ADD WALLET?", C_BTC_ACCENT, page,
                        all ? "HOLD ENTER TO ADD" : "DOWN FOR MORE KEYS",
                        all ? "BACK cancels" : "See every key before adding it", hp);
  };
  draw(0);
  drainButtonsAfterTransition();
  unsigned long shown = millis(), t0 = millis(); float last = 0;
  while (millis() - t0 < 60000UL) {
    esp_task_wdt_reset(); delay(10);
    if (btn4.isPressed()) { g_ceremonyStart = millis(); return false; }
    btn2.isPressed();
    int np = page;
    if (btn1.isPressed() && page < pages - 1) np = page + 1;
    else if (btn3.isPressed() && page > 0) np = page - 1;
    if (np != page) { page = np; if (page > seen) seen = page; t0 = millis(); g_ceremonyStart = millis(); draw(0); continue; }
    if (seen < pages - 1) continue;
    float hp = holdSince(btn2, shown, 1500);
    if (hp >= 1.0f) { btn2.resetHold(); g_ceremonyStart = millis(); return true; }
    if (hp > 0 || last > 0) { uiHoldFooter("HOLD ENTER TO ADD", hp > 0 ? "Let go to stop" : "BACK cancels", hp, C_BTC_ACCENT);
                              dispPushRegion(0, 196, 240, 44); last = hp; t0 = millis(); }
  }
  return false;
}

// ── Import ────────────────────────────────────────────────────────────────
// Shared by the Multisig menu ("Import wallet") and by ST_AIRGAP_SIGN when a
// ur:bytes sequence is scanned in Send. Parses, checks membership, confirms
// on the trusted display, saves. Returns true if a wallet was added.
static int g_msJustAdded = -1;   // the slot the last import filled, this power-on
bool msImportConfig(const char* text, size_t len) {
  // Distinguish the two failure causes: no memory vs no BIP-48 key this life.
  // "Wallet key not ready" used to cover both and told you nothing.
  if (!msEnsureMem()) { dispError("No memory for wallets"); errorPause(); return false; }
  if (!g_ms_our_valid) { dispError("BIP-48 key unavailable"); errorPause(); return false; }
  static ms_wallet_t w;   // ~0.9KB, keep off the stack
  char err[32] = {0};
  if (!ms_config_parse(text, len, &w, err)) { dispError(err[0] ? err : "Bad wallet file"); errorPause(); return false; }
  bool member = ms_wallet_find_ours(&w, g_btc_master_fp, &g_ms_our_xpub);
  if (!member) {
    msShowCosigners(&w, "NOT IN THIS WALLET", C_RED);
    return false;
  }
  if (ms_store_find_same(g_ms, &w) >= 0) { dispError("Already added"); errorPause(); return false; }
  if (ms_store_free_slot(g_ms) < 0) { dispError("Wallet slots full (4)"); errorPause(); return false; }
  if (!msConfirmRegister(&w)) return false;   // 29 Oct 2026: hold ENTER, every key seen
  if (!ms_store_add(g_ms, &w)) { dispError("Could not add"); errorPause(); return false; }
  if (!ms_store_save()) { dispError("Save failed"); errorPause(); return false; }
  g_msJustAdded = ms_store_find_same(g_ms, &w);   // SET UP step 3 checks this one
  dispSuccess("Wallet added", w.name, C_BTC_ACCENT); errorPause();
  return true;
}

// Called from main.cpp ST_AIRGAP_SIGN when the scanned UR is "bytes".
#ifdef FAVILLA_QVAULT
static char pqvCodeOf(const uint8_t* msg, size_t n);
static bool pqvCanRun();
static void btcVaultTake(char code, const uint8_t* msg, size_t m);
#endif
bool msImportFromUrBytes(const uint8_t* msg, size_t msg_len) {
#ifdef FAVILLA_QVAULT
  // 11 Dec 2026: a vault's code scanned from the door's SIGN card goes to its own page (approve, or sign the spend).
  if (const char code = pqvCodeOf(msg, msg_len)) { if (pqvCanRun()) btcVaultTake(code, msg, msg_len); return true; }
#endif
  if (!g_ms_scratch) { dispError("No memory"); errorPause(); return false; }
  int n = ur_extract_bytes(msg, msg_len, g_ms_scratch, UR_MAX_MESSAGE - 1);
  if (n <= 0) { dispError("Not a wallet file"); errorPause(); return false; }
  g_ms_scratch[n] = 0;
  return msImportConfig((const char*)g_ms_scratch, (size_t)n);
}

static bool msImportScan() {   // true = a wallet was added
  if (!msEnsureMem() || !g_ms_scratch) { dispError("No memory"); errorPause(); return false; }
  char type[24];
  int n = msScanUrOrText("ADD THE WALLET", "Scan the wallet's code in the app", g_ms_scratch, UR_MAX_MESSAGE - 1, type, 120000UL);
  if (n < 0) { dispError("Bad QR sequence"); errorPause(); return false; }
  if (n == 0) return false;
  if (strcmp(type, "bytes") == 0) return msImportFromUrBytes(g_ms_scratch, (size_t)n);
  if (strcmp(type, "text") == 0) { g_ms_scratch[n] = 0; return msImportConfig((const char*)g_ms_scratch, (size_t)n); }
  dispError("Not a wallet file"); errorPause(); return false;
}

// ── Receive (browse + scan-to-verify) ────────────────────────────────────
static void msDrawReceive(const ms_wallet_t* w, uint32_t change, uint32_t index, const char* addr) {
  spr.fillSprite(C_BG);
  spr.fillRect(0, 0, 240, 20, 0x0000);
  spr.fillRect(0, 0, 3, 20, C_BTC_ACCENT);
  char t[40]; snprintf(t, sizeof(t), "%s #%u", change ? "Change" : "Receive", (unsigned)index);
  fSet(F_BODY); spr.setTextColor(C_BTC_ACCENT); spr.drawString(t, 8, 4); fEnd();
  fSet(F_BODY); spr.setTextColor(C_DIM);
  { int tw = spr.textWidth(w->name); spr.drawString(w->name, 240 - tw - 8, 4); } fEnd();

  // 62-char bech32 -> uppercase so the QR uses alphanumeric mode: version 3
  // holds 77 alnum chars at ECC_LOW (29 modules = 6 px each).
  char up[100]; size_t n = strlen(addr); if (n >= sizeof(up)) n = sizeof(up) - 1;
  for (size_t i = 0; i < n; i++) up[i] = (addr[i] >= 'a' && addr[i] <= 'z') ? (char)(addr[i] - 32) : addr[i];
  up[n] = 0;
  QRCode qr; uint8_t qrBuf[qrcode_getBufferSize(4)];
  int ver = (n <= 77) ? 3 : 4;
  if (qrcode_initText(&qr, qrBuf, ver, ECC_LOW, up) == 0) {
    int dim = qr.size, sc = 180 / dim; if (sc < 1) sc = 1;
    int px = dim * sc, ox = (240 - px) / 2, oy = 28 + (180 - px) / 2;
    spr.fillRoundRect(ox - 6, oy - 6, px + 12, px + 12, 6, C_QR_WHITE);
    for (int y = 0; y < dim; y++) for (int x = 0; x < dim; x++)
      if (qrcode_getModule(&qr, x, y)) spr.fillRect(ox + x * sc, oy + y * sc, sc, sc, C_QR_DARK);
  } else {
    fSet(F_BODY); spr.setTextColor(C_RED); fDrawCentre("QR error", 120, 110); fEnd();
  }
  fSet(F_MONO); spr.setTextColor(C_EB_GREY);
  char sa[32]; snprintf(sa, sizeof(sa), "%.8s...%s", addr, addr + n - 8);
  { int saw = spr.textWidth(sa); spr.drawString(sa, (240 - saw) / 2, 214); } fEnd();
  DISP_LOCK(); spr.pushSprite(0, 0); DISP_UNLOCK();
}

// Progress callback for the search: bar + watchdog.
static bool msSearchProgress(uint32_t done, uint32_t total) {
  esp_task_wdt_reset();
  int wdt = (int)((uint64_t)done * 200 / (total ? total : 1));
  spr.fillRect(20, 150, 200, 6, C_BORDER);
  spr.fillRect(20, 150, wdt, 6, C_BTC_ACCENT);
  dispPush();
  return true;
}

// The single-sig half of the search: P2WPKH from the account key, both chains, out from `centre` (where Receive has
// got to). The two chain keys are worked out once, so an address costs one derivation. No seed, no PIN.
static bool ssSearchSpk(const bip32_xpub* acct, const uint8_t* spk, size_t spk_len, uint32_t centre,
                        uint32_t* change_out, uint32_t* index_out, ms_progress_fn progress) {
  if (spk_len != 22 || spk[0] != 0x00 || spk[1] != 0x14) return false;
  bip32_xpub chain[2];
  for (uint32_t c = 0; c < 2; c++) if (!bip32_derive_child_pub(acct, c, &chain[c])) return false;
  if (centre > PSBT_CHANGE_GAP_LIMIT) centre = PSBT_CHANGE_GAP_LIMIT;
  const uint32_t total = (PSBT_CHANGE_GAP_LIMIT + 1) * 2; uint32_t done = 0;
  for (uint32_t d = 0; d <= PSBT_CHANGE_GAP_LIMIT; d++) for (int sign = 0; sign < (d ? 2 : 1); sign++) {
    const int64_t i = sign ? (int64_t)centre - d : (int64_t)centre + d;
    if (i < 0 || i > PSBT_CHANGE_GAP_LIMIT) continue;
    for (uint32_t c = 0; c < 2; c++) {
      bip32_xpub leaf; uint8_t h[20];
      if (bip32_derive_child_pub(&chain[c], (uint32_t)i, &leaf)) { hash160(leaf.pubkey, 33, h); if (memcmp(h, spk + 2, 20) == 0) { *change_out = c; *index_out = (uint32_t)i; return true; } }
      if ((++done & 15) == 0 && progress && !progress(done, total)) return false;
    }
  }
  return false;
}
static void btcSearchingPage() {
  spr.fillSprite(C_BG); uiNoHeader();   // 16 Dec 2026: the words say it
  fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre("Searching addresses", 120, 100); fEnd();
  fSet(F_BODY); spr.setTextColor(C_DIM); fDrawCentre("both chains, 0-1000", 120, 124); fEnd();
  dispPush();
}
static void btcMatchPage(const char* wallet, uint32_t change, uint32_t index, const char* addr) {
  spr.fillSprite(C_BG); uiNoHeader();   // 16 Dec 2026: the tick and the words carry it; the address gets the room
  uiBigTick(120, 38, C_BTC_ACCENT);   // centred (the old small tick sat at x 104)
  char l[40]; snprintf(l, sizeof(l), "%s address #%u of", change ? "Change" : "Receive", (unsigned)index);
  fSet(F_HEAD); spr.setTextColor(C_BTC_ACCENT); fDrawCentre("It matches", 120, 56); fEnd();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre(l, 120, 82);
  spr.setTextColor(C_EB_INK); fDrawCentre(wallet, 120, 100); fEnd();
  psbtDrawAddrWrapped(addr, 46, 130, C_EB_GREY);   // 21 x 7 px a line, centred
  dispPush();
}
static void btcNoMatchPage(const char* head, const char* l1, const char* l2) {
  spr.fillSprite(C_BG); uiNoHeader();   // 16 Dec 2026: the red cross and the words carry it
  spr.drawWideLine(108, 46, 132, 62, 3, C_RED); spr.drawWideLine(132, 46, 108, 62, 3, C_RED);
  fSet(F_HEAD); spr.setTextColor(C_RED); fDrawCentre(head, 120, 76); fEnd();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre(l1, 120, 102); fDrawCentre(l2, 120, 120);
  fDrawCentre("Do not send to it.", 120, 146); fEnd();
  dispPush();
}
// Search one multisig wallet and show the match. false = not in it (nothing is drawn).
static bool msFindAndShow(ms_wallet_t* w, const uint8_t* spk) {
  uint32_t c = 0, i = 0; char addr[100]; addr[0] = 0;
  if (!ms_search_spk(w, spk, 34, w->recv_bookmark, PSBT_CHANGE_GAP_LIMIT, &c, &i, msSearchProgress)) return false;
  ms_address(w, c, i, addr, sizeof(addr));
  btcMatchPage(w->name, c, i, addr);
  // 29 Oct 2026: persist the advance here. Receive used to write its own
  // (lower) index back on exit, undoing it, and Verify from the menu never saved.
  if (!c && i > w->recv_bookmark) { w->recv_bookmark = i; ms_store_save(); }
  return true;
}
// The camera, and the script the address pays. 0 = nothing to check (cancelled, or said why).
static size_t btcScanAddress(uint8_t spk[40]) {
  if (!msScanOneQr("CHECK AN ADDRESS", "Scan the address to check", 60000UL)) return 0;
  const size_t sl = ms_addr_to_spk(qrResultBuf, spk, 40);
  if (sl == 0) { dispError("Not a bc1 address"); errorPause(); }   // 27 Dec 2026: it said "Not a Bitcoin address", wrong for the old 1 and 3 kinds
  return sl;
}

// Scan an address QR and prove (or disprove) it belongs to wallet w (the multisig setup's step 3, and ENTER on its Receive page).
static void msVerifyAddress(ms_wallet_t* w) {
  uint8_t spk[40]; const size_t sl = btcScanAddress(spk);
  if (!sl) return;
  if (sl != 34 || spk[0] != 0x00 || spk[1] != 0x20) { dispError("Not a multisig address"); errorPause(); return; }
  btcSearchingPage();
  pwrBoost(); const bool found = msFindAndShow(w, spk); pwrIdle();
  if (!found) btcNoMatchPage("Not this wallet", "Not in the first 1000", "addresses of this wallet.");
  msWaitEnterBack(60000);
}
// RECEIVE > Check an address (27 Dec 2026, the owner): any wallet on this KEY, found from the address itself. A
// single-sig address and a multisig one pay different scripts, so only the wallets it could belong to are searched.
static void btcCheckAddress() {
  uint8_t spk[40]; const size_t sl = btcScanAddress(spk);
  if (!sl) return;
  const bool single = sl == 22 && spk[0] == 0x00 && spk[1] == 0x14, multi = sl == 34 && spk[0] == 0x00 && spk[1] == 0x20;
  if (single && !btc_load_account_xpub()) { dispError("Wallet not derived"); errorPause(); return; }   // never "not found" for a wallet it could not look in
  bool found = false;
  btcSearchingPage();
  pwrBoost();
  if (single) {
    uint32_t c = 0, i = 0; char addr[100];
    if (ssSearchSpk(&g_btc_account_xpub, spk, sl, g_btc_recv_index, &c, &i, msSearchProgress) && segwit_addr_encode("bc", 0, spk + 2, 20, addr)) { found = true; btcMatchPage("Single-sig", c, i, addr); }
  } else if (multi && g_ms) {
    for (int k = 0; k < MS_MAX_WALLETS && !found; k++) if (g_ms->w[k].valid && g_ms->w[k].our_index != 0xFF) found = msFindAndShow(&g_ms->w[k], spk);
  }
  pwrIdle();
  if (!found) btcNoMatchPage("Not found", "Not in the first 1000 addresses", "of any wallet on this KEY.");
  msWaitEnterBack(60000);
}

static void msReceive(ms_wallet_t* w) {
  uint32_t idx = w->recv_bookmark; char addr[100];
  if (!ms_address(w, 0, idx, addr, sizeof(addr))) { dispError("Derive failed"); errorPause(); return; }
  msDrawReceive(w, 0, idx, addr);
  drainButtonsAfterTransition();
  unsigned long t0 = millis();
  while (millis() - t0 < 300000UL) {
    esp_task_wdt_reset(); delay(5);
    bool moved = false;
    if (btn1.isPressed()) { if (idx < PSBT_CHANGE_GAP_LIMIT) { idx++; moved = true; } }
    else if (btn3.isPressed()) { if (idx > 0) { idx--; moved = true; } }
    else if (btn2.isPressed()) { g_ceremonyStart = millis(); msVerifyAddress(w); if (!ms_address(w, 0, idx, addr, sizeof(addr))) return; msDrawReceive(w, 0, idx, addr); drainButtonsAfterTransition(); t0 = millis(); continue; }
    else if (btn4.isPressed()) break;
    if (moved) {
      g_ceremonyStart = millis(); t0 = millis();
      if (!ms_address(w, 0, idx, addr, sizeof(addr))) { dispError("Derive failed"); errorPause(); return; }
      msDrawReceive(w, 0, idx, addr);
    }
  }
  if (idx > w->recv_bookmark) { w->recv_bookmark = idx; ms_store_save(); }   // forward only (29 Oct 2026)
}

// ── Key export pager (shared by the cosigner and single-sig exports) ─────
// Three pages, BTN1/BTN3 to move, ENTER or BACK to exit:
//   page 1  animated UR crypto-account (ONE descriptor)
//   page 2  a single static QR of `json` (Coldcard-format)
//   page 3  a single static QR of `text` (descriptor / key expression)
// The first cosigner export shipped a crypto-account holding BOTH the wpkh
// and wsh descriptors; Sparrow tolerates that, BlueWallet takes the first one,
// finds single-sig where a cosigner belongs and answers "invalid cosigner". So:
// one descriptor per QR, always.
// 29 Oct 2026: QRTFT::show draws no labels (the QR owns the screen), so a
// paged export never said which page was showing. Each page change now shows
// a short title card first: what this QR is, and page N of M.
static void msPageCard(const char* what, int page, int pages) {
  spr.fillSprite(C_BG);
  char pg[24]; snprintf(pg, sizeof(pg), "PAGE %d OF %d", page + 1, pages);
  uiTrackLabel(pg, 120, 84, C_EB_GREY);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  if (spr.textWidth(what) <= 220) spr.drawString(what, 120 - spr.textWidth(what) / 2, 104);
  else { fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_INK); uiWrapCentre(what, 108, 210, 18, 3); }
  fEndHard();
  { int w = pages * 5 + (pages - 1) * 7, x = 120 - w / 2;
    for (int i = 0; i < pages; i++) spr.fillRect(x + i * 12, 150, 5, 5, i == page ? C_EB_BRASS : C_EB_LINE); }
  // Every pager page is public data (xpubs, descriptors): say so, plainly.
  spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { const char* a = "Public key only. It can't spend.";
    const char* b = "Safe to scan into your wallet app.";
    spr.drawString(a, 120 - spr.textWidth(a) / 2, 174); spr.drawString(b, 120 - spr.textWidth(b) / 2, 192); }
  fEndHard();
  dispPush();
  delay(700);
}
static void btcExportPager(const uint8_t* acct, size_t al, const char* json, const char* text,
                           const char* jsonLabel, const char* textLabel) {
  static char (*frags)[640] = nullptr;
  if (!frags) { frags = (char(*)[640])ps_malloc(8 * 640); if (!frags) frags = (char(*)[640])malloc(8 * 640); }
  if (!frags) { dispError("No memory"); errorPause(); return; }
  int nf = ur_encode_message("crypto-account", acct, al, frags, 640, 8);
  if (nf < 1) { dispError("UR encode failed"); errorPause(); return; }
  char fpl[24]; snprintf(fpl, sizeof(fpl), "fp %02x%02x%02x%02x",
                         g_btc_master_fp[0], g_btc_master_fp[1], g_btc_master_fp[2], g_btc_master_fp[3]);
  int page = 0, fi = 0; unsigned long lastFrame = 0, shownAt = millis(); bool redraw = true;
  clearButtonPending(); btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
  while (millis() - shownAt < 300000UL) {
    esp_task_wdt_reset(); delay(15);
    if (btn1.isPressedFresh(shownAt)) { page = (page + 1) % 3; redraw = true; fi = 0; g_ceremonyStart = millis(); }
    else if (btn3.isPressedFresh(shownAt)) { page = (page + 2) % 3; redraw = true; fi = 0; g_ceremonyStart = millis(); }
    if (btn2.isPressedFresh(shownAt) || btn4.isPressedFresh(shownAt)) break;
    if (redraw) msPageCard(page == 0 ? "Favilla, Sparrow" : page == 1 ? jsonLabel : textLabel, page, 3);
    if (page == 0) {
      if (redraw || (nf > 1 && millis() - lastFrame > 500)) {
        lastFrame = millis(); qrDisp.showUrFrame(frags[fi], fi, nf); fi = (fi + 1) % nf; redraw = false;
      }
    } else if (redraw) {
      showQR(page == 1 ? json : text, page == 1 ? jsonLabel : textLabel, fpl);
      redraw = false;
    }
  }
}

// ── Export cosigner key (multisig, m/48'/0'/0'/2') ────────────────────────
//   page 1  UR crypto-account, wsh descriptor ONLY   (Sparrow scan, Keystone-style)
//   page 2  Coldcard JSON {"xfp","p2wsh_deriv","p2wsh":"Zpub..."}   (BlueWallet
//           cosigner import, Sparrow "Coldcard Multisig"). Zpub, not xpub: the
//           SLIP-132 version bytes are how that format signals P2WSH.
//   page 3  [fp/48h/0h/0h/2h]xpub...   (manual entry, no camera)
static bool msExportKey() {   // true = it was shown
  if (!g_ms_our_valid) { dispError("BIP-48 key unavailable"); errorPause(); return false; }
  static uint8_t acct[512];
  size_t al = ms_export_crypto_account(g_btc_master_fp, nullptr, &g_ms_our_xpub, acct, sizeof(acct));
  if (!al) { dispError("Export failed"); errorPause(); return false; }
  char zp[128];
  if (!ms_xpub_to_string(&g_ms_our_xpub, MS_VER_ZPUB, zp, sizeof(zp))) { dispError("Zpub encode failed"); errorPause(); return false; }
  char json[260];
  snprintf(json, sizeof(json),
           "{\"xfp\":\"%02X%02X%02X%02X\",\"p2wsh_deriv\":\"m/48'/0'/0'/2'\",\"p2wsh\":\"%s\"}",
           g_btc_master_fp[0], g_btc_master_fp[1], g_btc_master_fp[2], g_btc_master_fp[3], zp);
  char expr[200]; ms_key_expr(g_btc_master_fp, &g_ms_our_xpub, expr, sizeof(expr));
  btcExportPager(acct, al, json, expr, "BlueWallet", "Paste as text");
  return true;
}

// ── Export single-sig account key (m/84'/0'/0') ───────────────────────────
// Replaces the old btc_show_export(), which showed one static QR of
// wpkh([fp/84h/0h/0h]zpub...). That did carry the fingerprint, but a zpub
// inside a descriptor is non-standard (BIP-380 descriptors carry xpubs), it
// had no /<0;1>/* chain suffix, and there was no form BlueWallet could read.
//   page 1  UR crypto-account, wpkh descriptor ONLY
//   page 2  Coldcard JSON {"xfp","bip84":{"deriv","xpub","_pub":"zpub..."}}
//           (BlueWallet watch-only import, Sparrow "Coldcard" file/scan)
//   page 3  wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)   standard descriptor, text
void btcExportSingleSig() {
  if (!g_btc_xpub_valid) { dispError("Wallet not derived"); errorPause(); return; }
  static uint8_t acct[512];
  size_t al = ms_export_crypto_account(g_btc_master_fp, &g_btc_account_xpub, nullptr, acct, sizeof(acct));
  if (!al) { dispError("Export failed"); errorPause(); return; }
  char xp[128], zp[128];
  if (!ms_xpub_to_string(&g_btc_account_xpub, MS_VER_XPUB, xp, sizeof(xp)) ||
      !bip84_serialise_xpub_struct(&g_btc_account_xpub, BIP84_NETWORK_MAINNET, zp, sizeof(zp))) {
    dispError("Key encode failed"); errorPause(); return;
  }
  char fpU[9]; snprintf(fpU, sizeof(fpU), "%02X%02X%02X%02X",
                        g_btc_master_fp[0], g_btc_master_fp[1], g_btc_master_fp[2], g_btc_master_fp[3]);
  static char json[420];
  snprintf(json, sizeof(json),
           "{\"xfp\":\"%s\",\"bip84\":{\"name\":\"p2wpkh\",\"xfp\":\"%s\",\"deriv\":\"m/84'/0'/0'\",\"xpub\":\"%s\",\"_pub\":\"%s\"}}",
           fpU, fpU, xp, zp);
  char desc[220];
  snprintf(desc, sizeof(desc), "wpkh([%02x%02x%02x%02x/84h/0h/0h]%s/<0;1>/*)",
           g_btc_master_fp[0], g_btc_master_fp[1], g_btc_master_fp[2], g_btc_master_fp[3], xp);
  btcExportPager(acct, al, json, desc, "BlueWallet", "Paste as text");
}

// ── Per-wallet admin menu (23 Sep 2026: Receive + Verify moved up to the
// door's RECEIVE menu, so this is cosigners + delete only) ──────────────────
// WALLET INFO (25 Sep 2026): what this wallet is, in one screen. The
// checksum is the eight characters to read against Sparrow / Nunchuk.
static void msWalletInfo(const ms_wallet_t* w) {
  static PS_ARRAY(char, desc, 1200); char cs[9] = "--------";
  bool ok = ms_wallet_descriptor(w, desc, sizeof(desc), cs);
  spr.fillSprite(C_BG); uiHeaderIcon("WALLET INFO", C_BTC_ACCENT, MI_INFO);
  fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre(w->name, 120, 44); fEnd();
  char line[48];
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  snprintf(line, sizeof(line), "%u of %u   P2WSH sortedmulti", (unsigned)w->m, (unsigned)w->n);
  fDrawCentre(line, 120, 72);
  fDrawCentre("m/48'/0'/0'/2'", 120, 90);
  fEnd();
  fSet(F_BODY); spr.setTextColor(C_EB_INK);
  if (w->our_index < w->n) {
    const uint8_t* f = w->cs[w->our_index].fp;
    snprintf(line, sizeof(line), "This KEY: cosigner %u of %u", (unsigned)w->our_index + 1, (unsigned)w->n);
    fDrawCentre(line, 120, 118);
    snprintf(line, sizeof(line), "fp %02x%02x%02x%02x", f[0], f[1], f[2], f[3]);
    fDrawCentre(line, 120, 136);
  } else {
    fDrawCentre("This KEY: not a cosigner", 120, 118);
  }
  fEnd();
  fSet(F_SMALL); spr.setTextColor(C_EB_GREY); fDrawCentre("descriptor checksum", 120, 162); fEnd();
  fSet(F_HEAD); spr.setTextColor(ok ? C_BTC_ACCENT : C_RED); fDrawCentre(ok ? cs : "unavailable", 120, 178); fEnd();
  pinDrawLabel("PRESS BACK", 212, C_EB_GREY);
  dispPush();
  msWaitEnterBack(60000);
}
// EXPORT DESCRIPTOR: the full descriptor as one text QR (Sparrow, Nunchuk,
// Core all import this). Up to ~5 cosigners fits QR v20; larger wallets
// fall back to one QR per cosigner key expression, paged with UP/DOWN.
static void msExportDescriptor(const ms_wallet_t* w) {
  static PS_ARRAY(char, desc, 1200); char cs[9];
  if (!ms_wallet_descriptor(w, desc, sizeof(desc), cs)) { dispError("Descriptor failed"); errorPause(); return; }
  char foot[24]; snprintf(foot, sizeof(foot), "#%s", cs);
  if (strlen(desc) <= 858) {
    showQR(desc, "Wallet descriptor", foot);
    msWaitEnterBack(300000);
    return;
  }
  int page = 0; unsigned long shownAt = millis(); bool redraw = true;
  clearButtonPending();
  while (millis() - shownAt < 300000UL) {
    esp_task_wdt_reset(); delay(15);
    if (btn1.isPressed()) { page = (page + 1) % w->n; redraw = true; g_ceremonyStart = millis(); }
    else if (btn3.isPressed()) { page = (page + w->n - 1) % w->n; redraw = true; g_ceremonyStart = millis(); }
    if (btn2.isPressed() || btn4.isPressed()) break;
    if (redraw) {
      char expr[200], lab[32];
      ms_key_expr(w->cs[page].fp, &w->cs[page].xpub, expr, sizeof(expr));
      snprintf(lab, sizeof(lab), "Cosigner %d of %u", page + 1, (unsigned)w->n);
      msPageCard(lab, page, w->n);
      showQR(expr, lab, foot);
      redraw = false;
    }
  }
}

static const char* msWalletItems[] = { "Wallet info", "Descriptor", "Cosigners", "Delete wallet" };
static const char* msWalletDescs[]  = { "Policy and checksum", "QR for any wallet app", "Keys and fingerprints", "Forget this wallet" };
static const uint8_t msWalletIcons[] = { MI_INFO, MI_QR, MI_COSIGNERS, MI_TRASH };
#define MS_WALLET_ITEMS 4
static void msWalletMenu(int slot) {
  ms_wallet_t* w = &g_ms->w[slot];
  int idx = 0;
  drainButtonsAfterTransition();
  dispCardList(w->name, msWalletItems, msWalletDescs, MS_WALLET_ITEMS, idx, C_BTC_ACCENT, true, -1, 3, msWalletIcons, MI_KEYRING);
  while (true) {
    esp_task_wdt_reset(); delay(5);
    if (tickSleepGesture()) continue;
    if (btn1.isPressed()) { idx = (idx + 1) % MS_WALLET_ITEMS; g_ceremonyStart = millis(); dispCardList(w->name, msWalletItems, msWalletDescs, MS_WALLET_ITEMS, idx, C_BTC_ACCENT, true, -1, 3, msWalletIcons, MI_KEYRING); }
    else if (btn3.isPressed()) { idx = (idx + MS_WALLET_ITEMS - 1) % MS_WALLET_ITEMS; g_ceremonyStart = millis(); dispCardList(w->name, msWalletItems, msWalletDescs, MS_WALLET_ITEMS, idx, C_BTC_ACCENT, true, -1, 3, msWalletIcons, MI_KEYRING); }
    else if (btn4.isPressed()) { g_ceremonyStart = millis(); return; }
    else if (btn2.isPressed()) {
      g_ceremonyStart = millis();
      switch (idx) {
        case 0: msWalletInfo(w); break;
        case 1: msExportDescriptor(w); break;
        case 2: msShowCosigners(w, "COSIGNERS", C_BTC_ACCENT); break;
        case 3: {
          spr.fillSprite(C_BG); uiHeaderIcon("DELETE WALLET?", C_RED, MI_TRASH);
          fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre(w->name, 120, 50); fEnd();
          fSet(F_BODY); spr.setTextColor(C_EB_GREY);
          fDrawCentre("The KEY forgets this wallet.", 120, 80);
          fDrawCentre("Funds are unaffected.", 120, 98); fEnd();
          uiHoldFooter("HOLD ENTER TO DELETE", "BACK keeps it", 0, C_RED);
          dispPush();
          // 29 Oct 2026: a hold of ENTER, not a tap. BACK keeps the wallet.
          bool del = false;
          { unsigned long shown = millis(), t0 = millis(); float last = 0;
            drainButtonsAfterTransition();
            while (millis() - t0 < 30000UL) {
              esp_task_wdt_reset(); delay(10);
              if (btn4.isPressed()) break;
              btn2.isPressed();
              float hp = holdSince(btn2, shown, 1500);
              if (hp >= 1.0f) { del = true; btn2.resetHold(); break; }
              if (hp > 0 || last > 0) { uiHoldFooter("HOLD ENTER TO DELETE", hp > 0 ? "Let go to stop" : "BACK keeps it", hp, C_RED);
                                        dispPushRegion(0, 196, 240, 44); last = hp; t0 = millis(); }
            } }
          if (del) { ms_store_remove(g_ms, slot); ms_store_save(); dispSuccess("Deleted", "Wallet removed", C_BTC_ACCENT); errorPause(); return; }
          break;
        }
      }
      drainButtonsAfterTransition();
      dispCardList(w->name, msWalletItems, msWalletDescs, MS_WALLET_ITEMS, idx, C_BTC_ACCENT, true, -1, 3, msWalletIcons, MI_KEYRING);
    }
  }
}

// ── Generic scrolling list with the ceremony idle refresh. Returns the
// chosen index or -1 on BACK. Keeps the four door sub-menus to one shape. ──
static int msPickFrom(const char* title, const char** items, int n, const char** descs = nullptr,
                      const uint8_t* icons = nullptr, uint8_t titleIcon = MI_NONE, int start = 0) {
  int idx = start;
  drainButtonsAfterTransition();
  dispCardList(title, items, descs, n, idx, C_BTC_ACCENT, true, -1, -1, icons, titleIcon);
  while (true) {
    esp_task_wdt_reset(); delay(5);
    if (tickSleepGesture()) continue;
    if (btn1.isPressed())      { idx = (idx + 1) % n;     g_ceremonyStart = millis(); dispCardList(title, items, descs, n, idx, C_BTC_ACCENT, true, -1, -1, icons, titleIcon); }
    else if (btn3.isPressed()) { idx = (idx + n - 1) % n; g_ceremonyStart = millis(); dispCardList(title, items, descs, n, idx, C_BTC_ACCENT, true, -1, -1, icons, titleIcon); }
    else if (btn4.isPressed()) { g_ceremonyStart = millis(); return -1; }
    else if (btn2.isPressed()) { g_ceremonyStart = millis(); return idx; }
  }
}
// 13 Dec 2026 (the owner): the same list with the vault door's fast scroll (passkey_life.inc, 11az): a tap moves
// one row and wraps; held, UP or DOWN repeats after 0.4 s (8 rows a second), 25 a second after 1.5 s, and stops at
// the ends. Letting go stops on that row.
static int msPickFast(const char* title, const char** items, int n, const char** descs = nullptr) {
  int idx = 0, hDir = 0; uint32_t hT0 = 0, hLast = 0;
  drainButtonsAfterTransition();
  dispCardList(title, items, descs, n, idx, C_BTC_ACCENT, true);
  while (true) {
    esp_task_wdt_reset(); delay(5);
    if (tickSleepGesture()) continue;
    bool draw = false;
    if (btn1.isPressed())      { idx = (idx + 1) % n;     hDir = 1;  hT0 = btn1.pressStart; hLast = millis(); draw = true; }
    else if (btn3.isPressed()) { idx = (idx + n - 1) % n; hDir = -1; hT0 = btn3.pressStart; hLast = millis(); draw = true; }
    else if (btn4.isPressed()) { g_ceremonyStart = millis(); return -1; }
    else if (btn2.isPressed()) { g_ceremonyStart = millis(); return idx; }
    else if (hDir) {
      Button& b = hDir > 0 ? btn1 : btn3;
      if (b.stable != LOW || b.pressStart != hT0) hDir = 0;
      else {
        const uint32_t el = millis() - hT0;
        if (el >= 400 && millis() - hLast >= (el >= 1500 ? 40u : 125u)) {
          hLast = millis();
          const int ns = idx + hDir;
          if (ns >= 0 && ns < n) { idx = ns; draw = true; }
        }
      }
    }
    if (draw) { g_ceremonyStart = millis(); dispCardList(title, items, descs, n, idx, C_BTC_ACCENT, true); }
  }
}
// Wallet descriptions: "2 of 3 multisig" for registered wallets.
static void msWalletDesc(const ms_wallet_t* w, char* out, size_t cap) {
  snprintf(out, cap, "%u of %u multisig", (unsigned)w->m, (unsigned)w->n);
}

// A multisig wallet that this seed is not a cosigner of can show its cosigners
// and be deleted, but must not hand out addresses.
static bool msOursOrRefuse(ms_wallet_t* w) {
  if (w->our_index != 0xFF) return true;
  dispError("Not this seed's wallet"); errorPause(); return false;
}

// ── RECEIVE (door row 2) ───────────────────────────────────────────────────
// Single-sig, each multisig wallet by name, Check an address. 27 Dec 2026: the same page with no multisig too (it went
// straight to the single-sig address), or checking an address would have no place for most owners.
// Step 3 of the multisig setup: Check an address the app shows. `slot` >= 0: that wallet. Else the only one, or the owner picks.
static void msVerifyPick(int slot) {
  const int cnt = btcMsCount();
  if (!g_ms || cnt == 0) { dispError("Add the wallet first"); errorPause(); return; }
  if (slot < 0 || slot >= MS_MAX_WALLETS || !g_ms->w[slot].valid) {
    const char* vi[MS_MAX_WALLETS]; const char* vd[MS_MAX_WALLETS]; int vs[MS_MAX_WALLETS]; int vn = 0;
    static char wd[MS_MAX_WALLETS][20]; uint8_t ic[MS_MAX_WALLETS];
    for (int i = 0; i < MS_MAX_WALLETS; i++) if (g_ms->w[i].valid) { msWalletDesc(&g_ms->w[i], wd[i], sizeof wd[i]); vi[vn] = g_ms->w[i].name; vd[vn] = wd[i]; vs[vn] = i; ic[vn] = MI_KEYRING; vn++; }
    const int vp = vn == 1 ? 0 : msPickFrom("Check it", vi, vn, vd, ic, MI_VERIFY);
    if (vp < 0) return;
    slot = vs[vp];
  }
  if (msOursOrRefuse(&g_ms->w[slot])) msVerifyAddress(&g_ms->w[slot]);
}

void btcReceiveMenu() {
  const char* items[MS_MAX_WALLETS + 2]; int slots[MS_MAX_WALLETS + 2]; uint8_t icons[MS_MAX_WALLETS + 2];
  const char* descs[MS_MAX_WALLETS + 2]; static char wd[MS_MAX_WALLETS][20];
  while (true) {
    int n = 0;
    items[n] = "Single-sig"; descs[n] = "Your everyday wallet"; slots[n] = -1; icons[n] = MI_KEY; n++;
    if (g_ms) for (int i = 0; i < MS_MAX_WALLETS; i++) if (g_ms->w[i].valid) { msWalletDesc(&g_ms->w[i], wd[i], sizeof wd[i]); items[n] = g_ms->w[i].name; descs[n] = wd[i]; slots[n] = i; icons[n] = MI_KEYRING; n++; }
    items[n] = "Check an address"; descs[n] = "Scan it from the app"; slots[n] = -2; icons[n] = MI_VERIFY; n++;
    int pick = msPickFrom("Receive", items, n, descs, icons, MI_RECEIVE);
    if (pick < 0) return;
    if (slots[pick] == -1) { btc_show_receive(); continue; }
    if (slots[pick] == -2) { btcCheckAddress(); continue; }
    if (msOursOrRefuse(&g_ms->w[slots[pick]])) msReceive(&g_ms->w[slots[pick]]);
  }
}

// ── ADDRESSES ONLY: the address-only wallet (5 Dec 2026; its row was "Send addresses" until 27 Dec) ─────────────────────
// Instead of the account xpub, the phone gets a numbered batch of addresses
// (src/fvab.h, docs/ADDRESS_ONLY_WALLET.md): nothing in it gives away other
// addresses or any pubkey. Batch k = receive 100k..100k+99 and change
// 20k..20k+19; the phone asks for the next batch when it runs low. One
// animated QR, UR "bytes". The title card uses msPageCard's layout and type.
#include "fvab.h"
static void btcAddrCard(uint32_t first) {
  spr.fillSprite(C_BG);
  char rng[32]; snprintf(rng, sizeof(rng), "ADDRESSES %lu TO %lu", (unsigned long)first, (unsigned long)(first + 99));
  uiTrackLabel(rng, 120, 84, C_EB_GREY);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  { const char* t = "Address-only"; spr.drawString(t, 120 - spr.textWidth(t) / 2, 104); }
  fEndHard();
  spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { const char* a = "Addresses only. No key.";
    const char* b = "Scan it in the Favilla app.";
    spr.drawString(a, 120 - spr.textWidth(a) / 2, 174); spr.drawString(b, 120 - spr.textWidth(b) / 2, 192); }
  fEndHard();
  dispPush();
  delay(900);
}
static void btcSendAddresses() {
  if (!btc_load_account_xpub()) { dispError("Wallet not derived"); errorPause(); return; }
  static const char* items[10]; static const char* descs[10]; static char it[10][24], ds[10][24];
  for (int k = 0; k < 10; k++) {
    snprintf(it[k], sizeof it[k], "%d to %d", k * 100, k * 100 + 99);
    snprintf(ds[k], sizeof ds[k], k ? "Next batch, change %d+" : "First batch", k * 20);
    items[k] = it[k]; descs[k] = ds[k];
  }
  const int k = msPickFrom("Addresses only", items, 10, descs, nullptr, MI_KEYSHIELD);
  if (k < 0) return;
  spr.fillSprite(C_BG); uiHeaderIcon("ADDRESSES", C_BTC_ACCENT, MI_KEYSHIELD);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre("Working out 120 addresses", 120, 108); fEnd();
  dispPush();
  static PS_ARRAY(uint8_t, msg, 3328);
  const size_t hdr = ur_cbor_w_bstr_hdr(msg, fvab_size(100, 20));          // UR "bytes" is a CBOR byte string
  const size_t n = fvab_build(msg + hdr, sizeof(msg) - hdr, g_btc_master_fp, btc_derive_pubkey_pub,
                              (uint32_t)k * 100u, 100, (uint32_t)k * 20u, 20);
  esp_task_wdt_reset();
  if (!n) { dispError("Address batch failed"); errorPause(); return; }
  LOG_BOOT("[btc] address-only batch %d: receive %d-%d, change %d-%d, %u bytes\n", k, k * 100, k * 100 + 99, k * 20, k * 20 + 19, (unsigned)n);
  static char (*frags)[640] = nullptr;
  if (!frags) { frags = (char(*)[640])ps_malloc(64 * 640); if (!frags) frags = (char(*)[640])malloc(64 * 640); }
  if (!frags) { dispError("No memory"); errorPause(); return; }
  const int nf = ur_encode_message("bytes", msg, hdr + n, frags, 640, 64);
  if (nf < 1) { dispError("UR encode failed"); errorPause(); return; }
  btcAddrCard((uint32_t)k * 100u);
  int fi = 0; unsigned long lastFrame = 0, shownAt = millis();
  clearButtonPending(); btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
  while (millis() - shownAt < 300000UL) {
    esp_task_wdt_reset(); delay(15);
    if (btn2.isPressedFresh(shownAt) || btn4.isPressedFresh(shownAt)) break;
    btn1.isPressedFresh(shownAt); btn3.isPressedFresh(shownAt);
    if (millis() - lastFrame > 300) { lastFrame = millis(); qrDisp.showUrFrame(frags[fi], fi, nf); fi = (fi + 1) % nf; g_ceremonyStart = millis(); }
  }
  clearButtonPending();
}

// ── QUANTUM-SAFE VAULT, TEST (6 Dec 2026, docs/PQSB_SPLIT.md) ─────────────
// Needs the vault TEST G0 image (g0 env g0_pqv). A vault is SegWit PQSB's lock at level 80 or 88
// (picked on this screen, never by the phone), number 0..9, its secrets from the seed, the number
// and the level: vault 1 at 80 and vault 1 at 88 are two different vaults. Show: spend PIN, the G0 makes the public lock
// (commitments, key, the top 51 bits of each secret: FVPL), shown as an animated UR "bytes" QR.
// Sign: scan the phone's request (FVPS), show what it pays, ENTER, spend PIN, the G0 checks it all
// and keeps its never-twice record, then the openings (FVPW) as a QR. Nothing here trusts the
// request: the G0 rebuilds the transaction from its own secrets and refuses anything else.
// The levels this KEY makes and signs: 80 and 88 (256 times the forgery work). 64 and 72 are too weak to offer.
// Two locks (8 Dec 2026, firmware issue #121): PQSB's lock with tags over groups, which a new vault gets
// (113 commitments, 8 positions, about 20 times fewer tries; the level byte has 0x80 set), and the first
// lock, with pins (79 commitments, 9 positions), kept so that a vault made before can still be shown and spent.
#ifdef FAVILLA_QVAULT   // 11io: parked for the first release (g0_signer.h)
static bool pqvLevelOk(uint8_t level) { const uint8_t b = level & 0x7F; return b == 80 || b == 88; }
static const char* pqvLockName(uint8_t level) { return (level & 0x80) ? "V2" : "V1"; }

#include "pqv_icon.h"   // the app's vault symbol (scripts/make_pqv_icon.py)
static void pqvCard(const char* label, const char* title, const char* a, const char* b) {
  spr.fillSprite(C_BG);
  blitA4(PQV_ICON_A4, PQV_ICON_W, PQV_ICON_H, PQV_ICON_RB, 120, 44, C_BTC_ACCENT, C_BG);
  uiTrackLabel(label, 120, 84, C_EB_GREY);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  spr.drawString(title, 120 - spr.textWidth(title) / 2, 104);
  fEndHard();
  spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  spr.drawString(a, 120 - spr.textWidth(a) / 2, 174); spr.drawString(b, 120 - spr.textWidth(b) / 2, 192);
  fEndHard();
  dispPush();
  delay(900);
}

// The vault's address: P2WSH of the program at FVPL/FVPS bytes 10..41.
static bool pqvAddr(const uint8_t program[32], char out[100]) { return segwit_addr_encode("bc", 0, program, 32, out); }

// Spend PIN until right or cancelled: 1 with the inner packet, 0 cancelled, -1 failed.
static int pqvSpendPin(uint8_t pkt[G0_SEED_IN_LEN], uint8_t* kind, const char* working, const char* done) {
  while (true) {
    if (!btcCollectSpendPin()) { mbedtls_platform_zeroize(pkt, G0_SEED_IN_LEN); return 0; }
    pinAnimSetup("BTC PIN", PIN_NEW_LEN, working, done, false);
    pinAnimWorking();
    int w;
    { BgSpin _s(C_EB_BRASS); w = btcWitnessedSpendOpen(true, false, pkt, kind); }
    if (w == 0) { mbedtls_platform_zeroize(pkt, G0_SEED_IN_LEN); pinAnimFail("WRONG BTC PIN"); continue; }
    if (w < 0)  { mbedtls_platform_zeroize(pkt, G0_SEED_IN_LEN); return -1; }
    return 1;
  }
}

// An animated UR "bytes" QR of payload, until ENTER or BACK (5 min).
static void pqvShowUr(const uint8_t* payload, size_t n) {
  static PS_ARRAY(uint8_t, msg, 3328);
  if (n + 3 > sizeof(msg)) { dispError("Too big for a QR"); errorPause(); return; }
  const size_t hdr = ur_cbor_w_bstr_hdr(msg, n);
  memcpy(msg + hdr, payload, n);
  static char (*frags)[640] = nullptr;
  if (!frags) { frags = (char(*)[640])ps_malloc(64 * 640); if (!frags) frags = (char(*)[640])malloc(64 * 640); }
  if (!frags) { dispError("No memory"); errorPause(); return; }
  const int nf = ur_encode_message("bytes", msg, hdr + n, frags, 640, 64);
  mbedtls_platform_zeroize(msg, hdr + n);
  if (nf < 1) { dispError("UR encode failed"); errorPause(); return; }
  int fi = 0; unsigned long lastFrame = 0, shownAt = millis();
  clearButtonPending(); btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
  while (millis() - shownAt < 300000UL) {
    esp_task_wdt_reset(); delay(15);
    if (btn2.isPressedFresh(shownAt) || btn4.isPressedFresh(shownAt)) break;
    btn1.isPressedFresh(shownAt); btn3.isPressedFresh(shownAt);
    if (millis() - lastFrame > 300) { lastFrame = millis(); qrDisp.showUrFrame(frags[fi], fi, nf); fi = (fi + 1) % nf; g_ceremonyStart = millis(); }
  }
  for (int i = 0; i < nf; i++) mbedtls_platform_zeroize(frags[i], 640);
  clearButtonPending();
}

static const char* pqvRcText(uint8_t rc) {
  switch (rc) {
    case 0xFE: return "Flash the vault test G0";
    case 0x82: return "Not this KEY's vault";
    case 0x83: return "Outputs not accepted";
    case 0x84: case 0x85: return "Spend does not match vault";
    case 0x86: return "Vault already opened";
    case 0x88: return "Spend is time-locked";
    case 0x89: return "Found outside the room";       // the strong option (10 Dec 2026)
    case 0x8A: return "Not the approved number";
    case 0x8B: return "Payment not approved first";
    case 0xC4: return "Another payment approved";   // one approval a vault (12 Dec 2026)
    case 0xC5: return "Approval limit reached";     // 13 Dec 2026: at most 3 approvals a vault, the extra ones confirmed
    case 0xC2: return "Vault records full";
    case 0xC3: return "Record write failed";
    default:   return "Vault not opened";
  }
}

// True when the BITCOIN door is open and this G0 is the vault test image (asked before any PIN).
static bool pqvReady() {
  if (!g_btc_xpub_valid) { dispError("Open the Bitcoin door first"); errorPause(); return false; }
  uint8_t o[8]; size_t n = 0; uint8_t rc = 0xFF;
  // No spinner here (11 Dec 2026): the answer takes a few milliseconds, and an unarmed BgSpin drew the old ring over the menu.
  const bool ok = g0_pqv(0, 0, 0, nullptr, 0, nullptr, 0, o, sizeof o, &n, &rc);
  if (!ok || n != 4 || memcmp(o, "PQV1", 4)) { dispError(rc == 0xFE ? "Flash the vault test G0" : "Signer did not answer"); errorPause(); return false; }
  return true;
}

#define PQV_VAULTS 100   // 13 Dec 2026 (the owner): vaults 0 to 99, picked with the fast scroll (was 0 to 9)
static void btcVaultShow() {
  static const char* items[PQV_VAULTS]; static const char* descs[PQV_VAULTS]; static char it[PQV_VAULTS][12];
  for (int k = 0; k < PQV_VAULTS; k++) { snprintf(it[k], sizeof it[k], "Vault %d", k); items[k] = it[k]; descs[k] = "One deposit only"; }
  const int k = msPickFast("Show vault", items, PQV_VAULTS, descs);
  if (k < 0) return;
  static const char* lvItems[] = { "Level 80", "Level 88" };
  static const char* lvDescs[] = { "The quicker search", "256x harder to forge" };
  const int lp = msPickFrom("Vault level", lvItems, 2, lvDescs);
  if (lp < 0) return;
  // 10 Dec 2026, the strong option (docs/PQSB_SPLIT.md 13): a strong vault has secrets of its own, and the G0 opens
  // it only for a payment approved on this KEY before the search (Scan a vault code). Its change can go into the next one.
  // 17 Dec 2026 (the owner): strong vaults only. The plain vault lets a hacked phone or searching computer pick
  // the nonce (#123); the strong one is what the outside review covers (docs/PQSB_SPLIT.md 13.7). A plain vault
  // made before still spends as it always did (op 2 is unchanged), so a funded one can be moved out; this menu
  // just no longer makes new ones.
  if (!pqvReady()) return;
  const bool strong = true;
  const uint8_t level = (uint8_t)((lp == 1 ? 88 : 80) | 0x80);
  uint8_t pkt[G0_SEED_IN_LEN] = {0}; uint8_t kind = 0;
  if (pqvSpendPin(pkt, &kind, "MAKING VAULT", "VAULT READY") != 1) return;
  static PS_ARRAY(uint8_t, lock, 3200);
  size_t n = 0; uint8_t rc = 0xFF; bool ok;
  emberWorkingArm(32);
  { BgSpin _s(C_EB_BRASS); ok = g0_pqv(strong ? 4 : 1, level, (uint32_t)k, nullptr, 0, pkt, kind, lock, sizeof lock, &n, &rc); }
  mbedtls_platform_zeroize(pkt, sizeof pkt);
  if (!ok || n < 42 || memcmp(lock, "FVPL", 4) || lock[4] != (strong ? 2 : 1) || lock[5] != level || lock[6] != (uint8_t)k) {
    dispError(pqvRcText(rc)); errorPause(); return;
  }
  pinAnimSuccess();
  char addr[100]; pqvAddr(lock + 10, addr);
  LOG_BOOT("[pqv] %svault %d (level %u, lock %s): %s, public lock %u bytes\n", strong ? "strong " : "", k, level & 0x7F, pqvLockName(level), addr, (unsigned)n);
  char lbl[28];
  if (strong) snprintf(lbl, sizeof lbl, "STRONG %d  LEVEL %u", k, level & 0x7F); else snprintf(lbl, sizeof lbl, "VAULT %d  LEVEL %u %s", k, level & 0x7F, pqvLockName(level));
  char tail[24]; snprintf(tail, sizeof tail, "%.8s...%.6s", addr, addr + strlen(addr) - 6);
  pqvCard(lbl, "Quantum vault", tail, "Send it one payment only.");   // audit V3: a second coin here is stuck
  pqvShowUr(lock, n);
}

// FVPS v1, read only to show it: the G0 checks every byte again against its own lock.
// The phone sends v2 (the deposit transaction attached); src/pqv_req.h proves the amount and cuts it to v1.
#include "pqv_req.h"
struct pqv_req_view { bool timelocked; uint8_t level; uint32_t index; uint8_t program[32]; uint64_t amount; uint8_t n_out; uint64_t value[4]; uint8_t spk[4][34]; uint8_t spk_len[4]; };
static bool pqvParseReq(const uint8_t* p, size_t n, pqv_req_view* v) {
  if (n < 42 + 53 || memcmp(p, "FVPS", 4) || p[4] != 1) return false;
  v->level = p[5]; v->index = p[6] | (uint32_t)p[7] << 8 | (uint32_t)p[8] << 16 | (uint32_t)p[9] << 24;
  memcpy(v->program, p + 10, 32);
  size_t k = 42 + 32 + 4;
  v->amount = 0; for (int i = 7; i >= 0; i--) v->amount = v->amount << 8 | p[k + i];
  { // audit V1: the G0 refuses a time-locked spend; refused here too, before any PIN
    const uint32_t seq = p[k + 8] | (uint32_t)p[k + 9] << 8 | (uint32_t)p[k + 10] << 16 | (uint32_t)p[k + 11] << 24;
    const uint32_t lt = p[k + 12] | (uint32_t)p[k + 13] << 8 | (uint32_t)p[k + 14] << 16 | (uint32_t)p[k + 15] << 24;
    v->timelocked = !(seq & 0x80000000u) || lt < 500000000u || lt - 500000000u >= (1u << 29);
  }
  k += 8 + 4 + 4;
  v->n_out = p[k++];
  if (v->n_out < 1 || v->n_out > 4) return false;   // the last may be the nonce of a strong vault's payment (OP_RETURN, no value)
  uint64_t sum = 0;
  for (int o = 0; o < v->n_out; o++) {
    if (k + 9 > n) return false;
    v->value[o] = 0; for (int i = 7; i >= 0; i--) v->value[o] = v->value[o] << 8 | p[k + i];
    k += 8; v->spk_len[o] = p[k++];
    if (v->spk_len[o] > 34 || k + v->spk_len[o] > n) return false;
    memcpy(v->spk[o], p + k, v->spk_len[o]); k += v->spk_len[o];
    if (v->value[o] > v->amount - sum) return false;
    sum += v->value[o];
  }
  return k + ((v->level & 0x80) ? 16u + 3u : 18u) == n;   // an entry and a sign a position; with tags, the three tags' entries
}

// Which vault code a scanned UR "bytes" message holds: 'N' a payment to approve (FVPN), 'S' a spend to sign (FVPS),
// 0 neither. The message is a CBOR byte string: its header is 1 to 3 bytes.
static char pqvCodeOf(const uint8_t* msg, size_t n) {
  if (!n) return 0;
  const size_t off = msg[0] == 0x59 ? 3 : msg[0] == 0x58 ? 2 : (msg[0] & 0xE0) == 0x40 ? 1 : 0;
  if (!off || n < off + 4) return 0;
  return !memcmp(msg + off, "FVPN", 4) ? 'N' : !memcmp(msg + off, "FVPS", 4) ? 'S' : 0;
}
static bool pqvCanRun() {
  if (!g_ceremonyBoot) { dispError("Sign in a Bitcoin life"); errorPause(); return false; }
  if (!pqvReady()) return false;
  if (!msEnsureMem()) { dispError("No memory"); errorPause(); return false; }
  return true;
}

// SIGN A VAULT SPEND, from a scanned UR "bytes" message (the app's FVPS request).
static void btcVaultSignMsg(const uint8_t* msg, size_t m) {
  static PS_ARRAY(uint8_t, req, UR_MAX_MESSAGE);
  int rl = ur_extract_bytes(msg, m, req, sizeof req);
  // F1 (6 Dec 2026): the amount comes from the deposit transaction, proven by its txid, never on trust.
  size_t v1 = 0; uint64_t proven = 0;
  const bool strong = rl > 4 && req[4] == 3;          // version 3: a strong vault's spend, read before the check cuts it to v1
  const int pr = (rl > 0) ? pqv_req_from_v2(req, (size_t)rl, &v1, &proven) : PQVR_FORMAT;
  if (pr != PQVR_OK) {
    dispError(pr == PQVR_OLD ? "Update the app: no deposit" : pr == PQVR_PREV ? "Deposit does not match" :
              pr == PQVR_NOT_VAULT ? "Deposit not to this vault" : pr == PQVR_AMOUNT ? "Amount does not match" :
              "Not a vault spend");
    errorPause(); return;
  }
  rl = (int)v1;
  pqv_req_view v;
  if (!pqvParseReq(req, (size_t)rl, &v) || v.amount != proven) { dispError("Not a vault spend"); errorPause(); return; }
  if (v.timelocked) { dispError("Spend is time-locked"); errorPause(); return; }
  if (!pqvLevelOk(v.level) || v.index > PQV_VAULTS - 1 || (strong && !(v.level & 0x80))) { dispError("Not a vault of this KEY"); errorPause(); return; }

  // What it pays, before anything is opened.
  char vaddr[100], a[100], amt[32];
  pqvAddr(v.program, vaddr);
  snprintf(approvalLine1, sizeof approvalLine1, "Vault %lu spend", (unsigned long)v.index);
  approvalExtrasClear();
  approvalBody[0] = 0;
  formatSats(v.amount, amt);
  { char t[220]; snprintf(t, sizeof t, "FROM %sVAULT %lu, LEVEL %u, %s\n%s\nHOLDS %s sats (proven)\n", strong ? "STRONG " : "", (unsigned long)v.index, v.level & 0x7F, pqvLockName(v.level), vaddr, amt); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); }
  uint64_t sum = 0;
  for (int o = 0; o < v.n_out; o++) {
    if (v.spk_len[o] > 0 && v.spk[o][0] == 0x6a) {       // the payment's nonce: no value, not an address
      if (!strong || o != v.n_out - 1 || v.value[o] != 0) { approvalBody[0] = 0; dispError("Outputs not accepted"); errorPause(); return; }
      strncat(approvalBody, "\nTHE KEY'S NUMBER (no value)\n", APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); continue;
    }
    if (!psbtSpkToAddr(v.spk[o], v.spk_len[o], a)) strcpy(a, "(unknown script)");
    formatSats(v.value[o], amt); sum += v.value[o];
    char t[200]; snprintf(t, sizeof t, "\nSEND %s sats\n%s\n", amt, a);
    strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody));
  }
  if (sum > v.amount || !pqv_fee_ok(v.amount, v.amount - sum)) { approvalBody[0] = 0; dispError(sum > v.amount ? "Outputs not accepted" : "Fee too high: check the fee"); errorPause(); return; }
  formatSats(v.amount - sum, amt);
  { char t[200]; snprintf(t, sizeof t, "\nFEE %s sats\n\nThis vault opens once, for this transaction only.%s", amt, strong ? " It must be the payment you approved." : ""); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); }
  g_approval_scroll = 0;
  dispApprovalScroll(g_approval_scroll);
  const unsigned long shownAt = millis();
  drainButtonsAfterTransition();
  bool go = false;
  while (true) {
    esp_task_wdt_reset(); delay(20);
    int maxScroll = g_approval_content_h - APV_VIEW_H; if (maxScroll < 0) maxScroll = 0;
    const int STEP = APV_VIEW_H * 3 / 4;
    if (btn3.isPressed()) { if (g_approval_scroll > 0) { g_approval_scroll -= STEP; if (g_approval_scroll < 0) g_approval_scroll = 0; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn1.isPressed()) { if (maxScroll > 0) { g_approval_scroll += STEP; if (g_approval_scroll > maxScroll) g_approval_scroll = maxScroll; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn2.isPressedFresh(shownAt)) { go = true; break; }
    if (btn4.isPressed()) break;
    g_ceremonyStart = millis();
  }
  approvalBody[0] = 0;
  if (!go) { dispError("Cancelled"); delay(800); return; }

  uint8_t pkt[G0_SEED_IN_LEN] = {0}; uint8_t kind = 0;
  if (pqvSpendPin(pkt, &kind, "OPENING VAULT", "VAULT OPENED") != 1) return;
  static PS_ARRAY(uint8_t, ans, 2304);
  size_t n = 0; uint8_t rc = 0xFF; bool ok;
  emberWorkingArm(32);
  { BgSpin _s(C_EB_BRASS); ok = g0_pqv(strong ? 5 : 2, v.level, v.index, req, (size_t)rl, pkt, kind, ans, sizeof ans, &n, &rc); }
  mbedtls_platform_zeroize(pkt, sizeof pkt);
  if (!ok || n < 7 || memcmp(ans, "FVPW", 4) || ans[4] != 1) { dispError(pqvRcText(rc)); errorPause(); return; }
  pinAnimSuccess();
  LOG_BOOT("[pqv] vault %lu opened: %u bytes of openings\n", (unsigned long)v.index, (unsigned)n);
  char lbl[28]; snprintf(lbl, sizeof lbl, "VAULT %lu  LEVEL %u %s", (unsigned long)v.index, v.level & 0x7F, pqvLockName(v.level));
  pqvCard(lbl, "Opened", "For this spend only.", "Scan it, then send it at once.");
  pqvShowUr(ans, n);
  mbedtls_platform_zeroize(ans, n);
}

// 13 Dec 2026: the warning before a second or third approval for one vault. HOLD ENTER (1.5 s) goes on, BACK stops.
static bool pqvMoreApprovalOk(uint32_t index, unsigned level) {
  snprintf(approvalLine1, sizeof approvalLine1, "Vault %lu again", (unsigned long)index);
  snprintf(approvalBody, APPROVAL_BODY_SZ,
           "A DIFFERENT PAYMENT for this vault was approved before.\n\n"
           "Approving another gives a hacked phone or searching computer a slightly better chance to forge the spend: "
           "with 2 approvals level %u acts like %u, with 3 (the most) like about %u.\n\n"
           "Only go on if you are sure this phone was not compromised.\n\n"
           "The vault still opens once, for one of the approved payments.", level, level - 1, level - 2);
  g_approval_scroll = 0;
  dispApproval();
  drainButtonsAfterTransition();
  bool go = false;
  while (true) {
    esp_task_wdt_reset(); delay(20);
    int maxScroll = g_approval_content_h - APV_VIEW_H; if (maxScroll < 0) maxScroll = 0;
    const int STEP = APV_VIEW_H * 3 / 4;
    if (btn3.isPressed()) { if (g_approval_scroll > 0) { g_approval_scroll -= STEP; if (g_approval_scroll < 0) g_approval_scroll = 0; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn1.isPressed()) { if (maxScroll > 0) { g_approval_scroll += STEP; if (g_approval_scroll > maxScroll) g_approval_scroll = maxScroll; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn4.isPressed()) break;
    if (apvHoldTick(g_apv_shown_ms)) { go = true; break; }
    g_ceremonyStart = millis();
  }
  approvalBody[0] = 0;
  if (!go) { dispError("Cancelled"); delay(800); }
  return go;
}

// APPROVE A PAYMENT (10 Dec 2026, the strong option, docs/PQSB_SPLIT.md 13). Before any search the phone shows
// the payment of a strong vault (FVPN): the deposit proves the amount (src/pqv_req.h), the owner sees the address,
// the change and the fee, and on ENTER and the spend PIN the G0 records the approval and gives the payment's
// nonce, with the next strong vault's public lock when the change goes there. Shown back as FVNR:
//   "FVNR" | 1 | nonce 32 | change | [length u16 | the change vault's FVPL]
static void btcVaultApproveMsg(const uint8_t* msg, size_t m) {
  static PS_ARRAY(uint8_t, pay, UR_MAX_MESSAGE);
  const int pl = ur_extract_bytes(msg, m, pay, sizeof pay);
  size_t body = 0; pqv_fvpn_t f;
  const int pr = (pl > 0) ? pqv_req_from_fvpn(pay, (size_t)pl, &body, &f) : PQVR_FORMAT;
  if (pr != PQVR_OK) {
    dispError(pr == PQVR_PREV ? "Deposit does not match" : pr == PQVR_NOT_VAULT ? "Deposit not to this vault" :
              pr == PQVR_AMOUNT ? "Amount does not match" : pr == PQVR_FEE ? "Fee too high: check the fee" : "Not a payment to approve");
    errorPause(); return;
  }
  if (!pqvLevelOk(f.level) || f.index > PQV_VAULTS - 2 + (f.change == 1 ? 0 : 1)) { dispError("Not a vault of this KEY"); errorPause(); return; }

  char vaddr[100], a[100], amt[32];
  pqvAddr(pay + 10, vaddr);
  snprintf(approvalLine1, sizeof approvalLine1, "Vault %lu payment", (unsigned long)f.index);
  approvalExtrasClear();
  approvalBody[0] = 0;
  formatSats(f.amount, amt);
  { char t[220]; snprintf(t, sizeof t, "FROM STRONG VAULT %lu, LEVEL %u\n%s\nHOLDS %s sats (proven)\n", (unsigned long)f.index, f.level & 0x7F, vaddr, amt); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); }
  if (!psbtSpkToAddr(f.pay_spk, f.pay_spk_len, a)) { approvalBody[0] = 0; dispError("Outputs not accepted"); errorPause(); return; }
  formatSats(f.pay, amt);
  { char t[200]; snprintf(t, sizeof t, "\nSEND %s sats\n%s\n", amt, a); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); }
  if (f.change == 1) {
    formatSats(f.change_amount, amt);
    char t[160]; snprintf(t, sizeof t, "\nCHANGE %s sats\ninto strong vault %lu (made now)\n", amt, (unsigned long)f.index + 1); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody));
  } else if (f.change == 2) {
    if (!psbtSpkToAddr(f.change_spk, f.change_spk_len, a)) { approvalBody[0] = 0; dispError("Outputs not accepted"); errorPause(); return; }
    formatSats(f.change_amount, amt);
    char t[240]; snprintf(t, sizeof t, "\nCHANGE %s sats\n%s\nAn ordinary address: an ordinary key.\n", amt, a); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody));
  }
  formatSats(f.amount - f.pay - f.change_amount, amt);
  { char t[200]; snprintf(t, sizeof t, "\nFEE %s sats\n\nApprove before the search. The vault will open for this payment only.", amt); strncat(approvalBody, t, APPROVAL_BODY_SZ - 1 - strlen(approvalBody)); }
  g_approval_scroll = 0;
  dispApprovalScroll(g_approval_scroll);
  const unsigned long shownAt = millis();
  drainButtonsAfterTransition();
  bool go = false;
  while (true) {
    esp_task_wdt_reset(); delay(20);
    int maxScroll = g_approval_content_h - APV_VIEW_H; if (maxScroll < 0) maxScroll = 0;
    const int STEP = APV_VIEW_H * 3 / 4;
    if (btn3.isPressed()) { if (g_approval_scroll > 0) { g_approval_scroll -= STEP; if (g_approval_scroll < 0) g_approval_scroll = 0; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn1.isPressed()) { if (maxScroll > 0) { g_approval_scroll += STEP; if (g_approval_scroll > maxScroll) g_approval_scroll = maxScroll; dispApprovalScroll(g_approval_scroll); } continue; }
    if (btn2.isPressedFresh(shownAt)) { go = true; break; }
    if (btn4.isPressed()) break;
    g_ceremonyStart = millis();
  }
  approvalBody[0] = 0;
  if (!go) { dispError("Cancelled"); delay(800); return; }

  // the G0's APPROVE request: the program, the coin (prev txid, vout, amount: proven above from the deposit), then
  // the recipient and the change exactly as the phone sent them. The coin is in the approval (12 Dec 2026, review on
  // PQSB issue 7): the nonce names this deposit and no other.
  uint8_t ap[32 + 44 + 43 + 1 + 8 + 35]; size_t al = 32 + 44;
  if (body < 87 || body - 87 > sizeof ap - al) { dispError("Not a payment to approve"); errorPause(); return; }
  memcpy(ap, pay + 10, 32); memcpy(ap + 32, pay + 42, 44); memcpy(ap + al, pay + 87, body - 87); al += body - 87;
  static PS_ARRAY(uint8_t, got, 3200);
  static PS_ARRAY(uint8_t, reply, 3300);
  size_t n = 0; uint8_t rc = 0xFF; bool ok = false;
  // 13 Dec 2026 (the owner): a vault already approved for a different payment is not a flat refusal. The KEY warns
  // what another approval costs and asks for a HOLD of ENTER, then the spend PIN again, and the G0 takes it (op 7)
  // up to 3 approvals a vault. The vault still opens once.
  for (int pass = 0; pass < 2; pass++) {
    uint8_t pkt[G0_SEED_IN_LEN] = {0}; uint8_t kind = 0;
    if (pqvSpendPin(pkt, &kind, "APPROVING", "APPROVED") != 1) return;
    n = 0; rc = 0xFF;
    emberWorkingArm(32);
    { BgSpin _s(C_EB_BRASS); ok = g0_pqv(pass ? 7 : 3, f.level, f.index, ap, al, pkt, kind, got, sizeof got, &n, &rc); }
    mbedtls_platform_zeroize(pkt, sizeof pkt);
    if (pass == 0 && ok && rc == 0xC4) { if (!pqvMoreApprovalOk(f.index, f.level & 0x7F)) return; continue; }
    break;
  }
  const bool withVault = f.change == 1;
  if (!ok || rc != 0 || n < 32 || (withVault ? (n < 32 + 42 || memcmp(got + 32, "FVPL", 4) || got[36] != 2) : n != 32)) { dispError(pqvRcText(rc)); errorPause(); return; }
  pinAnimSuccess();
  size_t k = 0;
  memcpy(reply, "FVNR", 4); k = 4; reply[k++] = 1; memcpy(reply + k, got, 32); k += 32; reply[k++] = f.change;
  if (withVault) { const size_t fl = n - 32; reply[k++] = (uint8_t)fl; reply[k++] = (uint8_t)(fl >> 8); memcpy(reply + k, got + 32, fl); k += fl; }
  LOG_BOOT("[pqv] strong vault %lu: payment approved, change %u, reply %u bytes\n", (unsigned long)f.index, f.change, (unsigned)k);
  char lbl[28]; snprintf(lbl, sizeof lbl, "STRONG %lu  LEVEL %u", (unsigned long)f.index, f.level & 0x7F);
  pqvCard(lbl, "Approved", "The KEY's number for it.", withVault ? "With the change vault." : "Scan it, then search.");
  pqvShowUr(reply, k);
}

// One scan for both (11 Dec 2026, the owner): the KEY reads which code it is, a payment to approve (FVPN) or a
// spend to sign (FVPS), and opens that page. The door's SIGN card does the same (msImportFromUrBytes), so neither
// needs picking from a menu.
static void btcVaultTake(char code, const uint8_t* msg, size_t m) {
  if (code == 'N') btcVaultApproveMsg(msg, m); else btcVaultSignMsg(msg, m);
}
static void btcVaultScan() {
  if (!pqvCanRun()) return;
  char type[24];
  int m = msScanUrOrText("VAULT CODE", "Scan the app's moving code", g_ms_scratch, UR_MAX_MESSAGE - 1, type, 120000UL);
  if (m < 0) { dispError("Bad QR sequence"); errorPause(); return; }
  if (m == 0) return;
  const char code = strcmp(type, "bytes") == 0 ? pqvCodeOf(g_ms_scratch, (size_t)m) : 0;
  if (!code) { dispError("Not a vault code"); errorPause(); return; }
  btcVaultTake(code, g_ms_scratch, (size_t)m);
}

// ROOM LEFT (11 Dec 2026): the G0 keeps 42 vault records for the life of the KEY (g0/parked/pqv_glue.inc). A strong
// payment takes two (its approval and its opening), and an approved vault's opening has one kept for it. The G0's
// op 6 gives the page: records in all, blank, kept.
static void btcVaultRoom() {
  if (!pqvReady()) return;
  uint8_t o[8]; size_t n = 0; uint8_t rc = 0xFF;
  const bool ok = g0_pqv(6, 0, 0, nullptr, 0, nullptr, 0, o, sizeof o, &n, &rc);
  if (!ok || n != 3) { dispError("Flash the newer vault G0"); errorPause(); return; }
  const int total = o[0], blank = o[1], kept = o[2], spare = blank > kept ? blank - kept : 0;
  char big[16], a[40], b[40];
  snprintf(big, sizeof big, "%d left", spare / 2);
  snprintf(a, sizeof a, "%d of %d records blank", blank, total);
  if (kept) snprintf(b, sizeof b, "%d kept for approved vaults", kept); else snprintf(b, sizeof b, "A strong payment uses 2");
  pqvCard("STRONG PAYMENTS", big, a, b);
  drainButtonsAfterTransition();
  const unsigned long t0 = millis();
  while (millis() - t0 < 20000UL) { esp_task_wdt_reset(); delay(20); if (btn2.isPressed() || btn4.isPressed()) break; g_ceremonyStart = millis(); }
}

static const char* btcVaultItems[] = { "Show a vault", "Scan a vault code", "Room left" };
static const char* btcVaultDescs[] = { "Its address for the app", "Approve or sign: it knows", "Payments this KEY can do" };
static void btcVaultMenu() {
  while (true) {
    int pick = msPickFrom("Quantum vault", btcVaultItems, 3, btcVaultDescs);
    if (pick < 0) return;
    if (pick == 0) btcVaultShow(); else if (pick == 1) btcVaultScan(); else btcVaultRoom();
  }
}
#endif  // FAVILLA_QVAULT

// ── WALLETS (door card 3) ──────────────────────────────────────────────────
// Single-sig (info / address book), each multisig wallet (cosigners / delete),
// Connect the app, Set up multisig.
static const char* btcSingleSigItems[] = { "Wallet info", "Address book"
#ifdef FAVILLA_QVAULT
  , "Quantum vault"
#endif
};
static const char* btcSingleSigDescs[] = { "Account key and path", "Saved destinations"
#ifdef FAVILLA_QVAULT
  , "Test: needs the vault G0"
#endif
};   // 5 Dec 2026: + Send addresses; 6 Dec: + Quantum vault (test)
static const uint8_t btcSingleSigIcons[] = { MI_INFO, MI_BOOK
#ifdef FAVILLA_QVAULT
  , MI_NONE
#endif
};
static void btcSingleSigMenu() {
  while (true) {
    int pick = msPickFrom("Single-sig", btcSingleSigItems, (int)(sizeof btcSingleSigItems / sizeof *btcSingleSigItems), btcSingleSigDescs, btcSingleSigIcons, MI_KEY);
    if (pick < 0) return;
    switch (pick) {
      case 0: btc_show_wallet_info(); break;
      case 1: btc_show_addrbook(); break;
#ifdef FAVILLA_QVAULT
      case 2: btcVaultMenu(); break;
#endif
    }
  }
}
// 23 Nov 2026 (#57): clear the coin memory. Only needed when a coin was first
// signed with a wrong amount (the attack's first round), so its true amount is
// now refused. A hold of ENTER, as Delete wallet.
static void btcForgetCoinHistory() {
  spr.fillSprite(C_BG); uiHeaderIcon("FORGET HISTORY?", C_RED, MI_FORGET);
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  fDrawCentre("The KEY forgets the amounts", 120, 62);
  fDrawCentre("it signed coins with.", 120, 80);
  fDrawCentre("Only do this if a coin's", 120, 110);
  fDrawCentre("real amount is refused.", 120, 128); fEnd();
  uiHoldFooter("HOLD ENTER TO FORGET", "BACK keeps it", 0, C_RED);
  dispPush();
  bool go = false;
  { unsigned long shown = millis(), t0 = millis(); float last = 0;
    drainButtonsAfterTransition();
    while (millis() - t0 < 30000UL) {
      esp_task_wdt_reset(); delay(10);
      if (btn4.isPressed()) break;
      btn2.isPressed();
      float hp = holdSince(btn2, shown, 1500);
      if (hp >= 1.0f) { go = true; btn2.resetHold(); break; }
      if (hp > 0 || last > 0) { uiHoldFooter("HOLD ENTER TO FORGET", hp > 0 ? "Let go to stop" : "BACK keeps it", hp, C_RED);
                                dispPushRegion(0, 196, 240, 44); last = hp; t0 = millis(); }
    } }
  if (go) { cmForgetAll(); dispSuccess("Forgotten", "Coin history cleared", C_BTC_ACCENT); errorPause(); }
  drainButtonsAfterTransition();
}
// USB data in the BITCOIN door (14 Dec 2026): the owner's switch, Coldcard style. Off detaches the KEY from the
// computer at once and on every entry to the door; the cable still charges.
static void btcUsbToggle() {
  const bool on = !btcUsbOn();
  btcUsbSave(on); btcUsbApply(on);
  dispSuccess(on ? "USB data on" : "USB data off", on ? "USB works as before" : "Charging only in BITCOIN", C_BTC_ACCENT); errorPause();
}
// SET UP MULTISIG (26 Dec 2026, the owner: "easier for less technical people"). One row in WALLETS where there
// were two, in the wrong order (Import before Join). The three steps the app walks through, each KEY in turn:
// share this KEY, add the finished wallet, check one address. The page moves on to the next step by itself; any
// step can be opened at any time, since the app does the other KEYs in between and this one may have slept.
static void btcSetupMultisig() {
  static const char* items[] = { "1 Share this KEY", "2 Add the wallet", "3 Check it" };
  static const char* descs[] = { "Show its code to the app", "Scan the app's code", "Scan an address to test" };
  static const uint8_t icons[] = { MI_QR, MI_SCAN, MI_VERIFY };
  int at = 0; g_msJustAdded = -1;
  while (true) {
    const int pick = msPickFrom("Set up", items, 3, descs, icons, MI_KEYRING, at);
    if (pick < 0) return;
    at = pick;
    if (pick == 0)      { if (msExportKey()) at = 1; }
    else if (pick == 1) { if (msImportScan()) at = 2; }
    else                msVerifyPick(g_msJustAdded);
  }
}
// CONNECT THE APP (27 Dec 2026, the owner): a new owner's first step, under its own name. It was two rows inside
// Single-sig, the first called "Send addresses", which reads as sending coins.
static void btcConnectApp() {
  static const char* items[] = { "Addresses only", "Watch-only key" };
  static const char* descs[] = { "Private. Best for Favilla", "For Sparrow. Sees all" };
  static const uint8_t icons[] = { MI_KEYSHIELD, MI_EYE };
  while (true) {
    const int pick = msPickFrom("Connect the app", items, 2, descs, icons, MI_NONE);
    if (pick < 0) return;
    if (pick == 0) btcSendAddresses(); else btcExportSingleSig();
  }
}
// Settings > Device > Regulatory (29 Dec 2026, 11ja, the owner: the same path in every mode). The page is NOSTR mode's own.
static void regDraw();   // key/menus.inc
static void btcDeviceMenu() {
  const char* items[] = {"Regulatory"}; const char* descs[] = {"RCM mark and model"}; const uint8_t icons[] = {MI_LABEL};
  while (msPickFrom("Device", items, 1, descs, icons, MI_DEVICE) == 0) {
    regDraw(); drainButtonsAfterTransition();
    while (true) {
      esp_task_wdt_reset(); delay(5);
      if (tickSleepGesture()) continue;
      if (btn4.isPressed() || btn2.isPressed()) { g_ceremonyStart = millis(); break; }
    }
  }
}
// BITCOIN's own settings (27 Dec 2026): these two sat among the wallets.
void runPassphraseApp();   // passphrase_app.h
void btcSettingsMenu() {
  while (true) {
    const char* items[4]; const char* descs[4]; uint8_t icons[4]; void (*go[4])(); int n = 0;
    auto row = [&](const char* name, const char* desc, uint8_t icon, void (*f)()) { items[n] = name; descs[n] = desc; icons[n] = icon; go[n] = f; n++; };
    if (btcUsbSwitchable()) row("USB data", btcUsbOn() ? "On. Select to turn off" : "Off: charging only", MI_USB, []{ btcUsbToggle(); });   // 14 Dec 2026
    row("Passphrase", "Make one, test its card", MI_KEYSHIELD, []{ runPassphraseApp(); });   // 1 Jan 2027
    row("Forget history", "Clear remembered amounts", MI_FORGET, []{ btcForgetCoinHistory(); });   // 23 Nov 2026 (#57)
    row("Device", "Regulatory", MI_DEVICE, []{ btcDeviceMenu(); });   // last, as in NOSTR mode
    const int pick = msPickFrom("Settings", items, n, descs, icons, MI_GEAR);
    if (pick < 0) return;
    go[pick]();
  }
}
void btcWalletsMenu() {
  const char* items[MS_MAX_WALLETS + 4]; int slots[MS_MAX_WALLETS + 4]; uint8_t icons[MS_MAX_WALLETS + 4];
  const char* descs[MS_MAX_WALLETS + 4]; static char wd[MS_MAX_WALLETS][20];
  while (true) {
    int n = 0;
    items[n] = "Single-sig"; descs[n] = "Info, address book"; slots[n] = -1; icons[n] = MI_KEY; n++;
    if (g_ms) for (int i = 0; i < MS_MAX_WALLETS; i++) if (g_ms->w[i].valid) { msWalletDesc(&g_ms->w[i], wd[i], sizeof wd[i]); items[n] = g_ms->w[i].name; descs[n] = wd[i]; slots[n] = i; icons[n] = MI_KEYRING; n++; }
    items[n] = "Connect the app"; descs[n] = "Favilla or Sparrow"; slots[n] = -3; icons[n] = MI_PHONE; n++;
    items[n] = "Set up multisig"; descs[n] = "Several KEYs, one wallet"; slots[n] = -2; icons[n] = MI_SETUP; n++;
    int pick = msPickFrom("Wallets", items, n, descs, icons, MI_WALLETS);
    if (pick < 0) return;
    if (slots[pick] == -1)      btcSingleSigMenu();
    else if (slots[pick] == -2) btcSetupMultisig();
    else if (slots[pick] == -3) btcConnectApp();
    else                        msWalletMenu(slots[pick]);
  }
}
