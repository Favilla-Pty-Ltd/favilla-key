// passphrase_app.h - BITCOIN > Settings > Passphrase (1 Jan 2027, the owner: make a
// new one, its words and fingerprint, and a test to scan it).
//
//   NEW   six words drawn at random (66 bits) and a check word made from them, shown
//         with the four letters that go in the card's boxes. The card is then read
//         back with the camera and compared, and the wallet's fingerprint shown.
//   DICE  the same, from 30 rolls of a die and nothing else: SHA-256 of the digits, as the
//         seed's dice page does it, so the words can be worked out again anywhere.
//   TEST  reads a card, says whether its check word fits, then the fingerprint.
//
// Nothing is saved and nothing is logged: the words live in this page's memory and
// are wiped on every way out. The passphrase is all seven words (scJoin), so any
// other wallet takes it with no knowledge of the check word.
//
// The fingerprint needs the seed, which this processor does not have:
//   - a wallet that asks for its passphrase each time: the signer works it out, after
//     the BTC PIN. It then holds this passphrase, and the wallet open here is no
//     longer the signer's, so the KEY always locks afterwards.
//   - any other wallet: the seed is sealed with its passphrase already in it, so the
//     owner enters the seed words, as in Restore. Not with USB data on.
#pragma once

static void ppaPage(const char* label, const char* head, const char* l1, const char* l2, const char* l3, const char* no, const char* yes) {
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel(label, 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
  spr.drawString(head, 120 - spr.textWidth(head) / 2, 62);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  const char* l[3] = { l1, l2, l3 };
  for (int i = 0; i < 3; i++) if (l[i]) spr.drawString(l[i], 120 - spr.textWidth(l[i]) / 2, 104 + i * 20);
  fEndHard();
  if (yes) uiCornerAnswers(no, yes);
  dispPush();
}

// Six words at random, or from the dice just rolled, and their check word. false: nothing to make them from.
static bool ppaMake(int16_t idx[SC_PASS_WORDS], bool dice) {
  uint8_t ent[32]; bool ok;
  if (dice) { ok = g_diceRollValid; memcpy(ent, g_diceEntropy, 32); mbedtls_platform_zeroize(g_diceEntropy, sizeof g_diceEntropy); g_diceRollValid = false; }
  else { I2C_LOCK(); ok = generateSeedEntropy(ent, 32, nullptr); I2C_UNLOCK(); }   // the secure chip's, mixed with this processor's; no fallback
  for (int i = 0; i < 6; i++) { int v = 0; for (int b = 0; b < 11; b++) { const int at = i * 11 + b; v = v << 1 | (ent[at / 8] >> (7 - at % 8) & 1); } idx[i] = ok ? (int16_t)v : -1; }
  idx[6] = ok ? (int16_t)scCheckWord(idx) : -1;
  mbedtls_platform_zeroize(ent, sizeof ent);
  return ok;
}

// The words to write down: the letters for the boxes in brass, the rest of the word in white.
static void ppaDrawWords(const int16_t* idx) {
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel("PASSPHRASE", 120, 11, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { const char* h = "Write the brass letters in CAPITALS."; spr.drawString(h, 120 - spr.textWidth(h) / 2, 30); }
  for (int i = 0; i < SC_PASS_WORDS; i++) {
    const int y = 51 + i * 23; char num[12], four[5]; snprintf(num, sizeof num, "%d", i + 1);
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    spr.drawString(num, 44 - spr.textWidth(num), y + 5);
    if (i == 6) spr.drawString("check", 228 - spr.textWidth("check"), y + 5);
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full);
    const char* w = BIP39_WORDS[idx[i]]; snprintf(four, sizeof four, "%.4s", w);
    spr.setTextColor(C_EB_BRASS); spr.drawString(four, 58, y);
    if (strlen(w) > 4) { spr.setTextColor(C_EB_INK); spr.drawString(w + 4, 58 + spr.textWidth(w) - spr.textWidth(w + 4), y); }
    mbedtls_platform_zeroize(four, sizeof four);
  }
  fEndHard();
  uiCornerAnswers("LEAVE", "TEST");
  dispPush();
}

// fpWords: null where only the passphrase wallet's own number is known.
static void ppaShowPrint(const uint8_t fp[4], const uint8_t* fpWords, bool mine) {
  char h[9]; ppFpHex(fp, h);
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel("FINGERPRINT", 120, 14, C_EB_BRASS);
  fSet(F_TITLE); spr.setTextColor(C_EB_INK); fDrawCentre(h, 120, 50); fEnd();
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  auto line = [](const char* s, int y) { spr.drawString(s, 120 - spr.textWidth(s) / 2, y); };
  line("Write it on the back of the card.", 84);
  line("The passphrase is all lowercase.", 102);
  if (fpWords) {
    char w[48]; ppFpHex(fpWords, h); snprintf(w, sizeof w, "Without the passphrase: %s", h); line(w, 130);
    if (mine) line("Your words are this KEY's.", 148);
    line("To use it, wipe the KEY and restore", 176); line("your words with this passphrase.", 194);
  } else {
    line("The KEY locks now. Open Bitcoin", 132); line("again to use this wallet. It asks for", 150);
    line("a passphrase again once it has been", 168); line("switched off and on.", 186);
  }
  fEndHard();
  uiCornerAnswers("", "DONE");
  dispPush();
  while (scWaitKey() != 2) {}
}

// The signer's way. Returns only if the owner backs out at the PIN, or the door did not open.
static void ppaPrintBySigner(const char* pass) {
  for (;;) {
    if (!btcCollectSpendPin()) return;
    pinAnimSetup("BTC PIN", PIN_NEW_LEN, "OPENING", "OPEN", false);
    pinAnimWorking();
    uint8_t blob[G0_SEED_IN_LEN] = {0}, kind = 0; int w;
    { BgSpin _s(C_EB_BRASS); w = btcWitnessedSpendOpen(true, false, blob, &kind); }
    if (w <= 0) mbedtls_platform_zeroize(blob, sizeof blob);
    if (w == 0) { pinAnimFail("WRONG BTC PIN"); continue; }
    if (w < 0) return;
    pinAnimSuccess();
    dispEmberWorking("Bitcoin", "DERIVING WALLET", nullptr);
    g0_door_keys_t dk = {}; uint8_t rc = 0xFF; bool ok = false;
    if (kind == favilla::SEED_KIND_ENTROPY) { BgSpin _s(C_EB_BRASS); ok = g0_door_keys_kind(blob, kind, pass, strlen(pass), &dk, &rc); }
    mbedtls_platform_zeroize(blob, sizeof blob);
    uint8_t fp[4]; memcpy(fp, dk.master_fp, 4);
    mbedtls_platform_zeroize(&dk, sizeof dk);
    if (!ok && rc == G0_RC_PASS_BUDGET) {
      ppaPage("PASSPHRASE", "Five tries used", "Switch the KEY off and on,", "then enter it at the", "Bitcoin door.", "", "DONE");
      while (scWaitKey() != 2) {}
    }
    else if (ok) ppaShowPrint(fp, nullptr, false);
    else { dispError("No fingerprint"); errorPause(); }
    ceremonyFinish("Bitcoin locked");   // never returns: the signer may hold the new passphrase while this life has the old wallet, and the latch may be open
  }
}

// The owner's seed words, as in Restore. They stay in RAM and are wiped here.
static void ppaPrintByWords(const char* pass) {
  if (btcUsbOn()) {
    ppaPage("PASSPHRASE", "USB data is on", "This needs your seed words.", "Turn USB data off in Settings,", "then test the card again.", "", "DONE");
    while (scWaitKey() != 2) {}
    return;
  }
  static const char* items[] = { "Scan 12 words", "Scan 24 words", "Type 12 words", "Type 24 words" };
  static const char* descs[] = { "From a seed card", "From a seed card", "With the buttons", "With the buttons" };
  for (;;) {
    const int pick = msPickFrom("Seed words", items, 4, descs);
    if (pick < 0) return;
    const int n = pick % 2 ? 24 : 12;
    char words[24][12] = {}, mn[300] = {0}; uint8_t seed[64] = {0}, fpW[4] = {0}, fpP[4] = {0};
    struct Wipe { void* a; size_t an; void* b; size_t bn; void* c; size_t cn;
      ~Wipe() { mbedtls_platform_zeroize(a, an); mbedtls_platform_zeroize(b, bn); mbedtls_platform_zeroize(c, cn); } } _w{ words, sizeof words, mn, sizeof mn, seed, sizeof seed };
    bool got = true;
    if (pick < 2) got = scRestoreFromCard(n, words);
    else { g_wordTitle = "SEED WORDS"; for (int i = 0; i < n && got; i++) if (!enterOneWord(i + 1, n, words[i])) { if (i) i -= 2; else got = false; } g_wordTitle = "RESTORE SEED"; }
    if (!got) continue;
    const char* wp[24]; for (int i = 0; i < n; i++) { wp[i] = words[i]; if (i) strcat(mn, " "); strcat(mn, words[i]); }
    if (!bip39_validate_mnemonic(wp, n)) { dispError("Checksum failed - check words"); errorPause(); continue; }
    dispEmberWorking("Passphrase", "FINGERPRINT", nullptr);
    bool ok;
    { BgSpin _s(C_EB_BRASS);
      ok = bip39_mnemonic_to_seed(mn, "", seed) && ppMasterFingerprint(seed, fpW) && bip39_mnemonic_to_seed(mn, pass, seed) && ppMasterFingerprint(seed, fpP); }
    if (!ok) { dispError("Fingerprint failed"); errorPause(); return; }
    ppaShowPrint(fpP, fpW, g_btc_xpub_valid && !memcmp(fpW, g_btc_master_fp, 4));
    return;
  }
}

static void ppaPrint(const char* pass, const char* head) {
  const bool asks = favilla::seed_blob_kind() == favilla::SEED_KIND_ENTROPY;
  if (asks) ppaPage("PASSPHRASE", head, "For its fingerprint, enter your BTC", "PIN. The KEY then locks and keeps", "this passphrase until it is off.", "DONE", "SHOW");
  else      ppaPage("PASSPHRASE", head, "For its fingerprint, scan or type", "your seed words. They are only", "used for this, and not kept.", "DONE", "SHOW");
  if (scWaitKey() != 2) return;
  if (asks) ppaPrintBySigner(pass); else ppaPrintByWords(pass);
}

static void ppaNew(bool dice) {
  int16_t idx[SC_PASS_WORDS]; char made[PP_MAX + 1] = {0}, card[PP_MAX + 1] = {0};
  struct Wipe { int16_t* i; char* a; char* b; ~Wipe() { mbedtls_platform_zeroize(i, sizeof(int16_t) * SC_PASS_WORDS); mbedtls_platform_zeroize(a, PP_MAX + 1); mbedtls_platform_zeroize(b, PP_MAX + 1); } } _w{ idx, made, card };
  if (dice) ppaPage("PASSPHRASE", "Card and die ready?", "Roll a die 30 times, entering each.", "Then write the 7 words on a card,", "where nobody can watch.", "BACK", "ROLL");
  else      ppaPage("PASSPHRASE", "Have a card ready", "You will see 7 words, once.", "Write them on a passphrase card,", "where nobody can watch.", "BACK", "SHOW");
  if (scWaitKey() != 2) return;
  if (dice) { drainButtonsAfterTransition(); runDiceRoll(DICE_ROLL_PASS); if (!g_diceRollValid) return; }   // BACK with no rolls left
  if (!ppaMake(idx, dice) || !scJoin(idx, SC_PASS_WORDS, made, sizeof made)) { dispError("Random source failed"); errorPause(); return; }
  for (;;) {
    ppaDrawWords(idx);
    const int k = scWaitKey();
    if (k == 4) {
      ppaPage("PASSPHRASE", "Leave the words?", "They are not kept on the KEY.", "Only your card has them.", nullptr, "BACK", "LEAVE");
      if (scWaitKey() == 2) return;
      continue;
    }
    if (k != 2) continue;
    for (;;) {
      if (!scPassFromCard(card, sizeof card, "CHECK")) break;   // BACK: the words again
      if (!strcmp(made, card)) { ppaPrint(made, "Your card works"); return; }
      // which words, by their place: both texts have seven
      int first = -1, n = 0; char a[12] = {0}, b[12] = {0}; const char *p = made, *q = card;
      for (int i = 0; i < SC_PASS_WORDS; i++) {
        const size_t lp = strcspn(p, " "), lq = strcspn(q, " ");
        if (lp != lq || memcmp(p, q, lp)) { n++; if (first < 0) { first = i; snprintf(a, sizeof a, "%.*s", (int)lp, p); snprintf(b, sizeof b, "%.*s", (int)lq, q); } }
        p += lp + (p[lp] == ' '); q += lq + (q[lq] == ' ');
      }
      char h[40], l1[40], l2[40];
      if (n == 1) snprintf(h, sizeof h, "Word %d is different", first + 1); else snprintf(h, sizeof h, "%d words are different", n);
      snprintf(l1, sizeof l1, "Word %d is %s.", first + 1, a); snprintf(l2, sizeof l2, "Your card reads %s.", b);
      ppaPage("PASSPHRASE", h, l1, l2, nullptr, "WORDS", "SCAN");
      mbedtls_platform_zeroize(a, sizeof a); mbedtls_platform_zeroize(b, sizeof b); mbedtls_platform_zeroize(l1, sizeof l1); mbedtls_platform_zeroize(l2, sizeof l2);
      if (scWaitKey() == 4) break;
    }
  }
}

static void ppaTest() {
  char card[PP_MAX + 1] = {0};
  struct Wipe { char* a; ~Wipe() { mbedtls_platform_zeroize(a, PP_MAX + 1); } } _w{ card };
  if (scPassFromCard(card, sizeof card, "CHECK")) ppaPrint(card, "Your card reads");
}

void runPassphraseApp() {
  static const char* items[] = { "New passphrase", "New from dice", "Test a card" };
  static const char* descs[] = { "6 random words and a check", "30 rolls make the words", "Scan it. Nothing is kept" };
  static const uint8_t icons[] = { MI_KEY, MI_DICE, MI_SCAN };
  for (;;) {
    g_ceremonyStart = millis();
    const int pick = msPickFrom("Passphrase", items, 3, descs, icons, MI_KEYSHIELD);
    if (pick < 0) return;
    if (pick == 2) ppaTest(); else ppaNew(pick == 1);
    drainButtonsAfterTransition();
  }
}
