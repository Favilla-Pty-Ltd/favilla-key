// Draws the BITCOIN, VAULT and NOSTR modes' menus with the firmware's own code (src/key/*.inc, src/multisig_ui.inc) and walks them
// with scripted button presses. Checks where each press leads, that nothing is drawn past the panel or over the
// scroll bar, and writes each page as a .ppm (OUT/*.ppm) to look at.   sh harness/screens/run.sh [OUT]
#include "stub.h"
static uint16_t ebMix(uint16_t a, uint16_t b, uint8_t t);
static uint16_t mix(uint16_t bg, uint16_t fg, int a){ return a >= 255 ? fg : ebMix(bg, fg, (uint8_t)a); }
void Spr::drawString(const char* s, int x, int y){
  words.push_back(s);
  for (; *s; s++) { uint8_t u = *s; if (u == ' ' || !f->has[u]) { x += f->space; continue; }
    auto& q = f->g[u]; if (x == 0) x -= q.dx;
    for (int j = 0; j < q.h; j++) for (int i = 0; i < q.w; i++) { int a = q.bmp[j * q.w + i]; if (!a) continue;
      int X = x + q.dx + i, Y = y + f->asc - q.dy + j; if (X > right) right = X;
      if (X >= 0 && X < 240 && Y >= 0 && Y < 240) px[Y][X] = mix(px[Y][X], col, a); }
    x += q.adv; }
}
void Spr::drawWideLine(float x0, float y0, float x1, float y1, float w, uint16_t c){
  for (int y = 0; y < 240; y++) for (int x = 0; x < 240; x++) { float dx = x1 - x0, dy = y1 - y0, t = ((x - x0) * dx + (y - y0) * dy) / (dx * dx + dy * dy); t = t < 0 ? 0 : t > 1 ? 1 : t;
    float d = hypotf(x - x0 - t * dx, y - y0 - t * dy), a = w / 2 + .5f - d; if (a > 0) put(x, y, mix(px[y][x], c, a >= 1 ? 255 : (int)(a * 255))); }
}
#include "psbt.h"
#include "psbt_sign.h"
#include "multisig.h"
#include "ur_psbt.h"
#include "ms_vectors.h"
static ms_store_t* g_ms = nullptr; static bip32_xpub g_ms_our_xpub; static bool g_ms_our_valid = false;
static uint8_t* g_ms_scratch = nullptr; static uint8_t g_btc_master_fp[4]; static bip32_xpub g_btc_account_xpub; static bool g_btc_xpub_valid = false;
static ur_decoder_t* urAirgapDec = nullptr;
static bool urAirgapEnsure(){ if (!urAirgapDec) urAirgapDec = (ur_decoder_t*)malloc(sizeof(ur_decoder_t)); ur_decoder_reset(urAirgapDec); return true; }
static bool msEnsureMem(){ return g_ms != nullptr; } static bool ms_store_save(){ return true; }
static uint32_t g_btc_recv_index = 0; static bool g_acctOk = true; static bool btc_load_account_xpub(){ return g_acctOk; } static bool btc_derive_pubkey_pub(uint32_t, uint32_t, uint8_t o[33]){ memset(o, 2, 33); return true; }
void runPassphraseApp();
static std::string g_opened;   // pages outside this test: only their name
static void btc_show_receive(){ g_opened = "receive"; } static void btc_show_wallet_info(){ g_opened = "info"; } static void btc_show_addrbook(){ g_opened = "book"; }
static void cmForgetAll(){ g_opened = "forgot"; }
static bool g_usb = false; static bool btcUsbSwitchable(){ return true; } static bool btcUsbOn(){ return g_usb; } static void btcUsbSave(bool on){ g_usb = on; } static void btcUsbApply(bool){}
#include "drawing.h"
#include "test_work.h"
#include "multisig_ui.inc"
#include "test_vault.h"
#include "test_nostr.h"
#include "chan_proto.h"
#include "test_press.h"
#include "test_setup.h"

static int g_fail = 0, g_checks = 0; static const char* g_out = "."; static std::string g_page; static int g_n = 0;
#define CHECK(c, what) do { g_checks++; if (!(c)) { g_fail++; printf("  FAIL %s (page \"%s\", said \"%s\", opened \"%s\")\n", what, g_page.c_str(), g_said.c_str(), g_opened.c_str()); } } while (0)
static bool g_list = false;
void shot(const char* what){
  g_page.clear(); for (auto& w : spr.words) g_page += w;
  if (spr.right > 239) { g_fail++; printf("  FAIL text to x %d, past the panel: %s\n", spr.right, g_page.c_str()); }
  g_checks++; (void)what;
}
static void save(const char* name){
  char p[300]; snprintf(p, sizeof p, "%s/%02d-%s.ppm", g_out, ++g_n, name); FILE* f = fopen(p, "wb"); if (!f) return;
  fprintf(f, "P6 240 240 255\n"); for (auto& r : spr.px) for (uint16_t c : r) { fputc((c >> 11) * 255 / 31, f); fputc((c >> 5 & 63) * 255 / 63, f); fputc((c & 31) * 255 / 31, f); } fclose(f);
}
static bool has(const char* s){ return g_page.find(s) != std::string::npos; }
template <class F> static void run(const char* keys, F f, const char* code = nullptr){
  g_script.clear(); g_polls = 0; g_said.clear(); g_opened.clear();
  for (const char* k = keys; *k; k++) g_script.push_back({*k, *k == '"' && code ? code : ""});
  try { f(); } catch (ScriptOver&) {}
  if (g_stuck) { g_stuck = false; g_fail++; printf("  FAIL %s: nobody took \"%c\" (%d left) on \"%s\"\n", keys, g_script[0].key, (int)g_script.size(), g_page.c_str()); }
}
// The gap between the words and the scroll bar (x 235 to 237), rows only.
static bool barClear(){ for (int y = 46; y < 186; y++) if (spr.px[y][233] != C_BG) return false; return true; }

// 11kl: pages that move, and a restart.
static void testWorkPages(){
  auto look = [](const char* n){ shot(n); save(n); CHECK(spr.right <= 232, "the words keep clear of the edges"); };
  for (auto& h : { "Saving", "Keeping the old one", "Finding them" }) { wp::Page& p = wp::small("CHANGE PASSWORD", h); snprintf(p.line1, sizeof p.line1, "Sealing it on the signer"); snprintf(p.line2, sizeof p.line2, "with the new username."); wp::show(); look("work"); }
  pkProgress("TIDY DUPLICATES", "Tidying", "Reading each copy", 0, 124); wp::s_barPos = 40 / 124.0f; pkProgress("TIDY DUPLICATES", "Tidying", "Reading each copy", 40, 124); look("work-tidy"); CHECK(has("Tidying") && wp::P.got == 40, "the count moves, the page stays");
  CHECK(wp::s_barPos > 0.3f, "a step does not send the bar back to the start");
  wp::stop(); pkProgress("TIDY DUPLICATES", "Tidying", "Reading each copy", 41, 124); CHECK(wp::s_barPos == 0 && wp::P.total == 124, "after another page it goes up again");
  float pos = 0; for (int g = 0; g <= 124; g++) for (int k = 0; k < 20; k++) { const float was = pos; pos = scanBarStep(pos, g, 124, false, 40); if (pos < was || pos > 1) { CHECK(false, "the bar never goes back"); return; } }
  CHECK(pos > 0.97f, "and ends at the end");
  wp::stop(); restartPage("CONNECTION", "Restarting", "into Bluetooth mode.", 500); look("restart"); CHECK(has("Restarting") && !has("RESTARTING"), "said once");
  CHECK(spr.px[57][120] == C_BG && spr.px[40][120] == C_BG, "the ember has gone out");
  restartPage("RESTART", "Disconnecting", "Bunker closed. Unlock again after the restart.", 800); look("restart-bunker");
}
static void testCodePage(){
  totpDraw("github.com", "me@example.com", "482 913", 21, 12, false, false, false); CHECK(has("LINK") && has("DELETE") && has("482 913"), "a code: LINK and DELETE over their buttons"); save("code");
  totpDraw("github.com", "me@example.com", "482 913", 4, 2, true, false, true); CHECK(has("UNLINK") && has("DELETE"), "a linked one: UNLINK"); save("code-linked");
  totpDraw("github.com", "me@example.com", "482 913", 21, 12, false, true, false); CHECK(!has("DELETE") && has("SAVED"), "just saved: no DELETE beside the code the site waits for"); save("code-saved");
  favilla::RkTotp t = {}; t.slot = 7; strcpy(t.site, "github.com"); uint32_t lp = 0; auto no = [&]{ totpNoCode(t, "The KEY does not know the time.", "", lp); };
  favilla::v_gone.clear(); run("B", no); CHECK(favilla::v_gone.empty(), "a code that cannot be shown: BACK leaves"); run("D", no); CHECK(has("Delete this code?"), "DOWN asks"); save("code-delete"); run("DBB", no); CHECK(favilla::v_gone.empty(), "KEEP keeps it");
  run("DE", no); CHECK(favilla::v_gone.size() == 1 && favilla::v_gone[0] == 7 && g_said == "Deleted from this KEY.", "DELETE deletes that one"); favilla::v_delRc = 3; run("DE", no); CHECK(g_said == "Could not delete it.", "and says so when it could not"); favilla::v_delRc = 0;
}
#include "test_old.h"
#include "test_pass.h"
void runPassphraseApp(){ g_opened = "passphrase"; }
int main(int argc, char** argv){
  if (argc > 1) g_out = argv[1];
  static ms_store_t st; ms_store_init(&st); g_ms = &st; g_ms_scratch = (uint8_t*)malloc(UR_MAX_MESSAGE);
  memcpy(g_btc_master_fp, MS_KAT_FP0, 4); CHECK(ms_xpub_from_string(MS_KAT_XPUBSTR_0, strlen(MS_KAT_XPUBSTR_0), &g_ms_our_xpub), "our key"); g_ms_our_valid = true;
  g_btc_account_xpub = g_ms_our_xpub; g_btc_xpub_valid = true;

  puts("The door");
  for (int i = 0; i < 3; i++) { btcDoorDraw(i); CHECK(has("SIGN") && has("RECEIVE") && has("WALLETS") && has("SLEEP") && has("Show or check an address"), "door rows"); CHECK(barClear(), "clear of the scroll bar"); }
  btcDoorDraw(3); CHECK(has("SETTINGS") && has("USB, history, device") && !has("SIGN"), "the fourth row"); save("door-down"); btcDoorDraw(0); save("door");

  puts("Setting up a multisig on a KEY with none");
  run("", btcWalletsMenu); CHECK(has("SETUPMULTISIG") || has("SET") , "one row for multisig"); save("wallets-empty");
  run("E", btcReceiveMenu); CHECK(g_opened == "receive", "Receive, then Single-sig"); run("", btcReceiveMenu); CHECK(has("CHECKANADDRESS"), "and checking, with no multisig"); save("receive-no-multisig");
  run("", btcSetupMultisig); CHECK(has("SHARE") && has("Show its code to the app"), "three steps"); save("setup-1");
  g_shownQrs = 0; run("E", btcSetupMultisig); CHECK(g_shownQrs >= 1, "step 1 shows this KEY's code"); CHECK(strncasecmp(g_lastQr.c_str(), "ur:crypto-account", 17) == 0, "as a crypto-account"); run("EB", btcSetupMultisig); save("setup-2");
  g_said.clear(); run("EBE\"", btcSetupMultisig, "not a wallet"); CHECK(g_said.find("ERROR") == 0 && btcMsCount() == 0, "a wrong code adds nothing");
  run("DDE", btcSetupMultisig); CHECK(g_said == "ERROR Add the wallet first", "step 3 before step 2 says so");
  run("DE\"", btcSetupMultisig, MS_KAT_CONFIG); CHECK(btcMsCount() == 0 && has("Any 2 of 3 can spend") && has("Same codes in the app?"), "asked before it is added"); save("add-wallet");
  run("DE\"B", btcSetupMultisig, MS_KAT_CONFIG); CHECK(btcMsCount() == 0, "BACK adds nothing");
  run("DE\"E", btcSetupMultisig, MS_KAT_CONFIG); CHECK(btcMsCount() == 0, "a tap of ENTER adds nothing: it takes the hold");
  // The whole thing in one sitting: share, scan, hold, then ENTER on step 3 and the app's first address.
  g_script = { {'E', ""}, {'B', ""}, {'E', ""}, {'"', MS_KAT_CONFIG}, {'H', ""}, {'E', ""}, {'"', MS_KAT_ADDR_0_0} }; g_polls = 0; g_said.clear();
  try { btcSetupMultisig(); } catch (ScriptOver&) {}
  CHECK(btcMsCount() == 1, "the hold adds it"); CHECK(has("It matches") && has("KAT 2of3"), "and step 3 checks the new wallet"); save("it-matches");
  run("DE\"", btcSetupMultisig, MS_KAT_CONFIG); CHECK(g_said == "ERROR Already added", "twice is refused");
  { std::string other = "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej"; run("DDE\"", btcSetupMultisig, other.c_str()); CHECK(has("Not this wallet") && has("Do not send to it."), "another wallet's address is refused"); save("no-match"); }
  { uint8_t fp[4]; memcpy(fp, g_btc_master_fp, 4); g_btc_master_fp[0] ^= 1; ms_wallet_t keep = st.w[0]; st.w[0].valid = 0; run("DE\"", btcSetupMultisig, MS_KAT_CONFIG);
    CHECK(btcMsCount() == 0 && has("not one of its keys"), "a wallet this KEY is not in is refused"); save("not-in-wallet"); st.w[0] = keep; memcpy(g_btc_master_fp, fp, 4); }

  puts("First setup");
  run("", setupPages); CHECK(has("Is it genuine?") && has("SKIP") && has("With your phone") && !has("RESTORE"), "genuine comes first"); save("setup-genuine");
  run("D", setupPages); save("setup-genuine-skip"); CHECK(s_choice == -9 && g_opened.empty(), "moving opens nothing");
  s_replied = true; run("E", setupPages); CHECK(g_opened == "check;asked;" && has("New or restore?"), "CHECK IT, then on to setup"); save("setup-new-or-restore");
  s_replied = false; run("E", setupPages); CHECK(g_opened == "check;" && has("Is it genuine?"), "a check that was cancelled asks again"); s_replied = true;
  run("DE", setupPages); CHECK(g_opened == "asked;" && has("New or restore?"), "SKIP goes on with no check");
  run("B", setupPages); CHECK(has("Is it genuine?") && g_opened.empty(), "BACK does not skip it");
  run("DEE", setupPages); CHECK(s_choice == 0, "as new is first"); run("DEDE", setupPages); CHECK(s_choice == 1, "restore is second"); run("DEB", setupPages); CHECK(has("Is it genuine?"), "BACK goes to the question before");
  run("", []{ obFinishPage("ALL SET", "KEY ready", "Set up, backed up and checked.", nullptr, "ENTER TO START"); }); save("setup-ready");

  puts("The passphrase card"); passc::test();

  puts("ENTER and BACK held on a PIN screen");
  g_script.clear(); g_polls = 0; CHECK(!holdBoth(70) && g_opened.empty() && s_fades == 0, "a fumble shows nothing");
  g_polls = 0; CHECK(holdBoth(180) && g_opened.empty() && !has("KEEP") && s_fades == 1, "let go in the fade: straight back to the PIN");
  g_polls = 0; CHECK(holdBoth(600) && g_opened.empty() && has("VERIFY") && has("Is it genuine?") && has("KEEP"), "let go early: the page was up, no check"); CHECK(s_fades == 2, "faded in and back out"); save("verify-hold");
  g_polls = 0; CHECK(holdBoth(3000) && g_opened == "check;", "a full hold opens the check"); save("verify-hold-full");

  puts("Every other page");
  btcDoorDraw(1); CHECK(has("1 single-sig, 1 multisig"), "door counts it"); save("door-one");
  run("", btcReceiveMenu); save("receive"); run("DDE\"", btcReceiveMenu, MS_KAT_ADDR_0_0); CHECK(has("It matches") && has("KAT 2of3"), "a multisig address, found by itself");
  run("", btcWalletsMenu); save("wallets"); CHECK(barClear(), "clear of the scroll bar"); run("DDD", btcWalletsMenu); CHECK(has("SETUPMULTISIG"), "setup row"); save("wallets-down"); CHECK(barClear(), "clear of the scroll bar");
  run("DDDE", btcWalletsMenu); CHECK(has("SHARE"), "row 4 is the setup");
  run("E", btcWalletsMenu); CHECK(has("ADDRESSBOOK"), "single-sig"); CHECK(!has("KEY") , "with no export left in it"); save("single-sig");
  run("EE", btcWalletsMenu); CHECK(g_opened == "info", "single 1"); run("EDE", btcWalletsMenu); CHECK(g_opened == "book", "single 2");
  run("DDE", btcWalletsMenu); CHECK(has("ADDRESSESONLY") && has("WATCH-ONLYKEY"), "row 3 connects the app"); save("connect-app");
  run("DDEE", btcWalletsMenu); CHECK(has("0to99") || has("0 to 99") || has("0TO99"), "the batches"); save("addresses-only");
  g_shownQrs = 0; run("DDEDE", btcWalletsMenu); CHECK(g_shownQrs >= 1, "the watch-only key is shown");
  run("", btcSettingsMenu); CHECK(has("USBDATA") && has("PASSPHRASE") && has("FORGETHISTORY"), "BITCOIN settings"); save("btc-settings"); CHECK(barClear(), "clear of the scroll bar");
  run("DDD", btcSettingsMenu); CHECK(has("DEVICE") && has("Regulatory"), "Device last, as in NOSTR"); save("btc-settings-down");
  run("DDDE", btcSettingsMenu); CHECK(has("REGULATORY") && has("RCM mark and model"), "BITCOIN Settings > Device > Regulatory"); save("btc-device");
  run("DDDEE", btcSettingsMenu); CHECK(has("FAVILLAKEY") && has("Model FK V4 2026-09") && has("Favilla Pty Ltd") && !has("FCC"), "the page, in BITCOIN"); save("btc-regulatory");
  run("DDDEEB", btcSettingsMenu); CHECK(has("RCM mark and model"), "BACK to Device"); run("DDDEEBB", btcSettingsMenu); CHECK(has("FORGETHISTORY"), "and to Settings");
  run("E", btcSettingsMenu); CHECK(g_usb, "USB data turns on"); run("DDEH", btcSettingsMenu); CHECK(g_opened == "forgot", "forget, on a hold"); run("DDE", btcSettingsMenu); CHECK(g_opened.empty(), "not on a tap"); save("forget");

  puts("Check an address: the everyday wallet (the BIP-84 test words; addresses made with embit)");
  { bip32_xpub keep = g_btc_account_xpub; static const char X[] = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
    CHECK(ms_xpub_from_string(X, strlen(X), &g_btc_account_xpub), "the account key");
    struct { const char* a; const char* say; } in[] = { {"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "Receive address #0 of"}, {"bitcoin:BC1QNJG0JD8228AQ7EGYZACY8CYS3KNF9XVRERKF9G?amount=1", "Receive address #1 of"},
      {"bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el", "Change address #0 of"}, {"bc1q5nlgay52lh6segw8cmsxu2x0kgfphf57a00fd9", "Receive address #37 of"}, {"bc1q307g9p95ef5m8te5sgnv8nrfy4f6jn6xxt2vee", "Change address #1000 of"} };
    for (uint32_t from : {0u, 40u, 99u}) { g_btc_recv_index = from; for (auto& t : in) { run("DDE\"", btcReceiveMenu, t.a); CHECK(has("It matches") && has(t.say) && has("Single-sig"), t.say); } }
    run("DDE\"", btcReceiveMenu, in[3].a); save("check-yes");
    run("DDE\"", btcReceiveMenu, "bc1qp9sekv80s3fnqy8yssgwtejc47vlfrlccvh7nh"); CHECK(has("Not found") && has("Do not send to it."), "one past the search is not called ours"); save("check-no");
    run("DDE\"", btcReceiveMenu, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"); CHECK(has("Not found"), "a stranger's address");
    run("DDE\"", btcReceiveMenu, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"); CHECK(g_said == "ERROR Not a bc1 address", "one letter wrong");
    run("DDE\"", btcReceiveMenu, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"); CHECK(g_said == "ERROR Not a bc1 address", "an old kind of address");
    run("DDE\"", btcReceiveMenu, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"); CHECK(has("Not found"), "taproot: not one of this KEY's");
    run("DDE\"", btcReceiveMenu, "bc1qwqdg6squsna38e46795at95yu9atm8azzmyvckulcc7kytlcckxswvvzej"); CHECK(has("Not found"), "another multisig's address");
    g_acctOk = false; run("DDE\"", btcReceiveMenu, in[0].a); CHECK(g_said == "ERROR Wallet not derived", "never 'not found' when it could not look"); g_acctOk = true;
    g_btc_account_xpub = keep; g_btc_recv_index = 0; }
  run("DE", btcWalletsMenu); save("multisig"); run("DEDDD", btcWalletsMenu); CHECK(has("DELETE"), "delete row"); save("multisig-down");
  run("DEE", btcWalletsMenu); save("multisig-info"); run("DEDDE", btcWalletsMenu); save("cosigners");
  run("DEDDDE", btcWalletsMenu); CHECK(btcMsCount() == 1, "delete asks"); save("delete"); run("DEDDDEE", btcWalletsMenu); CHECK(btcMsCount() == 1, "a tap deletes nothing");

  puts("Long names");
  for (const char* nm : {"WWWWWWWWWWWWWWWWWWWWWWW", "The Coverage Family Vault", "Family", "x", "A  B"}) {
    snprintf(st.w[0].name, MS_NAME_LEN, "%s", nm);
    run("D", btcWalletsMenu); CHECK(barClear(), "clear of the scroll bar"); if (nm[0] == 'W' || nm[0] == 'T') save("long-row");
    run("DE", btcWalletsMenu); if (nm[0] == 'W' || nm[0] == 'T') save("long-title"); btcDoorDraw(1); run("D", btcReceiveMenu); }
  snprintf(st.w[0].name, MS_NAME_LEN, "Family");
  run("DEDDDEH", btcWalletsMenu); CHECK(btcMsCount() == 0, "the hold deletes");

  puts("VAULT: pairing a phone");
  auto menu = [](){ pkMenu(); }; auto nostr = [](){ btPairAtNostrUnlock(); }; auto after = [](){ uint32_t lp = 0; btPairAfterRestart(lp); };
  run("", menu); CHECK(has("PAIRAPHONE") && has("Do this first") && has("PASSKEYS"), "first row while no phone is paired"); save("vault-new"); CHECK(barClear(), "clear of the scroll bar");
  run("E", menu); CHECK(g_opened == "pairing;" && has("PAIRAPHONE"), "it opens pairing, and stays when nothing was paired");
  v_bonds = 1; run("", menu); CHECK(has("PAIRAPHONE"), "a phone with no app paired is not paired"); v_bonds = 0;
  v_sys["test-pairs"] = 1; run("E", menu); CHECK(g_opened == "pairing;" && !has("PAIRAPHONE") && has("PASSKEYS"), "once paired, the row goes"); v_sys.clear();
  v_keys = 12; v_pw = 108; v_codes = 1; run("", menu); CHECK(has("12 saved") && has("108 saved") && has("1 code"), "the counts"); save("vault-paired");
  const char* want[] = {"passkeys;", "passwords;", "codes;", "backup;"}; std::string keys = "E"; for (auto w : want) { run(keys.c_str(), menu); CHECK(g_opened == w, w); keys = "D" + keys; }
  run("DDDD", menu); CHECK(has("SETTINGS"), "the last row"); save("vault-down"); run("U", menu); CHECK(has("SETTINGS"), "UP wraps");
  run("DDDDE", menu); CHECK(has("PHONES") && has("1 paired") && has("BROWSERS"), "Settings: Phones first"); save("vault-settings"); CHECK(barClear(), "clear of the scroll bar");
  { const char* w[] = {"browsers;", "usernames;", "limit;", "flash;", "readout;", "signer;"}; std::string k = "DDDD" "ED"; for (auto x : w) { run((k + "E").c_str(), menu); CHECK(g_opened == x, x); if (x[0] == 's') save("vault-settings-down"); k += "D"; } }
  run("DDDDEU", menu); CHECK(has("DEVICE") && has("Regulatory"), "Device last, as in NOSTR"); save("vault-settings-end"); CHECK(barClear(), "clear of the scroll bar");
  run("DDDDEUE", menu); CHECK(has("REGULATORY") && has("RCM mark and model"), "VAULT Settings > Device > Regulatory"); save("vault-device"); run("DDDDEUEDU", menu); CHECK(has("REGULATORY"), "one row: UP and DOWN stay");
  run("DDDDEUEE", menu); CHECK(has("FAVILLAKEY") && has("Model FK V4 2026-09") && has("Favilla Pty Ltd") && !has("FCC"), "the page, in VAULT"); save("vault-regulatory");
  run("DDDDEUEEB", menu); CHECK(has("RCM mark and model"), "BACK to Device"); run("DDDDEUEEBB", menu); CHECK(has("BROWSERS") || has("SIGNER"), "and to Settings");
  run("DDDDEE", menu); CHECK(has("PAIRAPHONE") && has("FORGETPHONES") && has("BLUETOOTH") && has("App only"), "Phones"); save("phones");
  run("DDDDEEE", menu); CHECK(g_opened == "pairing;", "pair another"); run("DDDDEEDE", menu); CHECK(g_opened == "forget;", "forget"); run("DDDDEEDDE", menu); CHECK(g_opened == "bluetooth;", "Bluetooth itself");

  puts("Bluetooth off");
  v_apps = v_bonds = 0; v_on = false; v_life = false; v_up = false;
  run("E", menu); CHECK(has("Bluetooth is off") && has("TURN") && g_opened.empty(), "it offers to turn it on"); save("bluetooth-off");
  run("EB", menu); CHECK(!v_on && !v_restarts && v_sys.empty(), "LEAVE changes nothing");
  v_nvsOk = false; run("EE", menu); CHECK(g_said == "Not turned on." && !v_restarts, "a setting that did not save does not restart"); v_nvsOk = true;
  { bool went = false; try { run("EE", menu); } catch (Restarted&) { went = true; } CHECK(went && v_on && v_locks == 1 && v_sys["pairnext"] == 2, "TURN ON: saved, the PIN wiped, restart"); }
  v_life = true; run("", after); CHECK(g_opened == "pairing;" && v_up && v_sys.empty(), "after the PIN pairing opens, once Bluetooth is up"); run("", after); CHECK(g_opened.empty(), "and only once");
  v_sys["pairnext"] = 2; v_life = false; run("", after); CHECK(g_opened.empty() && v_sys.empty(), "Bluetooth did not start: no loop"); v_life = false; run("E", menu); CHECK(has("Restart needed"), "on, but not this time"); save("restart-needed"); v_life = true;

  puts("NOSTR over Bluetooth, after the PIN");
  v_sys["pairnext"] = 1; run("", nostr); CHECK(g_opened == "pairing;" && v_sys.empty(), "chosen at setup: straight to pairing");
  run("E", nostr); CHECK(g_opened == "pairing;" && v_sys.empty(), "not paired: it asks, ENTER pairs");
  g_script.clear(); g_polls = -8000; g_opened.clear(); try { nostr(); } catch (ScriptOver&) {} CHECK(g_opened.empty() && v_sys.empty() && has("Pair now?"), "nobody there: no answer is kept"); save("pair-now");
  run("B", nostr); CHECK(g_opened.empty() && v_sys["pairno"] == 1, "NOT NOW is kept"); run("", nostr); CHECK(g_opened.empty(), "and it does not ask again");
  v_sys.clear(); v_apps = 1; run("", nostr); CHECK(g_opened.empty(), "paired: nothing is asked");
  puts("The NOSTR page and Settings, on Wi-Fi");
  auto nos = [](){ nextState = currentState = ST_MENU; runNostrMenu(); }; auto set = [](){ nextState = currentState = ST_MENU; runSettingsMenu(); };
  // Nothing cut short, nothing in the scroll bar's gap.
  auto tidy = [](const char* what){ CHECK(!has(".."), what); CHECK(barClear(), what); };
  run("", nos); CHECK(has("PHONE") && has("APPS") && has("MYNPUB") && has("In the phone's browser") && has("Sign for other apps"), "Phone, Apps, My npub"); tidy("nostr"); save("nostr-wifi");
  run("E", nos); CHECK(g_opened == "browser;", "Phone: the browser steps"); run("DDE", nos); CHECK(g_opened == "npub;", "My npub"); run("B", nos); CHECK(nextState == ST_MENU && g_opened.empty(), "BACK goes home");
  run("DE", nos); CHECK(g_opened == "status;" && nextState == ST_BUNKER_STATUS && currentState == ST_BUNKER_STATUS && bunkerActive, "Apps: on, and its page"); run("DE", nos); CHECK(g_opened == "status;" && bunkerActive, "already on: its page"); bunkerActive = false;
  n_net = false; run("DE", nos); CHECK(g_said == "ERROR No Wi-Fi" && !bunkerActive && nextState == ST_MENU && currentState == ST_MENU, "no Wi-Fi: undone, and said"); n_net = true;
  effectiveMode = MODE_OFFLINE; run("DE", nos); CHECK(g_said == "ERROR Needs Wi-Fi" && !bunkerActive, "offline: said"); effectiveMode = MODE_NETWORK;
  n_npub = false; run("DDE", nos); CHECK(nextState == ST_MENU, "a pairing PIN over the npub is left to be drawn"); n_npub = true;
  run("", set); CHECK(has("NETWORK") && has("SECURITY") && has("SIGNING") && has("Wi-Fi, relays, mode"), "Settings"); tidy("settings"); save("settings-wifi"); run("U", set); CHECK(has("DEVICE") && has("Screen, sound, sleep"), "Device last"); tidy("settings"); save("settings-down");
  run("E", set); CHECK(has("WI-FINETWORKS") && has("RELAYS") && has("CHANGEMODE"), "Network"); tidy("network"); save("network"); run("EE", set); CHECK(g_opened == "wifi;", "Wi-Fi networks");
  run("EDE", set); CHECK(nextState == ST_RELAYS && relaySelIdx == 0, "Relays leaves the menus"); run("EDDE", set); CHECK(g_opened == "modes+bt;", "Change mode offers Bluetooth");
  n_mode = MODE_OFFLINE; run("EDDE", set); CHECK(g_opened == "modes+bt;applied;" && deviceMode == MODE_OFFLINE && has("CHANGEMODE"), "a mode picked is applied, and the list stays"); deviceMode = MODE_NETWORK;
  n_mode = MODE_BLUETOOTH; { bool went = false; try { run("EDDE", set); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 1, "Bluetooth: saved, restart"); } n_restart = false; n_bt = -1; run("EDDE", set); CHECK(n_bt == -1, "not when the owner says no"); n_restart = true; n_mode = -1;
  run("DDE", set); CHECK(g_opened == "runSigningSettings;" && has("SIGNING"), "Signing, and back to the list");
  { const char* w[] = {"runSecuritySettings;", "runLockChordMenu;", "runCoverModeMenu;", "runReconnectConfirmMenu;", "runReadLimitMenu;", "runDeleteKeyPage;"}; std::string k = "DE"; for (auto x : w) { run(k.c_str(), set); tidy(x); if (x[3] == 'S') save("security"); if (x[3] == 'D') { save("security-down"); CHECK(has("DELETEKEY") && has("Erase the key for good"), "delete last"); } run((k + "E").c_str(), set); CHECK(g_opened == x, x); k += "D"; } }
  run("UE", set); CHECK(has("SCREEN") && has("SOUNDANDTOUCH") && has("SLEEP") && has("After 5 minutes"), "Device"); tidy("device"); save("device");
  run("UEDDD", set); CHECK(has("BATTERY") && has("82%"), "the charge"); run("UEDDDDD", set); CHECK(has("REGULATORY") && has("RCM mark and model"), "Regulatory on the first page of Device: three presses from home"); tidy("device"); save("device-middle"); run("UEU", set); CHECK(has("ADVANCED"), "Advanced last"); tidy("device"); save("device-down");
  AUTO_SLEEP_MS = 60000; run("UE", set); CHECK(has("After 1 minute") && !has("minutes"), "one minute"); AUTO_SLEEP_MS = 0; run("UE", set); CHECK(has("Auto sleep is off"), "never"); AUTO_SLEEP_MS = 300000; battPercent = -1; run("UEDDD", set); CHECK(!has("%"), "no gauge, no number"); battPercent = 82;
  { struct { const char* keys; const char* opens; const char* pic; } w[] = {
      {"UEEE", "runBrightnessMenu;", "screen"}, {"UEEDE", "runQrBrightnessMenu;", nullptr}, {"UEEDDE", "runUiColourMenu;", nullptr}, {"UEDEE", "runFeedbackMenu;", "sound"}, {"UEDEDE", "runKeyClickMenu;", nullptr},
      {"UEDDEE", "goSleep;", "sleep"}, {"UEDDEDE", "runAutoSleepMenu;", nullptr}, {"UEDDDE", "runBatteryPage;", nullptr}, {"UEDDDDE", "runAbout;", nullptr}, {"UEDDDDDE", "runRegulatory;", nullptr},
      {"UEUEE", "flash;", "advanced"}, {"UEUEDE", "runHapticCalPage;", nullptr}, {"UEUEDDE", "runHapticTestPage;", nullptr}, {"UEUEDDDE", "runPasskeysNostr;", "advanced-down"}, {"UEUEDDDDE", "runHotspotIdleMenu;", nullptr}, {"UEUEDDDDDE", "runWifiPowerMenu;", "advanced-end"} };
    for (auto& x : w) { std::string k = x.keys; run(k.substr(0, k.size() - 1).c_str(), set); tidy(x.opens); if (x.pic) save(x.pic); run(x.keys, set); CHECK(g_opened == x.opens, x.opens); } }

  spr.right = 0; regDraw(); CHECK(has("FAVILLAKEY") && has("Model FK V4 2026-09") && has("Favilla Pty Ltd") && has("BACK"), "the regulatory page"); CHECK(!has("FCC") && !has("2AC7Z") && !has("art 15"), "and no FCC claim on it"); save("regulatory");

  puts("The same over Bluetooth");
  g_nostrBtLife = true; effectiveMode = MODE_OFFLINE; v_on = true; v_apps = v_bonds = 1;
  run("", nos); CHECK(has("PHONE") && has("1 paired"), "the phone count"); tidy("nostr"); save("nostr-bluetooth"); v_apps = v_bonds = 0; run("", nos); CHECK(has("None paired"), "none"); v_bonds = 1; run("", nos); CHECK(has("App not paired yet"), "half paired"); tidy("nostr"); v_apps = 1;
  run("E", nos); CHECK(has("PAIRAPHONE") && has("FORGETPHONES") && has("BROWSERS") && has("1 paired"), "Phones, straight from the NOSTR page"); tidy("phones"); save("nostr-phones"); run("EE", nos); CHECK(g_opened == "pairing;", "pair"); run("EDE", nos); CHECK(g_opened == "forget;", "forget"); run("EDDE", nos); CHECK(g_opened == "browsers;", "the computer's browser, beside the phone (#185)"); run("EUE", nos); CHECK(g_opened == "modes+bt;", "change mode"); run("EB", nos); CHECK(has("MYNPUB"), "BACK returns to the NOSTR page");
  run("DE", nos); CHECK(has("None yet") && has("Sign in with extension.") && has("Settings, Sign for other apps.") && !bunkerActive, "Apps: how the first one gets there"); save("nostr-apps-bluetooth"); run("DEB", nos); CHECK(has("MYNPUB"), "and BACK returns");
  run("", set); CHECK(has("PHONES") && has("1 paired") && !has("NETWORK"), "Settings: Phones, no network"); tidy("settings"); save("settings-bluetooth"); run("E", set); CHECK(has("PAIRAPHONE"), "the same page");
  run("UEUEU", set); CHECK(has("PASSKEYS") && !has("HOTSPOT") && !has("WI-FI"), "no Wi-Fi rows in Advanced"); tidy("advanced");
  n_mode = MODE_NETWORK; { bool went = false; try { run("EUE", nos); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 0 && deviceMode == MODE_NETWORK, "back to Wi-Fi: saved, restart"); } n_mode = MODE_BLUETOOTH; n_bt = -1; run("EUE", nos); CHECK(n_bt == -1, "Bluetooth again changes nothing"); n_mode = -1;

  puts("NOSTR over USB: websites (#185)");
  g_nostrBtLife = false; g_nostrUsbLife = true;
  run("", nos); CHECK(has("BROWSER") && has("APPS") && has("MYNPUB") && has("Websites and phone apps"), "Browser, Apps, My npub"); tidy("nostr"); save("nostr-usb");
  run("DE", nos); CHECK(has("None yet") && has("Sign in with extension."), "no website yet"); save("websites-none"); run("DEB", nos); CHECK(has("MYNPUB"), "and BACK returns");
  { const char* site[] = {"coracle.social", "WWWWWWWWWWWWWWWWWWWWWWW", "snort.social"}; for (int i = 0; i < 3; i++) { auto& c = bpClients[i * 5]; memset(c.pubHex, 'a' + i, 64); c.role = BP_ROLE_SLAVE; strcpy(c.label, site[i]); n_dmOff[c.pubHex] = i != 2; }
    memset(bpClients[3].pubHex, 'f', 64); bpClients[3].role = BP_ROLE_MASTER; strcpy(bpClients[3].label, "master");
    run("DE", nos); CHECK(has("CORACLE.SOCIAL") && has("SNORT.SOCIAL") && has("Cannot read messages") && has("Can read messages") && !has("MASTER"), "the websites, and never a master"); CHECK(barClear(), "the bar"); save("websites");
    run("DEE", nos); CHECK(has("CORACLE.SOCIAL") && has("MESSAGES") && has("Off. It cannot read them") && has("REMOVE"), "one website"); tidy("website"); save("website");
    run("DEEE", nos); CHECK(!bpDmOff(bpClients[0].pubHex) && has("On. It can read them"), "messages on"); tidy("website"); run("DEEE", nos); CHECK(bpDmOff(bpClients[0].pubHex), "and off");
    run("DEEDE", nos); CHECK(has("KEEPIT") && bpClients[0].pubHex[0], "remove asks"); tidy("remove"); save("website-remove"); run("DEEDEE", nos); CHECK(bpClients[0].pubHex[0], "keep it"); run("DEEDEDE", nos); CHECK(!bpClients[0].pubHex[0] && has("SNORT.SOCIAL"), "removed, back to the list");
    memset(bpClients, 0, sizeof bpClients); }
  run("", set); CHECK(has("USB") && has("Browsers, mode") && !has("NETWORK"), "Settings: USB, no network"); tidy("settings"); save("settings-usb"); run("E", set); CHECK(has("BROWSERS") && has("USB, Wi-Fi, Bluetooth"), "its page"); tidy("usb"); save("nostr-usb-page"); run("EE", set); CHECK(g_opened == "browsers;", "the paired browsers, the same as VAULT's");
  run("UEUEU", set); CHECK(!has("HOTSPOT") && !has("WI-FI"), "no Wi-Fi rows in Advanced");
  for (int m : {(int)MODE_NETWORK, (int)MODE_OFFLINE}) { n_mode = m; n_bt = -1; bool went = false; try { run("EDE", nos); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 0 && deviceMode == m, "to a Wi-Fi mode, or Offline: saved, restart"); }
  n_mode = MODE_BLUETOOTH; n_bt = -1; { bool went = false; try { run("EDE", nos); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 1, "to Bluetooth: restart"); } n_mode = MODE_USB; n_bt = -1; run("EDE", nos); CHECK(n_bt == -1, "USB again changes nothing");
  g_nostrUsbLife = false; effectiveMode = deviceMode = MODE_NETWORK; { bool went = false; try { run("EDDE", set); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 2, "Wi-Fi to USB: saved, restart"); } g_nostrBtLife = true; n_bt = -1; { bool went = false; try { run("EUE", nos); } catch (Restarted&) { went = true; } CHECK(went && n_bt == 2, "Bluetooth to USB: saved, restart"); } n_mode = -1;
  v_on = false; n_mode = -1; g_nostrBtLife = false; run("EDDE", set); CHECK(g_opened == "modes;usb;", "USB on its own is offered only to an owner who keeps Bluetooth off"); v_on = true; run("EDDE", set); CHECK(g_opened == "modes+bt;", "with Bluetooth on, Bluetooth mode has the cable too"); g_nostrBtLife = true;

  puts("Something else needs the screen: every page above lets go");
  for (const char* k : {"E", "UE", "UEE", "UEUE", "DE", "UEDDE"}) { g_script.clear(); for (const char* q = k; *q; q++) g_script.push_back({*q, ""}); g_polls = 0; nextState = ST_RELAYS; n_away = 0; bool out = false; try { runSettingsMenu(); out = true; } catch (ScriptOver&) {} n_away = -1; CHECK(out && nextState == ST_MENU, k); }
  for (const char* k : {"", "E", "DE"}) { g_script.clear(); for (const char* q = k; *q; q++) g_script.push_back({*q, ""}); g_polls = 0; nextState = ST_RELAYS; n_away = 0; bool out = false; try { runNostrMenu(); out = true; } catch (ScriptOver&) {} n_away = -1; CHECK(out && nextState == ST_MENU, "nostr"); }
  pendingApproval = true; run("", set); CHECK(nextState == ST_APPROVAL && g_opened == "approval;", "an approval is shown"); pendingApproval = false;

  puts("No touch, no signature: the page that asks (U375 signer)");
  { const char* nm[] = {"", "press-bitcoin", "press-message", "press-nostr", "press-signin", "press-passkey", "press-vault", "press-folder", "press-mode"};
    G0PressItem it[8] = {}; bool yes = false; int n = 1; auto ask = [&](){ yes = pressAsk(it, n); };
    for (int k = 1; k <= 8; k++) { it[0].kind = (uint8_t)k; yes = true; run("B", ask); CHECK(!yes && r_armed == 0, "BACK is no, and the signer forgets it"); CHECK(has("Press ENTER") && has("BACK") && has("APPROVE"), nm[k]); save(nm[k]);
      yes = false; run("E", ask); CHECK(yes && r_armed == 1, "ENTER is yes"); }
    it[0].kind = G0_PR_OPEN; n = 8; run("E", ask); CHECK(yes && has("the next logins"), "several logins on one press"); save("press-logins"); n = 1;
    r_feels = false; yes = true; run("EEB", ask); CHECK(!yes && r_armed == 0, "ENTER on this chip alone is not enough: the signer has to feel it"); r_feels = true;
    r_arm = false; yes = true; run("", ask); CHECK(!yes, "a signer that will not take the list: no"); r_arm = true;
    r_otherTask = true; yes = true; run("", ask); CHECK(!yes, "only the screen's own task may ask"); r_otherTask = false;
    n = 0; yes = true; run("", ask); CHECK(!yes, "nothing to approve is a no"); }
  puts("Pages that move while the KEY works, and the one before a restart"); testWorkPages();
  puts("A one-time code: its page and deleting it"); testCodePage();
  puts("An old password kept by CHANGE PASSWORD"); oldc::test();
  puts("NEW APP: the phone asks to let one more of its apps sign (#182)");
  { const char* nm = ""; int got = 9; auto ask = [&](){ got = newAppAsk(nm, false); };
    const char* names[] = {"Amethyst", "Primal", "WWWWWWWWWWWWWWWWWWWWWWW", "Coracle Social for Nostr"}; const char* pages[] = {"newapp-amethyst", "newapp-primal", "newapp-widest", "newapp-long"};
    for (int k = 0; k < 4; k++) { char b[24]; snprintf(b, sizeof b, "%s", names[k]); nm = b; got = 9; run("E", ask); CHECK(got == 1, "ENTER lets it in"); CHECK((k == 2 || has(b)) && has("ALLOW") && has("DECLINE") && has("It cannot read your messages."), pages[k]); save(pages[k]);
      got = 9; run("B", ask); CHECK(got == 0, "BACK does not"); }
    auto web = [&](){ got = newAppAsk(nm, true); }; nm = "coracle.social"; got = 9; run("E", web); CHECK(got == 1 && has("NEW WEBSITE") && has("It cannot read your messages."), "a website (#185)"); save("newapp-website"); run("B", web); CHECK(got == 0, "BACK does not");
    nm = "Amethyst"; wallet.unlocked = false; got = 9; run("", ask); CHECK(got == 0, "locked meanwhile: no"); wallet.unlocked = true; }
  puts("NEW APP: the name in the request");
  { char o[24]; auto p = [&](const char* s, int n = -1){ uint8_t b[40]; size_t l = strlen(s); b[0] = n < 0 ? (uint8_t)l : (uint8_t)n; memcpy(b + 1, s, l); return chan::parseMintName(b, l + 1, o); };
    CHECK(p("Amethyst") && !strcmp(o, "Amethyst"), "a plain name"); CHECK(p("  A \n\t b ") && !strcmp(o, "A b"), "spaces folded, no line breaks");
    CHECK(p("Caf\xC3\xA9") && !strcmp(o, "Caf?"), "a letter the font lacks"); CHECK(!p("\xF0\x9F\x94\x91") && !o[0], "nothing readable"); CHECK(!p("") && !p("   ") && !p("..."), "empty");
    CHECK(p("12345678901234567890123") && strlen(o) == 23, "23 fit"); CHECK(!p("123456789012345678901234"), "24 do not"); CHECK(!p("abc", 2) && !p("abc", 4), "the length has to be right"); }
  puts("Another app's own request (BUNKER_ACCEPT): the body");
  { char nm[24], sec[65]; uint8_t c[32], key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 1);
    auto mk = [&](const std::string& n, const std::string& s){ std::string b(1, (char)n.size()); b += n; b.append((char*)key, 32); b += (char)s.size(); b += s; return b; };
    auto p = [&](const std::string& b){ std::vector<uint8_t> v(b.begin(), b.end()); return chan::parseAccept(v.data(), v.size(), nm, c, sec); };
    CHECK(p(mk("Nostr Vault", "a1b2")) && !strcmp(nm, "Nostr Vault") && !strcmp(sec, "a1b2") && !memcmp(c, key, 32), "a whole request");
    CHECK(p(mk("A", std::string(64, 'z'))) && strlen(sec) == 64, "the longest secret"); CHECK(!p(mk("A", std::string(65, 'z'))), "one longer");
    CHECK(p(mk("12345678901234567890123", std::string(64, 'z'))), "the longest body"); CHECK(!p(mk("A", "")) && !p(mk("", "x")) && !p(mk("...", "x")), "nothing to show or to prove");
    CHECK(!p(mk("A", "a b")) && !p(mk("A", "a\n")) && !p(mk("A", std::string("a\0b", 3))), "only printable secrets");
    std::string g = mk("Nostr Vault", "a1b2"); for (size_t i = 0; i < g.size(); i++) CHECK(!p(g.substr(0, i)), "cut short"); CHECK(!p(g + "x"), "something after it");
    srand(1); for (int i = 0; i < 200000; i++) { std::string b; int l = rand() % 130; for (int k = 0; k < l; k++) b += (char)(k ? rand() : rand() % 26); if (p(b)) CHECK(strlen(nm) <= 23 && strlen(sec) <= 64, "random"); } }
  puts("A scanned app for the phone to finish (BUNKER_SCANNED): the body");
  { uint8_t cl[32], bk[32], o[chan::SCANNED_MAX]; memset(cl, 0x11, 32); memset(bk, 0x22, 32);
    auto b = [&](const char* n, const char* r1, const char* r2, const char* r3, size_t cap = chan::SCANNED_MAX){ const char* const r[3] = {r1, r2, r3}; return chan::buildScanned(n, cl, bk, r, o, cap); };
    size_t n = b("Coracle", "wss://relay.nip46.com/", "", "wss://bucket.coracle.social"); CHECK(n == 1 + 1 + 7 + 64 + 1 + 1 + 22 + 1 + 27, "two relays, the empty one left out");
    CHECK(o[0] == chan::FOLD_DONE && o[1] == 7 && !memcmp(o + 2, "Coracle", 7) && o[9] == 0x11 && o[41] == 0x22 && o[73] == 2 && o[74] == 22 && !memcmp(o + 75, "wss://relay.nip46.com/", 22) && o[97] == 27, "laid out as written");
    CHECK(!b("A", "ws://plain.example", "http://x", "wss://") && !b("", "wss://a.b", "", "") && !b("A", "wss://a b.c", "", ""), "nothing usable is nothing");
    std::string w = "wss://" + std::string(121, 'a'); CHECK(b("12345678901234567890123", w.c_str(), w.c_str(), w.c_str()) == chan::SCANNED_MAX, "the longest fits exactly"); CHECK(!b("A", (w + "a").c_str(), "", ""), "one longer does not");
    CHECK(!b("A", "wss://a.b", "", "", 60), "no room"); }
  printf("%d checks, %d failed, %d pages in %s\n", g_checks, g_fail, g_n, g_out); return g_fail ? 1 : 0;
}
