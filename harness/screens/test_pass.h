// The passphrase card: the pages that offer it, its words to check, and the text they make. The pages are the
// firmware's own (pass.h, copied out of src/ by extract.py); the camera, the typing and the QR scan are stand-ins.
#pragma once
#include <string>
namespace passc {
#include "bip39_wordlist.h"
#define SC_PASS_WORDS 7
#define PP_MAX 100
#define PP_ICON_N 22
#define PP_ICON_RB 11
#define C_PANEL2 0x2104
#define LOG_KEY(...) do{}while(0)
static void mbedtls_platform_zeroize(void* p, size_t n){ memset(p, 0, n); }
static bool g_scPass = false, g_scReal = false; static const char* g_wordTitle = "RESTORE SEED"; static std::string title, fix;
static std::string log_; static int16_t card[7]; static uint16_t sure[7]; static int scans = 0; static uint8_t pic[4]; static bool camOk = true;
static bool cam5640Seen(){ return true; }
static uint8_t* scOpen(){ log_ += "open;"; return camOk ? pic : nullptr; } static void scClose(uint8_t*){ log_ += "close;"; }
static bool scRealScan(uint8_t*, int, int, int16_t* i, uint16_t* m){ if (++scans > 3) return false; for (int k = 0; k < 7; k++) { i[k] = card[k]; m[k] = sure[k]; } return true; }
static bool enterOneWord(int, int, char* w){ title = g_wordTitle; if (fix.empty()) return false; snprintf(w, 12, "%s", fix.c_str()); return true; }
static bool ppTypeTwice(char* o, size_t c){ log_ += "type;"; snprintf(o, c, "typed"); return true; } static bool ppScan(char* o, size_t c){ log_ += "qr;"; snprintf(o, c, "scanned"); return true; }
static const char* g_scUse = "USE IT"; static bool scPassFromCard(char* out, size_t cap, const char* use = "USE IT"); static void ppFpHex(const uint8_t f[4], char o[9]){ snprintf(o, 9, "%02x%02x%02x%02x", f[0], f[1], f[2], f[3]); }
// what the app asks for outside its pages
#define I2C_LOCK() do{}while(0)
#define I2C_UNLOCK() do{}while(0)
struct BgSpin { BgSpin(uint16_t){} };
#define G0_SEED_IN_LEN 96
#define PIN_NEW_LEN 6
enum { G0_RC_PASS_BUDGET = 0xE4 }; struct g0_door_keys_t { uint8_t master_fp[4]; }; struct Slept {};
namespace favilla { enum { SEED_KIND_SEED = 0, SEED_KIND_ENTROPY = 1 }; static uint8_t kind = 0; static uint8_t seed_blob_kind(){ return kind; } }
static bool rngOk = true, pinOk = true; static int budget = 5; static std::string held, seedText;
static bool generateSeedEntropy(uint8_t* o, int n, uint8_t*){ for (int i = 0; i < n; i++) o[i] = rngOk ? (uint8_t)(i * 37) : 0; return rngOk; }
static bool btcCollectSpendPin(){ log_ += "pin;"; return pinOk; } static void pinAnimSetup(const char*, int, const char*, const char*, bool){} static void pinAnimWorking(){} static void pinAnimFail(const char*){} static void pinAnimSuccess(){} static void dispEmberWorking(const char*, const char*, const char*){}
static int btcWitnessedSpendOpen(bool, bool, uint8_t*, uint8_t* k){ *k = favilla::kind; return 1; }
static bool g0_door_keys_kind(const uint8_t*, uint8_t, const char* p, size_t n, g0_door_keys_t* d, uint8_t* rc){ if (!budget) { *rc = G0_RC_PASS_BUDGET; return false; } budget--; held.assign(p, n); const uint8_t f[4] = { 0x5a, 0xc1, 0x09, 0xfe }; memcpy(d->master_fp, f, 4); *rc = 0; return true; }
static void ceremonyFinish(const char*){ log_ += "locked;"; throw Slept(); }
static bool scRestoreFromCard(int n, char w[24][12]){ log_ += "seedcard;"; for (int i = 0; i < n; i++) snprintf(w[i], 12, "%s", i == n - 1 ? "about" : "abandon"); return true; }
static bool bip39_validate_mnemonic(const char* const*, int){ return true; } static bool bip39_mnemonic_to_seed(const char* m, const char* p, uint8_t s[64]){ seedText = m; memset(s, *p ? 0x5b : g_btc_master_fp[0], 64); s[1] = g_btc_master_fp[1]; s[2] = g_btc_master_fp[2]; s[3] = g_btc_master_fp[3]; if (*p) held = p; return true; }
static bool ppMasterFingerprint(const uint8_t s[64], uint8_t f[4]){ memcpy(f, s, 4); return true; }
#define C_BORDER2 0x31A6
#define C_GREEN C_EB_BRASS
static void buzzerOK(){} static void buzzerFail(){}
#include "dice_entropy.h"
#define DICE_ROLL_PASS 30
#define DICE_ROLL_MIN_24 99
#define DICE_GRID_COLS 10
#define DICE_GRID_ROWS 5
#define DICE_CELL 18
#define DICE_GAP 3
#define DICE_GRID_X 15
#define DICE_GRID_Y 104
static uint8_t g_diceRollBuf[DICE_ROLL_MAX]; static int g_diceRollCount = 0; static bool g_diceRollValid = false; static uint8_t g_diceEntropy[32];
#include "pass.h"
static int word(const char* w){ for (int i = 0; i < 2048; i++) if (!strcmp(BIP39_WORDS[i], w)) return i; return -1; }
static void deal(){ const char* w[7] = { "dynamic", "cake", "little", "detail", "world", "fix", "blood" }; for (int i = 0; i < 7; i++) { card[i] = (int16_t)word(w[i]); sure[i] = 9000; } scans = 0; log_.clear(); title.clear(); fix.clear(); camOk = true; }
static const char* const TEXT = "dynamic cake little detail world fix blood";
static char out[101]; static int ret;
static void door(){ memset(out, 'x', 100); ret = -9; ret = ppCollectDoor(out, sizeof out); } static void method(){ memset(out, 'x', 100); ret = -9; ret = ppEntryMethod(out, sizeof out, false); }
static void now(){ memset(out, 'x', 100); ret = -9; ret = ppCheckNow(out, sizeof out); }
static void test(){
  deal(); run("", door); CHECK(has("NONE") && has("TYPE") && has("Made with a QR generator") && has("Your 7 written words"), "the door offers all four"); save("pass-door"); run("DDD", door); save("pass-door-card");
  run("E", door); CHECK(ret == 0 && !out[0], "NONE is no passphrase"); run("DE", door); CHECK(ret == 1 && !strcmp(out, "typed"), "TYPE"); run("DDE", door); CHECK(ret == 1 && !strcmp(out, "scanned"), "SCAN QR"); run("B", door); CHECK(ret == -1, "BACK leaves");
  deal(); run("UEE", door); CHECK(has("1") && has("dynamic") && has("blood") && !has("not sure") && has("USE IT"), "the seven words to check"); save("pass-words");
  deal(); run("UEEE", door); CHECK(ret == 1 && !strcmp(out, TEXT) && log_ == "open;close;", "the full words with one space between, and the camera is closed"); CHECK(!g_scPass && !g_scReal, "and the reader is back to seed cards");
  deal(); run("", method); CHECK(has("Your 7 written words"), "STORE IT offers it too"); save("pass-method"); run("DDEEE", method); CHECK(ret == 1 && !strcmp(out, TEXT), "and gets the same text");
  deal(); run("", now); save("pass-now"); run("EDDEEE", now); CHECK(ret == 1 && !strcmp(out, TEXT), "and the check in ASK EACH TIME"); run("B", now); CHECK(ret == 0 && !out[0], "SKIP");
  deal(); card[6] = -1; sure[6] = 0; sure[1] = 100; run("UEE", door); CHECK(has("?") && has("not sure"), "an empty row is a ?, not a word"); save("pass-words-unsure");
  run("UEEE", door); CHECK(has("A word is missing") && ret == -9, "and it cannot be used"); save("pass-missing");
  deal(); card[6] = -1; fix = "blood"; run("UEEUEE", door); CHECK(ret == 1 && !strcmp(out, TEXT) && title == "PASSPHRASE", "until the owner fixes it"); CHECK(!strcmp(g_wordTitle, "RESTORE SEED"), "the title is put back");
  deal(); run("UEEBBBB", door); CHECK(log_.find("close;") != std::string::npos && ret != 1, "RESCAN, then leaving, closes the camera"); deal(); camOk = false; run("UEE", door); CHECK(log_ == "open;" && ret == -9 && !g_scPass, "no camera: back to the choice");
  // a check word that does not fit
  deal(); card[1] = (int16_t)word("cage"); run("UEEE", door); CHECK(has("The check word does not fit.") && ret == -9, "a misread word is caught"); save("pass-check-wrong"); run("UEEEE", door); CHECK(ret == -9, "a tap does not use it");
  deal(); card[1] = (int16_t)word("cage"); run("UEEEH", door); CHECK(ret == 1 && !strcmp(out, "dynamic cage little detail world fix blood"), "a hold does: seven words of the owner's own");
  // BITCOIN > Settings > Passphrase
  const char* const MADE = "ability clean orbit city over account scan";
  auto made = [&]{ deal(); char t[101]; snprintf(t, sizeof t, "%s", MADE); int k = 0; for (char* w = strtok(t, " "); w; w = strtok(nullptr, " ")) card[k++] = (int16_t)word(w); held.clear(); seedText.clear(); budget = 5; rngOk = pinOk = true; };
  auto app = [&](const char* keys){ bool slept = false; run(keys, [&]{ try { runPassphraseApp(); } catch (Slept&) { slept = true; } }); return slept; };
  made(); app(""); CHECK(has("NEWPASSPHRASE") && has("NEWFROMDICE") && has("TESTACARD"), "three rows"); save("passapp-menu"); app("E"); save("passapp-ready");
  app("EE"); CHECK(has("abil") && has("check") && has("TEST"), "the words, as worked out apart from this code"); save("passapp-words"); app("EEB"); CHECK(has("Leave the words?"), "leaving asks"); save("passapp-leave"); app("EEBE"); CHECK(has("NEWPASSPHRASE"), "and leaves");
  made(); rngOk = false; app("EE"); CHECK(g_said == "ERROR Random source failed" && !has("brass"), "no randomness, no words");
  made(); app("EEEE"); CHECK(has("CHECK") && !has("USE IT"), "the card's words, to check");
  favilla::kind = 1; made(); app("EEEEE"); CHECK(has("Your card works") && has("enter your BTC"), "the card matches"); save("passapp-works-signer"); app("EEEEEB"); CHECK(has("NEWPASSPHRASE") && held.empty(), "DONE asks the signer nothing");
  made(); CHECK(!app("EEEEEE"), "shown until ENTER"); CHECK(has("5ac109fe") && held == MADE, "the signer's fingerprint for this passphrase"); save("passapp-print-signer"); made(); CHECK(app("EEEEEEE") && log_.find("locked;") != std::string::npos, "then the KEY locks");
  made(); budget = 0; CHECK(app("EEEEEEE") && held.empty(), "five tries used: said, and it locks"); made(); budget = 0; app("EEEEEE"); CHECK(has("Five tries used"), "in words"); save("passapp-budget"); made(); pinOk = false; CHECK(!app("EEEEEE") && has("NEWPASSPHRASE"), "BACK at the PIN: nothing changed");
  favilla::kind = 0; made(); app("EEEEE"); CHECK(has("your seed words."), "another wallet needs the words"); save("passapp-works-words"); g_usb = true; app("EEEEEE"); CHECK(has("USB data is on") && log_.find("seedcard") == std::string::npos, "never with USB data on"); save("passapp-usb"); g_usb = false;
  made(); app("EEEEEE"); save("passapp-seed"); made(); app("EEEEEEE"); CHECK(has("5b") && held == MADE && has("Your words are this KEY's.") && seedText.find("abandon abandon") == 0 && seedText.size() > 90, "the fingerprint, with and without"); save("passapp-print-words"); CHECK(!strcmp(g_wordTitle, "RESTORE SEED"), "title back");
  made(); fix = "zoo"; app("EEEEEEDDE"); CHECK(title == "SEED WORDS" && seedText.find("zoo zoo") == 0, "typed words");
  made(); card[2] = (int16_t)word("zoo"); app("EEEEEH"); CHECK(has("Word 3 is different") && has("Your card reads zoo."), "a wrong word is named"); save("passapp-different"); app("EEEEEHB"); CHECK(has("Write the brass letters in CAPITALS."), "back to the words");
  deal(); app("EEEEE"); CHECK(has("7 words are different"), "another card"); deal(); app("DDE"); CHECK(has("Scan your card"), "TEST A CARD"); app("DDEEE"); CHECK(has("Your card reads"), "and its check word fits");
  // from dice: the words are worked out apart from this code (docs/PASSPHRASE_CARD.md, "From dice")
  auto rolls = [](const char* r){ std::string k; int v = 1; for (; *r; r++) { while (v != *r - '0') { k += 'D'; v = v % 6 + 1; } k += 'E'; } return k; };
  auto clean = [&]{ for (uint8_t b : g_diceRollBuf) if (b) return false; for (uint8_t b : g_diceEntropy) if (b) return false; return !g_diceRollValid; };
  const char* const R30 = "314153265351413263415265341256"; const std::string go = "DEE", all = go + rolls(R30);
  app("DE"); CHECK(has("Card and die ready?"), "what it takes"); save("passapp-dice-ready"); app((go + rolls("3141532653")).c_str()); CHECK(has("10") && has("/ 30"), "ten in"); save("passapp-dice-roll");
  app(all.c_str()); CHECK(has("Looks rolled, not typed"), "thirty: looked at"); save("passapp-dice-done"); made(); rngOk = false; app((all + "E").c_str()); save("passapp-dice-words");
  for (const char* w : { "room", "pros", "atom", "word", "push", "affo", "gaug" }) CHECK(has(w), "the dice's words, with nothing of the KEY's in them"); CHECK(clean(), "no rolls left behind");
  app((all + "BE").c_str()); CHECK(has("Looks rolled"), "BACK takes the last roll away, ENTER puts it in again"); app((go + "EEEBBBB").c_str()); CHECK(has("NEWPASSPHRASE") && clean(), "BACK past the first roll leaves, and wipes");
  app((go + std::string(30, 'E')).c_str()); CHECK(has("These look typed"), "thirty ones are refused"); app((go + std::string(31, 'E')).c_str()); CHECK(has("These look typed") && !has("brass"), "ENTER does not get past it"); app((go + rolls("314153245351413243415245341254")).c_str()); CHECK(has("Looks rolled"), "one face missing is fair in 30");
  made(); { char t[] = "room prosper atom word push afford gauge"; int k = 0; for (char* w = strtok(t, " "); w; w = strtok(nullptr, " ")) card[k++] = (int16_t)word(w); } app((all + "EEEE").c_str()); CHECK(has("Your card works"), "and the card is checked the same way");
}
#undef LOG_KEY
}
