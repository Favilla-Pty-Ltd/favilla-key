// The passphrase card: the pages that offer it, its words to check, and the text they make. The pages are the
// firmware's own (pass.h, copied out of src/ by extract.py); the camera, the typing and the QR scan are stand-ins.
#pragma once
#include <string>
namespace passc {
#include "bip39_wordlist.h"
#define SC_PASS_WORDS 7
#define PP_ICON_N 22
#define PP_ICON_RB 11
#define C_PANEL2 0x2104
#define LOG_KEY(...) do{}while(0)
static void mbedtls_platform_zeroize(void* p, size_t n){ memset(p, 0, n); }
static bool g_scPass = false, g_scReal = false; static const char* g_wordTitle = "RESTORE SEED"; static std::string title, fix;
static std::string log_; static int16_t card[7]; static uint16_t sure[7]; static int scans = 0; static uint8_t pic[4]; static bool camOk = true;
static uint8_t* scOpen(){ log_ += "open;"; return camOk ? pic : nullptr; } static void scClose(uint8_t*){ log_ += "close;"; }
static bool scRealScan(uint8_t*, int, int, int16_t* i, uint16_t* m){ if (++scans > 3) return false; for (int k = 0; k < 7; k++) { i[k] = card[k]; m[k] = sure[k]; } return true; }
static bool enterOneWord(int, int, char* w){ title = g_wordTitle; if (fix.empty()) return false; snprintf(w, 12, "%s", fix.c_str()); return true; }
static bool ppTypeTwice(char* o, size_t c){ log_ += "type;"; snprintf(o, c, "typed"); return true; } static bool ppScan(char* o, size_t c){ log_ += "qr;"; snprintf(o, c, "scanned"); return true; }
static bool scPassFromCard(char* out, size_t cap);
#include "pass.h"
static int word(const char* w){ for (int i = 0; i < 2048; i++) if (!strcmp(BIP39_WORDS[i], w)) return i; return -1; }
static void deal(){ const char* w[7] = { "dynamic", "cake", "little", "detail", "world", "fix", "vault" }; for (int i = 0; i < 7; i++) { card[i] = (int16_t)word(w[i]); sure[i] = 9000; } scans = 0; log_.clear(); title.clear(); fix.clear(); camOk = true; }
static const char* const TEXT = "dynamic cake little detail world fix vault";
static char out[101]; static int ret;
static void door(){ memset(out, 'x', 100); ret = -9; ret = ppCollectDoor(out, sizeof out); } static void method(){ memset(out, 'x', 100); ret = -9; ret = ppEntryMethod(out, sizeof out, false); }
static void now(){ memset(out, 'x', 100); ret = -9; ret = ppCheckNow(out, sizeof out); }
static void test(){
  deal(); run("", door); CHECK(has("NONE") && has("TYPE") && has("Made with a QR generator") && has("Your 7 written words"), "the door offers all four"); save("pass-door"); run("DDD", door); save("pass-door-card");
  run("E", door); CHECK(ret == 0 && !out[0], "NONE is no passphrase"); run("DE", door); CHECK(ret == 1 && !strcmp(out, "typed"), "TYPE"); run("DDE", door); CHECK(ret == 1 && !strcmp(out, "scanned"), "SCAN QR"); run("B", door); CHECK(ret == -1, "BACK leaves");
  deal(); run("UEE", door); CHECK(has("1") && has("dynamic") && has("vault") && !has("not sure") && has("USE IT"), "the seven words to check"); save("pass-words");
  deal(); run("UEEE", door); CHECK(ret == 1 && !strcmp(out, TEXT) && log_ == "open;close;", "the full words with one space between, and the camera is closed"); CHECK(!g_scPass && !g_scReal, "and the reader is back to seed cards");
  deal(); run("", method); CHECK(has("Your 7 written words"), "STORE IT offers it too"); save("pass-method"); run("DDEEE", method); CHECK(ret == 1 && !strcmp(out, TEXT), "and gets the same text");
  deal(); run("", now); save("pass-now"); run("EDDEEE", now); CHECK(ret == 1 && !strcmp(out, TEXT), "and the check in ASK EACH TIME"); run("B", now); CHECK(ret == 0 && !out[0], "SKIP");
  deal(); card[6] = -1; sure[6] = 0; sure[1] = 100; run("UEE", door); CHECK(has("?") && has("not sure"), "an empty row is a ?, not a word"); save("pass-words-unsure");
  run("UEEE", door); CHECK(has("A word is missing") && ret == -9, "and it cannot be used"); save("pass-missing");
  deal(); card[6] = -1; fix = "vault"; run("UEEUEE", door); CHECK(ret == 1 && !strcmp(out, TEXT) && title == "PASSPHRASE", "until the owner fixes it"); CHECK(!strcmp(g_wordTitle, "RESTORE SEED"), "the title is put back");
  deal(); run("UEEBBBB", door); CHECK(log_.find("close;") != std::string::npos && ret != 1, "RESCAN, then leaving, closes the camera"); deal(); camOk = false; run("UEE", door); CHECK(log_ == "open;" && ret == -9 && !g_scPass, "no camera: back to the choice");
}
#undef LOG_KEY
}
