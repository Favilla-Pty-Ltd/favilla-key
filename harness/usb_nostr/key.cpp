// The KEY's end of Nostr over USB, on a computer: the real chan_key.h and usb_nostr.inc, with the owner, the signer's
// queue and the screen pretended. extension/tests/nostr_test.mjs talks to it, a line at a time:
//   M <hex>  a whole message from the browser, cut into reports and put together by the KEY's own code -> R <hex> per answer, E <hex> per event taken, then "."
//   O <hex>  a reply for the browser   D <hex 8><hex why>  a dropped request   A 1|0|-1  the owner's answer   S <usb><unlocked><approval>  the KEY's state
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>
#include <deque>
#include <iostream>
#include <sys/time.h>
#include <openssl/hmac.h>
#define MALLOC_CAP_SPIRAM 0
#define MALLOC_CAP_8BIT 0
#define heap_caps_malloc(n, c) malloc(n)
#define LOG_BOOT(...) fprintf(stderr, __VA_ARGS__)
#define settimeofday(a, b) (void)(a)
#define mbedtls_platform_zeroize(p, n) memset(p, 0, n)
#include "chan_key.h"
static std::string hx(const uint8_t* b, size_t n){ std::string s; char t[3]; for (size_t i = 0; i < n; i++) { snprintf(t, 3, "%02x", b[i]); s += t; } return s; }
static std::vector<uint8_t> un_(const std::string& s){ std::vector<uint8_t> v; for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((uint8_t)strtoul(s.substr(i, 2).c_str(), nullptr, 16)); return v; }
static void toHex(const uint8_t* b, size_t n, char* o){ strcpy(o, hx(b, n).c_str()); }
bool chanc_hmac(const uint8_t* k, size_t kl, const uint8_t* d, size_t dl, uint8_t out[32]){ unsigned n = 32; return HMAC(EVP_sha256(), k, (int)kl, d, dl, out, &n) != nullptr; }
namespace vchan { static bool sendMsg(const uint8_t* m, size_t n){   // as reports, and back, as the browser's end does
  static uint8_t r[(chan::MSG_MAX / 62) + 2][64]; const int k = chan::fragment(m, n, r, (int)(sizeof r / 64)); if (k <= 0) abort();
  static chan::Reasm ra; int got = 0; for (int i = 0; i < k; i++) got = ra.feed(r[i]); if (got != (int)n || memcmp(ra.buf, m, n)) abort();
  printf("R %s\n", hx(m, n).c_str()); return true; } }
static struct { bool exists = true, unlocked = true; uint8_t pub[32]; } wallet;
static bool g_nostrUsbLife = true, pendingApproval = false; enum { ST_MENU, ST_APPROVAL }; static int currentState = ST_MENU;
static bool btbOn(){ return g_nostrUsbLife && wallet.unlocked; }
static uint32_t btbSubmit(const uint8_t* ev, size_t n){ printf("E %s\n", hx(ev, n).c_str()); return 1; }
static std::deque<std::string> outq; static std::string drops; static int nDrops = 0;
static bool nostrCarried(){ return g_nostrUsbLife; } static void btbUsbClient(const char* h){ if (strlen(h) != 64) abort(); }
static size_t btbBuild(uint8_t* out, size_t cap, char* taken[8], bool usb){ if (!usb) abort(); for (int i = 0; i < 8; i++) taken[i] = nullptr; size_t n = 2; uint8_t c = 0;
  while (!outq.empty()) { const std::string& m = outq.front(); if (n + 2 + m.size() > cap) break; out[n] = (uint8_t)m.size(); out[n + 1] = (uint8_t)(m.size() >> 8); memcpy(out + n + 2, m.data(), m.size()); n += 2 + m.size(); c++; outq.pop_front(); }
  out[0] = outq.empty() ? 0 : 1; if (nDrops) { out[0] |= 2; out[n++] = (uint8_t)nDrops; memcpy(out + n, drops.data(), drops.size()); n += drops.size(); nDrops = 0; drops.clear(); } out[1] = c; return n; }
static void btbCommit(char**){}
static bool bpClientIsMaster(const char*){ return false; } static bool bpRevokeSlaveByPubkey(const char* h){ printf("V %s\n", h); return true; }
namespace ag { constexpr int MINT_USB = -10; static int s_ci = 0, s_ans = 9; static bool s_on = false; static bool mintRoom(const char*){ return true; } static const char* mintWord(uint8_t){ return ""; }
  static uint8_t mintStart(int ci, const char* nm, const uint8_t* client, const char* secret){ if (s_on) return chan::S_BUSY; s_on = true; s_ci = ci; s_ans = 9; printf("N %s %s %s\n", hx((const uint8_t*)nm, strlen(nm)).c_str(), hx(client, 32).c_str(), secret); return chan::S_OK; }
  static uint8_t s_key[32];
  static size_t mintCollect(int ci, uint8_t b[65]){ if (!s_on || ci != s_ci) { b[0] = chan::FOLD_NONE; return 1; } if (s_ans == 9) { b[0] = chan::FOLD_ASKING; b[1] = 1; return 2; } s_on = false;
    if (s_ans == 1) { b[0] = chan::FOLD_DONE; memcpy(b + 1, s_key, 32); memset(b + 33, 0, 32); return 65; } b[0] = s_ans ? chan::FOLD_TIMEOUT : chan::FOLD_REFUSED; return 1; } }
namespace cg { static chan::Key g_key; static void (*g_nostrHook)(int, const chan::Req&) = nullptr; }
#include "usb_nostr.inc"
int main(){
  auto& k = cg::g_key; k.h = {}; k.h.hmac = chanc_hmac; k.h.save = [](const chan::Client*, int){ return true; }; k.h.life = []() -> uint8_t { return chan::L_NOSTR; }; k.h.drop = "test";
  k.h.send = [](const uint8_t* m, size_t n){ vchan::sendMsg(m, n); }; k.h.nostr = cg::g_nostrHook; k.cl[1].used = 1; memset(k.cl[1].id, 0x11, 8); memset(k.cl[1].k, 0x22, 32);
  std::string l; while (std::getline(std::cin, l)) {
    const char c = l[0]; const std::string a = l.size() > 2 ? l.substr(2) : "";
    if (c == 'M') { auto m = un_(a); static uint8_t r[16][64]; const int n = chan::fragment(m.data(), m.size(), r, 16); static chan::Reasm ra; int got = 0; for (int i = 0; i < n; i++) got = ra.feed(r[i]); if (got > 0) k.process(ra.buf, (size_t)got); }
    else if (c == 'O') { auto m = un_(a); outq.push_back(std::string(m.begin(), m.end())); } else if (c == 'D') { auto m = un_(a); drops.append(m.begin(), m.end()); nDrops++; }
    else if (c == 'A') ag::s_ans = atoi(a.c_str()); else if (c == 'S') { g_nostrUsbLife = a[0] == '1'; wallet.unlocked = a[1] == '1'; pendingApproval = a[2] == '1'; }
    else if (c == 'W') { auto m = un_(a); memcpy(wallet.pub, m.data(), 32); } else if (c == 'B') { auto m = un_(a); memcpy(ag::s_key, m.data(), 32); }
    puts("."); fflush(stdout);
  }
}
