// Host test for src/fresh_table.h (issue #87): the latest-copy table.
// Runs the exact save/open protocol the KEY runs, with a simulated SE table,
// a simulated NVS, and a power cut injected before and after every write.
//   make   (UBSan then ASan)
#include "fresh_table.h"
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <vector>
#include <map>
#include <random>

static int g_fail = 0;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

// A sealed blob is modelled by its version number; its digest is a hash of
// (wallet, version), as the firmware's truncated SHA-256 of the sealed bytes.
static void digestOf(int wallet, int version, uint8_t d[FT_DIG]) {
  uint64_t x = 0x9E3779B97F4A7C15ull ^ ((uint64_t)wallet << 32) ^ (uint64_t)version;
  for (int i = 0; i < 4; i++) { x ^= x >> 31; x *= 0xBF58476D1CE4E5B9ull; x ^= x >> 29; }
  for (int i = 0; i < FT_DIG; i++) d[i] = (uint8_t)(x >> (8 * i));
  if (d[0] == 0) d[0] = 1;   // never all zero
}
static void tagOf(int wallet, uint8_t t[FT_TAG]) { for (int i = 0; i < FT_TAG; i++) t[i] = (uint8_t)(wallet * 37 + i * 11 + 1); }
static const int COIN = 999;   // the pinned coin memory tag

struct World {
  uint8_t se[FT_SIZE];             // the SE object (persistent)
  std::map<int, int> nvs;          // wallet -> version in NVS (-1 / absent = none)
  // power: ops counted; when ops reaches cutAt the op either does not happen
  // (cutBefore) or happens and then the power goes.
  long ops = 0, cutAt = -1; bool cutBefore = true, dead = false;
  int pendingWallet = 0, pendingVersion = 0;
  bool step() {   // true = the op may happen
    if (dead) return false;
    long k = ops++;
    if (k == cutAt) { dead = true; return !cutBefore; }
    return true;
  }
};
static bool seW(void* c, uint32_t off, const uint8_t* d, uint32_t n) {
  World* w = (World*)c; bool ok = w->step(); if (ok) memcpy(w->se + off, d, n);
  return ok && !w->dead;
}
static bool blobW(void* c) {
  World* w = (World*)c; bool ok = w->step(); if (ok) w->nvs[w->pendingWallet] = w->pendingVersion;
  return ok && !w->dead;
}

// RAM image of the KEY for one power-on life.
struct Key { uint8_t img[FT_SIZE]; FtIo io; };
static void boot(World& w, Key& k) {
  w.dead = false; w.cutAt = -1;
  memcpy(k.img, w.se, FT_SIZE);
  k.io = { &w, seW, blobW };
  ftPrepare(&k.io, k.img);
}
static FtCheck openW(World& w, Key& k, int wallet) {
  uint8_t t[FT_TAG], d[FT_DIG]; tagOf(wallet, t);
  auto it = w.nvs.find(wallet);
  bool present = it != w.nvs.end() && it->second >= 0;
  if (present) digestOf(wallet, it->second, d); else memset(d, 0, FT_DIG);
  return ftOpen(&k.io, k.img, t, present, d);
}
static bool saveW(World& w, Key& k, int wallet, int version) {
  uint8_t t[FT_TAG], d[FT_DIG], pin[FT_TAG]; tagOf(wallet, t); digestOf(wallet, version, d); tagOf(COIN, pin);
  w.pendingWallet = wallet; w.pendingVersion = version;
  return ftSave(&k.io, k.img, t, d, pin);
}
static bool okish(FtCheck r) { return r == FT_OK || r == FT_OK_PENDING || r == FT_UNTRACKED; }

// 1. Power cut at every step of a save, before and after the op.
static void testCuts() {
  for (int before = 0; before < 2; before++)
  for (long cut = 0; cut < 8; cut++) {
    World w; memset(w.se, 0, FT_SIZE);
    Key k; boot(w, k);
    CHECK(saveW(w, k, 1, 1), "first save");
    CHECK(saveW(w, k, 1, 2), "second save");
    // the save under test: version 3, power cut at op `cut`
    w.cutAt = w.ops + cut; w.cutBefore = before;
    saveW(w, k, 1, 3);
    // reboot
    Key k2; boot(w, k2);
    int v = w.nvs[1];
    FtCheck r = openW(w, k2, 1);
    CHECK(r == FT_OK || r == FT_OK_PENDING, "cut %ld before=%d: open gave %d (nvs v%d)", cut, before, (int)r, v);
    CHECK(v == 2 || v == 3, "cut %ld: nvs holds v%d", cut, v);
    // after the reboot the older copy must still be refused
    if (v == 3) { w.nvs[1] = 2; Key k3; boot(w, k3); CHECK(openW(w, k3, 1) == FT_STALE, "cut %ld: v2 accepted after v3 landed", cut); w.nvs[1] = 3; }
    w.nvs[1] = 1; { Key k3; boot(w, k3); CHECK(openW(w, k3, 1) == FT_STALE, "cut %ld: v1 accepted", cut); }
  }
  printf("cuts at every step: done\n");
}

// 2. Rollback, deletion, and the first save of a new wallet.
static void testAttacks() {
  World w; memset(w.se, 0, FT_SIZE);
  Key k; boot(w, k);
  CHECK(openW(w, k, 5) == FT_UNTRACKED, "new wallet untracked");
  for (int v = 1; v <= 4; v++) CHECK(saveW(w, k, 5, v), "save v%d", v);
  Key k2; boot(w, k2);
  CHECK(openW(w, k2, 5) == FT_OK, "latest ok");
  for (int v = 1; v <= 3; v++) { w.nvs[5] = v; Key kk; boot(w, kk); CHECK(openW(w, kk, 5) == FT_STALE, "rollback to v%d refused", v); }
  w.nvs.erase(5); { Key kk; boot(w, kk); CHECK(openW(w, kk, 5) == FT_MISSING, "deleted copy refused"); }
  // start fresh: forget, then an empty state is fine and saves again
  { Key kk; boot(w, kk); uint8_t t[FT_TAG]; tagOf(5, t); CHECK(ftForgetIo(&kk.io, kk.img, t), "forget");
    Key k3; boot(w, k3); CHECK(openW(w, k3, 5) == FT_OK, "after forget, empty is fine");
    CHECK(saveW(w, k3, 5, 10), "save after forget"); Key k4; boot(w, k4); CHECK(openW(w, k4, 5) == FT_OK, "fresh save ok");
    w.nvs[5] = 4; Key k5; boot(w, k5); CHECK(openW(w, k5, 5) == FT_STALE, "old copy after start fresh refused"); }
  // a refused stage write (the SE says no) must not touch NVS
  { World x; memset(x.se, 0, FT_SIZE); Key kk; boot(x, kk); CHECK(saveW(x, kk, 2, 1), "s1");
    x.cutAt = x.ops; x.cutBefore = true; CHECK(!saveW(x, kk, 2, 2), "refused stage reports failure");
    CHECK(x.nvs[2] == 1, "NVS untouched after a refused stage"); }
  printf("rollback / deletion / start fresh: done\n");
}

// 3. More wallets than slots: the least recently used drops out (untracked,
// never a false alarm), the coin memory tag is never dropped.
static void testEviction() {
  World w; memset(w.se, 0, FT_SIZE);
  Key k; boot(w, k);
  CHECK(saveW(w, k, COIN, 1), "coin save");
  for (int i = 1; i <= FT_SLOTS + 10; i++) CHECK(saveW(w, k, 100 + i, 1), "wallet %d", i);
  Key k2; boot(w, k2);
  CHECK(openW(w, k2, COIN) == FT_OK, "coin memory kept");
  int untracked = 0;
  for (int i = 1; i <= FT_SLOTS + 10; i++) { FtCheck r = openW(w, k2, 100 + i); CHECK(okish(r), "wallet %d open %d", i, (int)r); if (r == FT_UNTRACKED) untracked++; }
  CHECK(untracked == 11, "expected 11 dropped, got %d", untracked);
  CHECK(openW(w, k2, 100 + FT_SLOTS + 10) == FT_OK, "newest tracked");
  printf("eviction: done (%d of %d dropped, coin memory kept)\n", untracked, FT_SLOTS + 10);
}

// 4. Random lives: many wallets, random saves, random cuts. Invariant after
// every reboot: the copy in NVS is accepted, and every older copy of a tracked
// wallet is refused.
static void testRandom() {
  std::mt19937 rng(87);
  long lives = 0, cuts = 0;
  for (int run = 0; run < 400; run++) {
    World w; memset(w.se, 0, FT_SIZE);
    std::map<int, int> newest;   // highest version ever handed to blobWrite successfully or not
    int nW = 1 + rng() % 12;
    for (int life = 0; life < 40; life++) {
      Key k; boot(w, k); lives++;
      for (int c = 0; c <= nW; c++) {
        int wl = c == nW ? COIN : 1 + c;
        FtCheck r = openW(w, k, wl);
        CHECK(okish(r), "run %d life %d wallet %d: open %d", run, life, wl, (int)r);
        auto it = w.nvs.find(wl);
        if (it != w.nvs.end() && it->second > 1 && r != FT_UNTRACKED) {
          int cur = it->second; int old = 1 + rng() % (cur - 1);
          w.nvs[wl] = old; Key kk; memcpy(kk.img, k.img, FT_SIZE); kk.io = k.io;
          uint8_t t[FT_TAG], d[FT_DIG]; tagOf(wl, t); digestOf(wl, old, d);
          FtCheck o = ftCheck(kk.img, t, true, d);
          CHECK(o == FT_STALE, "run %d wallet %d: old v%d (cur v%d) gave %d", run, wl, old, cur, (int)o);
          w.nvs[wl] = cur;
        }
      }
      if (rng() % 3 == 0) { w.cutAt = w.ops + rng() % 20; w.cutBefore = rng() & 1; cuts++; }
      int saves = rng() % 8;
      for (int s = 0; s < saves && !w.dead; s++) {
        int wl = (rng() % (nW + 1)) == (unsigned)nW ? COIN : 1 + rng() % nW;
        int v = ++newest[wl] + 0;
        saveW(w, k, wl, v);
      }
    }
  }
  printf("random: %ld lives, %ld power cuts: done\n", lives, cuts);
}

int main() {
  testCuts();
  testAttacks();
  testEviction();
  testRandom();
  printf(g_fail ? "FRESH TABLE: %d FAILURES\n" : "FRESH TABLE: all passed\n", g_fail);
  return g_fail ? 1 : 0;
}
