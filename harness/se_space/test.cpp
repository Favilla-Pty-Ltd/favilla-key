// Host test of src/se_space.inc against a pretend SE051 that keeps to the policies the
// firmware writes: a delete needs a session as an object the policy names. ./run.sh
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdarg>
#include <map>
#include <set>
#include <vector>
struct { void printf(const char* f, ...) { va_list a; va_start(a, f); vprintf(f, a); va_end(a); } void println(const char* s) { puts(s); } } Serial;
static void esp_task_wdt_reset() {}
static bool g_ready = true, g_pin_session_open = false; static uint8_t g0gen = 0xFF; static uint8_t g0_peek_generation() { return g0gen; }
static uint32_t genId(uint32_t b, uint8_t g) { return b + ((uint32_t)g << 8); }
enum { TAG_1 = 0x41, INS_MGMT = 4, P1_DEFAULT = 0, POLICY_OBJ_ALLOW_WRITE = 1, POLICY_OBJ_ALLOW_DELETE = 2 };
struct Obj { std::vector<uint8_t> val; std::set<uint32_t> del; int size; bool userid; };
static std::map<uint32_t, Obj> SE; static uint32_t sess = 0; static bool sessOk = false; static int cutAfter = -1;
static bool power() { if (cutAfter < 0) return true; if (cutAfter == 0) return false; cutAfter--; return true; }   // a power loss: writes stop landing
static int freeB() { int u = 0; for (auto& o : SE) u += o.second.size; return 30000 - u; }
static bool se_object_exists(uint32_t id) { return SE.count(id); }
static size_t appendTLV(uint8_t* o, size_t p, size_t, uint8_t t, const uint8_t* v, size_t n) { o[p++] = t; o[p++] = (uint8_t)n; memcpy(o + p, v, n); return p + n; }
static size_t buildAPDU(uint8_t*, size_t, uint8_t, uint8_t, uint8_t, uint8_t, const uint8_t*, size_t, bool) { return 5; }
static int sendAPDU(const uint8_t*, size_t, uint8_t* r, size_t) { int f = freeB(); r[0] = TAG_1; r[1] = 2; r[2] = (uint8_t)(f >> 8); r[3] = (uint8_t)f; r[4] = 0x90; r[5] = 0; return 6; }
static bool checkSW(const uint8_t*, int, const char*) { return true; }
static int parseTLVLength(const uint8_t* r, size_t, size_t* off) { *off = 2; return r[1]; }
static size_t buildPolicyEntry(uint8_t* o, size_t p, size_t, uint32_t id, uint32_t) { memcpy(o + p, &id, 4); return p + 4; }
static bool writeUserIDWithPolicy(uint32_t id, const uint8_t* v, size_t n, uint16_t, const uint8_t* pol, size_t) { if (!power() || SE.count(id)) return false; uint32_t a; memcpy(&a, pol, 4); SE[id] = { {v, v + n}, {a}, 60, true }; return true; }
static bool createSession(uint32_t id, uint8_t*) { if (!SE.count(id)) return false; sess = id; sessOk = false; return true; }
static bool verifySessionUserID(const uint8_t*, const uint8_t* v, size_t n) { auto& o = SE[sess]; return sessOk = o.userid && o.val == std::vector<uint8_t>(v, v + n); }
static bool closeSessionInternal(const uint8_t*) { sess = 0; sessOk = false; return true; }
static bool deleteInSession(const uint8_t*, uint32_t id) { if (!power() || !sessOk || !SE.count(id) || !SE[id].del.count(sess)) return false; SE.erase(id); if (id == sess) sessOk = false; return true; }
#include "../../src/se_space.inc"
static int bad = 0;
#define CHECK(c) do { if (!(c)) { printf("FAILED line %d: %s\n", __LINE__, #c); bad++; } } while (0)
static void wallet(uint8_t g, bool wiped) {   // what a setup leaves, before or after a finished wipe
  const uint32_t rec = genId(0x20000035, g);
  for (uint32_t p : { 0x70000003u, 0x70000005u, 0x70000007u }) SE[genId(p, g)] = { {1}, {genId(p, g)}, 60, true };
  SE[genId(0x2000003F, g)] = { {}, {rec}, 1850, false }; SE[genId(0x2000003E, g)] = { {}, {genId(0x70000003, g), rec}, 90, false };
  if (!wiped) { for (uint32_t s : { 0x20000002u, 0x20000020u, 0x20000022u, 0x20000033u }) SE[genId(s, g)] = { {}, {rec}, 90, false }; SE[rec] = { {9, 9}, {rec}, 60, false }; }
}
static int leftovers() { int n = 0; for (auto& o : SE) { uint32_t b = o.first & 0xFFFF00FF; if (b == 0x2000003F || b == 0x2000003E || b == 0x20000035) n++; } return n; }
int main() {
  for (uint8_t g = 1; g <= 10; g++) wallet(g, true);
  int f0 = freeB(); se_space_reclaim(0, 10); CHECK(leftovers() == 0); CHECK(freeB() == f0 + 10 * 1940); CHECK(SE.size() == 30);   // the PIN objects stay
  auto s = SE; se_space_reclaim(0, 10); CHECK(SE.size() == s.size());                                                             // twice does nothing more
  SE.clear(); wallet(1, true); wallet(2, false); s = SE; g0gen = 2; se_space_reclaim(0, 2); CHECK(SE.size() == s.size());       // a live wallet: hands off everything
  g0gen = 0xFE; se_space_reclaim(0, 2); CHECK(SE.size() == s.size());                                                             // no answer from the signer: the same
  g0gen = 0xFF; se_space_reclaim(0, 2); CHECK(!SE.count(genId(0x2000003F, 1))); CHECK(SE.count(genId(0x2000003F, 2))); CHECK(SE.count(genId(0x20000020, 2)));   // an unfinished wipe is left alone
  SE.clear(); wallet(3, true); SE[genId(0x20000035, 3)] = { {9, 9}, {genId(0x20000035, 3)}, 60, false }; s = SE; se_space_reclaim(3, 3); CHECK(SE.size() == s.size());   // a real recovery object: left alone
  g_pin_session_open = true; SE.clear(); wallet(4, true); s = SE; se_space_reclaim(4, 4); CHECK(SE.size() == s.size()); g_pin_session_open = false;                     // never inside a PIN session
  for (int cut = 0; cut <= 4; cut++) {                                                                                             // power lost after each step, then tried again
    SE.clear(); wallet(5, true); cutAfter = cut; se_space_reclaim(5, 5); cutAfter = -1; se_space_reclaim(5, 5); CHECK(SE.count(genId(0x2000003F, 5)) == 0); CHECK(SE.count(genId(0x2000003E, 5)) == 0);
    if (leftovers()) printf("  (cut after %d: the small clean-up object is left)\n", cut);
  }
  printf(bad ? "se_space: %d FAILED\n" : "se_space: all passed\n", bad); return bad != 0;
}
