// Host test for src/door_pin_guard.h: g++ -O1 -Wall -o /tmp/t_dpg harness/door_pin_guard/test.cpp && /tmp/t_dpg
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#define NVSPART_SEC "nvs_sec"
static uint32_t T = 0; static uint32_t millis(){ return T; }
static std::map<std::string, uint32_t> NV; static int writes = 0;
struct Preferences { std::string n; bool begin(const char* s, bool, const char*){ n = std::string(s) + "/"; return true; } void end(){}
  int getInt(const char* k, int d){ auto i = NV.find(n + k); return i == NV.end() ? d : (int)i->second; } uint32_t getUInt(const char* k, uint32_t d){ auto i = NV.find(n + k); return i == NV.end() ? d : i->second; }
  void putInt(const char* k, int v){ NV[n + k] = v; writes++; } void putUInt(const char* k, uint32_t v){ NV[n + k] = v; writes++; } void remove(const char* k){ NV.erase(n + k); } };
#include "../../src/door_pin_guard.h"
static int bad = 0; static void ok(bool c, const char* w){ if(!c){ bad++; printf("FAIL %s\n", w); } }
static DoorPinGuard boot(){ T = 1000 + T % 977; return { "device", "spFails", "spLockS", 0, 0, 0, false }; }   // a restart: RAM gone, the clock near 0
int main(){
  const uint32_t want[] = { 0, 0, 0, 0, 60, 300, 600, 1800, 3600, 0 };
  auto g = boot();
  ok(!g.spent() && !g.left(), "a new KEY has no wait");
  for(int n = 1; n <= 9; n++){
    ok(!g.spent(), "not closed before the 9th");
    g.countBeforeSend();
    auto h = boot(); ok(h.left() == want[n] && h.fails == n, "a power cut during the check keeps the try and the wait");
    T += 700; g = h; g.refused();
    ok(g.left() == want[n], "the wait after each wrong PIN");
    if(want[n]){
      T += 25000; ok(g.left() == want[n] - 25, "it counts down"); g.keepLeft();
      g = boot(); ok(g.left() == want[n] - 25, "a power cycle does not skip it");
      T += 5000; g = boot(); ok(g.left() == want[n] - 25, "nor does a second one before the next save");
      T += (want[n] - 25) * 1000u; ok(g.left() == 0, "it ends"); g.waitS = 0; g.save();
      g = boot(); ok(g.left() == 0 && g.fails == n, "ended: no wait after a restart, the count stays");
    }
  }
  ok(g.spent(), "closed at the 9th"); g = boot(); ok(g.spent() && !g.left(), "and after a restart");
  g.forget(); ok(!g.spent() && !g.left(), "a wipe clears it"); g = boot(); ok(!g.spent() && g.fails == 0, "for good");
  for(int i = 0; i < 5; i++){ g.countBeforeSend(); }
  g.ok(); g = boot(); ok(!g.left() && g.fails == 0, "a right PIN clears both");
  writes = 0; g.ok(); ok(writes == 0, "a right PIN with nothing to clear writes nothing");
  g.countBeforeSend(); g.refused(true); ok(g.spent() && !g.left(), "locked in the chip: closed at once"); g = boot(); ok(g.spent(), "and stays closed"); g.forget();
  NV["device/spFails"] = 6; NV.erase("device/spLockS"); g = boot(); ok(!g.left() && g.fails == 6, "a count from firmware before this has no wait");
  NV["device/spFails"] = 77; g = boot(); ok(g.spent(), "a count out of range closes the door");
  T = 0xFFFFF000u; g.forget(); for(int i = 0; i < 4; i++){ g.countBeforeSend(); }
  T += 10000; ok(g.left() == 50, "the clock may wrap");
  printf(bad ? "%d FAILED\n" : "all passed\n", bad); return bad != 0;
}
