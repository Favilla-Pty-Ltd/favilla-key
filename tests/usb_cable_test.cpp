// usb_cable_test.cpp - 24 Dec 2026 (issue #154): when the KEY's USB pull-up is on.
// A pretend board: a phone that powers up only once VBUS is near 0 V, a computer
// port that is always powered, a gauge read every 3 s lit and 30 s dark.
//   g++ -std=c++17 -Wall -fsanitize=address,undefined tests/usb_cable_test.cpp -o /tmp/uc && /tmp/uc
#include "../src/usb_cable.h"
#include <cstdio>
#include <functional>
using namespace usbcable;
enum Plug { NONE, PHONE, PC, PC_ASLEEP, CHARGER };
struct World {
  Cable c; uint32_t t = 0; Plug plug = NONE; bool lit = true, full = false, gauge = true; float offset = 0, nap = 0.030f;
  bool vbus = false; float leak = 1; uint32_t readAt = 0; float amps = 0.03f; bool haveRead = false; uint32_t connSince = 0; bool prevOn = true;
  int flips = 0; uint32_t onMs = 0;
  bool host() const { return vbus && (plug == PHONE || plug == PC); }
  void ms20() {
    t += 20;
    leak += ((c.on && !vbus) ? 1 : -1) * 0.1f; if (leak < 0) leak = 0; if (leak > 1) leak = 1;   // VBUS held up by the pull-up, about 0.2 s to go
    if (plug == NONE) vbus = false;
    else if (plug == PC || plug == PC_ASLEEP) vbus = true;
    else if (!vbus && leak < 0.3f) vbus = true;                                                  // a USB-C source waits for 0 V
    if (c.on != prevOn) { connSince = t; prevOn = c.on; flips++; }
    if (c.on) onMs += 20;
    const bool frames = host() && c.on && t - connSince > 250;
    if (!haveRead || t - readAt >= (lit ? 3000u : 30000u)) read();
    Out o = c.step({t, frames, gauge, amps, t - readAt, lit});
    if (o.readNow) read();
  }
  void read() { haveRead = true; readAt = t; amps = (vbus ? (full ? 0.0f : -0.2f) : ((lit || c.on) ? 0.030f : nap)) + offset; }   // pull-up on = the chip is held awake
  void run(uint32_t ms) { for (uint32_t e = t + ms; t < e;) ms20(); }
  bool linked() { return c.on && host(); }
};
int main() {
  int n = 0, bad = 0;
#define CHECK(x, ...) do { n++; if (!(x)) { bad++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
  auto within = [](World& w, uint32_t lim, std::function<bool()> f) { const uint32_t t0 = w.t; while (w.t - t0 < lim) { w.ms20(); if (f()) return (long)(w.t - t0); } return -1L; };
  { World w; w.c.on = true; w.leak = 1; w.plug = PHONE; w.gauge = false; w.run(60000); CHECK(!w.vbus, "the fault itself: always on, a phone never powers it"); }
  for (bool full : {false, true}) for (bool lit : {true, false}) {
    for (Plug p : {PHONE, PC, CHARGER}) {
      World w; w.full = full; w.run(20000); w.lit = lit; w.run(40000);
      w.plug = p; const long d = within(w, 70000, [&] { return p == CHARGER ? w.vbus : w.linked(); });
      CHECK(d >= 0 && d < (lit ? 12000 : 33000), "plug %d full %d lit %d: %ld ms", p, full, lit, d);
      printf("plug %d full %d lit %d: %ld ms\n", p, full, lit, d);
      w.run(40000); const int f = w.flips; w.run(600000); CHECK(w.flips == f, "plug %d full %d lit %d: the link flapped %d times", p, full, lit, w.flips - f);
      // pulled out and put back in, soon and late
      for (uint32_t gap : {300u, 1500u, 5000u, 60000u}) { w.plug = NONE; w.run(gap); w.plug = p; const long r = within(w, 70000, [&] { return p == CHARGER ? w.vbus : w.linked(); }); CHECK(r >= 0 && r < (lit ? 14000 : 45000), "replug %d after %u: %ld", p, gap, r); w.run(10000); CHECK(p == CHARGER ? w.vbus : w.linked(), "replug %d after %u did not stay", p, gap); }
    }
    { World w; w.full = full; w.run(20000); w.plug = PC; w.run(20000); w.lit = lit; w.run(5000); w.plug = PC_ASLEEP; w.run(8000); const int f = w.flips; w.run(3600000); CHECK(w.flips == f, "a sleeping computer: %d flips", w.flips - f); w.plug = PC; CHECK(within(w, 3000, [&] { return w.linked(); }) >= 0, "the computer woke"); }
  }
  for (Plug p : {PHONE, PC}) { World w; w.plug = p; w.leak = 0; w.run(3000); CHECK(w.linked(), "started with the cable in"); const int f = w.flips; w.run(600000); CHECK(w.flips == f, "started with the cable in: flapped"); }
  { World w; w.full = true; w.offset = 0.010f; w.run(20000); w.plug = PC; CHECK(within(w, 12000, [&] { return w.linked(); }) >= 0, "a gauge that reads 10 mA high"); w.run(2000); const int f = w.flips; w.run(600000); CHECK(w.flips == f, "10 mA high: flapped"); }
  { World w; w.nap = 0.002f; w.run(20000); w.lit = false; w.run(10000); w.onMs = 0; w.run(4 * 3600000u); const double pc = 100.0 * w.onMs / (4 * 3600000.0); printf("dark on battery, a nap that reads 2 mA: on %.2f%% of the time\n", pc); CHECK(pc < 1.0, "too much time awake: %.2f%%", pc); }
  { World w; w.run(20000); w.lit = false; w.run(10000); const int f = w.flips; w.run(3600000); CHECK(w.flips == f && !w.c.on, "dark on battery stays off"); }
  { World w; w.t = 0xFFFFF000u; w.run(30000); w.plug = PHONE; CHECK(within(w, 12000, [&] { return w.linked(); }) >= 0, "the millisecond counter wrapping"); }
  printf("%d checks, %d failed\n", n, bad); return bad != 0;
}
