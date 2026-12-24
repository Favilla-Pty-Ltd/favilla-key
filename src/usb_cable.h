// =============================================================================
// usb_cable.h - when the KEY shows itself on USB (issue #154, 24 Dec 2026)
//
// The KEY runs from its battery and has no line that senses the cable, so the
// USB data pull-up (D+, 3.3 V) stayed on with nothing plugged in. On the board
// D+ reaches VBUS through the USB protection chip's top diode, which can hold
// VBUS at 2 to 3 V. A USB-C source (a phone, a USB-C charger) waits for VBUS
// near 0 V before it turns its power on, so a running KEY that was plugged into
// a phone got no power and no data; only one started with the cable in did.
//
// So the pull-up is on only when something is there:
//   a host      its start-of-frame counter moves (every 1 ms);
//   power       the battery is not being drained: with VBUS there the charger
//               chip runs the KEY from the cable, so the cell current is zero
//               or going in. On battery an awake KEY always draws 20 mA or more.
// Otherwise it is off. While the screen is lit it is tried for a moment every
// few seconds as well, in case the current reading misleads (a full battery, an
// offset): a host starts its frames within about a quarter of a second.
//
// Pure logic, no hardware: tests/usb_cable_test.cpp.
// =============================================================================
#pragma once
#include <stdint.h>

namespace usbcable {
constexpr uint32_t HOST_MS  = 2000;    // no frame for this long: no host (a busy loop pass is shorter)
constexpr uint32_t TRY_MS   = 1200;    // how long the pull-up stays on with nobody there
constexpr uint32_t BOOT_MS  = 5000;    // the same, for the first time after a start
constexpr uint32_t LIT_MS   = 8000;    // screen lit: try again this often
constexpr uint32_t FALSE_MS = 30000;   // power seen but none was there (a napping KEY draws next to nothing): not believed for this long, doubling
constexpr uint32_t FALSE_MAX = 600000;
constexpr float    IDLE_A   = 0.004f;  // the battery gives less than this: the cable is feeding the KEY
constexpr uint32_t STALE_MS = 40000;   // an older reading says nothing (the dark reads every 30 s)

struct In  { uint32_t now; bool frames; bool gauge; float amps; uint32_t ampsAge; bool lit; };
struct Out { bool pullUp; bool readNow; };   // readNow: ask the gauge for a fresh reading

struct Cable {
  bool     on = true, begun = false, first = true, host = false, claimed = false, reread = false;
  uint32_t since = 0, framesAt = 0, offAt = 0, distrustAt = 0, distrust = 0;
  bool     hadFrames = false;

  Out step(const In& i) {
    Out o{on, false};
    if (!begun) { begun = true; since = i.now; }
    if (i.frames) { framesAt = i.now; hadFrames = true; }
    const bool wasHost = host;
    host = on && hadFrames && (i.now - framesAt) < HOST_MS;
    if (!i.gauge) { on = true; o.pullUp = true; return o; }   // no gauge: as before, always on
    const bool feed = i.ampsAge < STALE_MS && i.amps < IDLE_A;
    if (i.lit || host) distrust = 0;
    if (wasHost && !host) { o.readNow = true; since = i.now; }   // unplugged, or the host sleeps: which?
    if (on) {
      if (host) { claimed = false; first = false; return o; }
      if (feed) {
        // Turned on by a reading: check it once with the chip awake, when a KEY
        // on battery cannot look idle.
        if (claimed && !reread && i.now - since > 300) { reread = true; o.readNow = true; }
        return o;
      }
      if (i.now - since < (first ? BOOT_MS : TRY_MS)) return o;
      if (claimed) { distrust = distrust ? (distrust * 2 > FALSE_MAX ? FALSE_MAX : distrust * 2) : FALSE_MS; distrustAt = i.now; }
      first = false; claimed = false; on = false; hadFrames = false; offAt = i.now;
    } else {
      const bool believe = feed && !(distrust && i.now - distrustAt < distrust);
      if (believe || (i.lit && i.now - offAt >= LIT_MS)) { on = true; claimed = believe; reread = false; hadFrames = false; since = i.now; }
    }
    o.pullUp = on;
    return o;
  }
};
}  // namespace usbcable
