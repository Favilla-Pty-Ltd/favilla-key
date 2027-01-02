// nip46_order.h - which waiting request the KEY runs next (11kl). Pure, tested on a PC
// (harness/nip46_order).
//
// Coracle signs in to dozens of relays when it opens, 1.3 s each on the KEY, and a like made
// meanwhile waited behind them (bench 2 Jan 2027, #183: 8.4 s in this queue, about 15 s in all).
// A request says what it is only once it is opened, which is quick. So every new one is opened
// at once; a relay sign-in (kind 22242) is put aside while others have not been looked at, and
// run when nothing else waits. Nothing is refused, and sign-ins keep their order.
#pragma once
#include <stdint.h>

namespace n46 {
static constexpr int      ASIDE = 40;             // sign-ins put aside at most
static constexpr int      REPLIES_ROOM = 6;       // of the 8 replies kept for the phone; the oldest is lost when they overflow
static constexpr uint32_t ROOM_WAIT_MS = 60000;   // a phone that does not come: go on as before, never stuck

enum Next { NOTHING, LOOK, RUN_ASIDE };   // LOOK: open the next new one. RUN_ASIDE: sign the oldest sign-in put aside

static inline Next next(int fresh, int aside, int replies, uint32_t asideForMs) {
  if (fresh > 0 && aside < ASIDE) return LOOK;
  if (aside <= 0) return fresh > 0 ? LOOK : NOTHING;
  if (replies >= REPLIES_ROOM && asideForMs < ROOM_WAIT_MS) return NOTHING;   // the phone collects first
  return RUN_ASIDE;
}
// A sign-in just opened: aside, if anything else waits. Alone, it is signed now.
static inline bool putAside(int freshLeft, int aside) { return aside < ASIDE && (freshLeft > 0 || aside > 0); }
}  // namespace n46
