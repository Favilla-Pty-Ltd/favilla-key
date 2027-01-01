// nip46_throttle.h - how often an app may ask the three small questions (get_public_key,
// switch_relays, ping). Pure, tested on a PC (harness/nip46_throttle).
//
// Apps send them as keepalives, and a relay that limits us makes an app ask again and again,
// so there is a limit. It used to be one answer in 10 s for each app and question, and the
// next was dropped without a word. That broke signing in to Coracle (2 Jan 2027, #183): it
// asks for the public key, then asks again at once from the signer it will keep, and waits
// 30 s for that second answer. Now five in 10 s, which no loop gets far with.
#pragma once
#include <stdint.h>

namespace n46 {
static constexpr uint32_t WINDOW_MS = 10000;
static constexpr int      PER_WINDOW = 5, SEEN = 32;

static inline uint64_t fnv(const char* s, uint64_t h = 1469598103934665603ULL) {
  for (; s && *s; s++) { h ^= (uint8_t)*s; h *= 1099511628211ULL; }
  return h;
}

struct Throttle {
  struct Row { uint64_t who, id; uint32_t at; bool used; } row[SEEN] = {};
  int next = 0;
  enum Say { ANSWER, AGAIN, TOO_MANY };   // AGAIN: this very request, heard from a second relay
  Say ask(const char* sender, const char* method, const char* id, uint32_t now) {
    const uint64_t who = fnv(method, fnv("/", fnv(sender))), i = fnv(id);
    int n = 0;
    for (const Row& r : row) {
      if (!r.used || r.who != who || now - r.at >= WINDOW_MS) continue;
      if (r.id == i) return AGAIN;
      n++;
    }
    if (n >= PER_WINDOW) return TOO_MANY;
    row[next] = { who, i, now, true };
    next = (next + 1) % SEEN;
    return ANSWER;
  }
};
}  // namespace n46
