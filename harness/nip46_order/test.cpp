// g++ -std=c++17 -Wall -Wextra -fsanitize=address,undefined -Isrc harness/nip46_order/test.cpp -o /tmp/ord && /tmp/ord
#include <cstdio>
#include <deque>
#include <vector>
#include "nip46_order.h"
static int checks = 0, failed = 0;
#define CHECK(x) do { checks++; if (!(x)) { failed++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)
struct Req { int id; bool relay; double at; };
// The KEY's loop as btbPump has it: opening takes 0.1 s, signing 1.3 s, 8 places for new requests.
struct Sim {
  std::deque<Req> phone, fresh, aside; std::vector<std::pair<Req, double>> done; double t = 0, asideAt = 0; int replies = 0; bool collects = true; double last = 0;
  void run(double until) {
    while (t < until) {
      while (!phone.empty() && phone.front().at <= t && fresh.size() < 8) { fresh.push_back(phone.front()); phone.pop_front(); }
      if (collects && t - last > 2) { replies = 0; last = t; }
      const auto n = n46::next((int)fresh.size(), (int)aside.size(), replies, (uint32_t)((t - asideAt) * 1000));
      if (n == n46::NOTHING) { t += 0.05; continue; }
      if (n == n46::RUN_ASIDE) { Req r = aside.front(); aside.pop_front(); asideAt = t; sign(r); continue; }
      Req r = fresh.front(); fresh.pop_front(); t += 0.1;
      if (r.relay && n46::putAside((int)fresh.size(), (int)aside.size())) { if (aside.empty()) asideAt = t; aside.push_back(r); } else sign(r);
    }
  }
  void sign(Req r) { t += 1.3; replies++; done.push_back({r, t}); }
};
int main() {
  using namespace n46;
  CHECK(next(0, 0, 0, 0) == NOTHING); CHECK(next(1, 0, 8, 0) == LOOK); CHECK(next(0, 1, 0, 0) == RUN_ASIDE);
  CHECK(next(3, ASIDE, 0, 0) == RUN_ASIDE); CHECK(next(0, 2, 6, 100) == NOTHING); CHECK(next(0, 2, 8, 60000) == RUN_ASIDE);
  CHECK(!putAside(0, 0)); CHECK(putAside(1, 0)); CHECK(putAside(0, 3)); CHECK(!putAside(5, ASIDE));
  { Sim s; for (int i = 0; i < 34; i++) s.phone.push_back({i, true, 0}); s.phone.push_back({100, false, 12}); s.run(80);   // the bench: 34 sign-ins, then a like
    CHECK(s.done.size() == 35); double like = 0; int lastRelay = -1; bool order = true;
    for (auto& d : s.done) { if (!d.first.relay) like = d.second - 12; else { order &= d.first.id > lastRelay; lastRelay = d.first.id; } }
    printf("a like made among 34 relay sign-ins: signed after %.1f s\n", like); CHECK(like < 6); CHECK(order); }
  { Sim s; for (int i = 0; i < 6; i++) s.phone.push_back({i, true, 0}); s.phone.push_back({100, false, 3}); s.run(20);
    for (auto& d : s.done) { if (!d.first.relay) CHECK(d.second - 3 < 3); }
    CHECK(s.done.size() == 7); }
  { Sim s; s.phone.push_back({1, true, 0}); s.run(3); CHECK(s.done.size() == 1 && s.done[0].second < 1.6); }                 // one alone: at once
  { Sim s; s.collects = false; for (int i = 0; i < 20; i++) s.phone.push_back({i, true, 0}); s.run(50); CHECK(s.replies == 6); // the phone is gone: no reply is made to be lost
    s.run(1700); CHECK(s.done.size() == 20 && s.aside.empty()); }                                                             // but never stuck
  printf("%d checks, %d failed\n", checks, failed); return failed != 0;
}
