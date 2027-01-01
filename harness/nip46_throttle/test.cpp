// g++ -std=c++17 -Wall -fsanitize=address,undefined -Isrc harness/nip46_throttle/test.cpp -o /tmp/thr && /tmp/thr
#include <cstdio>
#include <string>
#include "nip46_throttle.h"
static int checks = 0, failed = 0;
#define CHECK(x) do { checks++; if (!(x)) { failed++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)
int main() {
  using T = n46::Throttle;
  { T t;   // Coracle's sign-in, as its source has it: relays, the key, and the key again from a new signer
    CHECK(t.ask("coracle", "switch_relays", "a", 1000) == T::ANSWER);
    CHECK(t.ask("coracle", "get_public_key", "b", 1900) == T::ANSWER);
    CHECK(t.ask("coracle", "get_public_key", "c", 2600) == T::ANSWER);
    CHECK(t.ask("coracle", "get_public_key", "c", 2700) == T::AGAIN); }   // a second relay
  { T t; int n = 0;   // a loop: ten a second for a minute
    for (uint32_t i = 0; i < 600; i++) n += t.ask("x", "ping", std::to_string(i).c_str(), 5000 + i * 100) == T::ANSWER;
    CHECK(n == 30);
    CHECK(t.ask("x", "get_public_key", "q", 64900) == T::ANSWER);          // another question is not held up by it
    CHECK(t.ask("y", "ping", "q", 64900) == T::ANSWER); }                  // nor another app
  { T t; for (int i = 0; i < 5; i++) t.ask("x", "ping", std::to_string(i).c_str(), 0xFFFFFF00u);   // the clock goes round
    CHECK(t.ask("x", "ping", "z", 100) == T::TOO_MANY);
    CHECK(t.ask("x", "ping", "z", 0xFFFFFF00u + 10000u) == T::ANSWER); }
  printf("%d checks, %d failed\n", checks, failed); return failed != 0;
}
