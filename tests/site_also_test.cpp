// tests/site_also_test.cpp - 11hs: a login's other websites (src/site_also.h).
// g++ -std=c++17 -Wall -Wextra -fsanitize=address,undefined -I src tests/site_also_test.cpp -o /tmp/sa && /tmp/sa
#include <cstdio>
#include "site_also.h"

static int fails = 0;
#define CHECK(c) do { if(!(c)){ printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while(0)

int main(){
  using namespace sitealso;
  char h[128];
  CHECK(host("https://My.Telstra.com.au/login?x=1", h, sizeof h) && !strcmp(h, "my.telstra.com.au"));
  CHECK(host("www.example.com:443", h, sizeof h) && !strcmp(h, "example.com"));
  CHECK(!host("My Bank", h, sizeof h));          // not a website
  CHECK(!host("localhost", h, sizeof h));
  CHECK(!host("a..b.com", h, sizeof h));
  CHECK(!host("-a.com", h, sizeof h));
  CHECK(!host("a.com-", h, sizeof h));
  CHECK(!host("exa mple.com", h, sizeof h));

  char also[ALSO_MAX + 1] = "";
  CHECK(add("telstra.com", also, sizeof also, "my.telstra.com.au") == 1);
  CHECK(!strcmp(also, "my.telstra.com.au"));
  CHECK(add("telstra.com", also, sizeof also, "https://MY.telstra.com.au/") == 0);   // already there
  CHECK(add("telstra.com", also, sizeof also, "www.telstra.com") == 0);              // the name itself
  CHECK(add("telstra.com", also, sizeof also, "signon.telstra.com.au") == 1);
  CHECK(!strcmp(also, "my.telstra.com.au signon.telstra.com.au"));
  CHECK(add("telstra.com", also, sizeof also, "Telstra") == -1);
  CHECK(count(also) == 2);
  CHECK(valid(also));
  CHECK(!valid("My.telstra.com.au"));   // not as kept (upper case)
  CHECK(!valid("a.com a.com"));         // a repeat
  CHECK(!valid(" a.com"));
  CHECK(valid(""));

  // Matching: the name or any website.
  CHECK(bestMatch("telstra.com", also, "my.telstra.com.au") == 3);
  CHECK(bestMatch("telstra.com", also, "www.telstra.com.au") == 2);   // a website's own domain (telstra.com.au)
  CHECK(bestMatch("telstra.com", "", "my.telstra.com.au") == 1);       // without it: a close name only
  CHECK(bestMatch("telstra.com", "my.telstra.com.au", "signon.telstra.com.au") == 2);   // the website's whole domain
  CHECK(bestMatch("telstra.com", also, "telstra-login.com") <= 1);   // a close name at most: listed, never picked alone
  CHECK(ownsName("telstra.com", also, "https://login.telstra.com.au"));
  CHECK(!ownsName("telstra.com", "", "login.telstra.com.au"));
  CHECK(!ownsName("telstra.com", also, "target.com.au"));

  // Remove.
  CHECK(remove(also, "MY.telstra.com.au"));
  CHECK(!strcmp(also, "signon.telstra.com.au"));
  CHECK(!remove(also, "nothere.com"));

  // Merge one login into another.
  char a2[ALSO_MAX + 1] = "";
  CHECK(merge("telstra.com", a2, sizeof a2, "my.telstra.com.au", "signon.telstra.com.au telstra.com bigpond.com") == 2);
  CHECK(!strcmp(a2, "my.telstra.com.au bigpond.com"));   // signon.telstra.com.au is covered by my.telstra.com.au's domain, telstra.com is the name
  char a3[ALSO_MAX + 1] = "";
  CHECK(merge("google.com", a3, sizeof a3, "accounts.google.com", "") == 0);   // the login's own domain adds nothing

  // Full.
  char f[ALSO_MAX + 1] = "";
  int added = 0;
  for(int i = 0; i < 12; i++){ char w[32]; snprintf(w, sizeof w, "s%d.example%d.com", i, i); if(add("x.com", f, sizeof f, w) == 1) added++; }
  CHECK(added == MAXN); CHECK(count(f) == MAXN); CHECK(valid(f));
  char big[ALSO_MAX + 1] = "";
  char longw[HOST_MAX + 1]; memset(longw, 'a', 95); memcpy(longw + 95, ".com", 5);
  CHECK(add("x.com", big, sizeof big, longw) == 1);
  char longw2[HOST_MAX + 1]; memset(longw2, 'b', 95); memcpy(longw2 + 95, ".com", 5);
  CHECK(add("x.com", big, sizeof big, longw2) == -2);   // past ALSO_MAX bytes

  printf(fails ? "%d FAILED\n" : "site_also: all passed\n", fails);
  return fails ? 1 : 0;
}
