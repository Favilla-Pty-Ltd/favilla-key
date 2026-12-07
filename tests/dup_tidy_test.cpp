// tests/dup_tidy_test.cpp - one login per site and username (11hl, reworked 11hq).
// g++ -std=c++17 -Wall -Wextra -fsanitize=address,undefined -I src tests/dup_tidy_test.cpp -o /tmp/dt && /tmp/dt
#include <cstdio>
#include <memory>
#include "dup_tidy.h"

static int fails = 0;
#define CHECK(c) do { if(!(c)){ printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while(0)

int main(){
  using duptidy::Row;
  auto P = std::make_unique<duptidy::Plan>();
  duptidy::plan(nullptr, 0, *P);
  duptidy::Plan& p = *P;

  // The owner's Google case: four entries of one login (newest first), one with no username.
  {
    Row r[] = {
      {"google.com",            "josh@example.com", true},
      {"accounts.google.com",   "Josh@Example.com", true},
      {"accounts.google.com",   "",                 true},
      {"myaccount.google.com",  "josh@example.com", true},
    };
    duptidy::plan(r, 4, p);
    CHECK(p.extras == 3); CHECK(p.choices == 0); CHECK(p.unknown == 0); CHECK(p.nGroups == 1);
    for(int i = 0; i < 4; i++) CHECK(p.group[i] == 0);
    CHECK(!strcmp(p.name[1], "google.com"));
    CHECK(!strcmp(p.user[2], "josh@example.com"));   // the empty username matched
    CHECK(!duptidy::renameTo(r, 4, p, 0));           // already google.com
    CHECK(duptidy::renameTo(r, 4, p, 3));            // myaccount.google.com -> google.com
  }
  // Same site and username with different passwords: still one login (no password is compared).
  {
    Row r[] = { {"gist.github.com", "josh", true}, {"github.com", "josh", true} };
    duptidy::plan(r, 2, p);
    CHECK(p.extras == 1); CHECK(p.group[0] == 0 && p.group[1] == 0);
  }
  // Different usernames on one site are different accounts; an empty one with two usernames is left alone.
  {
    Row r[] = {
      {"example.com",     "alice", true},
      {"www.example.com", "bob",   true},
      {"example.com",     "",      true},
    };
    duptidy::plan(r, 3, p);
    CHECK(p.extras == 0); CHECK(p.nGroups == 0);
  }
  // The owner's twitter case: two usernames, two accounts.
  {
    Row r[] = { {"twitter.com", "josh@example.com", true}, {"twitter.com", "JoshExample", true} };
    duptidy::plan(r, 2, p);
    CHECK(p.extras == 0);
  }
  // Two empty usernames on one name: one login.
  {
    Row r[] = { {"forum.example.org", "", true}, {"example.org", "", true} };
    duptidy::plan(r, 2, p);
    CHECK(p.extras == 1);
    CHECK(duptidy::renameTo(r, 2, p, 0));
  }
  // Old copies and pending rows untouched; unknowns counted; other registrable names apart.
  {
    Row r[] = {
      {"google.com (old)",    "josh", true},
      {"google.com",          "josh", true},
      {"New entry 3",         "",     true},
      {"accounts.google.com", "josh", false},   // username not read yet
      {nullptr,               nullptr, false},  // name still loading
      {"google.co.uk",        "josh", true},    // another registrable name
      {"bbc.co.uk",           "josh", true},
      {"www.bbc.co.uk",       "JOSH", true},
    };
    duptidy::plan(r, 8, p);
    CHECK(p.unknown == 2); CHECK(p.extras == 1); CHECK(p.group[0] == -1); CHECK(p.group[1] == -1);
    CHECK(p.group[6] == 0 && p.group[7] == 0);
    CHECK(!strcmp(p.name[7], "bbc.co.uk"));
  }
  // Rename refused when an entry outside the group already has the name and user.
  {
    Row r[] = {
      {"accounts.google.com",  "josh", true},
      {"myaccount.google.com", "josh", true},
      {"google.com",           "jo",   true},    // another account holds google.com, a different user: rename fine
    };
    duptidy::plan(r, 3, p);
    CHECK(p.extras == 1);
    CHECK(duptidy::renameTo(r, 3, p, 0));
    Row s[] = { {"accounts.google.com", "josh", true}, {"google.com (old)", "josh", true} };
    duptidy::plan(s, 2, p);
    CHECK(p.extras == 0);
  }
  // A name with no dot is never renamed.
  {
    Row r[] = { {"My Bank", "josh", true}, {"my bank", "josh", true} };
    duptidy::plan(r, 2, p);
    CHECK(p.extras == 1);
    CHECK(!duptidy::renameTo(r, 2, p, 0));
  }
  // 11hs: a login's other websites. Without them telstra.com and my.telstra.com.au
  // are two sites; once the owner adds my.telstra.com.au to the login, one.
  {
    Row r[] = {
      {"telstra.com",       "josh@example.com", true},
      {"my.telstra.com.au", "Josh@example.com", true},
      {"telstra.com",       "work@example.com", true},   // another username: another account
    };
    duptidy::plan(r, 3, p);
    CHECK(p.extras == 0);
    r[0].also = "my.telstra.com.au";
    duptidy::plan(r, 3, p);
    CHECK(p.extras == 1); CHECK(p.group[0] == 0 && p.group[1] == 0); CHECK(p.group[2] == -1);
    CHECK(duptidy::findLogin(r, 3, "signon.telstra.com.au", "josh@example.com") == 0);   // the website's whole domain
    CHECK(duptidy::findLogin(r, 3, "signon.telstra.com.au", "work@example.com") == -1);
    r[0].also = nullptr; r[1].also = "telstra.com";   // the other way round: the newer entry lists the older's name
    duptidy::plan(r, 3, p);
    CHECK(p.extras == 1);
  }
  // findLogin: what a new save belongs to.
  {
    Row r[] = {
      {"google.com",         "josh@example.com", true},   // 0 newest
      {"accounts.google.com","josh@example.com", true},   // 1
      {"twitter.com",        "a@example.com",    true},   // 2
      {"twitter.com",        "b",                true},   // 3
      {"forum.example.org",  "",                 true},   // 4: no username
      {"bank.example",       "josh",             false},  // 5: not read yet
      {"site.example (old)", "josh",             true},   // 6: an old copy
    };
    CHECK(duptidy::findLogin(r, 7, "accounts.google.com", "JOSH@example.com") == 0);   // newest of the login
    CHECK(duptidy::findLogin(r, 7, "google.com", "") == 0);                           // no username: the site's only one
    CHECK(duptidy::findLogin(r, 7, "google.com", "other@example.com") == -1);         // another account
    CHECK(duptidy::findLogin(r, 7, "twitter.com", "B") == 3);
    CHECK(duptidy::findLogin(r, 7, "twitter.com", "") == -1);                         // two usernames: a new entry
    CHECK(duptidy::findLogin(r, 7, "example.org", "me") == 4);                        // fills in the empty one
    CHECK(duptidy::findLogin(r, 7, "bank.example", "josh") == -1);                    // unread rows never match
    CHECK(duptidy::findLogin(r, 7, "site.example", "josh") == -1);                    // nor old copies
    CHECK(duptidy::findLogin(r, 7, "newsite.example", "josh") == -1);
    CHECK(duptidy::findLogin(r, 7, "", "josh") == -1);
  }
  printf(fails ? "%d FAILED\n" : "dup_tidy: all passed\n", fails);
  return fails ? 1 : 0;
}
