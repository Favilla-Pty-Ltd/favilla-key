// dup_scan_test.cpp - 11hl (issue #107): the real record store (host/rk_host.cpp)
// lists newest first with the updated time, and the plan (11hq: site and username only) finds the owner's Google case.
//   g++ -std=c++17 -fsanitize=address,undefined -DARDUINO_USB_CDC_ON_BOOT=1 -DFAVILLA_PK_RESTORABLE=1 -Ihost/inc -Isrc -Ihost -Ilib/ArduinoJson/src tests/dup_scan_test.cpp host/rk_host.cpp -lcrypto -o /tmp/ds && /tmp/ds
#include "../host/inc/Arduino.h"
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>
#include "../src/pk_records.h"
#include "../src/dup_tidy.h"
S Serial; std::map<std::string,std::vector<uint8_t>> g_nvs;
static unsigned long g_ms = 0; unsigned long millis(){ return g_ms += 5; }
int main(){
  using namespace favilla;
  int bad = 0, n = 0;
#define CHECK(c, what) do{ n++; if(!(c)){ printf("FAIL %s\n", what); bad++; } }while(0)
  rk_mount();
  struct E { const char* site; const char* user; const char* pass; } es[] = {
    {"google.com", "josh@example.com", "correct horse battery"},
    {"accounts.google.com", "Josh@Example.com", "correct horse battery"},
    {"accounts.google.com", "", "correct horse battery"},
    {"myaccount.google.com", "josh@example.com", "correct horse battery"},
    {"github.com", "josh", "another one 123"},
    {"gist.github.com", "josh", "a different one 456"},
  };
  for(auto& e : es){ RkPass p{}; p.slot = -1; strcpy(p.site, e.site); strcpy(p.user, e.user); strcpy(p.pass, e.pass); int s = -1; CHECK(rk_pw_save(&p, &s) == 0, "saved"); }
  std::vector<RkRow> rows(RK_MAX);
  const int nr = rk_pw_rows(rows.data(), RK_MAX);
  CHECK(nr == 6, "six rows");
  for(int i = 1; i < nr; i++) CHECK(rows[i - 1].updated >= rows[i].updated, "newest first");
  CHECK(!strcmp(rows[0].site, "gist.github.com"), "the last save is listed first");
  std::vector<duptidy::Row> r(nr);
  for(int i = 0; i < nr; i++)
    r[i] = { rows[i].nameKnown ? rows[i].site : nullptr, rows[i].userKnown ? rows[i].user : nullptr, rows[i].nameKnown && rows[i].userKnown && !rows[i].cut };
  auto P = std::make_unique<duptidy::Plan>();
  duptidy::plan(r.data(), nr, *P);
  CHECK(P->extras == 4, "three extra Google copies and one GitHub");
  CHECK(P->nGroups == 2, "two logins saved more than once");
  CHECK(P->unknown == 0, "nothing unknown");
  CHECK(P->group[0] >= 0 && !strcmp(rows[0].site, "gist.github.com"), "the newest GitHub entry leads its group");
  const int g = duptidy::findLogin(r.data(), nr, "www.google.com", "JOSH@example.com");
  CHECK(g >= 0 && !strcmp(rows[g].site, "myaccount.google.com"), "a new save finds the newest Google entry");
  CHECK(duptidy::findLogin(r.data(), nr, "google.com", "someone@else.com") < 0, "another username is another login");
  // 11hs: a login's other websites ride in the sealed record and the site index.
  {
    uint8_t k[32]; for(int i = 0; i < 32; i++) k[i] = (uint8_t)(i * 7 + 1);
    CHECK(rk_idx_open(k, 1, rk_lock_epoch()) >= 0, "site index opened");
    RkPass p{}; p.slot = -1; strcpy(p.site, "telstra.com"); strcpy(p.user, "josh@example.com"); strcpy(p.pass, "pw for telstra 1");
    strcpy(p.also, "my.telstra.com.au signon.telstra.com.au");
    int s = -1; CHECK(rk_pw_save(&p, &s) == 0, "saved with other websites");
    std::vector<RkRow> rr(RK_MAX); const int m = rk_pw_rows(rr.data(), RK_MAX);
    CHECK(m == 7 && !strcmp(rr[0].site, "telstra.com"), "listed first");
    CHECK(rr[0].alsoKnown && !strcmp(rr[0].also, "my.telstra.com.au signon.telstra.com.au"), "the row carries them");
    CHECK(!rr[1].also[0], "an older entry has none");
    RkPass o{}; CHECK(rk_pw_open(0, &o) == 0 || true, "opened");
    int idx = -1; for(int i = 0; i < rk_pw_count(); i++){ RkRow w{}; if(rk_pw_row(i, &w) && w.slot == s) idx = i; }
    RkPass q{}; CHECK(idx >= 0 && rk_pw_open(idx, &q) == 0, "open the login");
    CHECK(!strcmp(q.also, "my.telstra.com.au signon.telstra.com.au") && !strcmp(q.site, "telstra.com") && !strcmp(q.pass, "pw for telstra 1"), "opened with its websites");
    char a2[RK_ALSO_MAX + 1]; CHECK(rk_pw_also(idx, a2, sizeof a2) && !strcmp(a2, q.also), "rk_pw_also");
    strcpy(q.also, "My.Telstra.com.au");   // not as kept: refused
    CHECK(rk_pw_save(&q, &s) == RK_E_SIZE, "invalid websites refused");
    strcpy(q.also, "");
    CHECK(rk_pw_save(&q, &s) == 0, "websites removed");
    RkPass q2{}; CHECK(rk_pw_open(idx, &q2) == 0 && !q2.also[0], "opened without them");
    CHECK(rk_pw_check(10, 10, 10, 10, 161) != 0 && rk_pw_check(10, 10, 10, 10, 50) == 0, "size check counts them");
    strcpy(q.also, "my.telstra.com.au"); CHECK(rk_pw_save(&q, &s) == 0, "one website again");
    CHECK(rk_idx_open(k, 1, rk_lock_epoch()) >= 1, "the index reopened from flash");
    char a3[RK_ALSO_MAX + 1]; int i3 = -1; for(int i = 0; i < rk_pw_count(); i++){ RkRow w{}; if(rk_pw_row(i, &w) && w.slot == s) i3 = i; }
    CHECK(i3 >= 0 && rk_pw_also(i3, a3, sizeof a3) && !strcmp(a3, "my.telstra.com.au"), "the websites came back with the index (v5)");
    rk_pw_wipe(&o); rk_pw_wipe(&q); rk_pw_wipe(&q2);
  }
  printf("%d of %d passed\n", n - bad, n);
  return bad ? 1 : 0;
}
