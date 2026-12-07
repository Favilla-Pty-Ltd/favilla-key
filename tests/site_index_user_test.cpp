// site_index_user_test.cpp - 11ey (26 Nov 2026): the site index keeps usernames
// too, so after a lock and unlock the names AND usernames answer with no G0
// LABEL. The real record store (host/rk_host.cpp, the G0 model).
//   g++ -std=c++17 -fsanitize=address,undefined -DARDUINO_USB_CDC_ON_BOOT=1 -DFAVILLA_PK_RESTORABLE=1 -Ihost/inc -Isrc -Ihost -Ilib/ArduinoJson/src tests/site_index_user_test.cpp host/rk_host.cpp -lcrypto -o /tmp/siu && /tmp/siu
#include "../host/inc/Arduino.h"
#include <map>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>
#include "../src/pk_records.h"
S Serial; std::map<std::string,std::vector<uint8_t>> g_nvs;
static unsigned long g_ms = 0; unsigned long millis(){ return g_ms += 5; }
extern int g_labelCalls;
int main(){
  using namespace favilla;
  int bad = 0, n = 0;
#define CHECK(c, what) do{ n++; if(!(c)){ printf("FAIL %s\n", what); bad++; } }while(0)
  rk_mount();
  uint8_t k[32]; for(int i = 0; i < 32; i++) k[i] = (uint8_t)(i * 7 + 1);
  CHECK(rk_idx_open(k, 1, rk_lock_epoch()) >= 0, "index opened (none yet)");
  RkPass p; int slot = -1; char site[32], user[96];
  for(int i = 0; i < 15; i++){
    memset(&p, 0, sizeof p); p.slot = -1; snprintf(site, sizeof site, "site%02d.com", i);
    if(i == 14){ memset(user, 'u', 80); user[80] = 0; } else snprintf(user, sizeof user, "user%02d@example.com", i);
    strcpy(p.site, site); strcpy(p.user, user); strcpy(p.pass, "pw-xyz-123"); p.origin = RK_ORIGIN_OWN;
    CHECK(rk_pw_save(&p, &slot) == RK_OK, "entry saved");
  }
  rk_idx_flush();
  // Lock (names, labels and the key go), then unlock with the same key.
  rk_forget_cache();
  CHECK(rk_idx_open(k, 1, rk_lock_epoch()) == 15, "15 names back from the index");
  const int c0 = g_labelCalls;
  int usersKnown = 0, ok = 0;
  for(int i = 0; i < rk_pw_count(); i++){ RkRow rw; if(rk_pw_row(i, &rw) && rw.userKnown) usersKnown++; }
  CHECK(usersKnown == 14, "14 usernames known from the index (the 80-byte one is not)");
  for(int i = 0; i < rk_pw_count(); i++){ RkLabel L; if(rk_pw_label(i, &L) == RK_OK){ ok++; if(strlen(L.user) == 80) CHECK(L.user[79] == 'u', "the long username comes whole, by LABEL"); } }
  CHECK(ok == 15, "every label answers");
  CHECK(g_labelCalls - c0 == 1, "one G0 LABEL (the long username), not 15");
  { RkLabel L; int i3 = -1; for(int i = 0; i < rk_pw_count(); i++){ if(rk_pw_label(i, &L) == RK_OK && !strcmp(L.site, "site03.com")) i3 = i; }
    CHECK(i3 >= 0 && rk_pw_label(i3, &L) == RK_OK && !strcmp(L.user, "user03@example.com"), "site03 username right"); }
  // 11fa: one-time codes (site, account) ride in the index too.
  { const uint8_t sec[10] = {1,2,3,4,5,6,7,8,9,10}; int ts = -1;
    CHECK(rk_totp_save("codes.example", "me@codes.example", sec, sizeof sec, 6, 30, &ts) == RK_OK, "a code saved");
    RkTotp T[4]; CHECK(rk_totp_rows(T, 4) == 1 && T[0].known, "the code's name read (by LABEL the first time)");
    rk_forget_cache();   // 11fb: no explicit flush - the codes list writes the index itself
    CHECK(rk_idx_open(k, 1, rk_lock_epoch()) == 16, "16 entries back from the index (15 passwords and the code)");
    const int c1 = g_labelCalls;
    CHECK(rk_totp_rows(T, 4) == 1 && T[0].known && !strcmp(T[0].site, "codes.example") && !strcmp(T[0].acct, "me@codes.example"), "the code's site and account from the index");
    CHECK(g_labelCalls == c1, "no G0 LABEL for the codes list after an unlock"); }
  // 11fc: passkeys: site, name and display name from the index after an unlock, no OPEN.
  { extern int g_vaultCalls[4]; const uint8_t h1[4] = {1,2,3,4}, h2[4] = {5,6,7,8}; uint8_t id34[34] = {1,1};
    CHECK(rk_save("pk.example", 10, h1, 4, "alice", 5, "Alice A", 7, id34) == RK_OK, "passkey 1 saved");
    CHECK(rk_save("pk2.example", 11, h2, 4, "bob", 3, "bob", 3, id34) == RK_OK, "passkey 2 saved (display = name)");
    rk_forget_cache();
    CHECK(rk_idx_open(k, 1, rk_lock_epoch()) == 18, "18 entries back from the index (15 passwords, the code, 2 passkeys)");
    const int o0 = g_vaultCalls[2]; char st[200], nm[80], dp[80]; int sl = -1, found = 0;
    for(int i = 0; i < rk_count(); i++){ if(rk_pk_label(i, st, sizeof st, nm, sizeof nm, dp, sizeof dp, &sl) == RK_OK){
      if(!strcmp(st, "pk.example") && !strcmp(nm, "alice") && !strcmp(dp, "Alice A")) found++;
      if(!strcmp(st, "pk2.example") && !strcmp(nm, "bob") && dp[0] == 0) found++; } }
    CHECK(found == 2, "both passkeys' site, name and display name from the index");
    CHECK(g_vaultCalls[2] == o0, "no OPEN for the Passkeys page after an unlock");
    // 11ib: the shared list wants the id and handle too. Learnt at the first OPEN,
    // written to the index (v6), then served from it after the next unlock.
    RkAcct A; int ok1 = 0;
    for(int i = 0; i < rk_count(); i++) if(rk_pk_row(i, &A) == RK_OK) ok1++;
    CHECK(ok1 == 2, "list rows: both passkeys (opened once to learn id and handle)");
    rk_forget_cache();
    CHECK(rk_idx_open(k, 1, rk_lock_epoch()) == 18, "18 entries back from the v6 index");
    const int o1 = g_vaultCalls[2]; int ok2 = 0, ids = 0;
    for(int i = 0; i < rk_count(); i++) if(rk_pk_row(i, &A) == RK_OK){ ok2++;
      if(!strcmp(A.site, "pk.example") && !strcmp(A.name, "alice") && A.handleN == 4 && !memcmp(A.handle, h1, 4) && A.id34[0] == 1 && A.id34[1] == 1) ids++;
      if(!strcmp(A.site, "pk2.example") && !strcmp(A.name, "bob") && A.handleN == 4 && !memcmp(A.handle, h2, 4)) ids++; }
    CHECK(ok2 == 2 && ids == 2, "list rows: site, name, id and handle from the index");
    CHECK(g_vaultCalls[2] == o1, "no OPEN for the shared list after an unlock"); }
  // A different key does not open it: everything is read by LABEL again.
  // 11gm (issue #92): the list state and the list answer.
  { uint8_t s1[32], s2[32], s3[32], a1[32], a2[32], ch[32]; memset(ch, 0x5A, 32);
    CHECK(rk_list_state(s1) && rk_list_state(s2) && !memcmp(s1, s2, 32), "list state: steady while nothing changes");
    CHECK(rk_list_answer(ch, a1) && rk_list_answer(ch, a2) && !memcmp(a1, a2, 32), "list answer: the same challenge, the same answer");
    ch[0] ^= 1; CHECK(rk_list_answer(ch, a2) && memcmp(a1, a2, 32), "list answer: another challenge, another answer");
    memset(&p, 0, sizeof p); p.slot = -1; strcpy(p.site, "new.example"); strcpy(p.user, "n@example"); strcpy(p.pass, "pw-new-1"); p.origin = RK_ORIGIN_OWN;
    CHECK(rk_pw_save(&p, &slot) == RK_OK && rk_list_state(s3) && memcmp(s1, s3, 32), "list state: changes on a save");
    CHECK(rk_delete(slot) == RK_OK && rk_list_state(s2) && memcmp(s2, s3, 32), "list state: changes on a delete");
    rk_forget_cache();
    CHECK(!rk_list_state(s2) && !rk_list_answer(ch, a2), "list state and answer: refused once locked");
    uint8_t k3[32]; memset(k3, 3, 32);
    CHECK(rk_idx_open(k3, 1, rk_lock_epoch()) >= 0 && rk_list_state(s2) && memcmp(s1, s2, 32), "list state: another index key (a restore), another state");
    ch[0] ^= 1; CHECK(rk_list_answer(ch, a2) && memcmp(a1, a2, 32), "list answer: another index key, another answer to the same challenge");
  }
  rk_forget_cache(); uint8_t k2[32]; memset(k2, 9, 32);
  CHECK(rk_idx_open(k2, 1, rk_lock_epoch()) == 0, "another key: nothing from the index");
  printf("site_index_user: %d checks, %d failures\n", n, bad);
  return bad ? 1 : 0;
}
