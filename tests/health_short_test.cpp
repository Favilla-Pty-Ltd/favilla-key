// health_short_test.cpp - 22 Dec 2026 (issue #142): the breach check through the
// record store and the signer's own matching code, in every form: a signer
// before and after v32, 18-byte and 5-byte suffixes, whole buckets and parts.
//   g++ -std=c++17 -fsanitize=address,undefined -DARDUINO_USB_CDC_ON_BOOT=1 -DFAVILLA_PK_RESTORABLE=1 -Ihost/inc -Isrc -Ihost -Ilib/ArduinoJson/src tests/health_short_test.cpp host/rk_host.cpp -lcrypto -o /tmp/hs && /tmp/hs
#include "../host/inc/Arduino.h"
#include <map>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <openssl/sha.h>
#include "../src/pk_records.h"
S Serial; std::map<std::string,std::vector<uint8_t>> g_nvs;
static unsigned long g_ms = 0; unsigned long millis(){ return g_ms += 5; }
extern int g_hcVer, g_hcParts, g_vaultOpenLeft;
int main(){
  using namespace favilla;
  int bad = 0, n = 0; srand(7);
#define CHECK(c, ...) do{ n++; if(!(c)){ printf("FAIL "); printf(__VA_ARGS__); printf("\n"); bad++; } }while(0)
  rk_mount();
  int num = 0;
  for(int ver : {30, 32}) for(int width : {18, 5}){
    if(ver < 32 && width == 5) continue;   // the KEY refuses that before it gets here
    g_hcVer = ver;
    for(int round = 0; round < 40; round++){
      const bool leaked = round & 1; const int F = 100 + rand() % 2000, cut = (round % 3) ? 1 + rand() % (F - 1) : F;
      g_vaultOpenLeft = 32; RkPass p{}; p.slot = -1; snprintf(p.site, sizeof p.site, "s%d.com", num); strcpy(p.user, "u"); snprintf(p.pass, sizeof p.pass, "pw-%d-%d", num++, rand());
      int slot = -1; CHECK(rk_pw_save(&p, &slot) == 0 && slot >= 0, "saved");
      rk_forget_cache();                       // as a lock: the hash is made again on the signer
      CHECK(rk_health_assess_slot(slot) == 1, "hashed on the signer");
      uint8_t sha[20], pre[3]; SHA1((const uint8_t*)p.pass, strlen(p.pass), sha);
      CHECK(rk_health_prefix_of(slot, pre) == 1 && pre[0] == sha[0] && pre[1] == sha[1] && pre[2] == (sha[2] & 0xF0), "prefix");
      std::vector<uint8_t> b((size_t)F * width); for(auto& x : b) x = (uint8_t)rand();
      if(leaked){ uint8_t m[18]; for(int j = 0; j < 17; j++) m[j] = (uint8_t)((sha[j + 2] & 15) << 4 | sha[j + 3] >> 4); m[17] = (uint8_t)(sha[19] << 4);
        memcpy(b.data() + (size_t)(rand() % F) * width, m, width); }
      g_hcParts = 0; int d = 0;
      if(cut < F){ d = rk_health_bucket(pre, b.data(), cut, false, width); CHECK(d == 0, "a part decides nothing"); }
      d = rk_health_bucket(pre, b.data() + (cut < F ? (size_t)cut * width : 0), cut < F ? F - cut : F, true, width);
      CHECK(d == 1, "v%d width %d round %d: decided %d", ver, width, round, d);
      int h = -1; for(int i = 0; i < rk_pw_count(); i++) if(rk_pw_slot_at(i) == slot) h = rk_pw_health(i);
      CHECK((h & RK_H_CHECKED) && !!(h & RK_H_BREACHED) == leaked, "v%d width %d round %d: leaked %d, health %02X", ver, width, round, leaked, h);
      if(round == 39) printf("  signer v%d, %2d-byte suffixes: %d lines in %d passes\n", ver, width, F, g_hcParts);
      rk_delete(slot);
    }
  }
  printf("health_short: %d checks, %d failures\n", n, bad);
  return bad ? 1 : 0;
}
