// Seeds for fuzz_vault_restore (#131, 19 Dec 2026): real events and real bodies for the harness's
// key, so the fuzzer starts behind the reader as well as in front of it.
//   build: see fuzz/build.sh (gen_vault_seeds)     run: fuzz/out/gen_vault_seeds fuzz/seeds/vault_restore
#include "../host/inc/Arduino.h"
#include <map>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>
#include "mbedtls/base64.h"
#include "../src/vault_backup.h"
#include "../src/pk_records.h"
S Serial; std::map<std::string,std::vector<uint8_t>> g_nvs;
static unsigned long g_ms = 0; unsigned long millis(){ return g_ms += 5; }
bool vbh_xonly_pub(const uint8_t k[32], uint8_t pub[32]){ memcpy(pub, k, 32); return true; }   // as the fuzzer's stand-ins
bool vbh_schnorr_verify(const uint8_t*, const uint8_t*, const uint8_t*){ return true; }
static void put(const char* dir, const char* name, uint8_t flags, const void* d, size_t n){
  char p[512]; snprintf(p, sizeof p, "%s/%s", dir, name); FILE* f = fopen(p, "wb"); if(!f){ perror(p); return; }
  fwrite(&flags, 1, 1, f); fwrite(d, 1, n, f); fclose(f); printf("%s (%u bytes)\n", p, (unsigned)(n + 1));
}
int main(int argc, char** argv){
  if(argc < 2){ fprintf(stderr, "usage: gen_vault_seeds <dir>\n"); return 2; }
  uint8_t spk[32], pub[32], chk[8]; for(int i = 0; i < 32; i++) spk[i] = (uint8_t)(0x51 + i);
  favilla::vb_derive(spk, pub, chk);
  char ph[65]; for(int i = 0; i < 32; i++) sprintf(ph + 2 * i, "%02x", pub[i]);
  favilla::rk_mount();
  static uint8_t body[64 * 1024], blob[64 * 1024]; static unsigned char b64[96 * 1024]; static char js[128 * 1024];
  for(int round = 0; round < 3; round++){
    const char* sites[] = { "webauthn.io", "github.com", "example.org" };
    for(int k = 0; k <= round; k++){ uint8_t h = (uint8_t)(0xA0 + round * 16 + k); uint8_t id34[34] = {1, 1}; id34[2] = h;
      favilla::rk_save(sites[k], strlen(sites[k]), &h, 1, "user", 4, "", 0, id34); }
    if(round == 2) favilla::rk_delete(favilla::rk_slot_at(0));   // one tombstone
    size_t bn = 0; int nr = 0, nt = 0; uint32_t g = 0;
    if(favilla::rk_export(body, sizeof body, &bn, &nr, &nt, &g)) continue;
    char name[64];
    snprintf(name, sizeof name, "body_%d", round);  put(argv[1], name, 8 | 4, body, bn);          // the body, wrapped by the harness
    size_t blobN = favilla::vb_blob(chk, body, bn, blob);
    snprintf(name, sizeof name, "blob_%d", round);  put(argv[1], name, 8, blob, blobN);           // the whole blob
    size_t bl = 0; mbedtls_base64_encode(b64, sizeof b64, &bl, blob, blobN);
    uint8_t id[32], sig[64]; memset(sig, 0x5a, sizeof sig);
    const uint32_t created = 1793600000u + (uint32_t)round;
    favilla::vb_event_id(ph, created, (const char*)b64, bl, id);
    size_t n = favilla::vb_event_json(js, sizeof js, id, ph, created, (const char*)b64, bl, sig);
    snprintf(name, sizeof name, "event_%d", round); put(argv[1], name, 0, js, n);                 // a whole event that passes the reader
  }
  return 0;
}
