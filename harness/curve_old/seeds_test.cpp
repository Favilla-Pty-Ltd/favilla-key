// The same seed must give the same addresses and npub as an independent library (#160).
// Input: gen_seeds.py. Uses the KEY's own nostr_key.h and bip84.h.
#include "Arduino.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <iostream>
#include <sstream>
#include <mbedtls/version.h>
#include <mbedtls/pkcs5.h>
#if MBEDTLS_VERSION_MAJOR < 3   // the _ext call is mbedTLS 3; Ubuntu ships 2.28
static int mbedtls_pkcs5_pbkdf2_hmac_ext(mbedtls_md_type_t t, const unsigned char* p, size_t pl, const unsigned char* s, size_t sl, unsigned it, uint32_t kl, unsigned char* o) {
  mbedtls_md_context_t c; mbedtls_md_init(&c); int r = mbedtls_md_setup(&c, mbedtls_md_info_from_type(t), 1);
  if (!r) r = mbedtls_pkcs5_pbkdf2_hmac(&c, p, pl, s, sl, it, kl, o); mbedtls_md_free(&c); return r; }
#endif
#include "nostr_key.h"
#include "bip84.h"
static std::string hx(const uint8_t* b, size_t n) { std::string s; char t[3]; while (n--) { snprintf(t, 3, "%02x", *b++); s += t; } return s; }
int main() {
  std::string l; int n = 0, bad = 0;
  if (!nostr_key_kat()) { printf("FAIL: the KEY's own Nostr self-test\n"); return 1; }
  while (std::getline(std::cin, l)) {
    std::istringstream is(l); std::string sh, nk, np, a[4]; is >> sh >> nk >> np >> a[0] >> a[1] >> a[2] >> a[3];
    uint8_t seed[64], k[32], x[32]; for (int i = 0; i < 64; i++) seed[i] = (uint8_t)strtol(sh.substr(2 * i, 2).c_str(), nullptr, 16);
    bool ok = nostr_key_from_seed(seed, false, k) && hx(k, 32) == nk && curve_xonly_key(k, x) && hx(x, 32) == np;
    for (int i = 0; i < 4; i++) { char o[100]; ok = ok && bip84_derive_address(seed, BIP84_NETWORK_MAINNET, i == 3, i == 3 ? 0 : i, o, sizeof o) && a[i] == o; }
    n++; if (!ok) { bad++; printf("WRONG for line %d\n", n); }
  }
  printf("%s: %d seeds, npub and 4 addresses each, %d wrong\n", bad || n < 3 ? "FAIL" : "PASS", n, bad);
  return bad || n < 3;
}
