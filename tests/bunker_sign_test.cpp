// 11hf (#91): src/bunker_sign.h (a pairing's own bunker key) and the NIP-44 /
// NIP-04 cores in nip_crypto.h, checked on a host.
//   g++ -std=c++17 -Wno-deprecated-declarations -fsanitize=address,undefined -Ifuzz/inc -Isrc -Ilib/ArduinoJson/src tests/bunker_sign_test.cpp /tmp/curve_o/*.o -lmbedcrypto -o /tmp/bks && /tmp/bks
#include <cstdio>
#include <cstdlib>
#include <string>
#include "nip_crypto.h"
#include "antiexfil_host.h"
#include "bunker_sign.h"
// The identity-key ECDH hook, played here by a fixed "owner" key with curve_ecdh_x.
static uint8_t g_owner[32];
static bool hook(const uint8_t peer[32], uint8_t sh[32]) { return curve_ecdh_x(g_owner, peer, sh); }
bool (*g_nostr_ecdh_hook)(const uint8_t peer_xonly32[32], uint8_t shared[32]) = hook;

static void rnd(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

int main() {
  srand(91);
  int n = 0;
  for (int it = 0; it < 200; it++) {
    // A bunker key and an app key.
    uint8_t bk[32], bkPub[32]; rnd(bk, 32);
    if (!bunkersign::makeKey(bk, bkPub)) { it--; continue; }
    uint8_t ap[32], apPub[32]; rnd(ap, 32); if (!curve_xonly_key(ap, apPub)) { it--; continue; }
    // makeKey's pubkey is the one curve.h derives for the normalised key.
    { uint8_t c[32], cp[32]; memcpy(c, bk, 32); CHECK(curve_xonly_key(c, cp) && !memcmp(cp, bkPub, 32) && !memcmp(c, bk, 32), "makeKey pubkey/even-y (%d)", it); }
    // Signatures verify, and a changed message or key does not.
    uint8_t m[32], aux[32], sig[64]; rnd(m, 32); rnd(aux, 32);
    CHECK(bunkersign::sign(bk, bkPub, m, aux, sig), "sign failed (%d)", it);
    CHECK(curve_schnorr_verify(bkPub, m, sig), "signature does not verify (%d)", it);
    m[0] ^= 1; CHECK(!curve_schnorr_verify(bkPub, m, sig), "verifies for another message (%d)", it); m[0] ^= 1;
    CHECK(!curve_schnorr_verify(apPub, m, sig), "verifies for another key (%d)", it);
    // Transport ECDH both ways: both ends must agree.
    uint8_t s1[32], s2[32];
    CHECK(curve_ecdh_x(bk, apPub, s1) && curve_ecdh_x(ap, bkPub, s2) && !memcmp(s1, s2, 32), "ECDH mismatch (%d)", it);
    // NIP-44: the KEY seals with the _ck core, the app opens with the identity path (hook = app key).
    uint8_t ck[32]; nip44_ck_from_shared(s1, ck);
    uint8_t nonce[32]; rnd(nonce, 32);
    char msg[200]; snprintf(msg, sizeof msg, "{\"id\":\"%d\",\"result\":\"ack\",\"error\":null}", it);
    String enc = nip44_encrypt_bunker_ck(ck, msg, nonce);
    memcpy(g_owner, ap, 32);
    String dec = nip44_decrypt(nullptr, bkPub, enc.c_str());
    CHECK(dec == msg, "NIP-44 KEY->app round trip (%d)", it);
    // And the other way: the app seals (identity path), the KEY opens with _ck.
    String enc2 = nip44_encrypt_bunker(nullptr, bkPub, msg, nonce);
    CHECK(nip44_decrypt_ck(ck, enc2.c_str()) == msg, "NIP-44 app->KEY round trip (%d)", it);
    // NIP-04 both ways.
    uint8_t iv[16]; rnd(iv, 16);
    String e4 = nip04_encrypt_sh(s1, msg, iv);
    CHECK(nip04_decrypt_raw(nullptr, bkPub, e4.c_str()) == msg, "NIP-04 KEY->app (%d)", it);
    CHECK(nip04_decrypt_sh(s1, nip04_encrypt_raw(nullptr, bkPub, msg, iv).c_str()) == msg, "NIP-04 app->KEY (%d)", it);
    // A tampered NIP-44 payload is refused.
    std::string bad(enc.c_str()); bad[60] = bad[60] == 'A' ? 'B' : 'A';
    CHECK(nip44_decrypt_ck(ck, bad.c_str()).length() == 0, "tampered NIP-44 accepted (%d)", it);
    // 11iw: the MAC is the last 32 bytes, all of them compared. One wrong bit in any of them is refused.
    if (it < 20) {
      static uint8_t raw[1024]; size_t rl = b64_dec(enc, raw, sizeof raw);
      CHECK(rl > 99 && nip44_decrypt_ck(ck, b64_enc(raw, rl).c_str()) == msg, "NIP-44 payload re-encoded (%d)", it);
      for (int k = 1; k <= 32; k++) { raw[rl - k] ^= 1; CHECK(nip44_decrypt_ck(ck, b64_enc(raw, rl).c_str()).length() == 0, "wrong MAC byte %d accepted (%d)", 32 - k, it); raw[rl - k] ^= 1; }
    }
    n++;
  }
  // The identity-path guards kept: no ECDH for an obviously malformed payload.
  CHECK(nip44_decrypt(nullptr, g_owner, "short").length() == 0, "short NIP-44 accepted");
  CHECK(nip04_decrypt_raw(nullptr, g_owner, "noiv").length() == 0, "NIP-04 without iv accepted");
  printf("bunker_sign: %d keys, %d failures\n", n, fails);
  return fails ? 1 : 0;
}
