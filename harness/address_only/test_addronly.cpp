// Host test for the address-only wallet (5 Dec 2026): the FAVILLA address hint
// in src/psbt.h, psbt_resolve_fv_hints in src/psbt_sign.h, and the FVAB batch
// in src/fvab.h. Vectors from gen.py (embit). Build and run: sh run.sh
#include "Arduino.h"
#include "psbt.h"
#include "psbt_sign.h"
#include "fvab.h"
#include "host_g0.h"
#include "vectors.h"

static int g_fail = 0, g_pass = 0;
#define CHECK(c, name) do { if (c) { g_pass++; printf("  ok   %s\n", name); } else { g_fail++; printf("  FAIL %s  (line %d)\n", name, __LINE__); } } while (0)

// Stands in for btc_derive_pubkey_pub (CKD-pub from the account xpub): embit's pubkeys.
static bool derive(uint32_t c, uint32_t i, uint8_t out[33]) {
  if (c > 1 || i >= 120) return false;
  memcpy(out, PUBS[c][i], 33); return true;
}
static psbt_t P; static psbt_summary_t S;
static bool load(const uint8_t *b, size_t n) {
  if (!psbt_parse(b, n, &P)) return false;
  psbt_resolve_fv_hints(&P, FP, derive);
  return true;
}
static bool owns(int i, uint32_t *c, uint32_t *x) {
  return psbt_verify_input_ownership_pub(&P.inputs[i], &P.tx.inputs[i], derive, FP, c, x);
}

int main() {
  uint32_t c = 9, x = 9;
  printf("address-only wallet\n");
  CHECK(load(V_good, sizeof V_good), "good: parses");
  CHECK(owns(0, &c, &x) && c == 0 && x == 3, "good: input 0 proven ours at 0/3");
  CHECK(owns(1, &c, &x) && c == 1 && x == 1, "good: input 1 proven ours at 1/1");
  CHECK(psbt_build_summary(&P, FP, derive, &S), "good: summary");
  CHECK(S.n_changes == 1 && S.changes[0].verified && S.n_changes_unverified == 0 && S.total_change == 29000, "good: change 1/2 verified");
  CHECK(S.n_recipients == 1 && S.total_recipients == 120000 && S.fee == 1000, "good: one recipient, fee 1000");

  CHECK(load(V_wrong_index, sizeof V_wrong_index) && !owns(0, &c, &x), "hint naming another address: not signed");
  CHECK(load(V_other_fp, sizeof V_other_fp) && !P.inputs[0].bip32.present && !owns(0, &c, &x), "another wallet's fingerprint: not resolved, not signed");
  CHECK(load(V_hardened, sizeof V_hardened) && !P.inputs[0].bip32.present && !owns(0, &c, &x), "hardened index: refused");

  CHECK(load(V_redirect, sizeof V_redirect) && psbt_build_summary(&P, FP, derive, &S), "redirect: parses");
  CHECK(S.n_changes == 2 && S.n_changes_unverified == 1 && !S.changes[0].verified && S.changes[1].verified,
        "change hint on someone else's address: shown as UNVERIFIED change, never as safe");

  CHECK(!psbt_parse(V_bad_len, sizeof V_bad_len, &P), "hint of the wrong length: PSBT refused");
  CHECK(!psbt_parse(V_twice_same, sizeof V_twice_same, &P), "two hints on one input: PSBT refused");
  CHECK(load(V_twice, sizeof V_twice) && owns(0, &c, &x) && x == 3, "another FAVILLA subtype beside the hint: ignored");
  CHECK(load(V_other_prop, sizeof V_other_prop) && owns(0, &c, &x) && x == 3, "someone else's proprietary key: ignored");
  CHECK(load(V_with_bip32, sizeof V_with_bip32) && P.inputs[0].bip32.path[4] == 3 && owns(0, &c, &x) && x == 3,
        "a BIP32 record wins over a hint (hint said 9, record 3)");

  static uint8_t batch[4096];
  const size_t n = fvab_build(batch, sizeof batch, FP, derive, 0, 100, 0, 20);
  CHECK(n == sizeof FVAB_EXPECT && memcmp(batch, FVAB_EXPECT, n) == 0, "FVAB batch: byte for byte as embit makes it (2427 bytes)");
  CHECK(fvab_size(100, 20) == 2427, "fvab_size");
  CHECK(fvab_build(batch, 100, FP, derive, 0, 100, 0, 20) == 0, "FVAB: too small a buffer gives 0");
  CHECK(fvab_build(batch, sizeof batch, FP, derive, 100, 100, 0, 20) == 0 && batch[0] == 0, "FVAB: an address it cannot derive gives 0, nothing left behind");

  printf("%d passed, %d failed\n", g_pass, g_fail);
  return g_fail != 0;
}
