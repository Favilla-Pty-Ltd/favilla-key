// The KEY's own UR decoder (src/ur_psbt.h) on the host: UR frames on stdin, one a line -> the bytes payload as hex,
// read as btcVaultSign reads a spend (ur_feed, ur_decoder_result into UR_MAX_MESSAGE - 1, ur_extract_bytes).
#include "Arduino.h"
#include "ur_psbt.h"
#include <cstdio>
#include <string>
#include <iostream>
static ur_decoder_t dec; static uint8_t msg[UR_MAX_MESSAGE], out[UR_MAX_MESSAGE];
int main() {
  ur_decoder_reset(&dec); std::string line; int r = 0;
  while (std::getline(std::cin, line)) { if (line.empty()) continue; static char b[1024]; snprintf(b, sizeof b, "%s", line.c_str());
    r = ur_feed(&dec, b); if (r < 0 && dec.err) { printf("error\n"); return 1; } if (r == 1) break; }
  if (r != 1) { printf("incomplete %d of %d\n", (int)dec.n_got, (int)dec.seqLen); return 1; }
  int m = ur_decoder_result(&dec, msg, UR_MAX_MESSAGE - 1); if (m < 0) { printf("result failed\n"); return 1; }
  int n = ur_extract_bytes(msg, (size_t)m, out, sizeof out); if (n <= 0) { printf("extract failed\n"); return 1; }
  for (int i = 0; i < n; i++) printf("%02x", out[i]); printf("\n"); return 0;
}
bool (*g_nostr_ecdh_hook)(const uint8_t peer_xonly32[32], uint8_t shared[32]) = nullptr;   // the host link only
