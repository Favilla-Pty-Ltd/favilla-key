// The KEY's own UR encoder (src/ur_psbt.h) on the host: payload hex on stdin -> the frames the KEY shows.
#include "Arduino.h"
#include "ur_psbt.h"
#include <cstdio>
#include <string>
#include <iostream>
static char frags[48][640];
int main() {
  std::string h; std::cin >> h; static uint8_t msg[4096]; size_t n = h.size() / 2;
  size_t hdr = ur_cbor_w_bstr_hdr(msg, n);
  for (size_t i = 0; i < n; i++) msg[hdr + i] = (uint8_t)std::stoi(h.substr(2 * i, 2), nullptr, 16);
  int nf = ur_encode_message("bytes", msg, hdr + n, frags, 640, 48);
  for (int i = 0; i < nf; i++) printf("%s\n", frags[i]);
  return nf > 0 ? 0 : 1;
}
