// The KEY's own letter normalising (scNorm in src/seed_card_core.h) as a shared
// library, so train_letters.py prepares its letters exactly as the KEY will.
#include <openssl/sha.h>
static int mbedtls_sha256(const unsigned char* in, size_t n, unsigned char* out, int) { SHA256(in, n, out); return 0; }
static const char* const BIP39_WORDS[2048] = {0};
#include "seed_card_core.h"
extern "C" void sc_norm_batch(const uint8_t* imgs, int n, int w, int h, uint8_t* out, uint8_t* ok) {
  for (int i = 0; i < n; i++) ok[i] = scNorm(imgs + (size_t)i * w * h, w, h, out + (size_t)i * SC_G * SC_G) ? 1 : 0;
}
