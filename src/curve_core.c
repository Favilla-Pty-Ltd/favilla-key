// curve_core.c - bitcoin-core's libsecp256k1 for the main chip (issue #160, 25 Dec 2026).
// The SAME files the signer builds (g0/lib/secp256k1, commit in VENDORED_COMMIT.txt), so there is
// one copy to review. Nothing here but settings. Use it through curve.h, never directly.
#define ECMULT_WINDOW_SIZE 6
#define COMB_BLOCKS 11
#define COMB_TEETH 6
#define ECMULT_CONST_GROUP_SIZE 3   // ECDH in 2.1 KB of stack, not 4.3 (its tables are 4 points, not 16); a little slower
#define ENABLE_MODULE_ECDH 1
#define ENABLE_MODULE_EXTRAKEYS 1
#define ENABLE_MODULE_SCHNORRSIG 1
#define FAVILLA_UNROLLED_SHA256 1   // the library's own SHA-256, not the signer's smaller loop
#include "../g0/lib/secp256k1/src/secp256k1.c"
#include "../g0/lib/secp256k1/src/precomputed_ecmult.c"
#include "../g0/lib/secp256k1/src/precomputed_ecmult_gen.c"
