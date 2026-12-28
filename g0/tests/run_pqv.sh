#!/bin/bash
# 6 Dec 2026: quantum-safe vault locks, the KEY's side (parked/pqv.c) on the host. Run from g0/.
# Builds tests/host_pqv into $1 (default /tmp/g0_pqv) and tests/host_pqv_glue into $1_glue, with the
# sanitizers, then runs the self-test.
set -eo pipefail
OUT=${1:-/tmp/g0_pqv}
gcc -O1 -g -Wall -Wextra -Wno-unused-result -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Isrc -Iparked -Ilib/secp256k1/include -Ilib/secp256k1/src -Ilib/secp256k1 -Ilib/g0crypto \
  -DECMULT_WINDOW_SIZE=2 -DCOMB_BLOCKS=2 -DCOMB_TEETH=5 \
  -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_RECOVERY=1 \
  -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 -Wno-unused-function -Wno-unused-parameter \
  tests/host_pqv.c parked/pqv.c lib/g0crypto/sha256.c lib/g0crypto/sha512.c lib/g0crypto/ripemd160.c \
  lib/secp256k1/src/secp256k1.c lib/secp256k1/src/precomputed_ecmult.c lib/secp256k1/src/precomputed_ecmult_gen.c \
  -o "$OUT"
"$OUT" selftest
# the vault TEST image's command layer (parked/pqv_glue.inc), built for test_e2e.py to run with the phone's requests
gcc -O1 -g -Wall -Wextra -Wno-unused-result -fsanitize=address,undefined -fno-sanitize-recover=all -DFAV_PQV \
  -Isrc -Iparked -Ilib/secp256k1/include -Ilib/secp256k1/src -Ilib/secp256k1 -Ilib/g0crypto \
  -DECMULT_WINDOW_SIZE=2 -DCOMB_BLOCKS=2 -DCOMB_TEETH=5 \
  -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_RECOVERY=1 \
  -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 -Wno-unused-function -Wno-unused-parameter \
  tests/host_pqv_glue.c parked/pqv.c lib/g0crypto/sha256.c lib/g0crypto/sha512.c lib/g0crypto/ripemd160.c \
  lib/secp256k1/src/secp256k1.c lib/secp256k1/src/precomputed_ecmult.c lib/secp256k1/src/precomputed_ecmult_gen.c \
  -o "${OUT}_glue"
# 13 Dec 2026: the same command layer with three record pages
gcc -O1 -g -Wall -Wextra -Wno-unused-result -fsanitize=address,undefined -fno-sanitize-recover=all -DFAV_PQV -DPQV_PAGES=3u \
  -Isrc -Iparked -Ilib/secp256k1/include -Ilib/secp256k1/src -Ilib/secp256k1 -Ilib/g0crypto \
  -DECMULT_WINDOW_SIZE=2 -DCOMB_BLOCKS=2 -DCOMB_TEETH=5 \
  -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_RECOVERY=1 \
  -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 -Wno-unused-function -Wno-unused-parameter \
  tests/host_pqv_glue.c parked/pqv.c lib/g0crypto/sha256.c lib/g0crypto/sha512.c lib/g0crypto/ripemd160.c \
  lib/secp256k1/src/secp256k1.c lib/secp256k1/src/precomputed_ecmult.c lib/secp256k1/src/precomputed_ecmult_gen.c \
  -o "${OUT}_glue3"
"${OUT}_glue3"
