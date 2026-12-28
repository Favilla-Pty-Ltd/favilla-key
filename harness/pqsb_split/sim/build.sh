#!/bin/sh
# The KEY's vault code for the browser: sim.wasm (clang and wasm-ld, no libc). Used by ../web/build.sh.
set -e
cd "$(dirname "$0")"
G=../../../g0
clang --target=wasm32 -O2 -nostdlib -ffreestanding -fno-builtin -Ishim -I$G/src -I$G/parked -I$G/lib/secp256k1/include -I$G/lib/secp256k1/src -I$G/lib/secp256k1 -I$G/lib/g0crypto \
  -DECMULT_WINDOW_SIZE=2 -DCOMB_BLOCKS=2 -DCOMB_TEETH=5 -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 -DUSE_FORCE_WIDEMUL_INT64=1 \
  -Wno-unused-function -Wno-unused-parameter \
  sim.c $G/parked/pqv.c $G/lib/g0crypto/sha256.c $G/lib/g0crypto/sha512.c $G/lib/g0crypto/ripemd160.c $G/lib/g0crypto/pbkdf2.c \
  $G/lib/secp256k1/src/secp256k1.c $G/lib/secp256k1/src/precomputed_ecmult.c $G/lib/secp256k1/src/precomputed_ecmult_gen.c \
  -Wl,--no-entry -Wl,-z,stack-size=262144 -o sim.wasm
ls -l sim.wasm | awk '{print "sim.wasm", $5, "bytes"}'
