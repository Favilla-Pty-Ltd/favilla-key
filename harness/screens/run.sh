#!/bin/sh
# Draws and walks the BITCOIN, VAULT and NOSTR menus on the host. sh harness/screens/run.sh [OUTDIR]   (pages as .ppm)
# Needs mbedtls: MBED_INC and MBED_LIB point at one that is not on the default paths.
set -e
R="$(cd "$(dirname "$0")/../.." && pwd)"; W="$(mktemp -d)"; OUT="${1:-$W/pages}"; mkdir -p "$OUT"
sh "$R/harness/curve_old/build_curve.sh" "$W/curve"
python3 "$R/harness/screens/extract.py" "$R/src" > "$W/drawing.h"
python3 "$R/harness/screens/extract.py" "$R/src" vault > "$W/vault.h"
python3 "$R/harness/screens/extract.py" "$R/src" nostr > "$W/nostr.h"
python3 "$R/harness/screens/extract.py" "$R/src" press > "$W/press.h"
python3 "$R/harness/screens/extract.py" "$R/src" setup > "$W/setup.h"
python3 "$R/harness/screens/extract.py" "$R/src" old > "$W/old.h"
python3 "$R/harness/screens/extract.py" "$R/src" pass > "$W/pass.h"
python3 "$R/harness/screens/extract.py" "$R/src" work > "$W/work.h"
${CC:-gcc} -O1 -c "$R/src/qrcode.c" -o "$W/qrcode.o"
${CXX:-g++} -std=c++17 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-unused-variable \
  -Wno-deprecated-declarations -Wno-misleading-indentation -Wno-format-truncation -Wno-dangling-pointer ${MBED_INC:+-I$MBED_INC} \
  -I"$W" -I"$R/harness/screens" -I"$R/harness/multisig/hostshim" -I"$R/harness/multisig" -I"$R/src" -o "$W/t" \
  "$R/harness/screens/test.cpp" "$R/harness/multisig/hostshim/host_globals.cpp" "$W/qrcode.o" "$W/curve/curve.o" "$W/curve/curve_core.o" ${MBED_LIB:+-L$MBED_LIB} -lmbedtls -lmbedcrypto
ASAN_OPTIONS=detect_leaks=0 "$W/t" "$OUT"
