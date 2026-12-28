#!/bin/sh
# Builds src/curve.cpp and bitcoin-core's library as the KEY does, for host tests:
#   sh harness/curve_old/build_curve.sh OUTDIR   -> OUTDIR/curve.o OUTDIR/curve_core.o
set -e
R="$(cd "$(dirname "$0")/../.." && pwd)"; mkdir -p "$1"
${CC:-gcc} -O2 -Wall -Wno-unused-function -c "$R/src/curve_core.c" -o "$1/curve_core.o"
${CXX:-g++} -std=c++17 -O2 -Wall -Wextra -c "$R/src/curve.cpp" -o "$1/curve.o"
