#!/bin/sh
# Old curve maths against bitcoin-core's library, same inputs, same answers (#160).
set -e
cd "$(dirname "$0")"; O=${TMPDIR:-/tmp}/curve_o
sh build_curve.sh "$O"
g++ -std=c++17 -O2 -w -I../hostshim -I../../src -I. curve_equal_test.cpp "$O"/curve.o "$O"/curve_core.o -lmbedcrypto -o "$O/curve_equal"
"$O/curve_equal" "${1:-2000}" "${2:-0}"
g++ -std=c++17 -O2 -w -I../hostshim -I../../src seeds_test.cpp "$O"/curve.o "$O"/curve_core.o -lmbedcrypto -o "$O/seeds"
python3 gen_seeds.py 300 > "$O/seeds.txt" && "$O/seeds" < "$O/seeds.txt"
