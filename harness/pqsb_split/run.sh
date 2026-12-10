#!/bin/sh
# 6 Dec 2026: quantum-safe vault spends, end to end on the host (docs/PQSB_SPLIT.md). Needs gcc, python3, cargo.
set -e
cd "$(dirname "$0")"
HERE=$(pwd)
(cd ../../g0 && bash tests/run_pqv.sh "$HERE/host_pqv.bin")
(cd verify && cargo build --release -q)
# the ESP32's check of the request with the deposit attached (src/pqv_req.h, audit F1)
cc -std=c11 -Wall -Wno-unused-function -Wno-deprecated-declarations -fsanitize=address,undefined -I../../src req_v2.c -lmbedcrypto -o "$HERE/req_v2.bin"
python3 test_e2e.py "$HERE/host_pqv.bin" "$HERE/verify/target/release/pqv_verify" "$HERE/host_pqv.bin_glue" "$HERE/req_v2.bin"
# the strong option: the KEY first, with change (docs/PQSB_SPLIT.md 13)
python3 keyfirst_test.py "$HERE/host_pqv.bin" "$HERE/verify/target/release/pqv_verify" "$HERE/host_pqv.bin_glue" "$HERE/req_v2.bin"
python3 test_prove.py
