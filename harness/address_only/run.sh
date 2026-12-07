#!/bin/sh
# Address-only wallet host test (UBSan + ASan). Needs libmbedtls-dev; gen.py needs embit.
set -e
cd "$(dirname "$0")"
[ -f vectors.h ] || python3 gen.py
F="-std=c++17 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-unused-variable -Wno-deprecated-declarations -Wno-misleading-indentation -I../multisig/hostshim -I../../src -g -O1"
g++ $F -fsanitize=undefined,address -fno-sanitize-recover=all -o /tmp/t_addronly test_addronly.cpp ../multisig/hostshim/host_globals.cpp -lmbedtls -lmbedcrypto
/tmp/t_addronly
