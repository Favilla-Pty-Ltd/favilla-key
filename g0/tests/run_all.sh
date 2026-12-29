#!/bin/bash
# Every host test of the signer, one line each. Run from g0/. Any failure fails the run.
#   bash tests/run_all.sh          all tests (about 5 minutes)
#   FUZZ=60 bash tests/run_all.sh  and each fuzzer for 60 seconds (needs clang)
# Needs: gcc, python3 with ecdsa, embit, cryptography and pycryptodome, node, and mbedtls 3.6 for the two passkey and
# vault tests (MBT=path to a built tree; tests/get_mbedtls.sh makes one).
cd "$(dirname "$0")/.."
export MBT=${MBT:-/tmp/mbt/src}
[ -f "$MBT/library/libmbedcrypto.a" ] || sh tests/get_mbedtls.sh "$MBT" || exit 1
bad=0; n=0
name() { for a in "$@"; do case $a in *.sh) basename "$a"; return;; esac; done; }
one() { n=$((n+1)); N=$(name "$@"); if "$@" > /tmp/g0_test.log 2>&1; then echo "ok    $N   $(tail -1 /tmp/g0_test.log | cut -c1-90)"; else bad=$((bad+1)); echo "FAIL  $N"; tail -25 /tmp/g0_test.log; fi; }
for t in tests/run_*.sh; do
    case $t in tests/run_all.sh|*fuzz*) continue;; esac
    one bash "$t"
done
one env S8ONLY=1 ITERS8=${ITERS8:-60} bash tests/run_host_g0.sh   # the raw attacker
one env PRESS=-DFAV_PRESS bash tests/run_host_g0.sh               # the U375 rule: no touch, no signature
if [ -n "$FUZZ" ]; then for t in tests/run_fuzz_*.sh; do case $t in *ember*) one bash "$t";; *) one bash "$t" "$FUZZ";; esac; done; fi
echo "$n signer tests, $bad failed"
[ $bad = 0 ]
