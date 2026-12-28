#!/bin/bash
# 28 Oct 2026: chain-walk scenarios (life, refresh, Afterglow, Kindling) under ASan + UBSan.
set -eo pipefail
gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Isrc -Iparked tests/host_ember_walk.c parked/ember_walk.c -o /tmp/g0_ember_walk
/tmp/g0_ember_walk "$@"
