#!/bin/sh
# Anti-rollback floor store host test (ASan + UBSan). Run from anywhere.
set -e
D="$(cd "$(dirname "$0")" && pwd)"
cc -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I"$D/.." "$D/test_floor.c" "$D/../boot_floor.c" -o /tmp/test_floor
/tmp/test_floor
