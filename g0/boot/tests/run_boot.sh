#!/bin/sh
# Signed-image host test (needs: pip install hsslms). Run from anywhere.
set -e
D="$(cd "$(dirname "$0")" && pwd)"; G="$D/../.."
cc -std=c11 -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -I"$D/.." -I"$G/lib/g0crypto" \
   "$D/boot_cli.c" "$D/../boot_check.c" "$D/../lms_verify.c" "$G/lib/g0crypto/sha256.c" -o /tmp/boot_cli
python3 -P "$D/test_boot.py" /tmp/boot_cli   # -P, not -I: -I would also hide a user-installed hsslms
