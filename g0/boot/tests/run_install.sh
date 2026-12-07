#!/bin/sh
# Update install host test (needs: pip install hsslms). Run from anywhere.
set -e
D="$(cd "$(dirname "$0")" && pwd)"; G="$D/../.."
cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I"$D/.." -I"$G/lib/g0crypto" \
   "$D/test_install.c" "$D/../boot_install.c" "$D/../boot_check.c" "$D/../lms_verify.c" "$G/lib/g0crypto/sha256.c" -o /tmp/test_install
python3 -P "$D/test_install.py" /tmp/test_install
