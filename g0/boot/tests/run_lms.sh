#!/bin/sh
# LMS/HSS verifier host test (ASan + UBSan). Run from anywhere.
set -e
D="$(cd "$(dirname "$0")" && pwd)"; G="$D/../.."
cc -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
   -I"$D/.." -I"$G/lib/g0crypto" "$D/test_lms.c" "$D/../lms_verify.c" "$G/lib/g0crypto/sha256.c" -o /tmp/test_lms
/tmp/test_lms
