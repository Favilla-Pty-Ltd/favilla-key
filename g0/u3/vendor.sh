#!/bin/sh
# Fetch ST's sources for the U375 build at pinned commits into g0/u3/vendor/
# (not committed; .gitignore). Same commits every time, so the build is
# reproducible. Run from anywhere: sh g0/u3/vendor.sh
set -e
D="$(cd "$(dirname "$0")" && pwd)/vendor"
mkdir -p "$D"
get() {   # name url commit
    if [ -d "$D/$1/.git" ] && [ "$(git -C "$D/$1" rev-parse HEAD)" = "$3" ]; then return; fi
    rm -rf "$D/$1"; git init -q "$D/$1"
    git -C "$D/$1" fetch -q --depth 1 "$2" "$3"
    git -C "$D/$1" checkout -q FETCH_HEAD
    [ "$(git -C "$D/$1" rev-parse HEAD)" = "$3" ] || { echo "vendor: $1 is not at $3" >&2; exit 1; }
}
get stm32u3xx-hal-driver https://github.com/STMicroelectronics/stm32u3xx-hal-driver.git 6c92fd9c35f7f57a1f37b184e8a06ffc8305b0fc
get cmsis-device-u3      https://github.com/STMicroelectronics/cmsis-device-u3.git      278ba3bd8b79e82e706cc48556c156253709312f
get cmsis_core           https://github.com/STMicroelectronics/cmsis_core.git           1f0cb46299afcb71934d25ce1763915d407c2a5b
echo "vendor: ok ($D)"
