#!/bin/sh
# mbedtls 3.6.2 (tag pinned), built for the host tests. sh tests/get_mbedtls.sh DIR
set -e
D=${1:?where to put it}
[ -f "$D/library/libmbedcrypto.a" ] && exit 0
rm -rf "$D"; mkdir -p "$(dirname "$D")"
git clone -q --depth 1 -b mbedtls-3.6.2 --recurse-submodules --shallow-submodules https://github.com/Mbed-TLS/mbedtls.git "$D"
[ "$(git -C "$D" rev-parse HEAD)" = 107ea89daaefb9867ea9121002fbbdf926780e98 ] || { echo "mbedtls-3.6.2 is not the pinned commit"; exit 1; }
make -C "$D" -j2 lib > /dev/null
