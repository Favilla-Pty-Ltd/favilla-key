#!/bin/sh
# Compares the crypto libraries in this repo with their public originals, at the pinned commits, and prints
# every line that is ours. A reviewer can then read our changes and nothing else. Needs git and the network.
#   sh tools/check_vendored.sh            summary; fails if anything differs from what is recorded here
#   sh tools/check_vendored.sh -v         and the changed lines
set -e
cd "$(dirname "$0")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; bad=0
get() { git init -q "$W/$1"; git -C "$W/$1" fetch -q --depth 1 "$2" "$3"; git -C "$W/$1" checkout -q FETCH_HEAD; }
# name, our folder, the original's folder, then the files we changed (recorded in the folder's VENDORED_COMMIT.txt)
cmp_tree() {
    n=0; seen=""
    for f in $(cd "$2" && find . -type f \( -name '*.c' -o -name '*.h' \) | sort); do
        n=$((n+1)); f=${f#./}
        if [ ! -f "$3/$f" ]; then echo "  $1: $f is not in the original"; bad=1; continue; fi
        tr -d '\r' < "$3/$f" > "$W/a"; tr -d '\r' < "$2/$f" > "$W/b"
        cmp -s "$W/a" "$W/b" && continue
        d=$(diff "$W/a" "$W/b" | grep -c '^[<>]' || true)
        case " $4 " in *" $f "*) echo "  $1: $f changed by us, $d lines"; [ "$V" != 1 ] || diff -u "$W/a" "$W/b" || true;;
                       *) echo "  $1: $f DIFFERS ($d lines) and is not recorded"; bad=1;; esac
    done
    echo "$1: $n files compared"
}
[ "$1" = "-v" ] && V=1 || V=0
get secp https://github.com/bitcoin-core/secp256k1 978d3fa7f91996f7782db2cc4d112615ac93c867
cmp_tree "libsecp256k1 978d3fa7" g0/lib/secp256k1 "$W/secp" "src/hash_impl.h src/ecmult_const_impl.h"
get p256m https://github.com/mpg/p256-m 44af59e0cff5d3b1d653bc333814077ef830e1bd
cmp_tree "p256-m 44af59e0" g0/lib/p256m "$W/p256m" ""
get tinyaes https://github.com/kokke/tiny-AES-c 23856752fbd139da0b8ca6e471a13d5bcc99a08d
cmp_tree "tiny-AES-c 23856752" g0/lib/tinyaes "$W/tinyaes" "aes.h"
[ $bad = 0 ] && echo "vendored: ok" || { echo "vendored: DIFFERENCES"; exit 1; }
