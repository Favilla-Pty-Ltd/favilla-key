#!/bin/sh
# 11ev (26 Nov 2026, audit #77): a secret must be wiped with fav_wipe()
# (src/fav_wipe.h), never memset: GCC drops a memset of a buffer that is not
# read again. Fails if a memset's first argument names a secret.
# Run from the top of the repo:  sh tools/check_wipes.sh
PAT='memset\(\s*&?[A-Za-z_.>\[\]0-9-]*([Ss]eed|[Pp]riv|[Mm]nemonic|[Ss]calar|[Ss]ecret|[Pp]in[A-Z_]|pinBuf|\bpin\b|\bsk\b|[Kk]_?[Ss][Ee]\b|[Kk][Gg]0|[Cc]acheKey|hexKey|[Ss]hared|convKey|conv_key|\bkeys\b|[Pp]assphrase|[Pp]assword|xprv|[Cc]hainCode|chain_code|bwords)'
hits=$(grep -nE "$PAT" src/*.cpp src/*.h src/*.inc src/key/*.inc | grep -vE '^[^:]+:[0-9]+:\s*//')
if [ -n "$hits" ]; then
  echo "memset on a secret (use fav_wipe from src/fav_wipe.h):"
  echo "$hits"
  exit 1
fi
grep -q -- '-fno-builtin-memset' platformio.ini || { echo "platformio.ini: -fno-builtin-memset is missing from build_src_flags"; exit 1; }
echo "wipes: ok"
