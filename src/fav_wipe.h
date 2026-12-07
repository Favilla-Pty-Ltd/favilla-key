// fav_wipe.h: wiping secrets so the compiler cannot drop the wipe (11ev, audit #77).
//
// GCC removes memset(buf, 0, n) on a buffer that is not read again (dead-store
// elimination). Checked 26 Nov 2026 with this project's xtensa-esp32s3-elf-g++
// at -Os: a local seed[64] cleared by memset just before return compiles to no
// memset at all. So a secret "wiped" that way stays in RAM.
//
// Two defences:
//   1. fav_wipe() calls memset through a volatile function pointer, so the
//      compiler cannot know what it does and must make the call (the same
//      trick as mbedtls_platform_zeroize). Use it for every secret:
//      seeds, private keys, scalars, PINs, mnemonics, session and cache keys.
//      tools/check_wipes.sh (CI) fails on memset of a secret's name.
//   2. platformio.ini adds -fno-builtin-memset to build_src_flags, so a plain
//      memset in our own sources is a real call too, for anything the check
//      does not catch by name.
#pragma once
#include <string.h>
#include <stddef.h>

static void* (*const volatile fav_memset_v)(void*, int, size_t) = memset;
static inline void fav_wipe(void* p, size_t n) { if (p && n) fav_memset_v(p, 0, n); }
