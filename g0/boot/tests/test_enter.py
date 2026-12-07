#!/usr/bin/env python3
# The fresh-ENTER rule from g0/u3/u3_update.inc, extracted verbatim and run on a
# host against scripted button traces (1 ms per HAL_GetTick step).
import os, re, subprocess, sys, tempfile
src = open(os.path.join(os.path.dirname(__file__), '..', '..', 'u3', 'u3_update.inc')).read()
i = src.index('static int upd_wait_fresh_enter('); j = src.index('\n}\n', i) + 3
fn = src[i:j]
c = r'''
#include <stdio.h>
#include <stdint.h>
static uint32_t T; static const char *trace; static int reset_at = -1; volatile int g_reset_pending;
static uint32_t HAL_GetTick(void) { uint32_t t = T++; if (reset_at >= 0 && (int)t >= reset_at) g_reset_pending = 1; return t; }
static void upd_enter_init(void) {}
/* trace: one char per 10 ms from t=0: '_' up, 'X' down; past its end the last char holds */
static int upd_enter_down(void) { size_t n = 0; while (trace[n]) n++; size_t k = (T / 10) < n ? (T / 10) : n - 1; return trace[k] == 'X'; }
''' + fn + r'''
static int run(const char *tr, int rst) { T = 0; trace = tr; reset_at = rst; g_reset_pending = 0; return upd_wait_fresh_enter(2000); }
int main(void) {
    int f = 0;
    #define C(name, tr, rst, want) do { int r = run(tr, rst); if (r != want) { printf("FAIL %s: got %d want %d\n", name, r, want); f++; } } while (0)
    C("press after 0.5 s", "__________________________________________________XXXX__", -1, 1);
    C("held from before the request, never released", "X", -1, 0);
    C("held from before, released, pressed again", "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX______XXXX", -1, 1);
    C("press inside the first 300 ms only", "__XXXXXXXXXXXXXXXXXXXXXXXXXX_", -1, 0);
    C("press starting at 100 ms, still held after 300 ms", "__________XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", -1, 0);
    C("bounce shorter than 30 ms", "________________________________________X_X_X__", -1, 0);
    C("no press: timeout", "_", -1, 0);
    C("RESET while waiting", "_", 500, -1);
    printf(f ? "enter: %d FAILED\n" : "enter: 8/8 passed\n", f);
    return f != 0;
}
'''
d = tempfile.mkdtemp(); open(f'{d}/t.c', 'w').write(c)
subprocess.run(['cc', '-std=c11', '-Wall', '-Wno-unused-function', '-fsanitize=address,undefined', f'{d}/t.c', '-o', f'{d}/t'], check=True)
sys.exit(subprocess.run([f'{d}/t']).returncode)
