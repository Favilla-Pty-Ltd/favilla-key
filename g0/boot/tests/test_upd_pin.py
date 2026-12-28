#!/usr/bin/env python3
# The VAULT PIN gate for signer updates (14 Dec 2026, issue #112 ruling): upd_pin_take() from
# g0/u3/u3_update.inc and the arming line from g0/src/pk_glue.inc, extracted verbatim and run on a
# host. One right PINCHECK marked 'U' arms one COMMIT for UPD_PIN_MS; a PINCHECK without the mark
# (the door's own) arms nothing; PINFORGET drops it.
import os, re, subprocess, sys, tempfile
here = os.path.dirname(__file__)
upd = open(os.path.join(here, '..', '..', 'u3', 'u3_update.inc')).read()
i = upd.index('static int upd_pin_take('); j = upd.index('\n}\n', i) + 3
take = upd[i:j]
sys.path.insert(0, os.path.join(here, '..', '..', 'tests')); from signer_src import read; main = read()
ms = re.search(r'#define UPD_PIN_MS [^\n]*', main).group(0)
pk = open(os.path.join(here, '..', '..', 'src', 'pk_glue.inc')).read()
arm = re.search(r"    if \(g_sig_out\[5\] == 0 && g_hash_in\[1\] == 'U'\)[^\n]*", pk).group(0)
c = r'''
#include <stdio.h>
#include <stdint.h>
static uint32_t T; static uint32_t HAL_GetTick(void) { return T; }
static uint8_t g_sig_out[64], g_hash_in[32];
''' + ms + r'''
static uint8_t g_upd_pin_armed = 0; static uint32_t g_upd_pin_at = 0;
static void pincheck(int right, uint8_t mark) { g_sig_out[5] = right ? 0 : 0xE5; g_hash_in[1] = mark;
''' + arm + r'''
}
static void forget(void) { g_upd_pin_armed = 0; }
''' + take + r'''
int main(void) {
    int f = 0, n = 0;
    #define C(name, cond) do { n++; if (!(cond)) { printf("FAIL %s\n", name); f++; } } while (0)
    T = 1000; C("nothing checked: refused", !upd_pin_take());
    pincheck(1, 'U'); T += 5000; C("right PIN for an update, 5 s later: taken", upd_pin_take());
    C("used once: a second COMMIT refused", !upd_pin_take());
    pincheck(1, 0); C("the door's check (no mark) arms nothing", !upd_pin_take());
    pincheck(0, 'U'); C("a wrong PIN arms nothing", !upd_pin_take());
    pincheck(1, 'U'); T += UPD_PIN_MS; C("at exactly the window: taken", upd_pin_take());
    pincheck(1, 'U'); T += UPD_PIN_MS + 1; C("past the window: refused", !upd_pin_take());
    pincheck(1, 'U'); forget(); C("a lock or sleep (PINFORGET) drops it", !upd_pin_take());
    T = 0xFFFFF000u; pincheck(1, 'U'); T = 0x00000100u; C("across the tick wrap: still within the window", upd_pin_take());
    printf(f ? "update PIN: %d of %d FAILED\n" : "update PIN: %d/%d passed\n", f ? f : n, n);
    return f != 0;
}
'''
d = tempfile.mkdtemp(); open(f'{d}/t.c', 'w').write(c)
subprocess.run(['cc', '-std=c11', '-Wall', '-Wno-unused-function', '-fsanitize=address,undefined', f'{d}/t.c', '-o', f'{d}/t'], check=True)
sys.exit(subprocess.run([f'{d}/t']).returncode)
