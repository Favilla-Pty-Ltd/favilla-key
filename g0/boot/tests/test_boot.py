#!/usr/bin/env python3
# Signed-image checks, end to end: fv_image.py builds and attaches, a TEST HSS
# key (hsslms, thrown away) signs, the C boot_check decides. Usage: test_boot.py BOOT_CLI
import os, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
import fv_image as fv
from hsslms import HSS_Priv
from hsslms.utils import LMS_ALGORITHM_TYPE as LT, LMOTS_ALGORITHM_TYPE as OT

cli = sys.argv[1]; d = tempfile.mkdtemp(); fails = 0; n = 0
key = HSS_Priv([LT.LMS_SHA256_M32_H5], OT.LMOTS_SHA256_N32_W8, num_cores=1); pub = key.gen_pub().get_pubkey()
other = HSS_Priv([LT.LMS_SHA256_M32_H5], OT.LMOTS_SHA256_N32_W8, num_cores=1).gen_pub().get_pubkey()
SL = fv.siglen(1, 5, 4); assert SL == 1296
def app(size=40000, sp=0x2003F000, pc=0x08008400 + 0x200 + 1):
    b = bytearray(os.urandom(size)); struct.pack_into('<II', b, 0, sp, pc); return bytes(b)
def signed(a, ver=3, sl=SL, k=key, floor=0):
    slot, m = fv.prepare(a, ver, sl, floor); return fv.attach(slot, k.sign(m)), m
def run(slot, pk=pub, minv=0):
    p = os.path.join(d, 's'); open(p, 'wb').write(slot); q = os.path.join(d, 'p'); open(q, 'wb').write(pk)
    r, m, v, fl = subprocess.run([cli, p, q, str(minv)], capture_output=True, text=True, check=True).stdout.split(); return int(r), m, int(v), int(fl)
def check(name, got, want):
    global fails, n; n += 1
    if got != want: fails += 1; print(f'FAIL {name}: got {got}, want {want}')

a = app(); s, m = signed(a)
r, mh, v, fl = run(s); check('good image', r, 0); check('no floor asked', fl, 0); check('measured hash', mh, m.hex()); check('version', v, 3)
check('rollback refused', run(s, minv=4)[0], 4)
check('same version allowed', run(s, minv=3)[0], 0)
check('another key', run(s, pk=other)[0], 5)
for off in [0x400, 0x400 + 9999, 0x400 + len(a) - 1]:
    t = bytearray(s); t[off] ^= 1; check(f'firmware byte {off:#x} changed', run(bytes(t))[0], 5)
t = bytearray(s); struct.pack_into('<I', t, 8, 9); check('version raised after signing', run(bytes(t))[0], 5)
t = bytearray(s); t[0] ^= 1; check('magic', run(bytes(t))[0], 1)
t = bytearray(s); t[40] = 1; check('reserved header word', run(bytes(t))[0], 2)
t = bytearray(s); t[0x200] = 1; check('header padding', run(bytes(t))[0], 2)
t = bytearray(s); t[-1] ^= 1; check('signature byte changed', run(bytes(t))[0], 5)
t = bytearray(s); struct.pack_into('<I', t, 12, 0x68000); check('length past the slot', run(bytes(t))[0], 3)
r = run(signed(a, ver=7, floor=7)[0]); check('floor request handed out', (r[0], r[3]), (0, 7))
t = bytearray(signed(a, ver=7, floor=5)[0]); struct.pack_into('<I', t, 20, 7); check('floor raised after signing', run(bytes(t))[0], 5)
t = bytearray(s); struct.pack_into('<I', t, 20, 4); check('floor above the version', run(bytes(t))[0], 2)
check('floor handed out only when good', run(signed(a, ver=7, floor=7)[0], minv=8)[3], 0)
try: fv.prepare(a, 3, SL, 4); check('tool refuses floor above version', 0, 1)
except SystemExit: check('tool refuses floor above version', 1, 1)
check('stack outside SRAM', run(signed(app(sp=0x30000000))[0])[0], 6)
check('stack in the secure top 4 KB', run(signed(app(sp=0x20040000))[0])[0], 6)
check('reset handler outside the image', run(signed(app(pc=0x08000101))[0])[0], 6)
check('reset handler not Thumb', run(signed(app(pc=0x08008600))[0])[0], 6)
big = app(size=fv.SLOT_SIZE - fv.IMAGE_OFF - SL)
check('largest image that fits', run(signed(big)[0])[0], 0)
try: fv.prepare(app(size=fv.SLOT_SIZE - fv.IMAGE_OFF - SL + 16), 1, SL); check('too large refused by the tool', 0, 1)
except SystemExit: check('too large refused by the tool', 1, 1)
print(f'boot: {n - fails}/{n} passed' if not fails else f'boot: {fails} of {n} FAILED'); sys.exit(1 if fails else 0)
