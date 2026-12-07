#!/usr/bin/env python3
# Makes two signed images (A v3 running, B v5 staged) with a throwaway key and runs test_install.
import os, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
import fv_image as fv
from hsslms import HSS_Priv
from hsslms.utils import LMS_ALGORITHM_TYPE as LT, LMOTS_ALGORITHM_TYPE as OT
key = HSS_Priv([LT.LMS_SHA256_M32_H5], OT.LMOTS_SHA256_N32_W8, num_cores=1)
d = tempfile.mkdtemp()
def img(ver, size):
    b = bytearray(os.urandom(size)); struct.pack_into('<II', b, 0, 0x2003F000, 0x08008400 + 0x200 + 1)
    b[0x3000:0x3800] = b'\xff' * 0x800       # an erased-looking run, like real images have
    slot, m = fv.prepare(bytes(b), ver, fv.siglen(1, 5, 4)); return fv.attach(slot, key.sign(m))
open(f'{d}/A', 'wb').write(img(3, 30000)); open(f'{d}/B', 'wb').write(img(5, 41000))
open(f'{d}/P', 'wb').write(key.gen_pub().get_pubkey())
sys.exit(subprocess.run([sys.argv[1], f'{d}/A', f'{d}/B', f'{d}/P']).returncode)
