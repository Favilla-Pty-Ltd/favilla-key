#!/usr/bin/env python3
"""fv_image.py: make the U375 signer's signed image (g0/boot/boot_image.h).

Two steps, so the signing key never leaves the Forge:
  1. here or in CI:  fv_image.py prepare APP.bin VERSION SIGLEN SLOT.unsigned DIGEST.bin [FLOOR]
     writes the slot without its signature and the 32-byte measured hash M.
     FLOOR (default 0 = no change): once this image has booted, nothing
     below FLOOR boots again. Set it to the version of a security fix.
  2. on the Forge:   sign DIGEST.bin with the HSS key (cisco/hash-sigs: demo sign KEY DIGEST.bin)
  3. here:           fv_image.py attach SLOT.unsigned DIGEST.bin.sig SIGNED.bin
SIGLEN is the signature length for the key's parameters, e.g. 1296 for
one level of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8 (fv_image.py siglen 1 5 4).
"""
import hashlib, struct, sys

SLOT_SIZE, IMAGE_OFF, HDR_LEN, MAGIC, HDR_VER, SIG_MAX = 0x68000, 0x400, 64, 0x33555646, 1, 16384
LABEL = b'FAVILLA-U3-IMAGE-v1'
H = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}
OTS_P = {1: 265, 2: 133, 3: 67, 4: 34}

def siglen(levels, lms, ots):
    l = 4 + (4 + 32 + OTS_P[ots] * 32) + 4 + H[lms] * 32
    return 4 + (levels - 1) * (l + 56) + l

def header(ver, n, sl, floor=0):
    if floor > ver: raise SystemExit('the floor may not be above the version')
    return struct.pack('<6I', MAGIC, HDR_VER, ver, n, sl, floor) + bytes(HDR_LEN - 24)

def measured(hdr, app):
    return hashlib.sha256(LABEL + hdr + app).digest()

def prepare(app, ver, sl, floor=0):
    if not 1024 <= len(app) or sl < 1 or sl > SIG_MAX: raise SystemExit('bad length')
    sig_off = IMAGE_OFF + ((len(app) + 15) & ~15)
    if sig_off + sl > SLOT_SIZE: raise SystemExit('image and signature do not fit the 416 KB slot')
    hdr = header(ver, len(app), sl, floor)
    slot = hdr + bytes(IMAGE_OFF - HDR_LEN) + app + b'\xff' * (sig_off - IMAGE_OFF - len(app))
    return slot, measured(hdr, app)

def attach(slot, sig):
    sl = struct.unpack_from('<I', slot, 16)[0]
    if len(sig) != sl: raise SystemExit(f'signature is {len(sig)} bytes, the header says {sl}')
    return slot + sig

if __name__ == '__main__':
    a = sys.argv[1:]
    if a[:1] == ['siglen']: print(siglen(int(a[1]), int(a[2]), int(a[3])))
    elif a[:1] == ['prepare']:
        slot, m = prepare(open(a[1], 'rb').read(), int(a[2], 0), int(a[3]), int(a[6], 0) if len(a) > 6 else 0)
        open(a[4], 'wb').write(slot); open(a[5], 'wb').write(m); print('M =', m.hex())
    elif a[:1] == ['attach']:
        open(a[3], 'wb').write(attach(open(a[1], 'rb').read(), open(a[2], 'rb').read())); print('ok')
    else: print(__doc__); sys.exit(1)
