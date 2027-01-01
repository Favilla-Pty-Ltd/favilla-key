#!/usr/bin/env python3
"""Pictures of codes as the KEY's camera gives them (320 x 240, held by hand: turned, at an angle, a little soft, noisy),
and how many of them the scan reads, before 11kf and since. Needs numpy, opencv and qrcode.
  python3 harness/qr_dense/pictures.py
"""
import os, subprocess, sys, tempfile
import numpy as np, cv2, qrcode
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.join(H, '../../src'); T = tempfile.mkdtemp(); N = 60
subprocess.check_call(['gcc', '-O1', '-g', '-fsanitize=address,undefined', '-fno-sanitize=alignment', '-w', '-I' + H + '/stub', '-I' + S, H + '/test.c'] + [S + '/' + f for f in ('quirc.c', 'identify.c', 'decode.c', 'version_db.c')] + ['-lm', '-o', T + '/t'])
E = dict(os.environ, ASAN_OPTIONS='detect_leaks=0')
def run(*a): return subprocess.run([T + '/t', *a], capture_output=True, text=True, env=E)
rng = np.random.default_rng(1)
def pictures(size, px, blur, tilt):
    """size: letters in the code; px: how wide it is; tilt: how far its corners are off, in pixels."""
    out = []
    for _ in range(N):
        q = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=8, border=4)
        q.add_data(''.join(rng.choice(list('abcdefghijklmnopqrstuvwxyz0123456789%&=:/'), size))); q.make(fit=True)
        a = np.array(q.make_image().convert('L')); m = q.modules_count; s = a.shape[0]; side = px * rng.uniform(.9, 1)
        an = np.radians(rng.uniform(-6, 6)); R = np.array([[np.cos(an), -np.sin(an)], [np.sin(an), np.cos(an)]])
        at = np.array([[-.5, -.5], [.5, -.5], [.5, .5], [-.5, .5]]) * side * (1 + 8 / m) @ R.T + [160, 120] + rng.uniform(-6, 6, 2) + rng.uniform(-tilt, tilt, (4, 2))
        M = cv2.getPerspectiveTransform(np.float32([[0, 0], [s, 0], [s, s], [0, s]]), np.float32(at * 4))
        big = cv2.GaussianBlur(cv2.warpPerspective(a, M, (1280, 960), flags=cv2.INTER_AREA, borderValue=40), (0, 0), blur * 4)
        im = 40 + cv2.resize(big, (320, 240), interpolation=cv2.INTER_AREA) * .72 + rng.normal(0, 5, (240, 320)) + np.linspace(-20, 20, 240)[:, None]
        out.append(np.clip(im, 0, 255).astype('uint8'))
    f = T + '/p.bin'
    with open(f, 'wb') as h: np.array([N, 320, 240], '<i4').tofile(h); np.array(out).tofile(h)
    return m, f
bad = 0
r = run(); print('junk:', r.stdout.strip(), r.stderr[:400]); bad |= r.returncode
for size, px, blur, tilt in ((40, 180, .8, 4), (120, 190, .8, 4), (200, 200, .8, 2), (200, 200, .8, 4), (330, 205, .5, 2), (330, 205, .8, 4), (330, 205, 1.1, 4), (420, 205, .8, 2), (420, 205, .8, 4)):
    m, f = pictures(size, px, blur, tilt); o, n = run(f, 'old'), run(f); a, b = (int(z.stdout.strip().split(chr(10))[-1].split()[0]) for z in (o, n))
    print(f'{m} by {m}, {px/m:.1f} px a cell, soft {blur}, angle {tilt}: {a} of {N} before, {b} now', o.stderr[:300], n.stderr[:300]); bad |= b < a or o.returncode or n.returncode
sys.exit(1 if bad else 0)
