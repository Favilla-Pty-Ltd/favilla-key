#!/usr/bin/env python3
"""Train the seed card reader's letter network (18 Dec 2026).

Data: NIST's EMNIST "byclass" set, capital letters only (real handwriting from
thousands of writers). Each letter is roughed up the way the KEY's camera sees
a pen (turned, thinned or thickened, shrunk to a few pixels tall, blurred,
cut to ink / paper), then put through the KEY's own scNorm (libscnorm.so) so the
network is trained on exactly what the KEY will hand it.

  python3 train_letters.py <dir with emnist-byclass-*.gz> ../../src/seed_card_net.h
Needs numpy, opencv, torch (CPU is enough, about 10 minutes on two cores).
"""
import ctypes, gzip, os, sys, struct
import numpy as np, cv2, torch, torch.nn as nn

HERE = os.path.dirname(os.path.abspath(__file__))
lib = ctypes.CDLL(os.path.join(HERE, 'libscnorm.so'))

def idx(path):
    with gzip.open(path, 'rb') as f: b = f.read()
    magic, n = struct.unpack('>II', b[:8])
    if magic == 2051:
        r, c = struct.unpack('>II', b[8:16]); return np.frombuffer(b, np.uint8, offset=16).reshape(n, r, c)
    return np.frombuffer(b, np.uint8, offset=8)

def load(d, part):
    x = idx(os.path.join(d, f'emnist-byclass-{part}-images-idx3-ubyte.gz'))
    y = idx(os.path.join(d, f'emnist-byclass-{part}-labels-idx1-ubyte.gz'))
    m = (y >= 10) & (y < 36)                       # 10..35 = A..Z
    return np.transpose(x[m], (0, 2, 1)).copy(), (y[m] - 10).astype(np.int64)   # EMNIST images are stored turned

K3 = np.ones((3, 3), np.uint8); KX = cv2.getStructuringElement(cv2.MORPH_CROSS, (3, 3))
def rough(img, rng, clean=False):
    """28x28 grey letter -> ink image (uint8 0/1), as a camera sees a pen."""
    big = cv2.resize(img, (84, 84), interpolation=cv2.INTER_CUBIC)
    if not clean:
        a = rng.uniform(-12, 12); sh = rng.uniform(-0.18, 0.18); sx = rng.uniform(0.85, 1.15); sy = rng.uniform(0.85, 1.15)
        M = cv2.getRotationMatrix2D((42, 42), a, 1.0); M[0, 1] += sh; M[0, 0] *= sx; M[1, 1] *= sy
        M[0, 2] += 42 - (M[0, 0] * 42 + M[0, 1] * 42 + M[0, 2]); M[1, 2] += 42 - (M[1, 0] * 42 + M[1, 1] * 42 + M[1, 2])
        big = cv2.warpAffine(big, M, (84, 84), flags=cv2.INTER_LINEAR, borderValue=0)
    b = (big > (110 if clean else rng.integers(70, 150))).astype(np.uint8)
    if not clean:
        k = rng.integers(0, 6)                      # pen width: EMNIST strokes are felt-tip thick; a biro is much thinner
        if k >= 1:
            for _ in range(int(k)):                 # thin, but never erase a stroke completely
                e = cv2.erode(b, KX)
                if e.sum() * 3 < b.sum(): break
                # keep the letter in one piece: put back what erosion removed where nothing is left nearby
                lost = b & (1 - cv2.dilate(e, K3, iterations=2)); b = e | lost
        if rng.random() < 0.3: b = cv2.dilate(b, KX)
    # the camera: the letter lands on 12..44 pixels, softened, then cut to ink / paper
    h = 28 if clean else int(rng.integers(12, 45))
    g = cv2.resize((b * 255).astype(np.uint8), (h, h), interpolation=cv2.INTER_AREA)
    if not clean:
        g = cv2.GaussianBlur(g, (3, 3), rng.uniform(0.3, 0.9))
        g = np.clip(g.astype(np.int16) + rng.normal(0, 10, g.shape).astype(np.int16), 0, 255).astype(np.uint8)
        mx = int(g.max()); cut = max(20, int(mx * rng.uniform(0.3, 0.6)))
    else: cut = 100
    return (g > cut).astype(np.uint8)

def cells(x, rng, clean=False):
    out = np.zeros((len(x), 256), np.uint8); ok = np.zeros(len(x), np.uint8); one = np.zeros(256, np.uint8); o1 = np.zeros(1, np.uint8)
    for i in range(len(x)):
        ink = np.ascontiguousarray(rough(x[i], rng, clean))
        lib.sc_norm_batch(ink.ctypes.data_as(ctypes.c_void_p), 1, ink.shape[1], ink.shape[0], one.ctypes.data_as(ctypes.c_void_p), o1.ctypes.data_as(ctypes.c_void_p))
        out[i] = one; ok[i] = o1[0]
    return out, ok.astype(bool)

class Net(nn.Module):
    def __init__(s):
        super().__init__()
        s.c1 = nn.Conv2d(1, 12, 3, padding=1); s.c2 = nn.Conv2d(12, 24, 3, padding=1)
        s.f1 = nn.Linear(24 * 4 * 4, 64); s.f2 = nn.Linear(64, 26); s.drop = nn.Dropout(0.25)
    def forward(s, x):
        x = torch.max_pool2d(torch.relu(s.c1(x)), 2); x = torch.max_pool2d(torch.relu(s.c2(x)), 2)
        return s.f2(s.drop(torch.relu(s.f1(x.flatten(1)))))

def acc(net, X, Y):
    net.eval(); ok = 0
    with torch.no_grad():
        for i in range(0, len(X), 4096): ok += (net(X[i:i + 4096]).argmax(1) == Y[i:i + 4096]).sum().item()
    return ok / len(X)

def main(d, out):
    rng = np.random.default_rng(1); torch.manual_seed(1)
    xtr, ytr = load(d, 'train'); xte, yte = load(d, 'test')
    # even the letters out: at most 9000 of each, at least 5000 (repeats get fresh roughing-up)
    pick = []
    for L in range(26):
        ix = np.flatnonzero(ytr == L); rng.shuffle(ix); ix = ix[:9000]
        if len(ix) < 5000: ix = np.concatenate([ix, rng.choice(ix, 5000 - len(ix))])
        pick.append(ix)
    pick = np.concatenate(pick); print('train letters', len(pick), 'test letters', len(yte), flush=True)
    def tens(c): return torch.from_numpy(c.astype(np.float32) / 255).reshape(-1, 1, 16, 16)
    te_c, te_ok = cells(xte[:20000], rng, clean=True); Xc, Yc = tens(te_c[te_ok]), torch.from_numpy(yte[:20000][te_ok])
    te_r, te_ok2 = cells(xte[:20000], rng); Xr, Yr = tens(te_r[te_ok2]), torch.from_numpy(yte[:20000][te_ok2])
    net = Net(); opt = torch.optim.Adam(net.parameters(), 2e-3); loss = nn.CrossEntropyLoss(label_smoothing=0.05)
    EP = 8
    for ep in range(EP):
        c, ok = cells(xtr[pick], rng); X, Y = tens(c[ok]), torch.from_numpy(ytr[pick][ok])   # fresh roughing-up every pass
        for g in opt.param_groups: g['lr'] = 2e-3 * (0.5 if ep >= 4 else 1) * (0.4 if ep >= 6 else 1)
        net.train(); perm = torch.randperm(len(X))
        for i in range(0, len(X), 256):
            j = perm[i:i + 256]; opt.zero_grad(); l = loss(net(X[j]), Y[j]); l.backward(); opt.step()
        print(f'pass {ep + 1}: clean test {acc(net, Xc, Yc):.4f}  roughed-up test {acc(net, Xr, Yr):.4f}', flush=True)
    # weights as int8 with one scale per layer; check the rounded network still reads as well
    sd = net.state_dict(); q = {}
    for k, v in sd.items():
        a = v.numpy(); sc = float(np.abs(a).max()) / 127 or 1.0; q[k] = (np.round(a / sc).astype(np.int8), sc)
        sd[k] = torch.from_numpy(q[k][0].astype(np.float32) * sc)
    net.load_state_dict(sd); print(f'int8 weights: clean test {acc(net, Xc, Yc):.4f}  roughed-up test {acc(net, Xr, Yr):.4f}', flush=True)
    with open(out, 'w') as f:
        f.write('// seed_card_net.h - the seed card reader\'s letter network. MADE BY\n// harness/seed_card/train_letters.py from NIST EMNIST capital letters: do not edit.\n')
        f.write('// 16x16 letter -> conv 3x3 x12, pool -> conv 3x3 x24, pool -> 64 -> 26 (A..Z).\n#pragma once\n#include <stdint.h>\n')
        names = {'c1.weight': 'SCN_C1W', 'c1.bias': 'SCN_C1B', 'c2.weight': 'SCN_C2W', 'c2.bias': 'SCN_C2B', 'f1.weight': 'SCN_F1W', 'f1.bias': 'SCN_F1B', 'f2.weight': 'SCN_F2W', 'f2.bias': 'SCN_F2B'}
        for k, n in names.items():
            a, sc = q[k]; flat = a.flatten()
            f.write(f'static const float {n}_S = {sc:.9g}f;\nstatic const int8_t {n}[{len(flat)}] = {{' + ','.join(str(int(v)) for v in flat) + '};\n')
    # a few test letters with the network's own answers, for the C side to reproduce
    net.eval()
    with torch.no_grad(): lo = net(Xc[:64])
    with open(os.path.join(HERE, 'net_vectors.bin'), 'wb') as f:
        f.write((Xc[:64].numpy() * 255).round().astype(np.uint8).tobytes()); f.write(lo.numpy().astype('<f4').tobytes())
    print('wrote', out)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
