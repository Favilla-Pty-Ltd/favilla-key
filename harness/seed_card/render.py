#!/usr/bin/env python3
"""Render filled-in seed card parts as the KEY's camera would see them (the upright 240x320
grayscale, a little tilt, blur, uneven light and noise), for test_seed_card.c.
Teach parts use one 'hand' (font + jitter), seed parts use the same hand with
fresh jitter, as real handwriting varies from one writing to the next."""
import hashlib, random, re, sys, os
import numpy as np, cv2
from PIL import Image, ImageDraw, ImageFont

WL = re.findall(r'"([a-z]+)"', open(os.path.join(os.path.dirname(__file__), '../../src/bip39_wordlist.h')).read())
assert len(WL) == 2048
FONT = os.environ.get("SC_FONT", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")
S = int(os.environ.get("SC_S", "2"))   # 2 = the 480x640 frame
INK = int(os.environ.get("SC_INK", "255"))   # 255 = black pen; about 140 = a faint blue biro in grey
PX = 12            # px per mm on the drawn card
BOX, GAP, ROW, LINE = 10, 4, 14, 0.9

def mnemonic(n, seed):
    r = random.Random(seed); ent = bytes(r.getrandbits(8) for _ in range(n * 4 // 3))
    h = hashlib.sha256(ent).digest(); bits = ''.join(f'{b:08b}' for b in ent) + f'{h[0]:08b}'[:len(ent) * 8 // 32]
    return [WL[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11)]

def letter(img, ch, cx, cy, size, rng):
    f = ImageFont.truetype(FONT, int(size * rng.uniform(0.85, 1.05)))
    t = Image.new('L', (size * 2, size * 2), 0); ImageDraw.Draw(t).text((size, size), ch, font=f, fill=255, anchor='mm')
    t = t.rotate(rng.uniform(-9, 9), resample=Image.BILINEAR)
    a = np.array(t)
    # thickness jitter
    k = rng.choice([0, 0, 1]); a = cv2.dilate(a, np.ones((2, 2), np.uint8)) if k else a
    dx, dy = int(rng.uniform(-0.08, 0.08) * size), int(rng.uniform(-0.08, 0.08) * size)
    x0, y0 = cx - size + dx, cy - size + dy
    sub = img[y0:y0 + 2 * size, x0:x0 + 2 * size]
    np.minimum(sub, 255 - (a[:sub.shape[0], :sub.shape[1]].astype(np.int32) * INK // 255).astype(np.uint8), out=sub)

def part(rows, rng):   # rows: list of strings ('' = box empty), each up to 4 chars; len(row) boxes
    W = int((4 * BOX + 3 * GAP + 30) * PX); H = int(((len(rows) - 1) * ROW + BOX + 24) * PX)
    img = np.full((H, W), 245, np.uint8)
    for r, boxes in enumerate(rows):
        y = int((12 + r * ROW) * PX)
        cv2.putText(img, str(r + 1), (int(8 * PX), y + int(6 * PX)), cv2.FONT_HERSHEY_SIMPLEX, 0.9, 110, 2)
        for b, ch in enumerate(boxes):
            x = int((15 + b * (BOX + GAP)) * PX)
            cv2.rectangle(img, (x, y), (x + BOX * PX, y + BOX * PX), 0, max(1, int(LINE * PX)))
            if ch.strip(): letter(img, ch, x + BOX * PX // 2, y + BOX * PX // 2, int(6.5 * PX), rng)
    return img

def camera(img, rng):
    h, w = img.shape
    W, H = 240 * S, 320 * S
    s = min(225 * S / w, 300 * S / h) * rng.uniform(0.88, 1.0)
    src = np.float32([[0, 0], [w, 0], [w, h], [0, h]])
    j = lambda: rng.uniform(-0.03, 0.03)
    dst = np.float32([[0, 0], [w, 0], [w, h], [0, h]]) * s
    dst += np.float32([[j() * w * s, j() * h * s] for _ in range(4)])
    dst += np.float32([(W - w * s) / 2, (H - h * s) / 2])
    M = cv2.getPerspectiveTransform(src, dst)
    out = cv2.warpPerspective(img, M, (W, H), flags=cv2.INTER_AREA, borderValue=200)
    k = 3 if S == 1 else 7
    out = cv2.GaussianBlur(out, (k, k), rng.uniform(0.5, 1.0) * (1 if S == 1 else 1.6))   # the lens does not sharpen with more pixels
    yy, xx = np.mgrid[0:H, 0:W]; light = 0.75 + 0.25 * (xx / W) * rng.uniform(0.5, 1) + 0.1 * (yy / H)
    out = np.clip(out * light + np.random.default_rng(rng.randint(0, 9999)).normal(0, 5, out.shape), 0, 255).astype(np.uint8)
    return out

def pgm(path, a): open(path, 'wb').write(b'P5 %d %d 255\n' % (240 * S, 320 * S) + a.tobytes())

if __name__ == '__main__':
    out = sys.argv[1]; seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1; os.makedirs(out, exist_ok=True)
    rng = random.Random(seed)
    L = [chr(65 + i) for i in range(26)]
    for t in range(2):   # teach twice
        pgm(f'{out}/teach{t}a.pgm', camera(part([L[i * 4:i * 4 + 4] for i in range(4)], rng), rng))
        pgm(f'{out}/teach{t}b.pgm', camera(part([L[16:20], L[20:24], L[24:26]], rng), rng))
    words = mnemonic(24, seed)
    for p in range(4):
        rows = []
        for w in words[p * 6:p * 6 + 6]:
            s = w[:4].upper(); rows.append([s[i] if i < len(s) else ' ' for i in range(4)])
        pgm(f'{out}/seed{p}.pgm', camera(part(rows, rng), rng))
    open(f'{out}/words.txt', 'w').write(' '.join(words) + '\n')
    cv2.imwrite(f'{out}/seed0.png', cv2.imread(f'{out}/seed0.pgm', 0))
