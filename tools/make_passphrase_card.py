#!/usr/bin/env python3
"""The passphrase card (1 Jan 2027): one card the size of a credit card, 7 words,
four 8 mm boxes a word, read by the KEY's camera (Passphrase > SCAN CARD).
Row 7 is the check word (docs/PASSPHRASE_CARD.md), which the KEY makes.
Same boxes as the 8 mm seed card that the KEY read on the bench; the rows are
10.5 mm apart instead of 11, so seven fit.

  python3 tools/make_passphrase_card.py out.pdf            four blank cards on A4
  python3 tools/make_passphrase_card.py out.pdf WORD x6    the same, filled in, with the check word (test words)
Print at 100 percent (no fit to page). Needs reportlab, fonttools and brotli.
"""
import hashlib, os, re, sys, tempfile
from fontTools.ttLib import TTFont as FT
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

CW, CH, RAD = 54.0, 85.6, 3.2              # the card, mm
BOX, PITCH, VPITCH, LINE, ROWS = 8.0, 11.0, 10.5, 0.8, 7  # boxes (middle of the line), spacing across and down, line
X0, Y0 = 8.9, 11.4                          # first box: left and top edge, from the card's top left
FILL_PT = 17

def check_word(six):
    """scCheckWord in src/seed_card_core.h, written again on its own."""
    wl = re.findall(r'"([a-z]+)"', open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../src/bip39_wordlist.h')).read())
    bits = ''.join(f'{wl.index(w):011b}' for w in six) + '0' * 6
    return wl[int.from_bytes(hashlib.sha256(b'FAVILLA-PASSPHRASE-V1' + int(bits, 2).to_bytes(9, 'big')).digest()[:2], 'big') >> 5]

def fonts():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../extension/favilla-login')
    for w in ('400', '700'):
        f = FT(os.path.join(d, f'Archivo-{w}.woff2')); f.flavor = None
        p = os.path.join(tempfile.mkdtemp(), f'a{w}.ttf'); f.save(p); pdfmetrics.registerFont(TTFont('A' + w, p))

def boxes():
    """Left and top of every box, mm from the card's top left, in reading order."""
    return [(X0 + c * PITCH, Y0 + r * VPITCH) for r in range(ROWS) for c in range(4)]

def card(c, x, top, words=None):
    X = lambda v: (x + v) * mm
    Y = lambda v: (top - v) * mm
    c.setStrokeGray(0.55); c.setLineWidth(0.25 * mm)
    c.roundRect(X(0), Y(CH), CW * mm, CH * mm, RAD * mm)
    L = X0 - LINE / 2; R = X0 + 3 * PITCH + BOX + LINE / 2
    c.setFillGray(0.1); c.setFont('A700', 9); c.drawString(X(L), Y(5.9), 'FAVILLA KEY')
    c.setFont('A700', 6.4); c.drawRightString(X(R), Y(5.9), 'PASSPHRASE')
    c.setFillGray(0.3); c.setFont('A400', 5.6); c.drawString(X(L), Y(9.0), 'Enter full words, lowercase, one space between')
    for i, (bx, by) in enumerate(boxes()):
        r, k = divmod(i, 4)
        if k == 0:
            c.setFont('A400', 8); c.setFillGray(0.3); c.drawRightString(X(X0 - 2.1), Y(by + BOX / 2 + 1), str(r + 1))
            if r == ROWS - 1: c.setFont('A400', 5); c.drawRightString(X(X0 - 1.6), Y(by + BOX / 2 + 3.1), 'check')
        c.setStrokeGray(0); c.setLineWidth(LINE * mm); c.rect(X(bx), Y(by + BOX), BOX * mm, BOX * mm)
        if words and k < len(words[r]):
            c.setFillGray(0); c.setFont('Helvetica-Bold', FILL_PT); c.drawCentredString(X(bx + BOX / 2), Y(by + BOX / 2) - FILL_PT * 0.718 / 2, words[r][k].upper())

def main(out, words=None):
    fonts(); c = canvas.Canvas(out, pagesize=A4); c.setTitle('Favilla KEY passphrase card')
    c.setFillGray(0.1); c.setFont('A700', 15); c.drawString(25 * mm, 275 * mm, 'Passphrase card, 7 words')
    c.setFont('A400', 9.5); c.setFillGray(0.25)
    for i, t in enumerate(('Print at 100 percent (Actual size), not Fit to page. Cut along the grey line.',
                           'Write the first 4 letters of each word in BLOCK CAPITALS, in black pen, one letter a box.',
                           'If a word has only 3 letters, leave its last box empty.',
                           'The KEY makes the words: in BITCOIN mode, Settings, Passphrase. Row 7 is the check word.',
                           'Keep this card away from your seed words.')):
        c.drawString(25 * mm, (268 - i * 5.2) * mm, t)
    for x, top in ((40, 236), (116, 236), (40, 138), (116, 138)): card(c, x, top, words)
    c.setStrokeGray(0.3); c.setLineWidth(0.3 * mm); c.line(25 * mm, 32 * mm, 75 * mm, 32 * mm)
    for v in (25, 75): c.line(v * mm, 30.5 * mm, v * mm, 33.5 * mm)
    c.setFont('A400', 9); c.drawString(79 * mm, 31 * mm, 'This line should measure 50 mm.')
    c.save()

if __name__ == '__main__':
    if len(sys.argv) not in (2, 8): sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:] + [check_word(sys.argv[2:])] if sys.argv[2:] else None)
