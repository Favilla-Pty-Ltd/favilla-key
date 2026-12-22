#!/usr/bin/env python3
"""Seed card test sheets for Settings > Device > Seed card test (18 Dec 2026).

Page 1, TEACH: A to P (one scan) and Q to Z (second scan), one box per letter.
Page 2, SEED: 24 words in four parts of 6, four boxes per word.
Fill in BLOCK CAPITALS, the first 4 letters of each word; a 3-letter word
leaves the last box empty. Print at 100% (no fit to page).

  python3 tools/make_seed_card.py out.pdf
  python3 tools/make_seed_card.py out.pdf MOTO OYST PATC ...
With words after the file name, both pages are printed already filled in, in
a plain bold font: the teach letters and the first 4 letters of each word.
Test words only: never write your real words on this sheet.
"""
import sys
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas

BOX, GAP, ROW, LINE = 10 * mm, 4 * mm, 14 * mm, 0.9 * mm

FILL_PT = 21          # printed letters: about 5.5 mm tall in the 10 mm box, the widest (W) clear of the lines
def put(c, bx, yy, ch):
    c.setFont("Helvetica-Bold", FILL_PT); c.setFillGray(0)
    c.drawCentredString(bx + BOX / 2, yy + BOX / 2 - FILL_PT * 0.718 / 2, ch)

def grid(c, x, y, rows, labels_left, boxes_per_row, labels_above=None, fill=None):
    for r in range(rows):
        yy = y - r * ROW
        if labels_left:
            c.setFont("Helvetica", 7); c.setFillGray(0.35)
            c.drawRightString(x - 3 * mm, yy + BOX / 2 - 1 * mm, labels_left[r])
        for b in range(boxes_per_row[r] if isinstance(boxes_per_row, list) else boxes_per_row):
            bx = x + b * (BOX + GAP)
            c.setLineWidth(LINE); c.setStrokeGray(0); c.rect(bx, yy, BOX, BOX, stroke=1, fill=0)
            if labels_above:
                c.setFont("Helvetica", 6); c.setFillGray(0.45)
                c.drawCentredString(bx + BOX / 2, yy + BOX + 1.2 * mm, labels_above[r][b])
            if fill and r < len(fill) and b < len(fill[r]) and fill[r][b].strip(): put(c, bx, yy, fill[r][b])

def part_frame(c, x, y, rows, title):
    w = 4 * BOX + 3 * GAP
    c.setFont("Helvetica-Bold", 8); c.setFillGray(0.2); c.drawString(x - 8 * mm, y + BOX + 5 * mm, title)
    c.setDash(2, 2); c.setLineWidth(0.3); c.setStrokeGray(0.7)
    c.rect(x - 10 * mm, y - (rows - 1) * ROW - 6 * mm, w + 16 * mm, (rows - 1) * ROW + BOX + 14 * mm)
    c.setDash()

def main(out, words=None):
    c = canvas.Canvas(out, pagesize=A4)
    W, H = A4
    c.setFont("Helvetica-Bold", 14); c.drawString(20 * mm, H - 20 * mm, "FAVILLA KEY  seed card test: TEACH")
    c.setFont("Helvetica", 8.5)
    c.drawString(20 * mm, H - 27 * mm, "Write each letter in BLOCK CAPITALS in its box, as you would on a seed card. Keep it inside the lines.")
    c.drawString(20 * mm, H - 32 * mm, "On the KEY: Seed card test > Teach letters. Scan part 1, then part 2. Hold the card flat, in good light.")
    letters = [chr(65 + i) for i in range(26)]
    x, y = 45 * mm, H - 60 * mm
    p1 = [letters[i * 4:(i + 1) * 4] for i in range(4)]
    part_frame(c, x, y, 4, "PART 1  A to P"); grid(c, x, y, 4, None, 4, p1, p1 if words else None)
    x2 = 125 * mm
    p2 = [letters[16 + i * 4:16 + (i + 1) * 4] for i in range(3)]
    part_frame(c, x2, y, 3, "PART 2  Q to Z"); grid(c, x2, y, 3, None, [4, 4, 2], p2, p2 if words else None)
    c.setFont("Helvetica", 7.5); c.setFillGray(0.4)
    c.drawString(20 * mm, 20 * mm, "Teach more than once for better reading: the KEY keeps up to 3 samples of each letter.")
    c.showPage()

    c.setFont("Helvetica-Bold", 14); c.drawString(20 * mm, H - 20 * mm, "FAVILLA KEY  seed card test: SEED WORDS")
    c.setFont("Helvetica", 8.5)
    c.drawString(20 * mm, H - 27 * mm, "TEST WORDS ONLY. Never write your real seed words here.")
    c.drawString(20 * mm, H - 32 * mm, "First 4 letters of each word, BLOCK CAPITALS. A 3-letter word: leave box 4 empty. Scan one part at a time.")
    for p in range(4):
        x = (45 if p % 2 == 0 else 125) * mm
        y = H - (60 if p < 2 else 160) * mm
        labels = [str(p * 6 + r + 1) for r in range(6)]
        part_frame(c, x, y, 6, f"PART {p + 1}  words {p * 6 + 1} to {p * 6 + 6}")
        fill = [w.upper()[:4] for w in words[p * 6:p * 6 + 6]] if words else None
        grid(c, x, y, 6, labels, 4, fill=fill)
    c.setFont("Helvetica", 7.5); c.setFillGray(0.4)
    c.drawString(20 * mm, 20 * mm, "For 12 words use parts 1 and 2.")
    c.save()

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "seed_card_test.pdf", sys.argv[2:] or None)
