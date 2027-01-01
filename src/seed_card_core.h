// seed_card_core.h - the image and word-list parts of the seed card test, with
// no Arduino in them, so harness/seed_card runs them on the host on a rendered
// card (18 Dec 2026). The page itself is src/seed_card_test.h.
#pragma once
#include <stdint.h>
#include <string.h>
#ifndef LOG_BOOT
#define LOG_BOOT(...) do {} while (0)
#endif
// The frame is the camera's picture turned to the screen's way up (the camera
// sits at 90 degrees to the screen, as the QR preview draws it). SC_S 2 = the
// camera's 640x480 (one shot, no frame rate needed): 480 wide, 640 tall, so a
// pen stroke covers twice the pixels of the QR scan's 320x240.
#ifndef SC_S
#define SC_S 2
#endif
#define SC_W (240 * SC_S)
#define SC_H (320 * SC_S)
#define SC_G 16                // letter grid
#define SC_MAXBOX 40
#ifndef SC_INK_PCT
#define SC_INK_PCT 93          // ink: under this % of the paper around it (90 lost the dim bottom row of a real picture, 94 thickens)
#endif

struct ScBox { int16_t x0, y0, x1, y1; };
struct ScState {
  uint8_t*  bin;               // SC_W*SC_H, 1 = ink
  uint32_t* integ;             // (SC_W+1)*(SC_H+1)
  uint16_t* lab;               // labels
  int32_t*  stack;
  ScBox     box[SC_MAXBOX]; int nbox;
  int8_t    rowN[SC_MAXBOX]; int nrows;   // boxes in each row, top to bottom
  uint8_t   cell[SC_MAXBOX][SC_G * SC_G]; bool blank[SC_MAXBOX];
  const uint8_t* gray;        // the frame being read (scThreshold keeps it)
  uint8_t   ink[(160 * SC_S) * (160 * SC_S)];    // one box's inside, 1 = ink, by its own paper level
  uint8_t   sm[(160 * SC_S) * (160 * SC_S)];     // the same inside, smoothed (scratch)
  float     n0[SC_G * SC_G], n1[12 * 8 * 8], n2[24 * 4 * 4], n3[64];   // the network's layers (scratch)
  int16_t   words[24];         // chosen word index per row read, -1 none
  char      reads[24][5];      // best letter per box, for the bench screen
  uint16_t  margin[24];        // second best - best
  int16_t   alt[24][4]; uint16_t altD[24][4];   // the next best words of each row, and how far behind
};
static ScState* g_sc = nullptr;
static bool g_scReal = false;   // reading real words (Restore > SEED CARD): nothing about them in the log

// ── Image ────────────────────────────────────────────────────────────────────
static void scThreshold(const uint8_t* g) {
  g_sc->gray = g;
  uint32_t* I = g_sc->integ; const int W1 = SC_W + 1;
  for (int x = 0; x <= SC_W; x++) I[x] = 0;
  for (int y = 1; y <= SC_H; y++) {
    uint32_t row = 0; I[y * W1] = 0;
    for (int x = 1; x <= SC_W; x++) { row += g[(y - 1) * SC_W + (x - 1)]; I[y * W1 + x] = I[(y - 1) * W1 + x] + row; }
  }
  const int R = 12 * SC_S;   // 25 px window at 320x240
  for (int y = 0; y < SC_H; y++) {
    int y0 = y - R < 0 ? 0 : y - R, y1 = y + R + 1 > SC_H ? SC_H : y + R + 1;
    for (int x = 0; x < SC_W; x++) {
      int x0 = x - R < 0 ? 0 : x - R, x1 = x + R + 1 > SC_W ? SC_W : x + R + 1;
      uint32_t s = I[y1 * W1 + x1] - I[y0 * W1 + x1] - I[y1 * W1 + x0] + I[y0 * W1 + x0];
      uint32_t n = (uint32_t)((x1 - x0) * (y1 - y0));
      // ink if clearly darker than the local mean (12%)
      g_sc->bin[y * SC_W + x] = (uint32_t)g[y * SC_W + x] * n * 100 < s * 88 ? 1 : 0;
    }
  }
}

// Boxes: components whose bounding box is square-ish, 14..110 px, with ink along
// all four edges (the printed outline) and a mostly clear inside.
static void scFindBoxes() {
  uint16_t* L = g_sc->lab; memset(L, 0, SC_W * SC_H * 2);
  int32_t* st = g_sc->stack; uint16_t next = 1; g_sc->nbox = 0;
  for (int i = 0; i < SC_W * SC_H; i++) {
    if (!g_sc->bin[i] || L[i]) continue;
    if (next == 0xFFFF) break;
    uint16_t id = next++;
    int sp = 0; st[sp++] = i; L[i] = id;
    int x0 = SC_W, y0 = SC_H, x1 = -1, y1 = -1, cnt = 0;
    while (sp) {
      int k = st[--sp]; int x = k % SC_W, y = k / SC_W; cnt++;
      if (x < x0) x0 = x;
      if (x > x1) x1 = x;
      if (y < y0) y0 = y;
      if (y > y1) y1 = y;
      const int nb[4] = { k - 1, k + 1, k - SC_W, k + SC_W };
      const bool ok[4] = { x > 0, x < SC_W - 1, y > 0, y < SC_H - 1 };
      for (int q = 0; q < 4; q++) if (ok[q] && g_sc->bin[nb[q]] && !L[nb[q]]) { L[nb[q]] = id; st[sp++] = nb[q]; }
    }
    int w = x1 - x0 + 1, h = y1 - y0 + 1;
    if (w < 14 * SC_S || h < 14 * SC_S || w > 110 * SC_S || h > 110 * SC_S) continue;
    if (w * 10 < h * 7 || h * 10 < w * 7) continue;
    // ink on each edge band (2 px) for at least 60% of its length, from this component
    auto edge = [&](bool horiz, int fixed) {
      int hit = 0, len = horiz ? w : h;
      for (int t = 0; t < len; t++) {
        bool any = false;
        for (int d = 0; d < 3 * SC_S && !any; d++) {
          int x = horiz ? x0 + t : (fixed == 0 ? x0 + d : x1 - d);
          int y = horiz ? (fixed == 0 ? y0 + d : y1 - d) : y0 + t;
          if (L[y * SC_W + x] == id) any = true;
        }
        hit += any;
      }
      return hit * 10 >= len * 6;
    };
    if (!edge(true, 0) || !edge(true, 1) || !edge(false, 0) || !edge(false, 1)) continue;
    if (g_sc->nbox < SC_MAXBOX) g_sc->box[g_sc->nbox++] = { (int16_t)x0, (int16_t)y0, (int16_t)x1, (int16_t)y1 };
  }
  // a hollow letter (O, Q, D) inside a box can pass the box test: drop any box
  // that sits inside another one
  { int m = 0;
    for (int i = 0; i < g_sc->nbox; i++) {
      bool inside = false; const ScBox& q = g_sc->box[i];
      for (int j = 0; j < g_sc->nbox && !inside; j++) if (j != i) {
        const ScBox& o = g_sc->box[j];
        inside = q.x0 >= o.x0 && q.x1 <= o.x1 && q.y0 >= o.y0 && q.y1 <= o.y1;
      }
      if (!inside) g_sc->box[m++] = q;
    }
    g_sc->nbox = m; }
  // reading order: rows by centre y (a new row when the gap is over half a box), then x
  ScBox* b = g_sc->box; int n = g_sc->nbox;
  for (int i = 1; i < n; i++) { ScBox t = b[i]; int j = i - 1; while (j >= 0 && (b[j].y0 + b[j].y1) > (t.y0 + t.y1)) { b[j + 1] = b[j]; j--; } b[j + 1] = t; }
  int start = 0; g_sc->nrows = 0;
  for (int i = 1; i <= n; i++) {
    bool brk = i == n;
    if (!brk) { int hh = b[i - 1].y1 - b[i - 1].y0; brk = ((b[i].y0 + b[i].y1) - (b[i - 1].y0 + b[i - 1].y1)) / 2 > hh / 2; }
    if (brk) {
      for (int a = start + 1; a < i; a++) { ScBox t = b[a]; int j = a - 1; while (j >= start && b[j].x0 > t.x0) { b[j + 1] = b[j]; j--; } b[j + 1] = t; }
      if (g_sc->nrows < SC_MAXBOX) g_sc->rowN[g_sc->nrows++] = (int8_t)(i - start);
      start = i;
    }
  }
}

// One letter's ink (IW x IH, 1 = ink) to the 16x16 grid (0..255): the letter's
// own bounding box, made square, each grid cell the average of its patch, then
// softened and stretched so the darkest cell is 255. false = an empty box
// (under 1.5% ink). Used on the KEY and, unchanged, to prepare the letters the
// reader's network was trained on (harness/seed_card/train_letters.py).
static bool scNorm(const uint8_t* ink8, int IW, int IH, uint8_t* c) {
  auto INK = [&](int x, int y) { return ink8[y * IW + x] != 0; };
  int ax0 = IW, ax1 = -1, ay0 = IH, ay1 = -1, ink = 0;
  for (int y = 0; y < IH; y++) for (int x = 0; x < IW; x++) if (INK(x, y)) {
    ink++; if (x < ax0) ax0 = x; if (x > ax1) ax1 = x; if (y < ay0) ay0 = y; if (y > ay1) ay1 = y;
  }
  memset(c, 0, SC_G * SC_G);
  if (ink * 1000 < IW * IH * 15 || ax1 < ax0) return false;
  int bw = ax1 - ax0 + 1, bh = ay1 - ay0 + 1, s = bw > bh ? bw : bh;
  int ox = ax0 - (s - bw) / 2, oy = ay0 - (s - bh) / 2;
  for (int gy = 0; gy < SC_G; gy++) for (int gx = 0; gx < SC_G; gx++) {
    int sx0 = ox + gx * s / SC_G, sx1 = ox + (gx + 1) * s / SC_G; if (sx1 <= sx0) sx1 = sx0 + 1;
    int sy0 = oy + gy * s / SC_G, sy1 = oy + (gy + 1) * s / SC_G; if (sy1 <= sy0) sy1 = sy0 + 1;
    int acc = 0, num = 0;
    for (int sy = sy0; sy < sy1; sy++) for (int sx = sx0; sx < sx1; sx++) {
      num++;
      if (sx >= 0 && sx < IW && sy >= 0 && sy < IH && INK(sx, sy)) acc++;
    }
    c[gy * SC_G + gx] = (uint8_t)(acc * 255 / num);
  }
  { uint8_t t[SC_G * SC_G]; int mx = 1;
    for (int y = 0; y < SC_G; y++) for (int x = 0; x < SC_G; x++) {
      int sum = 0, n = 0;
      for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
        int xx = x + dx, yy = y + dy; if (xx < 0 || yy < 0 || xx >= SC_G || yy >= SC_G) continue;
        int wgt = (dx == 0 && dy == 0) ? 4 : (dx == 0 || dy == 0) ? 2 : 1; sum += c[yy * SC_G + xx] * wgt; n += wgt;
      }
      t[y * SC_G + x] = (uint8_t)(sum / n); if (t[y * SC_G + x] > mx) mx = t[y * SC_G + x];
    }
    for (int i = 0; i < SC_G * SC_G; i++) c[i] = (uint8_t)(t[i] * 255 / mx); }
  return true;
}

// One box's inside to a 16x16 grid (0..255 ink), the letter centred and scaled
// to fit with its shape kept. blank = almost no ink.
static void scCell(int k) {
  const ScBox& b = g_sc->box[k];
  int w = b.x1 - b.x0 + 1, h = b.y1 - b.y0 + 1;
  // The inside of the printed outline: from each side, walk in past the dark
  // border on the middle rows (or columns) and take the median, plus 1 px.
  auto inner = [&](int side) {
    int vals[64 * SC_S], n = 0;
    int a0 = side < 2 ? b.y0 + h / 4 : b.x0 + w / 4, a1 = side < 2 ? b.y1 - h / 4 : b.x1 - w / 4;
    for (int a = a0; a <= a1 && n < 64 * SC_S; a++) {
      int len = side < 2 ? w : h, t = 0;
      auto px = [&](int t) {
        int x = side == 0 ? b.x0 + t : side == 1 ? b.x1 - t : a;
        int y = side == 2 ? b.y0 + t : side == 3 ? b.y1 - t : a;
        return g_sc->bin[y * SC_W + x];
      };
      while (t < len / 3 && !px(t)) t++;   // outside, if the box edge is a little in
      while (t < len / 3 && px(t)) t++;    // the border
      vals[n++] = t;
    }
    for (int i = 1; i < n; i++) { int v = vals[i], j = i - 1; while (j >= 0 && vals[j] > v) { vals[j + 1] = vals[j]; j--; } vals[j + 1] = v; }
    return (n ? vals[n / 2] : 2 * SC_S) + SC_S;
  };
  int ix0 = b.x0 + inner(0), ix1 = b.x1 - inner(1), iy0 = b.y0 + inner(2), iy1 = b.y1 - inner(3);
  if (ix1 <= ix0 + 3 || iy1 <= iy0 + 3) { g_sc->blank[k] = true; memset(g_sc->cell[k], 0, SC_G * SC_G); return; }
  // Ink inside the box, judged against this box's own paper: the median of its
  // inside is the paper, and ink is clearly darker than that. A thin pen
  // stroke, softened by the lens, is only a little darker than the paper
  // around it, which the frame-wide threshold can miss.
  const int IW = ix1 - ix0 + 1, IH = iy1 - iy0 + 1;
  if (IW > 160 * SC_S || IH > 160 * SC_S) { g_sc->blank[k] = true; memset(g_sc->cell[k], 0, SC_G * SC_G); return; }
  // the inside smoothed 3x3 first (into ink[], reused below): sensor noise on
  // plain paper must not count as ink, or specks stretch the letter's outline
  uint8_t* sm = g_sc->sm;
  for (int y = 0; y < IH; y++) for (int x = 0; x < IW; x++) {
    int sum = 0, n = 0;
    for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
      int xx = x + dx, yy = y + dy; if (xx < 0 || yy < 0 || xx >= IW || yy >= IH) continue;
      sum += g_sc->gray[(iy0 + yy) * SC_W + ix0 + xx]; n++; }
    sm[y * IW + x] = (uint8_t)(sum / n);
  }
  // Ink = clearly darker than the paper right around it (the mean of a window
  // about a third of the box wide, kept inside the box). The light is far from
  // even across a real picture (bright centre, dim edges, the KEY's own
  // shadow), and a biro line is faint: one cut for the whole box turned dim
  // paper into ink. Measured on a KEY's own picture, 18 Dec 2026.
  { const int nn = IW * IH; const int R = IW / 6 > 4 ? IW / 6 : 4;
    uint32_t* I = g_sc->integ; const int W1 = IW + 1;   // the frame's integral image is done with by now: reuse it
    for (int x = 0; x <= IW; x++) I[x] = 0;
    for (int y = 1; y <= IH; y++) { uint32_t row = 0; I[y * W1] = 0;
      for (int x = 1; x <= IW; x++) { row += sm[(y - 1) * IW + x - 1]; I[y * W1 + x] = I[(y - 1) * W1 + x] + row; } }
    for (int y = 0; y < IH; y++) { int y0 = y - R < 0 ? 0 : y - R, y1 = y + R + 1 > IH ? IH : y + R + 1;
      for (int x = 0; x < IW; x++) { int x0 = x - R < 0 ? 0 : x - R, x1 = x + R + 1 > IW ? IW : x + R + 1;
        uint32_t sum = I[y1 * W1 + x1] - I[y0 * W1 + x1] - I[y1 * W1 + x0] + I[y0 * W1 + x0], n = (uint32_t)((x1 - x0) * (y1 - y0));
        g_sc->ink[y * IW + x] = (uint32_t)sm[y * IW + x] * n * 100 < sum * SC_INK_PCT; } }
    // a speck is not a stroke: ink with fewer than 2 ink neighbours goes
    for (int i = 0; i < nn; i++) sm[i] = g_sc->ink[i];
    for (int y = 0; y < IH; y++) for (int x = 0; x < IW; x++) if (sm[y * IW + x]) {
      int nb = 0;
      for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
        int xx = x + dx, yy = y + dy; if ((dx || dy) && xx >= 0 && yy >= 0 && xx < IW && yy < IH) nb += sm[yy * IW + xx]; }
      if (nb < 2) g_sc->ink[y * IW + x] = 0;
    }
    // The printed outline, softened by the lens, bleeds a few pixels into the
    // inside: ink joined to the inside's edge is the outline, not the letter.
    // Followed only within a band at the edge (an eighth of the box), so a
    // letter that runs to the line loses its tip there and nothing more.
    const int band = IW / 8 > 2 ? IW / 8 : 2; int32_t* st = g_sc->stack; int sp = 0;
    auto inBand = [&](int x, int y) { return x < band || y < band || x >= IW - band || y >= IH - band; };
    for (int y = 0; y < IH; y++) for (int x = 0; x < IW; x++)
      if ((x == 0 || y == 0 || x == IW - 1 || y == IH - 1) && g_sc->ink[y * IW + x]) { g_sc->ink[y * IW + x] = 0; st[sp++] = y * IW + x; }
    while (sp) { int q = st[--sp], x = q % IW, y = q / IW;
      for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
        int xx = x + dx, yy = y + dy; if (xx < 0 || yy < 0 || xx >= IW || yy >= IH || !inBand(xx, yy)) continue;
        if (g_sc->ink[yy * IW + xx]) { g_sc->ink[yy * IW + xx] = 0; st[sp++] = yy * IW + xx; } } }
  }
  g_sc->blank[k] = !scNorm(g_sc->ink, IW, IH, g_sc->cell[k]);
}

// Distance between a cell and a sample: sum |a-b|, best over shifts of -1..1.
// The letter reader: a small network trained on NIST's handwritten capital
// letters (seed_card_net.h, made by harness/seed_card/train_letters.py), so the
// owner teaches the KEY nothing. 16x16 cell -> 26 scores; about 110,000
// multiplies a letter.
#include <math.h>
#include "seed_card_net.h"
static void scConv(const float* in, int ch, int n, const int8_t* w, float ws, const int8_t* b, float bs, int och, float* out) {
  // 3x3, same size, ReLU, then 2x2 max pool: out is och x n/2 x n/2
  const int h = n / 2;
  for (int o = 0; o < och; o++) {
    const int8_t* wo = w + o * ch * 9;
    for (int py = 0; py < h; py++) for (int px = 0; px < h; px++) {
      float best = 0;   // ReLU floor
      for (int dy = 0; dy < 2; dy++) for (int dx = 0; dx < 2; dx++) {
        int y = py * 2 + dy, x = px * 2 + dx; float acc = 0;
        for (int c = 0; c < ch; c++) {
          const float* ic = in + c * n * n; const int8_t* wc = wo + c * 9;
          for (int ky = -1; ky <= 1; ky++) { int yy = y + ky; if (yy < 0 || yy >= n) continue;
            for (int kx = -1; kx <= 1; kx++) { int xx = x + kx; if (xx < 0 || xx >= n) continue;
              acc += ic[yy * n + xx] * wc[(ky + 1) * 3 + kx + 1]; } }
        }
        acc = acc * ws + b[o] * bs;
        if (acc > best) best = acc;
      }
      out[o * h * h + py * h + px] = best;
    }
  }
}
// cost[L] = -ln(chance the box holds letter L) x 1000, at most 12000
static void scNet(const uint8_t* cell, float* logit) {
  float *a0 = g_sc->n0, *a1 = g_sc->n1, *a2 = g_sc->n2, *a3 = g_sc->n3;
  for (int i = 0; i < SC_G * SC_G; i++) a0[i] = cell[i] / 255.0f;
  scConv(a0, 1, 16, SCN_C1W, SCN_C1W_S, SCN_C1B, SCN_C1B_S, 12, a1);
  scConv(a1, 12, 8, SCN_C2W, SCN_C2W_S, SCN_C2B, SCN_C2B_S, 24, a2);
  for (int o = 0; o < 64; o++) { float acc = 0; const int8_t* w = SCN_F1W + o * 384; for (int i = 0; i < 384; i++) acc += a2[i] * w[i];
    acc = acc * SCN_F1W_S + SCN_F1B[o] * SCN_F1B_S; a3[o] = acc > 0 ? acc : 0; }
  for (int o = 0; o < 26; o++) { float acc = 0; const int8_t* w = SCN_F2W + o * 64; for (int i = 0; i < 64; i++) acc += a3[i] * w[i];
    logit[o] = acc * SCN_F2W_S + SCN_F2B[o] * SCN_F2B_S; }
}
static void scLetterCosts(int k, uint32_t* cost) {
  float lg[26]; scNet(g_sc->cell[k], lg);
  float mx = lg[0]; for (int i = 1; i < 26; i++) if (lg[i] > mx) mx = lg[i];
  float sum = 0; for (int i = 0; i < 26; i++) sum += expf(lg[i] - mx);
  float lse = mx + logf(sum);
  for (int i = 0; i < 26; i++) { float c = (lse - lg[i]) * 1000.0f; cost[i] = c > 12000 ? 12000 : (uint32_t)c; }
}

static bool scChecksum(const int16_t* idx, int n) {
  uint8_t bits[33] = {0}; int nb = n * 11;
  for (int i = 0; i < n; i++) for (int b = 0; b < 11; b++) if (idx[i] >> (10 - b) & 1) { int at = i * 11 + b; bits[at / 8] |= 0x80 >> (at % 8); }
  int ent = nb * 32 / 33, cs = nb - ent;
  uint8_t h[32]; mbedtls_sha256(bits, ent / 8, h, 0);
  for (int b = 0; b < cs; b++) {
    int want = h[b / 8] >> (7 - b % 8) & 1, at = ent + b, got = bits[at / 8] >> (7 - at % 8) & 1;
    if (want != got) return false;
  }
  return true;
}

// Pick the word for row r from cells 4r..4r+3.
static void scPickWord(int row, int base) {
  // A box read as empty where the word has a letter costs SC_MISS (the same
  // for every letter, so the other boxes decide); ink in box 4 of a 3-letter
  // word, or an empty box 4 in a longer word, costs the same.
  const uint32_t SC_MISS = 9000;
  uint32_t d[4][27];
  for (int c = 0; c < 4; c++) {
    if (g_sc->blank[base + c]) for (int L = 0; L < 26; L++) d[c][L] = SC_MISS;
    else scLetterCosts(base + c, d[c]);
  }
  uint32_t top[5]; int16_t ti[5]; for (int i = 0; i < 5; i++) { top[i] = 0xFFFFFFFF; ti[i] = -1; }   // best first
  for (int w = 0; w < 2048; w++) {
    const char* s = BIP39_WORDS[w]; int len = strlen(s); uint32_t sc = 0;
    for (int c = 0; c < 4; c++) {
      if (c < len) sc += d[c][s[c] - 'a'];
      else sc += g_sc->blank[base + c] ? 0 : SC_MISS;   // a 3-letter word: box 4 must be empty
    }

    for (int i = 0; i < 5; i++) if (sc < top[i]) { for (int j = 4; j > i; j--) { top[j] = top[j - 1]; ti[j] = ti[j - 1]; } top[i] = sc; ti[i] = (int16_t)w; break; }
  }
  const uint32_t best = top[0], second = top[1];
  g_sc->words[row] = ti[0];
  for (int i = 0; i < 4; i++) { g_sc->alt[row][i] = ti[i + 1]; g_sc->altD[row][i] = (uint16_t)(top[i + 1] - best > 65535 ? 65535 : top[i + 1] - best); }
  for (int c = 0; c < 4; c++) {
    int bl = 0; for (int L = 1; L < 26; L++) if (d[c][L] < d[c][bl]) bl = L;
    g_sc->reads[row][c] = g_sc->blank[base + c] ? '_' : (char)('A' + bl);
  }
  g_sc->reads[row][4] = 0;
  g_sc->margin[row] = (uint16_t)(second - best > 65535 ? 65535 : second - best);
  if (!g_scReal) LOG_BOOT("[SEEDCARD] row %d: margin %u\n", row + 1, (unsigned)g_sc->margin[row]);   // never the word
}

// The boxes must form the part's layout exactly: `rows` rows of `per[r]` boxes.
// A box from the next part at the frame's edge, or a missing one, fails it.
static bool scLayoutOk(int rows, const int* per) {
  if (g_sc->nrows != rows) return false;
  for (int r = 0; r < rows; r++) if (g_sc->rowN[r] != per[r]) return false;
  return true;
}

// The check word: the first 11 bits of SHA-256 over this tag and the six words'
// 11-bit places in the word list, packed from the top bit into 9 bytes (the last
// 6 bits zero). It catches a misread or miswritten word 2047 times in 2048. It is
// worked out from the other six, so it adds nothing to guess.
static int scCheckWord(const int16_t* idx) {
  static const char TAG[] = "FAVILLA-PASSPHRASE-V1";
  uint8_t m[sizeof TAG - 1 + 9], h[32]; memcpy(m, TAG, sizeof TAG - 1); uint8_t* p = m + sizeof TAG - 1; memset(p, 0, 9);
  for (int i = 0; i < 6; i++) for (int b = 0; b < 11; b++) if (idx[i] >> (10 - b) & 1) { const int at = i * 11 + b; p[at / 8] |= 0x80 >> (at % 8); }
  mbedtls_sha256(m, sizeof m, h, 0);
  const int w = h[0] << 3 | h[1] >> 5;
  volatile uint8_t* v = m; for (size_t i = 0; i < sizeof m; i++) v[i] = 0;
  v = h; for (size_t i = 0; i < sizeof h; i++) v[i] = 0;
  return w;
}

// Nothing to read a word from: a word has at least 3 letters, so a row with two
// or more empty boxes was left blank, or its pen did not show.
static bool scRowEmpty(int base) { int n = 0; for (int c = 0; c < 4; c++) n += g_sc->blank[base + c]; return n >= 2; }

// A passphrase card whose check word does not fit: one word may be a near thing
// between two (an O that could be a D). Take the closest other reading of one word
// that makes it fit, and mark that word as not sure. Only readings nearly as good as
// the best are looked at: a letter plainly written wrong is not explained away.
#ifndef SC_NEAR
#define SC_NEAR 3000   // as the "not sure" mark: 400 drawn cards, 382 right at first and 400 after this, none wrongly changed
#endif
static bool scFixByCheck() {
  int16_t w[7]; for (int i = 0; i < 7; i++) { w[i] = g_sc->words[i]; if (w[i] < 0 || scRowEmpty(i * 4)) return false; }
  if (scCheckWord(w) == w[6]) return true;
  int row = -1, pick = -1; uint16_t d = SC_NEAR;
  for (int r = 0; r < 7; r++) for (int k = 0; k < 4; k++) {
    if (g_sc->alt[r][k] < 0 || g_sc->altD[r][k] >= d) continue;
    const int16_t keep = w[r]; w[r] = g_sc->alt[r][k];
    if (scCheckWord(w) == w[6]) { row = r; pick = k; d = g_sc->altD[r][k]; }
    w[r] = keep;
  }
  memset(w, 0, sizeof w);
  if (row < 0) return false;
  g_sc->words[row] = g_sc->alt[row][pick]; g_sc->margin[row] = 0;
  return true;
}

// The passphrase a card's words make: the full words in small letters, one
// space between, nothing before or after. That exact text is the passphrase,
// here and in any other wallet. Empty and false if a word is missing or it does
// not fit.
static bool scJoin(const int16_t* idx, int n, char* out, size_t cap) {
  size_t at = 0; if (!cap) return false; out[0] = 0;
  for (int i = 0; i < n; i++) {
    const size_t len = idx[i] >= 0 && idx[i] < 2048 ? strlen(BIP39_WORDS[idx[i]]) : 0;
    if (!len || at + (i ? 1 : 0) + len + 1 > cap) { memset(out, 0, cap); return false; }
    if (i) out[at++] = ' ';
    memcpy(out + at, BIP39_WORDS[idx[i]], len); at += len; out[at] = 0;
  }
  return n > 0;
}
