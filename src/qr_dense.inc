/* qr_dense.inc - Favilla, 1 Jan 2027: reading the cells of a dense code. Part of identify.c.
 *
 * read_cell compares a cell with its eight neighbours only. Where all nine are one colour (and a code of 69 by 69 has
 * dozens of such places) that is a toss of a coin. Here the middle of every cell is measured first, between the pixels
 * and not at the nearest one; then a cell is dark or light against the dark and the light cells of the 11 by 11 around
 * it. What the lens has smeared from the four next to it can be taken back out (sharp). And the grid is laid anew, by the
 * marks every code has (qx_locate). quirc_extract_try gives the next of these readings; the caller goes on until
 * one decodes. The code's own error correction says which is right: a wrong reading does not decode.
 * harness/qr_dense holds the numbers. */
#define QX_MAX 177
static uint8_t *g_qx = NULL;      /* the cells' greys */
static int32_t *g_qxi = NULL;     /* sums over the cells above and left: of the greys, of the light ones, and how many those are */
static int qx_ready(void)
{
  if (!g_qx) g_qx = (uint8_t *)ps_malloc(QX_MAX * QX_MAX);
  if (!g_qxi) g_qxi = (int32_t *)ps_malloc(3 * (QX_MAX + 1) * (QX_MAX + 1) * sizeof(int32_t));
  return g_qx && g_qxi;
}
static int qx_grey(const struct quirc *q, const float *c, float u, float v)   /* -1 off the picture */
{
  const float den = c[6] * u + c[7] * v + 1.0f;
  const float x = (c[0] * u + c[1] * v + c[2]) / den, y = (c[3] * u + c[4] * v + c[5]) / den;
  if (!(x >= 0.0f && y >= 0.0f && x < q->w - 1 && y < q->h - 1)) return -1;
  const int xi = (int)x, yi = (int)y, fx = (int)((x - xi) * 16.0f), fy = (int)((y - yi) * 16.0f);
  const uint8_t *p = g_qgray + yi * q->w + xi;
  return ((p[0] * (16 - fx) + p[1] * fx) * (16 - fy) + (p[q->w] * (16 - fx) + p[q->w + 1] * fx) * fy) >> 8;
}
/* What every code of a size must have, whatever it says: the alignment marks, the dotted lines between the corners and the
 * corners themselves. The score is how much lighter their light cells are than their dark ones, a mark at a time. */
static int qx_ring(const struct quirc *q, const float *c, int cx, int cy, int r)   /* sum of the ring of cells at distance r */
{
  int i, s = 0;
  if (!r) return qx_grey(q, c, cx + 0.5f, cy + 0.5f);
  for (i = -r; i < r; i++)
    s += qx_grey(q, c, cx + i + 0.5f, cy - r + 0.5f) + qx_grey(q, c, cx + r + 0.5f, cy + i + 0.5f) +
         qx_grey(q, c, cx - i + 0.5f, cy + r + 0.5f) + qx_grey(q, c, cx - r + 0.5f, cy - i + 0.5f);
  return s;
}
static int qx_marks(const struct quirc *q, const float *c, int n)
{
  const struct quirc_version_info *ver = &quirc_version_db[(n - 17) / 4];
  int s = 0, k = 0, a, b;
  while (k < QUIRC_MAX_ALIGNMENT && ver->apat[k]) k++;
  for (a = 0; a < k; a++)
    for (b = 0; b < k; b++)
    {
      if ((!a && !b) || (!a && b == k - 1) || (a == k - 1 && !b)) continue;      /* under a corner */
      s += qx_ring(q, c, ver->apat[b], ver->apat[a], 1) / 8 - (qx_ring(q, c, ver->apat[b], ver->apat[a], 2) + qx_ring(q, c, ver->apat[b], ver->apat[a], 0)) / 17;
    }
  return s;
}
static int qx_dots(const struct quirc *q, const float *c, int n)
{
  int i, s = 0;
  for (i = 8; i < n - 8; i++)
  {
    const int g = qx_grey(q, c, i + 0.5f, 6.5f) + qx_grey(q, c, 6.5f, i + 0.5f);
    s += i & 1 ? g : -g;
  }
  return s / (n - 16);      /* already for both lines: a mark's worth of light minus dark */
}
static int qx_corners(const struct quirc *q, const float *c, int n)
{
  const int at[3][2] = { { 3, 3 }, { n - 4, 3 }, { 3, n - 4 } };
  int i, s = 0;
  for (i = 0; i < 3; i++)
    s += qx_ring(q, c, at[i][0], at[i][1], 2) / 16 - (qx_ring(q, c, at[i][0], at[i][1], 1) + qx_ring(q, c, at[i][0], at[i][1], 3)) / 32;
  return s;
}
static int qx_score(const struct quirc *q, const float *c, int n) { return qx_marks(q, c, n) + 2 * qx_dots(q, c, n) + qx_corners(q, c, n); }
/* Where the grid lies. The three corners are known to about a pixel; the fourth is not there to see, and a guess at it (or a
 * mark taken for another) puts the far cells several places off as soon as the code is held at an angle. First the size,
 * by the dotted lines, which hang on the three corners; then the fourth corner, tried over a square a quarter of the code
 * wide; then all eight numbers a little. */
static int qx_locate(const struct quirc *q, struct quirc_grid *qr)
{
  const struct quirc_point *p0 = &q->capstones[qr->caps[1]].corners[0], *p1 = &q->capstones[qr->caps[2]].corners[0], *p3 = &q->capstones[qr->caps[0]].corners[0];
  struct quirc_point rect[4];
  float c[8], adj[8];
  int n, d, best = -1000000, size = 0, i, pass, x, y, bx = 0, by = 0;
  rect[0] = *p0; rect[1] = *p1; rect[3] = *p3;
  rect[2].x = p1->x + p3->x - p0->x; rect[2].y = p1->y + p3->y - p0->y;
  for (d = -12; d <= 12; d += 4)
  {
    n = qr->grid_size + d;
    if (n < 21 || n > QX_MAX) continue;
    perspective_setup(c, rect, n - 7, n - 7);
    const int s = qx_dots(q, c, n);
    if (s > best) { best = s; size = n; }
  }
  if (!size) return 0;
  n = size;
  if (n > 21)
  {
    const float side = (fabsf((float)(p1->x - p0->x)) + fabsf((float)(p1->y - p0->y)) + fabsf((float)(p3->x - p0->x)) + fabsf((float)(p3->y - p0->y))) / 2;
    const int reach = (int)(side / 8), x0 = rect[2].x, y0 = rect[2].y;
    int st = (int)(side / n * 0.6f); if (st < 1) st = 1;
    best = -1000000;
    for (y = -reach; y <= reach; y += st)
      for (x = -reach; x <= reach; x += st)
      {
        rect[2].x = x0 + x; rect[2].y = y0 + y;
        perspective_setup(c, rect, n - 7, n - 7);
        const int s = qx_marks(q, c, n);
        if (s > best) { best = s; bx = x; by = y; }
      }
    rect[2].x = x0 + bx; rect[2].y = y0 + by;
  }
  perspective_setup(c, rect, n - 7, n - 7);
  {
    const float cell = fabsf(c[0]) + fabsf(c[1]), far = (float)n;
    adj[2] = adj[5] = cell * 0.5f;
    adj[0] = adj[1] = adj[3] = adj[4] = cell * 0.5f / far;
    adj[6] = adj[7] = 0.5f / (far * far);
  }
  best = qx_score(q, c, n);
  for (pass = 0; pass < 5; pass++)
  {
    for (i = 0; i < 16; i++)
    {
      const int j = i >> 1;
      const float old = c[j];
      c[j] = old + (i & 1 ? adj[j] : -adj[j]);
      const int s = qx_score(q, c, n);
      if (s > best) best = s; else c[j] = old;
    }
    for (i = 0; i < 8; i++) adj[i] *= 0.6f;
  }
  qr->grid_size = n;
  memcpy(qr->c, c, sizeof c);
  return 1;
}
static int32_t qx_box(const int32_t *t, int x0, int y0, int x1, int y1)
{
  const int w = QX_MAX + 1;
  return t[y1 * w + x1] - t[y0 * w + x1] - t[y1 * w + x0] + t[y0 * w + x0];
}
static int qx_sharp(int x, int y, int n, int sharp)
{
  const uint8_t *p = g_qx + y * n + x;
  if (!sharp) return *p;
  return *p + sharp * (4 * *p - p[x ? -1 : 0] - p[x < n - 1 ? 1 : 0] - p[y ? -n : 0] - p[y < n - 1 ? n : 0]) / 32;
}
static int qx_read(const struct quirc *q, const float *c, int n, int sharp, uint8_t *bitmap)
{
  const int w = QX_MAX + 1, R = 5;
  int32_t *all = g_qxi, *hi = g_qxi + w * w, *cnt = hi + w * w;
  int x, y, pass;
  for (y = 0; y < n; y++)
    for (x = 0; x < n; x++)
    {
      const int g = qx_grey(q, c, x + 0.5f, y + 0.5f);
      if (g < 0) return 0;
      g_qx[y * n + x] = (uint8_t)g;
    }
  for (pass = 0; pass < 2; pass++)
  {
    int32_t *t = pass ? hi : all;
    memset(t, 0, w * sizeof(int32_t));
    if (pass) memset(cnt, 0, w * sizeof(int32_t));
    for (y = 0; y < n; y++)
    {
      int32_t row = 0, rc = 0;
      t[(y + 1) * w] = 0;
      if (pass) cnt[(y + 1) * w] = 0;
      for (x = 0; x < n; x++)
      {
        const int v = qx_sharp(x, y, n, sharp);
        if (!pass) row += v;
        else
        {
          const int x0 = x > R ? x - R : 0, y0 = y > R ? y - R : 0, x1 = x + R + 1 < n ? x + R + 1 : n, y1 = y + R + 1 < n ? y + R + 1 : n;
          if (v * (x1 - x0) * (y1 - y0) > qx_box(all, x0, y0, x1, y1)) { row += v; rc++; }
          cnt[(y + 1) * w + x + 1] = cnt[y * w + x + 1] + rc;
        }
        t[(y + 1) * w + x + 1] = t[y * w + x + 1] + row;
      }
    }
  }
  for (y = 0; y < n; y++)
    for (x = 0; x < n; x++)
    {
      const int x0 = x > R ? x - R : 0, y0 = y > R ? y - R : 0, x1 = x + R + 1 < n ? x + R + 1 : n, y1 = y + R + 1 < n ? y + R + 1 : n;
      const int area = (x1 - x0) * (y1 - y0), k = qx_box(cnt, x0, y0, x1, y1);
      const int32_t h = qx_box(hi, x0, y0, x1, y1), a = qx_box(all, x0, y0, x1, y1);
      const int mid = k > 0 && k < area ? (h / k + (a - h) / (area - k)) / 2 : a / area;
      if (qx_sharp(x, y, n, sharp) < mid) { const int i = y * n + x; bitmap[i >> 3] |= 1 << (i & 7); }
    }
  return 1;
}
/* Reading number t, from 0. Returns 0 when there are no more. 0 is quirc_extract's own. */
int quirc_extract_try(struct quirc *q, int index, struct quirc_code *code, int t)
{
  static const uint8_t SHARP[] = { 0, 4, 8 };
  struct quirc_grid *qr;
  if (index < 0 || index >= q->num_grids) return 0;
  if (t == 0) { quirc_extract(q, index, code); return 1; }
  if (t > 3 || !g_qgray || g_qgray_w != q->w || g_qgray_h != q->h || !qx_ready()) return 0;
  qr = &q->grids[index];
  if (qr->grid_size < 21 || qr->grid_size > QX_MAX) return 0;
  if (t == 1 && !qx_locate(q, qr)) return 0;
  memset(code, 0, sizeof *code);
  perspective_map(qr->c, 0.0, 0.0, &code->corners[0]);
  perspective_map(qr->c, qr->grid_size, 0.0, &code->corners[1]);
  perspective_map(qr->c, qr->grid_size, qr->grid_size, &code->corners[2]);
  perspective_map(qr->c, 0.0, qr->grid_size, &code->corners[3]);
  code->size = qr->grid_size;
  return qx_read(q, qr->c, qr->grid_size, SHARP[t - 1], code->cell_bitmap);
}
/* What to do with a picture in which quirc_extract's own reading did not decode, one thing and no more (11kh: all of them
 * on every picture took up to 4 s on the bench). size: the biggest code seen, 0 none; misses: pictures in a row with a
 * code in view and not read. 1 = the grid anew (try 1) in this picture; 2 = the same at twice the size; 0 = the next
 * picture, please. Measured (harness/qr_dense): for a dense code twice the size reads nearly all that either way does;
 * for the others the picture as it is does. Sharpening (tries 2 and 3) added 1 picture in 480, so the scan leaves it out. */
int quirc_plan(int size, int corners, int misses)
{
  if (!size && corners < 2) return 0;
  if (!size || size >= 45) return misses < 2 || (misses & 1) ? 2 : 0;
  return misses % 3 == 2 ? 2 : 1;
}
/* The corners seen in the last picture: two or more and there is a code in view, read or not. */
int quirc_corners_seen(const struct quirc *q) { return q->num_capstones; }
/* The picture q1 was last given, at twice the size, into q2 (resized to twice q1 by the caller; then quirc_end(q2)). A code
 * whose cells are under three pixels loses its corners and its edges to whole pixels; between them they are still there.
 * 0: no picture kept, or q2 is the wrong size. */
int quirc_begin_double(const struct quirc *q1, struct quirc *q2)
{
  const int w = q1->w, h = q1->h;
  int x, y, w2, h2;
  uint8_t *b;
  if (!g_qgray || g_qgray_w != w || g_qgray_h != h || q2->w != 2 * w || q2->h != 2 * h) return 0;
  b = quirc_begin(q2, &w2, &h2);
  if (!b) return 0;
  for (y = 0; y < 2 * h; y++)
  {
    const int Y = y ? 2 * y - 1 : 0, y0 = Y >> 2, fy = Y & 3;
    const uint8_t *p = g_qgray + y0 * w, *r = y0 + 1 < h ? p + w : p;
    for (x = 0; x < 2 * w; x++)
    {
      const int X = x ? 2 * x - 1 : 0, x0 = X >> 2, fx = X & 3, x1 = x0 + 1 < w ? x0 + 1 : x0;
      *b++ = (uint8_t)(((p[x0] * (4 - fx) + p[x1] * fx) * (4 - fy) + (r[x0] * (4 - fx) + r[x1] * fx) * fy) >> 4);
    }
  }
  return 1;
}
void quirc_forget(void)
{
  if (g_qgray) memset(g_qgray, 0, g_qgray_cap);
  if (g_qx) memset(g_qx, 0, QX_MAX * QX_MAX);
  g_qgray_w = g_qgray_h = 0;
}
