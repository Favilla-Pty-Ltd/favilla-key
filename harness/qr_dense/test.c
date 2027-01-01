/* Reads a file of pictures as the KEY's scan does: as it is, with the grid laid anew, then at twice the size.
 * ./t pictures.bin [old]     old: as before 11kf. Without a file: junk, which must neither read nor crash. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "quirc.h"
#include "lifo.h"
volatile int g_robustCellLive = 0;
void *ps_malloc(size_t n) { return malloc(n); }
size_t heap_caps_get_largest_free_block(unsigned c) { (void)c; return 1000000; }
/* as src/openmv/collections.c: 255 bytes of it */
void lifo_alloc_all(lifo_t *q, size_t *c, size_t s) { q->data = malloc(255); q->item_size = s; q->capacity = *c = 255 / s; q->len = 0; }
unsigned lifo_size(const lifo_t *q) { return q->len; }
void lifo_free(lifo_t *q) { free(q->data); }
int lifo_enqueue(lifo_t *q, void *i) { if (q->len >= q->capacity) return 0; memcpy((char *)q->data + q->len++ * q->item_size, i, q->item_size); return 1; }
int lifo_dequeue(lifo_t *q, void *i) { if (!q->len) return 0; q->len--; if (i) memcpy(i, (char *)q->data + q->len * q->item_size, q->item_size); return 1; }
static struct quirc *q1, *q2; static struct quirc_code C; static struct quirc_data D;
static int look(const unsigned char *p, int w, int h, int old, int *found) {
  struct quirc *q = q1; memcpy(quirc_begin(q, 0, 0), p, w * h); quirc_end(q); *found = quirc_count(q) > 0;
  int size = 0;
  for (int i = 0; i < quirc_count(q); i++) { if (!quirc_extract_try(q, i, &C, 0)) continue; if (C.size > size) size = C.size; if (quirc_decode(&C, &D) == QUIRC_SUCCESS) return 1; }
  const int plan = old ? 0 : quirc_plan(size, quirc_corners_seen(q), 0);      /* as scan.inc, on the first picture of a code */
  if (!plan) return 0;
  if (plan == 2) { if (!quirc_begin_double(q1, q2)) return 0; q = q2; quirc_end(q); }
  for (int i = 0; i < quirc_count(q) && i < 2; i++) if (quirc_extract_try(q, i, &C, 1) && quirc_decode(&C, &D) == QUIRC_SUCCESS) return 1 + plan;
  return 0;
}
int main(int c, char **v) {
  int w = 320, h = 240, n = 400, ok = 0, seen = 0, f0; FILE *f = c > 1 ? fopen(v[1], "rb") : 0; const int old = c > 2;
  if (f && (fread(&n, 4, 1, f) != 1 || fread(&w, 4, 1, f) != 1 || fread(&h, 4, 1, f) != 1)) return 2;
  unsigned char *p = malloc(w * h); q1 = quirc_new(); q2 = quirc_new(); quirc_resize(q1, w, h); quirc_resize(q2, 2 * w, 2 * h); srand(7);
  for (int i = 0; i < n; i++) {
    if (f) { if (fread(p, 1, w * h, f) != (size_t)w * h) return 2; }
    else {   /* junk: cells of a random size, with corner marks here and there, some off the edge */
      const int s = 1 + rand() % 9; for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) { srand((y / s) * 401 + x / s + i * 7919); p[y * w + x] = rand() % 2 ? 200 : 30; } srand(i * 31 + 1);
      for (int k = rand() % 9; k > 0; k--) { const int u = 1 + rand() % 8, X = rand() % (w + 40) - 20, Y = rand() % (h + 40) - 20; for (int y = -1; y < 8; y++) for (int x = -1; x < 8; x++) { const int d = x < 0 || y < 0 || x > 6 || y > 6 ? 0 : x == 0 || y == 0 || x == 6 || y == 6 || (x > 1 && x < 5 && y > 1 && y < 5); for (int a = 0; a < u; a++) for (int b = 0; b < u; b++) { const int yy = Y + y * u + a, xx = X + x * u + b; if (xx >= 0 && yy >= 0 && xx < w && yy < h) p[yy * w + xx] = d ? 20 : 220; } } }
    }
    ok += look(p, w, h, old, &f0) > 0; seen += f0;
  }
  printf("%d of %d read, %d found at first\n", ok, n, seen); quirc_forget();
  return f ? 0 : ok != 0;
}
