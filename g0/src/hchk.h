/* =============================================================================
 * hchk.h: the breach check's hashes stay on the G0 (15 Dec 2026, the owner)
 * =============================================================================
 * Have I Been Pwned is asked by the first 5 hex digits (20 bits) of a password's
 * SHA-1 and answers with every leaked hash in that bucket. Until now the ESP32
 * opened the record, hashed it and kept the full hash in RAM for the match. Now
 * VAULT op HASH (vault_glue.inc) opens the record on the G0, which keeps the
 * full hash here and gives the ESP32 only the 20-bit prefix, the strength
 * (1..3, the ESP32's own rule) and whether another slot shares the password.
 * VAULT op MATCH takes the bucket in parts as the phone packs it (18 bytes a
 * suffix) and answers only after the last part, once per HASH: a slot is armed
 * by its HASH (which counts as an OPEN) and disarmed by the verdict, so the
 * match is never a guessing oracle beyond one bucket per counted open, and no
 * part gets an answer of its own. A bucket under HC_MIN_BUCKET in all gets no
 * verdict. The table is RAM only and is wiped with the door secrets (lock,
 * sleep deep, wipe).
 * ========================================================================== */
#pragma once
#include <stdint.h>
#include <string.h>
#define HC_SLOTS      400      /* RK_MAX on the ESP32 */
#define HC_MIN_BUCKET 100      /* RK_HEALTH_MIN_BUCKET */
#define HC_NONE       0xFFFFu
typedef struct { uint8_t h[20]; uint8_t on, armed, hit, late; } hc_ent;   /* late: armed while its prefix's bucket was part-way in (16 Dec 2026) */
static hc_ent   g_hc[HC_SLOTS];
static uint8_t  g_hc_pfx[3], g_hc_open = 0;
static uint32_t g_hc_seen = 0;

static void hc_wipe(void) { secure_wipe(g_hc, sizeof g_hc); g_hc_open = 0; g_hc_seen = 0; }
/* The ESP32's strength rule (src/pk_records.cpp strengthOf): 1 weak, 2 fair, 3 strong. */
static uint8_t hc_strength(const uint8_t *pw, size_t n) {
    uint8_t lo = 0, up = 0, di = 0, sy = 0;
    for (size_t i = 0; i < n; i++) { uint8_t c = pw[i]; if (c >= 'a' && c <= 'z') lo = 1; else if (c >= 'A' && c <= 'Z') up = 1; else if (c >= '0' && c <= '9') di = 1; else sy = 1; }
    const int cls = lo + up + di + sy;
    if (!n) return 0;
    if (n < 10 || cls < 2) return 1;
    if (n >= 20 || (n >= 16 && cls >= 3) || (n >= 14 && cls == 4)) return 3;
    return 2;
}
static int hc_pfx_is(const uint8_t *h, const uint8_t *p)   /* the first 20 bits */ { return h[0] == p[0] && h[1] == p[1] && (h[2] & 0xF0) == (p[2] & 0xF0); }
/* Keep slot's hash and arm it. Out: prefix 3 (low nibble 0) || another slot with the same password (2 BE, HC_NONE). */
static int hc_put(uint16_t slot, const uint8_t h[20], uint8_t out[5]) {
    if (slot >= HC_SLOTS) return -1;
    uint16_t same = HC_NONE;
    for (uint16_t i = 0; i < HC_SLOTS; i++) if (i != slot && g_hc[i].on && !memcmp(g_hc[i].h, h, 20)) { same = i; break; }
    memcpy(g_hc[slot].h, h, 20); g_hc[slot].on = 1; g_hc[slot].armed = 1; g_hc[slot].hit = 0;
    g_hc[slot].late = (uint8_t)(g_hc_open && hc_pfx_is(g_hc_pfx, h));   /* it missed the parts already in: no verdict from this bucket */
    out[0] = h[0]; out[1] = h[1]; out[2] = (uint8_t)(h[2] & 0xF0); out[3] = (uint8_t)(same >> 8); out[4] = (uint8_t)same;
    return 0;
}
/* A part of a bucket: last (0/1), the prefix, k suffixes of w bytes (18 = the whole suffix; v32:
 * HC_SHORT = its first 5 bytes, 40 bits. Every leaked hash still hits; a password that was never
 * leaked is called breached by chance once in about 500 million buckets of 2,000). Returns 0 for a part, -1 for a
 * bucket too small (no verdict, the slots disarmed), else on the last part writes slot (2 BE) ||
 * breached (1) for every armed slot with that prefix (at most cap/3) and returns how many. */
#define HC_SHORT 5u
static int hc_match(int last, const uint8_t p[3], const uint8_t *suf, size_t k, size_t w, uint8_t *out, size_t cap) {
    if (!g_hc_open || !hc_pfx_is(g_hc_pfx, p)) {   /* a new bucket (an abandoned one forgets its hits) */
        for (uint16_t i = 0; i < HC_SLOTS; i++) { g_hc[i].hit = 0; g_hc[i].late = 0; }
        g_hc_pfx[0] = p[0]; g_hc_pfx[1] = p[1]; g_hc_pfx[2] = (uint8_t)(p[2] & 0xF0); g_hc_seen = 0; g_hc_open = 1;
    }
    g_hc_seen += (uint32_t)k;
    for (uint16_t i = 0; i < HC_SLOTS; i++) {
        hc_ent *e = &g_hc[i];
        if (!e->on || !e->armed || e->hit || !hc_pfx_is(e->h, p)) continue;
        uint8_t mine[18]; mine[0] = (uint8_t)((e->h[2] & 0x0F) << 4 | (e->h[3] >> 4));
        for (int j = 1; j < 17; j++) mine[j] = (uint8_t)((e->h[j + 2] & 0x0F) << 4 | (e->h[j + 3] >> 4));
        mine[17] = (uint8_t)((e->h[19] & 0x0F) << 4);
        for (size_t t = 0; t < k && !e->hit; t++) if (!memcmp(suf + w * t, mine, w)) e->hit = 1;
        secure_wipe(mine, sizeof mine);
    }
    if (!last) return 0;
    g_hc_open = 0;
    const int small = g_hc_seen < HC_MIN_BUCKET;
    int n = 0;
    for (uint16_t i = 0; i < HC_SLOTS; i++) {
        hc_ent *e = &g_hc[i];
        if (!e->on || !e->armed || !hc_pfx_is(e->h, p)) continue;
        if (e->late) { e->late = 0; e->hit = 0; continue; }   /* stays armed for the next bucket */
        if (!small && (size_t)(3 * (n + 1)) <= cap) { out[3 * n] = (uint8_t)(i >> 8); out[3 * n + 1] = (uint8_t)i; out[3 * n + 2] = e->hit; n++; }
        e->armed = 0; e->hit = 0;
    }
    return small ? -1 : n;
}
