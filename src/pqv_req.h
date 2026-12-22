/* =============================================================================
 * pqv_req.h: the vault spend request as the phone sends it (FVPS v2), checked
 * on the ESP32 before anything is shown (test image only; docs/PQSB_SPLIT.md)
 * =============================================================================
 * 6 Dec 2026, audit finding F1. The G0 cannot see the chain, so FVPS v1 carried
 * the deposit's amount on trust. BIP-143 digests commit to the amount, the txid
 * does not: a wrong amount showed a wrong fee and gave a second set of openings
 * for the same txid. Now the phone sends the deposit transaction with the
 * request, and this check proves it (the same check as PSBT signing, #57):
 *
 * FVPS v2 = FVPS v1 with version byte 2 | prev_tx_len u16 LE | prev_tx
 *   prev_tx: the deposit transaction, network serialisation (witness or not)
 *
 * Accepted only when prev_tx hashes to the request's prev txid, its output
 * `vout` is P2WSH paying the request's program, and that output's value is the
 * request's amount. The request is then turned into v1 in place (version 1,
 * the transaction cut off) and only that goes to the G0, whose record holds
 * the SHA-256 of it: one exact request, the amount included, per vault.
 * ========================================================================== */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "psbt.h"

enum {
  PQVR_OK = 0,
  PQVR_FORMAT = 1,      /* not FVPS, or malformed */
  PQVR_OLD = 2,         /* FVPS v1: no deposit transaction, the amount unproven */
  PQVR_PREV = 3,        /* the deposit transaction does not hash to the request's txid, or has no such output */
  PQVR_NOT_VAULT = 4,   /* that output does not pay this vault's address */
  PQVR_AMOUNT = 5,      /* that output's value is not the request's amount */
  PQVR_FEE = 6,         /* the fee looks like a typo: over half the coin, or over 150 sat/vB of the largest vault spend */
};

/* Fee typo guard (14 Dec 2026). The KEY cannot see the size of the spend, so it bounds it: no vault spend is
 * bigger than PQV_FEE_MAX_VB (the largest, a V1 lock with change and a 34-byte payee, is about 1,200 vB), at
 * PQV_FEE_MAX_RATE sat/vB. The vault page refuses the same at its exact size; a vault opens once, so a fee typed
 * wrong cannot be fixed afterwards. */
#define PQV_FEE_MAX_RATE 150u
#define PQV_FEE_MAX_VB   1400u
static int pqv_fee_ok(uint64_t amount, uint64_t fee) {
  if (fee > amount) return 0;
  if (fee > amount / 2) return 0;
  if (fee > (uint64_t)PQV_FEE_MAX_RATE * PQV_FEE_MAX_VB) return 0;
  return 1;
}

/* The length of the v1 part of an FVPS (version byte not looked at), 0 if malformed. */
static size_t pqv_req_v1_len(const uint8_t *p, size_t n) {
  size_t k = 4 + 1 + 1 + 4 + 32 + 32 + 4 + 8 + 4 + 4;   /* up to n_out: 94 */
  if (n < k + 1 || memcmp(p, "FVPS", 4)) return 0;
  const uint8_t n_out = p[k++];
  if (n_out < 1 || n_out > 4) return 0;    /* PQV_MAX_OUT: recipient(s), change, the OP_RETURN nonce (docs 13) */
  for (int o = 0; o < n_out; o++) {
    if (n - k < 9) return 0;
    k += 8; const uint8_t sl = p[k++];
    if (sl > 34 || n - k < sl) return 0;
    k += sl;
  }
  /* an entry and a sign a position: nine with pins; with tags (level byte 0x80 set, 8 Dec 2026) eight, then
   * the three tags' entries */
  const size_t tail = (p[5] & 0x80) ? 16 + 3 : 18;
  if (n - k < tail) return 0;
  return k + tail;
}

/* Checks FVPS v2 in p[0..n) and on success rewrites it as v1 in place: *v1_len its length.
 * *proven: the deposit's value (the amount the owner is shown). */
static int pqv_req_from_v2(uint8_t *p, size_t n, size_t *v1_len, uint64_t *proven) {
  *v1_len = 0; *proven = 0;
  if (n < 5 || memcmp(p, "FVPS", 4)) return PQVR_FORMAT;
  if (p[4] == 1) return PQVR_OLD;
  if (p[4] != 2 && p[4] != 3) return PQVR_FORMAT;   /* v3 (KEY-first, docs 13) proves the amount the same way */
  const size_t m = pqv_req_v1_len(p, n);
  if (!m || n - m < 2) return PQVR_FORMAT;
  const size_t tl = (size_t)p[m] | (size_t)p[m + 1] << 8;
  if (tl == 0 || n - m - 2 != tl) return PQVR_FORMAT;    /* exactly the transaction, nothing after */
  const uint8_t *txid = p + 42;
  const uint32_t vout = (uint32_t)p[74] | (uint32_t)p[75] << 8 | (uint32_t)p[76] << 16 | (uint32_t)p[77] << 24;
  uint64_t amount = 0; for (int i = 7; i >= 0; i--) amount = amount << 8 | p[78 + i];
  uint64_t value = 0; uint8_t spk[PSBT_MAX_SCRIPT_LEN]; uint8_t sl = 0;
  if (!psbt_prev_tx_check(p + m + 2, tl, txid, vout, &value, spk, &sl)) return PQVR_PREV;
  if (sl != 34 || spk[0] != 0x00 || spk[1] != 0x20 || memcmp(spk + 2, p + 10, 32)) return PQVR_NOT_VAULT;
  if (value != amount) return PQVR_AMOUNT;
  p[4] = 1;
  memset(p + m, 0, n - m);
  *v1_len = m; *proven = value;
  return PQVR_OK;
}

/* The strong option (10 Dec 2026, docs/PQSB_SPLIT.md 13): a payment the phone asks the KEY to approve before any
 * search (FVPN v1), checked here as a request is: the deposit transaction must prove the amount.
 *   "FVPN" | 1 | level | index u32 | program 32 | prev txid 32 | vout u32 | amount u64 | n_outs (1) |
 *   value u64 | spk_len | spk | change (0 none, 1 into the next strong vault, 2 to an address) |
 *   [change amount u64 [| spk_len | spk]] | prev_tx_len u16 | prev_tx
 * On success *body is the length up to the deposit (the G0's APPROVE request is p[10..42) then p[87..body)),
 * *proven the amount, and the fields below are filled for the screens. Nothing is changed in p. */
typedef struct {
  uint8_t level; uint32_t index; uint64_t amount, pay, change_amount;
  const uint8_t *pay_spk; uint8_t pay_spk_len;
  uint8_t change;                       /* 0, 1 or 2 */
  const uint8_t *change_spk; uint8_t change_spk_len;   /* change 2 only */
} pqv_fvpn_t;
static uint64_t pqv_req_u64(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | p[i]; return v; }
static int pqv_req_from_fvpn(const uint8_t *p, size_t n, size_t *body, pqv_fvpn_t *o) {
  *body = 0; memset(o, 0, sizeof *o);
  if (n < 87 || memcmp(p, "FVPN", 4) || p[4] != 1) return PQVR_FORMAT;
  if (!(p[5] & 0x80)) return PQVR_FORMAT;                /* a strong vault is a lock with tags */
  o->level = p[5]; o->index = (uint32_t)p[6] | (uint32_t)p[7] << 8 | (uint32_t)p[8] << 16 | (uint32_t)p[9] << 24;
  const uint32_t vout = (uint32_t)p[74] | (uint32_t)p[75] << 8 | (uint32_t)p[76] << 16 | (uint32_t)p[77] << 24;
  o->amount = pqv_req_u64(p + 78);
  size_t k = 86;
  if (p[k++] != 1) return PQVR_FORMAT;                   /* one recipient */
  if (n - k < 9) return PQVR_FORMAT;
  o->pay = pqv_req_u64(p + k); k += 8; o->pay_spk_len = p[k++];
  if (!o->pay || o->pay_spk_len > 34 || n - k < (size_t)o->pay_spk_len + 1) return PQVR_FORMAT;
  o->pay_spk = p + k; k += o->pay_spk_len;
  o->change = p[k++];
  if (o->change > 2) return PQVR_FORMAT;
  if (o->change) { if (n - k < 8) return PQVR_FORMAT; o->change_amount = pqv_req_u64(p + k); k += 8; if (!o->change_amount) return PQVR_FORMAT; }
  if (o->change == 2) { if (n - k < 1) return PQVR_FORMAT; o->change_spk_len = p[k++]; if (o->change_spk_len > 34 || n - k < o->change_spk_len) return PQVR_FORMAT; o->change_spk = p + k; k += o->change_spk_len; }
  if (n - k < 2) return PQVR_FORMAT;
  const size_t tl = (size_t)p[k] | (size_t)p[k + 1] << 8;
  if (tl == 0 || n - k - 2 != tl) return PQVR_FORMAT;    /* exactly the transaction, nothing after */
  uint64_t value = 0; uint8_t spk[PSBT_MAX_SCRIPT_LEN]; uint8_t sl = 0;
  if (!psbt_prev_tx_check(p + k + 2, tl, p + 42, vout, &value, spk, &sl)) return PQVR_PREV;
  if (sl != 34 || spk[0] != 0x00 || spk[1] != 0x20 || memcmp(spk + 2, p + 10, 32)) return PQVR_NOT_VAULT;
  if (value != o->amount) return PQVR_AMOUNT;
  if (o->pay > o->amount || o->change_amount > o->amount - o->pay) return PQVR_AMOUNT;   /* never more out than in */
  if (!pqv_fee_ok(o->amount, o->amount - o->pay - o->change_amount)) return PQVR_FEE;
  *body = k;
  return PQVR_OK;
}
