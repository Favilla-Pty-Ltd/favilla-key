/* =============================================================================
 * pqv.h: quantum-safe vault locks, the KEY's side (design: docs/PQSB_SPLIT.md)
 * =============================================================================
 * 6 Dec 2026. A TEST BUILD: unreviewed, not wired to any command, holds no coins.
 *
 * Two locks, both SegWit PQSB's (github.com/EspressoSystems/PQSB; the script
 * layouts, the predicate and the levels are theirs and are byte-compatible):
 * the P2WSH lock with pins (docs/pins.md, 6 Dec 2026), and the lock with tags
 * over groups that replaced it upstream (docs/tags.md, 8 Dec 2026: 113
 * commitments, 8 positions, about 20 times fewer tries at the same level).
 * A lock with tags is named by its level with PQV_TAGS set (0xD0 is 80, 0xD8
 * is 88). This file is our own code, written from their paper and notes;
 * their implementation is MIT-licensed since 7 Dec 2026 and nothing is copied.
 *
 * What is ours: the secrets come from the seed and a lock number, so every lock
 * comes back from the recovery words; the phone runs the search from the top 51
 * bits of each secret only ("coarse" values); the KEY rebuilds the transaction,
 * computes every digest, accepts only what the coarse values already decide
 * (so its answer tells the phone nothing new), keeps a never-twice record and
 * only then returns the openings.
 *
 * Plain C, no malloc, the G0's own SHA-256, RIPEMD-160, HMAC-SHA512 and
 * libsecp256k1, so it can move onto the signer as it is.
 * ========================================================================== */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "secp256k1.h"

#define PQV_N_PINS 79          /* the lock with pins: commitments (secrets) */
#define PQV_H_PINS 9           /* positions a spend opens */
#define PQV_K      4           /* of them pinned: the first four */
#define PQV_TAGS   0x80        /* in the level byte: the lock with tags over groups */
#define PQV_N_TAGS 113         /* its commitments */
#define PQV_H_TAGS 8           /* its positions */
#define PQV_G      3           /* its groups, one tag each: schedule AllBlCllllf, joins 422 */
#define PQV_CAP_TAGS 1         /* most arrangements a spend of it may leave a forger (levels 64 to 88) */
#define PQV_N_MAX  113
#define PQV_H_MAX  9
#define PQV_P      204         /* the phone learns s >> 204: 51 of 255 bits */
#define PQV_CUTOFF 120         /* pins: most arrangements a spend may leave a forger: (H - K)! */
#define PQV_OPEN_MAX 73        /* an opening: DER (r, s) and the type byte */
#define PQV_MAX_OUT  4         /* outputs a spend may have: recipient(s), a change output, the OP_RETURN nonce (docs 13) */
#define PQV_SCRIPT_MAX 2800
#define PQV_LEVEL_TEST 0       /* every position 59 bytes: a spend in a few hundred tries, no security */

typedef struct {
    uint8_t  level;            /* 0 (test), 64, 72, 80 or 88; with PQV_TAGS set, the lock with tags */
    uint8_t  n, h;             /* commitments and positions of this lock */
    uint8_t  D[PQV_H_MAX];     /* T's exact length at each position */
    uint32_t index;            /* the lock number */
    uint8_t  s[PQV_N_MAX][32]; /* the secrets, big-endian */
    uint8_t  key[32];          /* the co-signature key */
    uint8_t  pub[33];
    uint8_t  open[PQV_N_MAX][PQV_OPEN_MAX];
    uint8_t  open_len[PQV_N_MAX];
    uint8_t  com[PQV_N_MAX][20];   /* HASH160 of each opening */
    uint8_t  script[PQV_SCRIPT_MAX];
    uint16_t script_len;
    uint16_t codes[PQV_H_MAX + 1]; /* where digest i's script code starts */
    uint8_t  program[32];      /* SHA256(script): the P2WSH witness program */
    uint8_t  strong;           /* 1: a strong vault (docs/PQSB_SPLIT.md 13): opened only for a payment approved first */
    uint8_t  nkey[32];         /* strong: the key its payments' nonces are made with */
} pqv_lock_t;

/* The never-twice record of one lock, kept by the caller in its own flash: SHA-256 of the one request
 * (FVPS v1, every byte, the amount included) the lock was opened for. */
typedef struct { uint8_t used; uint8_t req[32]; } pqv_record_t;

/* What the KEY shows before ENTER. */
typedef struct {
    uint64_t amount, fee;
    uint8_t  n_out;
    uint64_t value[PQV_MAX_OUT];
    uint8_t  spk[PQV_MAX_OUT][34];
    uint8_t  spk_len[PQV_MAX_OUT];
    uint8_t  txid[32];         /* internal byte order */
} pqv_summary_t;

enum {
    PQV_OK = 0,
    PQV_E_ARG = -1,            /* malformed request */
    PQV_E_LOCK = -2,           /* not this lock (level, number or program) */
    PQV_E_ROOM = -9,           /* strong: the spend was found outside the room for the nonce */
    PQV_E_NONCE = -10,         /* strong: the last output is not the nonce of the approved payment */
    PQV_E_APPROVAL = -11,      /* strong: this payment was not approved first */
    PQV_E_OUTPUTS = -3,        /* outputs or fee not acceptable */
    PQV_E_UNDECIDED = -4,      /* a position does not pass on the coarse values alone */
    PQV_E_PINS = -5,           /* entries repeated, pins or tags not met, or too many arrangements left */
    PQV_E_TWICE = -6,          /* this lock was opened for another transaction */
    PQV_E_INTERNAL = -7,
    PQV_E_TIMELOCK = -8,       /* the spend would be time-locked (audit V1): sequence bit 31 clear, or a locktime
                                * outside PQV_LT_START .. + PQV_LT_COUNT */
};
/* The only sequence and locktime a spend may carry (audit V1, 6 Dec 2026): no relative lock (bit 31 of the
 * sequence set) and a locktime from 1985 to 2002, long past, so the transaction can be mined at once. A hacked
 * phone with a far lock would hold the openings for months while the record refuses any other spend. */
#define PQV_SEQ_NO_RELATIVE 0x80000000u
#define PQV_LT_START 500000000u
#define PQV_LT_COUNT (1u << 29)

/* How far the current command has got (bench diagnosis, 6 Dec 2026): set at each step, read by the glue while
 * the command runs. 0 idle; 3 seed in; 4 lock derived; 5 digests; 6 every position decided; 7 picks and pins;
 * 10 + i opening i made; 20 co-signature made; then the glue's own (21 record written, 22 answer ready).
 * Not secret: it says only which step is running. */
extern volatile uint8_t pqv_stage;

/* The lengths of a level: the number of positions, 0 if the level is unknown. */
int pqv_layout(uint8_t level, uint8_t D[PQV_H_MAX]);

/* Derive lock `index` from a 64-byte BIP-39 seed. Returns PQV_OK. */
int pqv_derive(const secp256k1_context *ctx, const uint8_t seed[64], uint32_t index, uint8_t level, pqv_lock_t *L);

/* The strong option (docs/PQSB_SPLIT.md 13, 10 Dec 2026). A strong vault is a lock with tags with secrets of its
 * own (another label), so nothing that opens an ordinary vault can open it. Its public lock is FVPL version 2.
 * It is opened only for a payment the KEY approved before the search: the payment's outputs are hashed
 * (pqv_outs_hash over each output as value u64 | spk_len | spk), the nonce for them is made from the vault's own
 * nonce key (pqv_nonce: unpredictable without the seed, the same for the same payment), and the spend must carry
 * that nonce as its last output (value 0, 6a 20 nonce) and be found inside the room for the nonce. */
int pqv_derive_kind(const secp256k1_context *ctx, const uint8_t seed[64], uint32_t index, uint8_t level, int strong, pqv_lock_t *L);
void pqv_nonce(const pqv_lock_t *L, const uint8_t appr_hash[32], uint8_t nonce[32]);
/* The approval hash (12 Dec 2026, review on PQSB issue 7): SHA-256 of the approved outputs (each as value u64 |
 * spk_len | spk) then the coin they spend (prev txid 32 as in the request | vout u32 LE | amount u64 LE). The nonce
 * and the approval record both depend on the coin, so an approval names one deposit. */
void pqv_appr_hash(const uint8_t *outs, size_t outs_len, const uint8_t prev[32], uint32_t vout, uint64_t amount, uint8_t h[32]);
/* A spend request of a strong vault, in two steps so the keyed nonce is only ever worked out for a payment that
 * was approved (review on PQSB issue 7): pqv_strong_hash reads the request and gives its approval hash (the
 * outputs but the last, and the coin) with no secret used, PQV_E_NONCE if the last output is not a nonce output;
 * the caller looks the hash up among its approvals; only then pqv_strong_check compares the nonce
 * (PQV_E_NONCE) and the room (PQV_E_ROOM). */
int pqv_strong_hash(const pqv_lock_t *L, const uint8_t *req, size_t req_len, uint8_t appr_hash[32]);
int pqv_strong_check(const pqv_lock_t *L, const uint8_t *req, size_t req_len, const uint8_t appr_hash[32]);
/* How many nonces the room holds at a level (6 times the expected tries; the test layout: one sequence). */
uint64_t pqv_room(uint8_t level);

/* The public lock for the phone ("FVPL" v1, below). Returns its length, 0 if cap is short. */
size_t pqv_export(const pqv_lock_t *L, uint8_t *out, size_t cap);
#define PQV_EXPORT_OF(n) (4 + 1 + 1 + 4 + 32 + 33 + 1 + (n) * 20 + (n) * 7)
#define PQV_EXPORT_MAX PQV_EXPORT_OF(PQV_N_MAX)

/* The predicate on coarse values: 1 every value in the coarse interval passes, 0 none does, -1 undecided.
 * d = 2 (z0 - z1) mod n, e = +1 or -1, D the position's length (55 to 59). */
int pqv_coarse_test(const uint8_t d[32], int e, const uint8_t coarse[7], uint8_t D);
/* 1 if the coarse interval holds a secret for which an opening key would be zero (12 Dec 2026, review on PQSB
 * issue 7): s = 2 e z1 (key A) or s = -2 e z0 (key B), mod n. Such a position is treated as undecided, so every
 * answer depends only on the coarse values and the request. z0, z1 reduced mod n. */
int pqv_coarse_zero(const uint8_t z0[32], const uint8_t z1[32], int e, const uint8_t coarse[7]);

/* The coarse value of a secret: s >> 204, 7 bytes big-endian. */
void pqv_coarse(const uint8_t s[32], uint8_t out[7]);

/* Check a spend request ("FVPS" v1, below). reveal = 0: check only and fill the summary (before ENTER).
 * reveal = 1: check again, then the record: refused if it holds another request; else *rec is set to
 * this one (SHA-256 of the request), and the openings are written to out ("FVPW" v1). The caller writes *rec to flash BEFORE it
 * lets the openings leave. */
int pqv_spend(const secp256k1_context *ctx, const pqv_lock_t *L, const uint8_t *req, size_t req_len,
              int reveal, pqv_record_t *rec, pqv_summary_t *sum, uint8_t *out, size_t cap, size_t *out_len);

/* Formats, all integers little-endian unless marked:
 *
 * FVPL v1 (KEY to phone, once per lock):
 *   "FVPL" | ver 1 | level | index u32 | program 32 | pub 33 | n (79, or 113 with tags) | n x commitment 20 |
 *   n x coarse 7 (BE)
 *
 * FVPS v1 (phone to KEY, a spend):
 *   "FVPS" | ver 1 | level | index u32 | program 32 | prev txid 32 (internal order) | prev vout u32 |
 *   amount u64 | sequence u32 | locktime u32 | n_out (1 to PQV_MAX_OUT; the last may be an OP_RETURN nonce, docs 13) | n_out x (value u64 | spk_len | spk) |
 *   H x (entry | sign: 0 for +1, 1 for -1)
 *   and, for a lock with tags only, G x (the entry whose tag the group shows): 3 bytes. H is 9 with pins, 8 with tags.
 *   The transaction is version 2, one input (the lock), these outputs. sequence must have bit 31 set and
 *   locktime must be in PQV_LT_START .. PQV_LT_START + PQV_LT_COUNT - 1, else PQV_E_TIMELOCK.
 *   The G0 cannot see the chain: the amount is checked on the ESP32 against the deposit transaction,
 *   which the phone sends in FVPS v2 (src/pqv_req.h): FVPS v1 with version 2, then
 *   prev_tx_len u16 LE | the deposit transaction (network serialisation). The ESP32 hands the G0 v1.
 *
 * FVPW v1 (KEY to phone, the openings):
 *   "FVPW" | ver 1 | count | count x (len | bytes): the witness, bottom first, without the script
 *   (the phone appends the script it built from FVPL). With tags: the co-signature, the three tags, then
 *   T A opening B number for each position, the last first: 44 items.
 */
