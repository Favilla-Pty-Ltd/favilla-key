// =============================================================================
// fresh_table.h - which sealed copy is the latest (issue #87, 17 Dec 2026)
// =============================================================================
// The sealed Bitcoin state (one blob per wallet in nvs_sec "btcstate") and the
// coin memory (nvs_sec "coinmem") are encrypted and authenticated, but nothing
// said which copy is the NEWEST. Code running in a Nostr life could save a copy
// and write it back later (a deleted multisig wallet comes back as verified),
// or erase the coin memory between two signing rounds.
//
// The fix: a small table in the SE051 (SE_OBJ_FRESH) holding, per wallet, an
// 8-byte digest of its newest sealed copy. The SE only lets the table be
// written while MODE_PCR reads SPENT, a value reachable only through the G0's
// BTC mint, so a Nostr life cannot change it. On load a copy must match the
// table; an older copy, or a missing one the table knows about, is refused.
//
// Saves are two-phase so a power cut never looks like tampering:
//   1. stage:  slot.pend = digest(new)      (SE write)
//   2. write the new blob to NVS              (NVS entries are atomic)
//   3. commit: slot.cur = digest(new), pend = 0   (SE write)
// On load a blob matching cur OR pend is accepted (pend is then committed).
// A copy older than cur is never accepted.
//
// This file is the pure logic on a RAM image of the table: no Arduino, no SE,
// so harness/fresh_table runs it on the host with power cuts at every step.
//
// Layout (FT_SIZE bytes):
//   0..3   "FVFT"   4      version (1)   5..7 zero
//   8..    FT_SLOTS slots of FT_SLOT bytes:
//            tag[8]   which wallet (HMAC of its state key: opaque) or the
//                     fixed coin memory tag
//            cur[8]   digest of the committed copy (all zero = none)
//            pend[8]  digest of a staged copy (all zero = none)
//            seq[4]   LE, last use; 0 = free slot
// A freshly created SE object reads all zero: magic absent = an empty table.
// =============================================================================
#pragma once
#include <stdint.h>
#include <string.h>

#define FT_SLOTS   64
#define FT_TAG     8
#define FT_DIG     8
#define FT_SLOT    (FT_TAG + FT_DIG + FT_DIG + 4)          // 28
#define FT_HDR     8
#define FT_SIZE    (FT_HDR + FT_SLOTS * FT_SLOT)           // 1800
#define FT_VERSION 1

// Result of checking a copy against the table.
enum FtCheck {
  FT_OK = 0,          // matches the committed digest (or nothing committed and nothing there)
  FT_OK_PENDING = 1,  // matches the staged digest: a save was cut after the NVS write; commit it
  FT_UNTRACKED = 2,   // the table has no slot for this tag (new wallet, or dropped as least recently used)
  FT_STALE = 3,       // a copy is there and it is NOT the latest: refuse
  FT_MISSING = 4      // the table knows a committed copy and none is there: refuse
};

static inline uint8_t* ftSlot(uint8_t* img, int i) { return img + FT_HDR + i * FT_SLOT; }
static inline const uint8_t* ftSlotC(const uint8_t* img, int i) { return img + FT_HDR + i * FT_SLOT; }
static inline uint32_t ftSeq(const uint8_t* s) {
  return (uint32_t)s[24] | ((uint32_t)s[25] << 8) | ((uint32_t)s[26] << 16) | ((uint32_t)s[27] << 24);
}
static inline void ftSetSeq(uint8_t* s, uint32_t v) {
  s[24] = (uint8_t)v; s[25] = (uint8_t)(v >> 8); s[26] = (uint8_t)(v >> 16); s[27] = (uint8_t)(v >> 24);
}
static inline bool ftZero(const uint8_t* p, int n) { uint8_t a = 0; for (int i = 0; i < n; i++) a |= p[i]; return a == 0; }

// True if the image carries the header. A new SE object (all zero) does not:
// ftFormat() turns it into an empty table in RAM (it is written slot by slot).
static inline bool ftValid(const uint8_t* img) {
  return img[0] == 'F' && img[1] == 'V' && img[2] == 'F' && img[3] == 'T' && img[4] == FT_VERSION;
}
// Only ever writes the header bytes: a slot already in the image is kept (a new
// SE object reads all zero, so its slots are all free anyway). The caller
// writes the 8 header bytes back to the SE the first time.
static inline void ftFormat(uint8_t* img) {
  memset(img, 0, FT_HDR);
  img[0] = 'F'; img[1] = 'V'; img[2] = 'F'; img[3] = 'T'; img[4] = FT_VERSION;
}

static inline int ftFind(const uint8_t* img, const uint8_t tag[FT_TAG]) {
  for (int i = 0; i < FT_SLOTS; i++) {
    const uint8_t* s = ftSlotC(img, i);
    if (ftSeq(s) != 0 && memcmp(s, tag, FT_TAG) == 0) return i;
  }
  return -1;
}
static inline uint32_t ftMaxSeq(const uint8_t* img) {
  uint32_t m = 0;
  for (int i = 0; i < FT_SLOTS; i++) { uint32_t q = ftSeq(ftSlotC(img, i)); if (q > m) m = q; }
  return m;
}

// Check a copy. present = a blob exists; dig = its digest (ignored if absent).
static inline FtCheck ftCheck(const uint8_t* img, const uint8_t tag[FT_TAG], bool present, const uint8_t dig[FT_DIG]) {
  int i = ftFind(img, tag);
  if (i < 0) return FT_UNTRACKED;
  const uint8_t* s = ftSlotC(img, i);
  const uint8_t* cur = s + FT_TAG;
  const uint8_t* pend = s + FT_TAG + FT_DIG;
  if (!present) return ftZero(cur, FT_DIG) ? FT_OK : FT_MISSING;
  if (!ftZero(cur, FT_DIG) && memcmp(dig, cur, FT_DIG) == 0) return FT_OK;
  if (!ftZero(pend, FT_DIG) && memcmp(dig, pend, FT_DIG) == 0) return FT_OK_PENDING;
  return FT_STALE;
}

// Phase 1: record dig as staged for tag. Returns the slot index to write back
// to the SE (the whole slot, FT_SLOT bytes at FT_HDR + i*FT_SLOT), or -1.
// A tag with no slot takes a free one, else the least recently used (its
// wallet then loses the check, never gets a false alarm). The coin memory tag
// is never evicted: pass its tag as pinTag to keep it out of the LRU.
static inline int ftStage(uint8_t* img, const uint8_t tag[FT_TAG], const uint8_t dig[FT_DIG], const uint8_t* pinTag) {
  if (!ftValid(img)) ftFormat(img);
  uint32_t next = ftMaxSeq(img) + 1;
  if (next == 0) next = 1;                          // 2^32 saves: never in practice
  int i = ftFind(img, tag);
  if (i < 0) {
    int freeI = -1, lru = -1; uint32_t lq = 0xFFFFFFFFu;
    for (int k = 0; k < FT_SLOTS; k++) {
      uint8_t* s = ftSlot(img, k);
      uint32_t q = ftSeq(s);
      if (q == 0) { if (freeI < 0) freeI = k; continue; }
      if (pinTag && memcmp(s, pinTag, FT_TAG) == 0) continue;
      if (q < lq) { lq = q; lru = k; }
    }
    i = freeI >= 0 ? freeI : lru;
    if (i < 0) return -1;
    uint8_t* s = ftSlot(img, i);
    memset(s, 0, FT_SLOT);
    memcpy(s, tag, FT_TAG);
  }
  uint8_t* s = ftSlot(img, i);
  memcpy(s + FT_TAG + FT_DIG, dig, FT_DIG);
  ftSetSeq(s, next);
  return i;
}

// Phase 3: the staged copy is in NVS; make it the committed one.
static inline int ftCommit(uint8_t* img, const uint8_t tag[FT_TAG], const uint8_t dig[FT_DIG]) {
  int i = ftFind(img, tag);
  if (i < 0) return -1;
  uint8_t* s = ftSlot(img, i);
  memcpy(s + FT_TAG, dig, FT_DIG);
  memset(s + FT_TAG + FT_DIG, 0, FT_DIG);
  return i;
}

// The owner chose "start fresh" (held ENTER) or a wipe: forget what the table
// knows about tag, so an empty state is accepted and the next save starts over.
static inline int ftForget(uint8_t* img, const uint8_t tag[FT_TAG]) {
  int i = ftFind(img, tag);
  if (i < 0) return -1;
  uint8_t* s = ftSlot(img, i);
  memset(s + FT_TAG, 0, FT_DIG * 2);
  return i;
}

// ── The save / open protocol, over the SE and the blob store ─────────────────
// The firmware and harness/fresh_table both call these, so the host test runs
// the exact sequence the KEY runs, with a power cut injected at every step.
struct FtIo {
  void* ctx;
  // Write n bytes of the table image at offset off to the SE. false = refused.
  bool (*seWrite)(void* ctx, uint32_t off, const uint8_t* d, uint32_t n);
  // Write the new blob to its store (NVS). false = failed.
  bool (*blobWrite)(void* ctx);
};

static inline bool ftWriteSlot(const FtIo* io, const uint8_t* img, int i) {
  return i >= 0 && io->seWrite(io->ctx, (uint32_t)(FT_HDR + i * FT_SLOT), ftSlotC(img, i), FT_SLOT);
}

// After reading the table from the SE: give a new object its header.
static inline bool ftPrepare(const FtIo* io, uint8_t* img) {
  if (ftValid(img)) return true;
  ftFormat(img);
  return io->seWrite(io->ctx, 0, img, FT_HDR);
}

// Open: check a copy, and finish a save that was cut after its NVS write.
static inline FtCheck ftOpen(const FtIo* io, uint8_t* img, const uint8_t tag[FT_TAG], bool present, const uint8_t dig[FT_DIG]) {
  FtCheck r = ftCheck(img, tag, present, dig);
  if (r == FT_OK_PENDING) {
    int i = ftCommit(img, tag, dig);
    ftWriteSlot(io, img, i);      // if this write is lost, the next open commits again
  }
  return r;
}

// Save: stage, write the blob, commit. false = the blob was NOT written (the
// stage was refused, or the store failed): the caller keeps its data in RAM and
// says so. A failure of the commit write alone still returns true: the blob is
// written and the next open commits it.
static inline bool ftSave(const FtIo* io, uint8_t* img, const uint8_t tag[FT_TAG], const uint8_t dig[FT_DIG], const uint8_t* pinTag) {
  uint8_t keep[FT_SIZE];
  memcpy(keep, img, FT_SIZE);
  int i = ftStage(img, tag, dig, pinTag);
  if (i < 0 || !ftWriteSlot(io, img, i)) { memcpy(img, keep, FT_SIZE); return false; }
  if (!io->blobWrite(io->ctx)) return false;
  i = ftCommit(img, tag, dig);
  ftWriteSlot(io, img, i);
  return true;
}

// Forget a tag (start fresh / wipe) on the SE as well.
static inline bool ftForgetIo(const FtIo* io, uint8_t* img, const uint8_t tag[FT_TAG]) {
  int i = ftForget(img, tag);
  return i < 0 || ftWriteSlot(io, img, i);
}
