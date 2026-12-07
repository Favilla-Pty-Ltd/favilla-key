// ─────────────────────────────────────────────────────────────────────────────
// memscan.h: MEM SCAN, look for a real seed's residue in RAM     [BENCH ONLY]
//
// 11fk (26 Nov 2026, issue #77): the RAM test (ram_test.h) proves the boot
// scrub clears a planted canary. This proves the real thing: onboard (or
// restore) a THROWAWAY seed, let the KEY take its soft restart, then type
//
//     mem scan <the 12 or 24 words>
//
// on the serial console. The KEY works out from the words everything a
// secret-handling path could have left behind, and searches all of internal
// DRAM (used and free, stacks and static data included) and all of PSRAM
// (used and free) for any copy:
//
//   entropy (16 or 32 bytes)      the word indices (2 bytes each, LE)
//   BIP-39 seed (64, both halves) BIP-32 master key and chain code
//   NIP-06 Nostr key              BIP-84 account key m/84'/0'/0' (and chain code)
//
// Each is matched on its first 16 bytes, at any byte offset. A hit prints its
// address and region. RESULT: none found = nothing survived anywhere.
//
// The scan's own copies live in one block it skips, the words typed are
// wiped from the console buffer first, and the dead part of this task's stack
// (where the derivation ran) is zeroed before scanning. The typed text itself
// is not searched (the USB receive buffers hold it): only derived bytes are.
// Bench builds only (FAVILLA_BENCH_PROBES); a release image has no console.
// NEVER run it with a seed that guards anything.
// ─────────────────────────────────────────────────────────────────────────────
#ifndef FAVILLA_MEMSCAN_H
#define FAVILLA_MEMSCAN_H
#ifdef FAVILLA_BENCH_PROBES
#include "soc/soc.h"
#include "esp_heap_caps.h"
#if __has_include("heap_memory_layout.h")
#include "heap_memory_layout.h"
#define MS_HAVE_LAYOUT 1
#endif

namespace memscan {

struct Needle { const char* name; uint8_t b[16]; };
struct Pack {   // everything the scan holds, in one block it skips
  Needle n[12]; int nn;
  uint8_t ent[32]; int entLen;
  uint8_t seed[64];
  uint8_t idx[48]; int idxLen;
};

static inline void wdt(){ if(esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset(); }

// 11fm: zero everything below this frame down to the stack's start. (11fk used
// the high-water mark, which the derivation itself had just set, so it zeroed
// too little and the scan found the derivation's own leftovers.)
static void __attribute__((noinline)) scrubDeadStack(){
  volatile uint8_t here = 0;
  const uintptr_t sp = (uintptr_t)&here;
  const uintptr_t bottom = (uintptr_t)pxTaskGetStackStart(NULL);
  if(!bottom || sp <= bottom + 2048) return;
  const size_t n = (size_t)(sp - bottom) - 1536;   // leave room for this frame and the spill area
  volatile uint8_t* s = (volatile uint8_t*)alloca(n);
  for(size_t i = 0; i < n; i++) s[i] = 0;
  (void)here;
}

// Every hit of every needle in [a, b), skipping the scan's own block.
static uint32_t scanRange(uintptr_t a, uintptr_t b, const Pack* P, uintptr_t skipA, uintptr_t skipB, const char* where, uint32_t* perNeedle){
  uint32_t hits = 0;
  for(int k = 0; k < P->nn; k++){
    const uint8_t first = P->n[k].b[0];
    uintptr_t p = a;
    while(p + 16 <= b){
      const void* q = memchr((const void*)p, first, b - p - 15);
      if(!q) break;
      const uintptr_t at = (uintptr_t)q;
      if(!(at >= skipA && at < skipB) && memcmp(q, P->n[k].b, 16) == 0){
        hits++; perNeedle[k]++;
        if(perNeedle[k] <= 4) Serial.printf("[MEMSCAN]   HIT %-22s at 0x%08lx (%s)\n", P->n[k].name, (unsigned long)at, where);
      }
      p = at + 1;
      if(((p - a) & 0xFFFF) == 0) wdt();
    }
    wdt();
  }
  return hits;
}

// PSRAM heaps: their address ranges, taken from the heap walker (one block
// each), scanned after the walk so the heap lock is not held while scanning.
struct Ranges { uintptr_t a[8], b[8]; int n; };
static bool walkCb(walker_heap_into_t h, walker_block_info_t, void* u){
  Ranges* r = (Ranges*)u;
  for(int i = 0; i < r->n; i++) if(r->a[i] == (uintptr_t)h.start) return false;
  if(r->n < 8){ r->a[r->n] = (uintptr_t)h.start; r->b[r->n] = (uintptr_t)h.end; r->n++; }
  return false;   // this heap is noted: on to the next
}

static void add(Pack* P, const char* name, const uint8_t* src){
  if(P->nn >= 12) return;
  P->n[P->nn].name = name; memcpy(P->n[P->nn].b, src, 16); P->nn++;
}

// words: the text after "mem scan", space separated. It is wiped here.
static void run(char* words){
  Pack* P = (Pack*)heap_caps_calloc(1, sizeof(Pack), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if(!P){ Serial.println("[MEMSCAN] out of memory"); fav_wipe(words, strlen(words)); return; }
  const uintptr_t skipA = (uintptr_t)P, skipB = skipA + sizeof(Pack);
  // the words: split, check, entropy and indices
  char* w[24]; int nw = 0;
  for(char* t = strtok(words, " "); t && nw < 24; t = strtok(nullptr, " ")) w[nw++] = t;
  if(!bip39_validate_mnemonic((const char* const*)w, nw) || !bip39_words_to_entropy((const char* const*)w, nw, P->ent, &P->entLen)){
    Serial.printf("[MEMSCAN] not a valid 12 or 24 word mnemonic (%d words read); nothing scanned\n", nw);
    fav_wipe(P, sizeof *P); heap_caps_free(P); return;
  }
  for(int i = 0; i < nw; i++){
    int v = -1; for(int j = 0; j < 2048; j++) if(!strcmp(w[i], BIP39_WORDS[j])){ v = j; break; }
    P->idx[2 * i] = (uint8_t)v; P->idx[2 * i + 1] = (uint8_t)(v >> 8);
  }
  P->idxLen = 2 * nw;
  // the seed and its keys (no passphrase: the onboarding path)
  { char m[24 * 9]; size_t o = 0;
    for(int i = 0; i < nw && o < sizeof m - 10; i++){ int l = snprintf(m + o, sizeof m - o, i ? " %s" : "%s", w[i]); if(l > 0) o += (size_t)l; }
    const bool ok = bip39_mnemonic_to_seed(m, "", P->seed);
    fav_wipe(m, sizeof m);
    if(!ok){ Serial.println("[MEMSCAN] seed derivation failed"); fav_wipe(words, strlen(words)); fav_wipe(P, sizeof *P); heap_caps_free(P); return; } }
  fav_wipe(words, strlen(words));   // the typed words go now (w[] points into it)
  add(P, "entropy", P->ent);
  if(P->entLen > 16) add(P, "entropy (second half)", P->ent + 16);
  add(P, "word indices", P->idx);
  add(P, "BIP-39 seed (first half)", P->seed);
  add(P, "BIP-39 seed (second half)", P->seed + 32);
  { bip32_xprv m, acct; uint8_t nk[32];
    bip32_master_from_seed(P->seed, 64, &m);
    add(P, "BIP-32 master key", m.key); add(P, "BIP-32 master chain", m.chain_code);
    const uint32_t path[3] = { 0x80000000u + 84, 0x80000000u + 0, 0x80000000u + 0 };
    if(bip32_derive_path(&m, path, 3, &acct)){ add(P, "BIP-84 account key", acct.key); add(P, "BIP-84 account chain", acct.chain_code); }
    if(nostr_key_std(P->seed, nk)) add(P, "Nostr key (NIP-06)", nk);
    if(nip06_derive(P->seed, nk)) add(P, "Nostr key (pre-Dec 2026)", nk);   // 11fo: both paths
    fav_wipe(&m, sizeof m); fav_wipe(&acct, sizeof acct); fav_wipe(nk, sizeof nk); }
  scrubDeadStack();   // the derivation's leftovers on this task's stack are the scan's own
  Serial.printf("[MEMSCAN] ===== scanning for %d copies-to-find of a %d-word seed (boot reason %d, uptime %lu s) =====\n",
                P->nn, nw, (int)esp_reset_reason(), (unsigned long)(millis() / 1000));
  uint32_t per[12] = {0}, hInt = 0, hPs = 0; size_t bInt = 0, bPs = 0;
  const uint32_t t0 = millis();
#ifdef MS_HAVE_LAYOUT
  for(size_t i = 0; i < soc_memory_region_count; i++){
    intptr_t a = soc_memory_regions[i].start, b = a + (intptr_t)soc_memory_regions[i].size;
    if(a < (intptr_t)SOC_DRAM_LOW) a = SOC_DRAM_LOW;
    if(b > (intptr_t)SOC_DRAM_HIGH) b = SOC_DRAM_HIGH;
    if(b > a){ hInt += scanRange((uintptr_t)a, (uintptr_t)b, P, skipA, skipB, "internal DRAM", per); bInt += (size_t)(b - a); }
  }
#else
  hInt = scanRange(SOC_DRAM_LOW, SOC_DRAM_HIGH - 0x10000, P, skipA, skipB, "internal DRAM", per); bInt = SOC_DRAM_HIGH - 0x10000 - SOC_DRAM_LOW;
#endif
  { Ranges r = {}; heap_caps_walk(MALLOC_CAP_SPIRAM, walkCb, &r);
    for(int i = 0; i < r.n; i++){ hPs += scanRange(r.a[i], r.b[i], P, skipA, skipB, "PSRAM", per); bPs += r.b[i] - r.a[i]; } }
  Serial.printf("[MEMSCAN] scanned %u KB internal DRAM (used and free, stacks included) and %u KB PSRAM (used and free) in %lu ms\n",
                (unsigned)(bInt / 1024), (unsigned)(bPs / 1024), (unsigned long)(millis() - t0));
  for(int k = 0; k < P->nn; k++) Serial.printf("[MEMSCAN]   %-26s %lu\n", P->n[k].name, (unsigned long)per[k]);
  if(hInt + hPs == 0) Serial.println("[MEMSCAN] RESULT: none found. No copy of the seed, its entropy or its keys anywhere in RAM.");
  else Serial.printf("[MEMSCAN] RESULT: %lu cop%s found (%lu internal, %lu PSRAM). Send this log.\n", (unsigned long)(hInt + hPs), hInt + hPs == 1 ? "y" : "ies", (unsigned long)hInt, (unsigned long)hPs);
  fav_wipe(P, sizeof *P); heap_caps_free(P);
}

}  // namespace memscan

// From the consoles (main.cpp and the passkey life): the text after "mem scan ".
void memScanSerial(char* words){ memscan::run(words); }

#endif  // FAVILLA_BENCH_PROBES
#endif  // FAVILLA_MEMSCAN_H
