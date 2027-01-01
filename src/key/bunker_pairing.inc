// key/bunker_pairing.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Apps paired for remote signing (NIP-46): pairing, tokens, what each may do.

// 11hx (3 Dec 2026, owner's ruling): messages per paired app. An app listed
// here may not use nip04/nip44 encrypt or decrypt (DMs, and anything else an
// app keeps private with them) or nip17_unwrap; it can still sign.
// Default since 11kk (2 Jan 2027, the owner): off for every new app, on once the owner says
// so; apps paired before keep what they had. Kept apart from bpClients so the stored layout of the
// pairings is unchanged. Set from the phone page (/api/bunker/dms).
static uint8_t g_bpNoDm[BP_ALLOW_MAX][32];
#define NIP46_DM_OFF "messages are turned off for this app on the KEY"
static bool bpNoDmSave(){ Preferences p; if(!p.begin("bpair", false, NVSPART_SEC)) return false; const bool ok = p.putBytes("nodm", g_bpNoDm, sizeof(g_bpNoDm)) == sizeof(g_bpNoDm); p.end(); return ok; }
static bool bpNoDmFind(const uint8_t pk[32], int* freeSlot){
  static const uint8_t z[32] = {0};
  if(freeSlot) *freeSlot = -1;
  for(int i = 0; i < BP_ALLOW_MAX; i++){
    if(!memcmp(g_bpNoDm[i], pk, 32)) return true;
    if(freeSlot && *freeSlot < 0 && !memcmp(g_bpNoDm[i], z, 32)) *freeSlot = i;
  }
  return false;
}
bool bpDmOff(const char* pubHex){
  uint8_t pk[32]; if(!pubHex || strlen(pubHex) != 64 || !fromHex(pubHex, pk, 32)) return false;
  return bpNoDmFind(pk, nullptr);
}
// off = true: no messages for this app. False on a bad key or a full list.
bool bpDmSet(const char* pubHex, bool off){
  uint8_t pk[32]; if(!pubHex || strlen(pubHex) != 64 || !fromHex(pubHex, pk, 32)) return false;
  int fr = -1; const bool has = bpNoDmFind(pk, &fr);
  if(off == has) return true;
  if(off && fr < 0){   // full: drop keys of apps no longer paired (revoked, rotated, wiped)
    int bpClientFind(const char* pubHex);
    for(int i = 0; i < BP_ALLOW_MAX; i++){
      char h[65]; toHex(g_bpNoDm[i], 32, h);
      if(bpClientFind(h) < 0){ memset(g_bpNoDm[i], 0, 32); if(fr < 0) fr = i; }
    }
  }
  if(off){ if(fr < 0) return false; memcpy(g_bpNoDm[fr], pk, 32); }
  else for(int i = 0; i < BP_ALLOW_MAX; i++) if(!memcmp(g_bpNoDm[i], pk, 32)) memset(g_bpNoDm[i], 0, 32);
  return bpNoDmSave();   // not saved: the switch would be back at the next start, so say so
}

void bpLoad(){
  Preferences p; p.begin("bpair", true, NVSPART_SEC);
  if(p.getBytesLength("tok")==sizeof(bpTokens)) p.getBytes("tok", bpTokens, sizeof(bpTokens));
  else memset(bpTokens, 0, sizeof(bpTokens));
  if(p.getBytesLength("cli")==sizeof(bpClients)) p.getBytes("cli", bpClients, sizeof(bpClients));
  else memset(bpClients, 0, sizeof(bpClients));
  if(p.getBytesLength("nodm")==sizeof(g_bpNoDm)) p.getBytes("nodm", g_bpNoDm, sizeof(g_bpNoDm));   // 11hx
  else memset(g_bpNoDm, 0, sizeof(g_bpNoDm));
  p.end();
  void bkLoad(); bkLoad();   // 11hf (#91)
}
void bpSaveTokens(){ Preferences p; p.begin("bpair", false, NVSPART_SEC); p.putBytes("tok", bpTokens, sizeof(bpTokens)); p.end(); }
void bpSaveClients(){ Preferences p; p.begin("bpair", false, NVSPART_SEC); p.putBytes("cli", bpClients, sizeof(bpClients)); p.end(); }

// ── 11hf (Josh, 30 Nov 2026, issue #91): one bunker key per paired app ──────
// Every NIP-46 reply used to be signed by the owner's Nostr key on the G0
// (about 1.3 s with its checks; a decrypt cost one, a sign_event two). Each
// bunker link now gets its own random key (favillaRandom: SE051 TRNG + ESP32
// RNG, fail closed), sealed under the SE's daily-bound wrap key
// (SE_OBJ_AES_WRAP_DAILY: it opens only while the NOSTR PIN is in), and its
// pubkey is the remote-signer pubkey in that link's bunker:// URI. It opens
// and seals the NIP-44 transport to that app and signs the kind-24133 reply,
// on the ESP32 (bunker_sign.h, curve.h; constant time). It never
// signs as the owner: sign_event, the owner's DMs and get_public_key stay on
// the G0 / the Nostr key.
// Ruled: random per pairing (pairings are not restored from the words, so an
// app pairs again after a restore anyway), one key per app, revoked with the
// app's pairing. Apps paired before this keep the Nostr-key path; re-pairing
// an app moves it over. Records live in the "bpair" namespace (cleared with
// it on a wipe): the wrapped key, its pubkey, a hash of the link's token (to
// bind the app that redeems it) and the owner app's pubkey once bound.
#include "bunker_sign.h"
bool favillaRandom(uint8_t* out, size_t n);
#define BK_MAX (BP_TOK_MAX + BP_ALLOW_MAX)
struct BkRec { uint8_t used; uint8_t tokH[16]; char owner[65]; uint8_t pub[32]; uint8_t iv[16]; uint8_t ct[32]; uint32_t at; };
static BkRec g_bk[BK_MAX];
// RAM only, while the KEY is unlocked: the unwrapped key and the last app's
// transport secret per record. Wiped by bkForget() (lock, sleep, wipe, revoke).
struct BkRam { bool key; uint8_t priv[32]; bool sh; uint8_t peer[32]; uint8_t shared[32]; };
static BkRam g_bkRam[BK_MAX];
static portMUX_TYPE g_bkMux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool g_bkResub = false;      // a key was made: the relay subscriptions add its pubkey
static volatile int  g_nip46InBk = -1;       // the record the request being handled was addressed to (-1: the Nostr key)
volatile bool g_btbBkAware = false;          // the Bluetooth app said it listens for bunker keys (BUNKER_INFO flag)
extern bool g_nostrBtLife;
void bkForget(){
  portENTER_CRITICAL(&g_bkMux);
  mbedtls_platform_zeroize(g_bkRam, sizeof(g_bkRam));
  portEXIT_CRITICAL(&g_bkMux);
}
void bkLoad(){
  Preferences p; p.begin("bpair", true, NVSPART_SEC);
  if(p.getBytesLength("bk")==sizeof(g_bk)) p.getBytes("bk", g_bk, sizeof(g_bk)); else memset(g_bk, 0, sizeof(g_bk));
  p.end();
}
static void bkSave(){ Preferences p; p.begin("bpair", false, NVSPART_SEC); p.putBytes("bk", g_bk, sizeof(g_bk)); p.end(); }
static void bkTokHash(const char* secret, uint8_t out[16]){
  uint8_t d[32]; mbedtls_sha256_context c; mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, (const uint8_t*)"FAVILLA-BK-TOK-v1", 17); mbedtls_sha256_update(&c, (const uint8_t*)secret, strlen(secret));
  mbedtls_sha256_finish(&c, d); mbedtls_sha256_free(&c); memcpy(out, d, 16); mbedtls_platform_zeroize(d, 32);
}
static int bkFindTok(const char* secret){
  if(!secret || strlen(secret) != 32) return -1;
  uint8_t h[16]; bkTokHash(secret, h);
  for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used && !memcmp(g_bk[i].tokH, h, 16)) return i;
  return -1;
}
int bkFindPubHex(const char* hex){
  uint8_t pk[32]; if(!hex || strlen(hex) != 64 || !fromHex(hex, pk, 32)) return -1;
  for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used && !memcmp(g_bk[i].pub, pk, 32)) return i;
  return -1;
}
int bkFindOwner(const char* hex){
  if(!hex || strlen(hex) != 64) return -1;
  for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used && g_bk[i].owner[0] && !strcmp(g_bk[i].owner, hex)) return i;
  return -1;
}
static void bkDrop(int i, const char* why){
  if(i < 0 || i >= BK_MAX || !g_bk[i].used) return;
  char ph[65]; toHex(g_bk[i].pub, 32, ph);
  LOG_NIP46("[BK] bunker key %.12s... deleted (%s)\n", ph, why);
  mbedtls_platform_zeroize(&g_bk[i], sizeof(BkRec));
  portENTER_CRITICAL(&g_bkMux); mbedtls_platform_zeroize(&g_bkRam[i], sizeof(BkRam)); portEXIT_CRITICAL(&g_bkMux);
  bkSave(); g_bkResub = true;
}
void bkDropOwner(const char* hex, const char* why){ int i; while((i = bkFindOwner(hex)) >= 0) bkDrop(i, why); }
void bkDropTok(const char* secret, const char* why){ int i = bkFindTok(secret); if(i >= 0 && !g_bk[i].owner[0]) bkDrop(i, why); }
void bkDropAll(const char* why){
  int n = 0; for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used) n++;
  memset(g_bk, 0, sizeof(g_bk)); bkForget(); bkSave(); g_bkResub = true;
  if(n) LOG_NIP46("[BK] all %d bunker keys deleted (%s)\n", n, why);
}
// The app that redeemed record i's link (or re-bound it in the grace window).
void bkBind(int i, const char* owner){
  if(i < 0 || i >= BK_MAX || !g_bk[i].used || !owner || strlen(owner) != 64) return;
  bkDropOwner(owner, "the app re-paired");   // one key per app
  strlcpy(g_bk[i].owner, owner, sizeof g_bk[i].owner); bkSave();
  portENTER_CRITICAL(&g_bkMux); g_bkRam[i].sh = false; portEXIT_CRITICAL(&g_bkMux);
  LOG_NIP46("[BK] bunker key bound to app %.12s\n", owner);
}
void bkMoveOwner(const char* from, const char* to){
  const int i = bkFindOwner(from); if(i < 0 || !to || strlen(to) != 64) return;
  strlcpy(g_bk[i].owner, to, sizeof g_bk[i].owner); bkSave();
  portENTER_CRITICAL(&g_bkMux); g_bkRam[i].sh = false; portEXIT_CRITICAL(&g_bkMux);
}
bool bkTokMatches(int i, const char* secret){
  if(i < 0 || i >= BK_MAX || !g_bk[i].used || !secret || strlen(secret) != 32) return false;
  uint8_t h[16]; bkTokHash(secret, h); return !memcmp(g_bk[i].tokH, h, 16);
}
// The record's key, from RAM or unwrapped by the SE (daily session: unlocked).
static bool bkKey(int i, uint8_t priv[32]){
  if(i < 0 || i >= BK_MAX || !g_bk[i].used || !wallet.unlocked) return false;
  bool have = false;
  portENTER_CRITICAL(&g_bkMux); if(g_bkRam[i].key){ memcpy(priv, g_bkRam[i].priv, 32); have = true; } portEXIT_CRITICAL(&g_bkMux);
  if(have) return true;
  if(!favilla::se_aes_unwrap_block_keyed(favilla::SE_OBJ_AES_WRAP_DAILY, g_bk[i].ct, g_bk[i].iv, priv)){
    LOG_NIP46("[BK] the SE would not open bunker key %d (locked?)\n", i); return false;
  }
  portENTER_CRITICAL(&g_bkMux); memcpy(g_bkRam[i].priv, priv, 32); g_bkRam[i].key = true; portEXIT_CRITICAL(&g_bkMux);
  return true;
}
// Record i's transport secret with an app (shared X), cached per record.
static bool bkShared(int i, const uint8_t peer[32], uint8_t shared[32]){
  bool hit = false;
  portENTER_CRITICAL(&g_bkMux);
  if(i >= 0 && i < BK_MAX && g_bkRam[i].sh && !memcmp(g_bkRam[i].peer, peer, 32)){ memcpy(shared, g_bkRam[i].shared, 32); hit = true; }
  portEXIT_CRITICAL(&g_bkMux);
  if(hit) return true;
  uint8_t priv[32]; if(!bkKey(i, priv)) return false;
  const bool ok = curve_ecdh_x(priv, peer, shared);
  mbedtls_platform_zeroize(priv, 32);
  if(ok){ portENTER_CRITICAL(&g_bkMux); memcpy(g_bkRam[i].peer, peer, 32); memcpy(g_bkRam[i].shared, shared, 32); g_bkRam[i].sh = true; portEXIT_CRITICAL(&g_bkMux); }
  return ok;
}
// The remote-signer pubkey for a bunker link: its own key, made on first use
// (while unlocked). Falls back to the Nostr key (old path) when no key can be
// made: locked, no SE randomness, the SE would not wrap, or the Bluetooth app
// has not said it listens for bunker keys.
static void bkSignerHexFor(const String& secret, char out[65]){
  toHex(wallet.pub, 32, out);
  if(secret.length() != 32 || !wallet.unlocked) return;
  if(nostrCarried() && !g_btbBkAware){ LOG_NIP46("[BK] Bluetooth app has not asked for bunker keys: link uses the Nostr key\n"); return; }
  int i = bkFindTok(secret.c_str());
  if(i < 0){
    for(int k = 0; k < BK_MAX && i < 0; k++) if(!g_bk[k].used) i = k;
    if(i < 0){   // full: the oldest record no app has redeemed
      uint32_t oa = 0xFFFFFFFF; for(int k = 0; k < BK_MAX; k++) if(!g_bk[k].owner[0] && g_bk[k].at <= oa){ oa = g_bk[k].at; i = k; }
      if(i < 0){ LOG_NIP46("[BK] every bunker key belongs to an app: link uses the Nostr key\n"); return; }
      bkDrop(i, "room for a new link");
    }
    uint8_t priv[32], pub[32], iv[16], ct[32];
    bool ok = favillaRandom(priv, 32) && bunkersign::makeKey(priv, pub) && favillaRandom(iv, 16) &&
              favilla::se_aes_wrap_block_keyed(favilla::SE_OBJ_AES_WRAP_DAILY, priv, iv, ct);
    if(ok){
      memset(&g_bk[i], 0, sizeof(BkRec)); g_bk[i].used = 1; bkTokHash(secret.c_str(), g_bk[i].tokH);
      memcpy(g_bk[i].pub, pub, 32); memcpy(g_bk[i].iv, iv, 16); memcpy(g_bk[i].ct, ct, 32); g_bk[i].at = millis();
      bkSave(); g_bkResub = true;
      portENTER_CRITICAL(&g_bkMux); memcpy(g_bkRam[i].priv, priv, 32); g_bkRam[i].key = true; g_bkRam[i].sh = false; portEXIT_CRITICAL(&g_bkMux);
      char ph[65]; toHex(pub, 32, ph); LOG_NIP46("[BK] new bunker key %.12s... for a link\n", ph);
    } else LOG_NIP46("[BK] could not make a bunker key (SE randomness or wrap): link uses the Nostr key\n");
    mbedtls_platform_zeroize(priv, 32);
    if(!ok) return;
  }
  toHex(g_bk[i].pub, 32, out);
}
// The #p filter for the relays: the Nostr key, then every bunker key.
String bkPFilter(){
  char h[65]; toHex(wallet.pub, 32, h);
  String f = String("\"") + h + "\"";
  for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used){ toHex(g_bk[i].pub, 32, h); f += ",\""; f += h; f += "\""; }
  return f;
}

// 128-bit bunker pairing token — a BEARER SECRET: anyone holding it can pair.
//
// F6: rewritten from "SE TRNG XOR esp_fill_random" for two reasons.
//
// 1. FAIL CLOSED. The old code did `if(!se_random(b,16)) memset(b,0,16)`,
//    which makes the XOR a NO-OP and silently degrades the token to the
//    ESP32 RNG alone. That is the same shape as the seed-generation defect
//    (F1) and the COLDCARD Mk3 failure: a check that runs, fails, and
//    changes nothing. A token that cannot be generated is a retry.
//
// 2. HASH, NOT XOR. Matches generateSeedEntropy(): concatenate-then-hash is
//    monotonic, so a weak or attacker-influenced input can never subtract.
//    XOR of two correlated sources annihilates; XOR with a zeroed buffer is
//    invisible. Truncating SHA-256 to 128 bits is standard and fine here.
//
bool bpGenSecretHex(char out[33]){
  uint8_t se[16], esp[16], digest[32];
  if(!favilla::se_random(se, 16)){
    LOG_KEY("[BP] se_random failed — refusing to mint a pairing token\n");
    mbedtls_platform_zeroize(se, sizeof(se));
    out[0] = 0;
    return false;
  }
  esp_fill_random(esp, 16);   // unbudgeted extra; cannot subtract

  mbedtls_sha256_context sha;
  mbedtls_sha256_init(&sha);
  mbedtls_sha256_starts(&sha, 0);
  mbedtls_sha256_update(&sha, (const uint8_t*)"FAVILLA-BPAIR-V1", 16);
  mbedtls_sha256_update(&sha, se,  16);
  mbedtls_sha256_update(&sha, esp, 16);
  mbedtls_sha256_finish(&sha, digest);
  mbedtls_sha256_free(&sha);

  toHex(digest, 16, out);     // 128-bit token, as before
  mbedtls_platform_zeroize(se, sizeof(se));
  mbedtls_platform_zeroize(esp, sizeof(esp));
  mbedtls_platform_zeroize(digest, sizeof(digest));
  return true;
}

// 11as (audit finding 5): randomness for NIP-44 nonces, NIP-04 IVs, the
// nostrconnect secret and the sealed Bitcoin state's AEAD nonce. Until now
// these came from esp_fill_random alone, whose entropy the IDF documents as
// reduced while the radio is off (air-gap lives, the zero-Wi-Fi SKU). Same
// shape as bpGenSecretHex: SE051 TRNG and the ESP32 RNG, concatenated and
// hashed with a label and a counter, 32 bytes per block, and FAIL CLOSED:
// no SE randomness, no nonce, and the caller does not encrypt.
bool favillaRandom(uint8_t* out, size_t n){
  static uint32_t ctr = 0;
  if(!out) return false;
  while(n){
    uint8_t se[32], esp[32], d[32];
    if(!favilla::se_random(se, 32)){
      LOG_KEY("[RNG] se_random failed - refusing to make a nonce\n");
      mbedtls_platform_zeroize(se, sizeof(se));
      return false;
    }
    esp_fill_random(esp, 32);
    uint32_t c = ctr++;
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, (const uint8_t*)"FAVILLA-RNG-V1", 14);
    mbedtls_sha256_update(&sha, se, 32);
    mbedtls_sha256_update(&sha, esp, 32);
    mbedtls_sha256_update(&sha, (const uint8_t*)&c, 4);
    mbedtls_sha256_finish(&sha, d);
    mbedtls_sha256_free(&sha);
    size_t k = n < 32 ? n : 32;
    memcpy(out, d, k); out += k; n -= k;
    mbedtls_platform_zeroize(se, sizeof(se));
    mbedtls_platform_zeroize(esp, sizeof(esp));
    mbedtls_platform_zeroize(d, sizeof(d));
  }
  return true;
}
int bpTokenFreeSlot(){
  for(int i=0;i<BP_TOK_MAX;i++) if(bpTokens[i].secretHex[0]==0) return i;
  int oldest=-1; uint32_t oa=0xFFFFFFFF;
  for(int i=0;i<BP_TOK_MAX;i++) if(bpTokens[i].consumed && bpTokens[i].createdAt<oa){oa=bpTokens[i].createdAt;oldest=i;}
  if(oldest<0){ oldest=0; oa=bpTokens[0].createdAt; for(int i=1;i<BP_TOK_MAX;i++) if(bpTokens[i].createdAt<oa){oa=bpTokens[i].createdAt;oldest=i;} }
  return oldest;
}
int bpMintToken(uint8_t role, const char* label, char outSecret[33]){
  int s = bpTokenFreeSlot();
  if(bpTokens[s].secretHex[0] && !bpTokens[s].consumed) bkDropTok(bpTokens[s].secretHex, "its link was replaced unused");   // 11hf
  memset(&bpTokens[s], 0, sizeof(BpToken));
  // F6: bpGenSecretHex now fails closed. Do NOT mint a slot with an empty
  // secret — secretHex[0]==0 is the "free slot" sentinel, so a silent
  // failure here would leave a token slot that looks empty while the caller
  // believes it holds a valid pairing secret.
  if(!bpGenSecretHex(bpTokens[s].secretHex)){
    memset(&bpTokens[s], 0, sizeof(BpToken));
    if(outSecret) outSecret[0] = 0;
    return -1;
  }
  bpTokens[s].role = role; bpTokens[s].consumed = 0;
  time_t now; time(&now);
  bpTokens[s].createdAt = (now > 1700000000L) ? (uint32_t)now : 0;
  strncpy(bpTokens[s].label, label?label:"", BP_LABEL_MAX-1);
  strcpy(outSecret, bpTokens[s].secretHex);
  bpSaveTokens();
  return s;
}
// 11hy (3 Dec 2026): a waiting link's public id for the phone page, so it can
// be listed and cancelled without the page ever holding its secret again.
// 12 hex of SHA-256 over a fixed tag and the secret.
static void bpTokId(int i, char out[13]){
  uint8_t d[32]; mbedtls_sha256_context c; mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, (const uint8_t*)"FAVILLA-BP-ID-v1", 16);
  mbedtls_sha256_update(&c, (const uint8_t*)bpTokens[i].secretHex, strlen(bpTokens[i].secretHex));
  mbedtls_sha256_finish(&c, d); mbedtls_sha256_free(&c);
  toHex(d, 6, out); mbedtls_platform_zeroize(d, 32);
}
static bool bpTokWaiting(int i){ return bpTokens[i].secretHex[0] && !bpTokens[i].consumed && bpTokens[i].role == BP_ROLE_SLAVE; }
String bpWaitingJson(){
  String out = "["; bool first = true;
  for(int i = 0; i < BP_TOK_MAX; i++){
    if(!bpTokWaiting(i)) continue;
    char id[13]; bpTokId(i, id);
    JsonDocument d; d["id"] = id; d["label"] = bpTokens[i].label; d["made"] = bpTokens[i].createdAt;
    String item; serializeJson(d, item);
    if(!first) out += ","; first = false; out += item;
  }
  return out + "]";
}
// Cancels one waiting link by its id: the secret is wiped and the link's own
// bunker key deleted, so the link opens nothing. False if no waiting link has it.
bool bpCancelWaiting(const char* id){
  if(!id || strlen(id) != 12) return false;
  for(int i = 0; i < BP_TOK_MAX; i++){
    if(!bpTokWaiting(i)) continue;
    char t[13]; bpTokId(i, t);
    if(strcmp(t, id)) continue;
    bkDropTok(bpTokens[i].secretHex, "its link was cancelled");
    mbedtls_platform_zeroize(&bpTokens[i], sizeof(BpToken));
    bpSaveTokens();
    return true;
  }
  return false;
}
int bpFindLiveToken(const char* secretHex){
  if(!secretHex || strlen(secretHex)!=32) return -1;
  for(int i=0;i<BP_TOK_MAX;i++){
    if(bpTokens[i].secretHex[0]==0 || bpTokens[i].consumed) continue;
    if(memcmp(bpTokens[i].secretHex, secretHex, 32)==0) return i;
  }
  return -1;
}
int bpClientFind(const char* pubHex){
  if(!pubHex || strlen(pubHex)!=64) return -1;
  for(int i=0;i<BP_ALLOW_MAX;i++)
    if(bpClients[i].pubHex[0] && memcmp(bpClients[i].pubHex,pubHex,64)==0) return i;
  return -1;
}
bool bpClientAuthorised(const char* pubHex){ return bpClientFind(pubHex) >= 0; }

// ── NIP-46 transport ECDH cache (20 Oct 2026) ───────────────────────────────
// Every bunker request costs four G0 operations, each of which refetches the
// Nostr key from the SE over the G0's session (~340 ms) before the maths:
// ECDH with the client key to open the envelope, ECDH with the DM sender to
// decrypt the DM, ECDH with the client key again to seal the reply, then the
// reply signature. Operations 1 and 3 are the SAME computation for every
// request in a session, so the shared X for an AUTHORISED bunker client is
// kept here and the G0 is skipped for it. Measured: ~2.9 s -> ~1.7 s per DM.
//
// What this does and does not expose: the ESP32 already holds the plaintext
// of every request and reply, so an ESP32 compromise gains nothing new from
// the transport secret - it cannot sign, and it cannot read DMs addressed to
// the owner (those need operation 2, which stays on the G0). Only client keys
// that are currently paired (bpClients) are cached; the cache is cleared on
// lock, sleep, bunker stop, revoke and unpair, and it is never served while
// the wallet is locked.
struct EcdhCacheEnt { uint8_t peer[32]; uint8_t shared[32]; bool valid; };
static EcdhCacheEnt g_ecdhCache[BP_ALLOW_MAX];
// 11al (12 Nov 2026, Josh's ruling A on issue #21): the same for ANY peer,
// not only bunker clients, so the inner seal of a gift wrap, a DM thread or a
// call's ICE and hang-up wraps to one person cost the G0 once per session
// (626 ms each). The outer wrap uses the sender's random one-time key and
// can never be cached, so a decrypt goes 1.29 s -> about 0.66 s, not to zero.
// Same exposure story as above (an unlocked KEY answers any ECDH the ESP32
// asks for anyway); cleared on lock (UV_FORGET), sleep, wipe and bunker stop.
static const int DM_CACHE_MAX = 16;   // 12 Nov bench: the DM backlog has more than 8 senders, 8 thrashed
static EcdhCacheEnt g_dmCache[DM_CACHE_MAX];
static uint8_t g_dmCacheNext = 0;
static bool (*g_ecdhInner)(const uint8_t peer_xonly32[32], uint8_t shared[32]) = nullptr;
static uint8_t g_ecdhCacheNext = 0;
static uint32_t g_ecdhHits = 0, g_ecdhMisses = 0;   // per-request stats, see [NIP46] served
static uint32_t g_nip46ReqStartMs = 0;
// The hook runs on the main loop (sign_event replies) AND on the NIP-46
// worker task (DM decrypts), so the table is guarded by a spinlock. The G0
// call itself stays outside it (the I2C mutex serialises that).
static portMUX_TYPE g_ecdhCacheMux = portMUX_INITIALIZER_UNLOCKED;
void ecdhCacheClear(){
  portENTER_CRITICAL(&g_ecdhCacheMux);
  mbedtls_platform_zeroize(g_ecdhCache, sizeof(g_ecdhCache));
  mbedtls_platform_zeroize(g_dmCache, sizeof(g_dmCache));
  g_ecdhCacheNext = 0; g_dmCacheNext = 0;
  portEXIT_CRITICAL(&g_ecdhCacheMux);
}
static bool ecdhCachedHook(const uint8_t peer[32], uint8_t shared[32]){
  if(!wallet.unlocked){ ecdhCacheClear(); }
  else {
    bool hit = false;
    portENTER_CRITICAL(&g_ecdhCacheMux);
    for(auto& e : g_ecdhCache){
      if(e.valid && memcmp(e.peer, peer, 32)==0){ memcpy(shared, e.shared, 32); hit = true; break; }
    }
    if(!hit) for(auto& e : g_dmCache){
      if(e.valid && memcmp(e.peer, peer, 32)==0){ memcpy(shared, e.shared, 32); hit = true; break; }
    }
    portEXIT_CRITICAL(&g_ecdhCacheMux);
    if(hit){ g_ecdhHits++; return true; }
  }
  g_ecdhMisses++;
  if(!g_ecdhInner || !g_ecdhInner(peer, shared)) return false;
  if(wallet.unlocked){
    char hex[65]; toHex(peer, 32, hex);
    if(bpClientAuthorised(hex)){
      portENTER_CRITICAL(&g_ecdhCacheMux);
      EcdhCacheEnt& e = g_ecdhCache[g_ecdhCacheNext];
      g_ecdhCacheNext = (g_ecdhCacheNext + 1) % BP_ALLOW_MAX;
      memcpy(e.peer, peer, 32); memcpy(e.shared, shared, 32); e.valid = true;
      portEXIT_CRITICAL(&g_ecdhCacheMux);
    } else {   // 11al: any other peer, round robin over the DM table
      int held = 0;
      portENTER_CRITICAL(&g_ecdhCacheMux);
      EcdhCacheEnt& e = g_dmCache[g_dmCacheNext];
      g_dmCacheNext = (g_dmCacheNext + 1) % DM_CACHE_MAX;
      memcpy(e.peer, peer, 32); memcpy(e.shared, shared, 32); e.valid = true;
      for(auto& x : g_dmCache) held += x.valid ? 1 : 0;
      portEXIT_CRITICAL(&g_ecdhCacheMux);
      Serial.printf("[DM] conversation key cached for %.8s... (%d of %d held this session)\n", hex, held, DM_CACHE_MAX);
    }
  }
  return true;
}
bool bpClientIsMaster(const char* pubHex){ int i=bpClientFind(pubHex); return i>=0 && bpClients[i].role==BP_ROLE_MASTER; }
int bpClientAdd(const char* pubHex, uint8_t role, const char* label){
  int i = bpClientFind(pubHex); const bool isNew = i < 0;
  if(i<0){ for(i=0;i<BP_ALLOW_MAX;i++) if(bpClients[i].pubHex[0]==0) break; }
  if(i>=BP_ALLOW_MAX) return -1;
  if(isNew && role != BP_ROLE_MASTER && !bpDmSet(pubHex, true)) return -1;   // 11kk: messages off first, then let in; never let in with them on
  memset(&bpClients[i], 0, sizeof(BpClient));
  strncpy(bpClients[i].pubHex, pubHex, 64);
  bpClients[i].role = role;
  strncpy(bpClients[i].label, label?label:"", BP_LABEL_MAX-1);
  time_t now; time(&now);
  bpClients[i].pairedAt = (now>1700000000L)?(uint32_t)now:0;
  bpClients[i].lastSeen = bpClients[i].pairedAt;
  bpSaveClients();
  return i;
}
void bpClientTouch(const char* pubHex){
  int i=bpClientFind(pubHex); if(i<0) return;
  time_t now; time(&now);
  if(now>1700000000L) bpClients[i].lastSeen=(uint32_t)now;   // lazy: not saved every touch
}
void bpRevokeSlave(int idx){
  if(idx<0||idx>=BP_ALLOW_MAX) return;
  if(bpClients[idx].role==BP_ROLE_MASTER) return;
  bkDropOwner(bpClients[idx].pubHex, "app revoked");   // 11hf
  memset(&bpClients[idx],0,sizeof(BpClient)); bpSaveClients();
}
void bpRevokeAllSlaves(){
  memset(bpGrace, 0, sizeof(bpGrace));
  for(int i=0;i<BP_ALLOW_MAX;i++) if(bpClients[i].role==BP_ROLE_SLAVE){ bkDropOwner(bpClients[i].pubHex, "all apps revoked"); memset(&bpClients[i],0,sizeof(BpClient)); }   // 11hf
  bpSaveClients();
}
// Revoke a SLAVE by its client pubkey (used by the remote master-only revoke
// method). Returns true if a slave was found and removed. NEVER revokes a
// master — masters can only be cleared physically via Rotate on the device, so
// even a compromised master cannot remotely decapitate the control plane.
bool bpRevokeSlaveByPubkey(const char* pubHex){
  int i = bpClientFind(pubHex);
  if(i<0) return false;
  if(bpClients[i].role==BP_ROLE_MASTER) return false;  // slaves only
  bkDropOwner(pubHex, "app revoked");   // 11hf
  bpDmSet(pubHex, false);               // 11hx: its messages setting goes with it
  memset(&bpClients[i],0,sizeof(BpClient)); bpSaveClients();
  ecdhCacheClear();
  return true;
}
// ── retry grace helpers ─────────────────────────────────────────────────────
void bpGraceArm(const char* secretHex, uint8_t role, const char* label, const char* pubHex){
  if(role != BP_ROLE_SLAVE || !secretHex || strlen(secretHex)!=32) return;   // never for masters
  BpGrace &g = bpGrace[bpGraceNext]; bpGraceNext = (bpGraceNext+1) % BP_GRACE_MAX;
  memset(&g, 0, sizeof(g));
  memcpy(g.secretHex, secretHex, 32);
  g.role = role;
  strncpy(g.label, label?label:"", BP_LABEL_MAX-1);
  strncpy(g.lastPub, pubHex?pubHex:"", 64);
  g.untilMs = millis() + BP_GRACE_MS;
  g.rebinds = 0;
}
// True if `secret` is a recently-consumed slave token still inside its grace
// window and `pubHex` has been bound in place of the previous client.
bool bpGraceRebind(const char* secret, const char* pubHex){
  if(!secret || strlen(secret)!=32 || !pubHex || strlen(pubHex)!=64) return false;
  for(int i=0;i<BP_GRACE_MAX;i++){
    BpGrace &g = bpGrace[i];
    if(g.secretHex[0]==0) continue;
    if((int32_t)(g.untilMs - millis()) <= 0){ memset(&g, 0, sizeof(g)); continue; }   // expired: wipe
    if(memcmp(g.secretHex, secret, 32)!=0) continue;
    if(g.rebinds >= BP_GRACE_REBINDS) return false;
    bool keepOn = false;
    if(g.lastPub[0] && strcmp(g.lastPub, pubHex)!=0){ keepOn = !bpDmOff(g.lastPub); bkMoveOwner(g.lastPub, pubHex); bpRevokeSlaveByPubkey(g.lastPub); }   // 11hx: the app keeps its messages setting   // old ephemeral key is abandoned; 11hf: its link's bunker key goes to the new one
    if(bpClientAdd(pubHex, g.role, g.label) < 0) return false;
    if(keepOn) bpDmSet(pubHex, false);   // the same app under a fresh key: what the owner chose stays
    strncpy(g.lastPub, pubHex, 64); g.lastPub[64]=0;
    g.rebinds++;
    return true;
  }
  return false;
}
void bpGraceWipe(){ memset(bpGrace, 0, sizeof(bpGrace)); }
// 11bl (issue #42): true while a client this KEY has not paired could still
// pair: a one-time token is live (unconsumed), or a just-used one is in its
// grace window. With neither, a stranger's request has nothing to do here.
bool bpConnectPossible(){
  for(int i=0;i<BP_TOK_MAX;i++) if(bpTokens[i].secretHex[0] && !bpTokens[i].consumed) return true;
  for(int i=0;i<BP_GRACE_MAX;i++)
    if(bpGrace[i].secretHex[0] && (int32_t)(bpGrace[i].untilMs - millis()) > 0 && bpGrace[i].rebinds < BP_GRACE_REBINDS) return true;
  return false;
}

// Build a JSON array of SLAVE pairings for the master client's list view.
// Masters are NOT included — the browser manages slaves only. Each entry:
// {"pubkey":"<hex>","label":"...","paired":<unix>}.
String bpPairingsJson(){
  String out = "[";
  bool first = true;
  for(int i=0;i<BP_ALLOW_MAX;i++){
    if(!bpClients[i].pubHex[0]) continue;
    if(bpClients[i].role!=BP_ROLE_SLAVE) continue;  // slaves only
    if(!first) out += ",";
    first = false;
    JsonDocument d;
    d["pubkey"] = bpClients[i].pubHex;
    d["label"]  = bpClients[i].label;
    d["paired"] = bpClients[i].pairedAt;
    d["dms"]    = !bpDmOff(bpClients[i].pubHex);   // 11hx: messages allowed for this app
    String item; serializeJson(d, item);
    out += item;
  }
  out += "]";
  return out;
}
// Rotate master: cascade — kill master + all slaves, burn every pending token,
// mint a fresh master bootstrap token (returned for QR display).
void bpRotateMaster(char outNewSecret[33]){
  memset(bpGrace, 0, sizeof(bpGrace));
  LOG_BOOT("[ROTATE] bpRotateMaster() ENTER\n");
  // Show what's about to be wiped
  int liveClients=0, liveToks=0;
  for(int i=0;i<BP_ALLOW_MAX;i++) if(bpClients[i].pubHex[0]) liveClients++;
  for(int i=0;i<BP_TOK_MAX;i++)   if(bpTokens[i].secretHex[0]) liveToks++;
  LOG_BOOT("[ROTATE] before: %d client(s), %d token(s)\n", liveClients, liveToks);
  for(int i=0;i<BP_ALLOW_MAX;i++)
    if(bpClients[i].pubHex[0])
      LOG_BOOT("[ROTATE]   client[%d] role=%d %.16s label=%s\n", i, (int)bpClients[i].role, bpClients[i].pubHex, bpClients[i].label);

  memset(bpClients, 0, sizeof(bpClients)); bpSaveClients();
  memset(bpTokens, 0, sizeof(bpTokens));
  bkDropAll("master rotated");   // 11hf
  if(bpMintToken(BP_ROLE_MASTER, "master", outNewSecret) < 0){
    // F6: entropy unavailable. The allowlist is already cleared, so the
    // device is unpaired with no bootstrap token — recoverable by retrying
    // the rotate. That is strictly better than publishing a bootstrap token
    // minted from a degraded source, which would be a live pairing bypass.
    LOG_BOOT("[ROTATE] FAILED: no entropy for master token — retry rotate\n");
    return;
  }

  LOG_BOOT("[ROTATE] after: allowlist cleared, NEW master token fp=%s\n", secretFp(outNewSecret));
  LOG_BOOT("[ROTATE] bpRotateMaster() EXIT\n");
}
// Ensure a live master bootstrap token exists when no master is paired.
void bpEnsureMasterToken(){
  for(int i=0;i<BP_ALLOW_MAX;i++) if(bpClients[i].pubHex[0] && bpClients[i].role==BP_ROLE_MASTER) return;
  for(int i=0;i<BP_TOK_MAX;i++) if(bpTokens[i].secretHex[0] && !bpTokens[i].consumed && bpTokens[i].role==BP_ROLE_MASTER) return;
  char s[33];
  if(bpMintToken(BP_ROLE_MASTER, "master", s) < 0){
    LOG_BOOT("[BPAIR] ensureMasterToken FAILED — no entropy, no token minted\n");
    return;
  }
  LOG_BOOT("[BPAIR] ensureMasterToken minted fresh master fp=%s\n", secretFp(s));
}
String bpCurrentMasterSecret(){
  for(int i=0;i<BP_TOK_MAX;i++)
    if(bpTokens[i].secretHex[0] && !bpTokens[i].consumed && bpTokens[i].role==BP_ROLE_MASTER)
      return String(bpTokens[i].secretHex);
  return "";
}
// Diagnostic: dump the full pairing-authority state to serial.
void bpDumpState(const char* tag){
  LOG_BOOT("[BPAIR] === state dump (%s) ===\n", tag);
  int nc=0,nt=0;
  for(int i=0;i<BP_ALLOW_MAX;i++) if(bpClients[i].pubHex[0]){
    nc++;
    LOG_BOOT("[BPAIR]   client[%d] role=%d %.16s... label=%s paired=%u\n",
             i,(int)bpClients[i].role,bpClients[i].pubHex,bpClients[i].label,bpClients[i].pairedAt);
  }
  for(int i=0;i<BP_TOK_MAX;i++) if(bpTokens[i].secretHex[0]){
    nt++;
    LOG_BOOT("[BPAIR]   token[%d] role=%d consumed=%d fp=%s label=%s\n",
             i,(int)bpTokens[i].role,(int)bpTokens[i].consumed,secretFp(bpTokens[i].secretHex),bpTokens[i].label);
  }
  LOG_BOOT("[BPAIR]   totals: %d client(s), %d token(s)\n", nc, nt);
}

// ── Nostr ──────────────────────────────────────────────────────────────────
// ── PSRAM allocator for ArduinoJson (bunker/signing path) ───────────────────
// Parsing a full Nostr event into a JsonDocument allocates large chunks of
// INTERNAL heap (a kind:3 contact list can hit 100KB+, per computeEventId's
// note). That internal pressure is exactly what forced NIP46_HARD_FLOOR up to
// 32000 and what refuses signs when the bunker's TLS session leaves only ~28KB
// internal free. Routing these documents' allocations to PSRAM (8MB free) keeps
// the parse off scarce internal RAM, so processing a request needs little
// internal and the floor can come down. Used ONLY on the NIP-46/signing docs
// below (small UI/config docs stay on the default allocator).
struct PsramJsonAllocator : ArduinoJson::Allocator {
  void* allocate(size_t n) override {
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM);
    return p ? p : malloc(n);                 // fallback if PSRAM exhausted
  }
  void deallocate(void* p) override { free(p); }
  void* reallocate(void* p, size_t n) override {
    void* q = heap_caps_realloc(p, n, MALLOC_CAP_SPIRAM);
    return q ? q : realloc(p, n);
  }
};
static PsramJsonAllocator g_psramJson;

// ── Big-JSON helpers (7 Oct 2026) ───────────────────────────────────────────
// serializeJson(v, String&) goes through ArduinoJson's 32-byte String writer:
// every 32 bytes it concat()s, and Arduino String reallocates to the exact new
// length each time — quadratic. A 100 KB contact list meant ~3000 reallocs of
// an ever-growing PSRAM block, seconds per call, and the bunker path did it
// three times per sign (params, result quoting, dedup copy): the follow was
// signed correctly but the client had timed out. One measure, one buffer, one
// copy instead.
static String jsonToStringBig(JsonVariantConst v){
  size_t n = measureJson(v);
  char* buf = (char*)heap_caps_malloc(n + 1, MALLOC_CAP_SPIRAM);
  if(!buf) buf = (char*)malloc(n + 1);
  if(!buf) return String();
  serializeJson(v, buf, n + 1);
  String out; out.reserve(n + 1); out = buf;
  free(buf); return out;
}
// JSON-quote a C string: the NIP-46 result for sign_event is the signed event
// JSON carried *as a JSON string*. Same escaping ArduinoJson produces for a
// string value (", \, control chars), without copying the event into a
// JsonDocument first.
static String jsonQuoteBig(const char* s){
  if(!s) return String("\"\"");
  size_t n = 2;
  for(const unsigned char* p = (const unsigned char*)s; *p; p++) n += (*p == '"' || *p == '\\') ? 2 : (*p < 0x20 ? 6 : 1);
  char* buf = (char*)heap_caps_malloc(n + 1, MALLOC_CAP_SPIRAM);
  if(!buf) buf = (char*)malloc(n + 1);
  if(!buf) return String();
  char* w = buf; *w++ = '"';
  static const char* kHexDigits = "0123456789abcdef";
  for(const unsigned char* p = (const unsigned char*)s; *p; p++){
    unsigned char c = *p;
    if(c == '"' || c == '\\'){ *w++ = '\\'; *w++ = (char)c; }
    else if(c == '\n'){ *w++ = '\\'; *w++ = 'n'; }
    else if(c == '\r'){ *w++ = '\\'; *w++ = 'r'; }
    else if(c == '\t'){ *w++ = '\\'; *w++ = 't'; }
    else if(c < 0x20){ *w++ = '\\'; *w++ = 'u'; *w++ = '0'; *w++ = '0'; *w++ = kHexDigits[c >> 4]; *w++ = kHexDigits[c & 15]; }
    else *w++ = (char)c;
  }
  *w++ = '"'; *w = 0;
  String out; out.reserve((size_t)(w - buf) + 1); out = buf;
  free(buf); return out;
}

// 11bl (issues #41, #45): a received Nostr event is checked the way every
// client checks one (src/nostr_verify.h): its id recomputed from its fields,
// and its BIP-340 signature by its pubkey. srcLen is the length of the JSON
// it came from (sizes the preimage buffer, taken from PSRAM).
bool vbh_schnorr_verify(const uint8_t pub32[32], const uint8_t msg32[32], const uint8_t sig64[64]);
static void* nvPsAlloc(size_t n){ void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM); return p ? p : malloc(n); }
bool nostrEventVerify(JsonVariantConst ev, size_t srcLen){
  return nostrverify::eventOk(ev, srcLen, vbh_schnorr_verify, nvPsAlloc);
}

static const char* g_canonText = nullptr; static size_t g_canonLen = 0;   // what the last id was made from (U375: a relay sign-in is handed to the signer whole)
bool computeEventId(const char* json_str,uint8_t* out32){
  g_canonLen = 0;
  JsonDocument doc(&g_psramJson); if(deserializeJson(doc,json_str)) return false;
  // The pubkey is part of the canonical id preimage. Some clients (e.g.
  // nostr.com) send sign_event WITHOUT a pubkey in the inner event, expecting
  // the signer to fill in its own. If we defaulted to "" here, we'd compute the
  // id over [0,"",...], sign that, and the client — which fills in the real
  // pubkey and strictly re-verifies — would reject the signature as
  // "improperly signed". So when pubkey is absent/empty, substitute the
  // device's own Nostr pubkey (hex of wallet.pub) before hashing.
  const char* pkField = doc["pubkey"] | "";
  char devPubHex[65]; devPubHex[0] = 0;
  const char* pkToUse = pkField;
  if(!pkField[0]){
    toHex(wallet.pub, 32, devPubHex);
    pkToUse = devPubHex;
    LOG_SIG("[eventId] client omitted pubkey — injecting device pubkey %.16s...\n", devPubHex);
  }
  // 11an: write the preimage exactly as JSON.stringify does (nostr_canon.h),
  // so the KEY's id matches every client's and a client's pre_id can be
  // checked instead of trusted. ArduinoJson's own serializer differs (raw
  // control characters), which is why the pre_id shortcut existed.
  // The buffer is large for kind:3 contact lists (many p-tags): PSRAM-backed,
  // allocated once.
  #define CANON_BUF_SZ NIP46_BIG_SZ
  static char* canonBuf = nullptr;
  if(!canonBuf){
    canonBuf = (char*)ps_malloc(CANON_BUF_SZ);
    if(!canonBuf) canonBuf = (char*)malloc(CANON_BUF_SZ);
    if(!canonBuf) return false;
  }
  size_t written = nostrcanon::eventPreimage(pkToUse, doc["created_at"], doc["kind"], doc["tags"],
                                             doc["content"] | "", canonBuf, CANON_BUF_SZ);
  if(written == 0){
    LOG_SIG("[eventId] REFUSED: event cannot be written the way clients hash it (float, object, or too large)\n");
    return false;
  }
  LOG_SIG("[eventId] canonical (first 120): %.120s\n", canonBuf);
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx,0);
  mbedtls_sha256_update(&ctx,(const uint8_t*)canonBuf,written);
  mbedtls_sha256_finish(&ctx,out32); mbedtls_sha256_free(&ctx);
  g_canonText = canonBuf; g_canonLen = written;
  return true;
}
// ── Approval line builder ─────────────────────────────────────────────────
// Centralised so that NIP-46 and PWA sign paths produce identical, accurate
// approval screens. Walks the event's tags array to extract semantic info
// for known kinds (currently kind 9734 zap requests).
//
// Writes into the global approvalLine1 (kind badge) and approvalLine2
// (content preview / extra detail). Both are 48-char buffers so we
// truncate aggressively to fit the small TFT.
//
// Takes JsonVariantConst so it accepts both a JsonDocument (NIP-46 path)
// and a JsonObject sub-element (PWA path passes doc["event"]).
// Append to approvalBody safely (no overflow). Used to assemble the full
// scrollable detail for the Nostr sign screen.
static void approvalBodyAppend(const char* s){
  size_t cur = strlen(approvalBody);
  if(cur >= APPROVAL_BODY_SZ-1) return;
  strncat(approvalBody, s, APPROVAL_BODY_SZ-1-cur);
}
static void approvalDetailsAppend(const char* s){
  if(!approvalDetails) return;
  size_t cur = strlen(approvalDetails);
  if(cur >= APPROVAL_DET_SZ-1) return;
  strncat(approvalDetails, s, APPROVAL_DET_SZ-1-cur);
}
// 11hb: a 64-hex key or id as a shortened bech32 ("npub1" + 11 ... last 10),
// the form used on every sign-screen line. False if it is not 64 hex.
static bool apvShortBech(const char* hrp, const char* hex, char* out, size_t n){
  uint8_t b[32]; char full[100];
  if(!hex || strlen(hex) != 64 || !fromHex(hex, b, 32)) return false;
  bech32Encode(hrp, b, 32, full);
  const size_t L = strlen(full);
  if(L > 30) snprintf(out, n, "%.16s...%s", full, full + L - 10); else snprintf(out, n, "%s", full);
  return true;
}
// A relay or web address without its scheme, cut to fit one line.
static void apvShortUrl(const char* u, char* out, size_t n){
  const char* p = strstr(u, "://"); p = p ? p + 3 : u;
  const size_t L = strlen(p);
  if(L > 30) snprintf(out, n, "%.27s...", p); else snprintf(out, n, "%s", p);
}
// The event's text into approvalBody, with each nostr:<bech32> mention
// shortened to "npub1mnfk8hzyfk2...08xsmf2twd" (display only: the event is
// signed as sent). A text too long for the buffer is cut at a character
// boundary with a line saying how much is not shown.
static void apvAppendContent(const char* c){
  size_t o = strlen(approvalBody);
  const size_t lim = APPROVAL_BODY_SZ - 80;
  const char* p = c;
  while(*p && o < lim){
    if(!strncmp(p, "nostr:", 6)){
      const char* q = p + 6; size_t L = 0;
      while((q[L] >= 'a' && q[L] <= 'z') || (q[L] >= '0' && q[L] <= '9')) L++;
      if(L > 30 && memchr(q, '1', L)){
        char t[40]; snprintf(t, sizeof t, "%.16s...%.10s", q, q + L - 10);
        const size_t tl = strlen(t);
        if(o + tl >= lim) break;
        memcpy(approvalBody + o, t, tl); o += tl; p = q + L; continue;
      }
    }
    approvalBody[o++] = *p++;
  }
  if(*p){
    while(o > 0 && p > c && (((uint8_t)*p) & 0xC0) == 0x80){ o--; p--; }   // never split a character
    approvalBody[o] = 0;
    char m[64]; snprintf(m, sizeof m, "\n... (cut: %u more characters not shown)", (unsigned)strlen(p));
    approvalBodyAppend(m);
  } else approvalBody[o] = 0;
}

bool signingIsManual();   // signing_settings.inc (included at the end of this file)
// ── Read gate (11au, 12 Nov 2026, Josh's ruling: Manual mode asks for
// reading as well as sending). In Manual signing mode a paired phone or a
// NIP-46 client may decrypt messages only inside a window the owner opened on
// the KEY: the first decrypt shows a READ REQUEST screen (same approval
// renderer, hold ENTER), and an approval allows reading for READ_ALLOW_MS.
// Selective and Auto read without a prompt, as before. A refusal is
// remembered for READ_REFUSE_MS so a phone retrying in a loop does not keep
// the screen up. Everything else about decrypt (paired session, unlocked
// wallet) is unchanged; this sits on top.
#define READ_ALLOW_MS   (10UL*60UL*1000UL)
#define READ_REFUSE_MS  (15UL*1000UL)
static volatile unsigned long g_readAllowUntil = 0;   // millis() the window closes; 0 = closed
static volatile unsigned long g_readRefusedAt  = 0;
static volatile bool g_readPending = false;          // READ REQUEST on the screen
static volatile bool g_readPendingNip46 = false;     // the held request is a NIP-46 one, snapshotted below
// The held NIP-46 request is copied out of the pending* globals, which the
// next request overwrites (a hazard the sign_event hold shares; here the
// copy makes the held decrypt immune to it).
static char  g_readHeldId[128] = {0}, g_readHeldFrom[65] = {0}, g_readHeldMethod[24] = {0};
static char* g_readHeldParams = nullptr;   // PSRAM, PENDING_PARAMS_SZ
bool readGateOpen(){
  if(!signingIsManual()) return true;
  return g_readAllowUntil && (long)(millis() - g_readAllowUntil) < 0;
}
// ── Reading limit (11fz, 27 Nov 2026): one app reading a lot, quickly ──────
// In every signing mode, each app (a NIP-46 client by its pubkey, or the
// paired phone for the /api/ routes, over Wi-Fi or the app channel) may
// decrypt READ_BURST_MAX messages in READ_BURST_MS without a prompt. One more
// puts READ REQUEST up for that app; allowing gives it READ_ALLOW_MS with no
// count, refusing shuts it out for READ_BURST_REFUSE_MS. Other apps carry on.
// Settings > Security > Reading limit turns it off (on by default). Counts
// live in RAM only and start again at every lock.
#define READ_BURST_MAX       100
#define READ_BURST_MS        (10UL*60UL*1000UL)
#define READ_BURST_REFUSE_MS (10UL*60UL*1000UL)
#define READ_METERS          6
bool g_readLimitOn = true;
struct ReadMeter { char who[65]; uint16_t n; unsigned long since, freeUntil, shutUntil, used; };
static ReadMeter g_rm[READ_METERS];
static int g_readAskSlot = -1;          // the meter whose limit put READ REQUEST up; -1 = the Manual gate
static const char* READ_PHONE = "phone";
void loadReadLimit(){ Preferences p; p.begin("signing", true); g_readLimitOn = p.getBool("rdlim", true); p.end(); }
void saveReadLimit(){ Preferences p; p.begin("signing", false); p.putBool("rdlim", g_readLimitOn); p.end(); }
static bool rmLive(unsigned long until){ return until && (long)(millis() - until) < 0; }
static int readMeterSlot(const char* who){
  int free = -1, old = 0;
  for(int i = 0; i < READ_METERS; i++){
    if(g_rm[i].who[0] && strcmp(g_rm[i].who, who) == 0) return i;
    if(!g_rm[i].who[0]){ if(free < 0) free = i; }
    else if(g_rm[i].used < g_rm[old].used) old = i;
  }
  int s = free >= 0 ? free : old;   // full: the least recently used goes
  memset(&g_rm[s], 0, sizeof(g_rm[s]));
  strlcpy(g_rm[s].who, who, sizeof(g_rm[s].who));
  return s;
}
// True when this app may read now without asking (counts nothing).
bool readMeterOk(const char* who){
  if(!g_readLimitOn) return true;
  ReadMeter& m = g_rm[readMeterSlot(who)];
  m.used = millis();
  if(rmLive(m.freeUntil)) return true;
  if(!m.since || millis() - m.since >= READ_BURST_MS){ m.since = millis(); m.n = 0; }
  return m.n < READ_BURST_MAX;
}
bool readMeterShut(const char* who){
  if(!g_readLimitOn) return false;
  return rmLive(g_rm[readMeterSlot(who)].shutUntil);
}
// One message read by this app.
void readMeterCount(const char* who){
  if(!g_readLimitOn) return;
  ReadMeter& m = g_rm[readMeterSlot(who)];
  if(rmLive(m.freeUntil)) return;
  if(!m.since || millis() - m.since >= READ_BURST_MS){ m.since = millis(); m.n = 0; }
  if(m.n < 0xFFFF) m.n++;
}
void readMeterReset(){ memset(g_rm, 0, sizeof(g_rm)); g_readAskSlot = -1; }   // lock
void readGateGrant(){
  g_readAllowUntil = millis() + READ_ALLOW_MS; if(!g_readAllowUntil) g_readAllowUntil = 1; g_readRefusedAt = 0;
  if(g_readAskSlot >= 0){ ReadMeter& m = g_rm[g_readAskSlot]; m.freeUntil = millis() + READ_ALLOW_MS; if(!m.freeUntil) m.freeUntil = 1; m.n = 0; m.since = 0; m.shutUntil = 0; g_readAskSlot = -1; }
}
// A refusal of the Manual gate holds every reader off for READ_REFUSE_MS (as
// 11au); a refusal at the reading limit shuts out that one app only.
void readGateRefuse(){
  if(g_readAskSlot >= 0){ g_rm[g_readAskSlot].shutUntil = millis() + READ_BURST_REFUSE_MS; if(!g_rm[g_readAskSlot].shutUntil) g_rm[g_readAskSlot].shutUntil = 1; g_readAskSlot = -1; return; }
  g_readRefusedAt = millis(); if(!g_readRefusedAt) g_readRefusedAt = 1;
}
void readGateClose(){ g_readAllowUntil = 0; readMeterReset(); }   // lock, sleep, mode change
bool readGateRefusedRecently(){ return g_readRefusedAt && (millis() - g_readRefusedAt) < READ_REFUSE_MS; }
// Puts READ REQUEST on the screen (once). what: "your phone" / a client label.
// meterWho: the app whose reading limit was reached, or nullptr for the Manual gate.
void readGateAsk(const char* who, bool nip46, const char* meterWho = nullptr){
  if(g_readPending) return;
  g_readPending = true; g_readPendingNip46 = nip46;
  g_readAskSlot = meterWho ? readMeterSlot(meterWho) : -1;
  pendingApproval = true;
  approvalExtrasClear();
  snprintf(approvalLine1, sizeof(approvalLine1), "Read messages");
  snprintf(approvalLine2, sizeof(approvalLine2), "%s", who);
  approvalBody[0] = 0;
  approvalBodyAppend(who);
  if(meterWho){
    char t[160];
    snprintf(t, sizeof t, " has read %d messages in 10 minutes and wants more.\n\nHold ENTER to let it read for 10 minutes. BACK stops it for 10 minutes.", READ_BURST_MAX);
    approvalBodyAppend(t);
  } else {
    approvalBodyAppend(" wants to read your messages.\n\nManual mode asks before reading as well as before sending. Hold ENTER to allow reading for 10 minutes.");
  }
  lastActivity = millis(); buzzerSignRequest();
}
// The whole check for one read, at every decrypt route. READ_GO = go ahead
// (counted), READ_NO = refused, READ_ASK = it needs the owner: the caller puts
// READ REQUEST up with readAskFor() (or, while one is up, waits as before).
enum { READ_GO = 0, READ_NO = 1, READ_ASK = 2 };
int readCheck(const char* meterWho){
  if(readMeterShut(meterWho)) return READ_NO;
  bool gate = readGateOpen(), meter = readMeterOk(meterWho);
  if(gate && meter){ readMeterCount(meterWho); return READ_GO; }
  if(!gate && readGateRefusedRecently()) return READ_NO;
  return READ_ASK;
}
// Which question READ_ASK needs: the Manual gate first, else this app's limit.
const char* readAskFor(const char* meterWho){ return readGateOpen() ? meterWho : nullptr; }
// Snapshot the current NIP-46 request and put READ REQUEST up. False = no memory.
bool readGateHoldNip46(const char* meterWho){
  if(!g_readHeldParams) g_readHeldParams = (char*)heap_caps_malloc(PENDING_PARAMS_SZ, MALLOC_CAP_SPIRAM);
  if(!g_readHeldParams) return false;
  strlcpy(g_readHeldId, pendingId, sizeof(g_readHeldId));
  strlcpy(g_readHeldFrom, pendingFrom, sizeof(g_readHeldFrom));
  strlcpy(g_readHeldMethod, pendingMethod, sizeof(g_readHeldMethod));
  strlcpy(g_readHeldParams, pendingParams ? pendingParams : "", PENDING_PARAMS_SZ);
  int ci = bpClientFind(pendingFrom);
  readGateAsk((ci>=0 && bpClients[ci].label[0]) ? bpClients[ci].label : "A client", true, meterWho);
  return true;
}

void buildApprovalLines(JsonVariantConst evt){
  int ekind = evt["kind"] | -1;
  g_signKind = ekind;   // remember for the contextual success icon
  approvalLine1[0] = 0;
  approvalLine2[0] = 0;
  approvalBody[0] = 0;
  g_approval_scroll = 0;   // reset scroll for the new request

  approvalExtrasClear();

  // ── 11hb (Josh, 30 Nov 2026): what the event DOES, in words ──
  // Big title = what it is (Note, Reply, Follow list, Delete...). Grey lines
  // under it = what the tags do ("to a note, 2 people, #bitcoin", "412
  // people", "Replaces your whole follow list"). Tags the KEY has no words for
  // add a brass "+ N other tags, DOWN to see", so nothing is hidden. Under the
  // rule: the text, in full, with nostr: mentions shortened to the same
  // npub1...xxxx form as DETAILS. Last, DETAILS (grey): kind, tag count and
  // every tag, a p as an npub and an e/q as a note1 id (11ha did the npub).
  // 11gt's rule holds: the tag list is capped (about 2.4 KB, then a count of
  // the rest), and the text is cut only with a line saying so.
  JsonArrayConst tags = evt["tags"].as<JsonArrayConst>();
  const int nt = tags.isNull() ? 0 : (int)tags.size();
  int nE = 0, nEMention = 0, nP = 0, nQ = 0, nA = 0, nT = 0, nR = 0, nOther = 0;
  long zapMsat = 0;
  char tag1[16] = "", firstP[40] = "", where1[40] = "";
  {
    char h[48]; snprintf(h, sizeof h, "Kind %d, %d tag%s", ekind, nt, nt == 1 ? "" : "s");
    approvalDetailsAppend(h);
    int shown = 0;
    for(JsonVariantConst t : tags){
      const char* k = (t.size() >= 1) ? t[0].as<const char*>() : nullptr;
      const char* v = (t.size() >= 2) ? t[1].as<const char*>() : nullptr;
      if(!k){ nOther++; }
      else if(!strcmp(k, "e")){ nE++; const char* mk = (t.size() >= 4) ? t[3].as<const char*>() : nullptr; if(mk && !strcmp(mk, "mention")) nEMention++; }
      else if(!strcmp(k, "p")){ nP++; if(!firstP[0] && v) apvShortBech("npub", v, firstP, sizeof firstP); }
      else if(!strcmp(k, "q")) nQ++;
      else if(!strcmp(k, "a")) nA++;
      else if(!strcmp(k, "t")){ nT++; if(!tag1[0] && v) snprintf(tag1, sizeof tag1, "%.14s", v); }
      else if(!strcmp(k, "r")){ nR++; if(!where1[0] && v) apvShortUrl(v, where1, sizeof where1); }
      else if(!strcmp(k, "relay") || !strcmp(k, "u")){ if(!where1[0] && v) apvShortUrl(v, where1, sizeof where1); }
      else if(!strcmp(k, "amount")){ if(v) zapMsat = atol(v); }
      // Everyday tags that change nothing a person would decline over: listed
      // in DETAILS, not counted as "other".
      else if(!strcmp(k, "client") || !strcmp(k, "alt") || !strcmp(k, "emoji") || !strcmp(k, "imeta")
           || !strcmp(k, "subject") || !strcmp(k, "nonce") || !strcmp(k, "relays") || !strcmp(k, "lnurl")
           || !strcmp(k, "k") || !strcmp(k, "method") || !strcmp(k, "challenge") || !strcmp(k, "content-warning")){}
      else nOther++;
      if(strlen(approvalDetails) > 2400) continue;   // keep counting, stop listing
      shown++;
      if(!k) continue;
      char vshort[48], line[80];
      if(v){
        if((!strcmp(k, "p")) && apvShortBech("npub", v, vshort, sizeof vshort)){}
        else if((!strcmp(k, "e") || !strcmp(k, "q")) && apvShortBech("note", v, vshort, sizeof vshort)){}
        else snprintf(vshort, sizeof vshort, "%.46s", v);
        snprintf(line, sizeof line, "\n[%.12s] %s", k, vshort);
      } else snprintf(line, sizeof line, "\n[%.12s]", k);
      approvalDetailsAppend(line);
    }
    if(shown < nt){ char m[48]; snprintf(m, sizeof m, "\n(%d more tags not shown)", nt - shown); approvalDetailsAppend(m); }
  }

  // The text, under the rule.
  {
    const char* content = evt["content"] | "";
    if(content[0]) apvAppendContent(content);
    else approvalBodyAppend("(no text)");
  }

  // Title and the lines under it.
  auto plural = [](char* o, size_t n, int c, const char* one, const char* many){ snprintf(o, n, "%d %s", c, c == 1 ? one : many); };
  const char* title = nullptr;
  char* s0 = approvalSub[0]; char* s1 = approvalSub[1];
  const size_t SN = sizeof approvalSub[0];
  switch(ekind){
    case 0:  title = "Profile update"; snprintf(s0, SN, "Your name, picture and bio"); break;
    case 1: case 1111: {
      const bool reply = (nE - nEMention) > 0 || ekind == 1111;
      title = ekind == 1111 ? "Comment" : reply ? "Reply" : "Note";
      // Parts fill the first line up to about 36 characters (216 px of Inter
      // 12), then the second, so a long list wraps instead of being cut.
      char b[32];
      auto add = [&](const char* x){
        char* ln = (s1[0] || (s0[0] && strlen(s0) + 2 + strlen(x) > 36)) ? s1 : s0;
        if(ln[0]) strlcat(ln, ", ", SN);
        strlcat(ln, x, SN);
      };
      if(reply) add("to a note");
      if(nQ + nEMention){ plural(b, sizeof b, nQ + nEMention, "quoted note", "quoted notes"); add(b); }
      if(nP){ plural(b, sizeof b, nP, "person", "people"); add(b); }
      if(nT){ snprintf(b, sizeof b, nT > 1 ? "#%s +%d" : "#%s", tag1, nT - 1); add(b); }
      if(!s0[0]) snprintf(s0, SN, "Text only");
      break; }
    case 3:  title = "Follow list"; plural(s0, SN, nP, "person", "people"); snprintf(s1, SN, "Replaces your whole follow list"); break;
    case 5:  title = "Delete"; plural(s0, SN, nE + nA, nA ? "item" : "note", nA ? "items" : "notes"); break;
    case 6: case 16: title = "Repost"; snprintf(s0, SN, "a note"); break;
    case 7: {
      title = "Reaction";
      const char* c = evt["content"] | "";
      snprintf(s0, SN, (!strcmp(c, "+") || !c[0]) ? "Like, to a note" : !strcmp(c, "-") ? "Dislike, to a note" : "to a note");
      break; }
    case 4:  title = "Old-style DM"; if(firstP[0]) snprintf(s0, SN, "to %s", firstP); break;
    case 13: title = "Sealed message"; snprintf(s0, SN, "The KEY can't read what's inside"); break;
    case 10000: title = "Mute list"; plural(s0, SN, nt, "item", "items"); snprintf(s1, SN, "Replaces your whole mute list"); break;
    case 10002: title = "Relay list"; plural(s0, SN, nR, "relay", "relays"); snprintf(s1, SN, "Replaces your relay list"); break;
    case 22242: title = "Relay sign-in"; if(where1[0]) snprintf(s0, SN, "%s", where1); break;
    case 27235: title = "Website sign-in"; if(where1[0]) snprintf(s0, SN, "%s", where1); break;
    case 30023: title = "Article"; break;
    case 9734: {
      const long sats = zapMsat / 1000;
      snprintf(approvalLine1, sizeof approvalLine1, "Zap  %ld sat%s", sats, sats == 1 ? "" : "s");
      snprintf(s0, SN, firstP[0] ? "to %s" : "(no recipient)", firstP);
      break; }
    default:
      snprintf(approvalLine1, sizeof approvalLine1, "Event  kind %d", ekind);
      if(nt) plural(s0, SN, nt, "tag", "tags"); else snprintf(s0, SN, "No tags");
      nOther = 0;   // the count above already says how many; all of them are in DETAILS
      break;
  }
  if(title) snprintf(approvalLine1, sizeof approvalLine1, "%s", title);
  if(nOther > 0){
    char* slot = !s0[0] ? s0 : !s1[0] ? s1 : approvalSub[2];
    snprintf(slot, SN, "+ %d other tag%s, DOWN to see", nOther, nOther == 1 ? "" : "s");
  }
}

bool signNostrEvent(const char* unsigned_json,char* out,size_t out_max){
  if(!wallet.exists||!wallet.unlocked) return false;
  if(!unsigned_json || !out || out_max < 2) return false;
  uint8_t msg[32];
  // 11an (audit finding 1): the KEY computes the id itself, always. A pre_id
  // the phone sent is checked against it and a mismatch is refused: until now
  // the pre_id was signed unchecked, so a client could show one event on the
  // screen and have another signed. The pre_id belongs to the PWA flow only
  // (its event sits in iosSignEvent); the NIP-46 paths pass their own buffers
  // and are not judged against a phone's stale pre_id.
  if(!computeEventId(unsigned_json,msg)) return false;
  if(unsigned_json==iosSignEvent && strlen(iosPreEventId)==64){
    uint8_t claimed[32];
    if(!fromHex(iosPreEventId,claimed,32)) return false;
    if(memcmp(claimed,msg,32)!=0){
      char kh[65]; toHex(msg,32,kh);
      LOG_SIG("[sign] REFUSED: pre_id %.16s... is not the id of the event shown (%.16s...)\n", iosPreEventId, kh);
      return false;
    }
  }
  // U375: a relay sign-in (kind 22242) goes to the signer whole. It checks the kind itself and
  // signs that one without a press; anything else is refused there and asked for on the screen.
  if(g_canonLen && g_canonLen < 512 && g0_press_present() && strstr(g_canonText, ",22242,[[")) g0_press_relay_signin((const uint8_t*)g_canonText, g_canonLen);
  // SE051: unwrap scalar on SE, BIP-340 Schnorr on ESP32, scalar zeroed inside.
  // Fail-closed if no PIN session is open (replaces the old zero-key guard).
  uint8_t sig[64]; if(!favilla::se_schnorr_sign(msg,sig)){ return false; }
  char id_hex[65],sig_hex[129];
  toHex(msg,32,id_hex); toHex(sig,64,sig_hex);
  // Always populate iosSignSigHex regardless of re-serialize success.
  // This is what the PWA prefers — it has the unsigned event already and
  // can assemble the final signed event itself with just the sig + id.
  // Re-serializing into out below may fail for events > MAX_JSON_SIZE
  // (kind-3 follow lists with many tags), but the sig is always valid.
  strncpy(iosSignSigHex, sig_hex, 128); iosSignSigHex[128] = 0;
  // For LARGE events (kind:3 contact lists with thousands of tags), re-parsing
  // the full event into a JsonDocument allocates 100KB+ of INTERNAL heap and
  // frees it — shredding the largest contiguous block from ~53KB to ~32KB, below
  // what a TLS/WSS handshake needs. That's what kills the bunker relay connection
  // after a follow (ws1=0 ws2=0, only a reboot recovers). The bunker/PWA client
  // only consumes {id,sig} and reassembles the full event itself, so for big
  // events we skip the re-parse entirely and return the stub. This is the
  // primary path for large events, not a fallback.
  // Threshold raised 4096 -> 12288: the re-parse below now allocates via
  // g_psramJson (PSRAM), so the old internal-heap-shredding rationale no
  // longer applies at this size. Up to ~12KB we return the FULL signed event
  // (bunker clients require it — they can't use a sig-only stub); truly huge
  // events (kind:3 mega follow lists) still take the stub path, and a
  // serialize overflow below falls back to the stub regardless.
  // 7 Oct 2026: the fixed 12 KB threshold is gone. The bunker path now hands
  // a NIP46_BIG_SZ output buffer and PSRAM-backed JsonDocuments, so a 100 KB
  // kind:3 round-trips as a FULL signed event (standard NIP-46 clients cannot
  // use a sig-only stub). The stub remains for callers whose buffer cannot
  // hold the event (the PWA's 16 KB /api/sign staging — it reassembles from
  // id+sig anyway, and uses /api/sig for big events).
  if(strlen(unsigned_json) + 256 > out_max){
    snprintf(out, out_max, "{\"id\":\"%s\",\"sig\":\"%s\"}", id_hex, sig_hex);
    return true;
  }
  // Defensive: parse the event JSON to add id/sig. If parse fails (heap
  // pressure, truncated buffer, malformed JSON), write a minimal JSON
  // object with just id/sig so the PWA can still assemble its event.
  // Without this guard, doc["id"]=... on a failed-parse JsonDocument
  // can write into junk memory (StoreProhibited crash).
  JsonDocument doc(&g_psramJson);
  DeserializationError jerr = deserializeJson(doc,unsigned_json);
  if(jerr || !doc.is<JsonObject>()){
    // Parse failed — return a minimal stub that contains the sig.
    // PWA will reassemble using its own copy of the unsigned event.
    snprintf(out, out_max, "{\"id\":\"%s\",\"sig\":\"%s\"}", id_hex, sig_hex);
    return true;
  }
  doc["id"]=id_hex; doc["sig"]=sig_hex;
  // If the client sent the event without a pubkey (e.g. nostr.com), the id was
  // computed over the device pubkey above — so the RETURNED event must carry
  // that same pubkey, or the client can't verify (it has id+sig but no key to
  // check against / a different reconstructed id). Inject it when absent.
  {
    const char* existingPk = doc["pubkey"] | "";
    if(!existingPk[0]){
      char devPubHex2[65]; toHex(wallet.pub, 32, devPubHex2);
      doc["pubkey"] = devPubHex2;
    }
  }
  // 11ao: written with nostr_canon.h, not serializeJson. ArduinoJson writes
  // control characters raw, which is not JSON: a note with \u0001 in it was
  // signed correctly but the phone could not parse the reply (bench, 12 Nov
  // 2026). Relays would have refused the same text from the bunker path.
  size_t written = nostrcanon::serialize(doc.as<JsonVariantConst>(), out, out_max);
  if(written == 0){
    // Did not fit, or a value the writer refuses — same fallback.
    snprintf(out, out_max, "{\"id\":\"%s\",\"sig\":\"%s\"}", id_hex, sig_hex);
  }
  return true;
}

bool publishEvent(const char* signed_json){
  wifiHoldAwake();   // publishing (follow list, notes, ...) wants the radio awake for the relay round-trips
  // Use static buffer to avoid heap fragmentation from String concatenation
  static PS_ARRAY(char, pubBuf, MAX_JSON_SIZE + 16);
  snprintf(pubBuf, sizeof(pubBuf), "[\"EVENT\",%s]", signed_json);
  // Extract event ID and kind without heap allocation
  JsonDocument tmp(&g_psramJson); deserializeJson(tmp, signed_json);
  const char* eid = tmp["id"]|"";
  int kind = tmp["kind"]|-1;
  // Bunker-only relays (e.g. relay.nsec.app) reject anything that isn't
  // kind 24133/24135 with "blocked: only kind 24133 and 24135 is accepted".
  // Skip those relays for non-bunker events. Without this, kind 10002
  // (relay list) and other non-bunker traffic gets retried to nsec.app
  // by the outbox, holding heap and spamming the relay with rejections.
  bool isBunkerKind = (kind == 24133 || kind == 24135);
  bool relay1IsBunkerOnly = false;
  if(ncSession.active && strlen(ncSession.relay1)>0){
    relay1IsBunkerOnly = (strstr(ncSession.relay1, "nsec.app") != nullptr);
  } else {
    relay1IsBunkerOnly = true;  // default relay 1 is relay.nsec.app
  }
  bool skip1 = !isBunkerKind && relay1IsBunkerOnly;
  outboxAdd(pubBuf, eid, skip1, false);
  if(wsInitialised && !skip1) webSocket.sendTXT(pubBuf);
  if(ws2Initialised) webSocket2.sendTXT(pubBuf);
  return true;
}
void publishBootstrapEvents(){
  if(!wallet.exists||!wallet.unlocked||bootstrapDone) return;
  bootstrapDone=true;
  static PS_ARRAY(char, signedBuf, MAX_JSON_SIZE);
  char ourHex[65]; toHex(wallet.pub,32,ourHex);
  time_t now; time(&now); long ts=(long)now;
  String k10002=String("{\"kind\":10002,\"content\":\"\",\"tags\":[[\"r\",\"wss://relay.primal.net\"],[\"r\",\"wss://nos.lol\"]],\"created_at\":")+ts+",\"pubkey\":\""+ourHex+"\"}";
  if(signNostrEvent(k10002.c_str(),signedBuf,sizeof(signedBuf))) publishEvent(signedBuf);
  // kind 0 profile publish removed — device must not overwrite user's Nostr profile
}
