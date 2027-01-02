// key/bunker.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Remote signing (NIP-46): receiving, decrypting, checking and answering requests from relays.

// ── NIP-46 ────────────────────────────────────────────────────────────────
#define DEDUP_SIZE 64   // was 8 — too small: a NIP-17 gift-wrap flood (many
                        // kind:24133 events arriving fast across the signer +
                        // signer2 subscriptions, plus client retries) cycled an
                        // 8-slot ring in well under a second, so a sign_event
                        // arriving mid-flood could be evicted/mis-handled while
                        // notes sent in a quiet moment got through. 64 slots
                        // comfortably spans a burst. (~4KB static, fine.)
static char (*seenIds)[65] = (char(*)[65])psBootCalloc(DEDUP_SIZE * 65);   // 2 Nov 2026: PSRAM (see psBootCalloc)
static int seenIdx=0;
bool isDup(const String& id){for(int i=0;i<DEDUP_SIZE;i++) if(id==String(seenIds[i])) return true;return false;}
void markSeen(const String& id){id.toCharArray(seenIds[seenIdx],65);seenIdx=(seenIdx+1)%DEDUP_SIZE;}

// Request-level dedup — catches client retries with new request IDs but same event
// Stores last N request IDs + timestamps; ignores duplicates within 30s
#define REQ_DEDUP_SIZE 4
#define REQ_DEDUP_RESULT_SIZE NIP46_BIG_SZ   // was 2048, then EVENT_JSON_SZ — a cached signed event can now be a full
                                              // long note (~12KB). A truncated cache entry would be
                                              // REPLAYED to retrying clients as corrupt JSON, so the
                                              // record must hold the whole thing. Storage lives in
                                              // PSRAM (ps_malloc at boot) — 8 records × 16KB is cheap
                                              // there and would be prohibitive as static DRAM.
// 11bl (issue #47 item 1): each record keeps the sender it answered. Keyed on
// the id alone, a stranger reusing a paired client's request id within 30 s
// got that client's signed event replayed to it.
struct ReqRecord { char id[128]; char from[65]; unsigned long ts; char* lastResult; };
static ReqRecord reqDedup[REQ_DEDUP_SIZE]={};
static int reqDedupIdx=0;

bool isReqDup(const char* reqId, const char* from){
  unsigned long now=millis();
  for(int i=0;i<REQ_DEDUP_SIZE;i++){
    if(strlen(reqDedup[i].id)>0 &&
       strcmp(reqDedup[i].id,reqId)==0 && strcmp(reqDedup[i].from,from)==0 &&
       now-reqDedup[i].ts < 30000) return true;
  }
  return false;
}
void markReqSeen(const char* reqId, const char* result, const char* from){
  if(!reqDedup[reqDedupIdx].lastResult) return;  // PSRAM alloc failed at boot — dedup disabled, sign still works
  strncpy(reqDedup[reqDedupIdx].id,reqId,127);
  strlcpy(reqDedup[reqDedupIdx].from,from?from:"",sizeof(reqDedup[reqDedupIdx].from));
  reqDedup[reqDedupIdx].ts=millis();
  strlcpy(reqDedup[reqDedupIdx].lastResult,result,REQ_DEDUP_RESULT_SIZE);   // strlcpy: strncpy would zero-fill all 160 KB per call
  reqDedupIdx=(reqDedupIdx+1)%REQ_DEDUP_SIZE;
}
const char* getReqResult(const char* reqId, const char* from){
  for(int i=0;i<REQ_DEDUP_SIZE;i++){
    if(reqDedup[i].lastResult && strcmp(reqDedup[i].id,reqId)==0 && strcmp(reqDedup[i].from,from)==0) return reqDedup[i].lastResult;
  }
  return nullptr;
}

// Content-level dedup — catches client retries that send the SAME request
// (same sender + method + params) under a FRESH request ID. This happens
// when a client times out waiting for a slow bunker response and resends.
// Without this, the user sees the approval screen twice for the same note,
// and may sign+broadcast the same event twice. Hashes (sender|method|params)
// to a 32-byte fingerprint, dedups on the hash for 60s, and replays the
// cached response under the NEW request ID so the client gets its answer.
#define CONTENT_DEDUP_SIZE 4
#define CONTENT_DEDUP_WINDOW_MS 60000UL
struct ContentRecord {
  uint8_t hash[32];        // sha256(sender || method || params)
  unsigned long ts;        // millis() of the original request
  char* lastResultInner;   // the inner JSON-RPC result (e.g. signed event) — PSRAM, ps_malloc at boot
};
static ContentRecord contentDedup[CONTENT_DEDUP_SIZE]={};
static int contentDedupIdx=0;
static bool contentHashValid[CONTENT_DEDUP_SIZE]={false,false,false,false};

static void hashRequestContent(const char* sender, const char* method, const char* params, uint8_t out[32]){
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx,0);
  mbedtls_sha256_update(&ctx,(const uint8_t*)sender,strlen(sender));
  mbedtls_sha256_update(&ctx,(const uint8_t*)"|",1);
  mbedtls_sha256_update(&ctx,(const uint8_t*)method,strlen(method));
  mbedtls_sha256_update(&ctx,(const uint8_t*)"|",1);
  mbedtls_sha256_update(&ctx,(const uint8_t*)params,strlen(params));
  mbedtls_sha256_finish(&ctx,out);
  mbedtls_sha256_free(&ctx);
}

// Returns cached inner result if a recent matching content fingerprint exists,
// else nullptr. Only sign_event and other "expensive" methods are worth
// content-deduping — connect/ping/get_relays we let through normally.
static const char* getContentDupResult(const uint8_t hash[32]){
  unsigned long now=millis();
  for(int i=0;i<CONTENT_DEDUP_SIZE;i++){
    if(contentHashValid[i] && contentDedup[i].lastResultInner &&
       memcmp(contentDedup[i].hash,hash,32)==0 &&
       now - contentDedup[i].ts < CONTENT_DEDUP_WINDOW_MS){
      return contentDedup[i].lastResultInner;
    }
  }
  return nullptr;
}

static void markContentSeen(const uint8_t hash[32], const char* innerResult){
  if(!contentDedup[contentDedupIdx].lastResultInner) return;  // PSRAM alloc failed — dedup disabled
  memcpy(contentDedup[contentDedupIdx].hash,hash,32);
  contentDedup[contentDedupIdx].ts=millis();
  strlcpy(contentDedup[contentDedupIdx].lastResultInner,innerResult,REQ_DEDUP_RESULT_SIZE);
  contentHashValid[contentDedupIdx]=true;
  contentDedupIdx=(contentDedupIdx+1)%CONTENT_DEDUP_SIZE;
}

void dispApproval();
void uiHeader(const char* title, uint16_t accentCol);

static bool g_nip46ReqNip44Oversize = false;   // set per request in processNip46Request

// ── 10p (issue #11): the Bluetooth bunker ──────────────────────────────────
// In the NOSTR Bluetooth life the iPhone app is the KEY's internet: it brings
// each kind-24133 request in over the app channel (NIP46 0x3B) and publishes
// the replies it collects (R_NIP46 0xB9). Nothing else about NIP-46 changes:
// processNip46Request, the pairings, limits, approval screen, the worker and
// nip46BuildResponse are the relay path's. nip46SendBuilt puts each finished
// relay message here instead of on a WebSocket.
//  - up to 8 messages in PSRAM, each kept until an answer carried it or 60 s;
//    on overflow the oldest goes (logged).
//  - requests are run by the main loop (btbPump), one per pass, in order but for relay sign-ins (nip46_order.h).
#define BTB_OUT_MAX 8
#define BTB_MSG_MAX 32768          // one relay message; a bigger reply becomes an error
#define BTB_KEEP_MS 60000UL
struct BtbOut { char* msg; uint32_t len, at; bool usb; };   // usb (11jm): for the browser on the cable, never the phone
static BtbOut g_btbOut[BTB_OUT_MAX];
static SemaphoreHandle_t g_btbMx = nullptr;
// 11gj (#52): requests from the phone that the KEY dropped on purpose, so the
// app can log why a request got no reply. Filled on the main loop (btbPump
// sets g_btbCurId around processNip46Request), carried by the next R_NIP46
// answer (flags bit1), at most 8, each reported once.
enum : uint8_t { BTB_DROP_UNPAIRED = 1, BTB_DROP_UNAUTHORISED = 2, BTB_DROP_DUPLICATE = 3, BTB_DROP_STALE = 4,
                 BTB_DROP_THROTTLED = 5, BTB_DROP_BAD = 6, BTB_DROP_LOWMEM = 7 };
struct BtbDrop { uint8_t id[8]; uint8_t why; bool usb; };
static BtbDrop g_btbDrops[8]; static uint8_t g_btbDropN = 0;
// 11jm (#185): the client keys the browser has brought requests from (the first 8 bytes; one
// for each of the 16 app places). A reply goes back the way its client came.
static uint8_t g_btbUsb[16][8]; static uint8_t g_btbUsbN = 0;
static bool btbUsbKey(const char* hex, uint8_t k[8]){ for(int i = 0; i < 8; i++){ if(!isxdigit((uint8_t)hex[2*i]) || !isxdigit((uint8_t)hex[2*i+1])) return false; char h[3] = { hex[2*i], hex[2*i+1], 0 }; k[i] = (uint8_t)strtoul(h, nullptr, 16); } return true; }
static bool btbIsUsb(const char* hex){ uint8_t k[8]; if(!hex || !btbUsbKey(hex, k)) return false; for(int i = 0; i < 16; i++) if(i < g_btbUsbN && !memcmp(g_btbUsb[i], k, 8)) return true; return false; }
void btbUsbClient(const char* hex){
  uint8_t k[8]; if(!hex || btbIsUsb(hex) || !btbUsbKey(hex, k)) return;
  if(g_btbUsbN == 16){ memmove(g_btbUsb, g_btbUsb + 1, 15 * 8); g_btbUsbN = 15; }
  memcpy(g_btbUsb[g_btbUsbN], k, 8); g_btbUsbN = g_btbUsbN + 1;
}
static const char* btbPubOf(const char* json){ const char* p = strstr(json, "\"pubkey\":\""); return p && strnlen(p + 10, 64) == 64 ? p + 10 : nullptr; }
static bool g_btbCurUsb = false;   // the request being run came over the cable
static const char* g_btbCurId = nullptr;   // event id (hex) of the phone's request being run, else null
static void btbNoteDropId(const char* idHex, uint8_t why){
  if(!idHex || !g_btbMx) return;
  BtbDrop d = {}; d.why = why; d.usb = g_btbCurUsb;
  for(int i = 0; i < 8 && idHex[2*i] && idHex[2*i+1]; i++){ char h[3] = { idHex[2*i], idHex[2*i+1], 0 }; d.id[i] = (uint8_t)strtoul(h, nullptr, 16); }
  xSemaphoreTake(g_btbMx, portMAX_DELAY);
  if(g_btbDropN == 8){ memmove(g_btbDrops, g_btbDrops + 1, sizeof(BtbDrop) * 7); g_btbDropN = 7; }
  g_btbDrops[g_btbDropN++] = d;
  xSemaphoreGive(g_btbMx);
  LOG_NIP46("[BTB] request %.16s dropped, reason %u\n", idHex, (unsigned)why);
}
static void btbNoteDrop(uint8_t why){ if(g_btbCurId) btbNoteDropId(g_btbCurId, why); }
static portMUX_TYPE g_btbInitMux = portMUX_INITIALIZER_UNLOCKED;
static QueueHandle_t g_btbReqQ = nullptr;          // char* frames (PSRAM), app task -> main loop
static volatile uint32_t g_btbTaken = 0, g_btbDone = 0;   // tickets: requests queued / run
static volatile int g_btbJobs = 0;                 // worker jobs from the Bluetooth bunker in flight
bool btbOn(){ return nostrCarried() && wallet.unlocked; }
static bool btbInit(){
  if(g_btbMx && g_btbReqQ) return true;
  SemaphoreHandle_t m = xSemaphoreCreateMutex(); QueueHandle_t q = xQueueCreate(8, sizeof(char*));
  portENTER_CRITICAL(&g_btbInitMux);
  if(!g_btbMx && m && q){ g_btbMx = m; g_btbReqQ = q; m = nullptr; q = nullptr; }
  portEXIT_CRITICAL(&g_btbInitMux);
  if(m) vSemaphoreDelete(m);
  if(q) vQueueDelete(q);
  return g_btbMx && g_btbReqQ;
}
static void btbExpireLocked(){
  const uint32_t now = millis();
  for(int i = 0; i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg && now - g_btbOut[i].at > BTB_KEEP_MS){
    LOG_NIP46("[BTB] reply not collected in 60 s, dropped (%u bytes)\n", (unsigned)g_btbOut[i].len);
    free(g_btbOut[i].msg); g_btbOut[i] = {};
  }
}
// 11kf (1 Jan 2027, #183): the answer to an app whose code the KEY scanned is kept beside the outbox until the phone has
// both it and the app's relays. The phone's usual poll could take it out first, and the run that knows the relays then
// found nothing ("its answer was not there to collect", seen on the bench).
static char* g_btbHold = nullptr; static volatile bool g_btbHoldNext = false;   // both under g_btbMx, but for the flag (main loop)
static void btbOutAdd(const String& m, const char* to = nullptr){
  if(!btbInit()) return;
  char* c = (char*)heap_caps_malloc(m.length() + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!c){ LOG_NIP46("[BTB] no PSRAM for a %u-byte reply: dropped\n", (unsigned)m.length()); return; }
  memcpy(c, m.c_str(), m.length() + 1);
  char* hold = nullptr;
  if(g_btbHoldNext){ g_btbHoldNext = false; hold = (char*)heap_caps_malloc(m.length() + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); if(hold) memcpy(hold, c, m.length() + 1); }
  xSemaphoreTake(g_btbMx, portMAX_DELAY);
  if(hold){ free(g_btbHold); g_btbHold = hold; }
  btbExpireLocked();
  int slot = -1, oldest = -1;
  for(int i = 0; i < BTB_OUT_MAX; i++){
    if(!g_btbOut[i].msg){ if(slot < 0) slot = i; }
    else if(oldest < 0 || (int32_t)(g_btbOut[i].at - g_btbOut[oldest].at) < 0) oldest = i;
  }
  if(slot < 0){ LOG_NIP46("[BTB] outbox full: the oldest reply (%u bytes) dropped\n", (unsigned)g_btbOut[oldest].len); free(g_btbOut[oldest].msg); g_btbOut[oldest] = {}; slot = oldest; }
  g_btbOut[slot].msg = c; g_btbOut[slot].len = m.length(); g_btbOut[slot].at = millis(); g_btbOut[slot].usb = btbIsUsb(to);
  int n = 0; for(int i = 0; i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg) n++;
  xSemaphoreGive(g_btbMx);
  LOG_NIP46("[BTB] reply ready for the %s: %u bytes (%d waiting)\n", btbIsUsb(to) ? "browser" : "phone", (unsigned)m.length(), n);
}
void sendNip46Response(const char* req_id,const char* result,const char* to_hex,const char* err=nullptr);
// Build the signed kind:24133 reply event without touching the WebSocket.
// Shared by sendNip46Response (main loop) and the NIP-46 worker task, which
// hands the finished message back to the main loop to send (see
// nip46ReplyPump). pumpWs: only the main loop may pump the WebSocket while
// waiting for NTP. Returns false if nothing should be sent.
static bool nip46BuildResponse(const char* req_id,const char* result,const char* to_hex,const char* err,
                               bool reqOversize, bool pumpWs, String& relay_msg, String& id_hex_out){
  if(!wallet.exists||!wallet.unlocked) return false;
  // Don't emit an event with a boot-relative (garbage) created_at — relays
  // reject it ("we only accept event on 1 minute time frame"). If NTP hasn't
  // synced yet (common right after boot, before the first request), wait
  // briefly for it. webSocket.loop() is pumped so the relay link stays alive
  // during the wait. If it never syncs we still send (best-effort) and log it.
  if(!timeIsSynced()){
    LOG_NIP46("[NIP46] waiting for NTP sync before signing...\n");
    unsigned long tw=millis();
    while(!timeIsSynced() && millis()-tw < 3000){
      if(pumpWs){
       
        if(ws2Initialised) webSocket2.loop();
        esp_task_wdt_reset();
      }
      delay(50);
    }
    // SNTP can fail entirely in AP_STA (wrong interface / UDP blocked). Fall
    // back to fetching time over HTTP (same TCP route the relay uses).
    if(!timeIsSynced()) fetchTimeHTTP();
    if(!timeIsSynced())
      LOG_NIP46("[NIP46] WARN: clock still unsynced — event may be rejected\n");
    else
      LOG_NIP46("[NIP46] clock synced, proceeding\n");
  }
  size_t freeHeap=heap_caps_get_free_size(MALLOC_CAP_8BIT);
  LOG_NIP46("[NIP46] Heap before encrypt: %d\n", freeHeap);
  // Size-aware low-heap gate (was a flat <40KB skip, which silently dropped
  // valid replies — e.g. to nostr.com — whenever steady-state heap dipped to
  // ~35KB). nip44_encrypt_bunker's transient internal-RAM cost is ~4x the
  // plaintext length (pad + cipher + mi + blob scratch). Estimate the need from
  // the actual result size and only skip if it would breach the OOM margin.
  {
    size_t resLen = result ? strlen(result) : 0;
    // Same PSRAM rule as the decrypt gate: pad/cipher/mi/blob above 4 KB are
    // PSRAM, so a large result costs ~nothing internal (7 Oct 2026).
    uint32_t encNeed = (resLen <= 1024 ? (uint32_t)(resLen * 4) : 0) + 2048;
    const uint32_t ENC_SAFETY_MARGIN = 24000;  // keep >=24KB free after encrypt
    if(freeHeap < encNeed + ENC_SAFETY_MARGIN){
      LOG_NIP46("[NIP46] LOW HEAP - skipping reply (resLen=%u need=%u free=%u)\n",
                (unsigned)resLen, encNeed, (unsigned)freeHeap);
      return false;
    }
  }
  String plain;
  if(err && err[0]) plain=String("{\"id\":\"")+req_id+"\",\"result\":null,\"error\":\""+err+"\"}";
  else              plain=String("{\"id\":\"")+req_id+"\",\"result\":"+result+",\"error\":null}";
  uint8_t their[32]; if(!fromHex(to_hex,their,32)) return false;
  // 11hf (#91): an app paired with a bunker link gets its replies sealed and
  // signed by that link's own key, on the ESP32. Others: the Nostr key (G0).
  const int bki = bkFindOwner(to_hex);
  uint8_t bkSh[32]; bool useBk = false;
  if(bki >= 0){
    if(!bkShared(bki, their, bkSh)){ LOG_NIP46("[BK] no bunker key for the reply (locked or SE): not sent\n"); return false; }
    useBk = true;
  }
  struct BkShWipe { uint8_t* p; ~BkShWipe(){ mbedtls_platform_zeroize(p, 32); } } bkShWipe{bkSh};
  auto seal44 = [&](const char* pt, const uint8_t* n32) -> String {
    if(!useBk) return nip44_encrypt_bunker(nullptr, their, pt, n32);
    uint8_t ck[32]; nip44_ck_from_shared(bkSh, ck); String r = nip44_encrypt_bunker_ck(ck, pt, n32); mbedtls_platform_zeroize(ck, 32); return r;
  };
  // NIP-44 v2 carries at most 65535 bytes of plaintext (2-byte length prefix).
  // A signed kind:3 past that edge goes back as NIP-04 instead (AES-CBC, no
  // size limit); every NIP-46 transport we know of auto-detects "?iv=" on the
  // reply, the same way our own nip_decrypt does on requests. Only if even
  // that fails do we answer with an error.
  bool useNip04 = plain.length() > 65535;
  if(useNip04 && reqOversize){
    // The client itself sent an over-limit NIP-44 payload (length prefix
    // wrapped), so its library evidently tolerates that; answer in kind —
    // nip44_encrypt_bunker writes (len mod 65536) with spec padding, which
    // is exactly the shape it sent us. NIP-04 stays the fallback for clients
    // that were spec-compliant on the way in.
    useNip04 = false;
    LOG_NIP46("[NIP46] result %u bytes > NIP-44 limit; client sent oversize NIP-44, mirroring it\n", (unsigned)plain.length());
  }
  if(useNip04) LOG_NIP46("[NIP46] result %u bytes exceeds the NIP-44 plaintext limit — replying NIP-04\n", (unsigned)plain.length());
  uint8_t nonce[32]; if(!favillaRandom(nonce,32)){ LOG_NIP46("[NIP46] no nonce (SE randomness failed) - reply not sent\n"); return false; }
  LOG_NIP46("[NIP46] nip_encrypt %d bytes\n", plain.length());
  yield();

  // Two separate unmask windows by design: the key is decrypted from the
  // ATECC, used immediately, and wiped — twice. This is ~30-50ms slower
  // than caching the key for the full response build, but halves the
  // wall-clock duration that the unmasked key exists in stack memory at
  // any one time. For a hardware wallet, the smaller exposure window is
  // worth the latency cost.
  // ECDH runs on the isolated signer; the scalar never enters this processor.
  // nullptr priv is correct — see nostr_ecdh() in nip_crypto.h.
  String enc;
  if(useNip04){ uint8_t iv[16]; memcpy(iv,nonce,16); enc = useBk ? nip04_encrypt_sh(bkSh,plain.c_str(),iv) : nip04_encrypt_raw(nullptr,their,plain.c_str(),iv); }
  else          enc = seal44(plain.c_str(),nonce);  // spec-compliant for standard clients
  LOG_NIP46("[NIP46] enc length: %d\n", enc.length());
  if(!enc.length() && useNip04){
    LOG_NIP46("[NIP46] NIP-04 fallback failed — sending error\n");
    plain=String("{\"id\":\"")+req_id+"\",\"result\":null,\"error\":\"signed event too large for this signer\"}";
    enc = seal44(plain.c_str(),nonce);
  }
  if(!enc.length()){ LOG_NIP46("[NIP46]\n ENCRYPT FAILED"); return false; }
  char ourHex[65]; toHex(useBk ? g_bk[bki].pub : wallet.pub,32,ourHex);
  time_t now; time(&now); long ts=(long)now;
  String tags_json=String("[[\"p\",\"")+to_hex+"\"]]";
  String canonical=String("[0,\"")+ourHex+"\","+ts+",24133,"+tags_json+",\""+enc+"\"]";
  uint8_t id_bytes[32];
  mbedtls_sha256_context sctx; mbedtls_sha256_init(&sctx);
  mbedtls_sha256_starts(&sctx,0);
  mbedtls_sha256_update(&sctx,(const uint8_t*)canonical.c_str(),canonical.length());
  mbedtls_sha256_finish(&sctx,id_bytes); mbedtls_sha256_free(&sctx);
  uint8_t sig[64];
  if(useBk){
    const uint32_t ts0 = millis();
    uint8_t priv[32], aux[32];
    const bool ok = bkKey(bki, priv) && favillaRandom(aux, 32) && bunkersign::sign(priv, g_bk[bki].pub, id_bytes, aux, sig);
    mbedtls_platform_zeroize(priv, 32);
    if(!ok){ LOG_NIP46("[BK] reply signature failed: not sent\n"); return false; }
    LOG_NIP46("[BK] reply signed by the app's bunker key in %lu ms (no G0)\n", (unsigned long)(millis() - ts0));
  } else if(!favilla::se_schnorr_sign(id_bytes,sig)){ return false; }
  char id_hex[65],sig_hex[129];
  toHex(id_bytes,32,id_hex); toHex(sig,64,sig_hex);
  String pub=String("{\"id\":\"")+id_hex+"\",\"pubkey\":\""+ourHex+"\",\"created_at\":"+ts+",\"kind\":24133,\"tags\":"+tags_json+",\"content\":\""+enc+"\",\"sig\":\""+sig_hex+"\"}";
  relay_msg="[\"EVENT\","+pub+"]";
  id_hex_out = id_hex;
  // 10p (issue #11): one relay message must fit one R_NIP46 answer.
  if(nostrCarried() && relay_msg.length() > BTB_MSG_MAX && !(err && err[0])){
    LOG_NIP46("[BTB] reply %u bytes, over %u: answering \"too large for this link\" instead\n", (unsigned)relay_msg.length(), (unsigned)BTB_MSG_MAX);
    relay_msg = String(); return nip46BuildResponse(req_id, "null", to_hex, "too large for this link", false, pumpWs, relay_msg, id_hex_out);
  }
  LOG_NIP46("[NIP46] Response event (first 300): %s\n", relay_msg.substring(0,300).c_str());
  LOG_NIP46("[NIP46] Response event (tags area): %s\n", relay_msg.substring(200,400).c_str());
  return true;
}
// 11gl (#52): a reply is in the outbox: one R_NUDGE now, so the app polls at
// once instead of on its next poll tick (up to about 350 ms later on the bench).
static bool vpNudge();
static void btbReplyNudge(){ vpNudge(); }
// Main-loop side: queue for retry, send on every live socket, mark activity.
static void nip46SendBuilt(const String& relay_msg, const String& id_hex, uint32_t t0){
  outboxAdd(relay_msg,id_hex);
  // Send response on ALL connected sockets to maximise delivery
  LOG_NIP46("[NIP46] Sending response - ws1=%d ws2=%d\n", wsInitialised, ws2Initialised);
  LOG_NIP46("[NIP46] served in %lu ms (ecdh cache hit=%lu miss=%lu)\n",
            (unsigned long)(millis()-t0), (unsigned long)g_ecdhHits, (unsigned long)g_ecdhMisses);
  g_ecdhHits = 0; g_ecdhMisses = 0;
  if(wsInitialised)  webSocket.sendTXT(relay_msg.c_str());
  if(ws2Initialised) webSocket2.sendTXT(relay_msg.c_str());
  if(nostrCarried()){
    const int t = relay_msg.indexOf("[[\"p\",\""); const char* to = t >= 0 ? relay_msg.c_str() + t + 7 : nullptr;   // the client it is for
    btbOutAdd(relay_msg, to); if(!btbIsUsb(to)) btbReplyNudge(); }   // 10p: the phone collects it (R_NIP46); 11gl: nudged at once
  // Mark "we're talking to a client right now" — drives the green B
  // indicator. Catches all NIP-46 method responses, including silent
  // reconnects where a returning client just sends get_public_key.
  bunkerLastClientResponseMs = millis();
}
void sendNip46Response(const char* req_id,const char* result,const char* to_hex,const char* err){
  String relay_msg, id_hex;
  if(!nip46BuildResponse(req_id,result,to_hex,err,g_nip46ReqNip44Oversize,true,relay_msg,id_hex)) return;
  nip46SendBuilt(relay_msg,id_hex,g_nip46ReqStartMs);
}

// ── nostrconnect:// accepted (11jh, 30 Dec 2026) ────────────────────────────
// The other app made the request: its client pubkey and a secret only it knows. The owner
// said yes on the KEY (newAppAsk). The app is paired as any other (its own bunker key, the
// Apps list), and the answer is a RESPONSE whose result is that secret, as NIP-46 has it.
// The KEY used to send a connect request instead, which apps refuse. Main loop only.
static void bkBindAtConnect(const char* secret, const char* client);
static uint32_t g_ncReturnAt = 0;
static char g_ncSwitch[65] = "";   // the app just accepted: its first switch_relays is told the KEY's relays
bool bpAcceptApp(const char* client, const char* label, const char* secret, uint8_t bunkerPub[32]){
  if(!wallet.unlocked || !client || strlen(client) != 64 || !secret || !secret[0] || bpClientIsMaster(client)) return false;
  uint8_t c32[32]; if(!fromHex(client, c32, 32)) return false;
  char tok[33], h[65], id[33]; uint8_t r[16];
  if(!favillaRandom(r, 16)) return false;
  toHex(r, 16, id);
  const int t = bpMintToken(BP_ROLE_SLAVE, label, tok);   // a link nobody sees: it carries the new bunker key to this app
  if(t < 0) return false;
  if(nostrCarried()) g_btbBkAware = true;
  bkSignerHexFor(String(tok), h);
  bool ok = bpClientAdd(client, BP_ROLE_SLAVE, label) >= 0;
  if(ok){
    const int k = bkFindTok(tok);
    if(k >= 0) bkBind(k, client); else bkDropOwner(client, "accepted without a bunker key");
  }
  bpTokens[t].consumed = 1; mbedtls_platform_zeroize(bpTokens[t].secretHex, sizeof bpTokens[t].secretHex); bpSaveTokens();
  if(ok){
    JsonDocument d; d.set(secret); String res; serializeJson(d, res);
    String msg, ev;
    ok = nip46BuildResponse(id, res.c_str(), client, nullptr, false, false, msg, ev);
    if(ok) nip46SendBuilt(msg, ev, millis()); else bpRevokeSlaveByPubkey(client);   // no answer can be made for that key: no pairing
  } else bkDropTok(tok, "no room for the app");
  mbedtls_platform_zeroize(tok, sizeof tok);
  if(!ok){ LOG_NIP46("[NIP46] nostrconnect: %.12s not accepted\n", client); return false; }
  strlcpy(g_ncSwitch, client, sizeof g_ncSwitch);
  if(bunkerPub) fromHex(h, bunkerPub, 32);
  LOG_NIP46("[NIP46] nostrconnect: \"%s\" (%.12s) accepted, answer sent\n", label, client);
  return true;
}

// ── NIP-46 encrypt/decrypt worker (20 Oct 2026) ─────────────────────────────
// Every request used to run to completion inside webSocket.loop() on the main
// loop: ~1.5 s of G0 work per DM during which no button was read and no frame
// was drawn. A Nostrich inbox sync made the KEY look hung. The PWA's HTTP
// server already does its G0 work from its own task (camServerTask, core 0)
// under the same I2C/sign mutexes, so this follows that pattern for the four
// encryption methods, which have no screen interaction. The main loop still
// receives the frame, opens the envelope and runs the limiter, dedup and heap
// guards; it then hands the job here and returns. The worker builds and signs
// the reply and hands the finished message back; the main loop sends it, so
// the WebSocket library stays single-threaded. sign_event / connect / the rest
// are unchanged (they drive the approval screen).
//
// Lifetime: created on the first job while the bunker is up, deleted by
// nip46ReplyPump() once the bunker is down, so idle/PWA-only modes pay no
// internal RAM for its stack. While it exists every malloc >= 256 B goes to
// PSRAM (a bunker session is pure network + crypto; the drivers that need
// DMA/internal memory ask for it with explicit caps).
struct Nip46Job {
  char id[128]; char from[65]; uint8_t their[32];
  bool isDecrypt, isNip04, oversize, bt; uint32_t t0;   // bt: 10p, from the Bluetooth bunker
  char* payload;      // PSRAM copy of params[1]
};
struct Nip46Reply { char* relayMsg; char idHex[65]; uint32_t t0; };
static QueueHandle_t g_nip46JobQ = nullptr, g_nip46ReplyQ = nullptr;
static TaskHandle_t  g_nip46Worker = nullptr;
static volatile bool g_nip46WorkerExited = false;
#ifndef CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL
#define CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL 4096
#endif
static void nip46WorkerFn(void*){
  for(;;){
    Nip46Job* j = nullptr;
    if(xQueueReceive(g_nip46JobQ, &j, portMAX_DELAY) != pdTRUE) continue;
    if(!j) break;                                  // stop sentinel
    String resultPlain;
    if(j->isDecrypt){
      resultPlain = nip_decrypt(nullptr, j->their, j->payload);
    } else if(j->isNip04){
      uint8_t iv[16]; if(favillaRandom(iv,16)) resultPlain = nip04_encrypt_raw(nullptr, j->their, j->payload, iv);
    } else {
      uint8_t nonce[32]; if(favillaRandom(nonce,32)) resultPlain = nip44_encrypt_bunker(nullptr, j->their, j->payload, nonce);
    }
    String rout; const char* err = nullptr;
    if(resultPlain.length()==0){
      err = j->isDecrypt ? "decrypt failed: not addressed to this key" : "encrypt failed";
      rout = "null";
    } else {
      JsonDocument rdoc; rdoc.set(resultPlain); serializeJson(rdoc,rout);
    }
    String relay_msg, id_hex;
    if(nip46BuildResponse(j->id, rout.c_str(), j->from, err, j->oversize, false, relay_msg, id_hex)){
      Nip46Reply* r = (Nip46Reply*)heap_caps_calloc(1, sizeof(Nip46Reply), MALLOC_CAP_SPIRAM);
      char* m = r ? (char*)heap_caps_malloc(relay_msg.length()+1, MALLOC_CAP_SPIRAM) : nullptr;
      if(r && m){
        memcpy(m, relay_msg.c_str(), relay_msg.length()+1);
        r->relayMsg = m; strlcpy(r->idHex, id_hex.c_str(), sizeof(r->idHex)); r->t0 = j->t0;
        if(xQueueSend(g_nip46ReplyQ, &r, pdMS_TO_TICKS(2000)) != pdTRUE){ free(m); free(r); }
      } else { if(m) free(m); if(r) free(r); }
    }
    const bool bt = j->bt;
    free(j->payload); free(j);
    if(bt && g_btbJobs > 0) g_btbJobs--;   // 10p: its reply (if any) is in the reply queue now
  }
  g_nip46WorkerExited = true;
  vTaskDelete(nullptr);
}
static bool nip46WorkerStart(){
  if(g_nip46Worker) return true;
  if(!g_nip46JobQ)   g_nip46JobQ   = xQueueCreate(8, sizeof(void*));
  if(!g_nip46ReplyQ) g_nip46ReplyQ = xQueueCreate(8, sizeof(void*));
  if(!g_nip46JobQ || !g_nip46ReplyQ) return false;
  g_nip46WorkerExited = false;
  if(xTaskCreatePinnedToCore(nip46WorkerFn, "nip46w", 8192, nullptr, 1, &g_nip46Worker, 0) != pdPASS){
    g_nip46Worker = nullptr; return false;
  }
  heap_caps_malloc_extmem_enable(256);
  LOG_NIP46("[NIP46] worker task up (free internal %u)\n", (unsigned)ESP.getFreeHeap());
  return true;
}
static void nip46WorkerStop(){
  if(!g_nip46Worker) return;
  Nip46Job* nul = nullptr;
  xQueueSend(g_nip46JobQ, &nul, pdMS_TO_TICKS(100));
  for(int i=0; i<600 && !g_nip46WorkerExited; i++) delay(10);   // a job in flight is ~1.5 s
  if(!g_nip46WorkerExited){ LOG_NIP46("[NIP46] worker did not exit - leaving it\n"); return; }
  g_nip46Worker = nullptr;
  // Drop anything left queued (the bunker is down; nobody to send to).
  Nip46Job* j; while(xQueueReceive(g_nip46JobQ, &j, 0)==pdTRUE){ if(j){ free(j->payload); free(j); } }
  Nip46Reply* r; while(xQueueReceive(g_nip46ReplyQ, &r, 0)==pdTRUE){ if(r){ free(r->relayMsg); free(r); } }
  heap_caps_malloc_extmem_enable(CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL);
  LOG_NIP46("[NIP46] worker task down\n");
}
// Called from the main loop next to webSocket.loop(): sends finished replies
// and retires the worker once the bunker is gone.
void subscribeOnConnect(WebSocketsClient& ws,const char* subId);
extern volatile bool g_cipherShareLink;
void nip46ReplyPump(){
  // 11hf (#91): a bunker key was made or deleted: the relays' #p filter follows
  // (a REQ with the same id replaces the subscription).
  if(g_bkResub){
    g_bkResub = false;
    if(wsInitialised) subscribeOnConnect(webSocket, "signer");
    if(ws2Initialised && !g_cipherShareLink) subscribeOnConnect(webSocket2, "signer2");
  }
  if(g_ncReturnAt && (int32_t)(millis() - g_ncReturnAt) >= 0){   // 11jh: the app was told the KEY's relays
    g_ncReturnAt = 0;
    const bool ours = ncRelayOurs(ncSession.relay1); ncSession.active = false;
    if(!ours && bunkerActive){ webSocket.disconnect(); wsInitialised = false; signerEoseReceived = false; activeRelayIdx = 0; _relayReconnectFails = 0; connectActiveRelay(); }
  }
  if(!g_nip46Worker) return;
  Nip46Reply* r;
  while(g_nip46ReplyQ && xQueueReceive(g_nip46ReplyQ, &r, 0)==pdTRUE){
    if(!r) continue;
    if(wsInitialised || ws2Initialised || nostrCarried()) nip46SendBuilt(String(r->relayMsg), String(r->idHex), r->t0);   // 10p: and the Bluetooth bunker
    free(r->relayMsg); free(r);
  }
  if(!bunkerActive && !wsStarted && !btbOn()) nip46WorkerStop();
}

// Allowlist gate for privileged NIP-46 methods. Returns true if pendingFrom may
// drive the signer; otherwise sends "denied" and returns false. connect /
// get_public_key / ping / switch_relays remain ungated (handshake, no secret).
static bool bpRequireAuthorised(const char* reqId, const char* from){
  if(bpClientAuthorised(from)){ bpClientTouch(from); return true; }
  // 28 Oct 2026: stay SILENT for a client this KEY has never paired. Two
  // KEYs can share one Nostr identity (a spare, a restored backup) and both
  // listen on the same relays; an unpaired one answering "denied" beats the
  // paired one's signature to the client, which takes the first reply and
  // drops the real one (bench: every bunker sign failed with "KEY returned
  // no signature" while a second unit was on). A client we never paired
  // learns nothing from silence it could not learn from "denied".
  (void)reqId;
  LOG_NIP46("[NIP46] %.12s NOT authorised — ignored (no reply)\n", from);
  btbNoteDrop(BTB_DROP_UNAUTHORISED);
  return false;
}

// 20 Oct 2026: while a NIP-46 request is being handled, send every malloc of
// 256 bytes or more to PSRAM instead of the usual 4 KB cut-over. A DM decrypt
// makes a string of 1-4 KB copies (inner JSON, ciphertext blob, plaintext,
// escaped result, re-encrypted reply, event JSON) which all landed in internal
// RAM and pulled it from ~33 KB to ~22 KB mid-request, so the heap guard
// refused DMs Nostrich then showed as "declined". Restored on every return.
// Drivers that need internal/DMA memory ask for it with explicit caps, so they
// are unaffected.
#ifndef CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL
#define CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL 4096
#endif
// (20 Oct 2026, later: the per-request scope became the worker's lifetime -
// see nip46WorkerStart/Stop. Same threshold, held for the whole session.)

// 11au: the decrypt-class work of processNip46Request, split out so a request
// held behind the read gate can be run from the approval screen. Both read
// pendingId / pendingFrom / pendingMethod / pendingParams.
static void nip46CryptExec(){
    JsonDocument pde; deserializeJson(pde,pendingParams);
    const char* theirHex = pde[0].as<const char*>();
    const char* payload  = pde[1].as<const char*>();
    uint8_t their[32];
    if(!theirHex || strlen(theirHex)!=64 || !fromHex(theirHex,their,32) || !payload){
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    // Identity ECDH on the isolated signer — no scalar on this chip.
    String resultPlain;
    bool isNip04 = (strncmp(pendingMethod,"nip04",5)==0);
    bool isDecrypt = (strstr(pendingMethod,"decrypt")!=nullptr);
    // 20 Oct 2026: hand the G0 work to the worker task so the main loop
    // (buttons, screen) stays live. Falls through to the inline path if the
    // worker can't be started or its queue is full.
    if((bunkerActive || btbOn()) && nip46WorkerStart()){   // 10p: the Bluetooth bunker too
      Nip46Job* j = (Nip46Job*)heap_caps_calloc(1, sizeof(Nip46Job), MALLOC_CAP_SPIRAM);
      size_t pl = strlen(payload);
      char* pc = j ? (char*)heap_caps_malloc(pl+1, MALLOC_CAP_SPIRAM) : nullptr;
      if(j && pc){
        memcpy(pc, payload, pl+1);
        strlcpy(j->id, pendingId, sizeof(j->id)); strlcpy(j->from, pendingFrom, sizeof(j->from));
        memcpy(j->their, their, 32);
        j->isDecrypt = isDecrypt; j->isNip04 = isNip04; j->oversize = g_nip46ReqNip44Oversize;
        j->t0 = g_nip46ReqStartMs; j->payload = pc; j->bt = nostrCarried();
        if(j->bt) g_btbJobs++;   // 10p: counted before the worker can finish it
        if(xQueueSend(g_nip46JobQ, &j, 0) == pdTRUE){
          // 11gl (#52, bench 28 Nov): the worker's G0 sign and its host check and
          // verify ran at 80 MHz (600 ms against 180 ms at 240): the main loop's
          // idle dropped the clock under the job. Held at 240 MHz while it runs.
          pwrHoldAtLeast(6000);
          bunkerRequestCount++; return; }
        if(j->bt && g_btbJobs > 0) g_btbJobs--;
      }
      if(pc) free(pc); if(j) free(j);
      LOG_NIP46("[NIP46] worker queue full - serving inline\n");
    }
    if(isDecrypt){
      // nip_decrypt auto-detects NIP-04 (?iv=) vs NIP-44 (version byte).
      resultPlain = nip_decrypt(nullptr, their, payload);
    } else if(isNip04){
      uint8_t iv[16]; if(favillaRandom(iv,16)) resultPlain = nip04_encrypt_raw(nullptr, their, payload, iv);
    } else {
      uint8_t nonce[32]; if(favillaRandom(nonce,32)) resultPlain = nip44_encrypt_bunker(nullptr, their, payload, nonce);
    }
    if(resultPlain.length()==0){
      // 20 Oct 2026: say WHY. A bare null result read as "signer declined" in
      // Nostrich, which then halted its whole inbox sync on the first seal it
      // asked us to open with the owner's own pubkey as the peer (a DM the
      // owner sent, sealed to the recipient). NIP-46 puts failures in `error`.
      sendNip46Response(pendingId,"null",pendingFrom,
                        isDecrypt ? "decrypt failed: not addressed to this key" : "encrypt failed");
      return;
    }
    // JSON-encode the string result (escapes quotes/backslashes safely).
    JsonDocument rdoc; rdoc.set(resultPlain); String rout; serializeJson(rdoc,rout);
    sendNip46Response(pendingId,rout.c_str(),pendingFrom);
    bunkerRequestCount++;
}
static void nip46UnwrapExec(){
    JsonDocument pdu; deserializeJson(pdu,pendingParams);
    const char* wrapPubHex  = pdu[0].as<const char*>();
    const char* wrapContent = pdu[1].as<const char*>();
    const char* recipHint   = pdu[2].as<const char*>();
    uint8_t wrapPub[32];
    if(!wrapPubHex || strlen(wrapPubHex)!=64 || !fromHex(wrapPubHex,wrapPub,32) ||
       !wrapContent || !wrapContent[0]){
      sendNip46Response(pendingId,"null",pendingFrom,"bad params");
      return;
    }
    const char* unwrapErr = nullptr;
    String rumorOut; char sealPubHexOut[65] = {0};
    pwrBoost();
    do {
      String sealJson = nip_decrypt(nullptr, wrapPub, wrapContent);
      if(sealJson.length()==0){ unwrapErr="decrypt failed: wrap not addressed to this key"; break; }
      JsonDocument sealDoc;
      if(deserializeJson(sealDoc, sealJson)){ unwrapErr="seal is not JSON"; break; }
      int sealKind = sealDoc["kind"] | -1;
      const char* sealPubHex = sealDoc["pubkey"] | "";
      const char* sealContent = sealDoc["content"] | "";
      if(sealKind!=13 || strlen(sealPubHex)!=64 || !sealContent[0]){ unwrapErr="not a kind:13 seal"; break; }
      uint8_t innerPub[32];
      if(!fromHex(sealPubHex, innerPub, 32)){ unwrapErr="bad seal pubkey"; break; }
      // 11bl (issue #45): the seal must be signed by its pubkey, and NIP-44
      // (NIP-17 never uses NIP-04, which has no MAC). Without this, a wrap
      // whose seal claimed the owner and whose recipient tag named the
      // sender's own key decrypted, and came back as a message "we" sent.
      if(strstr(sealContent, "?iv=") || !nostrEventVerify(sealDoc.as<JsonVariantConst>(), sealJson.length())){ unwrapErr="seal signature"; break; }
      // Self-copy: a seal we authored was encrypted to the recipient, so the
      // inner ECDH peer is the recipient (hint from the wrap's tag), not us.
      char ourPubHex[65]; toHex(wallet.pub, 32, ourPubHex);
      if(strcmp(sealPubHex, ourPubHex)==0 && recipHint && strlen(recipHint)==64){
        uint8_t hintPub[32];
        if(fromHex(recipHint, hintPub, 32)) memcpy(innerPub, hintPub, 32);
      }
      String rumorJson = nip_decrypt(nullptr, innerPub, sealContent);
      if(rumorJson.length()==0){ unwrapErr="decrypt failed: seal"; break; }
      JsonDocument rumorDoc;
      if(deserializeJson(rumorDoc, rumorJson)){ unwrapErr="rumor is not JSON"; break; }
      int rumorKind = rumorDoc["kind"] | -1;
      if(rumorKind<0){ unwrapErr="rumor has no kind"; break; }
      JsonDocument outDoc;
      outDoc["rumor"] = rumorDoc;
      outDoc["seal_pubkey"] = sealPubHex;
      serializeJson(outDoc, rumorOut);
      strncpy(sealPubHexOut, sealPubHex, 64);
    } while(false);
    pwrIdle();
    if(unwrapErr){
      LOG_NIP46("[NIP46] nip17_unwrap from %.12s... failed: %s\n", pendingFrom, unwrapErr);
      sendNip46Response(pendingId,"null",pendingFrom,unwrapErr);
      return;
    }
    LOG_NIP46("[NIP46] nip17_unwrap from %.12s... OK (seal %.8s..., %u bytes)\n",
              pendingFrom, sealPubHexOut, (unsigned)rumorOut.length());
    // The client expects a JSON STRING result (it JSON.parses it), same
    // envelope as nip44_decrypt's plaintext.
    JsonDocument rdocU; rdocU.set(rumorOut); String routU; serializeJson(rdocU,routU);
    sendNip46Response(pendingId,routU.c_str(),pendingFrom);
    bunkerRequestCount++;
    lastActivity = millis();
}

// 11hw (3 Dec 2026, bench: Nostr Vault): at a connect the app pairs through,
// the bunker key it dialled (g_nip46InBk) becomes its own, so every reply comes
// from the key the app is listening for. Normally that key was made for the
// same link as the secret. Nostr Vault dialled the key of an earlier link with
// the secret of a new one; the KEY then answered from the Nostr key and the app
// never saw it. The secret is still checked as before (a live one-time token,
// or the grace window); this only decides which of your keys answers. A key
// another paired app holds is never taken.
static void bkBindAtConnect(const char* secret, const char* client){
  const int i = g_nip46InBk;
  if(i < 0 || i >= BK_MAX || !g_bk[i].used || !client || strlen(client) != 64) return;
  if(!strcmp(g_bk[i].owner, client)) return;   // already this app's
  char ph[65]; toHex(g_bk[i].pub, 32, ph);
  if(bkTokMatches(i, secret)){ bkBind(i, client); return; }
  if(!g_bk[i].owner[0] || !bpClientAuthorised(g_bk[i].owner)){
    LOG_NIP46("[BK] the app dialled %.12s..., the key of another of your links (its secret is from a newer link): that key answers it now\n", ph);
    bkBind(i, client); return;
  }
  LOG_NIP46("[BK] the app dialled %.12s..., which another paired app holds: replies use the Nostr key\n", ph);
}

// 11kl (#183): relay sign-ins put aside while others have not been looked at (nip46_order.h). The request was
// opened, checked and let in already; what is kept is what the signature and the reply need. Main loop only.
struct BtbAside { char* inner; char id[sizeof pendingId]; char from[65]; char ev[65]; int bk; bool oversize, usb; uint32_t at; };
static BtbAside* g_btbAside = nullptr; static int g_btbAsideN = 0;   // oldest first, n46::ASIDE places in PSRAM
static uint32_t g_btbAsideAt = 0;      // when one was last run, or the first put there
static bool g_btbPumping = false, g_btbPutAside = false;
static bool btbAsideAdd(const char* inner){
  if(!g_btbPumping || !inner || !g_btbReqQ || !n46::putAside((int)uxQueueMessagesWaiting(g_btbReqQ), g_btbAsideN)) return false;
  if(!g_btbAside) g_btbAside = (BtbAside*)heap_caps_calloc(n46::ASIDE, sizeof(BtbAside), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!g_btbAside) return false;
  const size_t n = strlen(inner) + 1;
  char* c = (char*)heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); if(!c) return false;
  memcpy(c, inner, n);
  if(!g_btbAsideN) g_btbAsideAt = millis();
  BtbAside& a = g_btbAside[g_btbAsideN++]; a = {};
  a.inner = c; strlcpy(a.id, pendingId, sizeof a.id); strlcpy(a.from, pendingFrom, sizeof a.from); strlcpy(a.ev, g_btbCurId ? g_btbCurId : "", sizeof a.ev);
  a.bk = g_nip46InBk; a.oversize = g_nip46ReqNip44Oversize; a.usb = g_btbCurUsb; a.at = millis();
  return g_btbPutAside = true;
}
// A relay's sign-in (kind 22242): signed without a screen, the signed event back as a JSON string (NIP-46).
static void nip46SignRelayAuth(const char* innerJson, long evCreated, const char* id, const char* from){
  // 11bm: refused after 10 minutes, as NIP-42 suggests relays allow, and with an error: skipped in silence, the
  // client waited out its own timeout before it published. (It was 30 s, which refused sign-ins the relay would take.)
  time_t now; time(&now);
  if(now > 1700000000L && evCreated > 0 && (long)now - evCreated > 600){
    LOG_NIP46("[NIP46] kind 22242 stale (age %lds) — refused with an error\n", (long)now - evCreated);
    sendNip46Response(id,"null",from,"auth event too old");
    return;
  }
  char* sb22 = nip46SignBuf;
  // The raw inner JSON as it came: serializing it again wraps it in quotes twice and signs an empty event.
  if(innerJson && sb22 && signNostrEvent(innerJson,sb22,NIP46_BIG_SZ)){
    String q22 = jsonQuoteBig(sb22);
    sendNip46Response(id,q22.c_str(),from);
  } else sendNip46Response(id,"null",from);
}

void processNip46Request(const char* payload){
  g_nip46ReqStartMs = millis();
  // Boost to 240MHz for the request: NIP-44 decrypt + SE051 sign + NIP-44
  // encrypt is the heaviest crypto path, and over the relay it was running at
  // the bunker-idle 80MHz (the PWA HTTP crypto handlers already boost; this
  // matches them). Self-cleaning: the loop's power watchdog drops back to 80MHz
  // on the next tick once we return to bunker-idle, so idle battery use is
  // unchanged — only the active request runs fast.
  pwrBoost();
  // Logs are CAPPED: a 100 KB contact-list request printed in full at 115200
  // baud would block the loop for ~9 s and trip the relay heartbeat.
  LOG_NIP46("[NIP46] processNip46Request (%u bytes): %.600s%s\n", (unsigned)strlen(payload), payload, strlen(payload)>600?"…":"");
  bunkerRequestCount++;  // status screen counter
  JsonDocument outer(&g_psramJson);
  if(deserializeJson(outer,payload)||!outer.is<JsonArray>()||outer.size()<3){
    LOG_NIP46("[NIP46]\n JSON parse failed or wrong format");
    return;
  }
  JsonObject ev=outer[2].as<JsonObject>();
  const char* sender=ev["pubkey"]|"";
  const char* content=ev["content"]|"";
  if(!strlen(sender)||!strlen(content)) return;
  // 11bl (issue #42): a sender this KEY never paired is dropped here, before
  // any decrypt, unless it could pair right now (a live one-time token or a
  // grace window). Before, every stranger's event cost a G0 ECDH (~0.6 s) and
  // a DM cache slot, so rotating throwaway keys kept the bunker busy. A
  // stranger lost nothing it needed: its connect without a token and its
  // privileged methods were already ignored. The nostrconnect:// client the
  // KEY dialled itself is let through (its "ack" comes this way).
  const bool knownSender = bpClientAuthorised(sender) ||
                           (ncSession.active && strcmp(sender, ncSession.clientPubkey) == 0);
  if(!knownSender && !bpConnectPossible()){
    LOG_NIP46("[NIP46] %.12s not paired and no pairing open: dropped before decrypt\n", sender);
    btbNoteDrop(BTB_DROP_UNPAIRED);
    return;
  }

  // Clock sync from the client's event timestamp: moved below, after the
  // request has decrypted and its sender is a paired client (11as, audit
  // finding 4: it used to run on any relay event before decrypt, so anyone
  // on the relay could set the KEY's clock with a forged created_at).
  // ── Pre-decrypt rate limiter ─────────────────────────────────────────
  unsigned long* _limMark = nullptr;   // 11kl: this request's own mark, taken back if it is a sign-in put aside
  bool _preDecryptOverBudget = false;  // set by the limiter; enforced post-decrypt for decrypt-class methods only
  // Decrypting an inbound event takes 200-500ms (ATECC unmask + NIP-44).
  // When Coracle bursts 5-10 healthchecks in quick succession, the
  // backlog blocks webSocket.loop() for 5+ seconds, which is enough
  // for the relay's heartbeat to time out and drop us. We then have to
  // reconnect, missing inbound traffic during the gap. Cap inbound
  // requests per sender to N per WINDOW_MS — drops the burst BEFORE
  // we pay the decrypt cost.
  static struct {
    char sender[65];
    unsigned long ts[16];   // ring buffer of recent request timestamps
    int idx;
  } _preDecrypt[4] = {};
  const unsigned long PRE_DECRYPT_WINDOW_MS = 5000;
  // Raised from 3 → 12 per 5s window. The old limit of 3 dated from when bunker
  // ran at ~27KB free heap and every decrypt risked OOM. The single-active-relay
  // memory fix now keeps bunker at ~64-72KB, so the device can safely handle a
  // normal DM thread's decrypt burst in one pass. At 3/window, opening a thread
  // with more than ~1 unread gift-wrapped message (3 decrypts each) blew the
  // budget, the overflow was silently dropped, and those wraps were never marked
  // decrypted — so every re-open re-requested them ("decrypts everything every
  // time"). Genuine memory pressure is still caught independently by the
  // NIP46_HEAP_FLOOR guard, so this limit's only job now is flood-capping.
  // Stays within the 16-slot timestamp ring buffer.
  const int PRE_DECRYPT_MAX_PER_WINDOW = 12;
  {
    unsigned long nowMs = millis();
    int slot = -1;
    int emptySlot = -1;
    for(int i=0;i<4;i++){
      if(strcmp(_preDecrypt[i].sender,sender)==0){ slot=i; break; }
      if(emptySlot<0 && _preDecrypt[i].sender[0]==0) emptySlot=i;
    }
    if(slot<0 && emptySlot>=0){
      slot = emptySlot;
      strncpy(_preDecrypt[slot].sender, sender, 64);
      _preDecrypt[slot].sender[64] = 0;
      _preDecrypt[slot].idx = 0;
      memset(_preDecrypt[slot].ts, 0, sizeof(_preDecrypt[slot].ts));
    }
    if(slot<0){
      // No empty slot — overwrite slot 0 (LRU-ish, good enough)
      slot = 0;
      strncpy(_preDecrypt[slot].sender, sender, 64);
      _preDecrypt[slot].sender[64] = 0;
      _preDecrypt[slot].idx = 0;
      memset(_preDecrypt[slot].ts, 0, sizeof(_preDecrypt[slot].ts));
    }
    // Count requests within window
    int countInWindow = 0;
    for(int i=0;i<16;i++){
      if(_preDecrypt[slot].ts[i]>0 &&
         nowMs - _preDecrypt[slot].ts[i] < PRE_DECRYPT_WINDOW_MS){
        countInWindow++;
      }
    }
    // NOTE: the DROP decision is deferred until after we decrypt and learn the
    // method (see below). The throttle exists to shed bursts of DECRYPT-class
    // requests (gift-wrap/healthcheck floods) that block webSocket.loop().
    // A user-initiated sign_event/connect is rare and must NEVER be dropped —
    // dropping it leaves the client hanging on "Sending to device…" forever
    // (the request gets no response). So we record the timestamp now but only
    // enforce the cap for decrypt-class methods once the method is known.
    _preDecryptOverBudget = (countInWindow >= PRE_DECRYPT_MAX_PER_WINDOW);
    _preDecrypt[slot].ts[_preDecrypt[slot].idx] = nowMs; _limMark = &_preDecrypt[slot].ts[_preDecrypt[slot].idx];
    _preDecrypt[slot].idx = (_preDecrypt[slot].idx + 1) % 16;
  }

  uint8_t their[32]; if(!fromHex(sender,their,32)) return;
  // HARD heap floor (crash prevention only). This decrypt is the NIP-46
  // transport envelope — it runs BEFORE we know the method, so refusing here
  // also refuses sign_event/connect. We therefore set this floor just above the
  // observed crash point (~27KB) rather than at the decrypt-shedding budget, so
  // rare, important signs still get through in the 32-40KB band. Decrypt-class
  // FLOOD shedding is handled method-aware below (rate limiter + heap budget).
  if(ESP.getFreeHeap() < NIP46_HARD_FLOOR){
    LOG_NIP46("[NIP46] HARD heap floor (free=%u < %u) — refusing request to avoid OOM\n",
              ESP.getFreeHeap(), NIP46_HARD_FLOOR);
    btbNoteDrop(BTB_DROP_LOWMEM);
    return;
  }
  // 11bl (issue #41): the envelope must be a kind 24133 event signed by its
  // pubkey, checked before the decrypt. Until now "it decrypted" stood in for
  // proof of the sender, which holds for NIP-44 (MAC) but not for NIP-04 (CBC,
  // no MAC: any ciphertext "decrypts"), so a relay or anyone on the path could
  // pose as a paired client and move the clock. One BIP-340 verify, no G0.
  if((ev["kind"] | 0L) != 24133L || !nostrEventVerify(ev, strlen(payload))){
    LOG_NIP46("[NIP46] %.12s: kind or signature check failed, dropped\n", sender);
    btbNoteDrop(BTB_DROP_BAD);
    return;
  }
  // 23 Nov 2026 (#62 item 4): only a verified event's own id goes in the
  // dedupe list, so a junk frame carrying a real request's id cannot get the
  // real one dropped, and a flood of unsigned frames cannot evict real ids.
  { const char* vid = ev["id"] | ""; if(strlen(vid) == 64){ String v(vid); if(isDup(v)){ btbNoteDrop(BTB_DROP_DUPLICATE); return; } markSeen(v); } }
  const bool envNip04 = strstr(content, "?iv=") != nullptr;
  // 11hf (#91): which key the request was sent to (its p tag). The Nostr key:
  // the G0 path as before. One of this KEY's bunker keys: that app's own key
  // opens it, on the ESP32. Anything else is not for this KEY.
  g_nip46InBk = -1;
  {
    const char* to = "";
    for(JsonVariantConst t : ev["tags"].as<JsonArrayConst>()){
      const char* k0 = t[0] | ""; if(t.size() >= 2 && !strcmp(k0, "p")){ to = t[1] | ""; break; }
    }
    char me[65]; toHex(wallet.pub, 32, me);
    if(to[0] && strcmp(to, me) != 0){
      g_nip46InBk = bkFindPubHex(to);
      if(g_nip46InBk < 0){ LOG_NIP46("[NIP46] addressed to %.12s, not a key of this KEY: dropped\n", to); btbNoteDrop(BTB_DROP_BAD); return; }
    }
  }
  // ECDH on the isolated signer (or with the app's bunker key). A failure
  // there (no session, bad peer key, G0 unavailable, the SE would not open the
  // bunker key) surfaces as an empty decrypt below and is handled there.
  String dec;
  if(g_nip46InBk >= 0){
    uint8_t sh[32];
    if(bkShared(g_nip46InBk, their, sh)){
      if(envNip04) dec = nip04_decrypt_sh(sh, content);
      else { uint8_t ck[32]; nip44_ck_from_shared(sh, ck); dec = nip44_decrypt_ck(ck, content); mbedtls_platform_zeroize(ck, 32); }
      mbedtls_platform_zeroize(sh, 32);
    }
  } else dec = nip_decrypt(nullptr,their,content);
  if(!dec.length()){ LOG_NIP46("[NIP46]\n Decrypt failed"); btbNoteDrop(BTB_DROP_BAD); return; }
  // ── Clock sync, now that the request is real ──────────────────────────
  // SNTP/HTTP time often can't get out in AP_STA mode. A decrypted request
  // from a PAIRED client carries a current created_at from its clock; if ours
  // is not synced, adopt it so the reply's created_at is one relays accept.
  // Only a client this KEY paired can move the clock, and only plausibly-real
  // values (> 2024-01-01), only while unsynced.
  // 11bl (issue #41): and only from a NIP-44 envelope, whose MAC proves the
  // plaintext came from the conversation key (belt and braces with the
  // signature check above).
  if(!timeIsSynced() && !envNip04 && bpClientAuthorised(sender)){
    long clientTs = ev["created_at"] | 0L;
    if(clientTs > 1704067200L){
      struct timeval tv = { .tv_sec = (time_t)clientTs, .tv_usec = 0 };
      settimeofday(&tv, nullptr);
      LOG_NIP46("[NIP46] clock set from a paired client's created_at: %ld\n", clientTs);
    }
  }
  // Remember whether THIS request arrived as an over-limit NIP-44 payload so
  // the reply can speak the same dialect (see sendNip46Response).
  g_nip46ReqNip44Oversize = g_nip44_oversize_rx;
  LOG_NIP46("[NIP46] Decrypted (%u bytes): %.400s%s\n", (unsigned)dec.length(), dec.c_str(), dec.length()>400?"…":"");
  JsonDocument req(&g_psramJson); if(deserializeJson(req,dec)){ LOG_NIP46("[NIP46]\n Request JSON parse failed"); btbNoteDrop(BTB_DROP_BAD); return; }
  const char* method=req["method"]|"";
  const char* result=req["result"]|"";
  if(strlen(result)>0){
    if(strcmp(result,"ack")==0){
      // Animated "Connected" reveal, then dissolve into the live status screen
      // (not a static screen that would clobber it and hide incoming events).
      if(currentState==ST_BUNKER_STATUS && !bunkerConnected){ bunkerConnected=true; bunkerConnectedReveal(); }
    }
    return;
  }
  strncpy(pendingId,req["id"]|"",sizeof(pendingId)-1);
  strncpy(pendingMethod,method,sizeof(pendingMethod)-1);
  strncpy(pendingFrom,sender,sizeof(pendingFrom)-1);

  // Enforce the pre-decrypt rate limit ONLY for decrypt-class methods. These
  // are the high-cost, high-volume requests (inbound DM gift-wrap decrypts,
  // healthcheck bursts) the throttle exists to shed. sign_event, connect,
  // get_public_key, and encrypt calls are user-initiated and infrequent — they
  // must never be dropped, or the client hangs forever waiting for a response.
  {
    bool isDecryptClass = (strcmp(method,"nip44_decrypt")==0 ||
                           strcmp(method,"nip04_decrypt")==0 ||
                           strcmp(method,"nip17_unwrap")==0);   // 26 Oct 2026: two decrypts, same class
    // Size-aware heap guard for decrypt-class methods. The old guard dropped
    // ANY decrypt when free heap < 40KB, which starved well-behaved clients
    // (e.g. nostr.com) that send large NIP-44 / NIP-17 gift-wrap payloads while
    // steady-state heap sits ~35-48KB. In reality nip44_decrypt's transient
    // internal-RAM cost is ~1.3x the base64 ciphertext length (blob + mi/plain
    // scratch; see nip_crypto.h nip44_decrypt). So instead of a flat floor, we
    // estimate the actual need from THIS payload and drop only if servicing it
    // would push us under a real safety margin above the ~27KB OOM baseline.
    if(isDecryptClass){
      // Ciphertext is params[1] for nip04/44_decrypt (params[0] is the peer pk).
      const char* ctxt = req["params"][1] | "";
      size_t ctLen = strlen(ctxt);
      // Peak transient ≈ 1.3x ciphertext, rounded up; +2KB fixed overhead for
      // JSON/serialize slack. Clamp tiny payloads to a sane minimum.
      // 7 Oct 2026: mallocs above CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL (4 KB)
      // land in PSRAM, so only SMALL ciphertexts cost internal RAM; a 90 KB
      // contact-list payload costs ~nothing internal. The old estimate scaled
      // with ctLen without a ceiling and refused exactly the big requests
      // this build exists to serve.
      // Under Nip46PsramScope the per-payload copies go to PSRAM; only small
      // (<256 B) bookkeeping stays internal, so a flat 2 KB covers it.
      (void)ctLen;
      uint32_t need = 2048;
      // 20 Oct 2026: with Nip46PsramScope active, anything >=256 B goes to
      // PSRAM, so a decrypt's real internal cost is small (need = 2 KB below).
      // 20 Oct 2026: 28 KB -> 20 KB. mbedTLS now allocates in PSRAM
      // (CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC), so a TLS record no longer takes a
      // big internal bite mid-session; 20 KB still leaves WiFi RX/lwIP room.
      // Bench 20 Oct: 28 of 29 decrypts served, the one drop was a transient
      // dip to 27.5 KB that a 28 KB margin turned into a "declined" DM.
      // 26 Oct 2026: 20 KB -> 12 KB. Bench, rftest build, bunker only: free
      // internal heap sat at 20.7-22.5 KB with the bunker up (reserve already
      // released), so the 22048 gate refused 10 of 11 nip44_decrypt at
      // free=20700. The same morning the device ran 50 HTTP wrap-decrypts,
      // signs and sessions at 17.4-18.9 KB free with heap integrity OK and no
      // OOM, so a 14 KB gate is inside proven ground. If a decrypt ever fails
      // to allocate at this level the log says so; raise it on evidence.
      const uint32_t SAFETY_MARGIN = 12000;  // keep >=12KB free AFTER the decrypt
      uint32_t freeNow = ESP.getFreeHeap();
      bool wouldStarve = (freeNow < need + SAFETY_MARGIN);
      // A dip is usually WiFi/lwIP holding RX buffers for a moment. Give the
      // other tasks up to ~300 ms to hand them back before refusing: clients
      // like Nostrich treat "busy" as a decline and don't retry.
      for(int w = 0; wouldStarve && !_preDecryptOverBudget && w < 15; w++){
        delay(20);
        freeNow = ESP.getFreeHeap();
        wouldStarve = (freeNow < need + SAFETY_MARGIN);
      }
      if(_preDecryptOverBudget || wouldStarve){
        LOG_NIP46("[NIP46] decrypt drop from %.12s... (method=%s, overBudget=%d ctLen=%u need=%u free=%u)\n",
                  sender, method, _preDecryptOverBudget, (unsigned)ctLen, need, freeNow);
        // 12 Oct 2026: shed it, but SAY so. A silent drop left the hosted PWA
        // (favillakey.io/bunker) waiting out a 25 s timeout per DM while the
        // LAN PWA had the heap busy at ~30 KB — the cache-key unseal failed
        // four times in a row that way. A "busy" error is ~100 bytes of
        // plaintext, far under the reply gate's own margin, and lets the
        // client retry in seconds instead of guessing. The dedup caches
        // nothing for an error, so the retry is serviced normally.
        sendNip46Response(pendingId, "null", pendingFrom, "busy: low memory, retry");
        btbNoteDrop(BTB_DROP_THROTTLED); return;
      }
    }
  }
  String ps = jsonToStringBig(req["params"]);
  if(ps.length() >= PENDING_PARAMS_SZ){
    // Never truncate: a cut-off event would be signed as garbage and the
    // client would publish it. Answer with a NIP-46 error so the app shows
    // something instead of hanging on "waiting for signer".
    LOG_NIP46("[NIP46] params too large (%u >= %u) from %.12s — refusing\n", (unsigned)ps.length(), (unsigned)PENDING_PARAMS_SZ, sender);
    sendNip46Response(pendingId, "null", pendingFrom, "event too large for this signer");
    return;
  }
  strlcpy(pendingParams,ps.c_str(),PENDING_PARAMS_SZ);

  // Request-level dedup — if same request ID seen recently, re-send cached result
  if(isReqDup(pendingId,pendingFrom)){
    const char* cached = getReqResult(pendingId,pendingFrom);
    if(cached && strlen(cached)>0){
      LOG_NIP46("[NIP46] Dup request %s — resending cached result\n", pendingId);
      sendNip46Response(pendingId,cached,pendingFrom);
    }
    return;
  }

  // Content-level dedup — catches client retries with FRESH request IDs
  // but the same payload. Coracle does this when its first response times
  // out (very common in bunker mode given the ~700-1000ms baseline). The
  // request-ID dedup above misses these; this catches them by hashing
  // (sender|method|params) and replaying the cached inner result under
  // the new request ID. Only apply to sign_event — the other methods are
  // cheap/idempotent and not worth the table churn.
  if(strcmp(method,"sign_event")==0){
    uint8_t cHash[32];
    hashRequestContent(pendingFrom,pendingMethod,pendingParams,cHash);
    const char* cachedInner = getContentDupResult(cHash);
    if(cachedInner && strlen(cachedInner)>0){
      LOG_NIP46("[NIP46] Content dup detected — replaying cached signed event under new req id %s\n", pendingId);
      markReqSeen(pendingId,cachedInner,pendingFrom);  // also remember the new req id
      sendNip46Response(pendingId,cachedInner,pendingFrom);
      return;
    }
  }

  // ── Healthcheck throttle ─────────────────────────────────────────────────
  // Bunker clients (Coracle, etc.) send get_public_key / connect /
  // switch_relays as keepalive pings. Each unthrottled response triggers
  // a fresh kind-24133 publish to the relay. If the relay rate-limits
  // those publishes, the client doesn't see them and pings again — a
  // feedback loop that exhausts heap and the relay's per-pubkey budget.
  //
  // So they are capped (nip46_throttle.h: five in 10 s for each app and method). State-
  // changing methods (sign_event, encrypt/decrypt) are unaffected: each carries its own content.
  static n46::Throttle _healthThrottle;
  bool isHealthcheck = (strcmp(method,"get_public_key")==0 ||
                        strcmp(method,"switch_relays")==0 ||
                        strcmp(method,"ping")==0);
  // NOTE: 'connect' deliberately NOT throttled. It's the handshake per
  // NIP-46 spec, not a keepalive. Suppressing connect responses on retry
  // makes the client generate a fresh client-keypair and start over,
  // which we observed in production logs (different client pubkey each
  // reconnect). The connect handler itself rejects stale connects (>60s)
  // and dedup machinery prevents replay.
  if(isHealthcheck){
    const n46::Throttle::Say say = _healthThrottle.ask(pendingFrom, method, pendingId, millis());
    LOG_BOOT("[NIP46] %s from %.12s%s\n", method, pendingFrom, say == n46::Throttle::ANSWER ? "" : say == n46::Throttle::AGAIN ? ": the same request again, answered already" : ": too many in 10 s, not answered");
    if(say != n46::Throttle::ANSWER){ btbNoteDrop(BTB_DROP_THROTTLED); return; }
  }

  if(strcmp(method,"connect")==0){
    time_t nowT; time(&nowT);
    long age=(long)nowT-(ev["created_at"]|0L);
    // NOTE: never log the connect secret itself — it is a live one-time
    // pairing credential (SEC_1 finding 1 class). Fingerprint logged below.
    LOG_NIP46("[NIP46] connect: age=%lds\n", age);
    // Reject only connect events with a garbage (pre-NTP, boot-relative)
    // created_at. Those are off by years, not seconds. The window must be wide
    // enough to tolerate normal relay queueing + client clock skew, or
    // legitimate connects that traverse the relay a little slowly get rejected
    // and the client is forced to retry (often with a fresh ephemeral key),
    // producing a long connect "dance" before signing works. 10 min is ample.
    if(nowT > 1700000000L && age > 600){ LOG_NIP46("[NIP46]\n STALE - rejected"); btbNoteDrop(BTB_DROP_STALE); return; }

    // ── Pairing-authority connect gate ─────────────────────────────────────
    // params = [signer_pubkey, secret]. A NEW client must present a LIVE
    // one-time token; on success we consume it and bind this client's pubkey
    // into the allowlist with the token's role + label. An already-authorised
    // client (e.g. reconnecting after relay failover) is admitted without a
    // token — its pubkey is already trusted.
    const char* secret="";
    if(req["params"].as<JsonArray>().size()>1) secret=req["params"][1].as<const char*>();

    LOG_NIP46("[NIP46] connect from %.12s — secret presented: fp=%s (len=%d)\n",
              pendingFrom, secretFp(secret), secret?(int)strlen(secret):0);
    LOG_NIP46("[NIP46] connect: client already in allowlist? %s\n",
              bpClientAuthorised(pendingFrom) ? "YES" : "no");

    if(bpClientAuthorised(pendingFrom)){
      bpClientTouch(pendingFrom);
      // 28 Oct 2026: reply "ack", never the secret. A connect REQUEST only
      // arrives in the bunker:// flow (the client dialled us), and there
      // NIP-46 allows "ack" or the secret, and "ack" is the canonical answer.
      // Bench, 28 Oct: Nostur got the secret back, never sent a follow-up
      // request, and retried with a fresh key twice (bound, re-bound in the
      // grace window, then denied once the window closed). Suspected cause:
      // the client accepts only "ack". To be confirmed on the next pairing.
      // Our own favillakey.io/bunker client ignores the result either way.
      const char* resultStr="\"ack\"";
      LOG_NIP46("[NIP46] connect: known client %.12s admitted\n", pendingFrom);
      sendNip46Response(pendingId,resultStr,pendingFrom);
      yield();
      if(currentState==ST_BUNKER_STATUS && !bunkerConnected){ bunkerConnected=true; bunkerConnectedReveal(); }
    } else {
      int ti = bpFindLiveToken(secret);
      if(ti < 0 && bpGraceRebind(secret, pendingFrom)){
        bkBindAtConnect(secret, pendingFrom);   // 11hf; 11hw: the key it dialled
        LOG_NIP46("[NIP46] connect OK: re-bound %.12s (retry of a just-used one-time link, grace window)\n", pendingFrom);
        const char* resultStr="\"ack\"";   // 28 Oct 2026: see the note above
        sendNip46Response(pendingId,resultStr,pendingFrom);
        yield();
        if(currentState==ST_BUNKER_STATUS && !bunkerConnected){ bunkerConnected=true; bunkerConnectedReveal(); }
      } else if(ti < 0){
        // No live token matches. Deny without leaking which part failed — a
        // scanner brute-forcing tokens gets nothing but "denied".
        // 28 Oct 2026: no reply. Another KEY with this identity may hold the
        // token; answering "denied" here would race its "ack" (see
        // bpRequireAuthorised). A token scanner gets nothing either way.
        LOG_NIP46("[NIP46] connect: no live token for %.12s — ignored (no reply)\n", pendingFrom);
      } else {
        uint8_t role = bpTokens[ti].role;
        char lbl[BP_LABEL_MAX]; strncpy(lbl, bpTokens[ti].label, BP_LABEL_MAX-1); lbl[BP_LABEL_MAX-1]=0;
        if(lbl[0]==0) snprintf(lbl,sizeof(lbl), role==BP_ROLE_MASTER?"master":"app-%.6s", pendingFrom);
        bpClientAdd(pendingFrom, role, lbl);
        bkBindAtConnect(secret, pendingFrom);   // 11hf (#91): the link's key is this app's now; 11hw: the key it dialled
        bpTokens[ti].consumed = 1;
        bpGraceArm(bpTokens[ti].secretHex, role, lbl, pendingFrom);
        fav_wipe(bpTokens[ti].secretHex, sizeof(bpTokens[ti].secretHex));
        bpSaveTokens();
        LOG_NIP46("[NIP46] connect OK: bound %.12s role=%d label=%s\n", pendingFrom, (int)role, lbl);
        const char* resultStr="\"ack\"";   // 28 Oct 2026: see the note above
        sendNip46Response(pendingId,resultStr,pendingFrom);
        yield();
        if(currentState==ST_BUNKER_STATUS && !bunkerConnected){ bunkerConnected=true; bunkerConnectedReveal(); }
      }
    }
  } else if(strcmp(method,"get_public_key")==0){
    char h[65]; toHex(wallet.pub,32,h);
    LOG_NIP46("[NIP46] get_public_key -> %s\n",h);
    sendNip46Response(pendingId,(String("\"")+h+"\"").c_str(),pendingFrom);
  } else if(strcmp(method,"switch_relays")==0){
    // Per NIP-46 spec: return null when nothing has changed. Returning
    // the same list every time would make the client re-subscribe and
    // trigger more healthcheck activity, defeating the throttle.
    // 11jh: once, for an app that came in by nostrconnect://, the KEY's own relays:
    // the relays its request named are the app's, not where the KEY stays.
    if(g_ncSwitch[0] && !strcmp(g_ncSwitch, pendingFrom)){
      g_ncSwitch[0] = 0;
      JsonDocument d; JsonArray a = d.to<JsonArray>();
      int n = relayEnabledCount(); if(n > 4) n = 4;
      for(int i = 0; i < n; i++){ const char* rh = relayEnabledAt(i); if(rh && rh[0]) a.add(String("wss://") + rh); }
      if(a.size() == 0) a.add("wss://relay.favillakey.io");
      // 11kj (#183): a result is a string, so the list goes as JSON inside one, as sign_event's does. Sent as a bare
      // array it parsed to nothing in Coracle's library, and the app stayed on its own relays.
      String list; serializeJson(d, list);
      JsonDocument q; q.set(list); String out; serializeJson(q, out);
      sendNip46Response(pendingId, out.c_str(), pendingFrom);
      if(!nostrCarried() && ncSession.active) g_ncReturnAt = millis() + 4000;   // then the KEY goes back to its own
    } else
    sendNip46Response(pendingId,"null",pendingFrom);
  } else if(strcmp(method,"ping")==0){
    sendNip46Response(pendingId,"\"pong\"",pendingFrom);
  } else if(strcmp(method,"create_connect_token")==0){
    // MASTER-ONLY remote pairing. The master bunker client (index.html) asks the
    // KEY to mint a fresh one-time SLAVE token; we return the full bunker:// URL
    // so the master can copy/paste it into a new Nostr Connect app. The new app
    // then connects with that token and is bound as a SLAVE (may sign, may NOT
    // mint). params = [label]  (optional human label for the new pairing).
    if(!bpClientIsMaster(pendingFrom)){
      LOG_NIP46("[NIP46] create_connect_token DENIED (not master): %.12s\n", pendingFrom);
      if(bpClientAuthorised(pendingFrom)) sendNip46Response(pendingId,"\"denied\"",pendingFrom);   // 28 Oct 2026: our own slave gets told; a stranger gets silence
    } else {
      bpClientTouch(pendingFrom);
      JsonDocument pdt; deserializeJson(pdt, pendingParams);
      const char* label = pdt[0].as<const char*>();
      char newSecret[33];
      if(bpMintToken(BP_ROLE_SLAVE, label, newSecret) < 0){
        // F6: never hand back a bunker URI carrying a degraded token.
        LOG_NIP46("[NIP46] mint FAILED — no entropy for slave token\n");
        sendNip46Response(pendingId, "\"error: entropy unavailable\"", pendingFrom);
        return;
      }
      String url = bunkerURIForToken(String(newSecret));
      LOG_NIP46("[NIP46] minted slave token label=%s\n", label?label:"(none)");
      bunkerSetBanner(label && label[0] ? (String("Minting: ")+label).c_str() : "Minting pairing");
      JsonDocument rdoc; rdoc.set(url); String rout; serializeJson(rdoc,rout);
      sendNip46Response(pendingId, rout.c_str(), pendingFrom);
      bunkerRequestCount++;
    }
  } else if(strcmp(method,"list_pairings")==0){
    // MASTER-ONLY. Returns the current SLAVE list (pubkey/label/paired) as a
    // JSON array so the master browser can show a connections list. Masters are
    // not included. params = [] (none).
    if(!bpClientIsMaster(pendingFrom)){
      LOG_NIP46("[NIP46] list_pairings DENIED (not master): %.12s\n", pendingFrom);
      if(bpClientAuthorised(pendingFrom)) sendNip46Response(pendingId,"\"denied\"",pendingFrom);   // 28 Oct 2026: our own slave gets told; a stranger gets silence
    } else {
      bpClientTouch(pendingFrom);
      String arr = bpPairingsJson();
      // The result is itself JSON (an array). Send it raw as the result value.
      sendNip46Response(pendingId, arr.c_str(), pendingFrom);
      bunkerRequestCount++;
    }
  } else if(strcmp(method,"revoke")==0){
    // MASTER-ONLY remote revocation, SCOPED TO SLAVES. The master browser sends
    // the target slave's client pubkey; we remove it from the allowlist. We
    // NEVER revoke a master remotely — the master pubkey can only be cleared by
    // a physical Rotate on the device, so even a compromised master cannot lock
    // the owner out of their own control plane. params = [client_pubkey_hex].
    if(!bpClientIsMaster(pendingFrom)){
      LOG_NIP46("[NIP46] revoke DENIED (not master): %.12s\n", pendingFrom);
      if(bpClientAuthorised(pendingFrom)) sendNip46Response(pendingId,"\"denied\"",pendingFrom);   // 28 Oct 2026: our own slave gets told; a stranger gets silence
    } else {
      bpClientTouch(pendingFrom);
      JsonDocument pdr; deserializeJson(pdr, pendingParams);
      const char* tgt = pdr[0].as<const char*>();
      // Capture the label before we wipe it, for the device banner.
      char lbl[BP_LABEL_MAX] = {0};
      if(tgt){ int ci = bpClientFind(tgt); if(ci>=0) strncpy(lbl, bpClients[ci].label, BP_LABEL_MAX-1); }
      bool ok = (tgt != nullptr) && bpRevokeSlaveByPubkey(tgt);
      LOG_NIP46("[NIP46] revoke %.12s -> %s\n", tgt?tgt:"(null)", ok?"OK":"not found / not a slave");
      if(ok) bunkerSetBanner(lbl[0] ? (String("Revoked: ")+lbl).c_str() : "Revoked a pairing");
      sendNip46Response(pendingId, ok ? "\"ok\"" : "\"not_found\"", pendingFrom);
      bunkerRequestCount++;
    }
  } else if(strcmp(method,"nip44_encrypt")==0 || strcmp(method,"nip04_encrypt")==0 ||
            strcmp(method,"nip44_decrypt")==0 || strcmp(method,"nip04_decrypt")==0){
    // NIP-46 encryption methods — required for DMs from a remote client
    // (e.g. the hosted bunker app). params = [third_party_pubkey, payload].
    // Encrypt: payload is plaintext → returns ciphertext.
    // Decrypt: payload is ciphertext → returns plaintext.
    // Like signing, these require an unlocked device: ECDH uses the Nostr
    // scalar in the SE, and decryption exposes message content.
    if(!bpRequireAuthorised(pendingId, pendingFrom)) return;
    if(bpDmOff(pendingFrom)){ LOG_NIP46("[NIP46] %.12s: messages are off for this app\n", pendingFrom); sendNip46Response(pendingId,"null",pendingFrom,NIP46_DM_OFF); return; }   // 11hx
    if(!wallet.exists || !wallet.unlocked){
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    bool isDecryptReq = (strstr(method,"decrypt")!=nullptr);
    if(isDecryptReq){   // 11au: Manual mode asks before reading; 11fz: so does an app at its reading limit. The request is held like a sign.
      int rc = readCheck(pendingFrom);
      if(rc == READ_NO || (rc == READ_ASK && g_readPending)){ sendNip46Response(pendingId,"null",pendingFrom,"reading not approved on the KEY"); return; }
      if(rc == READ_ASK){
        if(!readGateHoldNip46(readAskFor(pendingFrom))){ sendNip46Response(pendingId,"null",pendingFrom,"reading not approved on the KEY"); }
        return;
      }
    }
    nip46CryptExec();
  } else if(strcmp(method,"nip17_unwrap")==0){
    // 26 Oct 2026: NIP-17 gift-wrap unwrap in ONE round trip. The hosted PWA
    // (favillakey.io/bunker, build 2bdfa4196455) maps its /nip17/wrap-decrypt
    // onto this method and had no firmware behind it: every DM fell through to
    // the unknown-method prompt and was declined. Same two-stage decrypt as
    // the LAN /api/nip17/wrap-decrypt job (outer: wrap pubkey -> kind:13 seal;
    // inner: seal pubkey -> kind:14 rumor; self-copy uses the recipient hint),
    // both ECDHs on the isolated signer. params = [wrap_pubkey, wrap_content,
    // recipient_hint]. Result (JSON string): {"rumor":<event>,"seal_pubkey":hex}.
    // Served inline on the main loop like the pre-20 Oct decrypt path; ~1.2 s.
    if(!bpRequireAuthorised(pendingId, pendingFrom)) return;
    if(bpDmOff(pendingFrom)){ LOG_NIP46("[NIP46] %.12s: messages are off for this app\n", pendingFrom); sendNip46Response(pendingId,"null",pendingFrom,NIP46_DM_OFF); return; }   // 11hx
    if(!wallet.exists || !wallet.unlocked){
      sendNip46Response(pendingId,"null",pendingFrom,"device locked");
      return;
    }
    {   // 11au, 11fz
      int rc = readCheck(pendingFrom);
      if(rc == READ_NO || (rc == READ_ASK && g_readPending)){ sendNip46Response(pendingId,"null",pendingFrom,"reading not approved on the KEY"); return; }
      if(rc == READ_ASK){
        if(!readGateHoldNip46(readAskFor(pendingFrom))){ sendNip46Response(pendingId,"null",pendingFrom,"reading not approved on the KEY"); }
        return;
      }
    }
    nip46UnwrapExec();
  } else if(strcmp(method,"sign_event_hash")==0){
    // Hash-sign over bunker — mirrors the PWA /api/sig path. The client
    // computes the event id locally and sends ONLY the 32-byte hash (+ kind),
    // so the device never holds the full event. This is the path for LARGE
    // events (kind:3 contact lists ~170KB) which otherwise overflow the 16KB
    // pendingParams buffer (truncating the signed event) AND fragment internal
    // RAM enough to break the next TLS/WSS handshake (relay connection dies
    // after a follow, reboot-only recovery). params = [id_hex, kind].
    if(!bpRequireAuthorised(pendingId, pendingFrom)) return;
    if(!wallet.exists || !wallet.unlocked){
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    JsonDocument pdh; deserializeJson(pdh,pendingParams);
    const char* idHex = pdh[0].as<const char*>();
    int ekindH = pdh[1] | -1;
    if(!idHex || strlen(idHex)!=64){
      LOG_NIP46("[NIP46] sign_event_hash: bad id\n");
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    uint8_t msgH[32];
    if(!fromHex(idHex,msgH,32)){
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    LOG_NIP46("[NIP46] sign_event_hash: kind=%d id=%.16s... state=%d\n",
              ekindH, idHex, (int)currentState);
    // Honor the signing mode exactly like sign_event. Auto/Selective sign
    // inline; Manual requires the hash-sign request go through approval. For a
    // hash sign there's no event body to show, so Manual mode can't render a
    // meaningful approval line — we fail closed and tell the client to use the
    // full sign_event path (small events) if manual confirmation is required.
    if(!signingModeAutoApproveHash(ekindH)){   // 11ev (#76): the kind is the client's word
      LOG_NIP46("[NIP46] sign_event_hash kind=%d -> refused: hash-only signs without a screen in Auto mode only\n", ekindH);
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    if(currentState==ST_APPROVAL) return;
    uint8_t sigH[64];
    if(!favilla::se_schnorr_sign(msgH,sigH)){
      sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    char sigHex[129]; toHex(sigH,64,sigHex);
    // Return {id, sig} — the client merges these onto its own unsigned event.
    char outH[256];
    snprintf(outH,sizeof(outH),"{\"id\":\"%s\",\"sig\":\"%s\"}",idHex,sigHex);
    // JSON-encode the result string for the NIP-46 response envelope.
    JsonDocument qdh; qdh.set(outH); String qh; serializeJson(qdh,qh);
    markReqSeen(pendingId,qh.c_str(),pendingFrom);
    uint8_t cHashH[32];
    hashRequestContent(pendingFrom,pendingMethod,pendingParams,cHashH);
    markContentSeen(cHashH,qh.c_str());
    sendNip46Response(pendingId,qh.c_str(),pendingFrom);
    bunkerSignedCount++; signHistAdd(ekindH, false);
    LOG_NIP46("[NIP46] sign_event_hash kind=%d -> AUTO-APPROVE signed\n", ekindH);
    strncpy((char*)pendingAutoSignLabel, "Sign (hash)", sizeof(pendingAutoSignLabel)-1);
    pendingAutoSignDisplay = true;
    lastActivity = millis();
  } else if(strcmp(method,"sign_event")==0){
    if(!bpRequireAuthorised(pendingId, pendingFrom)) return;
    JsonDocument pd22(&g_psramJson); deserializeJson(pd22,pendingParams);
    // params[0] is a JSON-encoded event STRING, not an object. We need
    // the raw inner JSON to parse it as an event AND to feed to the
    // signing path. as<const char*>() returns that raw string.
    const char* innerJson = pd22[0].as<const char*>();
    JsonDocument ev22(&g_psramJson); deserializeJson(ev22, innerJson);
    int ekind=ev22["kind"]|-1;
    LOG_NIP46("[NIP46] sign_event: kind=%d innerLen=%d state=%d\n",
              ekind, innerJson?(int)strlen(innerJson):-1, (int)currentState);
    if(ekind==22242){
      // 11kl (#183): a person's post or like goes before it, if anything else waits (nip46_order.h). Its mark in the
      // limiter above is taken back: twenty of these opened in two seconds would have had a message refused as a flood.
      if(btbAsideAdd(innerJson)){ if(_limMark) *_limMark = 0; return; }
      static unsigned long lastAuth=0;
      if(millis()-lastAuth<300) return;
      lastAuth=millis();
      nip46SignRelayAuth(innerJson, ev22["created_at"]|0L, pendingId, pendingFrom);
      return;
    }
    if(currentState==ST_APPROVAL) return;
    String innerEvId=ev22["id"]|"";
    if(innerEvId.length()>0&&isDup(innerEvId)){
      // Inner event id was seen before. Try the content cache first to
      // avoid a redundant ATECC sign — if we already produced a signed
      // event for this exact (sender|method|params), replay it.
      uint8_t cHash[32];
      hashRequestContent(pendingFrom,pendingMethod,pendingParams,cHash);
      const char* cachedInner = getContentDupResult(cHash);
      if(cachedInner && strlen(cachedInner)>0){
        sendNip46Response(pendingId,cachedInner,pendingFrom);
        return;
      }
      // No cache hit — fall through to sign. (Happens if the dup window
      // expired or the original sign happened before content dedup ran.)
      const char* es2=pd22[0].as<const char*>(); char* sb2 = nip46SignBuf;
      if(es2&&sb2&&signNostrEvent(es2,sb2,NIP46_BIG_SZ)){
        String q2 = jsonQuoteBig(sb2);
        markContentSeen(cHash,q2.c_str());
        sendNip46Response(pendingId,q2.c_str(),pendingFrom);
      } else sendNip46Response(pendingId,"null",pendingFrom);
      return;
    }
    if(innerEvId.length()>0) markSeen(innerEvId);
    buildApprovalLines(ev22);

    // Respect the global signing mode. Auto/Selective will sign here
    // without prompting; Manual falls through to the approval flow.
    // The user accepted bunker risk when they connected the client —
    // if they've set Auto/Selective, the device honors that intent
    // for bunker the same as for the PWA.
    if(signingModeAutoApprove(ekind)){
      LOG_NIP46("[NIP46] sign_event kind=%d -> AUTO-APPROVE\n", ekind);
      const char* esA = pd22[0].as<const char*>();
      char* sbA = nip46SignBuf;
      if(esA && sbA && signNostrEvent(esA, sbA, NIP46_BIG_SZ)){
        // The signed event goes back as a JSON *string* (quoted/escaped) —
        // that is the "normalisation" the old JsonDocument round-trip did.
        String qA = jsonQuoteBig(sbA);
        // Cache for content dedup so retries replay this signed event
        uint8_t cHashA[32];
        hashRequestContent(pendingFrom, pendingMethod, pendingParams, cHashA);
        markContentSeen(cHashA, qA.c_str());
        sendNip46Response(pendingId, qA.c_str(), pendingFrom);
        bunkerSignedCount++; signHistAdd(ekind, false);
        // Surface auto-sign on screen via pendingAutoSignDisplay (display
        // only — no re-signing). DO NOT use pendingAutoSign here: that
        // flag is wired to the PWA path and triggers signNostrEvent on
        // iosSignEvent, which double-signs (or fails and prompts).
        strncpy((char*)pendingAutoSignLabel, approvalLine1,
                sizeof(pendingAutoSignLabel)-1);
        pendingAutoSignDisplay = true;
        lastActivity = millis();
      } else {
        sendNip46Response(pendingId, "null", pendingFrom);
      }
      return;
    }

    pendingApproval=true; lastActivity=millis(); buzzerSignRequest();  // incoming request resets sleep timer + alert user
    LOG_NIP46("[NIP46] sign_event kind=%d -> MANUAL APPROVAL (waiting for button press)\n", ekind);
  } else if(strcmp(method,"describe")==0){
    // 28 Oct 2026: legacy NIP-46 method (Nostur sends it right after
    // connect). Answer with what this signer supports. It used to fall into
    // the branch below and raise a manual SIGN REQUEST titled "describe"
    // showing the content and tags left over from the previous sign_event.
    if(!bpClientAuthorised(pendingFrom)) return;   // strangers get silence, as in bpRequireAuthorised
    bpClientTouch(pendingFrom);
    sendNip46Response(pendingId,
      "[\"connect\",\"get_public_key\",\"ping\",\"sign_event\",\"nip04_encrypt\",\"nip04_decrypt\",\"nip44_encrypt\",\"nip44_decrypt\",\"switch_relays\"]",
      pendingFrom);
  } else {
    // 28 Oct 2026: unknown method -> a NIP-46 error, never an on-device
    // approval prompt. The old prompt showed only the method name over the
    // PREVIOUS request's content and tags, so the owner was asked to approve
    // something the screen misdescribed, and approving it signed nothing.
    LOG_NIP46("[NIP46] unsupported method '%s' from %.12s — error reply, no prompt\n", method, pendingFrom);
    if(bpClientAuthorised(pendingFrom)) sendNip46Response(pendingId, "null", pendingFrom, "unsupported method");
  }
}

void handleNip46Approval(){
  if(iosSignPending){iosSignApproved=true;iosSignPending=false;return;}
  if(g_readPending && g_readPendingNip46){   // 11au: a decrypt held behind the read gate
    readGateGrant(); g_readPending=false; g_readPendingNip46=false;
    strlcpy(pendingId, g_readHeldId, sizeof(pendingId)); strlcpy(pendingFrom, g_readHeldFrom, sizeof(pendingFrom));
    strlcpy(pendingMethod, g_readHeldMethod, sizeof(pendingMethod));
    if(pendingParams && g_readHeldParams) strlcpy(pendingParams, g_readHeldParams, PENDING_PARAMS_SZ);
    if(strcmp(pendingMethod,"nip17_unwrap")==0) nip46UnwrapExec(); else nip46CryptExec();
    return;
  }
  if(strcmp(pendingMethod,"sign_event")==0){
    JsonDocument pd(&g_psramJson); deserializeJson(pd,pendingParams);
    const char* es=pd[0].as<const char*>(); char* sb = nip46SignBuf;
    if(es&&sb&&signNostrEvent(es,sb,NIP46_BIG_SZ)){
      // The JsonDocument round-trip is load-bearing here — passing sb
      // directly produces a result clients reject. The parse-and-reserialize
      // normalizes the JSON in some way that matters to the wire format.
      // Don't remove without testing the full Coracle round trip.
      String q = jsonQuoteBig(sb);   // quoted/escaped — see jsonQuoteBig
      markReqSeen(pendingId,q.c_str(),pendingFrom); // cache result for dedup by request id
      // Also key by content hash so retries with FRESH request ids
      // (Coracle's timeout-then-resend behaviour) replay this cached
      // signed event instead of triggering a second approval prompt.
      uint8_t cHash[32];
      hashRequestContent(pendingFrom,pendingMethod,pendingParams,cHash);
      markContentSeen(cHash,q.c_str());
      sendNip46Response(pendingId,q.c_str(),pendingFrom);
      bunkerSignedCount++; signHistAdd(g_signKind, true);  // status screen counter
    } else {
      markReqSeen(pendingId,"null",pendingFrom);
      sendNip46Response(pendingId,"null",pendingFrom);
    }
  } else {
    markReqSeen(pendingId,"\"ok\"",pendingFrom);
    sendNip46Response(pendingId,"\"ok\"",pendingFrom);
  }
}

// Build the ?relay=...&relay=... section from the ENABLED relays, so what the
// client is told to publish to always matches what the device listens on.
// CAPPED: every relay adds ~30 characters to a URI that is rendered as a QR,
// and QR density rises fast — past about four the code becomes hard for a
// phone camera to read at arm's length, which trades a working pair for a
// theoretical extra fallback. Enabled order is the user's priority order, so
// the cap keeps their top choices.
#define BUNKER_URI_RELAY_MAX 4
String relayQueryParams(){
  String out;
  int n = relayEnabledCount();
  if(n > BUNKER_URI_RELAY_MAX) n = BUNKER_URI_RELAY_MAX;
  for(int i=0;i<n;i++){
    const char* h = relayEnabledAt(i);
    if(!h || !h[0]) continue;
    out += (out.length()==0 ? "?relay=wss://" : "&relay=wss://");
    out += h;
  }
  // A bunker URI with no relays is unusable, so fall back to ours rather than
  // hand out something that can never connect.
  if(out.length()==0) out = "?relay=wss://relay.favillakey.io";
  return out;
}


String bunkerURI(){
  if(!wallet.exists) return "No keys";
  char h[65]; toHex(wallet.pub,32,h);
  // The displayed bootstrap URL carries the LIVE MASTER token (128-bit, SE TRNG
  // XOR esp_fill_random — see bpGenSecretHex). Once the master is paired the
  // bootstrap token is consumed and this returns the MASTER_PAIRED sentinel so
  // the QR screen can branch to a "use Rotate to re-bootstrap" panel.
  String secret = bpCurrentMasterSecret();
  if(secret.length()==0) return "MASTER_PAIRED";
  bkSignerHexFor(secret, h);   // 11hf (#91): the link's own bunker key
  // Relays come from the user's ENABLED list via relayQueryParams(), so what
  // the client is told to publish to always matches what the device listens
  // on. (This used to be three hardcoded hosts with a comment explaining the
  // order — that order now lives in the relay list itself, editable from the
  // app and toggleable on the device.)
  return "bunker://"+String(h)+
     relayQueryParams()+
    "&secret="+secret;
}

// Build a bunker:// URL carrying a SPECIFIC token — used for freshly minted
// SLAVE tokens returned to the master client over create_connect_token.
String bunkerURIForToken(const String& tokenHex){
  if(!wallet.exists) return "No keys";
  char h[65]; bkSignerHexFor(tokenHex, h);   // 11hf (#91): the link's own bunker key
  return "bunker://"+String(h)+
     relayQueryParams()+
    "&secret="+tokenHex;
}

// ── 10p (issue #11): the Bluetooth bunker, app-facing side ──────────────────
// btbSubmit (app task): queue one kind-24133 event, wrapped as the relay frame
// processNip46Request expects. Returns its ticket, 0 when the queue is full.
static volatile uint32_t g_btbSubAt[16];   // 11gj: millis() a ticket was taken, by ticket & 15
uint32_t btbSubmit(const uint8_t* ev, size_t n){
  if(!btbInit()) return 0;
  static const char pre[] = "[\"EVENT\",\"ble\",";
  char* f = (char*)heap_caps_malloc(sizeof(pre) - 1 + n + 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!f) return 0;
  memcpy(f, pre, sizeof(pre) - 1); memcpy(f + sizeof(pre) - 1, ev, n); f[sizeof(pre) - 1 + n] = ']'; f[sizeof(pre) + n] = 0;
  portENTER_CRITICAL(&g_btbInitMux); const uint32_t t = ++g_btbTaken; portEXIT_CRITICAL(&g_btbInitMux);
  g_btbSubAt[t & 15] = millis();   // 11gj (#52): for the queue-wait timing
  if(xQueueSend(g_btbReqQ, &f, 0) != pdTRUE){ free(f); portENTER_CRITICAL(&g_btbInitMux); g_btbTaken--; portEXIT_CRITICAL(&g_btbInitMux); return 0; }
  return t;
}
bool btbDoneFor(uint32_t t){ return (int32_t)(g_btbDone - t) >= 0; }
static int btbHeld(){   // replies waiting for the phone or the browser
  if(!g_btbMx) return 0;
  int n = 0; xSemaphoreTake(g_btbMx, portMAX_DELAY); btbExpireLocked();
  for(int i = 0; i < BTB_OUT_MAX; i++) n += g_btbOut[i].msg != nullptr;
  xSemaphoreGive(g_btbMx); return n;
}
// 11kl: the oldest relay sign-in put aside. The app may have been removed since, or the KEY locked: looked at again.
static void btbRunAside(){
  BtbAside a = g_btbAside[0]; g_btbAsideN--; memmove(g_btbAside, g_btbAside + 1, sizeof(BtbAside) * g_btbAsideN);
  const uint32_t t0 = millis(); g_btbAsideAt = t0;
  if(btbOn() && bpClientAuthorised(a.from)){
    pwrBoost();
    g_nip46ReqStartMs = t0; g_nip46InBk = a.bk; g_nip46ReqNip44Oversize = a.oversize; g_btbCurUsb = a.usb; g_btbCurId = a.ev[0] ? a.ev : nullptr;
    long made = 0; { JsonDocument ev(&g_psramJson); if(!deserializeJson(ev, (const char*)a.inner)) made = ev["created_at"] | 0L; }
    nip46SignRelayAuth(a.inner, made, a.id, a.from);
    g_btbCurId = nullptr;
    LOG_NIP46("[BTB] relay sign-in %.12s: waited %u ms, run %u ms, %d more\n", a.ev, (unsigned)(t0 - a.at), (unsigned)(millis() - t0), g_btbAsideN);
  }
  free(a.inner);
}
// Main loop (runStateMachine): run the next queued request, as the relay path does.
void btbPump(){
  if(!g_btbReqQ) return;
  // 11kl: nothing is opened while a question is on the screen: the answer goes to the request kept in pendingId, and
  // the next request would have written over it. They wait, as new ones from the phone do.
  if(pendingApproval || currentState == ST_APPROVAL) return;
  switch(n46::next((int)uxQueueMessagesWaiting(g_btbReqQ), g_btbAsideN, g_btbAsideN ? btbHeld() : 0, millis() - g_btbAsideAt)){
    case n46::NOTHING: return;
    case n46::RUN_ASIDE: btbRunAside(); g_btbDone = g_btbDone + 1; return;
    case n46::LOOK: break;
  }
  char* f = nullptr;
  if(xQueueReceive(g_btbReqQ, &f, 0) != pdTRUE || !f) return;
  static uint32_t got = 0; got++;   // its ticket: they come out of the queue in order, but no longer all end in order
  if(btbOn()){
    String evid; const char* p = strstr(f, "\"id\":\"");
    g_btbCurUsb = btbIsUsb(btbPubOf(f));
    if(p){ p += 6; const char* q = strchr(p, '"'); if(q && q - p <= 64){ evid.concat(p, (unsigned)(q - p)); } }
    if(evid.length() && isDup(evid)){ LOG_NIP46("[BTB] request %.12s already seen: skipped\n", evid.c_str()); btbNoteDropId(evid.c_str(), BTB_DROP_DUPLICATE); }
    else {
      // 23 Nov 2026 (#62 item 4): marked seen in processNip46Request, after the signature check
      // 11f: how old the request is when it reaches the KEY (its created_at
      // against the KEY's clock, which the phone set), so the relay-bridge-
      // push-app leg can be read off the KEY's own log.
      long age = -1; { const char* c = strstr(f, "\"created_at\":"); time_t now; time(&now);
        if(c && now > 1700000000L){ long ca = atol(c + 13); if(ca > 1700000000L) age = (long)now - ca; } }
      LOG_NIP46("[BTB] request from the %s (%u bytes, internal free %u, created %ld s ago)\n", g_btbCurUsb ? "browser" : "phone", (unsigned)strlen(f), (unsigned)ESP.getFreeHeap(), age);
      g_btbCurId = evid.length() ? evid.c_str() : nullptr;
      // 11gj (#52): per-step timing. queued = phone write to main loop pickup;
      // run = processNip46Request on the main loop (decode, checks, decrypt or
      // the hand-off to the worker). The worker's part is the "[NIP46] served
      // in N ms" line that follows.
      const uint32_t tPick = millis(), tQ = tPick - g_btbSubAt[got & 15];
      g_btbPutAside = false; g_btbPumping = true;
      processNip46Request(f);
      g_btbPumping = false; g_btbCurId = nullptr;
      (void)tQ; LOG_NIP46("[BTB] timing %.12s: queued %u ms, run %u ms\n", evid.c_str(), (unsigned)tQ, (unsigned)(millis() - tPick));
      if(g_btbPutAside){ g_btbPutAside = false; LOG_NIP46("[BTB] a relay sign-in: put aside, %d waiting\n", g_btbAsideN); free(f); return; }   // not done yet: its ticket ends when it is signed
    }
  }
  free(f);
  g_btbDone = g_btbDone + 1;
}
// More to come: a request not yet run, a worker job, a reply not yet pumped,
// or an approval waiting on the KEY's screen.
static bool btbBusy(){
  return (int32_t)(g_btbTaken - g_btbDone) > 0 || g_btbJobs > 0 ||
         (g_nip46ReplyQ && uxQueueMessagesWaiting(g_nip46ReplyQ) > 0) ||
         pendingApproval || currentState == ST_APPROVAL;
}
// 11l: why the answer says "more to come", for the log
const char* btbBusyWhy(){
  if((int32_t)(g_btbTaken - g_btbDone) > 0) return "a request not yet run";
  if(g_btbJobs > 0) return "an encrypt/decrypt job running";
  if(g_nip46ReplyQ && uxQueueMessagesWaiting(g_nip46ReplyQ) > 0) return "a reply not yet pumped";
  if(pendingApproval || currentState == ST_APPROVAL) return "an approval waiting on the KEY's screen";
  return "replies did not all fit";
}
// Build an R_NIP46 body in out (cap bytes): [flags][count] then [len u16 LE][msg]
// per reply, oldest first, as many as fit. taken[] gets the messages carried,
// for btbCommit once the answer has gone.
size_t btbBuild(uint8_t* out, size_t cap, char* taken[BTB_OUT_MAX], bool usb = false){   // usb: what the browser on the cable is owed, else the phone
  for(int i = 0; i < BTB_OUT_MAX; i++) taken[i] = nullptr;
  if(cap < 2) return 0;
  size_t n = 2; uint8_t count = 0; bool left = false, dropsOut = false;
  if(btbInit()){
    xSemaphoreTake(g_btbMx, portMAX_DELAY);
    btbExpireLocked();
    bool used[BTB_OUT_MAX] = {};
    for(;;){
      int pick = -1;
      for(int i = 0; i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg && g_btbOut[i].usb == usb && !used[i] && (pick < 0 || (int32_t)(g_btbOut[i].at - g_btbOut[pick].at) < 0)) pick = i;
      if(pick < 0) break;
      used[pick] = true;
      const uint32_t L = g_btbOut[pick].len;
      if(n + 2 + L > cap){ left = true; continue; }
      out[n] = (uint8_t)L; out[n + 1] = (uint8_t)(L >> 8); memcpy(out + n + 2, g_btbOut[pick].msg, L); n += 2 + L;
      taken[count++] = g_btbOut[pick].msg;
    }
    // 11gj (#52): the dropped requests after the replies, flags bit1
    int dn = 0; for(int i = 0; i < g_btbDropN; i++) dn += g_btbDrops[i].usb == usb;
    if(dn && n + 1 + 9u * dn <= cap){
      out[n++] = (uint8_t)dn; int keep = 0;
      for(int i = 0; i < g_btbDropN; i++){
        if(g_btbDrops[i].usb != usb){ g_btbDrops[keep++] = g_btbDrops[i]; continue; }
        memcpy(out + n, g_btbDrops[i].id, 8); out[n + 8] = g_btbDrops[i].why; n += 9; }
      g_btbDropN = (uint8_t)keep; dropsOut = true;
    }
    xSemaphoreGive(g_btbMx);
  }
  out[0] = ((left || btbBusy()) ? 0x01 : 0x00) | (dropsOut ? 0x02 : 0x00); out[1] = count;
  return n;
}
volatile uint32_t g_btbHanded = 0;   // 11o: messages the phone has taken so far (CIPHER share waits on it)
void btbCommit(char* taken[BTB_OUT_MAX]){
  if(!g_btbMx) return;
  xSemaphoreTake(g_btbMx, portMAX_DELAY);
  for(int k = 0; k < BTB_OUT_MAX && taken[k]; k++)
    for(int i = 0; i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg == taken[k]){ free(g_btbOut[i].msg); g_btbOut[i] = {}; g_btbHanded++; break; }
  xSemaphoreGive(g_btbMx);
}
// 11i: replies waiting in the outbox (for the nudge)
void btbHoldNext(bool on){ g_btbHoldNext = on; }   // the next answer made is the one to keep
void btbHoldDrop(){ g_btbHoldNext = false; if(!g_btbMx) return; xSemaphoreTake(g_btbMx, portMAX_DELAY); free(g_btbHold); g_btbHold = nullptr; xSemaphoreGive(g_btbMx); }
static bool btbHoldInLocked(){ for(int i = 0; g_btbHold && i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg && !strcmp(g_btbOut[i].msg, g_btbHold)) return true; return false; }
bool btbHoldWaiting(){ if(!g_btbMx) return false; xSemaphoreTake(g_btbMx, portMAX_DELAY); const bool w = btbHoldInLocked(); xSemaphoreGive(g_btbMx); return w; }
// Back in the outbox if a poll took it already. The same event twice does no harm.
void btbHoldAgain(){
  if(!g_btbMx) return;
  String m; xSemaphoreTake(g_btbMx, portMAX_DELAY); if(g_btbHold && !btbHoldInLocked()) m = g_btbHold; xSemaphoreGive(g_btbMx);
  if(m.length()) btbOutAdd(m);
}
size_t btbWaiting(){
  if(!g_btbMx) return 0;
  size_t n = 0; xSemaphoreTake(g_btbMx, portMAX_DELAY);
  for(int i = 0; i < BTB_OUT_MAX; i++) if(g_btbOut[i].msg && !g_btbOut[i].usb) n++;
  xSemaphoreGive(g_btbMx); return n;
}
// BUNKER_INFO 0xBA body: [pubkey 32][relay count 1] then [len 1][host] per relay,
// the relays relayQueryParams() puts in the bunker:// link.
size_t btbInfo(uint8_t* out, size_t cap){
  if(cap < 33) return 0;
  memcpy(out, wallet.pub, 32);
  size_t n = 33; uint8_t c = 0;
  int k = relayEnabledCount(); if(k > BUNKER_URI_RELAY_MAX) k = BUNKER_URI_RELAY_MAX;
  for(int i = 0; i < k; i++){
    const char* h = relayEnabledAt(i); if(!h || !h[0]) continue;
    const size_t L = strlen(h); if(L > 255 || n + 1 + L > cap) continue;
    out[n] = (uint8_t)L; memcpy(out + n + 1, h, L); n += 1 + L; c++;
  }
  if(!c && n + 20 <= cap){ static const char d[] = "relay.favillakey.io"; out[n] = sizeof(d) - 1; memcpy(out + n + 1, d, sizeof(d) - 1); n += sizeof(d); c = 1; }
  out[32] = c;
  return n;
}

// HTTPS-wrapped bunker URI for the favillakey.io/bunker autofill flow.
// The raw bunker:// URI is placed in the URL **fragment** (after '#'), NOT a
// query (?). The fragment is never transmitted to the server — Cloudflare and
// favillakey.io never see it, so the bunker `secret` (a capability token) stays
// entirely client-side. The hosted bunker client reads location.hash, parses
// the embedded bunker:// URI locally, and autofills its pair field.
//
// This is a SECOND QR option. The raw bunker:// QR (returned by bunkerURI())
// MUST still be offered separately: third-party apps (Coracle, Amethyst) scan
// bunker:// directly and don't understand an https-wrapped URL. So the UI shows
// two QRs — https-wrapped (primary, "scan with your phone camera") and raw
// bunker:// ("for other Nostr apps").
String bunkerHttpsURI(){
  if(!wallet.exists) return "No keys";
  return "https://favillakey.io/bunker#"+bunkerURI();
}

// ══════════════════════════════════════════════════════════════════════════
// ── UI PRIMITIVES ─────────────────────────────────────────────────────────
// ══════════════════════════════════════════════════════════════════════════

// Header bar — 26px, left accent, title, status dots
// ── Layout constants ───────────────────────────────────────────────────────
// HEADER_H is the height of the reserved header strip drawn by uiHeader().
// At 28px it reads as a thin elegant frame rather than a chunky banner —
// closer to premium hardware (Trezor, Apple Watch). Content positioning
// downstream of uiHeader should use HEADER_H rather than literal numbers
// so future tuning happens in one place.
#define HEADER_H 28

// 23 Sep 2026: the header strip is ALWAYS upper case (Josh's rule: caps for
// the header strip and 1-2 word labels only, sentence case everywhere else).
// Done here, at the one drawing point, rather than at ~60 call sites — so
// dispSubMenu titles, wallet names and any future caller get it for free.
// ASCII only; the .vlw fonts are ASCII subsets anyway.
static const char* uiHeaderCaps(const char* title){
  static char buf[48];
  int i = 0;
  for(; title && title[i] && i < (int)sizeof(buf) - 1; i++){
    char c = title[i];
    buf[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
  }
  buf[i] = 0;
  return buf;
}
static void ebMarkSmall(int x, int y, int cell, int gap);   // defined with the boot block
static void pinDrawLabel(const char* s, int y, uint16_t col);  // PIN chrome block (used by the DELETE KEY hold)
// 26 Dec 2026 (the owner: "icons for each page for quick recognition, and matching the app"): a title with
// its page's icon, the pair centred. Track 3, or 1 when that is too wide; still too wide, the icon goes and
// the end is cut with "..". A space is 6 px, as uiHeader. y is the text's top.
static void blitA4(const uint8_t* bits, int W, int H, int rowBytes, int cx, int cy, uint16_t col, uint16_t bg);   // menus.inc
static void uiMenuIcon(uint8_t icon, int cx, int cy, uint16_t col, bool title){
  if(icon == MI_EMBER){ if(title) ebMarkSmall(cx - 9, cy - 9, 3, 1); else ebMarkSmall(cx - 12, cy - 12, 4, 1); return; }
  if(icon == MI_NONE || icon >= MI_COUNT) return;
  if(title) blitA4(MENU_ICON_20[icon - 1], 20, 20, 10, cx, cy, col, C_BG);
  else      blitA4(MENU_ICON_24[icon - 1], 24, 24, 12, cx, cy, col, C_BG);
}
static int uiCapsWidth(const char* t, int track, int space){   // in the font that is set
  int w = 0; for(const char* q = t; *q; q++){ if(*q == ' ') w += space; else { char c[2] = {*q, 0}; w += spr.textWidth(c) + track; } }
  return w > track ? w - track : w;
}
static void uiFitCaps(char* t, int track, int space, int maxW){   // cuts t to maxW, ending ".."
  size_t n = strlen(t); if(uiCapsWidth(t, track, space) <= maxW) return;
  while(n > 1){ n--; while(n > 1 && t[n-1] == ' ') n--; t[n] = '.'; t[n+1] = '.'; t[n+2] = 0; if(uiCapsWidth(t, track, space) <= maxW) return; }   // the caller's buffer has 2 to spare
}
static void uiIconTitle(const char* title, int y, uint16_t col, uint8_t icon){
  const int MAXW = 224, ICON = 20, GAP = 6;
  char t[52]; snprintf(t, sizeof t - 2, "%s", uiHeaderCaps(title));
  fSet(F_BRAND_B12);
  int track = 3, lead = icon ? ICON + GAP : 0, w = uiCapsWidth(t, 3, 6);
  if(lead + w > MAXW){ track = 1; w = uiCapsWidth(t, 1, 6); }
  if(lead + w > MAXW){ lead = 0; if(w > MAXW){ uiFitCaps(t, 1, 6, MAXW); w = uiCapsWidth(t, 1, 6); } }
  int x = 120 - (lead + w) / 2;
  if(lead){ uiMenuIcon(icon, x + ICON / 2, y + 5, col, true); x += lead; }
  spr.setTextColor(col);
  for(const char* q = t; *q; q++){ if(*q == ' '){ x += 6; continue; } char c[2] = {*q, 0}; spr.drawString(c, x, y); x += spr.textWidth(c) + track; }
  fEnd();
}
// uiHeader's strip with the page's icon in it.
static void uiHeaderIcon(const char* title, uint16_t accentCol, uint8_t icon){
  g_footerHome = false;
  if(bgSpinnerRunning) bgSpinnerStop();
  spr.fillRect(0, 0, 240, HEADER_H, C_BG);
  uiIconTitle(title, 9, accentCol == C_RED ? C_RED : C_EB_BRASS, icon);
}
void uiHeader(const char* title, uint16_t accentCol) {
  g_footerHome = false;   // 16 Dec 2026: a page with a header is not a home grid
  // A new screen is being painted: no background spinner/ember task may keep
  // scribbling over it (the task is scoped to a blocking call, but an error
  // screen raised INSIDE that call would otherwise be painted over).
  if(bgSpinnerRunning) bgSpinnerStop();
  // 5 Oct 2026 (Entropy Ember): 28 px strip, small ember (19 px) at the left,
  // title in tracked caps (Archivo 700 14, +1 px) in the screen's accent. No
  // dot, no rule - spacing separates. A title too long for 14 px drops to 12.
  // Red stays available here for genuinely dangerous screens (DELETE KEY).
  title = uiHeaderCaps(title);
  spr.fillRect(0, 0, 240, HEADER_H, C_BG);
  // 16 Dec 2026 (Josh): no ember beside the title, and the title centred, as the VAULT pages
  // already draw their label (work_page.inc: Archivo 700 12, brass, tracked 3, centred). The
  // ember stays where it is the brand (the main menu's FAVILLA KEY header, the lock pages).
  // A title too wide at tracking 3 tightens to 1. A space advances 6 px (a lone space measures
  // 0 px in this font, 11cf). Red stays for danger screens.
  fSet(F_BRAND_B12);
  auto width = [&](int tr){ int w = 0; for(const char* q = title; *q; q++){ if(*q == ' ') w += 6; else { char cs[2] = {*q, 0}; w += spr.textWidth(cs) + tr; } } return w > tr ? w - tr : w; };
  int track = 3, w = width(3);
  if(w > 224){ track = 1; w = width(1); }
  spr.setTextColor(accentCol == C_RED ? C_RED : C_EB_BRASS);
  int x = 120 - w / 2; if(x < 8) x = 8;
  for(const char* q = title; *q; q++){ if(*q == ' '){ x += 6; continue; } char cs[2] = {*q, 0}; spr.drawString(cs, x, 9); x += spr.textWidth(cs) + track; }
  fEnd();
}

// 16 Dec 2026 (Josh, the header review): screens whose own words say it draw no header.
void uiNoHeader(){ g_footerHome = false; if(bgSpinnerRunning) bgSpinnerStop(); }
void uiBigTick(int cx, int cy, uint16_t col){ spr.drawWideLine(cx - 10, cy, cx - 3, cy + 7, 3, col); spr.drawWideLine(cx - 3, cy + 7, cx + 11, cy - 8, 3, col); }

// ── Status bar bitmap icons ──────────────────────────────────────────────
void drawIconBars(int x, int y, int active, uint16_t col, uint16_t dim){
  const int heights[4]={4,7,10,13};
  for(int i=0;i<4;i++){
    uint16_t c=i<active?col:dim;
    spr.fillRect(x+i*3, y-heights[i], 2, heights[i], c);
  }
}
void drawIconOffline(int x, int y, uint16_t col){
  spr.drawCircle(x,y,6,col); spr.drawCircle(x,y,5,col);
  spr.drawLine(x+4,y-4,x-4,y+4,0x0821);
  spr.drawLine(x+3,y-4,x-5,y+4,0x0821);
  spr.drawLine(x+4,y-3,x-4,y+5,0x0821);
}

// ── MAX17048 Battery Monitor ───────────────────────────────────────────────
#define MAX17048_ADDR 0x36
static float battVoltage = 0;
static int   battPercent = -1;
static unsigned long lastBattRead = 0;

void battInit(){
#ifdef FAVILLA_BOARD_V4
  // INA232: no gauge to quick-start; just configure the monitor. Re-run on
  // every boot (deep sleep leaves it in SHUTDOWN).
  if(ina.init()) LOG_BOOT("[BATT] INA232 monitor up (0.1 ohm in the BATT+ lead)\n");
  else           LOG_BOOT("[BATT] INA232 NOT FOUND - battery readings unavailable\n");
  return;
#endif
  // 17 Sep 2026: DO NOT reset + quick-start on every boot. The MAX17048's
  // ModelGauge learns the pack's discharge curve over time; resetting it each
  // boot throws that away and re-anchors SOC to whatever the cell looked like
  // at that instant (usually sagging under the boot-time radio/camera load),
  // which is exactly why it sat at 0% with a third of the pack left. Quick-
  // start ONCE ever (persisted in NVS), then let the gauge adapt. The displayed
  // percentage is voltage-clamped in battReadPercent() regardless, so even a
  // still-learning gauge can never show a number the voltage contradicts.
  Preferences p;
  bool doneQS=false;
  if(p.begin("batt",true)){ doneQS=p.getBool("qs",false); p.end(); }
  if(!doneQS){
    I2C_LOCK();
    Wire.beginTransmission(MAX17048_ADDR);
    Wire.write(0x06); Wire.write(0x40); Wire.write(0x00);   // MODE: quick-start (no 0xFE reset)
    Wire.endTransmission();
    I2C_UNLOCK();
    delay(125);
    if(p.begin("batt",false)){ p.putBool("qs",true); p.end(); }
    LOG_BOOT("[BATT] Quick-start sent (first boot only)\n");
  } else {
    LOG_BOOT("[BATT] gauge left to adapt (quick-start already done once)\n");
  }
}

// Voltage -> percent for a single 3.7V LiPo, under-load curve. Used to CLAMP the
// gauge so the shown number never contradicts the cell voltage. Points are
// (millivolts, percent); linear between them. Tuned so ~3.30V reads 0 and the
// pack isn't declared dead with real charge left.
static int battPctFromVoltage(float v){
  const int mv[]={4200,4060,3980,3920,3870,3820,3790,3770,3740,3680,3450,3300,3000};
  const int pc[]={ 100,  90,  80,  70,  60,  50,  40,  30,  20,  10,   5,   0,   0};
  int x=(int)(v*1000.0f+0.5f);
  if(x>=mv[0]) return 100;
  for(size_t i=0;i+1<sizeof(mv)/sizeof(mv[0]);i++){
    if(x<=mv[i] && x>mv[i+1]){
      return pc[i+1] + (pc[i]-pc[i+1])*(x-mv[i+1])/(mv[i]-mv[i+1]);
    }
  }
  return 0;
}

// Rolling median of recent VCELL readings, so a single load-sag sample (camera
// or WiFi burst) can't yank the displayed %. 5 samples at 3s = a 15s window.
static float battVWin[5] = {0,0,0,0,0};
static int   battVWinN = 0;
static float battMedianV(){
  int n = battVWinN < 5 ? battVWinN : 5;
  if(n == 0) return battVoltage;
  float t[5];
  for(int i=0;i<n;i++) t[i]=battVWin[i];
  for(int i=0;i<n-1;i++) for(int j=i+1;j<n;j++) if(t[j]<t[i]){ float x=t[i];t[i]=t[j];t[j]=x; }
  return t[n/2];
}

#ifdef FAVILLA_BOARD_V4
// KeyV4: the INA232 gives cell voltage AND current, so the percentage comes
// from the voltage map on an IR-compensated open-circuit estimate
// (V_oc = V + I_discharge * R_int) rather than a learned gauge. A LiPo sags
// ~100-150 mV under the camera+WiFi burst; the old gauge read that as a
// lower SOC - the "1% with a third left" bug of July. Full is declared when
// the charge current tapers below INA_FULL_TAPER_A near 4.2 V.
// ── Gauge v2 (1 Oct 2026) ─────────────────────────────────────────────────
// Ground truth is the cell's open-circuit voltage; coulomb counting only
// bridges the periods where the voltage lies (charging, and relaxation after).
//   DISCHARGE  : OCV-led. Voc = V + I*R_int (R_int learned), 5-sample median,
//                map -> %, the coulomb count integrates between reads and is
//                pulled onto the map (fast when far, gentle when close).
//   PLUG-IN    : anchor = map(last rested Voc) (or the running count if re-
//                plugged inside the relax window). The instantaneous voltage
//                step / current = R_int for this cell -> learned.
//   CHARGING   : count up at BATT_CHG_EFF; floor = map(V - measured lift);
//                CV floor near the top; 100% at the taper.
//   FULL       : capacity learned from the mAh it took to get from the anchor
//                to full (blended, bounded, persisted in NVS "batt").
//   SLEEP/WAKE : count + stamp live in RTC memory and are restored ONLY on a
//                deep-sleep wake; any other reset re-anchors from the voltage.
#define INA_R_INT_DEFAULT 0.12f
#define INA_R_INT_OHMS    g_battRInt
#define INA_CHARGE_A     -0.010f   // more negative than this = charging
#define INA_FULL_TAPER_A -0.060f   // charging but under 60 mA at >4.19 V = full (bench: 4.197 V / -50 mA is the CV tail)
#define INA_CV_AMPS       0.120f   // below this on charge the cell is in CV: polarisation small, voltage map honest again
#define BATT_CAP_DEFAULT  500.0f
#define BATT_CAP_MAH      g_battCapMah
#define BATT_CHG_EFF      0.95f
#define BATT_RELAX_MS     600000UL  // 10 min after unplug before the map leads again (LiPo relaxation)
static bool  battChargingV4 = false;
static bool  battFull       = false;
static float battAmps       = 0.0f;
static float g_battRInt     = INA_R_INT_DEFAULT;   // learned, ohms
static float g_battCapMah   = BATT_CAP_DEFAULT;    // learned, mAh
RTC_DATA_ATTR uint32_t rtcSocMagic = 0;
RTC_DATA_ATTR float    rtcSocC     = -1.0f;   // coulomb-tracked SOC
RTC_DATA_ATTR float    rtcAmpsC    = 0.0f;    // last current (negative = charging) at sleep
RTC_DATA_ATTR int64_t  rtcSocT     = 0;       // wall-clock seconds at last update
RTC_DATA_ATTR int64_t  rtcUnplugT  = 0;       // wall-clock seconds when charging last stopped (0 = still on)
#define RTC_SOC_MAGIC 0xB477C0DE
static float    battSocC        = -1.0f;   // coulomb-tracked SOC, -1 = not yet anchored
static uint32_t battSocMs       = 0;
static bool     battWasCharging = false;
static uint32_t battUnplugMs    = 0;
static bool     battSocRestored = false;
static float    battRestV       = -1.0f;   // last Voc seen while NOT charging
static float    battChgJump     = -1.0f;   // measured lift at plug-in (V), -1 = unknown
static float    battChgJumpA    = 0.0f;    // charge current (A, +) the lift was measured at
static float    battChgQ        = 0.0f;    // mAh delivered this charge session
static float    battChgAnchor   = -1.0f;   // SOC % at the start of this charge session
static bool     battCapLearned  = false;   // capacity already learned this session
static void battGaugeLoad(){
  Preferences p;
  if(p.begin("batt", true)){
    g_battCapMah = p.getFloat("cap", BATT_CAP_DEFAULT);
    g_battRInt   = p.getFloat("rint", INA_R_INT_DEFAULT);
    p.end();
  }
  if(!(g_battCapMah >= 250.0f && g_battCapMah <= 700.0f)) g_battCapMah = BATT_CAP_DEFAULT;
  if(!(g_battRInt >= 0.05f && g_battRInt <= 0.60f))        g_battRInt   = INA_R_INT_DEFAULT;
}
static void battGaugeSave(){
  Preferences p;
  if(p.begin("batt", false)){ p.putFloat("cap", g_battCapMah); p.putFloat("rint", g_battRInt); p.end(); }
}
static void battSocPersist(){
  rtcSocMagic = RTC_SOC_MAGIC;
  rtcSocC = battSocC; rtcAmpsC = battAmps; rtcSocT = (int64_t)time(nullptr);
  rtcUnplugT = battWasCharging ? 0 : (int64_t)time(nullptr) - (int64_t)((millis() - battUnplugMs) / 1000UL);
}
static void battSocRestore(){
  if(battSocRestored) return; battSocRestored = true;
  battGaugeLoad();
  // Only a deep-sleep wake may carry the count over. A reflash, ESP.restart,
  // brownout or EN-bridge boot re-anchors from the voltage instead.
  bool wake = (esp_sleep_get_wakeup_cause() == ESP_SLEEP_WAKEUP_EXT1) || (esp_reset_reason() == ESP_RST_DEEPSLEEP);
  if(!wake || rtcSocMagic != RTC_SOC_MAGIC || rtcSocC < 0.0f){ rtcSocMagic = 0; return; }
  int64_t nowT = (int64_t)time(nullptr), dt = nowT - rtcSocT; if(dt < 0) dt = 0;
  if(dt > 7 * 24 * 3600) return;                                 // stale: trust the voltage
  battSocC = rtcSocC;
  if(rtcAmpsC < INA_CHARGE_A){                                   // slept on the charger: assume it kept charging
    battSocC += (-rtcAmpsC * 1000.0f * BATT_CHG_EFF) * ((float)dt / 3600.0f) / g_battCapMah * 100.0f;
    if(battSocC > 99.0f) battSocC = 99.0f;
    battWasCharging = true; battSocMs = millis();
  } else {
    // slept on battery: the sleep floor is ~0.2 mA, negligible; keep the relax window honest
    if(rtcUnplugT){
      int64_t since = nowT - rtcUnplugT; if(since < 0) since = 0;
      uint32_t sinceMs = (since > 100000) ? BATT_RELAX_MS : (uint32_t)since * 1000UL;
      battUnplugMs = (millis() > sinceMs) ? millis() - sinceMs : 0;
    }
    battSocMs = millis();
  }
  LOG_BOOT("[BATT] SOC restored from RTC: %.1f%% (dt %llds, last %+.0fmA)\n", battSocC, (long long)dt, rtcAmpsC * 1000.0f);
}
void battRead(){
#ifdef FAVILLA_FIDO_PROBE
  if(fido::g_up.state == 1) return;   // 9g: the G0 may be signing behind the prompt and holding the bus; the gauge waits
#endif
  wakeBusTick();   // 11ki
  if(millis()-lastBattRead < (dimActive ? 30000UL : 3000UL) && lastBattRead != 0) return;   // throttle even before the first good read (no gauge -> no spam). 11k: every 30 s in the dark, so the G0 can stay in Stop
  lastBattRead = millis();
  // 11h (bench 9 Nov, after a reflash): the INA232 stopped answering and every
  // read spent 3 s in I2C timeouts, so each loop pass took 3 s and the battery
  // line stopped. A reset mid-transfer can leave an I2C device holding SDA.
  // After 2 failures in a row: clock the bus clear (9 SCL pulses + STOP) and
  // probe the gauge again; if it still fails, leave it alone for 30 s.
  if(!ina.ok){ if(millis() - g_inaRetryAt < 30000UL) return; g_inaRetryAt = millis(); I2C_LOCK(); i2cBusClear(); bool back = ina.init(); I2C_UNLOCK(); LOG_BOOT("[BATT] gauge probe: %s\n", back ? "INA232 back" : "still no INA232"); if(!back) return; }
  if(dimActive) inaDarkMode(true);   // 11cf: idempotent; re-applies after a gauge re-init
  if(!ina.readFresh()){   // 11cf: triggered in the dark (one conversion per read)
    // 11he (#52 bench, 30 Nov 2026): the read is a try-lock, so it also fails
    // when another task (the G0 signing for the bunker or the app) holds the
    // bus. Two such skips used to count as a dead gauge: a BLOCKING lock (the
    // loop then waited out the G0 operation) and a bus clear in the middle of
    // someone else's transfer. Busy elsewhere now just waits for the next try.
    if(i2cMutex){ TaskHandle_t h = xSemaphoreGetMutexHolder(i2cMutex); if(h && h != xTaskGetCurrentTaskHandle()){ lastBattRead = millis() - 2500; return; } }
    if(++g_inaFails >= 2){ if(!I2C_TRYLOCK(50)){ lastBattRead = millis() - 2500; return; } i2cBusClear(); bool back = ina.init(); I2C_UNLOCK(); g_inaFails = 0; g_inaRetryAt = millis();
      LOG_BOOT("[BATT] INA232 read failed twice: bus cleared, %s\n", back ? "gauge back" : "gauge not answering (next try in 30 s)"); if(!back) return; }
    lastBattRead = millis() - 2500; return;   // bus busy: retry in 0.5 s, quietly
  }
  g_inaFails = 0;
  battSocRestore();
  float prevV = battVoltage, prevA = battAmps;
  battVoltage = ina.volts; battAmps = ina.amps;
  uint32_t now = millis();
  float vOc = battVoltage + battAmps * g_battRInt;   // + on discharge (sag), - on charge (lift)
  battFull       = (battVoltage > 4.19f && battAmps > INA_FULL_TAPER_A && battAmps <= 0.0f);
  battChargingV4 = (battAmps < INA_CHARGE_A) || battFull;
  if(vOc > 0.1f){ battVWin[battVWinN % 5] = vOc; battVWinN++; }
  float vMed = battMedianV();
  int   vPct = battPctFromVoltage(vMed);
  float hrs  = (battSocMs == 0) ? 0.0f : (float)(now - battSocMs) / 3600000.0f;
  if(hrs > 0.1f) hrs = 0.0f;                          // a >6 min gap is not a read interval (sleep/stall): skip it
  battSocMs = now;
  int target = vPct;
  if(battChargingV4){
    if(!battWasCharging){
      // ── plug-in ──
      bool cont = (battSocC >= 0.0f) && battUnplugMs != 0 && (now - battUnplugMs) < BATT_RELAX_MS;
      int restPct = (battRestV > 0.1f) ? battPctFromVoltage(battRestV) : vPct;
      battSocC = cont ? battSocC : (float)restPct;
      battWasCharging = true;
      battChgQ = 0.0f; battChgAnchor = battSocC; battCapLearned = false;
      // The step from the last rested reading to the first charging reading at
      // this current is R_int (plus a little early polarisation): learn it.
      battChgJump = -1.0f; battChgJumpA = 0.0f;
      if(battRestV > 0.1f && -battAmps > 0.05f){
        battChgJump  = battVoltage - battRestV; if(battChgJump < 0.0f) battChgJump = 0.0f;
        battChgJumpA = -battAmps;
        float r = battChgJump / battChgJumpA;
        if(r >= 0.05f && r <= 0.60f){
          g_battRInt = 0.7f * g_battRInt + 0.3f * r;
          battGaugeSave();
        }
        LOG_BOOT("[BATT] plug-in: rested %.3f V -> %.3f V at %.0f mA: R %.3f ohm (learned %.3f)\n",
                 battRestV, battVoltage, battChgJumpA * 1000.0f, r, g_battRInt);
      }
      LOG_BOOT("[BATT] charging: anchored coulomb SOC at %.0f%% (%s)\n", battSocC, cont ? "continuity" : "rested voltage map");
    } else {
      // 2 Oct 2026: battAmps is in A, capacity in mAh — the x1000 was missing
      // here and on the discharge side since 24 Sep, so the counter never
      // actually counted (65.0% for a full minute at 305 mA in the log).
      float mAh = (-battAmps) * 1000.0f * hrs;
      battSocC += mAh * BATT_CHG_EFF / g_battCapMah * 100.0f;
      battChgQ += mAh;
      if(battSocC > 99.0f) battSocC = 99.0f;
    }
    // CC-phase floor: surface charge only ever lifts the terminal voltage, so
    // the map of (V - measured lift - margin) is a safe lower bound.
    { float allow = (battChgJump >= 0.0f && battChgJumpA > 0.01f)
                    ? battChgJump * (-battAmps / battChgJumpA) + 0.05f
                    : (-battAmps) * 0.45f + 0.10f;
      if(allow < 0.05f) allow = 0.05f;
      int fPct = battPctFromVoltage(battVoltage - allow);
      if(battSocC < (float)fPct){
        LOG_BOOT("[BATT] charging: coulomb %.1f%% below CC floor %d%% (%.3f V - %.0f mV) - raised\n", battSocC, fPct, battVoltage, allow * 1000.0f);
        battSocC = (float)fPct;
      } }
    // CV floor: above 4.15 V with the current tapering the map is honest again.
    if(battVoltage >= 4.15f && -battAmps < INA_CV_AMPS){ float fl = (float)vPct - 3.0f; if(battSocC < fl) battSocC = fl; }
    if(battFull){
      // ── capacity learning ── the mAh from anchor to full tells us the pack.
      if(!battCapLearned && battChgAnchor >= 0.0f && battChgAnchor <= 85.0f && battChgQ > 60.0f){
        float est = battChgQ * BATT_CHG_EFF / (100.0f - battChgAnchor) * 100.0f;
        if(est >= 250.0f && est <= 700.0f){
          float old = g_battCapMah;
          g_battCapMah = 0.5f * g_battCapMah + 0.5f * est;
          battGaugeSave();
          LOG_BOOT("[BATT] full: %.0f mAh from %.0f%% -> capacity est %.0f mAh, learned %.0f -> %.0f mAh\n",
                   battChgQ, battChgAnchor, est, old, g_battCapMah);
        }
        battCapLearned = true;
      }
      battSocC = 100.0f;
    }
    target = (int)(battSocC + 0.5f);
  } else {
    // ── discharge ──
    if(battWasCharging){ battWasCharging = false; battUnplugMs = now; }
    battRestV = vOc;
    if(battSocC < 0.0f){
      if(battVWinN >= 5){ battSocC = (float)vPct; LOG_BOOT("[BATT] discharge: anchored coulomb SOC at %d%% (voltage map)\n", vPct); }
    } else {
      battSocC -= (battAmps * 1000.0f) * hrs / g_battCapMah * 100.0f;   // mAh between reads (A -> mA)
      if(battSocC < 0.0f) battSocC = 0.0f;
      bool relaxing = battUnplugMs != 0 && (now - battUnplugMs) < BATT_RELAX_MS;
      if(!relaxing && battVWinN >= 5){
        // OCV leads: pull the count onto the map. 10% of the gap per read
        // (min 0.25%) - a 20-point error closes in ~1 min, a 1-point wobble
        // is invisible. The count carries the display between reads and
        // through load bursts the median does not fully hide.
        float d = (float)vPct - battSocC;
        float step = fabsf(d) * 0.10f; if(step < 0.25f) step = 0.25f;
        if(d >  step) battSocC += step; else if(d < -step) battSocC -= step; else battSocC = (float)vPct;
      }
    }
    if(battSocC >= 0.0f) target = (int)(battSocC + 0.5f);
  }
  battSocPersist();
  if(vMed >= 3.40f && target < 5) target = 5;
  if(vMed <  3.25f) target = 0;
  if(battPercent < 0){ battPercent = target; }
  else if(target > battPercent){ battPercent += (target-battPercent > 4) ? 4 : (target-battPercent); }
  else if(target < battPercent){ battPercent -= (battPercent-target > 4) ? 4 : (battPercent-target); }
  (void)prevV; (void)prevA;
  LOG_BOOT("[BATT] %d%% %.3fV %+.0fmA (Voc %.3f med %.3f vmap %d%% coulomb %.1f%% R %.2f cap %.0f%s%s)\n", battPercent, battVoltage, battAmps*1000.0f,
           vOc, vMed, vPct, battSocC, g_battRInt, g_battCapMah, battChargingV4 ? " CHARGING" : "", battFull ? " FULL" : "");
}
#else
void battRead(){
  // Sample every 3s (cheap: one I2C read) so the median window tracks quickly,
  // but only recompute the displayed % from the MEDIAN, and slew-limit it.
  if(millis()-lastBattRead < (dimActive ? 30000UL : 3000UL) && lastBattRead != 0) return;   // throttle even before the first good read (no gauge -> no spam). 11k: every 30 s in the dark, so the G0 can stay in Stop
  lastBattRead = millis();
  I2C_LOCK();
  // Read VCELL (0x02)  — MAX17048 cell voltage register
  Wire.beginTransmission(MAX17048_ADDR);
  Wire.write(0x02);
  int err1 = Wire.endTransmission(false);
  int bytes1 = Wire.requestFrom(MAX17048_ADDR, 2);
  LOG_BOOT("[BATT] VCELL err=%d bytes=%d\n", err1, bytes1);
  if(err1==0 && bytes1==2){
    uint16_t raw=(Wire.read()<<8)|Wire.read();
    battVoltage=raw*0.000078125f;
    LOG_BOOT("[BATT] VCELL raw=%d v=%.3f\n", raw, battVoltage);
  }
  // Read SOC (0x04)  — MAX17048 state-of-charge register
  Wire.beginTransmission(MAX17048_ADDR);
  Wire.write(0x04);
  int err2 = Wire.endTransmission(false);
  int bytes2 = Wire.requestFrom(MAX17048_ADDR, 2);
  LOG_BOOT("[BATT] SOC err=%d bytes=%d\n", err2, bytes2);
  int gaugePct = battPercent;
  if(err2==0 && bytes2==2){
    uint16_t raw=(Wire.read()<<8)|Wire.read();
    gaugePct=raw>>8;
    if(gaugePct>100) gaugePct=100;
    LOG_BOOT("[BATT] SOC raw=%d pct=%d\n", raw, gaugePct);
  }
  I2C_UNLOCK();
  // Push this reading into the median window, then derive the displayed % from
  // the MEDIAN voltage — not this one raw sample — so a transient load dip is
  // outvoted rather than shown.
  if(battVoltage > 0.1f){
    battVWin[battVWinN % 5] = battVoltage;
    battVWinN++;
  }
  float vMed = battMedianV();
  int vPct = battPctFromVoltage(vMed);
  int target = gaugePct;
  if(vMed > 0.1f){
    if(gaugePct < vPct - 15) target = vPct;          // gauge pinned too LOW (the 0%-with-power bug)
    else if(gaugePct > vPct + 20) target = vPct;     // gauge stuck too HIGH
    if(vMed >= 3.40f && target < 5) target = 5;       // hard floor: >=3.40V is never 0%
    if(vMed <  3.25f) target = 0;                     // real empty
  }
  // Slew-limit the shown value: at most 4 points per update, so even a real
  // step (unplug, or the gauge finally catching up) eases in rather than snaps.
  if(battPercent < 0){ battPercent = target; }        // first reading: jump straight there
  else if(target > battPercent){ battPercent += (target-battPercent > 4) ? 4 : (target-battPercent); }
  else if(target < battPercent){ battPercent -= (battPercent-target > 4) ? 4 : (battPercent-target); }
  LOG_BOOT("[BATT] %d%% %.3fV (med %.3f, gauge %d%%, vmap %d%%)\n", battPercent, battVoltage, vMed, gaugePct, vPct);
}
#endif
// ── Low-battery graceful shutdown (17 Sep 2026) ────────────────────────────
// The DW01A cell-protection IC only cuts at ~2.4V — far below where the ESP32
// browns out (~3.0-3.2V under load), and a brownout mid-NVS-write or mid-SE
// session can corrupt wallet state. So we shut DOWN cleanly, well above that,
// via goSleep() (which closes the SE session, flushes NVS, powers the board
// down and deep-sleeps). Thresholds on VOLTAGE, not the gauge — the gauge is
// slow to relearn and vmap is the honest end-of-curve number:
//   WARN   3.45V  — one-time toast, "battery low, charge soon"
//   TRIP   3.35V  — graceful shutdown (deferred if mid-signature; see below)
//   FLOOR  3.25V  — hard shutdown regardless of what is happening
// All disabled while charging (voltage is pushed up on USB, and there's no
// point shutting down with power present). Sustained-reading gated so a single
// load-sag dip (camera/WiFi burst) can't false-trip.
#define BATT_WARN_V   3.45f
#define BATT_TRIP_V   3.35f
#define BATT_FLOOR_V  3.25f
#define BATT_TRIP_STREAK 3      // consecutive battRead()s (≈90s) below TRIP before we act
static bool  g_battWarned = false;
static int   g_battTripStreak = 0;

void goSleep(bool alreadyDimmed);   // fwd (defined later)
bool batteryCharging();              // fwd (defined just below battRead)
