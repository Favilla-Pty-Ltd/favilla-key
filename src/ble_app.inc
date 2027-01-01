// ble_app.inc - the Favilla app's channel over Bluetooth (9g, 7 Nov 2026).
// Included by passkey_life.inc (PASSKEY life, FAVILLA_BLE_KBD + PK_RESTORABLE).
// Ruled (Josh, 7 Nov 2026, item 5 "start"): lock the Bluetooth link to the
// Favilla app. On an iPhone the bond is the phone's, not the app's, so any app
// on it could otherwise write a FILL or a CTAP request and read the answer.
//
// The USB channel's pairing and macs (chan_proto.h / chan_key.h), carried over
// 8f1a0005 (write) and 8f1a0006 (notify) in 64-byte reports:
//  - Pairing: only while PAIR A PHONE is open, one attempt per window, commit /
//    key / reveal, the 6-digit code compared on the KEY and in the app, stored on
//    ENTER. Up to 4 app installs.
//  - Requests [cmd][client 8][ctr u32 LE][body][mac16], mac over "REQ" || the
//    rest, ctr above the last. FILL 0x34, CTAP 0x35, CTAP_CANCEL 0x36, LIST 0x37
//    (LIST not yet: refused), and HELLO 0x30.
//  - Answers macced ("RSP"); a login (R_LOGIN 0xB3) and a CTAP response
//    (R_CTAP 0xB4) encrypted first (chan::encBody). R_KEEPALIVE 0xB5 is macced only.
//  - Once an app is paired the raw paths (8f1a0003 FILL, 8f1a0010 and 0xFFFD
//    CTAP) are refused with ATT 0x8F (0x80 + S_APP_ONLY).
// The KEY never answers on this channel to a client it has not paired, and a
// login or a signature still needs ENTER on the KEY, as on the raw paths.
bool chanc_hmac(const uint8_t* k, size_t kl, const uint8_t* d, size_t dl, uint8_t out[32]);
bool chanc_hmac2(const uint8_t* k, size_t kl, const uint8_t* a, size_t al, const uint8_t* b, size_t bl, uint8_t out[32]);
bool chanc_open(const uint8_t seed[32]);
void chanc_close();
void chanc_rng(uint8_t* p, size_t n);
bool chanc_ecdh(const uint8_t peer[65], uint8_t z[32]);
bool chanc_mypub(uint8_t mine[65]);
bool chanc_ready();
#include "chan_key.h"
#include "dup_tidy.h"   // 11hl (#107)
static bool vaImportUsed();   // 11bf: vault_api.inc (included after this file): this life's import window was opened
namespace ag {
static chan::Key g_key;
static SemaphoreHandle_t g_mx = nullptr; static StaticSemaphore_t g_mxBuf;
static bool g_loaded = false;
static volatile int g_count = 0;              // paired app installs (read without the lock by the raw-path check)
static volatile uint32_t g_winUntil = 0;
// the code on screen (1), set by pairShow under the lock
static volatile uint8_t g_ask = 0; static uint32_t g_askCode = 0; static uint8_t g_askId[chan::ID];
// the request in progress per kind: its client and counter (the answer echoes them)
static int g_fillCi = -1; static uint32_t g_fillCtr = 0;
static int g_fillNextCi = -1; static uint32_t g_fillNextCtr = 0;   // 11fe: a FILL parked behind the running one
static int g_ctapCi = -1; static uint32_t g_ctapCtr = 0;
// item 4 LIST: one ask waiting for the life's loop (it reads the vault and asks
// the owner); a yes lets the same app page on for 30 s without asking again.
static volatile uint8_t g_listOn = 0; static int g_listCi = -1; static uint32_t g_listCtr = 0, g_listAt = 0; static uint16_t g_listStart = 0;
static int g_listOkCi = -1; static uint32_t g_listOkUntil = 0;
// 9i: a one-time code ask, also answered by the life's loop (otpTick)
static volatile uint8_t g_otpOn = 0; static int g_otpCi = -1; static uint32_t g_otpCtr = 0, g_otpAt = 0; static uint64_t g_otpT = 0; static char g_otpSite[chan::FIELD_MAX + 1];
static void lock(){ xSemaphoreTake(g_mx, portMAX_DELAY); }
static void unlock(){ xSemaphoreGive(g_mx); }
static void recount(){ g_count = g_key.count(); }
static bool save(const chan::Client* c, int n){
  Preferences p; if(!p.begin("vapp", false, NVSPART_SEC)) return false;
  size_t w = p.putBytes("cl", c, sizeof(chan::Client) * n); p.end();
  const bool ok = w == sizeof(chan::Client) * n;
  int k = 0; for(int i = 0; i < n; i++) k += c[i].used; g_count = k;
  return ok;
}
static void load(){
  if(g_loaded) return;
  g_loaded = true;
  Preferences p; if(p.begin("vapp", true, NVSPART_SEC)){ if(p.getBytesLength("cl") == sizeof(g_key.cl)) p.getBytes("cl", g_key.cl, sizeof(g_key.cl)); p.end(); }
  g_key.afterLoad(); recount();
}
static uint8_t life(){ if(g_nostrBtLife) return chan::L_NOSTR; return g_pkPinHeld ? chan::L_PASSKEY_READY : chan::L_PASSKEY_LOCKED; }   // 9k: L_NOSTR in the NOSTR Bluetooth life
static bool window(){ return g_winUntil && (int32_t)(g_winUntil - millis()) > 0 && blek::windowOpen() && chanc_ready(); }
static bool pairShow(uint32_t code, const uint8_t id[chan::ID]){   // under lock
  if(g_ask) return false;
  g_askCode = code; memcpy(g_askId, id, chan::ID); g_ask = 1;
  return true;
}
static chan::Status request(uint8_t, const char*, const char*){ return chan::S_BAD_REQUEST; }   // SIGN_IN / NEW_LOGIN are the browser's, not the app's
static void send(const uint8_t* m, size_t n){ blek::appSend(m, n); }
static bool ecdh(const uint8_t peer[65], uint8_t z[32]){ return chanc_ecdh(peer, z); }
// 11ah (issue #22): the KEY's pairing identity for HELLO: dev_pair_pub[0..7],
// the key the PWA pins. Read only (deviceIdentityInit runs in onMsg before the
// lock, so no SE traffic happens under it); zeros until it is known.
static bool pairIdHook(uint8_t out[8]){ if(!fsec::g_devIdReady) return false; memcpy(out, fsec::g_qDevice, 8); return true; }
// 11ah: what the camera read in PAIR A PHONE (the pairing screen's side, under lock)
static uint8_t g_scanExt[65]; static uint8_t g_scanNonce[16]; static bool g_scanHave = false;
static bool scannedHook(const uint8_t extPub[65], const uint8_t nonce[16]){   // under lock, from REVEAL
  return g_scanHave && chan::ctEq(extPub, g_scanExt, 65) && chan::ctEq(nonce, g_scanNonce, 16);
}
static void hooks(){ if(!g_key.h.hmac){ g_key.h = { chanc_hmac, chanc_mypub, ecdh, chanc_rng, save, life, window, pairShow, request, send, FAVILLA_BENCH_DROP }; g_key.h.pairId = pairIdHook; g_key.h.scanned = scannedHook; } }

// A macced (and, for secrets, encrypted) answer of any size. Builds outside the
// lock with a copy of the client's key; ci < 0 or a forgotten client: nothing.
static bool answer(int ci, uint8_t rsp, uint32_t ctr, const uint8_t* body, size_t bl, bool enc){
  uint8_t k[chan::KEYLEN], id[chan::ID];
  lock(); const bool ok0 = ci >= 0 && ci < chan::MAX_CLIENTS && g_key.cl[ci].used; if(ok0){ memcpy(k, g_key.cl[ci].k, sizeof k); memcpy(id, g_key.cl[ci].id, sizeof id); } unlock();
  if(!ok0) return false;
  const size_t n = 1 + chan::ID + 4 + bl;
  if(n + chan::MAC > chan::APP_MAX){ mbedtls_platform_zeroize(k, sizeof k); return false; }
  uint8_t* o = (uint8_t*)heap_caps_malloc(n + chan::MAC, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!o){ mbedtls_platform_zeroize(k, sizeof k); return false; }
  o[0] = rsp; memcpy(o + 1, id, chan::ID); chan::put32(o + 1 + chan::ID, ctr); if(bl) memcpy(o + 1 + chan::ID + 4, body, bl);
  bool ok = !enc || chan::encBody(chanc_hmac, k, rsp, id, ctr, o + 1 + chan::ID + 4, bl);   // encrypt, then mac
  uint8_t mac[32];
  ok = ok && chanc_hmac2(k, chan::KEYLEN, (const uint8_t*)"RSP", 3, o, n, mac);
  if(ok){ memcpy(o + n, mac, chan::MAC); ok = blek::appSend(o, n + chan::MAC); }
  mbedtls_platform_zeroize(o, n + chan::MAC); free(o);
  mbedtls_platform_zeroize(k, sizeof k); mbedtls_platform_zeroize(mac, sizeof mac);
  return ok;
}
static void err(int ci, uint32_t ctr, chan::Status s){ const uint8_t b = (uint8_t)s; answer(ci, chan::R_ERR, ctr, &b, 1, false); }

// Check a request of any size (under the lock). Returns the client, or -1 after
// answering why not. Same rules as chan::Key::process (mac, counter, ceiling).
static int verify(const uint8_t* m, size_t n, chan::Req* r){
  // 11fg (bench 26 Nov: "request 0x39 refused (not paired, bad mac or replay)", and the
  // app then said "This iPhone isn't paired"): which of the four it was. The first
  // three answer "not paired" (the app forgets its key); a replay answers the floor.
  if(!chan::splitReq(m, n, r)){ LOG_BOOT("[APP] request 0x%02X: not a request the KEY can read (%u bytes): answered not paired\n", m[0], (unsigned)n); g_key.sendErr(m[0], chan::S_NOT_PAIRED); return -1; }
  const int ci = g_key.find(r->id);
  if(ci < 0){ LOG_BOOT("[APP] request 0x%02X: from an app id the KEY does not know: answered not paired\n", r->cmd); g_key.sendErr(r->cmd, chan::S_NOT_PAIRED); return -1; }
  uint8_t mac[32];
  if(!chanc_hmac2(g_key.cl[ci].k, chan::KEYLEN, (const uint8_t*)"REQ", 3, m, n - chan::MAC, mac) || !chan::ctEq(mac, m + n - chan::MAC, chan::MAC)){
    mbedtls_platform_zeroize(mac, sizeof mac); LOG_BOOT("[APP] request 0x%02X: a known app id, but the mac is wrong (%u bytes): answered not paired\n", r->cmd, (unsigned)n); g_key.sendErr(r->cmd, chan::S_NOT_PAIRED); return -1; }
  mbedtls_platform_zeroize(mac, sizeof mac);
  if(r->ctr <= g_key.cl[ci].ctr){ LOG_BOOT("[APP] request 0x%02X: counter %lu not above the floor %lu (a replay, or the app's two parts out of step): answered the floor\n", r->cmd, (unsigned long)r->ctr, (unsigned long)g_key.cl[ci].ctr);
    uint8_t b[5] = { chan::S_REPLAY }; chan::put32(b + 1, g_key.cl[ci].ctr); g_key.reply(ci, chan::R_ERR, r->ctr, b, 5); return -1; }   // the floor: the app resyncs
  if(r->ctr > g_key.cl[ci].hi){
    const uint32_t oldHi = g_key.cl[ci].hi; g_key.cl[ci].hi = r->ctr + chan::CTR_BLOCK;
    if(!save(g_key.cl, chan::MAX_CLIENTS)){ g_key.cl[ci].hi = oldHi; const uint8_t b = chan::S_STORAGE; g_key.reply(ci, chan::R_ERR, r->ctr, &b, 1); return -1; }
  }
  g_key.cl[ci].ctr = r->ctr;
  return ci;
}

// ---- 9k (issue #7): one HTTP call to the KEY's own /api handlers ---------------
// Request body: [method 1: 0x01 GET, 0x02 POST][path len u16 LE][path, with its
// query][header count 1] then per header [id 1][len u16 LE][value] (0x01
// X-Favilla-Session, 0x02 X-Favilla-Auth, 0x03 X-Favilla-Ctr) then [body len
// u16 LE][body]. Answer R_API 0xB8, encrypted: [status u16 LE][type 1: 0x00
// none, 0x01 application/json, 0x02 text/plain][body len u16 LE][body].
// Runs on this task (camServerTask's place in a life with no Wi-Fi), one at a
// time; the handlers answer at once (a press is polled by the PWA).
static void apiRequest(int ci, const chan::Req& r){
  // 9u: the decode is chan::apiDecode (chan_proto.h, fuzzed on a host).
  chan::ApiReq q; const bool ok = chan::apiDecode(r.body, r.bodyLen, &q);
  // 11by (issue #25): GET /api/link is answered while locked too, as over Wi-Fi
  // (it says only up, unlocked and signing). The page's lock probe reads
  // "unlocked":false from it and drops its DMs at once; a refusal looked like
  // a busy KEY to the page, which retried instead of wiping.
  const bool linkProbe = ok && q.meth == 0x01 && q.pathLen == 9 && memcmp(q.full, "/api/link", 9) == 0;
  if(!wallet.unlocked && !linkProbe){ err(ci, r.ctr, chan::S_LOCKED); LOG_BOOT("[APP] API refused: the NOSTR PIN is not entered\n"); return; }
  uint8_t meth = q.meth; String path, query, hs, ha, hc; const uint8_t* body = q.body; size_t bn = q.bodyLen;
  if(ok){
    path.concat(q.full, q.pathLen);
    if(q.pathLen < q.fullLen) query.concat(q.full + q.pathLen + 1, q.fullLen - q.pathLen - 1);
    if(q.hv[1]) hs.concat(q.hv[1], q.hl[1]);
    if(q.hv[2]) ha.concat(q.hv[2], q.hl[2]);
    if(q.hv[3]) hc.concat(q.hv[3], q.hl[3]);
  }
  if(!ok){ err(ci, r.ctr, chan::S_BAD_REQUEST); LOG_BOOT("[APP] API request not well formed\n"); return; }
  int code = 500; String type, out;
  const uint32_t t0 = millis();
  uint8_t appId[chan::ID]; lock(); memcpy(appId, g_key.cl[ci].id, chan::ID); unlock();
  // 11gu (#52 log, 11gl: the app's sign path ran at 80 MHz, host check 197 ms
  // and verify 388 ms): the heavy calls (signing, NIP-04/44 encrypt and
  // decrypt) get 240 MHz for 1.5 s. Polls and small reads stay at 80 MHz, so
  // an open client does not hold the clock up all the time.
  { const char* pp = path.c_str(); const size_t pl = strlen(pp);
    const bool poll = pl >= 7 && !strcmp(pp + pl - 7, "/result");   // the result polls stay slow
    if(!poll && (strstr(pp, "/api/sig") || strstr(pp, "sign") || strstr(pp, "crypt") || strstr(pp, "/api/nip") || !strcmp(pp, "/api/session"))) pwrHoldAtLeast(1500); }
  apiTunnelRun(meth == 0x02 ? HTTP_POST : HTTP_GET, path, query, hs, ha, hc, body, bn, &code, &type, &out, appId);   // 9l: which app client (issue #8)
  if(out.length() > chan::API_BODY_MAX){ code = 500; type = "application/json"; out = "{\"error\":\"answer_too_large\"}"; }
  const size_t on = out.length();
  uint8_t* a = (uint8_t*)heap_caps_malloc(5 + on, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!a){ err(ci, r.ctr, chan::S_BUSY); return; }
  a[0] = (uint8_t)code; a[1] = (uint8_t)(code >> 8);
  a[2] = type.startsWith("application/json") ? 0x01 : type.startsWith("text/plain") ? 0x02 : 0x00;
  a[3] = (uint8_t)on; a[4] = (uint8_t)(on >> 8); if(on) memcpy(a + 5, out.c_str(), on);
  // 9r (bench, 8 Nov 2026: a 1202-byte answer queued whole, only its first
  // notification reached the phone; internal heap 3520 free, largest 1140).
  // The Bluetooth controller takes its transmit buffers from internal RAM as
  // each packet goes in, and these Strings (the answer, the headers) sit in
  // internal RAM. Hand them back before sending: the answer is in PSRAM now.
  char pathLog[49]; snprintf(pathLog, sizeof pathLog, "%s", path.c_str());
  out = String(); type = String(); path = String(); query = String(); hs = String(); ha = String(); hc = String();
  const bool sent = answer(ci, chan::R_API, r.ctr, a, 5 + on, true);
  if(!sent) err(ci, r.ctr, chan::S_BUSY);   // 11ad: never leave the app waiting out its timeout on an answer that could not go
  mbedtls_platform_zeroize(a, 5 + on); free(a);
  LOG_BOOT("[APP] API %s %s -> %d, %u bytes in %lu ms, %s\n", meth == 0x02 ? "POST" : "GET", pathLog, code, (unsigned)on, (unsigned long)(millis() - t0), sent ? "sent" : "NOT sent");
}
// ---- 10p (issue #11): the Bluetooth bunker --------------------------------------
// NIP46 0x3B: one kind-24133 event (the event object, UTF-8 JSON, up to 32768
// bytes). The main loop runs it as if it had come in on a relay socket; the
// answer comes at once and carries no reply (11m, see nip46Request). NIP46_POLL
// 0x3C: the replies ready. Both answer R_NIP46 0xB9, macced, not
// encrypted (each reply is NIP-44 to its client and goes to a public relay):
// [flags: bit0 more to come][count] then [len u16 LE][relay message] per reply.
// btbSubmit, btbDoneFor, btbBuild, btbCommit, btbInfo: main.cpp (included before this file).
static void nip46Answer(int ci, uint32_t ctr, const char* why){
  const size_t cap = chan::APP_MAX - (1 + chan::ID + 4 + chan::MAC);
  uint8_t* b = (uint8_t*)heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!b){ err(ci, ctr, chan::S_BUSY); return; }
  char* taken[8]; const size_t n = btbBuild(b, cap, taken);
  const bool sent = answer(ci, chan::R_NIP46, ctr, b, n, false);
  if(sent) btbCommit(taken);
  if(b[1] || why || (b[0] & 1)) LOG_BOOT("[APP] NIP46 %s: %u repl%s, %u bytes, more %d%s%s, %s\n", why ? why : "poll", (unsigned)b[1], b[1] == 1 ? "y" : "ies", (unsigned)n, b[0] & 1,
                                           (b[0] & 1) ? " (" : "", (b[0] & 1) ? btbBusyWhy() : "", sent ? "sent" : "NOT sent (kept)");   // 11l: says why "more"
  if(b[0] & 1) LOG_BOOT("%s", (b[0] & 1) ? ")\n" : "");
  free(b);
}
static void nip46Request(int ci, const chan::Req& r){
  if(r.bodyLen == 0 || r.bodyLen > 32768 || r.body[0] != '{'){ err(ci, r.ctr, chan::S_BAD_REQUEST); LOG_BOOT("[APP] NIP46 request not an event object (%u bytes)\n", (unsigned)r.bodyLen); return; }
  // An approval on the KEY's screen: the relay path would drop a new request
  // here. Refused instead, so it stays at the phone's bridge for later.
  if(pendingApproval || currentState == ST_APPROVAL){ err(ci, r.ctr, chan::S_BUSY); LOG_BOOT("[APP] NIP46 request refused: an approval is on the KEY's screen\n"); return; }
  const uint32_t t = btbSubmit(r.body, r.bodyLen);
  if(!t){ err(ci, r.ctr, chan::S_BUSY); LOG_BOOT("[APP] NIP46 request refused: queue full\n"); return; }
  // 11m (9 Nov 2026): answered at once, always "taken, more to come, 0 replies".
  // Until 11l this waited up to 4 s and carried the reply inline when signing
  // finished in time (240 MHz: 2.7 s), which the app on TestFlight ignores; it
  // only reads replies from a POLL. So requests in succession were lost while
  // ones after an idle spell (80 MHz, > 4 s) worked. Replies now travel only on
  // POLL 0x3C, and the Bluetooth task is not parked for 4 s per request.
  const uint8_t b[2] = { 1, 0 };
  const bool sent = answer(ci, chan::R_NIP46, r.ctr, b, sizeof b, false);
  LOG_BOOT("[APP] NIP46 request: taken (#%lu), %u repl%s already waiting, %s - poll for the reply\n", (unsigned long)t, (unsigned)btbWaiting(), btbWaiting() == 1 ? "y" : "ies", sent ? "sent" : "NOT sent");
}
// ---- 11i (issue #11, path B): the KEY wakes the app -----------------------------
// iOS lets an app that holds a Bluetooth link stay registered in the background
// and wakes it for a few seconds whenever the device it is connected to sends it
// something. So the app keeps the link and asks the KEY to nudge it every few
// seconds (NUDGE_SET 0x3E, [seconds 1], 0 = off); on each R_NUDGE 0xBB it checks
// the bridge for waiting requests and hands them over on the link it already
// holds: no push, no extension start, no reconnect. Per connection: the app asks
// again after each connect. NOSTR Bluetooth life, after the NOSTR PIN.
// R_NUDGE body: [seq u32 LE][replies waiting in the KEY's outbox 1]. Macced,
// counter 0 (unsolicited), to the client that last spoke on this connection.
static volatile uint8_t g_nudgeSec = 0; static uint32_t g_nudgeLast = 0, g_nudgeSeq = 0; static int g_nudgeCi = -1;
static uint32_t g_nudgeLink = 0;   // #131: blek::s_readyAt of the link the client last spoke on (the VAULT life has no nudgeTick to forget a dropped one)
static bool g_nudgeConn = false; static uint32_t g_lastAppReqMs = 0;   // btbWaiting(), btbOn(): main.cpp, defined before this file
// 11bt (issue #39): CIPHER's daily block through the phone. DAILY raises the
// ask (bit2 of the nudge's third byte) and nudges at once; the app answers with
// CIPHER_DAY 0x50, which the app task checks and leaves here for the game.
static volatile bool g_cgAsk = false; static volatile uint32_t g_cgAskAt = 0;
static char g_cgPush[200]; static volatile bool g_cgPushSet = false;
static portMUX_TYPE g_cgMux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool g_scanAsk = false;   // 11js: a scanned app waits for BUNKER_SCANNED
static uint8_t nudgeAsks(){
  if(g_cgAsk && millis() - g_cgAskAt > 30000UL) g_cgAsk = false;   // an ask nobody answered lapses
  return (uint8_t)(g_vpWant | (g_cgAsk ? chan::NUDGE_CIPHER_DAY : 0) | (g_scanAsk ? chan::NUDGE_SCANNED : 0));
}
static bool cgDayTake(char* out, size_t n){   // the block the phone sent, taken once
  bool got = false;
  portENTER_CRITICAL(&g_cgMux);
  if(g_cgPushSet && n > strlen(g_cgPush)){ strcpy(out, g_cgPush); g_cgPushSet = false; got = true; }
  portEXIT_CRITICAL(&g_cgMux);
  return got;
}
static bool nudgeNow();
static void cgDayAskPhone(){ g_cgAskAt = millis(); g_cgAsk = true; nudgeNow(); }
static void cgDayAskDrop(){ g_cgAsk = false; }
// 11bx (issue #25): the lock state rides in a 7th byte, and a change of it
// (PIN in, or the KEY locking: lock, sleep, timeout) sends one nudge at once,
// so the app probes /api/link straight away and the page drops its DMs within
// about a second. bit0 unlocked now, bit1 changed since the last nudge sent.
static int8_t g_lockPrev = -1; static bool g_lockChanged = false;
static uint8_t nudgeLockByte(){ return (uint8_t)((btbOn() ? 0x01 : 0) | (g_lockChanged ? 0x02 : 0)); }
static bool nudgeNow();
static void nudgeTick(){
  if(!blek::s_conn){ if(g_nudgeConn){ g_nudgeConn = false; g_nudgeSec = 0; g_nudgeCi = -1; g_lockPrev = -1; g_lockChanged = false; } return; }
  g_nudgeConn = true;
  { const int8_t un = btbOn() ? 1 : 0;   // 11bx
    if(g_lockPrev >= 0 && un != g_lockPrev){
      g_lockPrev = un; g_lockChanged = true;
      // 11fx (bench 26 Nov: DMs took 1 to 10 s to hide after a lock): sent whether
      // or not the app turned periodic nudges on (NUDGE_SET); a client that has
      // spoken on this connection gets it, as nudgeNow's other callers do.
      if(g_nudgeCi >= 0 && blek::s_aSub){ LOG_BOOT("[APP] %s: nudging the app now\n", un ? "unlocked" : "locked"); nudgeNow(); }
      return;
    }
    g_lockPrev = un; }
  if(!g_nudgeSec || g_nudgeCi < 0 || !blek::s_aSub || !btbOn()) return;
  const uint32_t now = millis();
  if(now - g_nudgeLast < (uint32_t)g_nudgeSec * 1000UL) return;
  // 11l: an app that has spoken in the last interval is awake and working;
  // an unsolicited 0xBB in the middle of its request/poll exchange is noise.
  if(now - g_lastAppReqMs < (uint32_t)g_nudgeSec * 1000UL){ g_nudgeLast = now; return; }
  g_nudgeLast = now;
  uint8_t b[7]; chan::put32(b, ++g_nudgeSeq); b[4] = (uint8_t)btbWaiting(); b[5] = nudgeAsks();   // 11q: third byte, the vault asks; 11bt: and bit2, the CIPHER block
  b[6] = nudgeLockByte();   // 11bx (issue #25): the lock state
  if(answer(g_nudgeCi, chan::R_NUDGE, 0, b, sizeof b, false)) g_lockChanged = false;
}
// 11o: one nudge now, whatever the interval and whether or not the app asked for
// nudges: the KEY has just put something in the outbox for the phone to publish
// (a CIPHER score). Needs a paired client that has spoken on this connection.
static bool nudgeNow(){
  if(!blek::s_conn || !blek::s_aSub || g_nudgeCi < 0) return false;
  g_nudgeLast = millis();
  uint8_t b[7]; chan::put32(b, ++g_nudgeSeq); b[4] = (uint8_t)btbWaiting(); b[5] = nudgeAsks();
  b[6] = nudgeLockByte();   // 11bx (issue #25)
  const bool ok = answer(g_nudgeCi, chan::R_NUDGE, 0, b, sizeof b, false);
  if(ok) g_lockChanged = false;
  LOG_BOOT("[APP] nudge now: seq %lu, %u replies waiting, asks 0x%02X, lock 0x%02X, %s\n", (unsigned long)g_nudgeSeq, b[4], b[5], b[6], ok ? "sent" : "NOT sent");
  return ok;
}
static bool appLinkUp(){ return blek::s_conn && blek::s_aSub && g_nudgeCi >= 0; }
// #131: and that client has spoken on this very link. The VAULT life has no nudgeTick to forget a
// client when its link drops, so the vault backup asks only a client seen since the link came up.
static bool appLinkHere(){ return appLinkUp() && g_nudgeLink == blek::s_readyAt; }

// 11q: vault backup and restore through the phone. #131 (19 Dec 2026): in the
// VAULT life, with the VAULT PIN in. The records and the G0 are touched on the
// VAULT home loop and its Backup page only (vpPumpRun); this task hands the job
// over and waits a little, then says busy so the app asks again.
// 11ad (11 Nov 2026): the waits were 8 s. The app gives a request 6 s plus
// 1 s per 8 KB sent (NostrLink.transmit), so a 31 KB VAULT_PUT whose merge
// took longer than about 7 s after the transfer timed out on the phone
// ("The KEY didn't answer in time") although the KEY was fine. Now 2 s on a
// PUT and 3 s on a GET stage; the doc already has the app asking again.
static bool vpWaitJob(int job, volatile int* result, uint32_t ms){
  *result = -1; g_vpJob = job;
  const uint32_t t0 = millis();
  while(g_vpJob && millis() - t0 < ms) vTaskDelay(pdMS_TO_TICKS(20));
  return !g_vpJob;
}
static void vaultRequest(int ci, uint8_t cmd, const chan::Req& r){
  if(cmd == chan::C_VAULT_INFO){
    // [status][vault pub 32][last backup u32][records in it u16][dirty][asked bits][relay]
    uint8_t pub[32], chk[8]; uint8_t b[1 + 32 + 4 + 2 + 1 + 1 + 64]; memset(b, 0, sizeof b);
    uint8_t st = favilla::rk_ready() ? (vbKeysLoad(pub, chk) ? 0 : (uint8_t)VBR_NOKEYS) : (uint8_t)VBR_NOG0;
    b[0] = st; if(!st) memcpy(b + 1, pub, 32);
    uint32_t lt = 0; uint16_t ln = 0; vbLastLoad(&lt, &ln); chan::put32(b + 33, lt); b[37] = ln; b[38] = ln >> 8;
    b[39] = favilla::rk_dirty() ? 1 : 0; b[40] = g_vpWant;
    const size_t rl = strlen(favilla::VB_RELAY); memcpy(b + 41, favilla::VB_RELAY, rl);
    const bool sent = answer(ci, chan::R_VAULT_INFO, r.ctr, b, 41 + rl, false);
    LOG_BOOT("[APP] VAULT_INFO: status %u, %u records backed up, dirty %u, asked %u, %s\n", st, (unsigned)ln, b[39], b[40], sent ? "sent" : "NOT sent");
    return;
  }
  if(cmd == chan::C_VAULT_GET){
    // [offset u32] -> [status][total u32][offset u32][bytes]; offset 0 stages the frame first
    if(r.bodyLen != 4){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    const uint32_t off = chan::get32(r.body);
    if(off == 0){
      // 11ii: a stage that ran past the 3 s wait was told "busy", and the app asks again a
      // second later. Asking used to start the stage over, so a stage taking 3 to 4 s
      // finished in the gap every time and the backup never left 0%. A frame that
      // finished staging in the last 15 s, and has not been handed over yet, is the
      // answer to that second ask: it is used once, and any later ask at offset 0
      // (a dropped link) stages anew as before.
      vpLock();
      const bool ready = !g_vpJob && g_vpFrame && g_vpStageR == VBR_OK && g_vpStagedAt && millis() - g_vpStagedAt < 15000UL;
      if(ready) g_vpStagedAt = 0;
      vpUnlock();
      if(ready){ LOG_BOOT("[APP] VAULT_GET: the frame finished staging after the last ask - sending it\n"); }
      else if(!vpWaitJob(1, &g_vpStageR, 3000)){ err(ci, r.ctr, chan::S_BUSY); LOG_BOOT("[APP] VAULT_GET: still staging - told the app busy\n"); return; }
      if(!ready && g_vpStageR){ uint8_t b[9] = { (uint8_t)g_vpStageR }; answer(ci, chan::R_VAULT_CHUNK, r.ctr, b, 9, false); LOG_BOOT("[APP] VAULT_GET: could not stage (%d)\n", (int)g_vpStageR); return; }
    }
    vpLock();
    const size_t total = g_vpFrameN;
    if(!g_vpFrame || off >= total){ vpUnlock(); uint8_t b[9] = { (uint8_t)VBR_BUSY }; chan::put32(b + 1, total); chan::put32(b + 5, off); answer(ci, chan::R_VAULT_CHUNK, r.ctr, b, 9, false); return; }
    const size_t n = (total - off) < chan::VAULT_CHUNK ? (total - off) : chan::VAULT_CHUNK;
    uint8_t* b = (uint8_t*)heap_caps_malloc(9 + n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if(!b){ vpUnlock(); err(ci, r.ctr, chan::S_BUSY); return; }
    b[0] = 0; chan::put32(b + 1, total); chan::put32(b + 5, off); memcpy(b + 9, g_vpFrame + off, n);
    g_vpFrameAt = millis();
    vpUnlock();
    const bool sent = answer(ci, chan::R_VAULT_CHUNK, r.ctr, b, 9 + n, false);
    if(sent) g_vpSentTo = (uint32_t)(off + n);   // 11cg: the KEY's bar
    free(b);
    LOG_BOOT("[APP] VAULT_GET: %u..%u of %u %s\n", (unsigned)off, (unsigned)(off + n), (unsigned)total, sent ? "sent" : "NOT sent");
    return;
  }
  if(cmd == chan::C_VAULT_DONE){
    // [ok 0/1/2][relay message]: 1 = accepted, 0 = refused, 2 = the app could not reach the relay
    if(r.bodyLen < 1){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    const uint8_t ok = r.body[0];
    size_t ml = r.bodyLen - 1; if(ml > sizeof(g_vpDoneMsg) - 1) ml = sizeof(g_vpDoneMsg) - 1;
    memcpy(g_vpDoneMsg, r.body + 1, ml); g_vpDoneMsg[ml] = 0;
    uint8_t s = chan::S_OK;
    vpLock(); const bool staged = g_vpFrame != nullptr; vpUnlock();
    if(!staged){ s = chan::S_BAD_REQUEST; }
    else if(ok == 1){ vbLastSave(g_vpCreated, (uint16_t)g_vpNrec); if(!favilla::rk_set_clean(g_vpGen)) LOG_BOOT("[VAULT] a change landed during the backup - another backup will follow\n"); g_vpDone = 0; }
    else { g_vpDone = ok == 0 ? 1 : 2; }
    if(staged) vpFrameFree();
    g_vpWant = 0;
    answer(ci, chan::R_ACK, r.ctr, &s, 1, false);
    LOG_BOOT("[VAULT] backup through the phone: %s%s%s\n", ok == 1 ? "accepted by the relay" : ok == 0 ? "refused by the relay" : "the app could not reach the relay", g_vpDoneMsg[0] ? ": " : "", g_vpDoneMsg);
    return;
  }
  // C_VAULT_PUT: [total u32][offset u32][bytes] -> [state][result][added u16][removed u16]
  // state 0 = more chunks wanted, 1 = done (result is VBR_*), 2 = still merging, ask again with an empty chunk at offset total
  if(r.bodyLen < 8){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  const uint32_t total = chan::get32(r.body), off = chan::get32(r.body + 4); const size_t n = r.bodyLen - 8;
  if(total > 200000 || off > total || off + n > total){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[6] = { 0, 0, 0, 0, 0, 0 };
  if(total == 0 || off + n == total){
    if(total){
      vpLock();
      if(off == 0){ if(g_vpIn) free(g_vpIn); g_vpIn = (char*)heap_caps_malloc(total + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); g_vpInN = 0; g_vpInTotal = g_vpIn ? total : 0; }
      const bool okb = g_vpIn && g_vpInTotal == total && g_vpInN == off;
      if(okb && n){ memcpy(g_vpIn + off, r.body + 8, n); g_vpInN = off + n; g_vpInAt = millis(); }
      const bool complete = okb && g_vpInN == total;
      vpUnlock();
      if(!okb && !(n == 0 && off == total && g_vpMergeR >= 0)){ err(ci, r.ctr, chan::S_BAD_REQUEST); LOG_BOOT("[APP] VAULT_PUT: out of order (have %u, got %u)\n", (unsigned)g_vpInN, (unsigned)off); return; }
      if(complete && n){ vpWaitJob(2, &g_vpMergeR, 2000); }
    } else { vpInFree(); vpWaitJob(2, &g_vpMergeR, 2000); }
    if(g_vpJob){ b[0] = 2; answer(ci, chan::R_VAULT_PUT, r.ctr, b, 6, false); return; }
    b[0] = 1; b[1] = (uint8_t)g_vpMergeR; b[2] = g_vpMergeSt.added; b[3] = g_vpMergeSt.added >> 8; b[4] = g_vpMergeSt.removed; b[5] = g_vpMergeSt.removed >> 8;
    if(g_vpWant == 2) g_vpWant = 0;   // a restore ends here; a backup carries on to GET
    answer(ci, chan::R_VAULT_PUT, r.ctr, b, 6, false);
    LOG_BOOT("[APP] VAULT_PUT: %u bytes in all, merge result %d (%d added, %d removed)\n", (unsigned)total, (int)g_vpMergeR, g_vpMergeSt.added, g_vpMergeSt.removed);
    return;
  }
  vpLock();
  if(off == 0){ if(g_vpIn) free(g_vpIn); g_vpIn = (char*)heap_caps_malloc(total + 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT); g_vpInN = 0; g_vpInTotal = g_vpIn ? total : 0; }
  const bool okb = g_vpIn && g_vpInTotal == total && g_vpInN == off;
  if(okb){ memcpy(g_vpIn + off, r.body + 8, n); g_vpInN = off + n; g_vpInAt = millis(); }
  vpUnlock();
  if(!okb){ err(ci, r.ctr, chan::S_BUSY); return; }
  answer(ci, chan::R_VAULT_PUT, r.ctr, b, 6, false);   // state 0: next chunk
}
static bool g_listHealth = false;   // 11s: LIST with health and ids
static bool g_listDates = false;    // 11hq: and when each password entry was last updated (type 0x03)
static bool g_listWebs = false;     // 11ht: and its other websites too (type 0x04, flags bit2)
static int g_showIdx = -1; static uint32_t g_showAt = 0;   // 11s: SHOW: the entry index the life's loop should open
// 11s: the breach check. No body: the prefixes still to check. With a body
// [prefix 3][n u16][suffix 18 x n]: the bucket's suffixes, matched here.
// Answer R_HEALTH [status][pending u16][count][prefix 3 x count].
// 11bt: CIPHER_DAY 0x50, the day's block the app fetched from favillakey.io.
// Checked here exactly as a Wi-Fi fetch or a scanned QR (cipher_block.h): the
// app is a courier and need not be trusted.
static void cipherDayRequest(int ci, const chan::Req& r){
  uint8_t b[5] = { chan::S_BAD_REQUEST, 0, 0, 0, 0 };
  CgBlock blk = {};
  if(r.bodyLen >= 1 && r.bodyLen < sizeof g_cgPush){
    char t[sizeof g_cgPush]; memcpy(t, r.body, r.bodyLen); t[r.bodyLen] = 0;
    time_t now; time(&now);
    if(cgblock::parse(t, (long)now > 1700000000L ? (int64_t)now : 0, blk)){
      portENTER_CRITICAL(&g_cgMux); memcpy(g_cgPush, t, r.bodyLen + 1); g_cgPushSet = true; portEXIT_CRITICAL(&g_cgMux);
      g_cgAsk = false; b[0] = chan::S_OK; chan::put32(b + 1, blk.height);
    }
  }
  const bool sent = answer(ci, chan::R_ACK, r.ctr, b, sizeof b, false);
  if(b[0] == chan::S_OK) LOG_BOOT("[CIPHER] day block from the phone: height %lu, checked%s\n", (unsigned long)blk.height, sent ? "" : " (answer NOT sent)");
  else LOG_BOOT("[CIPHER] day block from the phone: %u bytes, REFUSED (format, proof of work, height or age)%s\n", (unsigned)r.bodyLen, sent ? "" : " (answer NOT sent)");
}
static void healthRequest(int ci, const chan::Req& r){
  const bool in = g_nostrBtLife ? wallet.unlocked : g_pkPinHeld;
  if(!in){ err(ci, r.ctr, chan::S_LOCKED); return; }
  const uint32_t gap = g_hbAskAt ? millis() - g_hbAskAt : 0; g_hbAskAt = millis() ? millis() : 1;   // #142: the life asks the phone for the fast link while this goes on
  if(r.bodyLen >= 5){
    // 11bc (13 Nov 2026, bench): busy buckets hold about 2,000 lines, so the old
    // 1,200 cap refused them. Now up to what one message carries (about 2,200),
    // and bit 15 of n marks a part with more of the same bucket to follow.
    const uint16_t nw = (uint16_t)(r.body[3] | (r.body[4] << 8)), n = nw & 0x3FFF; const bool more = nw & 0x8000;
    // 22 Dec 2026 (#142): bit 14 = each suffix is its first 5 bytes only, a quarter of the Bluetooth time.
    // Refused (0x07) by a signer before v32, as an older KEY refuses it: the app then sends the 18-byte form.
    const int width = (nw & 0x4000) ? 5 : 18;
    if(r.bodyLen != 5 + (size_t)n * width || (width == 5 && !favilla::rk_health_short_ok())){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    const uint32_t tm = millis();
    const int d = favilla::rk_health_bucket(r.body, r.body + 5, n, !more, width);
    const uint32_t took = millis() - tm; g_hbAskAt = millis() ? millis() : 1;
    if(!more){ g_hbBuckets++; } g_hbBucketAt = millis() ? millis() : 1;   // 16 Dec 2026: the KEY's own progress screen
    if(d < 0){   // 24 Nov 2026: far too few suffixes for a real bucket (a failed fetch): no verdict, say so
      LOG_BOOT("[APP] HEALTH bucket %02X%02X%X: %u suffixes in all is too few for a real bucket, REFUSED (no verdict, the entries stay pending)\n", r.body[0], r.body[1], r.body[2] >> 4, (unsigned)n);
      err(ci, r.ctr, chan::S_BAD_REQUEST); return;
    }
    LOG_BOOT("[APP] HEALTH bucket %02X%02X%X: %u suffixes of %d bytes%s, %d entr%s decided; %lu ms to arrive, %lu ms to match\n", r.body[0], r.body[1], r.body[2] >> 4, (unsigned)n, width, more ? " (a part, more to follow)" : "", d, d == 1 ? "y" : "ies", (unsigned long)gap, (unsigned long)took);
  } else if(r.bodyLen){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  // 16 Dec 2026 (bench: stuck at 100%): the app asked for the list while the KEY was still scoring, so each
  // round held only what was scored so far and the check went round and round. Hold the list (not a bucket)
  // until the scoring asked for is done, up to 15 s (the iPhone app waits 20 s for this answer); the app's next ask picks up the rest.
  if(!r.bodyLen){ const uint32_t t0 = millis(); while(g_hbWant > 0 && millis() - t0 < 15000UL) vTaskDelay(pdMS_TO_TICKS(100)); }
  uint8_t (*pf)[3] = (uint8_t (*)[3])heap_caps_malloc(3 * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!pf){ err(ci, r.ctr, chan::S_BUSY); return; }
  const int np = favilla::rk_health_prefixes(pf, favilla::RK_MAX), pend = favilla::rk_health_pending();
  uint8_t* b = (uint8_t*)heap_caps_malloc(4 + 3 * np, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!b){ free(pf); err(ci, r.ctr, chan::S_BUSY); return; }
  b[0] = chan::S_OK; b[1] = (uint8_t)pend; b[2] = (uint8_t)(pend >> 8); b[3] = (uint8_t)np; memcpy(b + 4, pf, 3 * np);
  const bool sent = answer(ci, chan::R_HEALTH, r.ctr, b, 4 + 3 * np, true);   // encrypted: the prefixes say a little about the passwords
  free(pf); free(b);
  LOG_BOOT("[APP] HEALTH: %d prefix%s to fetch, %d entr%s pending, %s\n", np, np == 1 ? "" : "es", pend, pend == 1 ? "y" : "ies", sent ? "sent" : "NOT sent");
}
// The life's loop: an entry the app asked to see. Returns the index once, or -1.
static int showTake(){
  lock(); int i = g_showIdx; if(i >= 0 && millis() - g_showAt > 30000UL) i = -1; g_showIdx = -1; unlock();
  return i;
}
// ---- 11ax (issue #30): VAULT mode edits from the Accounts page ------------------
// The app task checks and queues; the PASSKEY life's loop shows it and runs it
// with the PWA's own job code (vault_api.inc: vaAppRun -> vaDoSave/vaDoDelete*),
// so screens, limits and record handling are the same as /api/vault/pw/*.
// One job at a time across all app installs; PW_RESULT answers only the install
// that asked.
// 11gx (issue #100): SHA-256 digests of the passwords GEN_PW handed out, RAM
// only, so a PW_SAVE carrying one of them is stored as made on this KEY
// (RK_ORIGIN_KEY) rather than the owner's own. The KEY decides by itself: no
// flag from the app. Ten at most (the 10-a-minute limit), each good for 30
// minutes and used once, and all forgotten on every lock (listForget).
static uint8_t g_genDig[10][32]; static uint32_t g_genDigAt[10] = {0};
static void genDigForget(){ mbedtls_platform_zeroize(g_genDig, sizeof g_genDig); memset(g_genDigAt, 0, sizeof g_genDigAt); }
static void genDigOf(const char* pw, size_t n, uint8_t out[32]){ mbedtls_sha256((const unsigned char*)pw, n, out, 0); }
struct PwJob {
  uint8_t kind;                  // 1 save, 2 delete, 3 tidy duplicates (11hl, #107; n = extras when asked), 4 a website (11hs), 5 join two entries (11hs), 6 put an old password back (11jk, id8 = the copy)
  bool edit;                     // save: an existing entry (id from LIST)
  int slot; uint8_t id8[8];      // save: the edited entry
  int n; int slots[chan::PW_DELETE_MAX]; uint8_t ids[chan::PW_DELETE_MAX][8];   // delete
  favilla::RkPass* e;            // save: PSRAM, wiped when taken or dropped
  bool keepPass, keepNote;
  bool keepOld;                  // 11bi: PW_SAVE flags bit0, a changed password keeps the old one as "<site> (old)"
  bool keyMade;                  // 11gx (#100): the password matched a GEN_PW digest
  char site[favilla::RK_SITE_MAX + 1], user[favilla::RK_PW_FIELD_MAX + 1];      // what the screen shows
  uint8_t op; char web[sitealso::HOST_MAX + 1];  // 11hs: kind 4, PW_ALSO (op, the website)
  int slot2; uint8_t id2[8]; char site2[favilla::RK_SITE_MAX + 1];   // 11hs: kind 5, PW_MERGE (the other entry)
};
static volatile uint8_t g_pwqOn = 0;          // 1 queued for the loop, 2 the loop has it
static PwJob g_pwq;                            // under the lock while queued
static int g_pwqCi = -1; static uint32_t g_pwqAt = 0;
static int g_pwResCi = -1; static uint8_t g_pwResState = chan::PW_NONE, g_pwResReason = 0; static uint8_t g_pwResId[8] = {0};
static uint16_t g_pwResDeleted = 0;   // 11hl (#107): PW_RESULT's trailing count
static void pwJobDrop(PwJob& j){ if(j.e){ favilla::rk_pw_wipe(j.e); free(j.e); j.e = nullptr; } mbedtls_platform_zeroize(&j, sizeof j); }
// The loop takes the queued job (a copy; the queue is cleared). False: none.
static bool pwJobTake(PwJob* out){
  if(g_pwqOn != 1) return false;
  lock();
  const bool ok = g_pwqOn == 1;
  if(ok){ memcpy(out, &g_pwq, sizeof g_pwq); g_pwq.e = nullptr; mbedtls_platform_zeroize(&g_pwq, sizeof g_pwq); g_pwqOn = 2; }
  unlock();
  return ok;
}
// The loop's verdict: state is a chan::PwState, reason a chan::Status for PW_FAILED.
static void pwJobDone(uint8_t state, const uint8_t id8[8], uint8_t reason, uint16_t deleted = 0){
  lock(); g_pwResState = state; g_pwResReason = reason; if(id8) memcpy(g_pwResId, id8, 8); else memset(g_pwResId, 0, 8); g_pwResDeleted = deleted; g_pwqOn = 0; unlock();
}
static void pwAck(int ci, uint32_t ctr, uint8_t s){ answer(ci, chan::R_ACK, ctr, &s, 1, false); }
// ---- 11bf (16 Nov 2026): import from another manager's export, VAULT mode -------
// The PWA's import window (vault_api.inc: the PIN on the KEY, then entries with
// no press each) over the channel, for the PASSKEY life: G0 v19 seals an import
// only there. One import at a time, owned by the app install that began it.
// This task checks, decrypts and queues ONE item; the PASSKEY life's loop
// (vaAppImport) asks the PIN, opens the G0's window and seals each item, and
// publishes the state that IMPORT_STATUS answers.
static int g_impCi = -1;                                 // the install that began the import (-1 none)
static volatile uint8_t g_impBegin = 0;                  // 1: IMPORT_BEGIN waits for the loop
static uint32_t g_impAt = 0;                             // when IMPORT_BEGIN was queued
static volatile uint8_t g_impEnd = 0;                    // 1: IMPORT_END asked the loop to close the window
static uint8_t g_impState = chan::IMP_NONE, g_impReason = 0, g_impLast = 0;
static uint16_t g_impSaved = 0, g_impFailed = 0, g_impSkipped = 0, g_impDone = 0;
// 11bh (bench 17 Nov 2026): up to IMPORT_QUEUE items wait, and the loop seals
// all that are waiting under one passkey window (one window per item cost
// about 2 s each). The last IMPORT_HIST results are kept for IMPORT_STATUS.
static constexpr int IMPORT_QUEUE = 8, IMPORT_HIST = 16;
static chan::ImportItem* g_impq[IMPORT_QUEUE] = {};      // PSRAM, wiped when taken or dropped; FIFO from index 0
static volatile uint8_t g_impqN = 0, g_impWorking = 0;   // waiting / being sealed now
static uint8_t g_impHist[IMPORT_HIST];                   // results, by g_impDone % IMPORT_HIST
static bool impActive(){ return g_impState == chan::IMP_ASKING || g_impState == chan::IMP_OPEN || g_impState == chan::IMP_WORKING; }
static void impDropItem(){   // caller holds the lock
  for(int i = 0; i < g_impqN; i++) if(g_impq[i]){ mbedtls_platform_zeroize(g_impq[i], sizeof *g_impq[i]); free(g_impq[i]); g_impq[i] = nullptr; }
  g_impqN = 0;
}
// The loop's side.
static bool impBeginTake(){ if(g_impBegin != 1) return false; lock(); const bool b = g_impBegin == 1; g_impBegin = 0; unlock(); return b; }
static bool impEndAsked(){ return g_impEnd == 1 && !g_impqN; }   // items already queued are sealed first
static int impItemsTake(chan::ImportItem** out, int max){   // the loop owns out[0..n) (wipe and free each)
  if(!g_impqN) return 0;
  lock();
  int n = g_impqN < max ? g_impqN : max;
  for(int i = 0; i < n; i++) out[i] = g_impq[i];
  for(int i = n; i < g_impqN; i++) g_impq[i - n] = g_impq[i];
  for(int i = g_impqN - n; i < IMPORT_QUEUE; i++) g_impq[i] = nullptr;
  g_impqN -= n; g_impWorking = n;
  if(n) g_impState = chan::IMP_WORKING;
  unlock();
  return n;
}
static void impItemDone(uint8_t st){   // st: S_OK sealed, S_EXISTS kept the KEY's entry, else why not
  lock();
  if(st == chan::S_OK) g_impSaved++; else { g_impFailed++; if(st == chan::S_EXISTS) g_impSkipped++; }
  g_impLast = st; g_impHist[g_impDone % IMPORT_HIST] = st; g_impDone++;
  if(g_impWorking) g_impWorking--;
  if(!g_impWorking && !g_impqN && g_impState == chan::IMP_WORKING) g_impState = chan::IMP_OPEN;
  unlock();
}
static void impSet(uint8_t state, uint8_t reason){
  lock(); g_impState = state; g_impReason = reason; if(state == chan::IMP_CLOSED || state == chan::IMP_REFUSED){ impDropItem(); g_impWorking = 0; g_impEnd = 0; g_impBegin = 0; } unlock();
}
static void impCounts(uint16_t* saved, uint16_t* failed){ lock(); *saved = g_impSaved; *failed = g_impFailed; unlock(); }

// Checks shared by SAVE and DELETE. Returns S_OK or the refusal.
static uint8_t pwGate(){
  if(!g_pkPinHeld) return chan::S_LOCKED;
  if(!favilla::rk_ready() || !g0_v15_present()) return chan::S_NOT_HERE;
  // A job queued but never taken (the KEY sat in a menu, or the life ended)
  // is dropped after 90 s and reported as timed out, so it cannot block the
  // next one. A job the loop has taken (2) always ends on its own (60 s).
  if(impActive()) return chan::S_BUSY;   // 11bf: an import has the KEY's screen
  lock();
  if(g_pwqOn == 1 && millis() - g_pwqAt > 90000UL){ pwJobDrop(g_pwq); g_pwqOn = 0; g_pwResState = chan::PW_TIMEOUT; g_pwResReason = 0; LOG_BOOT("[APP] a queued save or delete was never shown: dropped\n"); }
  const bool busy = g_pwqOn != 0;
  unlock();
  return busy ? chan::S_BUSY : chan::S_OK;
}
// 11ic (3 Dec 2026, #111): the sealed folder. The app sends one or two
// challenges; the owner presses ENTER on the KEY; the G0 answers each under
// K_folder (seed-derived, VAULT op FOLDER, v28); the app collects the answers
// once with FOLDER_RESULT. g_foldOn: 0 nothing, 1 asked (the loop shows it),
// 2 on the screen, 3 answers held for the app.
static volatile uint8_t g_foldOn = 0; static uint8_t g_foldState = chan::FOLD_NONE, g_foldN = 0;
static int g_foldCi = -1; static uint32_t g_foldAt = 0;
static uint8_t g_foldCh[64], g_foldAns[64];
static void foldWipeLocked(uint8_t st){ g_foldOn = 0; g_foldN = 0; g_foldState = st; mbedtls_platform_zeroize(g_foldCh, sizeof g_foldCh); mbedtls_platform_zeroize(g_foldAns, sizeof g_foldAns); }
static void folderForget(){ lock(); if(g_foldOn != 2) foldWipeLocked(chan::FOLD_NONE); unlock(); }   // on lock; the screen ends on its own (it watches the PIN)
static void folderOpenRequest(int ci, const chan::Req& r){
  const uint8_t n = r.bodyLen ? r.body[0] : 0;
  if((n != 1 && n != 2) || r.bodyLen != 1u + 32u * n){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(!g_pkPinHeld){ pwAck(ci, r.ctr, chan::S_LOCKED); return; }
  if(!favilla::rk_ready() || !g0_folder_present()){ pwAck(ci, r.ctr, chan::S_NOT_HERE); LOG_BOOT("[FOLDER] refused: the G0 has no FOLDER (needs v28)\n"); return; }
  if(impActive()){ pwAck(ci, r.ctr, chan::S_BUSY); return; }
  lock();
  const bool busy = g_foldOn == 1 || g_foldOn == 2;
  if(!busy){ foldWipeLocked(chan::FOLD_ASKING); memcpy(g_foldCh, r.body + 1, 32u * n); g_foldN = n; g_foldCi = ci; g_foldAt = millis(); g_foldOn = 1; }
  unlock();
  pwAck(ci, r.ctr, busy ? chan::S_BUSY : chan::S_OK);
  LOG_BOOT("[FOLDER] the app asks to open its sealed folder (%u challenge%s)%s\n", (unsigned)n, n == 1 ? "" : "s", busy ? ": BUSY, a folder question is up" : "");
}
static void folderResultRequest(int ci, const chan::Req& r){
  if(r.bodyLen != 0){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[2 + 64]; size_t bl = 1;
  lock();
  if(g_foldOn == 1 && millis() - g_foldAt > 90000UL) foldWipeLocked(chan::FOLD_TIMEOUT);   // never shown (the KEY sat in a menu)
  if(g_foldOn == 3 && millis() - g_foldAt > 60000UL) foldWipeLocked(chan::FOLD_NONE);      // not collected in time
  if(g_foldCi != ci && g_foldState != chan::FOLD_NONE){ b[0] = chan::FOLD_NONE; }           // another install's question
  else {
    b[0] = g_foldState;
    if(g_foldState == chan::FOLD_DONE){ b[1] = g_foldN; memcpy(b + 2, g_foldAns, 32u * g_foldN); bl = 2 + 32u * g_foldN; foldWipeLocked(chan::FOLD_NONE); }   // given once
    else if(g_foldState == chan::FOLD_REFUSED || g_foldState == chan::FOLD_TIMEOUT) foldWipeLocked(chan::FOLD_NONE);   // reported once
  }
  unlock();
  const bool ok = answer(ci, chan::R_FOLDER, r.ctr, b, bl, true);
  if(b[0] != chan::FOLD_ASKING) LOG_BOOT("[FOLDER] result to the app: %s%s\n", b[0] == chan::FOLD_DONE ? "answers (then wiped)" : b[0] == chan::FOLD_REFUSED ? "refused" : b[0] == chan::FOLD_TIMEOUT ? "timed out" : "nothing asked", ok ? "" : " (NOT sent)");
  mbedtls_platform_zeroize(b, sizeof b);
}
// 11jg (30 Dec 2026, #182): one more app on the phone may sign (NIP-55). The Favilla app
// answers Android's other Nostr apps and brings their requests here with NIP46 0x3B; each
// app gets its own NIP-46 client key, let in with a one-time secret as any bunker app is.
// The page mints one behind its sealed session. The native app has none, so here the owner
// says so on the KEY: ENTER, once an app. g_mintOn: 0 nothing, 1 asked, 2 on the screen,
// 3 the link held for the app.
static volatile uint8_t g_mintOn = 0; static uint8_t g_mintState = chan::FOLD_NONE;
static constexpr int MINT_USB = -10;    // 11jl: a website, over USB: MINT_USB - the browser's place in cg's table
static constexpr int MINT_PAGE = -2;   // asked by the client page (/api/bunker/mint), not by an app install
static uint8_t g_mintClient[32]; static char g_mintSecret[chan::ACCEPT_SECRET_MAX + 1]; static bool g_mintAccept = false;   // 11jh: BUNKER_ACCEPT
static int g_mintCi = -1; static uint32_t g_mintAt = 0, g_mintNoAt = 0;
static char g_mintName[chan::MINT_NAME_MAX + 1]; static uint8_t g_mintLink[64];   // [bunker key 32][secret 32]
static void mintWipeLocked(uint8_t st){ g_mintOn = 0; g_mintState = st; mbedtls_platform_zeroize(g_mintLink, sizeof g_mintLink); mbedtls_platform_zeroize(g_mintSecret, sizeof g_mintSecret); }
static void mintForget(){ lock(); if(g_mintOn != 2) mintWipeLocked(chan::FOLD_NONE); unlock(); }   // on lock; a question on the screen ends on its own
static bool mintRoom(const char* client){
  for(int i = 0; i < BP_ALLOW_MAX; i++) if(!bpClients[i].pubHex[0] || (client && !strcmp(bpClients[i].pubHex, client))) return true;
  return false;
}
// client and secret null: a link. Returns S_OK or S_BUSY.
static uint8_t mintStart(int ci, const char* nm, const uint8_t* client, const char* secret){
  lock();
  const bool busy = g_mintOn == 1 || g_mintOn == 2 || (g_mintNoAt && millis() - g_mintNoAt < 15000UL);   // a declined phone cannot keep the question up
  if(!busy){
    mintWipeLocked(chan::FOLD_ASKING); strlcpy(g_mintName, nm, sizeof g_mintName);
    g_mintAccept = client != nullptr; if(client){ memcpy(g_mintClient, client, 32); strlcpy(g_mintSecret, secret, sizeof g_mintSecret); }
    g_mintCi = ci; g_mintAt = millis(); g_mintNoAt = 0; g_mintOn = 1;
  }
  unlock();
  LOG_BOOT("[APP] the phone asks to let \"%s\" sign%s%s\n", nm, client ? " (its own request)" : "", busy ? ": BUSY" : "");
  return busy ? chan::S_BUSY : chan::S_OK;
}
static void mintRequest(int ci, const chan::Req& r){
  char nm[chan::MINT_NAME_MAX + 1];
  if(!chan::parseMintName(r.body, r.bodyLen, nm)){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(!mintRoom(nullptr)){ pwAck(ci, r.ctr, chan::S_FULL); LOG_BOOT("[APP] new app refused: %d are paired already\n", BP_ALLOW_MAX); return; }
  pwAck(ci, r.ctr, mintStart(ci, nm, nullptr, nullptr));
}
static void acceptRequest(int ci, const chan::Req& r){   // 11jh
  uint8_t b[chan::ACCEPT_MAX], k[chan::KEYLEN], client[32]; char nm[chan::MINT_NAME_MAX + 1], sec[chan::ACCEPT_SECRET_MAX + 1], h[65];
  if(r.bodyLen < 1 || r.bodyLen > sizeof b){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  lock(); const bool known = ci >= 0 && ci < chan::MAX_CLIENTS && g_key.cl[ci].used; if(known) memcpy(k, g_key.cl[ci].k, sizeof k); unlock();
  memcpy(b, r.body, r.bodyLen);
  bool ok = known && chan::encBody(chanc_hmac, k, chan::C_BUNKER_ACCEPT, r.id, r.ctr, b, r.bodyLen) && chan::parseAccept(b, r.bodyLen, nm, client, sec);
  mbedtls_platform_zeroize(k, sizeof k); mbedtls_platform_zeroize(b, sizeof b);
  uint8_t st = chan::S_BAD_REQUEST;
  if(ok){
    toHex(client, 32, h);
    if(bpClientIsMaster(h)) st = chan::S_BAD_REQUEST;
    else if(!mintRoom(h)) st = chan::S_FULL;
    else st = mintStart(ci, nm, client, sec);
  }
  mbedtls_platform_zeroize(sec, sizeof sec);
  pwAck(ci, r.ctr, st);
}
// The page's link (/api/bunker/mint, same task). It asks again each second under the same name.
static int mintPage(const char* label, char secret[33]){
  uint8_t b[1 + chan::MINT_NAME_MAX]; size_t l = strnlen(label, chan::MINT_NAME_MAX); b[0] = (uint8_t)l; memcpy(b + 1, label, l);
  char nm[chan::MINT_NAME_MAX + 1];
  if(!chan::parseMintName(b, 1 + l, nm)) return 6;
  int out = -1;
  lock();
  if(g_mintOn == 1 && millis() - g_mintAt > 90000UL){ mintWipeLocked(chan::FOLD_TIMEOUT); g_mintNoAt = millis() | 1; }
  if(g_mintCi == MINT_PAGE && !strcmp(nm, g_mintName)){
    if(g_mintOn == 1 || g_mintOn == 2) out = 0;
    else if(g_mintOn == 3 && millis() - g_mintAt <= 60000UL){ memcpy(secret, g_mintLink + 32, 32); secret[32] = 0; out = 1; mintWipeLocked(chan::FOLD_NONE); }
    else if((g_mintState == chan::FOLD_REFUSED || g_mintState == chan::FOLD_TIMEOUT) && millis() - g_mintNoAt < 5000UL){ out = g_mintState == chan::FOLD_REFUSED ? 2 : 3; mintWipeLocked(chan::FOLD_NONE); }
  }
  unlock();
  if(out >= 0) return out;
  if(!mintRoom(nullptr)) return 5;
  return mintStart(MINT_PAGE, nm, nullptr, nullptr) == chan::S_OK ? 0 : 4;
}
static const char* mintWord(uint8_t st){ return st == chan::FOLD_DONE ? "allowed (then wiped)" : st == chan::FOLD_REFUSED ? "declined" : st == chan::FOLD_TIMEOUT ? "timed out" : "nothing asked"; }
// What became of the question ci asked: [state] and what goes with it. Given once.
static size_t mintCollect(int ci, uint8_t b[65]){
  size_t bl = 1;
  lock();
  if(g_mintOn == 1 && millis() - g_mintAt > 90000UL) mintWipeLocked(chan::FOLD_TIMEOUT);   // never shown (the KEY sat in a menu)
  if(g_mintOn == 3 && millis() - g_mintAt > 60000UL) mintWipeLocked(chan::FOLD_NONE);      // not collected in time
  if(g_mintCi != ci) b[0] = chan::FOLD_NONE;                                               // another install's question
  else {
    b[0] = g_mintState;
    if(g_mintState == chan::FOLD_ASKING){ b[1] = g_mintOn == 2; bl = 2; }
    else if(g_mintState == chan::FOLD_DONE){ bl = g_mintAccept ? 33 : 65; memcpy(b + 1, g_mintLink, bl - 1); }
    if(g_mintState != chan::FOLD_ASKING) mintWipeLocked(chan::FOLD_NONE);                   // given once
  }
  unlock();
  return bl;
}
static void mintResultRequest(int ci, const chan::Req& r){
  if(r.bodyLen != 0){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[1 + 64]; const size_t bl = mintCollect(ci, b);
  const bool ok = answer(ci, chan::R_BUNKER_MINT, r.ctr, b, bl, true);
  if(b[0] != chan::FOLD_ASKING) LOG_BOOT("[APP] new app, result to the phone: %s%s\n", mintWord(b[0]), ok ? "" : " (NOT sent)");
  mbedtls_platform_zeroize(b, sizeof b);
}
static void bunkerRevokeRequest(int ci, const chan::Req& r){
  if(r.bodyLen != 32){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  char h[65]; toHex(r.body, 32, h);
  const bool ok = bpRevokeSlaveByPubkey(h);   // as /api/bunker/revoke: apps only, never a master
  pwAck(ci, r.ctr, ok ? chan::S_OK : chan::S_NO_MATCH);
  LOG_BOOT("[APP] the phone removes app %.12s: %s\n", h, ok ? "done" : "not paired");
}
// 11js (1 Jan 2027, #183): a nostrconnect:// code the KEY's camera read in the Bluetooth
// life. The scan stops Bluetooth, so the owner's yes comes first and the rest waits for the
// phone. g_scanOn: 0 nothing, 1 allowed and waiting for the phone's link, 2 the app is paired
// and its answer is in the outbox, 3 the phone has the relays. Written by the main loop.
static volatile uint8_t g_scanOn = 0; static int g_scanCi = -1; static uint32_t g_scanAt = 0;
static uint8_t g_scanBody[chan::SCANNED_MAX]; static size_t g_scanLen = 0;
static void scanWipe(){ btbHoldDrop(); lock(); g_scanOn = 0; g_scanAsk = false; g_scanCi = -1; g_scanLen = 0; memset(g_scanBody, 0, sizeof g_scanBody); unlock(); }
static void scannedRequest(int ci, const chan::Req& r){
  if(r.bodyLen != 0){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[chan::SCANNED_MAX]; size_t bl = 1;
  lock();
  const uint8_t on = g_scanOn; const bool mine = on >= 2 && g_scanCi == ci && millis() - g_scanAt <= 300000UL;
  if(mine){ bl = g_scanLen; memcpy(b, g_scanBody, bl); } else b[0] = on == 1 ? chan::FOLD_ASKING : chan::FOLD_NONE;
  unlock();
  if(mine) btbHoldAgain();   // before the relays go out: the poll that follows must find the answer
  const bool ok = answer(ci, chan::R_BUNKER_SCANNED, r.ctr, b, bl, true);
  if(mine && ok){ lock(); if(g_scanOn == 2){ g_scanOn = 3; g_scanAsk = false; } unlock(); }
  LOG_BOOT("[APP] BUNKER_SCANNED: %s%s\n", mine ? "the scanned app and its relays" : on == 1 ? "not ready yet" : "nothing", ok ? "" : " (NOT sent)");
}
// The main loop's side (newAppTick, below the namespace).
struct MintAsk { char name[chan::MINT_NAME_MAX + 1]; bool accept, web; uint8_t client[32]; char secret[chan::ACCEPT_SECRET_MAX + 1]; };
static bool mintTake(MintAsk* m){
  if(g_mintOn == 0 || g_mintOn == 2) return false;
  bool take = false;
  lock();
  if(g_mintOn == 3 && (millis() - g_mintAt > 60000UL || !wallet.unlocked || (g_mintCi > MINT_USB && !blek::s_conn))) mintWipeLocked(chan::FOLD_NONE);
  else if(g_mintOn == 1 && !wallet.unlocked) mintWipeLocked(chan::FOLD_REFUSED);
  else if(g_mintOn == 1 && millis() - g_mintAt <= 90000UL){ memcpy(m->name, g_mintName, sizeof g_mintName); m->accept = g_mintAccept; m->web = g_mintCi <= MINT_USB;
    memcpy(m->client, g_mintClient, 32); memcpy(m->secret, g_mintSecret, sizeof g_mintSecret); g_mintOn = 2; take = true; }
  unlock();
  return take;
}
static void mintDone(int ans, const uint8_t link[64]){   // ans as newAppAsk; link null: the KEY could not make one
  lock();
  if(ans == 1 && link && wallet.unlocked){ memcpy(g_mintLink, link, 64); g_mintState = chan::FOLD_DONE; g_mintOn = 3; g_mintAt = millis(); }
  else { mintWipeLocked(ans < 0 ? chan::FOLD_TIMEOUT : chan::FOLD_REFUSED); if(ans != 1){ g_mintNoAt = millis(); if(!g_mintNoAt) g_mintNoAt = 1; } }
  unlock();
}
// The life's loop: the question, on the home screen.
static bool folderTick(uint32_t& lp){
  if(g_foldOn == 3){   // held answers leave at a disconnect, a lock, or 60 s
    bool drop = false; lock();
    // 11if: the link, not the keyboard (blek::ready() needs a subscribed keyboard, off in App only)
    if(g_foldOn == 3 && (millis() - g_foldAt > 60000UL || !g_pkPinHeld || !blek::s_conn)){ foldWipeLocked(chan::FOLD_NONE); drop = true; }
    unlock(); if(drop) LOG_BOOT("[FOLDER] answers not collected: wiped\n");
    return false;
  }
  if(g_foldOn != 1) return false;
  uint8_t ch[64]; lock(); const uint8_t n = g_foldN; memcpy(ch, g_foldCh, sizeof ch); g_foldOn = 2; unlock();
  if(!g_pkPinHeld){ lock(); foldWipeLocked(chan::FOLD_REFUSED); unlock(); mbedtls_platform_zeroize(ch, sizeof ch); return false; }
  if(dimActive) idleDimWake();
  { uint8_t rq[65]; rq[0] = n; memcpy(rq + 1, ch, 32u * n); pressArmFolder(rq, 1u + 32u * n); }   // U375
  pkAsk("SEALED FOLDER", "Open it?", "Your phone asks to open", "its sealed folder.", "DECLINE", "OPEN");
  clearButtonPending();
  bool yes = false, timedOut = false; const uint32_t t0 = millis();
  for(;;){ pumpInputs(); btn3.poll(); btn4.poll(); pkSerialTick(); pkTripwire();
    if(tickSleepGesture() || btn4.isPressed() || !g_pkPinHeld) break;
    if(millis() - t0 > 60000UL){ timedOut = true; break; }
    if(btn2.isPressed()){ yes = true; break; }   // a press (the owner's ruling, #111)
    delay(10); }
  uint8_t ans[64] = {0}; int rr = -100;
  if(yes){ pkWorking("SEALED FOLDER", "Opening", "The signer answers.", nullptr);
    rr = rkWithPin([&]()->int{ return favilla::rk_folder_answer(n, ch, ans); }, nullptr); }
  lock();
  if(yes && rr == 0 && g_pkPinHeld){ memcpy(g_foldAns, ans, 32u * n); g_foldState = chan::FOLD_DONE; g_foldOn = 3; g_foldAt = millis(); mbedtls_platform_zeroize(g_foldCh, sizeof g_foldCh); }
  else foldWipeLocked(timedOut ? chan::FOLD_TIMEOUT : chan::FOLD_REFUSED);
  unlock();
  LOG_BOOT("[FOLDER] %s\n", yes ? (rr == 0 ? "opened: answers held for the app" : favilla::rk_err_name(rr)) : timedOut ? "nobody answered in 60 s" : "refused on the KEY");
  mbedtls_platform_zeroize(ans, sizeof ans); mbedtls_platform_zeroize(ch, sizeof ch);
  lp = millis();
  return true;
}
static bool loginOf(const char* site, const char* user, int* slot, uint8_t id8[8], char* siteOut, size_t sCap, char* userOut, size_t uCap);   // 11hq, after DupScan
static void pwSaveRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  if(r.bodyLen < chan::ID + 4 || r.bodyLen > chan::ID + 4 + chan::VAULT_SITE_MAX + 3 * chan::VAULT_FIELD_MAX + 1){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }   // 11bi: + the flags byte
  // The body is encrypted (cmd 0x47 in the keystream's rsp place): open a copy.
  uint8_t* b = (uint8_t*)heap_caps_malloc(r.bodyLen, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  favilla::RkPass* e = (favilla::RkPass*)heap_caps_calloc(1, sizeof(favilla::RkPass), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!b || !e){ if(b) free(b); if(e) free(e); pwAck(ci, r.ctr, chan::S_BUSY); return; }
  uint8_t k[chan::KEYLEN];
  lock(); const bool known = ci >= 0 && ci < chan::MAX_CLIENTS && g_key.cl[ci].used; if(known) memcpy(k, g_key.cl[ci].k, sizeof k); unlock();
  memcpy(b, r.body, r.bodyLen);
  uint8_t id8[8] = {0}, flags = 0;
  bool ok = known && chan::encBody(chanc_hmac, k, chan::C_PW_SAVE, r.id, r.ctr, b, r.bodyLen) &&
            chan::parsePwSave(b, r.bodyLen, id8, e->site, e->user, e->pass, e->note, &flags);
  mbedtls_platform_zeroize(k, sizeof k); mbedtls_platform_zeroize(b, r.bodyLen); free(b);
  bool zero = true; for(int i = 0; i < 8; i++) if(id8[i]) zero = false;
  // 11hq (2 Dec 2026, owner's ruling): one login per site and username. A new
  // entry for a login the KEY already holds (the same site, any of its addresses,
  // and the same username) changes that login instead: the newest password wins
  // and the one before is kept as its old copy. The name stays unless the save
  // brings the site's plain name; an empty username takes the login's.
  bool same = false; char was[favilla::RK_SITE_MAX + 1] = "";
  if(ok && zero && e->pass[0]){
    int ms = -1; uint8_t mid[8]; char es[favilla::RK_SITE_MAX + 1], eu[favilla::RK_PW_FIELD_MAX + 1];
    if(loginOf(e->site, e->user, &ms, mid, es, sizeof es, eu, sizeof eu)){
      same = true; zero = false; memcpy(id8, mid, 8); flags |= chan::PW_KEEP_OLD;
      snprintf(was, sizeof was, "%s", es);
      char nm[loginqr::LQ_NAME_MAX]; loginqr::loginName(e->site, nm, sizeof nm);   // 11hr: the company's first name
      if(strcmp(nm, e->site)) snprintf(e->site, sizeof e->site, "%s", es);
      if(!e->user[0]) snprintf(e->user, sizeof e->user, "%s", eu);
      mbedtls_platform_zeroize(eu, sizeof eu);
    }
  }
  const size_t sn = strlen(e->site), un = strlen(e->user), pn = strlen(e->pass), nn = strlen(e->note);
  int slot = -1;
  if(!ok) s = chan::S_BAD_REQUEST;
  else if(zero && pn == 0) s = chan::S_BAD_REQUEST;                       // a new entry needs a password
  else if(!zero){ const int i = favilla::rk_pw_index_of_id(id8); if(i < 0) s = chan::S_NO_MATCH; else slot = favilla::rk_pw_slot_at(i); }
  if(s == chan::S_OK && favilla::rk_pw_check(sn, un, pn ? pn : 1, nn)) s = chan::S_TOO_LONG;
  const bool keepOld = !zero && pn > 0 && (flags & chan::PW_KEEP_OLD);   // 11bi: only a change of password has an old one to keep
  if(s == chan::S_OK && (zero || keepOld) && favilla::rk_count_all() >= favilla::RK_MAX) s = chan::S_VAULT_FULL;   // the old copy is a record too
  // 25 Nov 2026: no early S_BUDGET here any more. The site may already have the
  // new password; the save runs on the KEY (vaDoSave), which asks for the PIN if
  // the vault limit stops it, and only then fails.
  if(s != chan::S_OK){ favilla::rk_pw_wipe(e); free(e); pwAck(ci, r.ctr, s); LOG_BOOT("[APP] PW_SAVE refused: status %u\n", (unsigned)s); return; }
  uint8_t pd[32] = {0}; if(pn) genDigOf(e->pass, pn, pd);   // 11gx (#100)
  bool keyMade = false;
  lock();
  if(g_pwqOn){ unlock(); mbedtls_platform_zeroize(pd, sizeof pd); favilla::rk_pw_wipe(e); free(e); pwAck(ci, r.ctr, chan::S_BUSY); return; }
  if(pn) for(int i = 0; i < 10; i++){   // 11gx (#100): a password this KEY made with GEN_PW (used once, 30 minutes)
    if(!g_genDigAt[i]) continue;
    if(millis() - g_genDigAt[i] > 30UL * 60UL * 1000UL){ mbedtls_platform_zeroize(g_genDig[i], 32); g_genDigAt[i] = 0; continue; }
    if(!memcmp(g_genDig[i], pd, 32)){ keyMade = true; mbedtls_platform_zeroize(g_genDig[i], 32); g_genDigAt[i] = 0; break; }
  }
  mbedtls_platform_zeroize(pd, sizeof pd);
  mbedtls_platform_zeroize(&g_pwq, sizeof g_pwq);
  g_pwq.kind = 1; g_pwq.edit = !zero; g_pwq.slot = slot; memcpy(g_pwq.id8, id8, 8); g_pwq.e = e;
  g_pwq.keepPass = !zero && pn == 0; g_pwq.keepNote = !zero && nn == 0; g_pwq.keepOld = keepOld; g_pwq.keyMade = keyMade;
  e->slot = -1;
  snprintf(g_pwq.site, sizeof g_pwq.site, "%s", e->site); snprintf(g_pwq.user, sizeof g_pwq.user, "%s", e->user);
  g_pwqCi = ci; g_pwqAt = millis(); g_pwResCi = ci; g_pwResState = chan::PW_ASKING; g_pwResReason = 0; memset(g_pwResId, 0, 8); g_pwResDeleted = 0;
  g_pwqOn = 1;
  unlock();
  pwAck(ci, r.ctr, chan::S_OK);
  LOG_BOOT("[APP] PW_SAVE from the app: %s, %u + %u characters, password %s, note %s\n", zero ? "new entry" : "edit", (unsigned)sn, (unsigned)un,
           pn ? "new" : "kept", nn ? "new" : (zero ? "none" : "kept"));
  if(same) LOG_BOOT("[APP] PW_SAVE: this login is already saved (as %s): changing it, not adding a copy\n", was);
  if(keepOld) LOG_BOOT("[APP] PW_SAVE: a change of password, the old one is kept as (old)\n");
  if(keyMade) LOG_BOOT("[APP] PW_SAVE: the password is one GEN_PW made on this KEY: saved as made here\n");
}
static void pwDeleteRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  const size_t n = r.bodyLen ? r.body[0] : 0;
  if(n < 1 || n > chan::PW_DELETE_MAX || r.bodyLen != 1 + 8 * n){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  PwJob j; memset(&j, 0, sizeof j); j.kind = 2;
  for(size_t k = 0; k < n; k++){
    const uint8_t* id = r.body + 1 + 8 * k;
    const int i = favilla::rk_pw_index_of_id(id); if(i < 0) continue;   // gone already: skipped, never another record
    bool dup = false; for(int q = 0; q < j.n; q++) if(!memcmp(j.ids[q], id, 8)) dup = true;
    if(dup) continue;
    j.slots[j.n] = favilla::rk_pw_slot_at(i); memcpy(j.ids[j.n], id, 8); j.n++;
  }
  if(!j.n){ pwAck(ci, r.ctr, chan::S_NO_MATCH); return; }
  snprintf(j.site, sizeof j.site, j.n == 1 ? "1 entry" : "%d entries", j.n);
  lock();
  if(g_pwqOn){ unlock(); pwAck(ci, r.ctr, chan::S_BUSY); return; }
  memcpy(&g_pwq, &j, sizeof j);
  g_pwqCi = ci; g_pwqAt = millis(); g_pwResCi = ci; g_pwResState = chan::PW_ASKING; g_pwResReason = 0; memset(g_pwResId, 0, 8); g_pwResDeleted = 0;
  g_pwqOn = 1;
  unlock();
  pwAck(ci, r.ctr, chan::S_OK);
  LOG_BOOT("[APP] PW_DELETE from the app: %d of %u entr%s found\n", j.n, (unsigned)n, n == 1 ? "y" : "ies");
}
static void pwResultRequest(int ci, const chan::Req& r){
  if(r.bodyLen){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[12];
  lock();
  if(g_pwResCi != ci){ b[0] = chan::PW_NONE; memset(b + 1, 0, 11); }
  else { b[0] = g_pwResState; memcpy(b + 1, g_pwResId, 8); b[9] = g_pwResReason; b[10] = (uint8_t)g_pwResDeleted; b[11] = (uint8_t)(g_pwResDeleted >> 8); }   // 11hl: + deleted
  unlock();
  answer(ci, chan::R_ACK, r.ctr, b, sizeof b, false);
}
// ---- 11hl (1 Dec 2026, issue #107): tidy duplicates ------------------------------
// 11hq (2 Dec 2026, owner's ruling): one login per site and username. One scan of
// the password list (names and usernames the KEY already holds: no G0 call, no
// password), planned by dup_tidy.h; the newest entry of a login wins. PSRAM,
// freed by the destructor. Used by DUP_COUNT, DUP_GROUPS, DUP_TIDY, the loop's
// tidy and PW_SAVE (findLogin).
struct DupScan {
  favilla::RkRow* rows = nullptr;
  duptidy::Row* r = nullptr; duptidy::Plan* p = nullptr; int n = 0;
  // rows only (no plan): enough for findLogin at a save
  bool load(){
    rows = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    r = (duptidy::Row*)heap_caps_malloc(sizeof(duptidy::Row) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if(!rows || !r) return false;
    n = favilla::rk_pw_rows(rows, favilla::RK_MAX);   // newest first
    for(int i = 0; i < n; i++){
      const favilla::RkRow& w = rows[i];
      r[i].site = w.nameKnown ? w.site : nullptr; r[i].user = w.userKnown ? w.user : nullptr;
      r[i].known = w.nameKnown && w.userKnown && !w.cut && !w.pending;
      if(w.nameKnown && w.pending) r[i].known = true;   // "New entry N": the plan leaves it alone, not counted unknown
      r[i].also = w.alsoKnown ? w.also : nullptr;       // 11hs: the login's other websites
    }
    return true;
  }
  bool run(){
    if(!load()) return false;
    p = (duptidy::Plan*)heap_caps_malloc(sizeof(duptidy::Plan), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if(!p) return false;
    duptidy::plan(r, n, *p);
    return true;
  }
  ~DupScan(){
    if(rows){ mbedtls_platform_zeroize(rows, sizeof(favilla::RkRow) * favilla::RK_MAX); free(rows); }
    if(p){ mbedtls_platform_zeroize(p, sizeof *p); free(p); }
    free(r);
  }
};
static bool loginOf(const char* site, const char* user, int* slot, uint8_t id8[8], char* siteOut, size_t sCap, char* userOut, size_t uCap){
  DupScan d; if(!d.load()) return false;
  const int i = duptidy::findLogin(d.r, d.n, site, user);
  if(i < 0) return false;
  *slot = d.rows[i].slot; memcpy(id8, d.rows[i].id8, 8);
  snprintf(siteOut, sCap, "%s", d.rows[i].site); snprintf(userOut, uCap, "%s", d.rows[i].userKnown ? d.rows[i].user : "");
  return true;
}
static void dupCountRequest(int ci, const chan::Req& r){
  auto one = [&](uint8_t st){ uint8_t b[7] = { st, 0, 0, 0, 0, 0, 0 }; answer(ci, chan::R_DUP_COUNT, r.ctr, b, sizeof b, true); LOG_BOOT("[APP] DUP_COUNT from the app: status %u\n", (unsigned)st); };
  if(!g_pkPinHeld){ one(chan::S_LOCKED); return; }
  if(r.bodyLen){ one(chan::S_BAD_REQUEST); return; }
  if(!favilla::rk_ready()){ one(chan::S_NOT_HERE); return; }
  DupScan d; if(!d.run()){ one(chan::S_BUSY); return; }
  const uint16_t e = (uint16_t)d.p->extras, c = (uint16_t)d.p->choices, u = (uint16_t)d.p->unknown;
  uint8_t b[7] = { chan::S_OK, (uint8_t)e, (uint8_t)(e >> 8), (uint8_t)c, (uint8_t)(c >> 8), (uint8_t)u, (uint8_t)(u >> 8) };
  answer(ci, chan::R_DUP_COUNT, r.ctr, b, sizeof b, true);
  LOG_BOOT("[APP] DUP_COUNT from the app: %u extra copies of %d logins, %u names not read yet (of %d)\n", (unsigned)e, d.p->nGroups, (unsigned)u, d.n);
}
static void dupGroupsRequest(int ci, const chan::Req& r){
  auto one = [&](uint8_t st){ uint8_t b[2] = { st, 0 }; answer(ci, chan::R_DUP_GROUPS, r.ctr, b, sizeof b, true); LOG_BOOT("[APP] DUP_GROUPS from the app: status %u\n", (unsigned)st); };
  if(!g_pkPinHeld){ one(chan::S_LOCKED); return; }
  if(r.bodyLen){ one(chan::S_BAD_REQUEST); return; }
  if(!favilla::rk_ready()){ one(chan::S_NOT_HERE); return; }
  // 11hq: no choices any more (the newest entry of a login wins): always no groups.
  uint8_t b[2] = { chan::S_OK, 0 };
  answer(ci, chan::R_DUP_GROUPS, r.ctr, b, sizeof b, true);
  LOG_BOOT("[APP] DUP_GROUPS from the app: none (the newest entry of each login wins)\n");
}
static void dupTidyRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  if(r.bodyLen){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  int extras = 0;
  { DupScan d; if(!d.run()){ pwAck(ci, r.ctr, chan::S_BUSY); return; } extras = d.p->extras; }
  if(!extras){ pwAck(ci, r.ctr, chan::S_NO_MATCH); LOG_BOOT("[APP] DUP_TIDY from the app: nothing to tidy\n"); return; }
  PwJob j; memset(&j, 0, sizeof j); j.kind = 3; j.n = extras;
  snprintf(j.site, sizeof j.site, extras == 1 ? "Delete 1 extra copy" : "Delete %d extra copies", extras);
  snprintf(j.user, sizeof j.user, "%s", "Newest of each login stays");
  lock();
  if(g_pwqOn){ unlock(); pwAck(ci, r.ctr, chan::S_BUSY); return; }
  memcpy(&g_pwq, &j, sizeof j);
  g_pwqCi = ci; g_pwqAt = millis(); g_pwResCi = ci; g_pwResState = chan::PW_ASKING; g_pwResReason = 0; memset(g_pwResId, 0, 8); g_pwResDeleted = 0;
  g_pwqOn = 1;
  unlock();
  pwAck(ci, r.ctr, chan::S_OK);
  LOG_BOOT("[APP] DUP_TIDY from the app: %d extra copies, asking on the KEY\n", extras);
}
// ---- 11hs (2 Dec 2026, owner's ruling): one login, several websites ---------------
// The row of the entry with this id (one locked read), or false.
static bool rowOfId(const uint8_t id8[8], int* idxOut, favilla::RkRow* w){
  const int i = favilla::rk_pw_index_of_id(id8);
  if(i < 0 || !favilla::rk_pw_row(i, w) || memcmp(w->id8, id8, 8)) return false;
  *idxOut = i; return true;
}
static void pwQueue(int ci, uint32_t ctr, PwJob& j, const char* what){
  lock();
  if(g_pwqOn){ unlock(); pwAck(ci, ctr, chan::S_BUSY); return; }
  memcpy(&g_pwq, &j, sizeof j);
  g_pwqCi = ci; g_pwqAt = millis(); g_pwResCi = ci; g_pwResState = chan::PW_ASKING; g_pwResReason = 0; memset(g_pwResId, 0, 8); g_pwResDeleted = 0;
  g_pwqOn = 1;
  unlock();
  pwAck(ci, ctr, chan::S_OK);
  LOG_BOOT("[APP] %s from the app: asking on the KEY\n", what);
}
// PW_ALSO, encrypted [op][id 8][wLen][website].
static void pwAlsoRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  if(r.bodyLen < 1 + 8 + 1 + 3 || r.bodyLen > 1 + 8 + 1 + sitealso::HOST_MAX){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[1 + 8 + 1 + sitealso::HOST_MAX], k[chan::KEYLEN];
  lock(); const bool known = ci >= 0 && ci < chan::MAX_CLIENTS && g_key.cl[ci].used; if(known) memcpy(k, g_key.cl[ci].k, sizeof k); unlock();
  memcpy(b, r.body, r.bodyLen);
  const bool dec = known && chan::encBody(chanc_hmac, k, chan::C_PW_ALSO, r.id, r.ctr, b, r.bodyLen);
  mbedtls_platform_zeroize(k, sizeof k);
  const uint8_t op = b[0]; const size_t wl = b[9];
  if(!dec || (op != chan::ALSO_ADD && op != chan::ALSO_REMOVE) || 10 + wl != r.bodyLen){ mbedtls_platform_zeroize(b, sizeof b); pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  char raw[sitealso::HOST_MAX + 1]; memcpy(raw, b + 10, wl); raw[wl] = 0;
  PwJob j; memset(&j, 0, sizeof j); j.kind = 4; j.op = op; memcpy(j.id8, b + 1, 8);
  mbedtls_platform_zeroize(b, sizeof b);
  char h[sitealso::HOST_MAX + 2];
  if(!sitealso::host(raw, h, sizeof h)){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); LOG_BOOT("[APP] PW_ALSO refused: not a website\n"); return; }
  snprintf(j.web, sizeof j.web, "%s", h);
  favilla::RkRow* w = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!w){ pwAck(ci, r.ctr, chan::S_BUSY); return; }
  int idx = -1;
  if(!rowOfId(j.id8, &idx, w) || !w->nameKnown || w->pending || duptidy::isOld(w->site)){ free(w); pwAck(ci, r.ctr, chan::S_NO_MATCH); return; }
  uint8_t st = chan::S_OK;
  if(w->alsoKnown){
    if(op == chan::ALSO_ADD && sitealso::ownsName(w->site, w->also, h)) st = chan::S_EXISTS;
    else if(op == chan::ALSO_ADD){ char t[favilla::RK_ALSO_MAX + 1]; snprintf(t, sizeof t, "%s", w->also); if(sitealso::add(w->site, t, sizeof t, h) == -2) st = chan::S_TOO_LONG; }
    else if(!sitealso::has(nullptr, w->also, h)) st = chan::S_NO_MATCH;
  }
  j.slot = w->slot;
  snprintf(j.site, sizeof j.site, "%s", w->site); snprintf(j.user, sizeof j.user, "%s", w->userKnown ? w->user : "");
  mbedtls_platform_zeroize(w, sizeof *w); free(w);
  if(st != chan::S_OK){ pwAck(ci, r.ctr, st); LOG_BOOT("[APP] PW_ALSO refused: status %u\n", (unsigned)st); return; }
  pwQueue(ci, r.ctr, j, op == chan::ALSO_ADD ? "PW_ALSO (add a website)" : "PW_ALSO (remove a website)");
}
// PW_MERGE [id keep 8][id other 8].
static void pwMergeRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  if(r.bodyLen != 16 || !memcmp(r.body, r.body + 8, 8)){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  favilla::RkRow* w = (favilla::RkRow*)heap_caps_malloc(2 * sizeof(favilla::RkRow), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!w){ pwAck(ci, r.ctr, chan::S_BUSY); return; }
  struct FreeW { favilla::RkRow* w; ~FreeW(){ mbedtls_platform_zeroize(w, 2 * sizeof(favilla::RkRow)); free(w); } } fw{w};
  int ia = -1, ib = -1;
  if(!rowOfId(r.body, &ia, &w[0]) || !rowOfId(r.body + 8, &ib, &w[1])){ pwAck(ci, r.ctr, chan::S_NO_MATCH); return; }
  for(int k = 0; k < 2; k++) if(!w[k].nameKnown || w[k].pending || duptidy::isOld(w[k].site)){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(w[0].userKnown && w[1].userKnown && w[0].user[0] && w[1].user[0] && strcasecmp(w[0].user, w[1].user)){ pwAck(ci, r.ctr, chan::S_NOT_SAME); LOG_BOOT("[APP] PW_MERGE refused: two usernames, two accounts\n"); return; }
  PwJob j; memset(&j, 0, sizeof j); j.kind = 5;
  memcpy(j.id8, r.body, 8); j.slot = w[0].slot; memcpy(j.id2, r.body + 8, 8); j.slot2 = w[1].slot;
  snprintf(j.site, sizeof j.site, "%s", w[0].site); snprintf(j.site2, sizeof j.site2, "%s", w[1].site);
  snprintf(j.user, sizeof j.user, "%s", w[0].userKnown && w[0].user[0] ? w[0].user : w[1].userKnown ? w[1].user : "");
  pwQueue(ci, r.ctr, j, "PW_MERGE (join two entries)");
}
// PW_PUT_BACK [id 8] (11jk, #184): the old copy's password is the login's again.
static void pwPutBackRequest(int ci, const chan::Req& r){
  uint8_t s = pwGate();
  if(s != chan::S_OK){ pwAck(ci, r.ctr, s); return; }
  if(r.bodyLen != 8){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  favilla::RkRow* w = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!w){ pwAck(ci, r.ctr, chan::S_BUSY); return; }
  struct FreeW { favilla::RkRow* w; ~FreeW(){ mbedtls_platform_zeroize(w, sizeof *w); free(w); } } fw{w};
  int i = -1;
  if(!rowOfId(r.body, &i, w)){ pwAck(ci, r.ctr, chan::S_NO_MATCH); return; }
  if(w->nameKnown && strlen(w->site) < favilla::RK_IDX_SITE && !duptidy::isOld(w->site)){ pwAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }   // a longer name is cut in the index: the job reads it whole
  PwJob j; memset(&j, 0, sizeof j); j.kind = 6; memcpy(j.id8, r.body, 8); j.slot = w->slot;
  pwQueue(ci, r.ctr, j, "PW_PUT_BACK (the old password again)");
}
// 11bi (issue #38): GEN_PW, iPhone AutoFill's "suggest a strong password". A
// password to the site's rules from the KEY's generator (SE TRNG and ESP32 RNG,
// as every password the KEY makes), at once: no screen, no press, nothing
// stored (iOS fills it, then sends the save, which the owner confirms on the KEY
// with PW_SAVE). Length: 20, or the nearest the site allows. At most 10 a
// minute. Answer encrypted: R_GEN_PW [status][pLen][password]; a refusal is
// [status][0] (S_LOCKED, S_BAD_REQUEST, S_BUSY for the rate, S_STORAGE when the
// secure element's random generator does not answer).
static uint32_t g_genAt[10] = {0}; static uint8_t g_genN = 0;
static void genPwRequest(int ci, const chan::Req& r){
  uint8_t out[2 + pwgen::MAX_LEN + 1] = {0};
  chan::GenPwRules R;
  uint8_t s = chan::S_OK; int len = 0;
  if(!g_pkPinHeld) s = chan::S_LOCKED;
  else if(!chan::parseGenPw(r.body, r.bodyLen, &R)) s = chan::S_BAD_REQUEST;
  else {
    lock();
    const uint32_t now = millis(); const uint32_t oldest = g_genAt[g_genN % 10];
    const bool full = oldest && now - oldest < 60000UL;
    if(!full){ g_genAt[g_genN % 10] = now ? now : 1; g_genN++; }
    unlock();
    if(full) s = chan::S_BUSY;
  }
  // 25 Nov 2026: the save that follows must be able to go through (an old copy
  // and the new one), or iOS fills a password the KEY then cannot keep. No
  // room: S_BUDGET, and the KEY asks for the PIN on its screen.
  if(s == chan::S_OK && !favilla::rk_save_room(2, 1)){ s = chan::S_BUDGET; g_vlAskPin = true; }
  if(s == chan::S_OK){
    len = 20; if(len < R.minLen) len = R.minLen; if(len > R.maxLen) len = R.maxLen;
    uint8_t seed[32];
    if(!pwGenSeed(seed)) s = chan::S_STORAGE;
    else if(!pwgen::generateRules(seed, len, R.required, R.allowed, R.specials, (char*)out + 2)) s = chan::S_BAD_REQUEST;
    mbedtls_platform_zeroize(seed, sizeof seed);
  }
  out[0] = s; out[1] = s == chan::S_OK ? (uint8_t)len : 0;
  if(s == chan::S_OK){   // 11gx (#100): remember it was made here
    uint8_t d[32]; genDigOf((const char*)out + 2, (size_t)len, d);
    lock();
    const uint32_t now = millis();
    int at = -1; uint32_t oldestAge = 0;
    for(int i = 0; i < 10 && at < 0; i++) if(!g_genDigAt[i]) at = i;   // an empty place first
    if(at < 0) for(int i = 0; i < 10; i++){ const uint32_t age = now - g_genDigAt[i]; if(at < 0 || age > oldestAge){ at = i; oldestAge = age; } }   // else the oldest
    memcpy(g_genDig[at], d, 32); g_genDigAt[at] = now ? now : 1;
    unlock();
    mbedtls_platform_zeroize(d, sizeof d);
  }
  const bool sent = answer(ci, chan::R_GEN_PW, r.ctr, out, 2 + out[1], true);
  mbedtls_platform_zeroize(out, sizeof out); mbedtls_platform_zeroize(&R, sizeof R);
  LOG_BOOT("[APP] GEN_PW from the app: %s%s\n", s == chan::S_OK ? "made (not stored)" : s == chan::S_LOCKED ? "locked" : s == chan::S_BUSY ? "more than 10 a minute" :
           s == chan::S_STORAGE ? "the secure element's RNG did not answer" : s == chan::S_BUDGET ? "no room to save: PIN asked on the KEY" : "bad rules", sent ? "" : " (NOT sent)");
  if(s == chan::S_OK) LOG_BOOT("[APP] GEN_PW: %d characters, required 0x%X, allowed 0x%X, %u specials\n", len, (unsigned)R.required, (unsigned)R.allowed, (unsigned)R.sN);
}
// 11bf: the import requests (VAULT mode only; onMsg refuses them elsewhere).
static void impAck(int ci, uint32_t ctr, uint8_t s){ answer(ci, chan::R_ACK, ctr, &s, 1, false); }
static void impBeginRequest(int ci, const chan::Req& r){
  if(r.bodyLen){ impAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(!g_pkPinHeld){ impAck(ci, r.ctr, chan::S_LOCKED); return; }
  if(!favilla::rk_ready() || !g0_v15_present() || !g0_doorpin_present()){ impAck(ci, r.ctr, chan::S_NOT_HERE); return; }
  if(vaImportUsed()){ impAck(ci, r.ctr, chan::S_USED); return; }   // one window per power-on life (the G0 enforces it too)
  lock();
  if(g_impBegin == 1 && millis() - g_impAt > 90000UL){ g_impBegin = 0; g_impState = chan::IMP_REFUSED; g_impReason = chan::S_CANCELLED; LOG_BOOT("[APP] an IMPORT_BEGIN was never shown: dropped\n"); }   // the KEY sat in a menu
  const bool busy = impActive() || g_pwqOn != 0;
  if(!busy){ g_impAt = millis(); g_impCi = ci; g_impState = chan::IMP_ASKING; g_impReason = 0; g_impLast = 0; g_impSaved = g_impFailed = g_impSkipped = g_impDone = 0; g_impEnd = 0; impDropItem(); g_impWorking = 0; g_impBegin = 1; }
  unlock();
  impAck(ci, r.ctr, busy ? chan::S_BUSY : chan::S_OK);
  LOG_BOOT("[APP] IMPORT_BEGIN from the app: %s\n", busy ? "busy" : "asking for the passkey PIN on the KEY");
}
static void impItemRequest(int ci, const chan::Req& r){
  lock(); const bool mine = g_impCi == ci; const uint8_t st = g_impState; const uint8_t q = g_impqN; unlock();
  if(!mine || (st != chan::IMP_OPEN && st != chan::IMP_WORKING)){ impAck(ci, r.ctr, mine && st == chan::IMP_ASKING ? chan::S_BUSY : chan::S_NO_WINDOW); return; }
  if(q >= IMPORT_QUEUE){ impAck(ci, r.ctr, chan::S_BUSY); return; }   // 8 waiting: send it again shortly
  if(r.bodyLen < 1 || r.bodyLen > 1 + 4 + chan::VAULT_SITE_MAX + 3 * chan::VAULT_FIELD_MAX){ impAck(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t* b = (uint8_t*)heap_caps_malloc(r.bodyLen, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  chan::ImportItem* it = (chan::ImportItem*)heap_caps_calloc(1, sizeof(chan::ImportItem), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!b || !it){ if(b) free(b); if(it) free(it); impAck(ci, r.ctr, chan::S_BUSY); return; }
  uint8_t k[chan::KEYLEN];
  lock(); const bool known = ci >= 0 && ci < chan::MAX_CLIENTS && g_key.cl[ci].used; if(known) memcpy(k, g_key.cl[ci].k, sizeof k); unlock();
  memcpy(b, r.body, r.bodyLen);
  const bool ok = known && chan::encBody(chanc_hmac, k, chan::C_IMPORT_ITEM, r.id, r.ctr, b, r.bodyLen) && chan::parseImportItem(b, r.bodyLen, it);
  mbedtls_platform_zeroize(k, sizeof k); mbedtls_platform_zeroize(b, r.bodyLen); free(b);
  uint8_t s = ok ? chan::S_OK : chan::S_BAD_REQUEST;
  if(s == chan::S_OK && it->kind == chan::IMPORT_PW && favilla::rk_pw_check(strlen(it->site), strlen(it->user), strlen(it->pass), strlen(it->note))) s = chan::S_TOO_LONG;
  if(s == chan::S_OK && it->kind == chan::IMPORT_OTP && !g0_v17_present()) s = chan::S_NOT_HERE;
  if(s == chan::S_OK && favilla::rk_count_all() + q >= favilla::RK_MAX) s = chan::S_VAULT_FULL;
  if(s != chan::S_OK){ mbedtls_platform_zeroize(it, sizeof *it); free(it); impAck(ci, r.ctr, s); LOG_BOOT("[APP] IMPORT_ITEM refused: status %u\n", (unsigned)s); return; }
  lock();
  const bool open = g_impCi == ci && (g_impState == chan::IMP_OPEN || g_impState == chan::IMP_WORKING) && g_impqN < IMPORT_QUEUE && !g_impEnd;
  if(open){ g_impq[g_impqN++] = it; it = nullptr; }
  unlock();
  if(it){ mbedtls_platform_zeroize(it, sizeof *it); free(it); impAck(ci, r.ctr, chan::S_BUSY); return; }
  impAck(ci, r.ctr, chan::S_OK);
}
// 11bh: the 7 bytes of 11bf, then [queued][skipped u16 LE][done u16 LE][n][n results, oldest first]:
// the results of items done-n .. done-1 in the order they were sent (n at most 16).
static void impStatusRequest(int ci, const chan::Req& r){
  if(r.bodyLen){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[7 + 6 + IMPORT_HIST] = {0}; size_t n = 7;
  lock();
  if(g_impCi != ci) b[0] = chan::IMP_NONE;
  else {
    b[0] = g_impState; b[1] = g_impReason; b[2] = (uint8_t)g_impSaved; b[3] = (uint8_t)(g_impSaved >> 8); b[4] = (uint8_t)g_impFailed; b[5] = (uint8_t)(g_impFailed >> 8); b[6] = g_impLast;
    b[7] = (uint8_t)(g_impqN + g_impWorking); b[8] = (uint8_t)g_impSkipped; b[9] = (uint8_t)(g_impSkipped >> 8); b[10] = (uint8_t)g_impDone; b[11] = (uint8_t)(g_impDone >> 8);
    const int h = g_impDone < IMPORT_HIST ? g_impDone : IMPORT_HIST; b[12] = (uint8_t)h;
    for(int i = 0; i < h; i++) b[13 + i] = g_impHist[(g_impDone - h + i) % IMPORT_HIST];
    n = 13 + h;
  }
  unlock();
  answer(ci, chan::R_ACK, r.ctr, b, n, false);
}
static void impEndRequest(int ci, const chan::Req& r){
  if(r.bodyLen){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[5] = { chan::S_OK, 0, 0, 0, 0 };
  lock();
  if(g_impCi != ci || !impActive()) b[0] = chan::S_NO_WINDOW;
  else if(g_impBegin == 1){ g_impBegin = 0; g_impState = chan::IMP_REFUSED; g_impReason = chan::S_CANCELLED; }   // never reached the screen: withdrawn here
  else if(g_impqN || g_impWorking) b[0] = chan::S_BUSY;   // items are still being sealed: ask again shortly
  else g_impEnd = 1;                                   // the loop closes it (and the PIN screen, if still asking)
  b[1] = (uint8_t)g_impSaved; b[2] = (uint8_t)(g_impSaved >> 8); b[3] = (uint8_t)g_impFailed; b[4] = (uint8_t)(g_impFailed >> 8);
  unlock();
  answer(ci, chan::R_ACK, r.ctr, b, sizeof b, false);
  if(b[0] == chan::S_OK) LOG_BOOT("[APP] IMPORT_END from the app\n");
}
// 11ay: [id 8] -> R_ACK [status][state][prefix 3]. state 0 refused (see status),
// 1 opening it now (ask again in about half a second), 2 ready: prefix is this
// entry's (fetch that one bucket and send it with HEALTH), 3 the verdict is
// already known (nothing to fetch). Asking again is how the app learns 2.
static void assessOneRequest(int ci, const chan::Req& r){
  if(r.bodyLen != 8){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  const bool in = g_nostrBtLife ? wallet.unlocked : g_pkPinHeld;
  uint8_t b[5] = { chan::S_OK, 0, 0, 0, 0 };
  if(!in) b[0] = chan::S_LOCKED;
  else if(!favilla::rk_ready()) b[0] = chan::S_NOT_HERE;
  else { const int i = favilla::rk_pw_index_of_id(r.body);
    if(i < 0) b[0] = chan::S_NO_MATCH;
    else { const int slot = favilla::rk_pw_slot_at(i);
      const int k = favilla::rk_health_prefix_of(slot, b + 2);
      if(k == 1) b[1] = 2;
      else if(k == 2) b[1] = 3;
      else if(k < 0) b[0] = chan::S_NO_MATCH;
      else if(g_hbOneSlot == slot) b[1] = 1;                      // already opening it
      else if(g_hbOneSlot >= 0) b[0] = chan::S_BUSY;
      else if(favilla::rk_open_left() == 0) b[0] = chan::S_BUDGET;
      else { g_hbOneSlot = slot; b[1] = 1; } } }
  const bool sent = answer(ci, chan::R_ACK, r.ctr, b, sizeof b, true);   // encrypted: a prefix says a little about one password
  mbedtls_platform_zeroize(b + 2, 3);
  LOG_BOOT("[APP] ASSESS_ONE from the app: %s%s\n", b[1] == 2 ? "prefix ready" : b[1] == 3 ? "verdict already known" : b[1] == 1 ? "opening it" :
           b[0] == chan::S_LOCKED ? "locked" : b[0] == chan::S_NO_MATCH ? "no such entry" : b[0] == chan::S_BUDGET ? "no record opens left" : "busy", sent ? "" : " (NOT sent)");
}
// ---- 11gm (issue #92): the app's account list cache -----------------------------
// All three run on the app task: they read the record table and the site index
// (RAM, under the records' lock) and never call the G0, so no screen and no wait
// for the home screen.
static constexpr size_t FIND_BODY = 1024;
static void listCacheRequest(int ci, uint8_t cmd, const chan::Req& r){
  const char* nm = cmd == chan::C_LIST_STATE ? "LIST_STATE" : cmd == chan::C_FIND ? "FIND" : "LIST_ANSWER";
  const uint8_t rsp = cmd == chan::C_LIST_STATE ? chan::R_LIST_STATE : cmd == chan::C_FIND ? chan::R_FIND : chan::R_LIST_ANSWER;
  auto one = [&](uint8_t st){ answer(ci, rsp, r.ctr, &st, 1, true); LOG_BOOT("[APP] %s from the app: status %u\n", nm, (unsigned)st); };
  if(!g_pkPinHeld){ one(chan::S_LOCKED); return; }
  if(cmd == chan::C_LIST_STATE){
    if(r.bodyLen != 0){ one(chan::S_BAD_REQUEST); return; }
    uint8_t st[32], b[17];
    if(!favilla::rk_list_state(st)){ one(chan::S_BUSY); return; }   // the index key is not open yet
    b[0] = chan::S_OK; memcpy(b + 1, st, 16);
    const bool ok = answer(ci, rsp, r.ctr, b, sizeof b, true);
    LOG_BOOT("[APP] LIST_STATE from the app: %02x%02x%02x%02x..., %s\n", st[0], st[1], st[2], st[3], ok ? "sent" : "NOT sent");
    mbedtls_platform_zeroize(st, sizeof st); mbedtls_platform_zeroize(b, sizeof b);
    return;
  }
  if(cmd == chan::C_LIST_ANSWER){
    if(r.bodyLen != 32){ one(chan::S_BAD_REQUEST); return; }
    uint8_t b[33];
    if(!favilla::rk_list_answer(r.body, b + 1)){ one(chan::S_BUSY); return; }
    b[0] = chan::S_OK;
    const bool ok = answer(ci, rsp, r.ctr, b, sizeof b, true);
    mbedtls_platform_zeroize(b, sizeof b);
    LOG_BOOT("[APP] LIST_ANSWER from the app: %s\n", ok ? "sent" : "NOT sent");
    return;
  }
  // FIND [sLen][site]
  const size_t sl = r.bodyLen ? r.body[0] : 0;
  bool okb = r.bodyLen == 1 + sl && sl >= 1 && sl <= chan::FIELD_MAX;
  for(size_t i = 0; okb && i < sl; i++){ const uint8_t c = r.body[1 + i]; if(c < 0x20 || c > 0x7E) okb = false; }
  if(!okb){ one(chan::S_BAD_REQUEST); return; }
  char want[chan::FIELD_MAX + 1]; memcpy(want, r.body + 1, sl); want[sl] = 0;
  favilla::RkRow* rows = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  uint8_t* b = (uint8_t*)heap_caps_malloc(FIND_BODY, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!rows || !b){ free(rows); free(b); mbedtls_platform_zeroize(want, sizeof want); one(chan::S_BUSY); return; }
  const int nr = favilla::rk_pw_rows(rows, favilla::RK_MAX);
  size_t o = 3; int cnt = 0; bool loading = false, more = false;
  for(int i = 0; i < nr; i++){
    const favilla::RkRow& w = rows[i];
    if(!w.nameKnown || w.pending){ if(!w.nameKnown) loading = true; continue; }
    const int sc = sitealso::bestMatch(w.site, w.alsoKnown ? w.also : nullptr, want);   // 11hs: the name or one of its websites
    if(sc < 1) continue;
    const size_t a = strnlen(w.site, 255), u = w.userKnown ? strnlen(w.user, 255) : 0, n = 1 + 1 + a + 1 + u + 1 + 8 + 1;
    if(o + n > FIND_BODY || cnt == 255){ more = true; break; }
    b[o++] = 0x02; b[o++] = (uint8_t)a; memcpy(b + o, w.site, a); o += a; b[o++] = (uint8_t)u; memcpy(b + o, w.user, u); o += u;
    b[o++] = w.health; memcpy(b + o, w.id8, 8); o += 8; b[o++] = (uint8_t)sc;
    cnt++;
  }
  b[0] = chan::S_OK; b[1] = (uint8_t)((loading ? 0x01 : 0) | (more ? 0x02 : 0)); b[2] = (uint8_t)cnt;
  const bool ok = answer(ci, rsp, r.ctr, b, o, true);
  LOG_BOOT("[APP] FIND from the app (%u characters): %d match%s%s%s, %s\n", (unsigned)sl, cnt, cnt == 1 ? "" : "es", loading ? ", some names still loading" : "", more ? ", more than fit" : "", ok ? "sent" : "NOT sent");
  mbedtls_platform_zeroize(rows, sizeof(favilla::RkRow) * favilla::RK_MAX); mbedtls_platform_zeroize(b, FIND_BODY); mbedtls_platform_zeroize(want, sizeof want);
  free(rows); free(b);
}
// On the app task (blek::appTask): one whole message from the app.
static void onMsg(const uint8_t* m, size_t n){
  if(n < 1) return;
  const uint8_t cmd = m[0];
  if(cmd == chan::C_HELLO) fsec::deviceIdentityInit();   // 11ah: the pairing id for HELLO, learned outside the lock (SE traffic)
  lock(); hooks(); load();
  if(cmd == chan::C_PAIR_COMMIT || cmd == chan::C_PAIR_REVEAL || cmd == chan::C_HELLO){
    if(n <= chan::MSG_MAX) g_key.process(m, n); else g_key.sendErr(cmd, chan::S_BAD_REQUEST);
    unlock();
    if(cmd == chan::C_PAIR_COMMIT) LOG_BOOT("[APP] pairing: the app sent its commitment\n");
    return;
  }
  if(cmd != chan::C_FILL && cmd != chan::C_CTAP && cmd != chan::C_CTAP_CANCEL && cmd != chan::C_LIST && cmd != chan::C_OTP && cmd != chan::C_TIME && cmd != chan::C_API &&
     cmd != chan::C_NIP46 && cmd != chan::C_NIP46_POLL && cmd != chan::C_BUNKER_INFO && cmd != chan::C_NUDGE_SET &&
     cmd != chan::C_VAULT_INFO && cmd != chan::C_VAULT_GET && cmd != chan::C_VAULT_DONE && cmd != chan::C_VAULT_PUT &&
     cmd != chan::C_SHOW && cmd != chan::C_HEALTH && cmd != chan::C_ASSESS &&
     cmd != chan::C_PW_SAVE && cmd != chan::C_PW_DELETE && cmd != chan::C_PW_RESULT && cmd != chan::C_ASSESS_ONE &&
     cmd != chan::C_IMPORT_BEGIN && cmd != chan::C_IMPORT_ITEM && cmd != chan::C_IMPORT_STATUS && cmd != chan::C_IMPORT_END && cmd != chan::C_GEN_PW && cmd != chan::C_CIPHER_DAY && cmd != chan::C_TYPE_LOGIN &&
     cmd != chan::C_LIST_STATE && cmd != chan::C_FIND && cmd != chan::C_LIST_ANSWER &&
     cmd != chan::C_DUP_COUNT && cmd != chan::C_DUP_TIDY && cmd != chan::C_DUP_GROUPS && cmd != chan::C_PW_ALSO && cmd != chan::C_PW_MERGE && cmd != chan::C_PW_PUT_BACK &&
     cmd != chan::C_FOLDER_OPEN && cmd != chan::C_FOLDER_RESULT &&
     cmd != chan::C_BUNKER_MINT && cmd != chan::C_BUNKER_MINT_RESULT && cmd != chan::C_BUNKER_REVOKE && cmd != chan::C_BUNKER_ACCEPT && cmd != chan::C_BUNKER_SCANNED){ g_key.sendErr(cmd, chan::S_BAD_REQUEST); unlock(); return; }
  chan::Req r; const int ci = verify(m, n, &r);
  unlock();
  if(ci < 0){ LOG_BOOT("[APP] request 0x%02X refused (not paired, bad mac or replay)\n", cmd); return; }
  g_nudgeCi = ci; g_nudgeLink = blek::s_readyAt; g_lastAppReqMs = millis();   // 11i: the client the nudges go to; 11l: when it last spoke
  // 9k: each life its own requests. The NOSTR Bluetooth life: API (and TIME);
  // the PASSKEY life: everything but API.
  // 10p: and NIP46, NIP46_POLL, BUNKER_INFO are the NOSTR Bluetooth life's too.
  // #131 (19 Dec 2026): the four vault backup commands are the VAULT life's now (they
  // were the NOSTR Bluetooth life's, 11q). In NOSTR they get S_NOT_HERE below, which
  // the apps show as "backup is in VAULT mode".
  const bool vaultCmd = cmd == chan::C_VAULT_INFO || cmd == chan::C_VAULT_GET || cmd == chan::C_VAULT_DONE || cmd == chan::C_VAULT_PUT;
  const bool nostrCmd = cmd == chan::C_API || cmd == chan::C_NIP46 || cmd == chan::C_NIP46_POLL || cmd == chan::C_BUNKER_INFO || cmd == chan::C_NUDGE_SET || cmd == chan::C_CIPHER_DAY ||   // 11bt: CIPHER_DAY
                        cmd == chan::C_BUNKER_MINT || cmd == chan::C_BUNKER_MINT_RESULT || cmd == chan::C_BUNKER_REVOKE || cmd == chan::C_BUNKER_ACCEPT || cmd == chan::C_BUNKER_SCANNED;   // 11jg (#182), 11js
  if(nostrCmd ? !g_nostrBtLife : (g_nostrBtLife && cmd != chan::C_TIME && cmd != chan::C_HEALTH && cmd != chan::C_ASSESS && cmd != chan::C_ASSESS_ONE)){ err(ci, r.ctr, chan::S_NOT_HERE); LOG_BOOT("[APP] request 0x%02X refused: not in this life\n", cmd); return; }
  if(cmd == chan::C_HEALTH){ healthRequest(ci, r); return; }   // 11s: both lives, the PIN of the life in
  if(cmd == chan::C_PW_SAVE){ pwSaveRequest(ci, r); return; }          // 11ax: VAULT mode only (the PASSKEY life)
  if(cmd == chan::C_PW_DELETE){ pwDeleteRequest(ci, r); return; }
  if(cmd == chan::C_PW_RESULT){ pwResultRequest(ci, r); return; }
  if(cmd == chan::C_FOLDER_OPEN){ folderOpenRequest(ci, r); return; }       // 11ic (#111): VAULT mode only (the PASSKEY life)
  if(cmd == chan::C_FOLDER_RESULT){ folderResultRequest(ci, r); return; }
  if(cmd == chan::C_ASSESS_ONE){ assessOneRequest(ci, r); return; }    // 11ax: both lives, like ASSESS
  if(cmd == chan::C_IMPORT_BEGIN){ impBeginRequest(ci, r); return; }   // 11bf: VAULT mode only (the PASSKEY life)
  if(cmd == chan::C_IMPORT_ITEM){ impItemRequest(ci, r); return; }
  if(cmd == chan::C_IMPORT_STATUS){ impStatusRequest(ci, r); return; }
  if(cmd == chan::C_IMPORT_END){ impEndRequest(ci, r); return; }
  if(cmd == chan::C_GEN_PW){ genPwRequest(ci, r); return; }
  if(cmd == chan::C_LIST_STATE || cmd == chan::C_FIND || cmd == chan::C_LIST_ANSWER){ listCacheRequest(ci, cmd, r); return; }
  if(cmd == chan::C_DUP_COUNT){ dupCountRequest(ci, r); return; }     // 11hl (#107): VAULT mode only (the PASSKEY life)
  if(cmd == chan::C_DUP_GROUPS){ dupGroupsRequest(ci, r); return; }
  if(cmd == chan::C_DUP_TIDY){ dupTidyRequest(ci, r); return; }
  if(cmd == chan::C_PW_PUT_BACK){ pwPutBackRequest(ci, r); return; }   // 11jk (#184): VAULT mode only
  if(cmd == chan::C_PW_ALSO){ pwAlsoRequest(ci, r); return; }     // 11hs: VAULT mode only
  if(cmd == chan::C_PW_MERGE){ pwMergeRequest(ci, r); return; }   // 11hs   // 11gm (#92)           // 11bi: VAULT mode only (the PASSKEY life)
  if(cmd == chan::C_ASSESS){   // 11ab (issue #15): score up to [max] never-assessed entries now, as the PWA's Check all
    const bool in = g_nostrBtLife ? wallet.unlocked : g_pkPinHeld;
    if(!in){ err(ci, r.ctr, chan::S_LOCKED); return; }
    if(r.bodyLen != 1){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    const int unseen = favilla::rk_health_unseen();
    int n = r.body[0]; if(n > 24) n = 24;
    if(favilla::rk_health_all_at_once()) n = 255;   // 15 Dec 2026: no open limit and the hashes stay on the G0: every unscored entry (up to 255 a tap), whatever the app asked
    if(n > unseen) n = unseen;
    g_hbDoneNow = 0; g_hbWant = n; g_hbTotal = n; g_hbBuckets = 0;
    uint8_t b[4] = { chan::S_OK, (uint8_t)n, (uint8_t)unseen, (uint8_t)(unseen >> 8) };
    answer(ci, chan::R_ACK, r.ctr, b, sizeof b, false);
    LOG_BOOT("[APP] ASSESS from the app: %d entr%s never assessed, %d to open now\n", unseen, unseen == 1 ? "y" : "ies", n);
    return;
  }
  if(cmd == chan::C_SHOW){   // 11s: [id 8] -> the entry on the KEY's screen (the life's loop draws it)
    if(r.bodyLen != 8){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    uint8_t s = chan::S_OK;
    if(!g_pkPinHeld) s = chan::S_LOCKED;
    else { const int i = favilla::rk_pw_index_of_id(r.body); if(i < 0) s = chan::S_NO_MATCH; else { lock(); g_showIdx = i; g_showAt = millis(); unlock(); } }
    answer(ci, chan::R_ACK, r.ctr, &s, 1, false);
    LOG_BOOT("[APP] SHOW from the app: %s\n", s == chan::S_OK ? "on the KEY" : s == chan::S_LOCKED ? "locked" : "no such entry");
    return;
  }
  if(cmd == chan::C_CIPHER_DAY){ cipherDayRequest(ci, r); return; }   // 11bt: NOSTR Bluetooth life, before or after the PIN
  if(cmd == chan::C_API){ apiRequest(ci, r); return; }
  if(cmd == chan::C_NUDGE_SET){   // 11i: allowed before the PIN too (nudges start once btbOn)
    if(r.bodyLen != 1 || r.body[0] > 60){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    g_nudgeSec = r.body[0]; g_nudgeLast = millis();
    const uint8_t ok = chan::S_OK; answer(ci, chan::R_ACK, r.ctr, &ok, 1, false);
    if(g_nudgeSec) LOG_BOOT("[APP] nudges every %u s\n", (unsigned)g_nudgeSec); else LOG_BOOT("[APP] nudges off\n");
    return;
  }
  if(vaultCmd){   // #131: the VAULT life, the VAULT PIN in
    if(!g_pkPinHeld){ err(ci, r.ctr, chan::S_LOCKED); LOG_BOOT("[APP] request 0x%02X refused: the VAULT PIN is not entered\n", cmd); return; }
    vaultRequest(ci, cmd, r); return;
  }
  if(cmd == chan::C_BUNKER_MINT || cmd == chan::C_BUNKER_MINT_RESULT || cmd == chan::C_BUNKER_REVOKE || cmd == chan::C_BUNKER_ACCEPT){   // 11jg (#182)
    if(!wallet.unlocked){ err(ci, r.ctr, chan::S_LOCKED); return; }
    if(cmd == chan::C_BUNKER_MINT) mintRequest(ci, r); else if(cmd == chan::C_BUNKER_ACCEPT) acceptRequest(ci, r); else if(cmd == chan::C_BUNKER_MINT_RESULT) mintResultRequest(ci, r); else bunkerRevokeRequest(ci, r);
    return;
  }
  if(cmd == chan::C_BUNKER_SCANNED){   // 11js (#183)
    if(!wallet.unlocked){ err(ci, r.ctr, chan::S_LOCKED); return; }
    scannedRequest(ci, r); return;
  }
  if(cmd == chan::C_NIP46 || cmd == chan::C_NIP46_POLL || cmd == chan::C_BUNKER_INFO){
    if(!wallet.unlocked){ err(ci, r.ctr, chan::S_LOCKED); LOG_BOOT("[APP] request 0x%02X refused: the NOSTR PIN is not entered\n", cmd); return; }
    if(cmd == chan::C_NIP46){ nip46Request(ci, r); return; }
    if(cmd == chan::C_NIP46_POLL){ nip46Answer(ci, r.ctr, nullptr); return; }
    // 11hf (#91): body [flags 1], bit 0 = the app listens for bunker keys too.
    // Then the answer goes on with [count 1][pubkey 32] per bunker key, and
    // bunker links made in this Bluetooth life carry their own key. An older
    // app sends no body and gets the old answer (it refuses trailing bytes).
    const bool aware = r.bodyLen >= 1 && (r.body[0] & 1);
    if(aware) g_btbBkAware = true;
    uint8_t b[33 + 4 * 256 + 1 + 32 * BK_MAX]; size_t n = btbInfo(b, sizeof b);
    int nk = 0;
    if(aware && n + 1 <= sizeof b){
      const size_t at = n++;
      for(int i = 0; i < BK_MAX; i++) if(g_bk[i].used && n + 32 <= sizeof b){ memcpy(b + n, g_bk[i].pub, 32); n += 32; nk++; }
      b[at] = (uint8_t)nk;
    }
    const bool sent = answer(ci, chan::R_BUNKER_INFO, r.ctr, b, n, false);
    LOG_BOOT("[APP] BUNKER_INFO: %u relay(s)%s, %s\n", (unsigned)b[32], aware ? (String(", ") + nk + " bunker key(s)").c_str() : "", sent ? "sent" : "NOT sent");
    return;
  }
  if(cmd == chan::C_FILL || cmd == chan::C_TYPE_LOGIN){   // 11gk: TYPE_LOGIN takes the same slot and screens
    const bool typeUsb = cmd == chan::C_TYPE_LOGIN;
    char site[chan::FIELD_MAX + 1], user[chan::FIELD_MAX + 1];
    uint8_t s = chan::S_BAD_REQUEST;
    if(chan::parseLogin(r.body, r.bodyLen, site, user)){
      // 11fe: the answer slot is set only once the ask is taken, so a refused one no
      // longer clears the slot of the ask still on the KEY (it was set first, then
      // cleared on busy, and the running ask could not answer). Every ask waits on a
      // screen first, so nothing answers before the slot is set.
      uint8_t how = 0;
      s = blek::appFill(site, user, &how, typeUsb ? blek::RQ_MODE_TYPE_USB : blek::RQ_MODE_FILL);
      if(s == chan::S_OK){ lock(); if(how == 2){ g_fillNextCi = ci; g_fillNextCtr = r.ctr; } else { g_fillCi = ci; g_fillCtr = r.ctr; } unlock(); }
    }
    mbedtls_platform_zeroize(site, sizeof site); mbedtls_platform_zeroize(user, sizeof user);
    answer(ci, chan::R_ACK, r.ctr, &s, 1, false);
    LOG_BOOT("[APP] %s from the app: %s\n", typeUsb ? "TYPE_LOGIN" : "FILL", s == chan::S_OK ? "on the KEY" : "refused");
    return;
  }
  if(cmd == chan::C_CTAP){
    if(r.bodyLen == 0 || r.bodyLen > fido::MAX_MSG){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    lock(); g_ctapCi = ci; g_ctapCtr = r.ctr; unlock();
    LOG_BOOT("[APP] CTAP request from the app: %u bytes, command 0x%02X\n", (unsigned)r.bodyLen, r.body[0]);
    if(!blek::appCtap(fido::CMD_CBOR, r.body, r.bodyLen)){ lock(); g_ctapCi = -1; unlock(); err(ci, r.ctr, chan::S_BUSY); }
    return;
  }
  if(cmd == chan::C_CTAP_CANCEL){
    lock(); const bool mine = g_ctapCi == ci; unlock();
    if(mine) blek::appCtap(fido::CMD_CANCEL, nullptr, 0);
    return;   // the CTAP request itself answers (status 0x2D)
  }
  if(cmd == chan::C_TIME){   // 9j: [unix time 8, big endian], sent by the app on every connect; the KEY has no other clock in a PASSKEY life
    if(r.bodyLen != 8){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    uint64_t t = 0; for(int i = 0; i < 8; i++) t = (t << 8) | r.body[i];
    uint8_t s = chan::S_BAD_REQUEST;
    if(t > 1700000000ull && t < 4102444800ull){   // 2023 to 2100
      const int64_t now = (int64_t)time(nullptr), d = (int64_t)t - now;
      if(now < 1700000000 || d > 2 || d < -2){ struct timeval tv = { (time_t)t, 0 }; settimeofday(&tv, nullptr);
        LOG_BOOT("[APP] the KEY's clock set from the app (%s%lld s)\n", now < 1700000000 ? "it was not known, " : "off by ", now < 1700000000 ? 0LL : (long long)d); }
      s = chan::S_OK;
    }
    answer(ci, chan::R_ACK, r.ctr, &s, 1, false);
    return;
  }
  if(cmd == chan::C_OTP){   // 9i: [sLen][site][unix time 8, big endian]; the life's loop answers (otpTick)
    const size_t sl = r.bodyLen ? r.body[0] : 0;
    bool ok = r.bodyLen == 1 + sl + 8 && sl >= 1 && sl <= chan::FIELD_MAX;
    for(size_t i = 0; ok && i < sl; i++){ const uint8_t c = r.body[1 + i]; if(c < 0x20 || c > 0x7E) ok = false; }
    if(!ok){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
    uint64_t t = 0; for(int i = 0; i < 8; i++) t = (t << 8) | r.body[1 + sl + i];
    lock(); const bool busy = g_otpOn;
    if(!busy){ g_otpCi = ci; g_otpCtr = r.ctr; g_otpT = t; memcpy(g_otpSite, r.body + 1, sl); g_otpSite[sl] = 0; g_otpAt = millis(); g_otpOn = 1; }
    unlock();
    if(busy) err(ci, r.ctr, chan::S_BUSY); else LOG_BOOT("[APP] one-time code ask from the app (%u characters)\n", (unsigned)sl);
    return;
  }
  // C_LIST [start hi][start lo]: the life's loop answers (listTick). 11s: a third byte, flags bit0 = password entries with health and id (type 0x02); 11hq: bit1 as well = plus when each was last updated (type 0x03); 11ht: bit2 as well = plus its other websites (type 0x04)
  if(r.bodyLen != 2 && r.bodyLen != 3){ err(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  lock();
  const bool busy = g_listOn;
  if(!busy){ g_listCi = ci; g_listCtr = r.ctr; g_listStart = (uint16_t)((r.body[0] << 8) | r.body[1]); g_listAt = millis(); g_listOn = 1; g_listHealth = r.bodyLen == 3 && (r.body[2] & 1); g_listDates = g_listHealth && (r.body[2] & 2); g_listWebs = g_listDates && (r.body[2] & 4); }
  unlock();
  if(busy) err(ci, r.ctr, chan::S_BUSY);
  else LOG_BOOT("[APP] LIST from the app, from entry %u\n", (unsigned)((r.body[0] << 8) | r.body[1]));
}
// From the FIDO task: its replies to the app's CTAP request.
static void ctapTx(uint8_t cmd, const uint8_t* d, size_t n){
  lock(); const int ci = g_ctapCi; const uint32_t ctr = g_ctapCtr; if(cmd != fido::CMD_KEEPALIVE) g_ctapCi = -1; unlock();
  if(ci < 0) return;
  if(cmd == fido::CMD_KEEPALIVE){ answer(ci, chan::R_KEEPALIVE, ctr, d, n ? 1 : 0, false); return; }
  if(cmd == fido::CMD_CBOR){ const bool ok = answer(ci, chan::R_CTAP, ctr, d, n, true); LOG_BOOT("[APP] CTAP answer to the app (%u bytes, status 0x%02X): %s\n", (unsigned)n, n ? d[0] : 0, ok ? "sent" : "NOT sent"); return; }
  if(cmd == fido::CMD_ERROR){ err(ci, ctr, chan::S_BUSY); return; }
}
// From the life's task: the answer to the app's FILL.
static void fillPromote(){ lock(); g_fillCi = g_fillNextCi; g_fillCtr = g_fillNextCtr; g_fillNextCi = -1; unlock(); }   // 11fe
static bool fillTx(uint8_t status, const char* user, const char* pass){
  lock(); const int ci = g_fillCi; const uint32_t ctr = g_fillCtr; g_fillCi = -1; unlock();
  if(ci < 0) return false;
  uint8_t b[3 + 2 * 128]; size_t n = 0;
  b[n++] = status;
  if(status == 0 && user && pass && blek::s_req.fill == blek::RQ_MODE_FILL){   // 11gk: a TYPE_LOGIN answer never carries a login
    const size_t ul = strnlen(user, 128), pl = strnlen(pass, 128);
    b[n++] = (uint8_t)ul; memcpy(b + n, user, ul); n += ul;
    b[n++] = (uint8_t)pl; memcpy(b + n, pass, pl); n += pl;
  }
  const bool ok = answer(ci, chan::R_LOGIN, ctr, b, n, true);
  mbedtls_platform_zeroize(b, sizeof b);
  Serial.printf("[APP] sign-in answer to the app: status %u%s, %s\n", (unsigned)status, status == 0 ? " (the login, encrypted)" : "", ok ? "sent" : "NOT sent");
  return ok;
}
static int count(){ return g_count; }
static int known(){ lock(); hooks(); load(); unlock(); return g_count; }   // 27 Dec 2026: also right in a life where Bluetooth is off (init never ran)

// ---- item 4: LIST (issue #3) --------------------------------------------------------
// Answer R_LIST 0xB6 (encrypted): [0x00][total hi][total lo][count] entries [more],
// or one status byte (0x02 refused or timed out, 0x05 locked). Entries in a fixed
// order: passwords newest first, then passkeys in slot order. Password entry:
// [0x00][sLen][site][uLen][user]; passkey: [0x01][sLen][site][uLen][name]
// [idLen 34][credential id][hLen][user handle]. A password whose name is not read
// yet (labels still loading after the PIN) is left out and not counted. Opening a
// passkey record costs one of the sitting's record opens the first time (then it
// is cached until the KEY locks); one that cannot be opened is left out.
static constexpr size_t LIST_BODY = 1024;
static void listAnswer(int ci, uint32_t ctr, uint8_t status){ answer(ci, chan::R_LIST, ctr, &status, 1, true); }
static bool listSend(int ci, uint32_t ctr, uint16_t start, int* totalOut = nullptr, int* sentOut = nullptr, bool* moreOut = nullptr){
  favilla::RkRow* rows = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  uint8_t* b = (uint8_t*)heap_caps_malloc(LIST_BODY, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  favilla::RkAcct* a = (favilla::RkAcct*)heap_caps_malloc(sizeof(favilla::RkAcct), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!rows || !b || !a){ free(rows); free(b); free(a); listAnswer(ci, ctr, chan::S_CANCELLED); return false; }
  const int nr = favilla::rk_pw_rows(rows, favilla::RK_MAX);
  const int nk = favilla::rk_count();
  int pwN = 0; for(int i = 0; i < nr; i++) if(rows[i].nameKnown && !rows[i].pending) pwN++;
  // 11ia (3 Dec 2026, bench: 8 to 15 s before the first page): passkeys are no
  // longer all opened to count them before page one. Each first open costs a
  // G0 door latch (about 1.5 s). The total counts every passkey record; one
  // that will not open is left out when its page is built, so the list can end
  // a little short of the total (the app stops on "more", not on the total).
  // Pages of passwords never touch the passkeys, so the first pages go at once;
  // the passkeys are opened when the list reaches them.
  const int total = pwN + nk;
  size_t o = 4; int cnt = 0, idx = 0; bool more = false;
  auto put = [&](const uint8_t* e, size_t n)->bool{ if(o + n + 1 > LIST_BODY) return false; memcpy(b + o, e, n); o += n; cnt++; return true; };
  uint8_t e[1 + 1 + favilla::RK_SITE_MAX + 1 + favilla::RK_PW_FIELD_MAX + 1 + 34 + 1 + favilla::RK_HANDLE_MAX + 1 + favilla::RK_ALSO_MAX];   // 11hs: room for a v3 row (health, id, date, websites)
  for(int i = 0; i < nr && !more; i++){
    const favilla::RkRow& w = rows[i];
    if(!w.nameKnown || w.pending) continue;
    if(idx++ < start) continue;
    const size_t sl = strnlen(w.site, 255), ul = w.userKnown ? strnlen(w.user, 255) : 0; size_t n = 0;
    e[n++] = g_listWebs ? 0x04 : g_listDates ? 0x03 : g_listHealth ? 0x02 : 0x00; e[n++] = (uint8_t)sl; memcpy(e + n, w.site, sl); n += sl; e[n++] = (uint8_t)ul; memcpy(e + n, w.user, ul); n += ul;
    if(g_listHealth){ e[n++] = w.health; memcpy(e + n, w.id8, 8); n += 8; }   // 11s
    if(g_listDates){ const uint32_t u = w.updated >= 1700000000u ? w.updated : 0; e[n++] = (uint8_t)u; e[n++] = (uint8_t)(u >> 8); e[n++] = (uint8_t)(u >> 16); e[n++] = (uint8_t)(u >> 24); }   // 11hq: 0 = no date known
    if(g_listWebs){ const size_t al = w.alsoKnown ? strnlen(w.also, favilla::RK_ALSO_MAX) : 0; e[n++] = w.alsoKnown ? (uint8_t)al : 0xFF; memcpy(e + n, w.also, al); n += al; }   // 11ht: type 0x04 only (0x03 stays as 11hq made it): [aLen][websites], 0xFF = not known yet
    if(!put(e, n)) more = true;
  }
  for(int i = 0; i < nk && !more; i++){
    if(favilla::rk_pk_row(i, a) != favilla::RK_OK) continue;   // 11ib: from the site index (no OPEN) once learnt; else opened, and learnt
    if(idx++ < start) continue;
    const size_t sl = strnlen(a->site, 255), ul = strnlen(a->name, 255); size_t n = 0;
    e[n++] = 0x01; e[n++] = (uint8_t)sl; memcpy(e + n, a->site, sl); n += sl; e[n++] = (uint8_t)ul; memcpy(e + n, a->name, ul); n += ul;
    e[n++] = 34; memcpy(e + n, a->id34, 34); n += 34; e[n++] = a->handleN; memcpy(e + n, a->handle, a->handleN); n += a->handleN;
    if(!put(e, n)) more = true;
  }
  b[0] = 0x00; b[1] = (uint8_t)(total >> 8); b[2] = (uint8_t)total; b[3] = (uint8_t)cnt; b[o++] = more ? 1 : 0;
  const bool ok = answer(ci, chan::R_LIST, ctr, b, o, true);
  if(totalOut) *totalOut = total; if(sentOut) *sentOut = (int)start + cnt; if(moreOut) *moreOut = more;   // 11cg: the KEY's count
  LOG_BOOT("[APP] LIST page to the app: from %u, %d of %d entr%s, %s%s\n", (unsigned)start, cnt, total, total == 1 ? "y" : "ies", more ? "more to come, " : "", ok ? "sent" : "NOT sent");
  mbedtls_platform_zeroize(rows, sizeof(favilla::RkRow) * favilla::RK_MAX); mbedtls_platform_zeroize(b, LIST_BODY); mbedtls_platform_zeroize(a, sizeof *a); mbedtls_platform_zeroize(e, sizeof e);
  free(rows); free(b); free(a);
  return ok;
}
// From the life's loop (home screen): true when it drew a screen.
// 11cg (22 Nov 2026, UX drop 1, Josh's ruling): no question. The list is site
// names and usernames only, it needs the VAULT PIN already entered
// (g_pkPinHeld), and it goes only to an app paired with two matching numbers
// over the encrypted app channel, so ENTER guarded nothing. The KEY shows it
// is working instead: the ember flickers and the count rises as each page
// goes, and the home screen comes back by itself. The page stays up while the
// app asks for the next page (it pages at 1 KB), up to 2.5 s after the last.
// g_listOkCi / g_listOkUntil (the old 30 s "yes") are no longer needed.
static bool listTick(uint32_t& lp){
  if(!g_listOn) return false;
  bool drew = false; uint32_t lastPage = 0;
  struct Pause { Pause(){ g_pwBgPause = true; } ~Pause(){ g_pwBgPause = false; } } namesWait;   // 22 Dec 2026: a name read between two pages moved the rows, so one could be sent twice or not at all
  for(;;){
    if(g_listOn){
      lock(); const int ci = g_listCi; const uint32_t ctr = g_listCtr, at = g_listAt; const uint16_t start = g_listStart; unlock();
      auto done = [&](){ lock(); g_listOn = 0; g_listCi = -1; unlock(); };
      if(millis() - at > 30000UL){ listAnswer(ci, ctr, chan::S_CANCELLED); done(); LOG_BOOT("[APP] LIST not taken in 30 s\n"); }
      else if(!g_pkPinHeld || !favilla::rk_ready()){ listAnswer(ci, ctr, chan::S_LOCKED); done(); if(!drew) return false; break; }
      else {
        if(!drew){
          if(dimActive) idleDimWake();
          wp::Page& p = wp::ember("VAULT", "Sharing list");
          snprintf(p.line1, sizeof p.line1, "Site names and usernames only.");
          snprintf(p.count, sizeof p.count, "READING");
          wp::show(); drew = true;
        }
        int total = 0, sent = 0; bool more = false;
        listSend(ci, ctr, start, &total, &sent, &more);
        done(); lastPage = millis();
        snprintf(wp::P.count, sizeof wp::P.count, "%d OF %d", sent, total);
        wp::P.bar = total > 0 ? (float)sent / (float)total : 1.0f;
        wp::show();
        LOG_BOOT("[APP] LIST shared on the KEY's screen (%d of %d)\n", sent, total);
        if(!more){ const uint32_t h = millis(); while(millis() - h < 500){ pumpInputs(); pkSerialTick(); delay(10); } break; }   // let the count be read
      }
    }
    if(drew && millis() - lastPage > 2500UL) break;      // the app stopped asking
    if(!drew) return false;
    pumpInputs(); btn3.poll(); btn4.poll(); pkSerialTick(); pkTripwire();
    if(tickSleepGesture() || !g_pkPinHeld) break;
    if(btn4.isPressed()) break;                           // BACK leaves the page; the app keeps its next page request queued
    delay(10);
  }
  wp::stop();
  lp = millis();
  return true;
}
// ---- 9i: a one-time code for the app ------------------------------------------------
// Answer R_OTP 0xB7 (encrypted): [0x00][n][the n digits, ASCII], or one status
// byte (0x02 refused or timed out, 0x03 no code saved, 0x05 locked; 11in: 0x11 the
// open limit is used, 0x1A the signer did not make the code). The owner
// picks on the KEY (one press even for a single match); the G0 computes the code
// for the app's time, which also sets the KEY's clock if it does not know it.
static void otpAnswer(int ci, uint32_t ctr, uint8_t st){ answer(ci, chan::R_OTP, ctr, &st, 1, true); }
static void otpDraw(const favilla::RkTotp* T, const int* idx, int n, int sel, const char* asked, bool all, const char* foot = "SEND"){   // 11z: the browser's ask types instead
  pressArmSlots(T[idx[sel]].slot, -1);   // U375: the signer waits for this code
  const int VIS = 3, CH = 42, PITCH = 46, Y0 = 52;
  int off = 0; if(n > VIS){ off = sel - 1; if(off < 0) off = 0; if(off > n - VIS) off = n - VIS; }
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel("CODE", 120, 14, C_EB_BRASS);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
  { char t[96]; snprintf(t, sizeof t, all ? "None saved for %s. Pick one?" : "For %s", asked); pkFitText(t, sizeof t, 216, false); spr.drawString(t, 120 - spr.textWidth(t) / 2, 32); }
  fEndHard();
  for(int r = 0; r < VIS && off + r < n; r++){
    const favilla::RkTotp& t = T[idx[off + r]]; char nm[48], sb[48];
    snprintf(nm, sizeof nm, "%s", t.site); snprintf(sb, sizeof sb, "%s", t.acct);
    fSet(F_BRAND_B14); pkFitText(nm, sizeof nm, 216 - 24 - 14, true); fEnd();
    fSet(F_BODY); pkFitText(sb, sizeof sb, 216 - 24 - 14, false); fEnd();
    uiListCard(12, Y0 + r * PITCH, 216, CH, off + r == sel, C_EB_BRASS, nm, sb[0] ? sb : nullptr, 24);
  }
  if(n > VIS){ const int TX = 237, TY = Y0 + 2, TH = VIS * PITCH - 8; int thumb = TH * VIS / n; if(thumb < 8) thumb = 8; int ty = TY + (TH - thumb) * off / (n - VIS);
    spr.drawFastVLine(TX, TY, TH, C_EB_LINE); spr.fillRect(TX - 1, ty, 3, thumb, C_EB_BRASS); }
  uiCornerAnswers("DECLINE", foot);   // 11cw: the answers in the corners
  dispPush();
}
static bool otpTick(uint32_t& lp){
  if(!g_otpOn) return false;
  char asked[chan::FIELD_MAX + 1];
  lock(); const int ci = g_otpCi; const uint32_t ctr = g_otpCtr, at = g_otpAt; const uint64_t t = g_otpT; memcpy(asked, g_otpSite, sizeof asked); unlock();
  auto done = [&](){ lock(); g_otpOn = 0; g_otpCi = -1; mbedtls_platform_zeroize(g_otpSite, sizeof g_otpSite); unlock(); mbedtls_platform_zeroize(asked, sizeof asked); };
  if(millis() - at > 30000UL){ otpAnswer(ci, ctr, chan::S_CANCELLED); done(); return false; }
  if(!g_pkPinHeld || !favilla::rk_ready() || !g0_v17_present()){ otpAnswer(ci, ctr, chan::S_LOCKED); done(); return false; }
  if(t > 1700000000ull && time(nullptr) < 1700000000){ struct timeval tv = { (time_t)t, 0 }; settimeofday(&tv, nullptr); LOG_BOOT("[OTP] the KEY's clock set from the app's time\n"); }
  favilla::RkTotp* T = (favilla::RkTotp*)heap_caps_malloc(sizeof(favilla::RkTotp) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  int* idx = (int*)heap_caps_malloc(sizeof(int) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!T || !idx){ free(T); free(idx); otpAnswer(ci, ctr, chan::S_CANCELLED); done(); return false; }
  const int n = favilla::rk_totp_rows(T, favilla::RK_MAX);
  int m = 0; bool all = false;
  // 11v: the code linked to the login the KEY sent this phone in the last 60 s
  // (a two-step sign-in: password, then code) comes first and alone.
  if(g_lastFill.on && millis() - g_lastFill.at < 60000UL){
    favilla::RkRow row; int ts = -1;
    if(favilla::rk_pw_row(g_lastFill.idx, &row)) ts = favilla::rk_pw_totp_slot(row.slot);
    for(int i = 0; ts >= 0 && i < n; i++) if(T[i].slot == ts){ idx[m++] = i; break; }
    if(m) LOG_BOOT("[OTP] the code linked to the login just sent\n");
  }
  // then codes whose linked account is on the asked site, then the label's own site
  if(m == 0){
    favilla::RkRow* rows = (favilla::RkRow*)heap_caps_malloc(sizeof(favilla::RkRow) * favilla::RK_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    const int nr = rows ? favilla::rk_pw_rows(rows, favilla::RK_MAX) : 0;
    for(int i = 0; i < n; i++){
      if(!T[i].known) continue;
      bool hit = otpauth::siteMatch(T[i].site, asked);
      if(!hit && rows){ const int lp2 = favilla::rk_totp_linked_pw(T[i].slot); for(int k = 0; lp2 >= 0 && k < nr; k++) if(rows[k].slot == lp2){ hit = rows[k].nameKnown && otpauth::siteMatch(rows[k].site, asked); break; } }
      if(hit) idx[m++] = i;
    }
    if(rows){ mbedtls_platform_zeroize(rows, sizeof(favilla::RkRow) * favilla::RK_MAX); free(rows); }
  }
  if(m == 0){ for(int i = 0; i < n; i++) if(T[i].known) idx[m++] = i; all = true; }   // as 9d's passwords: pick one when nothing matches
  auto freeAll = [&](){ mbedtls_platform_zeroize(T, sizeof(favilla::RkTotp) * favilla::RK_MAX); free(T); free(idx); };
  if(m == 0){ freeAll(); otpAnswer(ci, ctr, chan::S_NO_MATCH); done(); LOG_BOOT("[OTP] no code saved\n"); return false; }
  if(dimActive) idleDimWake();
  int sel = 0; otpDraw(T, idx, m, sel, asked, all); clearButtonPending();
  bool yes = false; const uint32_t t0 = millis();
  for(;;){ pumpInputs(); btn3.poll(); btn4.poll(); pkSerialTick(); pkTripwire();
    if(tickSleepGesture() || btn4.isPressed() || millis() - t0 > 30000UL || !g_pkPinHeld) break;
    if(m > 1 && btn1.isPressed()){ sel = (sel + 1) % m; otpDraw(T, idx, m, sel, asked, all); }
    else if(m > 1 && btn3.isPressed()){ sel = (sel + m - 1) % m; otpDraw(T, idx, m, sel, asked, all); }
    if(btn2.isPressed()){ yes = true; break; }
    delay(10); }
  if(yes){
    uint32_t code = 0; uint8_t dg = 0;
    const int r = rkWithPin([&]()->int{ return favilla::rk_totp_code(T[idx[sel]].slot, t, &code, &dg); }, nullptr);   // 25 Nov 2026
    LOG_BOOT("[OTP] code for the app: %s | record opens left this sitting: %d\n", r == 0 ? "computed by the G0" : favilla::rk_err_name(r), favilla::rk_open_left());
    if(r == 0){ uint8_t b[2 + 8]; b[0] = 0; b[1] = dg; char d[12]; snprintf(d, sizeof d, "%0*lu", (int)dg, (unsigned long)code); memcpy(b + 2, d, dg);
      const bool ok = answer(ci, chan::R_OTP, ctr, b, 2 + dg, true); LOG_BOOT("[OTP] sent to the app: %s\n", ok ? "yes" : "NOT sent");
      mbedtls_platform_zeroize(b, sizeof b); mbedtls_platform_zeroize(d, sizeof d); code = 0; }
    else {   // 11in (#147): not the owner's no. The app is told so, and the screen says why
      const char* why = otpErr(r);
      otpAnswer(ci, ctr, r == favilla::RK_E_BUDGET ? chan::S_BUDGET : chan::S_NO_CODE);
      freeAll(); done();   // the ask is over: a new one may come while the page is up
      pkPageMsg("CODE", "No code.", why); pwWaitBack(lp);
      lp = millis(); return true;
    }
  } else { otpAnswer(ci, ctr, chan::S_CANCELLED); LOG_BOOT("[OTP] refused on the KEY\n"); }
  freeAll(); done(); lp = millis();
  return true;
}
static void listForget(){ lock(); g_listOkCi = -1; g_listOkUntil = 0; genDigForget(); unlock(); folderForget(); mintForget(); }   // 11gx: and the GEN_PW digests

// The pairing screen's side.
static void windowOpened(uint32_t ms){ lock(); hooks(); load(); g_key.windowOpened(); g_ask = 0; g_scanHave = false; mbedtls_platform_zeroize(g_scanExt, sizeof g_scanExt); mbedtls_platform_zeroize(g_scanNonce, sizeof g_scanNonce); g_winUntil = millis() + ms; unlock(); }
static void windowClosed(){ lock(); g_key.windowClosed(); g_ask = 0; g_scanHave = false; mbedtls_platform_zeroize(g_scanExt, sizeof g_scanExt); mbedtls_platform_zeroize(g_scanNonce, sizeof g_scanNonce); g_winUntil = 0; unlock(); }
// 11ah: the pairing screen read the app's QR. Kept for a REVEAL still to come;
// if the code is already on screen (stage 2) and it is this attempt, the
// pairing is accepted here. Returns true when it was accepted now.
static bool pairScanned(const uint8_t extPub[65], const uint8_t nonce[16]){
  lock(); hooks();
  memcpy(g_scanExt, extPub, 65); memcpy(g_scanNonce, nonce, 16); g_scanHave = true;
  const int before = g_key.count(); bool now = false;
  if(g_ask && g_key.pairScanned(extPub, nonce)){ g_ask = 0; recount(); now = g_key.count() > before; }
  unlock();
  return now;
}
static bool askPending(uint32_t* code, uint8_t id[chan::ID]){ if(!g_ask) return false; lock(); const bool a = g_ask; if(a){ *code = g_askCode; memcpy(id, g_askId, chan::ID); } unlock(); return a; }
static bool decide(bool accept, const uint8_t id[chan::ID]){
  lock(); const int before = g_key.count(); g_key.pairDecision(accept, id); g_ask = 0; recount(); const bool added = g_key.count() > before; unlock();
  LOG_BOOT("[APP] pairing %s on the KEY: %s (%d app%s paired)\n", accept ? "accepted" : "refused", added ? "app paired" : "nothing saved", (int)g_count, g_count == 1 ? "" : "s");
  return added;
}
static bool forgetAll(){ lock(); hooks(); load(); bool ok = true; for(int i = 0; i < chan::MAX_CLIENTS; i++) if(g_key.cl[i].used){ memset(&g_key.cl[i], 0, sizeof g_key.cl[i]); } ok = save(g_key.cl, chan::MAX_CLIENTS); recount(); unlock();
  fsec::phonesForgetApp(nullptr);   // 9l (issue #8): the PWA pairings those app installs enrolled go with them
  return ok; }
// Registered at start-up: the Bluetooth module reaches the logic through these.
static void init(){ lock(); hooks(); load(); unlock(); LOG_BOOT("[APP] app channel ready: %d app install%s paired%s\n", (int)g_count, g_count == 1 ? "" : "s", g_count ? " (raw Bluetooth sign-in paths shut)" : ""); }
struct Reg { Reg(){ g_mx = xSemaphoreCreateMutexStatic(&g_mxBuf); g_pkLockHook = listForget; g_appForgetAllHook = forgetAll; /* 11ah: a wipe forgets the paired apps */ blek::s_appOnMsg = onMsg; blek::s_appCount = count; blek::s_appCtapTx = ctapTx; blek::s_appFillTx = fillTx; blek::s_reqPromote = fillPromote; } };
static Reg s_reg;
}  // namespace ag
// 11jg (#182): the main loop shows the phone's question and makes the app's link.
// Only on the KEY's own pages: never over a signing request, the camera or another question.
void newAppTick(){
  if(!wallet.unlocked){ if(ag::g_mintOn) ag::mintForget(); return; }   // locked: the question and any link go
  if(!nostrCarried() || pendingApproval || cameraRunning || g_vaultOverlay || g_rcApprove.active ||
     fsec::g_sasState == fsec::SAS_WAITING || (currentState != ST_MENU && currentState != ST_BUNKER_STATUS)) return;
  ag::MintAsk m; if(!ag::mintTake(&m)) return;
  const char* nm = m.name;
  buzzerSignRequest();
  const int ans = newAppAsk(nm, m.web);
  uint8_t link[64]; bool made = false;
  if(ans == 1 && wallet.unlocked){
    dispEmberWorking("Allowing", "ALLOWING", nm);
    { BgSpin _s(C_EB_BRASS);
      pwrHoldAtLeast(1500);
      char secret[33], h[65];
      if(m.accept){ toHex(m.client, 32, h); memset(link, 0, sizeof link); made = bpAcceptApp(h, nm, m.secret, link);
        if(made && m.web && !bpDmSet(h, true)){ bpRevokeSlaveByPubkey(h); made = false; } }   // 11jl: a website may not read messages until the owner says so on the KEY   // 11jh: the answer is in the outbox now
      else if(bpMintToken(BP_ROLE_SLAVE, nm, secret) >= 0){
        g_btbBkAware = true;   // an app that knows this command listens for bunker keys, as BUNKER_INFO's flag says
        bkSignerHexFor(String(secret), h);
        made = fromHex(h, link, 32); memcpy(link + 32, secret, 32);
      }
      mbedtls_platform_zeroize(secret, sizeof secret); }
  }
  ag::mintDone(ans, made ? link : nullptr);
  mbedtls_platform_zeroize(link, sizeof link); mbedtls_platform_zeroize(&m.secret, sizeof m.secret);
  if(ans == 1 && !made) dispFailureFor("Not allowed", "Try again.");
  else if(ans == 1){ dispSuccessFor("Allowed", m.web ? "Back to the website" : "Finish on your phone", C_GREEN); LOG_NIP46("[BPAIR] \"%s\" allowed on the KEY, asked for by %s\n", nm, m.web ? "a browser" : "the phone"); }
  else LOG_BOOT("[APP] new app \"%s\": %s\n", nm, ans < 0 ? "nobody answered in 60 s" : "declined on the KEY");
  drainButtonsAfterTransition();
  if(wallet.unlocked){ if(currentState == ST_BUNKER_STATUS) dispBunkerStatus(); else { nextState = ST_MENU; dispMenu(); } }
}
// 11js (#183): the code is on another screen, the KEY has no relay, the phone has. The owner's
// ENTER first; then Bluetooth comes back and scannedAppTick goes on. The secret stays in
// ncSession until it is used, 2 minutes at most.
static uint32_t g_scanHeldAt = 0;
static void scanDrop(){ mbedtls_platform_zeroize(ncSession.secret, sizeof ncSession.secret); ncSession.active = ncSession.allowed = false; g_scanHeldAt = 0; }
void scannedApp(const char* uri){
  cameraStop();   // Bluetooth starts again 2 s after the camera stops (loop)
  ag::scanWipe(); scanDrop();
  if(!parseNostrConnect(uri)){ scanDrop(); dispFailureFor("Cannot use this", "Make a new code"); return; }
  if(!ag::mintRoom(ncSession.clientPubkey)){ scanDrop(); dispFailureFor("No room", "Remove an app first"); return; }
  if(newAppAsk(ncSession.name) != 1 || !wallet.unlocked){ scanDrop(); return; }
  ag::lock(); ag::g_scanOn = 1; ag::unlock();
  g_scanHeldAt = millis(); if(!g_scanHeldAt) g_scanHeldAt = 1;
  LOG_BOOT("[APP] scanned app \"%s\" allowed on the KEY: waiting for the phone\n", ncSession.name);
  dispSuccessFor("Allowed", "Now open Favilla");
}
void scannedAppTick(){
  const uint8_t on = ag::g_scanOn; if(!on) return;
  static uint32_t asked = 0;
  if(!wallet.unlocked){ ag::scanWipe(); scanDrop(); return; }
  if(on == 3 && !g_scanHeldAt){ if(millis() - ag::g_scanAt > 300000UL) ag::scanWipe(); return; }   // told and shown: kept for a lost answer
  if(pendingApproval || cameraRunning || g_vaultOverlay || g_rcApprove.active || fsec::g_sasState == fsec::SAS_WAITING ||
     (currentState != ST_MENU && currentState != ST_BUNKER_STATUS)) return;
  auto home = []{ drainButtonsAfterTransition(); if(!wallet.unlocked) return; if(currentState == ST_BUNKER_STATUS) dispBunkerStatus(); else { nextState = ST_MENU; dispMenu(); } };
  if(on == 1){
    if(millis() - g_scanHeldAt > 120000UL){ LOG_BOOT("[APP] scanned app: no phone in 2 minutes\n"); ag::scanWipe(); scanDrop(); dispFailureFor("No phone", "Open Favilla, scan again"); home(); return; }
    time_t now; time(&now);
    if(!ag::appLinkHere() || now < 1700000000L) return;   // the phone sets the clock when it connects
    uint8_t client[32], bunker[32] = {0}, body[chan::SCANNED_MAX]; bool made = false; size_t n = 0;
    const char* const rl[3] = { ncSession.relay1, ncSession.relay2, ncSession.relay3 };
    dispEmberWorking("Allowing", "ALLOWING", ncSession.name);
    { BgSpin _s(C_EB_BRASS); pwrHoldAtLeast(1500);
      ag::lock(); ag::g_scanCi = ag::g_nudgeCi; ag::g_scanAsk = true; ag::unlock();   // before the answer is in the outbox, so its nudge has the bit
      made = fromHex(ncSession.clientPubkey, client, 32) && chan::buildScanned(ncSession.name, client, bunker, rl, body, sizeof body) &&
             (btbHoldNext(true), bpAcceptApp(ncSession.clientPubkey, ncSession.name, ncSession.secret, bunker));
      btbHoldNext(false);
      if(made) n = chan::buildScanned(ncSession.name, client, bunker, rl, body, sizeof body); }
    mbedtls_platform_zeroize(ncSession.secret, sizeof ncSession.secret);
    if(!made || !n){ ag::scanWipe(); scanDrop(); dispFailureFor("Not allowed", "Make a new code"); home(); return; }
    ag::lock(); memcpy(ag::g_scanBody, body, n); ag::g_scanLen = n; ag::g_scanAt = millis(); ag::g_scanOn = 2; ag::unlock();
    g_scanHeldAt = millis() | 1; asked = millis(); ag::nudgeNow(); home(); return;
  }
  bool ok = on == 3;
  if(on == 3 && btbHoldWaiting()){   // the phone has the relays and not yet the answer: CONNECTED would not be true
    if(millis() - g_scanHeldAt < 40000UL){ if(millis() - asked > 3000UL){ asked = millis(); ag::nudgeNow(); } return; }
    LOG_BOOT("[APP] scanned app: the phone took its relays and never the answer: pairing undone\n");
    bpRevokeSlaveByPubkey(ncSession.clientPubkey); ag::scanWipe(); scanDrop(); dispFailureFor("Not finished", "Scan the code again"); home(); return;
  }
  if(on == 2){
    if(millis() - asked > 3000UL){ asked = millis(); ag::nudgeNow(); }
    if(millis() - g_scanHeldAt < 20000UL) return;
    // The phone's app does not know this command. It publishes on the KEY's relays all the
    // same, which is enough when the code named one of them and the answer was collected.
    ok = ag::appLinkHere() && !btbWaiting() && (ncRelayOurs(ncSession.relay1) || ncRelayOurs(ncSession.relay2) || ncRelayOurs(ncSession.relay3));
    LOG_BOOT("[APP] scanned app: the phone never asked for its relays%s\n", ok ? ", but they are the KEY's too" : ": pairing undone");
    if(!ok) bpRevokeSlaveByPubkey(ncSession.clientPubkey);
    ag::scanWipe();
  }
  char nm[sizeof ncSession.name]; strlcpy(nm, ncSession.name, sizeof nm); scanDrop();
  if(ok) dispSuccessFor("Connected", nm); else dispFailureFor("Not finished", "Update Favilla, scan again");
  home();
}
int bunkerMintAsk(const char* label, char secret[33]){ return ag::mintPage(label, secret); }
