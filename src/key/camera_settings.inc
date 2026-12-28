// key/camera_settings.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Camera preview geometry, bunker counters and the outbox.

// V22.x: VERTICAL preview alignment. The preview draws the sensor TRANSPOSED
// (display-y samples sensor COLUMNS, display-x samples sensor ROWS — the
// module is mounted rotated 90°). The display's 196 visible rows therefore
// sample a 196-wide band out of the sensor's 320 columns, and the original
// mapping pinned that band at one end (columns 22..217): its midpoint is
// column ~120, but the lens optical centre is column ~160 — so the true aim
// point rendered in the UPPER part of the preview. +40 centres the band
// (columns 62..257) for BOTH ROT180 settings. Nudge by ±10 from there if the
// enclosure window wants a slightly different framing; values that push the
// band past the 0/319 edge show a wrapped strip (same behaviour as X_OFF).
// Preview-only; never affects the buffer quirc decodes.
#ifndef CAM_PREVIEW_Y_OFF
#define CAM_PREVIEW_Y_OFF 40
#endif

// ── TCA9554 I2C GPIO expander ───────────────────────────────────────────────
// On the main I2C bus. Owns the camera power rail + reset/power-down lines.
//
// NEW BOARD REV ("favilla"): the camera now has a DEDICATED POWER RAIL gated by
// the expander (P2=CAM_EN). Previously (V1.1) the OV2640 was always powered and
// only its RES/PWDN pins were expander-controlled. RES/PWDN keep their pins;
// the rail switch is added on P2:
//   P0 = CAM_RES   (OV2640 RESETB, active-low : drive HIGH to run)
//   P1 = CAM_PWRDN (OV2640 PWDN,   active-high: drive LOW  to wake)
//   P2 = CAM_EN    (camera rail enable,        active-high: drive HIGH to power)
// Ordering matters: the rail must come up (and settle) BEFORE PWDN is released,
// and RESETB must be released AFTER the rail is stable and PWDN is low — see
// cameraPowerUp() for the full OV2640 sequence.
#define TCA9554_ADDR        0x20
#define TCA9554_REG_OUTPUT  0x01
#define TCA9554_REG_CONFIG  0x03   // 1=input (default), 0=output
#define TCA_P0_CAM_RES     (1 << 0)  // OV2640 RESETB: drive HIGH to run
#define TCA_P1_CAM_PWRDN   (1 << 1)  // OV2640 PWDN:   drive LOW  to wake
#define TCA_P2_CAM_EN      (1 << 2)  // camera rail:   drive HIGH to power on
// All three camera lines are outputs; everything else on the expander stays an
// input (config bit 1). Used everywhere we (re)assert the camera pin config.
#define TCA_CAM_OUTPUTS    (TCA_P0_CAM_RES | TCA_P1_CAM_PWRDN | TCA_P2_CAM_EN)
#define TCA_CFG_CAM_OUT    ((uint8_t)(0xFF & ~TCA_CAM_OUTPUTS))  // 0=output for P0/P1/P2

// ── Buffers ────────────────────────────────────────────────────────────────
// 2 Nov 2026: internal RAM ran out in WiFi modes on the FIDO build (5 KB free
// after network bring-up: phones could not connect, SCAN starved). Large
// buffers that hold nothing secret and are never touched by DMA or an ISR now
// live in PSRAM, taken once during start-up (PSRAM is on the heap before the
// global constructors run). Internal RAM is the fallback, so nothing breaks
// if PSRAM ever fails.
static void* psBootCalloc(size_t n){
  void* p = heap_caps_calloc(1, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  return p ? p : calloc(1, n);
}
// 3 Nov 2026 (bench): internal RAM was down to 6-12 KB in NOSTR mode and the PWA
// (850 KB) and the 194-entry vault list timed out on send. EXT_RAM_BSS_ATTR is
// a no-op on this prebuilt core (CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY is
// off), so the buffers marked with it were still in internal RAM. PS_ARRAY makes
// a reference to an array taken from PSRAM once, so name[i] and sizeof(name)
// work exactly as before. Same rule: nothing secret, no DMA, no ISR.
#define PS_ARRAY(T, name, N) T (&name)[N] = *reinterpret_cast<T(*)[N]>(psBootCalloc(sizeof(T) * (N)))
char* json_buf         = (char*)psBootCalloc(MAX_JSON_SIZE);
char* signedJsonBuffer = (char*)psBootCalloc(MAX_JSON_SIZE);
#define QRCODE_DATA_SZ 4096
static uint8_t* globalQrcodeData = nullptr;   // QR-gen module bitmap (PSRAM, ps_malloc at boot; CPU-only)
// V22: airgap Bitcoin UR (crypto-psbt) accumulator. ~10.6KB (frag buffer).
// V21_2: held via a PSRAM pointer, NOT a static global — as .bss it consumed
// ~10.6KB of scarce INTERNAL RAM in every mode at boot, which pushed NETWORK
// mode over its internal-RAM budget and aborted boot at configTime. It's only
// used in offline/airgap, so we ps_malloc it on airgap entry and free on exit;
// WiFi modes never pay for it. One airgap scan at a time.
static ur_decoder_t* urAirgapDec=nullptr;
static bool         urAirgapActive=false;
// Lazily allocate the UR decoder in PSRAM. Returns false if allocation fails.
static bool urAirgapEnsure(){
  if(!urAirgapDec){
    urAirgapDec=(ur_decoder_t*)ps_malloc(sizeof(ur_decoder_t));
    if(!urAirgapDec){ urAirgapDec=(ur_decoder_t*)malloc(sizeof(ur_decoder_t)); }
    if(urAirgapDec) ur_decoder_reset(urAirgapDec);
  }
  return urAirgapDec!=nullptr;
}
static void urAirgapFree(){
  if(urAirgapDec){ free(urAirgapDec); urAirgapDec=nullptr; }
  urAirgapActive=false;
}

// ── WebSocket globals ──────────────────────────────────────────────────────
WebSocketsClient webSocket, webSocket2;
bool wifiConnected=false, wsInitialised=false, ws2Initialised=false;

// ── Single-active-relay failover (memory fix) ──────────────────────────────
// Holding TWO simultaneous TLS WebSocket sessions in bunker mode consumed
// ~88KB of internal SRAM, leaving only ~27KB free — too little for the SE051
// transport to allocate its buffers during a decrypt, which produced
// `SW ReadNostr = 6D00` failures and eventual out-of-memory reboots. We now
// hold ONE TLS session at a time and fail over to the next relay when the
// active one drops. webSocket2 is left defined (many refs) but is NOT brought
// up in bunker mode anymore.
// ── Relay list — ONE list, used everywhere ────────────────────────────────
// Previously there were FOUR independent relay lists (the r1/r2 outbox
// toggles, a hardcoded BUNKER_RELAY_POOL, hardcoded relay= params in the
// bunker:// URI builders, and CIPHER_SHARE_RELAYS). Adding a relay to one did
// nothing for the others, which is exactly how our own relay ended up being
// listened on but never advertised. This is now the single source of truth:
// the device listens on the ENABLED entries, advertises the ENABLED entries in
// the bunker URI, and publishes through the ENABLED entries. Editable from the
// PWA, toggleable on the device.
#define RELAY_MAX      8
#define RELAY_URL_MAX  64
struct RelayEntry {
  char url[RELAY_URL_MAX];   // host only, no scheme — "relay.favillakey.io"
  bool enabled;
};
RelayEntry relayList[RELAY_MAX];
int        relayCount = 0;

// Seed order matters: ours first (we control it, it has no purge policy), then
// public relays by observed reliability as failover. Bunker mode holds ONE TLS
// session at a time, so this is a failover order, never parallel.
static const char* RELAY_DEFAULTS[] = {
  "relay.favillakey.io", "relay.primal.net", "nos.lol", "relay.nsec.app"
};
static const int RELAY_DEFAULTS_N = 4;

// Enabled entries only, in list order. idx is an index into the ENABLED subset.
const char* relayEnabledAt(int idx){
  int seen = 0;
  for(int i=0;i<relayCount;i++){
    if(!relayList[i].enabled) continue;
    if(seen == idx) return relayList[i].url;
    seen++;
  }
  return nullptr;
}
int relayEnabledCount(){
  int n=0;
  for(int i=0;i<relayCount;i++) if(relayList[i].enabled) n++;
  return n;
}
int activeRelayIdx = 0;               // index into the active pool
unsigned long _relayConnectedAt = 0;  // millis when the active relay last connected
int _relayReconnectFails = 0;         // consecutive failed (re)connects on the active relay
// After this many consecutive reconnect failures on the active relay, fail
// over to the next relay in the pool (skipping circuit-broken ones).
const int RELAY_FAILOVER_AFTER = 2;
// Heap floors. NIP46_HARD_FLOOR is crash-prevention: below it we refuse ANY
// NIP-46 request (incl. signs) because the transport decrypt itself would fail
// / OOM. NIP46_HEAP_FLOOR is the higher, decrypt-CLASS budget: below it we shed
// decrypt floods (but still allow rare, important sign_event/connect).
//
// The old ~27KB crash baseline / 32000 floor came from parsing full events into
// INTERNAL-heap JsonDocuments (a kind:3 list hit 100KB+ internal). Those docs
// now allocate from PSRAM (see PsramJsonAllocator), so processing a request no
// longer needs a large internal reserve — the remaining internal use is the
// bounded NIP-44 decrypt (~2KB typical, ~13KB worst-case for a 4KB event) plus
// response assembly. The floor can therefore come down, which is what lets the
// bunker sign again when a live relay TLS session leaves only ~28KB internal
// free. 24000 keeps a comfortable margin over the (now much lower) real need.
// BENCH-CHECK: sign a large kind:3 follow list over the bunker and confirm no OOM.
// 20 Oct 2026: 24000 -> 16000. Two things moved since 24000 was set: mbedTLS
// now allocates in PSRAM (CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC), so the TLS
// session no longer takes internal RAM mid-request, and processNip46Request
// runs under Nip46PsramScope (every malloc >= 256 B goes to PSRAM), so the
// envelope decrypt + reply cost ~1-2 KB internal. Bench 20 Oct: with the LAN
// PWA signing at the same time, steady internal free was 29-31 KB and the
// 24000 floor refused 6 of 13 Nostrich DMs at free=21-23 KB.
const uint32_t NIP46_HARD_FLOOR = 16000;   // was 24000 (pre mbedTLS-in-PSRAM)
const uint32_t NIP46_HEAP_FLOOR = 32000;   // was 40000
// True when at least one relay has acknowledged our REQ subscription with
// EOSE — this is the real "ready to handle bunker traffic" signal. Just
// having TCP up (wsInitialised) means the connection's open but the relay
// hasn't necessarily processed our subscribe yet. Showing "Bunker active"
// before this is misleading, and during the gap the second relay's TLS
// handshake jams the UI.
bool signerEoseReceived=false;
// millis() of last successful response to any NIP-46 client request.
// Used by the B indicator: green when we've talked to a client in the
// last 30s (truly ready / actively connected), amber otherwise. Captures
// both first-time connects AND silent reconnects (when a returning client
// skips 'connect' and just sends get_public_key to verify the bunker is
// alive). Goes back to amber if the device has been silent for 30s+,
// which is itself a useful "something's wrong" signal.
unsigned long bunkerLastClientResponseMs = 0;

// Activity counters for the bunker status screen. Reset on activate.
volatile uint32_t bunkerRequestCount = 0;  // every NIP-46 request received
volatile uint32_t bunkerSignedCount = 0;   // sign_event approvals (not auth)
int bunkerStatusSel = 0;                    // bunker status screen: 0 = Phone QR card, 1 = App QR card
// Transient banner shown on the bunker status screen when a remote pairing
// event occurs (slave minted, slave revoked) — so a physical holder always SEES
// remote control-plane actions. Set by the NIP-46 handlers; rendered + expired
// by dispBunkerStatus(). Not a PIN overlay, just an informational strip.
char     bunkerBannerText[40] = {0};
volatile unsigned long bunkerBannerUntilMs = 0;
void bunkerSetBanner(const char* msg){
  strncpy(bunkerBannerText, msg, sizeof(bunkerBannerText)-1);
  bunkerBannerText[sizeof(bunkerBannerText)-1]=0;
  bunkerBannerUntilMs = millis() + 4000;   // visible ~4s
}
char currentIP[20] = {0}; // our own IP string — only set when we know it's valid
char currentMdnsName[32] = {0}; // registered mDNS hostname
bool reconnecting = false; // true while cycling through saved networks after dropout
bool wsStarted=false, bootstrapDone=false;
int32_t nwcBalanceSats=-1; // -1 = unknown, >=0 = fetched
unsigned long nwcBalanceLastFetch=0;

// ── Outbox ─────────────────────────────────────────────────────────────────
#define OUTBOX_SIZE 4
// Was 1024, which SILENTLY TRUNCATED any larger relay message and sent broken
// JSON — strfry answered "bad msg: ...:1:1024: invalid unescaped character" and
// the KEY retried forever. A measured nip44_decrypt response is ~1456 bytes and
// signed events run larger, so 1024 was never enough for the DM path.
// 4 slots x 3072 = 12KB of static RAM, against ~107KB free at idle.
#define OUTBOX_MSG_MAX 3072          // baseline slot size (most relay messages)
#define OUTBOX_MSG_HARD_MAX (NIP46_BIG_SZ + 4096)   // a slot grows (PSRAM) up to this for a big signed event reply
#define OUTBOX_ID_MAX 72
struct OutboxEntry {
  // msg lives in PSRAM, not internal RAM. At 3072 bytes x 4 slots this would
  // be 12KB of BSS, and internal contiguous RAM is the scarce resource on this
  // board — the camera DMA needs ~34KB contiguous and measures 31-49KB free.
  // These are plain strings handed to sendTXT, never DMA targets, so PSRAM is
  // the correct home and costs nothing internal. Allocated once in
  // outboxInit(); falls back to internal RAM only if PSRAM is unavailable.
  char* msg = nullptr;
  size_t cap = 0;              // bytes allocated behind msg (7 Oct 2026: slots grow for big NIP-46 replies)
  char eventId[OUTBOX_ID_MAX];
  bool ws1ok=false, ws2ok=false, active=false;
  uint8_t retries=0;
  unsigned long lastSent=0;
  OutboxEntry(){ eventId[0]=0; }
};
OutboxEntry outbox[OUTBOX_SIZE];

// Must run once before any outboxAdd(). Safe to call twice.
void outboxInit(){
  for(int i=0;i<OUTBOX_SIZE;i++){
    if(outbox[i].msg) continue;
    outbox[i].msg = (char*)ps_malloc(OUTBOX_MSG_MAX);
    if(!outbox[i].msg) outbox[i].msg = (char*)malloc(OUTBOX_MSG_MAX);  // last resort
    if(outbox[i].msg){ outbox[i].msg[0] = 0; outbox[i].cap = OUTBOX_MSG_MAX; }
  }
  LOG_BOOT("[OUTBOX] %d slots x %u bytes\n", OUTBOX_SIZE, (unsigned)OUTBOX_MSG_MAX);
}
// Make slot i able to hold `need` bytes. Grows in PSRAM only (a big reply
// must never carve internal RAM); shrinks back to the baseline when a slot is
// reused for a small message so one 100 KB follow doesn't pin 100 KB forever.
static bool outboxFit(int i, size_t need){
  if(need <= OUTBOX_MSG_MAX){
    if(outbox[i].cap > OUTBOX_MSG_MAX){
      char* p = (char*)ps_malloc(OUTBOX_MSG_MAX);
      if(p){ free(outbox[i].msg); outbox[i].msg = p; outbox[i].cap = OUTBOX_MSG_MAX; }
    }
    return outbox[i].msg != nullptr;
  }
  if(outbox[i].cap >= need) return true;
  char* p = (char*)ps_malloc(need);
  if(!p){ LOG_NIP46("[OUTBOX] PSRAM alloc %u failed — message dropped\n", (unsigned)need); return false; }
  free(outbox[i].msg); outbox[i].msg = p; outbox[i].cap = need; p[0] = 0;
  return true;
}

void outboxAdd(const String& relay_msg, const String& event_id, bool skipRelay1 = false, bool skipRelay2 = false) {
  // NEVER queue a message we cannot hold whole. strncpy would cut it mid-token
  // and we would publish invalid JSON, which the relay rejects and we retry —
  // a silent loop that looks like a network fault. Fail loudly instead.
  outboxInit();   // idempotent; guarantees the buffers exist
  if(relay_msg.length() >= OUTBOX_MSG_HARD_MAX){
    LOG_NIP46("[OUTBOX] DROPPED oversized msg: %u bytes (max %u) id=%.16s\n",
              (unsigned)relay_msg.length(), (unsigned)OUTBOX_MSG_HARD_MAX, event_id.c_str());
    return;
  }
  // Find empty slot
  for(int i=0;i<OUTBOX_SIZE;i++){
    if(!outbox[i].active){
      if(!outboxFit(i, relay_msg.length()+1)) return;   // PSRAM exhausted — logged
      strlcpy(outbox[i].msg, relay_msg.c_str(), outbox[i].cap);
      strncpy(outbox[i].eventId, event_id.c_str(), OUTBOX_ID_MAX-1);
      outbox[i].eventId[OUTBOX_ID_MAX-1]=0;
      // Pre-mark "ok" for relays we shouldn't retry to. This is how
      // the outbox respects per-event relay routing — e.g. kind 10002
      // shouldn't go to nsec.app which only accepts 24133/24135.
      outbox[i].ws1ok=skipRelay1; outbox[i].ws2ok=skipRelay2;
      outbox[i].active=true; outbox[i].retries=0;
      outbox[i].lastSent=millis(); return;
    }
  }
  // No empty slot — shift and overwrite oldest. NOTE: entries own a heap
  // pointer now, so a plain struct copy would alias two slots onto the same
  // buffer and leak the other. Swap the pointers as we shift.
  for(int i=0;i<OUTBOX_SIZE-1;i++){
    char* keep = outbox[i].msg; size_t keepCap = outbox[i].cap;
    outbox[i] = outbox[i+1];      // copies the scalar fields (and the pointer + cap)
    outbox[i+1].msg = keep; outbox[i+1].cap = keepCap;   // hand the older buffer forward for reuse
  }
  if(!outboxFit(OUTBOX_SIZE-1, relay_msg.length()+1)) return;
  strlcpy(outbox[OUTBOX_SIZE-1].msg, relay_msg.c_str(), outbox[OUTBOX_SIZE-1].cap);
  strncpy(outbox[OUTBOX_SIZE-1].eventId, event_id.c_str(), OUTBOX_ID_MAX-1);
  outbox[OUTBOX_SIZE-1].eventId[OUTBOX_ID_MAX-1]=0;
  outbox[OUTBOX_SIZE-1].ws1ok=skipRelay1; outbox[OUTBOX_SIZE-1].ws2ok=skipRelay2;
  outbox[OUTBOX_SIZE-1].active=true; outbox[OUTBOX_SIZE-1].retries=0;
  outbox[OUTBOX_SIZE-1].lastSent=millis();
}
void outboxConfirm(const String& event_id, bool isWS2) {
  for(int i=0;i<OUTBOX_SIZE;i++){
    if(outbox[i].active && strcmp(outbox[i].eventId, event_id.c_str())==0){
      if(isWS2) outbox[i].ws2ok=true; else outbox[i].ws1ok=true;
      if(outbox[i].ws1ok||outbox[i].ws2ok) outbox[i].active=false;
      return;
    }
  }
}

// ── Relay state ────────────────────────────────────────────────────────────
// Retained only so any stray reference still compiles — the relay list above
// is the source of truth. Do not add new uses.
bool relay1Enabled=true, relay2Enabled=true;
int relaySelIdx=0;
Preferences relayPrefs;
// NVS layout: "n" = count, "u0".."u7" = host strings, "en" = enabled bitmask.
// A bitmask rather than per-entry bools keeps this to one extra key and makes
// the whole enabled-set a single atomic write.
void saveRelayPrefs(){
  relayPrefs.begin("relays",false);
  relayPrefs.putInt("n", relayCount);
  uint32_t mask = 0;
  char key[4];
  for(int i=0;i<relayCount;i++){
    snprintf(key,sizeof(key),"u%d",i);
    relayPrefs.putString(key, relayList[i].url);
    if(relayList[i].enabled) mask |= (1UL<<i);
  }
  relayPrefs.putUInt("en", mask);
  relayPrefs.end();
  LOG_BOOT("[RELAY] saved %d entries, mask=0x%02X\n", relayCount, (unsigned)mask);
}

void relaySeedDefaults(){
  relayCount = 0;
  for(int i=0;i<RELAY_DEFAULTS_N && i<RELAY_MAX;i++){
    strncpy(relayList[i].url, RELAY_DEFAULTS[i], RELAY_URL_MAX-1);
    relayList[i].url[RELAY_URL_MAX-1] = 0;
    relayList[i].enabled = true;
    relayCount++;
  }
}

void loadRelayPrefs(){
  relayPrefs.begin("relays",true);
  int n = relayPrefs.getInt("n", -1);
  if(n <= 0){
    // First boot on this scheme. Seed defaults, then carry over the OLD r1/r2
    // booleans if they exist so an upgrading device keeps whatever the user
    // had toggled rather than silently re-enabling everything.
    bool oldR1 = relayPrefs.getBool("r1", true);
    bool oldR2 = relayPrefs.getBool("r2", true);
    relayPrefs.end();
    relaySeedDefaults();
    if(relayCount > 0) relayList[0].enabled = oldR1;
    if(relayCount > 1) relayList[1].enabled = oldR2;
    saveRelayPrefs();
    LOG_BOOT("[RELAY] seeded %d defaults (migrated r1=%d r2=%d)\n",
             relayCount, oldR1, oldR2);
    return;
  }
  if(n > RELAY_MAX) n = RELAY_MAX;
  uint32_t mask = relayPrefs.getUInt("en", 0xFFFFFFFFUL);
  char key[4];
  relayCount = 0;
  for(int i=0;i<n;i++){
    snprintf(key,sizeof(key),"u%d",i);
    String u = relayPrefs.getString(key, "");
    if(u.length() == 0) continue;
    strncpy(relayList[relayCount].url, u.c_str(), RELAY_URL_MAX-1);
    relayList[relayCount].url[RELAY_URL_MAX-1] = 0;
    relayList[relayCount].enabled = (mask >> i) & 1UL;
    relayCount++;
  }
  relayPrefs.end();
  // Never leave the device with nothing to talk to.
  if(relayCount == 0){ relaySeedDefaults(); saveRelayPrefs(); }
  LOG_BOOT("[RELAY] loaded %d entries, %d enabled\n", relayCount, relayEnabledCount());
}
void outboxTick() {
  if(!wsInitialised&&!ws2Initialised) return;
  unsigned long now=millis();
  for(int i=0;i<OUTBOX_SIZE;i++){
    if(!outbox[i].active) continue;
    if(now-outbox[i].lastSent<5000) continue;
    if(outbox[i].retries>=5){outbox[i].active=false;continue;}
    // ws1 is the active bunker relay, ws2 the share/publish link. Both are
    // drawn from the enabled list now, so there is no per-socket toggle — if
    // nothing is enabled there is nowhere to send and we mark done rather
    // than retrying forever against a list the user emptied.
    bool anyEnabled = relayEnabledCount() > 0;
    if(!outbox[i].ws1ok && wsInitialised && anyEnabled) webSocket.sendTXT(outbox[i].msg);
    else if(!outbox[i].ws1ok && !anyEnabled) outbox[i].ws1ok=true;
    if(!outbox[i].ws2ok && ws2Initialised && anyEnabled) webSocket2.sendTXT(outbox[i].msg);
    else if(!outbox[i].ws2ok && !anyEnabled) outbox[i].ws2ok=true;
    outbox[i].lastSent=now; outbox[i].retries++;
  }
}
