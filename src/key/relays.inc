// key/relays.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Reading a nostrconnect link, relay connections and subscriptions.

// ── nostrconnect parser ────────────────────────────────────────────────────
static String urlDecode(const String& s){
  String r=""; int i=0;
  while(i<(int)s.length()){
    if(s[i]=='%'&&i+2<(int)s.length()){char h[3]={s[i+1],s[i+2],0};r+=(char)strtol(h,nullptr,16);i+=3;}
    else if(s[i]=='+'){r+=' ';i++;}
    else{r+=s[i];i++;}
  }
  return r;
}
// Smart-scan: a scanned npub (Nostr public key). We don't have on-device
// contacts storage for V1, so this just displays the key so the user can
// verify/read it (e.g. confirm a counterparty's npub). Pure display, no state
// change. BACK/ENTER dismisses.
void scanShowNpub(const char* npub){
  spr.fillSprite(C_BG);
  uiHeader("NOSTR KEY", C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_TEXT2);
  spr.drawString("Public key (npub):", 10, 40); fEnd();
  // Wrap the npub across lines in mono so it reads cleanly.
  String s = String(npub); s.trim();
  fSet(F_MONO); spr.setTextColor(C_FG);
  int y = 64; const int CPL = 24;
  for(int i=0; i<(int)s.length() && y < 180; i += CPL){
    spr.drawString(s.substring(i, i+CPL).c_str(), 10, y);
    y += 16;
  }
  fEnd();
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre("BACK to return", 120, 210); fEnd();
  DISP_LOCK(); spr.pushSprite(0,0); DISP_UNLOCK();
  drainButtonsAfterTransition();
  while(true){
    esp_task_wdt_reset(); delay(5);
    if(btn4.isPressed() || btn2.isPressed()) return;
  }
}

static bool ncRelayOurs(const char* url){
  if(!url || strncmp(url, "wss://", 6)) return false;
  String h = String(url + 6); while(h.endsWith("/")) h.remove(h.length() - 1);
  for(int i = 0; i < relayEnabledCount(); i++){ const char* r = relayEnabledAt(i); if(r && h.equalsIgnoreCase(r)) return true; }
  return false;
}
bool parseNostrConnect(const char* uri){
  String u=String(uri);
  if(!u.startsWith("nostrconnect://")) return false;
  int qmark=u.indexOf('?'); if(qmark<0) return false;
  String pubkey=u.substring(15,qmark); pubkey.trim();
  if(pubkey.length()!=64) return false;
  pubkey.toCharArray(ncSession.clientPubkey,65);
  String query=u.substring(qmark+1);
  ncSession.relay1[0]=ncSession.relay2[0]=ncSession.relay3[0]=ncSession.secret[0]=ncSession.name[0]=0;
  ncSession.active=ncSession.allowed=false;
  int relayCount=0;
  while(query.length()>0){
    int amp=query.indexOf('&');
    String param=(amp>=0)?query.substring(0,amp):query;
    if(amp>=0) query=query.substring(amp+1); else query="";
    int eq=param.indexOf('='); if(eq<0) continue;
    String key=param.substring(0,eq);
    String val=urlDecode(param.substring(eq+1));
    if(key=="secret"){ if(val.length() >= sizeof(ncSession.secret)) return false; val.toCharArray(ncSession.secret,sizeof(ncSession.secret)); }   // 11js: 64 fit; a longer one cut short would never match
    else if(key=="name"){   // 11jh: cleaned as BUNKER_MINT's name is
      uint8_t b[1 + chan::MINT_NAME_MAX]; const size_t l = val.length() > chan::MINT_NAME_MAX ? chan::MINT_NAME_MAX : val.length();
      b[0] = (uint8_t)l; memcpy(b + 1, val.c_str(), l); chan::parseMintName(b, 1 + l, ncSession.name);
    }
    else if(key=="relay"){
      if(val.length() >= sizeof(ncSession.relay1)) continue;   // 11js: cut short it would be another address
      if(relayCount==0) val.toCharArray(ncSession.relay1,sizeof(ncSession.relay1));
      else if(relayCount==1) val.toCharArray(ncSession.relay2,sizeof(ncSession.relay2));
      else if(relayCount==2) val.toCharArray(ncSession.relay3,sizeof(ncSession.relay3));
      relayCount++;
    }
  }
  // 11jh: the KEY holds one relay at a time. Of the relays the app listens on, use one the
  // KEY has too, so the app still reaches it after a reconnect.
  { const char* rs[3] = { ncSession.relay1, ncSession.relay2, ncSession.relay3 };
    for(int i = 0; i < 3; i++) if(ncRelayOurs(rs[i])){ if(i){ char t[128]; strlcpy(t, rs[i], sizeof t); strlcpy(ncSession.relay1, t, sizeof ncSession.relay1); } break; } }
  if(relayCount==0 || !ncSession.secret[0]) return false;   // nothing to answer on, or nothing to prove it with
  for(char* q = ncSession.secret; *q; q++) if((uint8_t)*q < 0x21 || (uint8_t)*q > 0x7E) return false;
  uint8_t c32[32]; if(!fromHex(ncSession.clientPubkey, c32, 32)) return false;
  char ph[65]; toHex(c32, 32, ph); memcpy(ncSession.clientPubkey, ph, 65);   // lower case, as the apps' own events have it
  if(!ncSession.name[0]) snprintf(ncSession.name, sizeof ncSession.name, "app-%.6s", ncSession.clientPubkey);
  return true;
}
// All callers pass char[128] buffers. Sources are ≤127-char relay strings
// today (ncSession.relayN filled via bounded toCharArray, or compile-time
// pool constants), but that safety lived in the callers, not here — a future
// caller with a longer source would overflow silently (SEC_1 finding 9
// class: unbounded strncpy/strcpy). Clamp explicitly.
#define WSS_URL_BUF 128
static void parseWssUrl(const char* url,char* host,char* path){
  const char* p=url;
  if(strncmp(p,"wss://",6)==0) p+=6;
  else if(strncmp(p,"ws://",5)==0) p+=5;
  const char* slash=strchr(p,'/');
  if(slash){
    size_t hl=(size_t)(slash-p);
    if(hl>=WSS_URL_BUF) hl=WSS_URL_BUF-1;
    memcpy(host,p,hl); host[hl]=0;
    strncpy(path,slash,WSS_URL_BUF-1); path[WSS_URL_BUF-1]=0;
  }else{
    strncpy(host,p,WSS_URL_BUF-1); host[WSS_URL_BUF-1]=0;
    strcpy(path,"/");
  }
}

// ── WebSocket ──────────────────────────────────────────────────────────────
void subscribeOnConnect(WebSocketsClient& ws,const char* subId){
  if(wallet.exists){
    char h[65]; toHex(wallet.pub,32,h);
    // Use since=now-60 to catch recent requests but ignore old cached ones
    time_t nowT; time(&nowT);
    long since=(nowT>1700000000L)?(long)nowT-60:0;
    // 11hf (#91): the Nostr key and every bunker key
    String req = String("[\"REQ\",\"") + subId + "\",{\"kinds\":[24133],\"#p\":[" + bkPFilter() + "],\"since\":" + since + "}]";
    (void)h;
    ws.sendTXT(req.c_str());
    LOG_WS("[WS] Subscribed since=%ld\n",since);
  }
}
// 11jh: the relay the request named is up: the owner's yes becomes the pairing and the
// answer. Once: a reconnect to the same relay sends nothing again.
static void ncAnswer(){
  if(!ncSession.allowed || !wallet.exists || !wallet.unlocked || !wsInitialised) return;
  ncSession.allowed = false;
  if(bpAcceptApp(ncSession.clientPubkey, ncSession.name, ncSession.secret, nullptr)){
    strlcpy(bunkerClientPubkey, ncSession.clientPubkey, sizeof bunkerClientPubkey);
    bunkerConnected = true;
  }
  mbedtls_platform_zeroize(ncSession.secret, sizeof ncSession.secret);
}

void wsEvent(WStype_t type,uint8_t* payload,size_t length){
  switch(type){
    case WStype_CONNECTED:
      wsInitialised=true; subscribeOnConnect(webSocket,"signer");
      _relayReconnectFails=0; _relayConnectedAt=millis();  // healthy — reset failover counter
      LOG_WS("[WS] Connected to relay 1. ncSession.active=%d\n", ncSession.active);
      if(ncSession.active){
        ncAnswer();
      } else {
        publishBootstrapEvents();  // only publish bootstrap on normal connection, not bunker
      }
      for(int i=0;i<OUTBOX_SIZE;i++)
        if(outbox[i].active&&!outbox[i].ws1ok&&relay1Enabled)
          webSocket.sendTXT(outbox[i].msg);
      break;
    case WStype_TEXT:{
      String msg=String((char*)payload);
      LOG_WS("[WS] RX: %s\n", msg.substring(0,120).c_str());
      if(msg.startsWith("[\"EVENT\"")){
        if(msg.indexOf("\"kind\":24133")>=0||msg.indexOf("\"kind\": 24133")>=0){
          if(!bunkerActive) break; // ignore NIP-46 requests when bunker is off
          wifiHoldAwake();         // a request is in: answer it at full speed
          // A stored request can arrive BEFORE the relay's EOSE, and a 130 KB
          // contact-list sign takes several seconds to receive and answer —
          // long enough for the 8 s "no EOSE" liveness check to declare the
          // relay dead mid-request (seen 7 Oct 2026: false failover to primal,
          // reply published twice). Traffic is proof of life: restart the clock.
          if(!signerEoseReceived && _relayConnectedAt) _relayConnectedAt = millis();
          pendingSocket=0;
          int idIdx=msg.indexOf("\"id\":\"");
          if(idIdx>=0){
            String evid=msg.substring(idIdx+6,idIdx+70);
            evid=evid.substring(0,evid.indexOf('"'));
            if(isDup(evid)) break;   // 23 Nov 2026 (#62 item 4): marked seen only after the signature check (processNip46Request)
          }
          // Process inline. Buttons stay responsive via core-1 polling
          // task; throughput stays good (vs queue's FIFO serialization).
          processNip46Request((char*)payload);
        }
      } else if(msg.startsWith("[\"EOSE\"")){
        // First EOSE = relay processed our REQ — we're really ready
        // for bunker traffic. wsInitialised was just TCP-up.
        signerEoseReceived=true;
        if(currentState==ST_WAITING_CORACLE) dispWaiting();
      } else if(msg.startsWith("[\"OK\"")){
        JsonDocument okDoc; deserializeJson(okDoc,msg);
        if(okDoc.is<JsonArray>()&&okDoc.size()>=3){
          String eid=okDoc[1]|""; bool accepted=okDoc[2]|false;
          String reason=okDoc.size()>=4?(okDoc[3]|""):"";
          // Three outcomes:
          //  1. accepted → drop from outbox (success)
          //  2. rejected with "rate-limited" → drop too (we shouldn't
          //     retry into a rate-limit cliff; better to fail loud)
          //  3. rejected with anything else (invalid, blocked, pow,
          //     duplicate, etc.) → also drop. The relay said no for a
          //     reason that won't change on retry. Retrying is just
          //     log spam and heap pressure.
          // The old code only dropped on accepted+rate-limited, which
          // meant permanent rejections ("invalid: bad event id" from
          // a leaked PWA pre-event-id) retried forever.
          outboxConfirm(eid,false);
          if(!accepted) LOG_WS("[OUTBOX] dropped %s: %s\n",
            eid.substring(0,12).c_str(), reason.c_str());
        }
      }
      break;
    }
    case WStype_DISCONNECTED:
      wsInitialised=false;
      // Single-active-relay failover. The lib will auto-retry the SAME relay on
      // its 5s interval; we only switch to a DIFFERENT relay after a few
      // consecutive failures, so a transient blip doesn't bounce us around.
      if(bunkerActive){
        _relayReconnectFails++;
        LOG_WS("[FAILOVER] relay[%d] disconnected (fail %d/%d)\n",
               activeRelayIdx, _relayReconnectFails, RELAY_FAILOVER_AFTER);
        if(_relayReconnectFails >= RELAY_FAILOVER_AFTER){
          relayFailover();
        }
      }
      break;
    case WStype_ERROR:
      // The patched WebSockets lib drains a frame above WEBSOCKETS_MAX_DATA_SIZE
      // and reports it here instead of dropping the socket (7 Oct 2026).
      LOG_WS("[WS] error: %s\n", payload ? (const char*)payload : "?");
      bunkerSetBanner("Request too large");
      break;
    default: break;
  }
}
// Share-flow publish confirmation: cipherShareRun registers the event id it's
// waiting on here; the OK handler below flips g_shareOkGot when the relay
// acknowledges that exact id. Lets the share wait for real delivery instead of
// a blind drain. Empty id = nothing waiting.
char g_shareWaitId[65] = {0};
volatile bool g_shareOkGot = false;
volatile bool g_shareOkAccepted = false;
// True while CIPHER's ephemeral share link owns ws2. The link exists ONLY to
// publish two events and hear their OKs — it must never become a NIP-46
// delivery channel: the game's blocking loop is pumping the socket, and
// processing a signing request from inside it is reentrancy into a context
// that can't host approval UX (and could auto-sign from mid-game). While set:
// no REQ on connect, and any 24133 that arrives anyway is dropped (clients
// retry; the link lives for seconds).
volatile bool g_cipherShareLink = false;

void wsEvent2(WStype_t type,uint8_t* payload,size_t length){
  switch(type){
    case WStype_CONNECTED:
      ws2Initialised=true;
      if(!g_cipherShareLink) subscribeOnConnect(webSocket2,"signer2");
      for(int i=0;i<OUTBOX_SIZE;i++)
        if(outbox[i].active&&!outbox[i].ws2ok&&relay2Enabled)
          webSocket2.sendTXT(outbox[i].msg);
      break;
    case WStype_TEXT:{
      String msg=String((char*)payload);
      LOG_WS("[WS] RX: %s\n", msg.substring(0,120).c_str());
      if(msg.startsWith("[\"EVENT\"")){
        pendingSocket=1; if(msg.indexOf("\"kind\":24133")>=0||msg.indexOf("\"kind\": 24133")>=0){
          wifiHoldAwake();   // request in on socket 2: answer it at full speed
          if(!bunkerActive || g_cipherShareLink) break;
          int idIdx=msg.indexOf("\"id\":\"");
          if(idIdx>=0){
            String evid=msg.substring(idIdx+6,idIdx+70);
            evid=evid.substring(0,evid.indexOf('"'));
            if(isDup(evid)) break;   // 23 Nov 2026 (#62 item 4): marked seen only after the signature check (processNip46Request)
          }
          // Process inline. See comment in wsEvent (relay 1 handler).
          processNip46Request((char*)payload);
        }
      } else if(msg.startsWith("[\"EOSE\"")){
        // Either relay's EOSE marks us "really ready". See note in wsEvent.
        signerEoseReceived=true;
      } else if(msg.startsWith("[\"OK\"")){
        JsonDocument okDoc; deserializeJson(okDoc,msg);
        if(okDoc.is<JsonArray>()&&okDoc.size()>=3){
          String eid=okDoc[1]|""; bool accepted=okDoc[2]|false;
          String reason=okDoc.size()>=4?(okDoc[3]|""):"";
          // Drop on any OK response — see wsEvent (relay 1) comment.
          outboxConfirm(eid,true);
          if(g_shareWaitId[0] && eid == g_shareWaitId){
            g_shareOkGot = true; g_shareOkAccepted = accepted;
            LOG_WS("[SHARE] relay OK %s accepted=%d\n", eid.substring(0,12).c_str(), accepted);
          }
          if(!accepted) LOG_WS("[OUTBOX] dropped %s: %s\n",
            eid.substring(0,12).c_str(), reason.c_str());
        }
      }
      break;
    }
    case WStype_DISCONNECTED: ws2Initialised=false; break;
    case WStype_ERROR:
      // Includes the patched library's "frame too large" drain (the socket
      // survives; the request inside it is unanswerable because its id is
      // inside the ciphertext we never received).
      LOG_WS("[WS2] error: %s\n", payload ? (const char*)payload : "?");
      break;
    default: break;
  }
}

// Resolve the relay URL for a given pool index. Prefer the session's relay
// list (from the bunker URI the client paired with) when a session is active,
// since those are guaranteed to be relays the client publishes to. Fall back
// to the built-in pool otherwise.
static const char* bunkerRelayForIdx(int idx){
  if(ncSession.active){
    const char* r[3] = { ncSession.relay1, ncSession.relay2, ncSession.relay3 };
    if(idx>=0 && idx<3 && strlen(r[idx])>0) return r[idx];
  }
  return relayEnabledAt(idx);   // enabled entries of the one relay list
  return nullptr;
}
static int bunkerRelayPoolSize(){
  if(ncSession.active){
    int n=0;
    if(strlen(ncSession.relay1)>0) n++;
    if(strlen(ncSession.relay2)>0) n++;
    if(strlen(ncSession.relay3)>0) n++;
    if(n>0) return n;
  }
  return relayEnabledCount();
}

// Connect the single active relay (webSocket only). We hold ONE TLS session at
// a time — webSocket2 is intentionally NOT brought up in bunker mode anymore.
void connectActiveRelay(){
  if(!wifiConnected) return;
  const char* url = bunkerRelayForIdx(activeRelayIdx);
  if(!url){ activeRelayIdx=0; url=bunkerRelayForIdx(0); if(!url) return; }
  char host[128]={0},path[128]={0};
  if(strncmp(url,"ws",2)==0) parseWssUrl(url,host,path);
  else { strncpy(host,url,sizeof(host)-1); strcpy(path,"/"); }
  LOG_WS("[FAILOVER] connecting active relay[%d] = %s\n", activeRelayIdx, host);
  webSocket.onEvent(wsEvent);
  tlsReserveDrop("relay connect");   // 2 Nov 2026: no-op unless the block is held
  webSocket.beginSSL(host,443,path);
  // The lib auto-reconnects to the SAME host on this interval. Failover to a
  // DIFFERENT relay is driven by relayFailover() after RELAY_FAILOVER_AFTER
  // consecutive failures.
  webSocket.setReconnectInterval(5000);
  // Pong timeout raised 3s -> 10s, misses 2 -> 3.
  // processNip46Request runs INLINE from the WStype_TEXT callback, and one
  // webSocket.loop() call dispatches every frame already buffered. A burst of
  // requests therefore runs several 200-500ms decrypts back to back without
  // returning to the library, so an arriving pong sits unread. At a 3s timeout
  // and 2 misses, ~4s of decrypt backlog was enough to drop the relay link.
  // An incoming CALL is exactly that shape: offer plus ICE candidates landing
  // together, each costing a full NIP-44 decrypt. 10s x 3 tolerates the burst.
  // Cost: a genuinely dead link takes ~30s to notice instead of ~6s, which
  // relayFailover() then handles as before.
  // 20 Oct 2026: 10s x 3 -> 15s x 3 (ping every 20s). A Nostrich bulk DM run
  // queues ~4 requests at the relay, each ~2.8 s on the G0, so a pong landed
  // behind them read ~11 s late. Combined with the lib carrying the miss count
  // across reconnects (fixed in WebSocketsClient_Generic-Impl.h), every
  // reconnect died at ~12.7 s. Dead-link detection is now ~45 s worst case.
  webSocket.enableHeartbeat(20000,15000,3);
}

// Advance to the next relay in the pool and reconnect. Called when the active
// relay has failed repeatedly. Fully tears down the current TLS session first
// (frees its internal-SRAM buffers) before opening the next — this is the
// whole point: never hold two sessions at once.
void relayFailover(){
  if(!bunkerActive) return;
  webSocket.disconnect();       // free the current TLS session's buffers
  wsInitialised=false;
  signerEoseReceived=false;     // new relay must re-confirm subscription with its own EOSE
  _relayConnectedAt=0;          // EOSE-liveness window restarts when the new relay connects
  int n = bunkerRelayPoolSize();
  activeRelayIdx = (activeRelayIdx + 1) % n;
  _relayReconnectFails = 0;
  LOG_WS("[FAILOVER] switching to relay[%d] (free heap=%u)\n",
         activeRelayIdx, ESP.getFreeHeap());
  connectActiveRelay();
}

void initWS(){
  if(!wifiConnected) return;
  if(!wsInitialised&&relay1Enabled){
    activeRelayIdx = 0;
    _relayReconnectFails = 0;
    connectActiveRelay();
  }
  wsStarted=true;
}

// Single-active-relay design: relay 2 is NEVER brought up alongside relay 1
// anymore (that dual-TLS setup caused the ~27KB-heap / SE 6D00 / reboot
// cascade). This is now a no-op kept only so existing callers compile.
void connectRelay2IfNeeded(){
  // intentionally empty — failover handles relay redundancy with ONE session.
}

// ── Camera ────────────────────────────────────────────────────────────────
bool cameraRunning=false, cameraHwReady=false;
// ── Camera DMA block reserve (21 Oct 2026) ──────────────────────────────────
// The cold esp_camera_init() needs one contiguous ~34 KB block of internal
// RAM for its DMA buffers. In WiFi mode nothing claims that block until the
// first scan, and by then WiFi's connect-time churn has usually cut the free
// space into pieces: bench 21 Oct, two boots of the same build, 77 KB free on
// both, largest block 36,852 on one and 32,756 on the other ("start blocked").
// So the block is taken at boot, before WiFi starts, while internal RAM is
// still one piece, and handed back to the allocator in cameraStart() just
// before the init that needs it. cameraRelease() re-takes it after deinit so
// a second cold init in the same session is protected too. WiFi never needed
// it: the TLS library is in PSRAM since 20 Oct and the bunker handshake was
// proven at 31.7 KB contiguous before that; ensureContigForTLS() lets the
// reserve go if it ever does.
static void*  g_camReserve = nullptr;
// 2 Nov 2026: the vault link keeps the camera's block. With mbedTLS in PSRAM a
// TLS link does not need it, and releasing it let the link's allocations break
// it up (camera "start blocked" at 26,612). The bunker still releases it: its
// NIP-46 decrypt budget needs that heap for the whole session.
static bool   g_tlsKeepCamReserve = false;
static const size_t CAM_RESERVE_BYTES = 36 * 1024;
static void camReserveTake(const char* why){
  if(g_camReserve) return;
  g_camReserve = heap_caps_malloc(CAM_RESERVE_BYTES, MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA | MALLOC_CAP_8BIT);
  if(!g_camReserve){
    // 2 Nov 2026: after a release the block can come back 12 bytes short of
    // 36 KB (36,852) and was left unheld. Hold what is there if it still meets
    // the camera's 34,000 gate.
    size_t big = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA | MALLOC_CAP_8BIT);
    if(big >= CAM_CONTIG_NEED) g_camReserve = heap_caps_malloc(big, MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA | MALLOC_CAP_8BIT);
  }
  LOG_CAM("[CAM] reserve %s: %s (largest internal now %u)\n", why, g_camReserve ? "held" : "NOT available",
          (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}
static void camReserveRelease(const char* why){
  if(!g_camReserve) return;
  free(g_camReserve); g_camReserve = nullptr;
  LOG_CAM("[CAM] reserve released (%s): largest internal now %u\n", why,
          (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}
// Bench 2 Nov 2026 (vault relay): the comment above was wrong about TLS in
// the builds on the prebuilt core (favilla_key, _fido): the favilla_key_pm core
// (which _release and _rftest extend) is rebuilt with CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC. On the
// prebuilt core mbedTLS took its 16 KB record buffers from internal RAM and the
// handshake failed with -0x7F00 at ~59 KB internal free and 6 MB PSRAM free.
// tlsAllocInit() (setup) now moves its large allocations to PSRAM at run time.
void tlsReserveDrop(const char* why){ camReserveRelease(why); }
unsigned long lastCameraStopMs=0;   // when cameraStop last ran (re-entry dwell guard)
// V22: when the camera is left RESIDENT (warm) on return to the menu so repeat
// scans don't deinit/realloc (the AUTO/NETWORK fragmentation fix), this marks
// when it went idle. loop() stops the warm camera after CAM_WARM_IDLE_MS so it
// doesn't hold ~35KB internal RAM when the user has navigated away. 0 = not warm-idle.
static unsigned long camWarmIdleStart=0;
#define CAM_WARM_IDLE_MS 8000
static bool scanStoppedWifi=false; // V21.1: true while a device scan has WiFi stopped
static int  scanWifiRestoreMode=-1; // V21.1 FixA: effectiveMode captured at teardown, so the scan-exit restore rebuilds the SAME mode (STA vs AP)
// V21.1: number of live MJPEG streamTask instances using the camera framebuffer
// on a separate FreeRTOS task. cameraStop() must NOT esp_camera_deinit() while
// this is > 0, or the running stream task crashes on a freed driver. The QR
// task and dispPreview run on the main loop (same context as cameraStop) so
// they are never concurrent with it; only streamTask is.
static volatile int streamTaskRunning=0;
// V21.1: tracks whether the OV2640 has been powered up + reset-released via
// the TCA9554 expander. Set true once at boot in cameraPreInit while heap is
// healthy; cameraStart() then skips the expander I2C call (which would fail
// under the low free-heap present after WiFi/WebSocket come up).
static bool cameraPowered=false;
// ── Camera power via TCA9554 expander (V1.1) ────────────────────────────────
// The OV2640 RES/PWDN are on the I2C expander, not GPIOs. Must release the
// camera from reset/power-down BEFORE esp_camera_init(). Uses I2C_LOCK to
// stay clean against battery/haptic/ATECC traffic on the shared main bus.
static bool tca9554Write(uint8_t reg, uint8_t val){
  Wire.beginTransmission(TCA9554_ADDR);
  Wire.write(reg); Wire.write(val);
  return Wire.endTransmission()==0;
}
// V21.1 DIAG ([TCADIAG], strip before ship): read one TCA9554 register.
// Returns true on success; *val holds the register byte. Lets the scan-time
// diagnostic verify the expander's ACTUAL state (input port 0x00 reflects the
// real RES/PWDN pin levels) rather than trusting the boot-latched assumption.
static bool tca9554Read(uint8_t reg, uint8_t* val){
  Wire.beginTransmission(TCA9554_ADDR);
  Wire.write(reg);
  // V21.1 FIX: end the address-write phase with a STOP (true), not a
  // repeated-start (false). The repeated-start form left the ESP32 Wire
  // peripheral (core 3.3.8) in a state that NACK'd the NEXT write to this
  // device — which is exactly why a read-before-write (scan path) failed
  // while a bare write (boot path) succeeded. Proven by [TCADIAG]:
  // boot=LATCHED (no preceding read), scan=NOT-LATCHED (read precedes write).
  if(Wire.endTransmission(true)!=0) return false;
  // 3-arg requestFrom with explicit sendStop=true guarantees a STOP after the
  // read so the bus is fully idle before any following transaction.
  if(Wire.requestFrom((uint16_t)TCA9554_ADDR, (uint8_t)1, true)!=1) return false;
  *val = Wire.read();
  return true;
}
// Bring the OV2640 up in the datasheet-correct order for a GATED power rail:
//   1. Safe state: RES low (in reset), PWDN high (powered down), EN low (rail off).
//   2. Make P0/P1/P2 outputs.
//   3. Enable the rail (EN high). Wait for the 2.8V/1.2V rails to settle.
//   4. PWDN low (wake) — only meaningful now that the rail is up. Datasheet:
//      >1ms after power stable; XVCLK (20MHz) is already free-running here.
//   5. RES high (release reset). Datasheet HW-reset settling <1ms; give ~20ms
//      before any SCCB access.
// Returns false if the expander doesn't ack (camera then fails init defensively).
//
// Why EN-before-PWDN-before-RES: releasing PWDN or RES while the rail is still
// off floats the sensor's I/O against an unpowered core; releasing RES before
// the rail+PWDN are settled can latch the sensor into a bad state that only a
// clean re-reset clears. The rail is the outermost gate, so it comes up first
// and drops last (see cameraPowerDown).
static bool cameraPowerUp(){
  I2C_LOCK();
  // Safe start: RES low (held in reset), PWDN high (down), EN low (rail off).
  // Everything not a camera line stays high (its input-mode default).
  uint8_t out = (uint8_t)(0xFF & ~TCA_P0_CAM_RES & ~TCA_P2_CAM_EN); // RES=0, EN=0, PWDN=1
  bool w0 = tca9554Write(TCA9554_REG_OUTPUT, out);
  // P0,P1,P2 = outputs; rest stay inputs.
  bool wc = tca9554Write(TCA9554_REG_CONFIG, TCA_CFG_CAM_OUT);
  // V21.1 PROBE ([TCADIAG], strip before ship): read CONFIG back IMMEDIATELY,
  // same lock, no intervening bus traffic. cfgWant readback -> chip latches;
  // 0xFF -> chip not holding writes = hardware (reset strap / wiring).
  uint8_t cfgImm = 0xAA; bool rImm = tca9554Read(TCA9554_REG_CONFIG, &cfgImm);
  LOG_CAM("[TCADIAG] powerUp writes: out_ack=%d cfg_ack=%d | immediate cfg readback rd=%d cfg=0x%02X want=0x%02X %s\n",
    (int)w0,(int)wc,(int)rImm,cfgImm,TCA_CFG_CAM_OUT,
    (rImm && cfgImm==TCA_CFG_CAM_OUT) ? "LATCHED" : "NOT-LATCHED");
  bool ok = w0 && wc;

  // 3. Rail on. The OV2640 core (1.2V) + analog (2.8V) come up here; give them
  //    time to settle before releasing PWDN. 10ms is generous for the LDO/switch.
  out |= TCA_P2_CAM_EN;                              // EN high: rail on
  ok = ok && tca9554Write(TCA9554_REG_OUTPUT, out);
  delay(10);                                         // rail settle (was implicit before)

  // 4. Wake: PWDN low. Datasheet requires XVCLK present + >1ms after power stable.
  out &= ~TCA_P1_CAM_PWRDN;
  ok = ok && tca9554Write(TCA9554_REG_OUTPUT, out);
  delay(5);                                          // >1ms after power stable

  // 5. Release reset: RES high. HW-reset settling <1ms; wait ~20ms before SCCB.
  out |= TCA_P0_CAM_RES;
  ok = ok && tca9554Write(TCA9554_REG_OUTPUT, out);
  delay(50);                                         // ~20ms spec; 50ms covers a
                                                     // marginal switched-rail pull-up
                                                     // ramp seen on resume (SCCB
                                                     // reg:0xff timeout). Was 25.
  I2C_UNLOCK();
  if(ok) cameraPowered=true;   // V21.1: remember it's released/powered
  return ok;
}
// Put OV2640 back into power-down AND cut its rail to save current when the
// camera isn't in use. Reverse of the bring-up order: assert PWDN (and hold RES
// low) first so the sensor stops driving the DVP bus while still powered, THEN
// drop the rail. Dropping the rail is the big current win the dedicated CAM_EN
// switch was added for (~40mA idle -> ~0 when the rail is off).
static void camBusRefresh();   // fwd: defined below (main-bus recovery)
static void cameraPowerDown(){
  I2C_LOCK();
  // Step 1: RES low (into reset) + PWDN high (down), rail still ON. This quiesces
  // the DVP outputs before we remove power.
  uint8_t out = (uint8_t)((0xFF & ~TCA_P0_CAM_RES) | TCA_P1_CAM_PWRDN); // RES=0,PWDN=1,EN=1
  bool w1 = tca9554Write(TCA9554_REG_OUTPUT, out);
  delayMicroseconds(200);
  // Step 2: rail OFF (EN low). Keep RES low / PWDN high on the (now unpowered)
  // pins so nothing floats high into the dead core.
  out &= ~TCA_P2_CAM_EN;
  bool w2 = tca9554Write(TCA9554_REG_OUTPUT, out);
  // 18 Sep 2026: VERIFY the rail is actually off. CAM_EN was measured at 1.8V
  // (TCA driving P2 HIGH) during deep sleep with both FPCs unplugged — the
  // SCCB pull-ups on the switched VDD_2.8V rail then burn ~2 mA for the whole
  // sleep. These writes were unchecked, so a failed/ignored write was silent.
  // Read back OUTPUT + CONFIG; if EN is still high or P2 is not an output,
  // re-assert the config, retry the write (with a bus recovery between tries),
  // and log whatever we end with so the sleep path can never leave it dark.
  uint8_t rb_out = 0xFF, rb_cfg = 0xFF; bool r_ok = false;
  for (int attempt = 0; attempt < 3; attempt++) {
    bool ro = tca9554Read(TCA9554_REG_OUTPUT, &rb_out);
    bool rc = tca9554Read(TCA9554_REG_CONFIG, &rb_cfg);
    r_ok = ro && rc;
    bool enHigh   = (rb_out & TCA_P2_CAM_EN) != 0;
    bool p2Input  = (rb_cfg & TCA_P2_CAM_EN) != 0;   // config bit 1 = input
    if (r_ok && !enHigh && !p2Input) break;          // rail genuinely off
    LOG_CAM("[TCADIAG] powerDown attempt %d: w1=%d w2=%d rb_ok=%d out=0x%02X cfg=0x%02X -> %s%s, retrying\n",
            attempt, (int)w1, (int)w2, (int)r_ok, rb_out, rb_cfg,
            enHigh ? "EN-HIGH " : "", p2Input ? "P2-INPUT" : "");
    camBusRefresh();                                  // main-bus recovery (Wire 6/5)
    tca9554Write(TCA9554_REG_CONFIG, TCA_CFG_CAM_OUT);   // P0..P2 outputs again
    w2 = tca9554Write(TCA9554_REG_OUTPUT, out);
    delay(2);
  }
  LOG_CAM("[TCADIAG] powerDown final: out=0x%02X cfg=0x%02X %s\n", rb_out, rb_cfg,
          ((rb_out & TCA_P2_CAM_EN) == 0 && (rb_cfg & TCA_P2_CAM_EN) == 0) ? "RAIL OFF" : "RAIL STILL ON !!");
  I2C_UNLOCK();
  cameraPowered=false;
}
// Force the OV2640 into the off state from a COLD boot (e.g. WiFi-mode boot,
// where cameraPreInit/cameraPowerUp never ran). At the TCA9554 power-on default
// P0/P1/P2 are inputs (high-Z): PWDN floats (reads "awake") AND, on the new
// board, EN floats too — so the rail's enable is undefined. This drives all
// three: EN low (rail off), PWDN high (down), RES low (in reset), and sets them
// as outputs so those levels actually hold. Cheap (two register writes), no full
// camera/driver init, so it does not reintroduce the pre-WiFi cameraPreInit()
// boot regression.
static void cameraHoldOff(){
  I2C_LOCK();
  // EN low (rail off), PWDN high (down), RES low (reset). Non-camera bits high.
  uint8_t out = (uint8_t)((0xFF & ~TCA_P0_CAM_RES & ~TCA_P2_CAM_EN) | TCA_P1_CAM_PWRDN);
  bool w1 = tca9554Write(TCA9554_REG_OUTPUT, out);
  // Make P0,P1,P2 outputs (0=output); rest stay inputs. Without this the OUTPUT
  // write above does nothing because the pins default to inputs.
  bool w2 = tca9554Write(TCA9554_REG_CONFIG, TCA_CFG_CAM_OUT);
  I2C_UNLOCK();
  LOG_CAM("[CAM] holdOff (WiFi mode) — rail OFF + PWDN asserted, out_ack=%d cfg_ack=%d\n",(int)w1,(int)w2);
  cameraPowered=false;
}
