// key/web_pages.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The web pages and files the KEY serves to a phone on the local network.

void handleRoot(){
  // 9 Oct 2026 -- REVALIDATE, DON'T RE-SEND. This used to send no-store plus
  // an ETag it never checked, so every launch of the app pulled the whole
  // ~450 KB gzip blob through camServerTask (one connection at a time) --
  // the transfer most likely to stall on a busy 2.4 GHz channel.
  //
  // Now: "no-cache" (the browser MAY keep a copy but MUST ask before using
  // it) + an ETag derived from PWA_BUILD_ID (the content hash stamped by
  // gen_pwa_data.py -- the old gzip-LENGTH tag could collide between two
  // builds of the same size). If the browser already holds this exact build
  // it sends If-None-Match and gets a body-less 304: a few hundred bytes.
  // A new firmware = new PWA_BUILD_ID = new ETag = full download, once.
  // The PWA's own /api/info build check and pwaForceUpdate (?v=) remain the
  // backstop if an iOS home-screen snapshot ever misbehaves.
  //
  // REQUIRES "If-None-Match" in the collectHeaders() list (route block) --
  // WebServer silently drops any header not listed, and without it this
  // handler can never see a match and simply behaves as before (always 200).
  static char etagBuf[32];
  if (!etagBuf[0]) snprintf(etagBuf, sizeof(etagBuf), "\"pwa-%s\"", PWA_BUILD_ID);
  // 16 Oct 2026 -- PAINT FIRST, ASK LATER. "no-cache" made every launch of the
  // installed app wait for this device to answer the conditional GET before
  // the browser would paint anything: a KEY that is slow to be found on the
  // LAN (modem sleep, expired mDNS/ARP caches on the phone) showed as a blank
  // white screen for seconds. With a long max-age the browser paints its
  // cached shell at once, with no network, and the shell's own boot screen
  // ("Waking the KEY") takes over until /api/link answers. Updates: the PWA
  // compares its data-pwa-build stamp with /api/info "pwa" on every launch;
  // on a mismatch it refreshes the cached shell with fetch('/', {cache:
  // 'reload'}) and offers a reload. The ETag/304 path below still serves an
  // explicit browser refresh (Cache-Control: max-age=0 request) cheaply.
  // Set PWA_SHELL_LONG_CACHE 0 to go back to revalidate-every-launch.
  //
  // 19 Oct 2026 (review N24): one day, not one year. The shell comes over
  // plain http from an address any device on a network can hold, so a page
  // the browser cached from the wrong device used to stay for a year: the
  // poisoned copy never asked the real KEY again. A day keeps the paint-first
  // launch for daily use and bounds how long a bad copy can live once the
  // phone is back with its KEY. The PWA also refreshes its shell only on a
  // build id from a SEALED reply (/api/status), never the open /api/info.
#ifndef PWA_SHELL_LONG_CACHE
#define PWA_SHELL_LONG_CACHE 1
#endif
#ifndef PWA_SHELL_MAX_AGE
#define PWA_SHELL_MAX_AGE "86400"
#endif
  httpIo.sendHeader("Cache-Control", PWA_SHELL_LONG_CACHE ? "max-age=" PWA_SHELL_MAX_AGE : "no-cache");
  httpIo.sendHeader("ETag", etagBuf);
  httpIo.sendHeader("Access-Control-Allow-Origin","*");
  httpIo.sendHeader("Access-Control-Allow-Private-Network","true");
  if (httpIo.hasHeader("If-None-Match")) {
    String inm = httpIo.header("If-None-Match");
    if (inm.indexOf(etagBuf) >= 0) {        // also matches a W/"..." weak form
      httpReqMark("/ (PWA 304)");
      httpIo.send(304);
      return;
    }
  }
  httpReqMark("/ (PWA blob 200)");
  g_bigSendUntil = millis() + 90000UL; wifiApplyPs(true);   // radio awake for the whole shell (bench 3 Nov)
  pwrBoostHold(30000);   // 3 Nov 2026: 850 KB took 9.2 s at 80 MHz (the 10 s send limit is close); full speed for the copy + TCP work
  httpIo.sendHeader("Content-Encoding","gzip");
  { NetworkClient c = camServer.client(); pwaGrowSend(c); }   // 8z: 11 segments in flight, not 4
  g_shellLen = PWA_HTML_GZ_LEN; g_shellSent = 0; g_shellEndAt = 0; g_shellStartAt = millis() | 1;   // 11ew: the pairing page shows the download
  bigSendP(200,"text/html",(const uint8_t*)PWA_HTML_GZ,PWA_HTML_GZ_LEN,"PWA shell",&g_shellSent);
  g_shellEndAt = millis() | 1;
  g_bigSendUntil = 0; pwrHoldEnd();
}

// SEC_2: serve the vendored zxing QR-decoder wasm. The PWA's
// setZXingModuleOverrides() points zxing's locateFile() at this route instead
// of a CDN (the library ships a hardcoded fastly.jsdelivr.net fallback we must
// override). This binary is part of the signed app image, so secure boot
// authenticates it; the sha256 self-check (run once, then cached) catches a
// flash fault before we'd serve a corrupt decoder to the seed/PSBT scanner.
void handleZxingWasm(){
  static int zxingVerified = 0;  // 0 = unchecked, 1 = ok, -1 = failed
  if (zxingVerified == 0) {
    uint8_t dig[32];
    mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, (const uint8_t*)ZXING_WASM, ZXING_WASM_LEN);
    mbedtls_sha256_finish(&ctx, dig); mbedtls_sha256_free(&ctx);
    char hex[65];
    for (int i=0;i<32;i++) snprintf(hex+i*2,3,"%02x",dig[i]);
    zxingVerified = (strcmp(hex, ZXING_WASM_SHA256)==0) ? 1 : -1;
    if (zxingVerified==-1) LOG_BOOT("[ZXING] wasm sha256 MISMATCH — refusing to serve\n");
  }
  if (zxingVerified != 1) { httpIo.send(500,"text/plain","wasm integrity check failed"); return; }

  httpIo.sendHeader("Cache-Control","public, max-age=31536000, immutable");
  httpIo.sendHeader("Access-Control-Allow-Origin","*");
  httpIo.sendHeader("Access-Control-Allow-Private-Network","true");
  { NetworkClient c = camServer.client(); pwaGrowSend(c); }   // 8z: the same wider window
  bigSendP(200,"application/wasm",(const uint8_t*)ZXING_WASM,ZXING_WASM_LEN,"zxing wasm");
}
// ── Remote QR scan API ────────────────────────────────────────────────────
// PWA requests a scan → device enters camera mode → PWA polls for result
volatile bool scanApiPending = false;

// ── PWA hello (guided LOCAL pairing) ───────────────────────────────────────
// The PWA POSTs /api/pwa-hello as soon as it loads. We do NOT infer this from
// a GET / — a refresh is indistinguishable from a first open, an installed
// home-screen app may serve from cache and never touch us, and a favicon or
// probe hit looks the same. An explicit hello also carries whether the phone
// is already paired, which decides what we put on screen.
volatile uint32_t pwaHelloAt     = 0;      // millis() of the last hello, 0 = none
volatile bool     pwaHelloPaired = false;  // phone says it already has a pairing
static char scanApiResult[512] = {0};
static volatile bool scanApiReady = false;

void handleApiScanStart(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  if(scanApiPending){fsec::apiSend(409,"{\"error\":\"Scan in progress\"}");return;}
  if(iosSignPending||pendingAutoSign||iosSigPending){fsec::apiSend(409,"{\"error\":\"Device busy\"}");return;}
  LOG_SIG("[scan] scan API triggered\n");
  scanApiPending=true; scanApiReady=false; scanApiResult[0]=0;
  fsec::apiSend(202,"{\"status\":\"scanning\"}");
}

void handleApiScanResult(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  if(scanApiReady){
    String resp=String("{\"status\":\"done\",\"data\":\"")+String(scanApiResult)+"\"}";
    scanApiReady=false; scanApiPending=false; scanApiResult[0]=0;
    fsec::apiSend(200,resp); return;
  }
  if(!scanApiPending){fsec::apiSend(200,"{\"status\":\"idle\"}");return;}
  fsec::apiSend(200,"{\"status\":\"scanning\"}");
}

void apiServerBegin_register(){
  apiOn("/api/info",HTTP_GET,handleApiInfo);
  apiOn("/api/link",HTTP_GET,handleApiLink);   // PWA link heartbeat; unauthenticated, not activity (/api/ping is the sealed diagnostic)
  apiOn("/api/ping",HTTP_GET,handleApiPing);
  // /api/btc/* removed 11 Sep 2026 — no Bitcoin surface over the network.
  // /api/pair + /api/pair/confirm REMOVED: pairing is now two-way QR scan on the
  // device (Settings → Pair). The phone is enrolled on-device; it then connects
  // via /api/session (reconnect), which is all that's needed. No network pairing
  // endpoint exists — nothing for a LAN attacker to hit.
  apiOn("/api/session",HTTP_POST,fsec::handleApiSession);
  apiOn("/api/session",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/pair/sas",HTTP_GET,fsec::handleApiPairSas);   // Option B: unauthenticated by design (see handler)
  apiOn("/api/pair/sas",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/unpair",HTTP_POST,handleApiUnpair);
  apiOn("/api/sign",HTTP_POST,handleApiSign);
  apiOn("/api/sign-hash",HTTP_POST,handleApiSignHash);
  apiOn("/api/sign-hash",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/nip44/decrypt",HTTP_POST,handleApiNip44Decrypt);
  apiOn("/api/nip44/decrypt",HTTP_OPTIONS,handleApiOptions);
  // Alias — PWA uses /api/nip-decrypt because the handler auto-detects
  // NIP-04 vs NIP-44 by ciphertext format, not just NIP-44.
  apiOn("/api/nip-decrypt",HTTP_POST,handleApiNip44Decrypt);
  apiOn("/api/nip-decrypt",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/nip44/encrypt",HTTP_POST,handleApiNip44Encrypt);
  apiOn("/api/nip44/encrypt",HTTP_OPTIONS,handleApiOptions);
  // Legacy NIP-04 encrypt (for sending kind:4 DMs to clients that don't support NIP-17)
  apiOn("/api/nip04/encrypt",HTTP_POST,handleApiNip04Encrypt);
  apiOn("/api/nip04/encrypt",HTTP_OPTIONS,handleApiOptions);
  // NIP-17 combined seal builder — encrypt + sign in one async pass
  apiOn("/api/nip17/seal-build",HTTP_POST,handleApiNip17SealBuild);
  apiOn("/api/nip17/seal-build",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/nip17/seal-build/result",HTTP_GET,handleApiNip17SealBuildResult);
  apiOn("/api/nip17/seal-build/result",HTTP_OPTIONS,handleApiOptions);
  // NIP-17 combined wrap decrypter — outer + inner decrypt in one async pass
  apiOn("/api/nip17/wrap-decrypt",HTTP_POST,handleApiNip17WrapDecrypt);
  apiOn("/api/nip17/wrap-decrypt",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/nip17/wrap-decrypt/result",HTTP_GET,handleApiNip17WrapDecryptResult);
  apiOn("/api/nip17/wrap-decrypt/result",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/sig",HTTP_POST,handleApiSigDirect);
  apiOn("/api/sig/result",HTTP_GET,handleApiSigResult);
  apiOn("/api/sig",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/sig/result",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/sign/result",HTTP_GET,handleApiSignResult);
  apiOn("/api/status",HTTP_GET,handleApiStatus);
  apiOn("/api/bunker-url",HTTP_GET,handleApiBunkerUrl);
  apiOn("/api/bunker-url",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/bunker/mint",HTTP_POST,handleApiBunkerMint);          // 5 Oct 2026: pairings from the PWA
  apiOn("/api/bunker/mint",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/bunker/pairings",HTTP_GET,handleApiBunkerPairings);
  apiOn("/api/bunker/pairings",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/bunker/revoke",HTTP_POST,handleApiBunkerRevoke);
  apiOn("/api/bunker/revoke",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/bunker/dms",HTTP_POST,handleApiBunkerDms);           // 11hx
  apiOn("/api/bunker/cancel",HTTP_POST,handleApiBunkerCancel);     // 11hy
  apiOn("/api/bunker/cancel",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/bunker/dms",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/unlock",HTTP_POST,handleApiUnlock);
  apiOn("/api/dm/cache-key",HTTP_GET,handleApiDmCacheKey);
  apiOn("/api/dm/cache-key",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/dm/answer",HTTP_POST,handleApiDmAnswer);          // 11fu (#78)
  apiOn("/api/dm/answer",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/turn/sign",HTTP_POST,handleApiTurnSign);      // 11ee: a TURN login for calls, genuine KEYs only
  apiOn("/api/turn/sign",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/lock",HTTP_POST,handleApiLock);
  // /api/profile-name removed 19 Oct 2026 (see eraseLegacyProfileName).
  apiOn("/api/info",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/unpair",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/sign",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/sign/result",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/status",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/scan",HTTP_POST,handleApiScanStart);
  apiOn("/api/scan/result",HTTP_GET,handleApiScanResult);
  apiOn("/api/scan/cancel",HTTP_POST,[](){ 
    apiAddCORS();
    // 14 Oct 2026 (N6): sealed session required, like every other write route.
    if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
    scanApiPending=false; scanApiReady=false;
    fsec::apiSend(200,"{\"status\":\"cancelled\"}");
  });
  apiOn("/api/scan",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/scan/result",HTTP_OPTIONS,handleApiOptions);
  apiOn("/api/balance",HTTP_POST,[](){ 
    apiAddCORS();
    // 14 Oct 2026 (N6): sealed session required. The PWA already sends this
    // through deviceApi, so nothing changes on the phone side.
    if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
    String body=fsec::apiReadBody();
    // Expect {"sats":12345}
    int idx=body.indexOf("\"sats\":");
    if(idx>=0){
      int start=idx+7;
      int end=body.indexOf('}',start);
      String valStr=body.substring(start,end);
      valStr.trim();
      nwcBalanceSats=valStr.toInt();
    }
    fsec::apiSend(200,"{\"ok\":true}");
  });
  apiOn("/api/balance",HTTP_OPTIONS,handleApiOptions);
  // Guided LOCAL pairing: the PWA announces itself on load.
  // Body: {"paired":true|false}. Idempotent — repeat hellos (an installed app
  // relaunching, or a refresh) just refresh the timestamp; the LOCAL screen
  // decides what to do with that and never advances twice off one arrival.
  apiOn("/api/pwa-hello",HTTP_POST,[](){
    apiAddCORS();
    String body = httpIo.arg("plain");
    pwaHelloPaired = (body.indexOf("\"paired\":true") >= 0);
    pwaHelloAt     = millis();
    LOG_BOOT("[pair] PWA hello (paired=%s)\n", pwaHelloPaired ? "yes" : "no");
    httpIo.send(200,"application/json","{\"ok\":true}");
  });
  apiOn("/api/pwa-hello",HTTP_OPTIONS,handleApiOptions);

  // ── Relay list, read/write from the PWA ─────────────────────────────────
  // GET  -> {"relays":[{"url":"...","enabled":true},...],"max":8}
  // POST -> {"relays":[{"url":"...","enabled":true},...]}  (replaces the list)
  // The device screen keeps the on/off toggles; the app owns add/remove, since
  // typing a relay URL on four buttons is not a thing anyone should do.
  apiOn("/api/relays",HTTP_GET,[](){
    apiAddCORS();
    // 14 Oct 2026 (N5/N6): the relay list decides where the bunker listens and
    // what goes into bunker:// URIs. Read and write both need the sealed,
    // SAS-confirmed phone session, like the handlers around them. The PWA
    // already calls both through deviceApi (sealed), so no phone change.
    if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
    String out = "{\"max\":" + String(RELAY_MAX) + ",\"relays\":[";
    for(int i=0;i<relayCount;i++){
      if(i) out += ",";
      out += "{\"url\":\"" + String(relayList[i].url) + "\",\"enabled\":" +
             (relayList[i].enabled ? "true" : "false") + "}";
    }
    out += "]}";
    fsec::apiSend(200,out);
  });
  apiOn("/api/relays",HTTP_POST,[](){
    apiAddCORS();
    if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}   // N5 (14 Oct 2026)
    // 19 Oct 2026 (N16 follow-up): changing where the bunker listens is an
    // owner action. A paired session on a LOCKED KEY (a copied phone identity,
    // with the owner away) must not be able to re-point it.
    if(!wallet.unlocked){fsec::apiSend(403,"{\"error\":\"Device locked\",\"locked\":true}");return;}
    String body = fsec::apiReadBody();
    JsonDocument doc;
    if(deserializeJson(doc, body)){
      fsec::apiSend(400,"{\"error\":\"bad json\"}"); return;
    }
    JsonArray arr = doc["relays"].as<JsonArray>();
    if(arr.isNull()){
      fsec::apiSend(400,"{\"error\":\"relays missing\"}"); return;
    }
    RelayEntry tmp[RELAY_MAX];
    int n = 0;
    for(JsonObject r : arr){
      if(n >= RELAY_MAX) break;
      const char* u = r["url"] | "";
      if(!u || !u[0]) continue;
      // Store the HOST only — the scheme is added where it is used, and
      // accepting "wss://x" here would produce "wss://wss://x" in the URI.
      String h(u);
      h.replace("wss://",""); h.replace("ws://","");
      h.trim();
      while(h.endsWith("/")) h.remove(h.length()-1);
      if(h.length()==0 || h.length() >= RELAY_URL_MAX) continue;
      bool dup = false;
      for(int k=0;k<n;k++) if(strcmp(tmp[k].url, h.c_str())==0){ dup = true; break; }
      if(dup) continue;
      strncpy(tmp[n].url, h.c_str(), RELAY_URL_MAX-1);
      tmp[n].url[RELAY_URL_MAX-1] = 0;
      tmp[n].enabled = r["enabled"] | true;
      n++;
    }
    if(n == 0){
      // Refuse to strand the device with nothing to talk to.
      fsec::apiSend(400,"{\"error\":\"at least one relay required\"}");
      return;
    }
    memcpy(relayList, tmp, sizeof(tmp));
    relayCount = n;
    if(relaySelIdx >= relayCount) relaySelIdx = 0;
    saveRelayPrefs();
    LOG_BOOT("[RELAY] list replaced from PWA: %d entries\n", relayCount);
    fsec::apiSend(200,"{\"ok\":true,\"count\":" + String(relayCount) + "}");
  });
  apiOn("/api/relays",HTTP_OPTIONS,handleApiOptions);
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_PK_RESTORABLE)
  vaultApiRegister();   // 3 Nov 2026 (Vault phase 4): /api/vault/pw*, /api/vault/import/*
#endif
  apiOn("/api/nwc",HTTP_GET,handleApiNwcGet);
  apiOn("/api/nwc",HTTP_POST,handleApiNwcSet);
  apiOn("/api/nwc",HTTP_OPTIONS,handleApiOptions);
  // Capture Authorization (legacy bearer), Origin (apiCheckOrigin), and the
  // encrypted-transport headers (apiCheckAuth2). ESP32 WebServer drops any
  // header not in this list, so header-dependent checks require adding them here.
  // "If-None-Match" added 9 Oct 2026 for handleRoot()'s 304 revalidation.
  const char* hdrs[]={"Authorization","Origin","X-Favilla-Session","X-Favilla-Auth","X-Favilla-Ctr","If-None-Match"};
  camServer.collectHeaders(hdrs,sizeof(hdrs)/sizeof(hdrs[0]));

  // Catch-all dispatcher. ESP32 WebServer's `on(path, handler)` requires
  // exact-string matching, but we need wildcard matching for the Bitcoin
  // proxy (the path includes a variable address). So we route variable
  // paths via onNotFound and dispatch on the URI prefix.
  //
  // /api/btc/proxy/{rest}  →  handleApiBtcProxy (forwards to blockstream.info)
  // anything else          →  404
  apiOnNotFound([]() {
    String uri = httpIo.uri();
    // CORS preflight on unknown paths shouldn't 404 noisily — just respond
    // with the same permissive CORS as the rest of the API.
    if (httpIo.method() == HTTP_OPTIONS) {
      handleApiOptions();
      return;
    }
    apiAddCORS();
    httpIo.send(404, "application/json", "{\"error\":\"Not found\"}");
  });
}
// 9k (issue #7): one /api call that came over the Bluetooth app channel, in the
// NOSTR Bluetooth life (no Wi-Fi, so camServer never runs and httpIo is free).
// The route is the one camServer would pick (exact path and method, else the
// catch-all). Paths that need the KEY's own internet answer 409 no_network.
static SemaphoreHandle_t s_tunMx = nullptr;
void apiTunnelRun(HTTPMethod m, const String& path, const String& query, const String& sess, const String& auth, const String& ctr,
                  const uint8_t* body, size_t bn, int* code, String* type, String* out, const uint8_t* appId){
  // 10p (issue #11): /api/bunker-url, /api/bunker/mint, /pairings and /revoke are
  // local; they answer here (the bunker runs through the phone in this life).
  if(path == "/api/balance" || (path == "/api/relays" && m == HTTP_POST)){
    *code = 409; *type = "application/json"; *out = "{\"error\":\"no_network\"}"; return; }
  if(!s_tunMx) s_tunMx = xSemaphoreCreateMutex();
  xSemaphoreTake(s_tunMx, portMAX_DELAY);
  httpIo.tm = m; httpIo.tpath = path; httpIo.tquery = query; httpIo.tSess = sess; httpIo.tAuth = auth; httpIo.tCtr = ctr;
  httpIo.tbody = String(); if(bn) httpIo.tbody.concat((const char*)body, bn);
  httpIo.rcode = 0; httpIo.rtype = String(); httpIo.rbody = String(); httpIo.rsent = false;
  httpIo.tAppSet = appId != nullptr; if(appId) memcpy(httpIo.tApp, appId, 8); else memset(httpIo.tApp, 0, 8);
  httpIo.tun = true;
  std::function<void(void)> fn;
  for(auto& r : g_apiRoutes) if(r.path == path && (r.m == HTTP_ANY || r.m == m)){ fn = r.fn; break; }
  if(fn) fn(); else if(g_apiNotFound) g_apiNotFound();
  httpIo.tun = false; httpIo.tAppSet = false; memset(httpIo.tApp, 0, 8);
  if(httpIo.rsent){ *code = httpIo.rcode; *type = httpIo.rtype; *out = httpIo.rbody; }
  else { *code = 500; *type = "application/json"; *out = "{\"error\":\"no_answer\"}"; }
  httpIo.tbody = String(); httpIo.rbody = String(); httpIo.tSess = String(); httpIo.tAuth = String(); httpIo.tCtr = String();
  xSemaphoreGive(s_tunMx);
}
// ── Connectivity probes — intentionally NOT handled ──────────────────────
// In HOTSPOT mode the AP is intentionally offline (no upstream internet).
// The probe URLs phones use to detect captive portals (/generate_204,
// /hotspot-detect.html, /ncsi.txt, etc) are NOT registered as routes.
// Probes 404 instantly, the phone marks the WiFi as "no internet" or
// "limited connectivity," and routes external traffic over cellular while
// keeping WiFi available for local mDNS access (favilla-XXXXXXXX.local).
//
// Earlier versions tried to respond "success" to suppress captive popups,
// but that backfired — phones believed the AP had real internet and tried
// to push relay WebSocket traffic over WiFi, where it silently dropped
// because the AP isn't a router. The current approach is the standard
// IoT-AP pattern.
