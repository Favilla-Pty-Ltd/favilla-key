// key/api.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Requests from the phone: link, unlock, sign, encrypt and decrypt, messages, bunker.

// ── Non-blocking state for reconnect approve ────────────────────────────────
// sasConfirmTick() is called every loop() iteration. The reconnect approve
// MUST return quickly each call so loop() keeps servicing the web server —
// a blocking while() here starves camServer.handleClient() and kills HTTP.
// Static struct tracks state across calls; cleared on resolve or external reset.
void sasConfirmTick(){
  // If SAS was resolved externally while we were mid-approve, clean up.
  if(fsec::g_sasState != fsec::SAS_WAITING){
    if(g_rcApprove.active){ g_rcApprove={}; securityUxEnd(); }
    return;
  }

  // ── Confirm-on-reconnect: NON-BLOCKING tick ──────────────────────────────
  // Each call does a small slice of work and returns. The web server keeps
  // running between ticks. Same UX: 3 beeps + haptic, hold-ENTER to approve,
  // BACK or 90s timeout to decline.
  if(fsec::g_sasIsReconnect){
    if(!g_rcApprove.active){
      // First tick: arm the screen.
      securityUxBegin();
      buzzerSignRequest();           // haptic + 3 quick beeps (mode-gated)
      clearButtonPending();
      btn2.resetHold(); btn4.resetHold();
      g_rcApprove = {true, true, false, -1.0f};
      g_rcDrawn = false;   // 11hd: a fresh screen and count
      dispReconnectApprove(0.0f);
      return;                        // return now — web server can tick
    }

    btn2.poll(); btn4.poll();

    bool decline = btn4.isPressed();
    bool timeout = (int32_t)(millis() - fsec::g_sasDeadlineMs) >= 0;
    if(btn2.stable == HIGH) g_rcApprove.sawRel = true;
    float pct = g_rcApprove.sawRel ? btn2.holdProgress(1000) : 0.0f;
    bool approve = (pct >= 1.0f);

    if(approve || decline || timeout){
      dispReconnectApproveEnd(approve ? "approved" : timeout ? "timed out" : "declined");
      fsec::sasResolve(approve);
      clearButtonPending();
      g_rcApprove = {};
      if(approve){ dispEmberBurst("Connected", "CONNECTED", "Phone approved"); }
      else        { buzzerFail(); dispEmberFail("Declined","DECLINED","Connection not approved",1200); }
      // Bug fix: DON'T force ST_MENU when the device is locked — that overrides
      // the PIN/unlock screen and dumps the user into a menu they can't use.
      // If unlocked, transition to menu as normal. If locked, let loop() resume
      // the existing lock state (PIN entry / unlock screen) naturally.
      if(wallet.unlocked){ nextState = ST_MENU; dispMenu(); }
      securityUxEnd();
      LOG_BOOT("[PAIR] reconnect %s\n", approve?"approved":timeout?"timeout":"declined");
      return;
    }

    // Bug fix: the menu used to show through when this screen was gated on
    // progress. 11hd: dispReconnectApprove redraws the whole screen each half
    // second while ENTER is up and moves only the bar while it is held.
    dispReconnectApprove(pct);
    g_rcApprove.lastPct = pct;
    return;                          // return — web server gets to tick
  }

  // ── First-pair SAS code-confirm (blocking modal, unchanged) ─────────────
  securityUxBegin();   // R4: blocking modal - defense-in-depth (loop() can't
                       // tick during it anyway, but nested/future callers can)
  buzzerOK();
  char code[7]; memcpy(code, (const void*)fsec::g_sasCode, 6); code[6]=0;
  clearButtonPending();
  btn2.resetHold(); btn4.resetHold();
  bool accept=false;
  // 9 Oct 2026: confirm is a 1 s HOLD of ENTER (a tap is not consent), and a
  // press held over from the previous screen must be released first.
  bool sawRel = (btn2.stable == HIGH);
  float lastPct = -1.0f; uint32_t lastSec = 0xFFFFFFFFu;
  while(true){
    pumpInputs(); btn2.poll(); btn4.poll();
    if(btn2.stable == HIGH){ sawRel = true; btn2.pending = false; }   // taps never accumulate
    int32_t left = (int32_t)(fsec::g_sasDeadlineMs - millis());
    if(left <= 0){ accept=false; break; }                              // 90s expiry
    float pct = sawRel ? btn2.holdProgress(1000) : 0.0f;
    uint32_t sec = ((uint32_t)left + 999u) / 1000u;
    if(fabsf(pct - lastPct) >= 0.02f || sec != lastSec){ lastPct = pct; lastSec = sec; dispSasConfirmPct(code, pct, sec); }
    if(pct >= 1.0f)       { accept=true;  break; }
    if(btn4.isPressed())  { accept=false; break; }
    delay(10);
  }
  fsec::sasResolve(accept);
  clearButtonPending();
  if(accept){
    dispEmberResolve("Paired", "PAIRED", "Phone connected", true);   // burst = the success beep
  } else {
    dispEmberFail("Not paired","NOT PAIRED","The codes must match to pair",1200);
  }
  nextState=ST_MENU; dispMenu();
  securityUxEnd();
  LOG_BOOT("[PAIR] SAS %s\n", accept ? "confirmed - enrolled" : "rejected/expired");
}

// ── Settings → Security → Reconnect confirm (single-session) ────────────────
// Toggles fsec::requireReconnectConfirm(). When ON, every new session — even a
// trusted-phone reconnect — needs an on-device long-press approval, and that
// approval evicts any other live session (one session at a time). Keep OFF
// until the phone client shows the "approve on your Key" prompt, or a legit
// reconnect will look like a dead app. Mirrors runCoverModeMenu's layout.
// 11bz: Settings > Security > Lock shortcut, on or off.
static void runLockChordMenu(){
  int sel = g_lockChordOn ? 1 : 0;
  while(true){
    secToggleDraw("LOCK SHORTCUT", sel, "No button shortcut", "ENTER + DOWN together lock",
                  "Press both at the same time.",
                  "Not on a signing request.",
                  "Sleep stays UP + DOWN.");
    while(true){
      pumpInputs(); btn4.poll();
      if(btn4.isPressed()) return;                        // BACK, no change
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){
        g_lockChordOn = (sel == 1); saveLockChord();
        dispSuccessFor(sel==1 ? "Shortcut on" : "Shortcut off",
                       sel==1 ? "ENTER + DOWN locks" : "No button shortcut", C_EB_BRASS);
        return;
      }
      delay(10);
    }
  }
}
// 11fz: Settings > Security > Reading limit, on or off (on by default).
static void runReadLimitMenu(){
  int sel = g_readLimitOn ? 1 : 0;
  while(true){
    secToggleDraw("READING LIMIT", sel, "Apps read without a limit", "Ask past 100 in 10 minutes",
                  "Each app is counted alone.",
                  "Allowing gives 10 minutes.",
                  "Refusing stops it 10 minutes.");
    while(true){
      pumpInputs(); btn4.poll();
      if(btn4.isPressed()) return;                        // BACK, no change
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){
        g_readLimitOn = (sel == 1); saveReadLimit(); readMeterReset();
        dispSuccessFor(sel==1 ? "Limit on" : "Limit off",
                       sel==1 ? "Asks past 100 in 10 min" : "Apps read without a limit", C_EB_BRASS);
        return;
      }
      delay(10);
    }
  }
}
void runReconnectConfirmMenu(){
  int sel = fsec::requireReconnectConfirm() ? 1 : 0;
  while(true){
    secToggleDraw("RECONNECT", sel, "Trusted phones reconnect", "Approve every new session",
                  "Hold ENTER on the Key to approve",
                  "One session at a time.",
                  "Needs the phone app updated.");
    while(true){
      pumpInputs(); btn4.poll();
      if(btn4.isPressed()) return;                        // BACK, no change
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){
        fsec::setRequireReconnectConfirm(sel==1);
        dispSuccessFor(sel==1 ? "Reconnect on" : "Reconnect off",
                       sel==1 ? "New sessions need approval" : "Trusted phones reconnect", C_EB_BRASS);
        return;
      }
      delay(10);
    }
  }
}


// GET /api/link - the PWA's link heartbeat (28 Sep 2026). No auth, tiny body.
void handleApiLink(){
  // 28 Sep 2026 (final): the heartbeat does NOT wake the radio. The "follows
  // fail in modem-sleep" result that briefly made it count was the power
  // policy freezing inside blocking menus (fixed in tickStatusBarInMenu), not
  // modem-sleep itself. A dozing station still collects the app's request at
  // the next beacon, and that request - a sealed one - opens the awake window
  // for the rest of the operation. So: idle app = dozing radio.
  uint32_t keep = g_httpStart;
  apiAddCORS();
  g_httpStart = keep; g_httpPath[0] = 0;
  httpIo.sendHeader("Cache-Control","no-store");
  httpIo.send(200,"application/json",
    String("{\"ok\":true,\"unlocked\":")+(wallet.unlocked?"true":"false")+
    ",\"signing\":"+(iosSignPending?"true":"false")+
    ",\"hotspot\":"+(effectiveMode==MODE_HOTSPOT?"true":"false")+"}");
}
void handleApiInfo(){
  apiAddCORS();
  char pubHex[65]={0};
  // Pubkey requires a PIN session to access the SE scalar, so it's only
  // available when unlocked. Locked state returns empty pubkey; the PWA
  // treats that as "device locked, prompt for PIN". (Pubkey is public, but
  // under the SE model there is no plaintext NVS copy to read when locked.)
  if(wallet.unlocked) toHex(wallet.pub,32,pubHex);
  String state="idle";
  if(iosSignPending) state="signing";
  if(!wallet.unlocked) state="locked";
  // "paired" reflects the encrypted-transport trusted-phone store: a phone is
  // paired iff its static pubkey is enrolled (Option A possession-proof FK1).
  bool paired = fsec::phonesAny();
  // Expose the device's PAIRING static pubkey (public, stable, SE-rooted). The
  // PWA needs it to derive sk on first reconnect after QR pairing (Option A:
  // the phone can't scan the device's QR over HTTP, so it learns the key here).
  char devPairPub[65]={0};
  if(fsec::deviceIdentityInit()) toHex(fsec::g_qDevice,32,devPairPub);
  httpIo.send(200,"application/json",String("{\"paired\":")+( paired?"true":"false")+",\"has_key\":"+(wallet.exists?"true":"false")+",\"unlocked\":"+(wallet.unlocked?"true":"false")+",\"pubkey\":\""+pubHex+"\",\"dev_pair_pub\":\""+devPairPub+"\",\"state\":\""+state+"\",\"firmware\":\""+String(FAVILLA_FW_VERSION)+"\",\"mdns\":\""+String(currentMdnsName)+"\",\"pwa\":\""+PWA_BUILD_ID+"\"}");
}

// DM-at-rest cache key. Returns a stable 32-byte key derived from the
// Nostr scalar (see the FIX note below) via HKDF with domain separation.
// The PWA uses this to encrypt its on-disk DM cache so a found unlocked
// phone WITHOUT the KEY cannot read message history. The key is:
//   - SE-gated: only derivable while unlocked (seed is unwrapped at unlock)
//   - stable:   same seed -> same key, so old cache decrypts after re-unlock
//   - isolated: HKDF info label separates it from all other seed uses
// The seed never leaves the device; only this derived key does, and only
// to an authenticated (paired) browser session.
void handleApiDmCacheKey(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){ fsec::apiSend(401,"{\"error\":\"Unauthorized\"}"); return; }
  if(!wallet.unlocked){ fsec::apiSend(403,"{\"error\":\"Locked\"}"); return; }

  // ── FIX (was: HKDF over wallet.seed) ────────────────────────────────────────
  // The DM cache key MUST derive from a secret that is actually resident on a
  // DAILY (Door-1) unlock — which is the ONLY unlock the PWA can perform. Under
  // two-door, wallet.seed is deliberately zeroed on every daily unlock (the seed
  // is spend-bound), so the old HKDF(wallet.seed) produced HKDF(0x00..00): a
  // fixed constant, identical on every daily-unlocked device — i.e. NO secrecy.
  //
  // The DM cache is a Nostr artifact, and under Door 1 the Nostr scalar IS
  // available (same key that signs events + decrypts DMs). Derive from it:
  //   - resident under daily unlock (unlike the seed)
  //   - per-wallet unique (different scalar → different key)
  //   - stable (same scalar every unlock → same key → old cache still decrypts)
  //   - works for nsec-only wallets too (which have NO BIP-39 seed at all)
  // Label bumped to -v2 so any cache written under the broken -v1 constant is
  // simply treated as undecryptable by the PWA and re-fetched from relays.
  // Derived ON THE ISOLATED SIGNER (G0 CACHEKEY): HKDF-Extract with salt
  // "favilla-dm-cache" then HKDF-Expand with info "favilla-dm-cache-v2" — the
  // same derivation this handler used to run here, so existing caches still
  // decrypt. HKDF is one-way, so the returned key exposes nothing about the
  // scalar, and the scalar itself never comes to this processor.
  // 11fu (#78): a wallet with the DM key never uses the G0 route: its cache
  // opens with the SE's answer (/api/dm/answer). Only a wallet set up before
  // 11fu (no DM key) still gets the G0's key here, until it is set up again.
  { bool dm; I2C_LOCK(); dm = favilla::se_dm_key_exists(); I2C_UNLOCK();
    if(dm){ fsec::apiSend(410,"{\"error\":\"Use /api/dm/answer\",\"answer\":true}"); return; } }
  uint8_t cacheKey[32];
  if(!g0_get_cache_key(cacheKey)){
    // No Nostr key (G0 absent / no session / not provisioned) — fail closed;
    // the PWA treats a non-200 as "cache key not available yet" and skips caching.
    fav_wipe(cacheKey, sizeof(cacheKey));
    fsec::apiSend(409,"{\"error\":\"No Nostr key\"}");
    return;
  }

  char hexKey[65];
  toHex(cacheKey, 32, hexKey);
  fav_wipe(cacheKey, sizeof(cacheKey));

  fsec::apiSend(200, String("{\"cache_key\":\"") + hexKey + "\"}");
  fav_wipe(hexKey, sizeof(hexKey));
}

// ── 11fu (26 Nov 2026, issue #78): the DM cache answer ─────────────────────
// The phone keeps its DM cache under a random key of its own, wrapped by the
// KEY's answer to a challenge it stores beside it. To open the cache it sends
// that challenge; the SE encrypts it with the DM key (made from the Nostr key
// at setup, so restorable) and this returns the hash of that. The phone then
// re-wraps under a fresh challenge, so an answer seen once is spent. The G0
// is not asked. Paired page, sealed channel, unlocked KEY (the SE also refuses
// once the daily session is closed by a lock).
// POST {"c":"<64 hex>"} -> {"a":"<64 hex>"}; 404 {"answer":false} on a wallet
// set up before 11fu (the page then uses /api/dm/cache-key).
void handleApiDmAnswer(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){ fsec::apiSend(401,"{\"error\":\"Unauthorized\"}"); return; }
  if(!fsec::apiReqSealed()){ fsec::apiSend(403,"{\"error\":\"Requires the encrypted session channel\"}"); return; }
  if(!wallet.unlocked){ fsec::apiSend(403,"{\"error\":\"Locked\"}"); return; }
  String body = fsec::apiReadBody();
  const int k = body.indexOf("\"c\":\"");
  uint8_t chal[32]; bool ok = k >= 0 && body.length() >= (unsigned)(k + 5 + 64 + 1) && body[k + 5 + 64] == '"';
  for(int i = 0; ok && i < 64; i++){
    const char c = body[k + 5 + i]; int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
    if(v < 0) ok = false; else if(i & 1) chal[i / 2] |= (uint8_t)v; else chal[i / 2] = (uint8_t)(v << 4);
  }
  body = String();
  if(!ok){ fsec::apiSend(400,"{\"error\":\"bad challenge\"}"); return; }
  uint8_t ans[32]; bool have, got = false;
  I2C_LOCK();
  have = favilla::se_dm_key_exists();
  if(have) got = favilla::se_dm_answer(chal, ans);
  I2C_UNLOCK();
  fav_wipe(chal, sizeof chal);
  if(!have){ fav_wipe(ans, sizeof ans); fsec::apiSend(404,"{\"error\":\"No DM key on this wallet\",\"answer\":false}"); return; }
  if(!got){ fav_wipe(ans, sizeof ans); LOG_BOOT("[DM] cache answer refused by the SE (no daily session?)\n"); fsec::apiSend(409,"{\"error\":\"The KEY could not answer\"}"); return; }
  char out[80]; int o = snprintf(out, sizeof out, "{\"a\":\"");
  for(int i = 0; i < 32; i++) o += snprintf(out + o, sizeof out - o, "%02x", ans[i]);
  snprintf(out + o, sizeof out - o, "\"}");
  fav_wipe(ans, sizeof ans);
  fsec::apiSend(200, out);
  fav_wipe(out, sizeof out);
}

// ── 11ee (24 Nov 2026): a TURN login for calls, for genuine KEYs only ───────
// The KEY's page gets a one-time challenge from favillakey.io, the KEY signs it
// here with its attestation key (in the SE051; the private key never leaves the
// chip), and favillakey.io checks the key against its list of provisioned KEYs
// before it hands out a TURN login that expires in hours. So no TURN password
// lives in this code, and a copy of the page without a KEY gets nothing.
// Domain-separated like FAVC1 and FAVS2: what is signed is
//   SHA-256( "FAVILLA-TURN-v1\0" || nonce(32) )
// so this signature can never stand in for a device check or a CIPHER score.
// POST {"n":"<64 hex>"} -> {"pk":"<66 hex>","sig":"<128 hex>"}. Paired page and
// unlocked KEY only. The freshness of the nonce is favillakey.io's to check.
extern bool se_attest_pubkey(uint8_t pk33[33]);
extern bool se_attest_sign(const uint8_t hash32[32], uint8_t sig64[64]);
void handleApiTurnSign(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){ fsec::apiSend(401,"{\"error\":\"Unauthorized\"}"); return; }
  if(!wallet.unlocked){ LOG_BOOT("[TURN] call login refused: the KEY is locked\n"); fsec::apiSend(403,"{\"error\":\"Locked\"}"); return; }
  // 11ef (bench 24 Nov): the page's requests arrive sealed; read the opened body, as every other route does
  // (11ee read the raw sealed text, found no nonce, and refused every ask without a word).
  String body = fsec::apiReadBody();
  const int k = body.indexOf("\"n\":\"");
  if(k < 0 || body.length() < (unsigned)(k + 5 + 64)){ LOG_BOOT("[TURN] call login refused: no nonce in the request\n"); fsec::apiSend(400,"{\"error\":\"bad nonce\"}"); return; }
  uint8_t nonce[32];
  for(int i = 0; i < 64; i++){
    const char c = body[k + 5 + i]; int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
    if(v < 0){ LOG_BOOT("[TURN] call login refused: the nonce is not hex\n"); fsec::apiSend(400,"{\"error\":\"bad nonce\"}"); return; }
    if(i & 1) nonce[i / 2] |= (uint8_t)v; else nonce[i / 2] = (uint8_t)(v << 4);
  }
  if(body[k + 5 + 64] != '"'){ LOG_BOOT("[TURN] call login refused: the nonce is not 32 bytes\n"); fsec::apiSend(400,"{\"error\":\"bad nonce\"}"); return; }
  body = String();
  static const char DOM[] = "FAVILLA-TURN-v1";   // the NUL after it is part of the preimage
  uint8_t h[32]; mbedtls_sha256_context c; mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, (const uint8_t*)DOM, sizeof DOM); mbedtls_sha256_update(&c, nonce, 32);
  mbedtls_sha256_finish(&c, h); mbedtls_sha256_free(&c);
  uint8_t pk[33], sig[64]; bool ok;
  I2C_LOCK(); ok = se_attest_pubkey(pk) && se_attest_sign(h, sig); I2C_UNLOCK();
  mbedtls_platform_zeroize(h, sizeof h);
  if(!ok){ LOG_BOOT("[TURN] no attestation key on this KEY (or the SE refused): no call login\n"); fsec::apiSend(409,"{\"error\":\"no attestation key\"}"); return; }
  char out[220]; int o = snprintf(out, sizeof out, "{\"pk\":\"");
  for(int i = 0; i < 33; i++) o += snprintf(out + o, sizeof out - o, "%02x", pk[i]);
  o += snprintf(out + o, sizeof out - o, "\",\"sig\":\"");
  for(int i = 0; i < 64; i++) o += snprintf(out + o, sizeof out - o, "%02x", sig[i]);
  snprintf(out + o, sizeof out - o, "\"}");
  LOG_BOOT("[TURN] call login challenge signed by the attestation key\n");
  fsec::apiSend(200, out);
}


// sustained main-loop crypto activity. Does NOT touch I2C, ATECC, or any
// shared state that the main loop might be mutating. Just returns millis().
// Used for the "is the device starved?" test — the PWA hits this endpoint
// repeatedly while a wrap-decrypt is in flight to measure RTT.
void handleApiPing(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  String body = String("{\"now\":") + millis() + "}";
  fsec::apiSend(200, body);
}
void handleApiUnlock(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  // HARD REQUIREMENT (remote-unlock design): the PIN must NEVER traverse the
  // wire in cleartext, not even to an active LAN MITM. We additionally require
  // apiReqSealed() below: the body must be AEAD-sealed under sk, and the phone
  // only derives sk against the PINNED device pairing key, so a substituted MITM
  // key yields a non-matching sk and the open fails closed. (With the legacy
  // cleartext bearer path removed, apiCheckAuth2() now only passes sealed
  // requests anyway, but the explicit apiReqSealed() gate is kept as defence.)
  if(!fsec::apiReqSealed()){
    fsec::apiSend(403,"{\"error\":\"Unlock requires the encrypted session channel\"}");
    return;
  }
  if(!wallet.exists){fsec::apiSend(403,"{\"error\":\"No key stored\"}");return;}

  JsonDocument doc;
  if(deserializeJson(doc,fsec::apiReadBody())){fsec::apiSend(400,"{\"error\":\"Invalid JSON\"}");return;}
  const char* pin=doc["pin"]|"";
  if(strlen(pin)!=(size_t)PIN_NEW_LEN){fsec::apiSend(400,"{\"error\":\"PIN must be 6 digits\"}");return;}

  // BRICK GUARD (24 Sep 2026): the remote path gets 3 wrong PINs per success,
  // then it is refused outright - not delayed - until someone unlocks at the
  // buttons. With the send cap on the button path, a paired client can never
  // walk the SE's counter to its lock.
  if(pinRemoteFails >= PIN_REMOTE_MAX || pinSendBudgetSpent()){
    fsec::apiSend(423,
      "{\"error\":\"Remote unlock disabled - unlock on the device\",\"unlocked\":false,"
      "\"locked\":true,\"remote_disabled\":true,\"attempts_left\":0}");
    return;
  }

  // Verify PIN in SE051 silicon. se_pin_session_open performs the PIN check
  // against the hardware UserID object (decrements the silicon retry counter
  // on mismatch) and opens the DAILY session that se_schnorr_sign and the
  // G0's PCR-gated scalar read require. Two-door: the PWA can ONLY open Door 1 (daily) —
  // there is no API path that accepts the spend PIN (spec §5). No host-side
  // decrypt-and-derive — the SE is the gate.

  // SAME FIRMWARE BOUNDARY AS ON-DEVICE: the remote path must honour the exact
  // attempt counter + escalating lockout, or an attacker just pivots to the
  // phone to bypass it. This handler runs in the web-server task (Core 0), so
  // it can't show the blocking countdown UI — instead it REFUSES with the time
  // remaining, and the PWA renders the matching lockout state.
  {
    uint32_t lockRemain = pinLockoutRemaining();
    if(lockRemain > 0){
      char body[112];
      snprintf(body, sizeof(body),
        "{\"error\":\"Locked\",\"unlocked\":false,\"locked\":true,"
        "\"lockout_remaining\":%lu,\"attempts_left\":%d}",
        (unsigned long)lockRemain, PIN_ATTEMPT_MAX - pinFailCount);
      fsec::apiSend(423, body);   // 423 Locked
      return;
    }
  }

  char trialPin[PIN_MAX_LEN+1]; size_t tpl=strlen(pin);
  if(tpl>PIN_MAX_LEN) tpl=PIN_MAX_LEN;
  memcpy(trialPin,pin,tpl); trialPin[tpl]=0;
  pinCountBeforeSend(true);   // 31 Oct 2026: counted and saved BEFORE the SE sees it
  bool ok = favilla::se_pin_session_open(trialPin);  // daily door

  if(!ok){
    // Mirror the on-device wrong-PIN logic exactly: the counter and lockout
    // tier were saved before the send; start the wait now and report the new
    // state to the PWA. The device screen redraws via g_remoteLockDirty.
    pinRefusedAfterCount();
    g_remoteLockDirty = true;
    int remoteLeft = PIN_REMOTE_MAX - pinRemoteFails; if(remoteLeft < 0) remoteLeft = 0;
    char body[128];
    snprintf(body, sizeof(body),
      "{\"error\":\"Wrong PIN\",\"unlocked\":false,\"attempts_left\":%d,"
      "\"lockout_remaining\":%lu}",
      remoteLeft, (unsigned long)pinLockoutRemaining());
    fsec::apiSend(403, body);
    return;
  }

  // PIN correct — clear the attempt counter + any lockout (same as on-device).
  pinResetFailState();

  // ── Two-door latch (1 Oct 2026) — mirror the on-device daily unlock ──────
  // On a cold boot in the NOSTR door the SE mode latch sits at NEUTRAL until
  // a daily-PIN unlock extends it to NOSTR. That extend was wired ONLY into
  // the on-device PIN path (ST_UNLOCK), so a REMOTE unlock after a reset left
  // the latch NEUTRAL: Door-1 PCR open, but the G0 still refusing the Nostr
  // scalar (gated on MODE==NOSTR). Seen on the bench as "G0 pubkey fetch
  // failed after remote unlock" then "[G0] signer returned ERROR" on every
  // sign, and on the phone as pairing that never yields an npub until the
  // user unlocked on the glass. Same guards as the on-device path: never on a
  // ceremony boot, only when this boot chose the NOSTR door. The setter is
  // idempotent (already-NOSTR is a no-op) and refuses a non-neutral latch.
  if (!g_ceremonyBoot && g_doorChoice == DOOR_NOSTR) {
    if(!favilla::mode_pcr_set_nostr_in_open_session()){
      LOG_BOOT("[API] WARN: MODE_PCR -> NOSTR failed on remote unlock - Nostr stays locked\n");
    }
  } else if (g_ceremonyBoot) {
    LOG_KEY("[API] remote unlock on a ceremony boot - latch left NEUTRAL\n");
  } else {
    LOG_KEY("[API] remote unlock: door=%d (not NOSTR) - latch left as is\n",(int)g_doorChoice);
  }

  // PIN correct — SE session open. The pubkey comes from the isolated
  // signer (G0 PUBKEY); no scalar is needed on this chip and no plaintext
  // pubkey is persisted under the SE storage model.
  if(!g0_get_pubkey(wallet.pub)){
    LOG_BOOT("[API] WARN: G0 pubkey fetch failed after remote unlock\n");
  }
  memcpy(pinBuf,trialPin,sizeof(trialPin)>sizeof(pinBuf)?sizeof(pinBuf):sizeof(trialPin));
  pinBuf[PIN_MAX_LEN]=0;
  wallet.unlocked=true;
  UV_FORGET();   // 31 Oct 2026: a phone unlock never grants user verification; the PIN on the KEY does
  LOG_BOOT("[API] Remote unlock OK (Door 1 / daily)\n");

  // Two-door (V1.x): the PWA unlock is DAILY-only — Nostr + watch-only BTC.
  // It must NOT load the seed (the seed key is spend-bound and there is no
  // remote spend path). Flag seed existence for watch-only/xpub routing.
  if (favilla::seed_is_provisioned()) {
    wallet.hasSeed = true;        // wrapped seed exists; not resident
    fav_wipe(wallet.seed, 64);   // never hold the seed on a daily unlock
    LOG_KEY("[API] Door 1: Nostr + watch-only; seed NOT loaded (spend-bound)\n");
  } else {
    wallet.hasSeed = false;
  }

  char pubHex[65]={0}; toHex(wallet.pub,32,pubHex);
  g_remoteLockDirty=true;   // tell main loop to redraw screen (locked→unlocked)
  fsec::apiSend(200,
    String("{\"unlocked\":true,\"pubkey\":\"")+pubHex+"\"}");
}

void handleApiUnpair(){
  apiAddCORS();
  // Require auth — without this, anyone on the same WiFi could remotely
  // unpair a device they don't own.
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  // Send the sealed success response FIRST, while the session that seals it is
  // still live. sessionsWipeAll() below zeroes g_req.sess->sk, so sealing after
  // the wipe would produce a response the phone can't open.
  fsec::apiSend(200,"{\"unpaired\":true}");
  // Now forget the phone: clear the trusted-phone store + all live sessions.
  fsec::phonesClearAll();
  fsec::sessionsWipeAll();
}

void handleApiLock(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  clearKeyCache();
  fav_wipe(pinBuf, sizeof(pinBuf));
  // Zeroise the BIP-39 seed alongside the Nostr key — both are equally
  // sensitive (the seed actually derives more, including the Nostr key).
  fav_wipe(wallet.seed, 64);
  wallet.hasSeed = false;
  wallet.unlocked=false;
  UV_FORGET();
  LOG_BOOT("[API] Remote lock OK\n");
  g_remoteLockDirty=true;   // tell main loop to redraw screen (unlocked→locked)
  fsec::apiSend(200,"{\"unlocked\":false}");
}

// ── Raw hash signing endpoint ─────────────────────────────────────────────
// PWA sends pre-computed event ID (32-byte hex), device signs via main loop.
// Returns sig via same poll mechanism as /api/sign to avoid cross-task issues.
static char iosSigHash[65]={0};   // hex hash to sign
static char iosSigResult[129]={0}; // hex signature result
static volatile bool iosSigPending=false, iosSigReady=false;

void handleApiSigDirect(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  if(!wallet.exists||!wallet.unlocked){fsec::apiSend(403,"{\"error\":\"Keys locked\"}");return;}
  if(iosSignPending||pendingAutoSign||iosSigPending){
    LOG_SIG("[sig] 409 busy: signPending=%d(appr=%d rej=%d) autoSign=%d sigPending=%d(ready=%d)\n",
            (int)iosSignPending,(int)iosSignApproved,(int)iosSignRejected,(int)pendingAutoSign,(int)iosSigPending,(int)iosSigReady);
    fsec::apiSend(409,"{\"error\":\"Device busy\"}");return;
  }
  JsonDocument doc;
  if(deserializeJson(doc,fsec::apiReadBody())){fsec::apiSend(400,"{\"error\":\"Invalid JSON\"}");return;}
  const char* idHex = doc["id"]|"";
  int evKind = doc["kind"]|1;
  if(strlen(idHex)!=64){fsec::apiSend(400,"{\"error\":\"id must be 64 hex chars\"}");return;}
  if(!signingModeAutoApproveHash(evKind)){   // 11ev (#76): the kind is the client's word
    fsec::apiSend(403,"{\"error\":\"Manual approval required — use /api/sign\"}");
    return;
  }
  // 28 Sep 2026: sign INLINE, exactly as /api/sign does. This used to hand
  // the hash to loop() - but loop() does not run while the KEY sits in any
  // blocking menu (home grid, Settings...), so the sign never happened, the
  // 10 s watchdog (also in loop) never fired, iosSigPending stayed set and
  // every later /api/sig answered 409 "Device busy" until a reboot. Josh:
  // "Sending to device... Follow failed" with four instant POSTs.
  // The PWA accepts a signature in this response and skips the poll; the
  // 202+poll path below is kept only as the fallback if the sign fails to
  // run here (it should not).
  uint8_t msg[32], sig[64];
  if(fromHex(idHex, msg, 32)){
    pwrBoost();
    bool ok = favilla::se_schnorr_sign(msg, sig);
    pwrIdle();
    if(ok){
      char sigHex[129]; toHex(sig, 64, sigHex);
      LOG_SIG("[sig] kind %d signed inline\n", evKind);
      // 7 Oct 2026: this hash-only route (the PWA's follow/unfollow and profile
      // updates) signed silently - every other signature path raises
      // pendingAutoSignDisplay so the device reacts. Do the same here.
      {
        char lab[48];
        if      (evKind == 3) snprintf(lab, sizeof lab, "Contact list");
        else if (evKind == 0) snprintf(lab, sizeof lab, "Profile update");
        else                  snprintf(lab, sizeof lab, "Sign (kind %d)", evKind);
        strncpy((char*)pendingAutoSignLabel, lab, sizeof(pendingAutoSignLabel)-1);
        pendingAutoSignDisplay = true;
        lastActivity = millis();
      }
      fsec::apiSend(200, String("{\"sig\":\"") + sigHex + "\"}");
      return;
    }
    LOG_SIG("[sig] inline sign FAILED - deferring to loop\n");
  }
  strncpy(iosSigHash, idHex, 64); iosSigHash[64]=0;
  iosSigResult[0]=0; iosSigPending=true; iosSigReady=false;
  fsec::apiSend(202,"{\"status\":\"signing\"}");
}

void handleApiSigResult(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  if(iosSigReady){
    String resp=String("{\"sig\":\"")+iosSigResult+"\"}";
    iosSigReady=false; iosSigPending=false; iosSigHash[0]=0;
    fsec::apiSend(200,resp); return;
  }
  if(!iosSigPending){fsec::apiSend(200,"{\"error\":\"expired\"}");return;}
  fsec::apiSend(200,"{\"status\":\"signing\"}");
}

// ── NIP-44/NIP-04 decrypt + NIP-44 encrypt API ───────────────────────────
// Used by the PWA for direct messaging. Decrypt auto-detects NIP-04 vs
// NIP-44 by the "?iv=" marker (NIP-04 uses AES-CBC + base64 with the iv
// suffix; NIP-44 is base64 + version byte). Encrypt is always NIP-44 v2
// spec-compliant for forward compatibility (NIP-17 messages).
// All key material wiped from stack after use. Auth required.

void handleApiNip44Decrypt() {
  apiAddCORS();
  pwrBoost();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    pwrIdle(); return;
  }
  if (!wallet.exists || !wallet.unlocked) {
    fsec::apiSend(403, "{\"error\":\"Keys locked\"}");
    pwrIdle(); return;
  }
  {   // 11au: Manual mode asks before reading; 11fz: so does the reading limit
    int rc = readCheck(READ_PHONE);
    if (rc == READ_NO) { fsec::apiSend(403, "{\"error\":\"Reading refused on the KEY\"}"); pwrIdle(); return; }
    if (rc == READ_ASK) {
      readGateAsk("Your phone", false, readAskFor(READ_PHONE));
      fsec::apiSend(202, "{\"status\":\"read-approval\",\"retry_ms\":1500}");
      pwrIdle(); return;
    }
  }

  // Body: {their_pubkey: "<64hex>", ciphertext: "<NIP-04 or NIP-44 encoded>"}
  String body = fsec::apiReadBody();
  if (body.length() > 16384) {
    fsec::apiSend(400, "{\"error\":\"Body too large\"}");
    pwrIdle(); return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, body)) {
    fsec::apiSend(400, "{\"error\":\"Invalid JSON\"}");
    pwrIdle(); return;
  }
  const char* theirPubHex = doc["their_pubkey"] | "";
  const char* ct = doc["ciphertext"] | "";
  if (strlen(theirPubHex) != 64 || strlen(ct) == 0) {
    fsec::apiSend(400, "{\"error\":\"Missing their_pubkey or ciphertext\"}");
    pwrIdle(); return;
  }

  uint8_t their[32];
  if (!fromHex(theirPubHex, their, 32)) {
    fsec::apiSend(400, "{\"error\":\"Bad pubkey hex\"}");
    pwrIdle(); return;
  }

  // nip_decrypt auto-detects NIP-04 (?iv= suffix) vs NIP-44 (version byte).
  // ECDH on the isolated signer; nullptr priv is correct (see nostr_ecdh()).
  String plaintext = nip_decrypt(nullptr, their, ct);

  if (plaintext.length() == 0) {
    fsec::apiSend(422, "{\"error\":\"Decrypt failed\"}");
    pwrIdle(); return;
  }

  JsonDocument resp;
  resp["plaintext"] = plaintext;
  String out;
  serializeJson(resp, out);
  fsec::apiSend(200, out);
  pwrIdle();
}

void handleApiNip44Encrypt() {
  apiAddCORS();
  pwrBoost();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    pwrIdle(); return;
  }
  if (!wallet.exists || !wallet.unlocked) {
    fsec::apiSend(403, "{\"error\":\"Keys locked\"}");
    pwrIdle(); return;
  }

  String body = fsec::apiReadBody();
  if (body.length() > 16384) {
    fsec::apiSend(400, "{\"error\":\"Body too large\"}");
    pwrIdle(); return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, body)) {
    fsec::apiSend(400, "{\"error\":\"Invalid JSON\"}");
    pwrIdle(); return;
  }
  const char* theirPubHex = doc["their_pubkey"] | "";
  const char* plaintext = doc["plaintext"] | "";
  if (strlen(theirPubHex) != 64) {
    fsec::apiSend(400, "{\"error\":\"Missing their_pubkey\"}");
    pwrIdle(); return;
  }
  if (!plaintext) {
    fsec::apiSend(400, "{\"error\":\"Missing plaintext\"}");
    pwrIdle(); return;
  }

  uint8_t their[32];
  if (!fromHex(theirPubHex, their, 32)) {
    fsec::apiSend(400, "{\"error\":\"Bad pubkey hex\"}");
    pwrIdle(); return;
  }

  // Nonce: always the KEY's (11as). A caller-supplied nonce was accepted
  // here before; the PWA never sent one, and a phone choosing nonces is a
  // surface with no use.
  uint8_t nonce[32];
  if (!favillaRandom(nonce, 32)) { fsec::apiSend(503, "{\"error\":\"No randomness from the secure element\"}"); pwrIdle(); return; }

  // Encrypt with bunker-variant (spec-compliant padding for interop).
  // ECDH on the isolated signer; nullptr priv is correct (see nostr_ecdh()).
  String ciphertext = nip44_encrypt_bunker(nullptr, their, plaintext, nonce);

  if (ciphertext.length() == 0) {
    fsec::apiSend(500, "{\"error\":\"Encrypt failed\"}");
    pwrIdle(); return;
  }

  JsonDocument resp;
  resp["ciphertext"] = ciphertext;
  // Echo nonce for caller convenience (especially when device generated it)
  char nonceOut[65];
  toHex(nonce, 32, nonceOut);
  resp["nonce"] = nonceOut;
  String out;
  serializeJson(resp, out);
  fsec::apiSend(200, out);
  pwrIdle();
}


void handleApiNip04Encrypt() {
  apiAddCORS();
  pwrBoost();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    pwrIdle(); return;
  }
  if (!wallet.exists || !wallet.unlocked) {
    fsec::apiSend(403, "{\"error\":\"Keys locked\"}");
    pwrIdle(); return;
  }

  String body = fsec::apiReadBody();
  if (body.length() > 16384) {
    fsec::apiSend(400, "{\"error\":\"Body too large\"}");
    pwrIdle(); return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, body)) {
    fsec::apiSend(400, "{\"error\":\"Invalid JSON\"}");
    pwrIdle(); return;
  }
  const char* theirPubHex = doc["their_pubkey"] | "";
  const char* plaintext = doc["plaintext"] | "";
  if (strlen(theirPubHex) != 64) {
    fsec::apiSend(400, "{\"error\":\"Missing their_pubkey\"}");
    pwrIdle(); return;
  }
  if (!plaintext) {
    fsec::apiSend(400, "{\"error\":\"Missing plaintext\"}");
    pwrIdle(); return;
  }

  uint8_t their[32];
  if (!fromHex(theirPubHex, their, 32)) {
    fsec::apiSend(400, "{\"error\":\"Bad pubkey hex\"}");
    pwrIdle(); return;
  }

  // NIP-04 IV, 16 bytes, always the KEY's (11as; a caller-supplied iv is no longer accepted).
  uint8_t iv[16];
  if (!favillaRandom(iv, 16)) { fsec::apiSend(503, "{\"error\":\"No randomness from the secure element\"}"); pwrIdle(); return; }

  // ECDH on the isolated signer; nullptr priv is correct (see nostr_ecdh()).
  String ciphertext = nip04_encrypt_raw(nullptr, their, plaintext, iv);

  if (ciphertext.length() == 0) {
    fsec::apiSend(500, "{\"error\":\"Encrypt failed\"}");
    pwrIdle(); return;
  }

  JsonDocument resp;
  resp["ciphertext"] = ciphertext;
  char ivOut[33];
  toHex(iv, 16, ivOut);
  resp["iv"] = ivOut;
  String out;
  serializeJson(resp, out);
  fsec::apiSend(200, out);
  pwrIdle();
}


// ── NIP-17 seal-build async state ───────────────────────────────────────────
// Mirrors /api/sig pattern: HTTP handler validates + queues, main loop does
// the heavy ATECC work, PWA polls /api/nip17/seal-build/result for completion.
// This avoids blocking the web server during ~1.5s of secure-element ops.
static char sealBuildId[37] = {0};               // request id from PWA
static char sealBuildRecipient[65] = {0};        // hex recipient pubkey
#define SEAL_RUMOR_SZ  EVENT_JSON_SZ  // was 4096 — a long DM's rumor (content + envelope) overflowed
                                       // this, which is exactly where long NIP-17 messages were cut.
                                       // PSRAM-backed, so 16KB is cheap.
#define SEAL_RESULT_SZ 24576           // was 6144 — signed seal = base64(nip44(rumor)) ≈ 1.37× rumor
                                       // + kind:13 envelope; 24KB covers a full 16KB rumor with margin
static char* sealBuildRumor  = nullptr;   // canonical kind:14 rumor JSON (PSRAM, ps_malloc at boot)
static char* sealBuildResult = nullptr;   // built signed seal JSON (PSRAM, ps_malloc at boot)
static volatile bool sealBuildPending = false;
static volatile bool sealBuildApproved = false;
static volatile bool sealBuildReady = false;
static volatile bool sealBuildFailed = false;

// Clears the shared sign/approval globals so PWA mode starts clean after bunker
// deactivation (see forward-declaration comment above bunkerClearSignState).
void bunkerClearSignState(){
  pendingApproval = false;
  pendingAutoSign = false;
  pendingAutoSignDisplay = false;
  iosSignPending = false;
  iosSignApproved = false;
  iosSignRejected = false;
  iosSigPending = false;
  iosSigReady = false;
  sealBuildPending = false;
  if(iosSignEvent)  iosSignEvent[0] = 0;
  if(iosSignResult) iosSignResult[0] = 0;
  iosSignApprovedAt = 0;
  iosSigHash[0] = 0;
  iosPreEventId[0] = 0;
}
static volatile bool sealBuildNeedsApproval = false;
static char sealBuildPreview[80] = {0};          // first chars of rumor content for approval screen
static char sealBuildRecipShort[40] = {0};       // recipient short form for approval screen

void handleApiNip17SealBuild() {
  apiAddCORS();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    return;
  }
  if (!wallet.exists || !wallet.unlocked) {
    fsec::apiSend(403, "{\"error\":\"Keys locked\"}");
    return;
  }
  // Concurrency guard — only one seal-build (or other sign) at a time
  if (sealBuildPending || iosSignPending || pendingAutoSign || iosSigPending) {
    fsec::apiSend(409, "{\"error\":\"Device busy\"}");
    return;
  }

  String body = fsec::apiReadBody();
  // 2× rumor + wrapper: rumor_json arrives JSON-escaped inside the body, so
  // worst-case escaping roughly doubles it. Heap String — no fixed buffer.
  if (body.length() > (SEAL_RUMOR_SZ * 2) + 4096) {
    fsec::apiSend(400, "{\"error\":\"Body too large\"}");
    return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, body)) {
    fsec::apiSend(400, "{\"error\":\"Invalid JSON\"}");
    return;
  }
  const char* reqId = doc["id"] | "";
  const char* recipientHex = doc["recipient_pubkey"] | "";
  const char* rumorJson = doc["rumor_json"] | "";
  if (strlen(reqId) < 8 || strlen(reqId) > 36) {
    fsec::apiSend(400, "{\"error\":\"Invalid id\"}");
    return;
  }
  if (strlen(recipientHex) != 64) {
    fsec::apiSend(400, "{\"error\":\"Bad recipient pubkey\"}");
    return;
  }
  size_t rumorLen = strlen(rumorJson);
  if (rumorLen == 0) {
    fsec::apiSend(400, "{\"error\":\"Bad rumor JSON\"}");
    return;
  }
  if (rumorLen >= SEAL_RUMOR_SZ) {
    // Distinct error so an oversized DM fails loudly and diagnosably instead
    // of masquerading as malformed JSON (the old message sent debugging the
    // wrong way when long DMs got rejected here).
    fsec::apiSend(400, "{\"error\":\"Rumor too large\"}");
    return;
  }

  // Validate recipient is hex
  uint8_t tmpHex[32];
  if (!fromHex(recipientHex, tmpHex, 32)) {
    fsec::apiSend(400, "{\"error\":\"Recipient not hex\"}");
    return;
  }

  // Stash params for main loop
  strncpy(sealBuildId, reqId, 36); sealBuildId[36] = 0;
  strncpy(sealBuildRecipient, recipientHex, 64); sealBuildRecipient[64] = 0;
  strncpy(sealBuildRumor, rumorJson, SEAL_RUMOR_SZ - 1);
  sealBuildRumor[SEAL_RUMOR_SZ - 1] = 0;
  sealBuildResult[0] = 0;
  sealBuildReady = false;
  sealBuildFailed = false;

  // Build approval screen text — extract content snippet from the rumor JSON
  // for honest "what am I approving" display. Same parse that the main loop
  // will do, but here we only need the content string.
  {
    JsonDocument rdoc;
    if (deserializeJson(rdoc, rumorJson) == DeserializationError::Ok) {
      const char* content = rdoc["content"] | "";
      size_t cl = strlen(content);
      if (cl > 0) {
        size_t copyLen = cl > 60 ? 60 : cl;
        memcpy(sealBuildPreview, content, copyLen);
        sealBuildPreview[copyLen] = 0;
        if (cl > 60) strcat(sealBuildPreview, "...");
      } else {
        sealBuildPreview[0] = 0;
      }
    } else {
      sealBuildPreview[0] = 0;
    }
  }
  // Recipient short form: first 8 + last 4 of hex
  snprintf(sealBuildRecipShort, sizeof(sealBuildRecipShort),
           "%.8s..%s", recipientHex, recipientHex + 60);

  bool autoApprove = signingModeAutoApprove(13);
  sealBuildApproved = autoApprove;
  sealBuildNeedsApproval = !autoApprove;
  sealBuildPending = true;

  if (autoApprove) {
    // Auto-sign label so device shows briefly what just got signed
    snprintf((char*)pendingAutoSignLabel, sizeof(pendingAutoSignLabel),
             "DM to %s", sealBuildRecipShort);
  } else {
    // Manual approval — engage the device approval flow
    // 11hb: the screen shows the message itself and who it goes to. Until now
    // this path set only the title, so the body still held the PREVIOUS sign
    // request's text (or nothing) under "DM (encrypted)".
    approvalExtrasClear();
    approvalBody[0] = 0;
    g_approval_scroll = 0;
    g_signKind = 13;
    snprintf(approvalLine1, sizeof(approvalLine1), "Private message");
    snprintf(approvalLine2, sizeof(approvalLine2), "to %s", sealBuildRecipShort);
    if(!apvShortBech("npub", recipientHex, approvalSub[0] + 3, sizeof approvalSub[0] - 3)) snprintf(approvalSub[0] + 3, sizeof approvalSub[0] - 3, "%s", sealBuildRecipShort);
    memcpy(approvalSub[0], "to ", 3);
    {
      JsonDocument rdoc;
      if(deserializeJson(rdoc, sealBuildRumor) == DeserializationError::Ok){
        const char* c = rdoc["content"] | "";
        if(c[0]) apvAppendContent(c); else approvalBodyAppend("(no text)");
        char h[48]; int n = rdoc["tags"].size(); snprintf(h, sizeof h, "Kind %d message, %d tag%s", (int)(rdoc["kind"] | 14), n, n == 1 ? "" : "s");
        approvalDetailsAppend(h);
      } else approvalBodyAppend("(the message could not be read)");
    }
    lastActivity = millis();
    buzzerSignRequest();
  }

  // Return immediately — main loop will do the actual work
  String resp = String("{\"status\":\"signing\",\"id\":\"") + sealBuildId + "\"}";
  fsec::apiSend(202, resp);
}

void handleApiNip17SealBuildResult() {
  apiAddCORS();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    return;
  }
  // 19 Oct 2026 (N8): keep the String alive for the whole handler. The old
  // httpIo.arg("id").c_str() pointed into a temporary freed at the end of
  // the statement, so every strcmp below read freed heap.
  String reqIdArg = httpIo.arg("id");
  const char* reqId = reqIdArg.c_str();
  if (!reqId || strlen(reqId) == 0) {
    fsec::apiSend(400, "{\"error\":\"Missing id\"}");
    return;
  }
  // If a result is ready and matches the requested id, return it
  if (sealBuildReady && strcmp(reqId, sealBuildId) == 0) {
    String body = String("{\"status\":\"approved\",\"seal\":") + sealBuildResult + "}";
    sealBuildReady = false;
    sealBuildPending = false;
    sealBuildResult[0] = 0;
    sealBuildId[0] = 0;
    fsec::apiSend(200, body);
    return;
  }
  if (sealBuildFailed && strcmp(reqId, sealBuildId) == 0) {
    sealBuildFailed = false;
    sealBuildPending = false;
    sealBuildId[0] = 0;
    fsec::apiSend(200, "{\"status\":\"rejected\"}");
    return;
  }
  if (sealBuildPending && strcmp(reqId, sealBuildId) == 0) {
    fsec::apiSend(200, "{\"status\":\"pending\"}");
    return;
  }
  fsec::apiSend(200, "{\"status\":\"expired\"}");
}


// ── NIP-17 wrap-decrypt async state ─────────────────────────────────────────
// Combined two-stage decrypt: outer wrap (kind:1059) → seal (kind:13) → rumor.
// Done in ONE main-loop pass with one key load. Halves receive time.
static char wrapDecryptId[37] = {0};
static char wrapDecryptPubkey[65] = {0};
#define WRAP_CONTENT_SZ 32768  // was 3072 — incoming gift-wrap ciphertext of a long DM's seal
                                // (base64(nip44(~24KB seal)) ≈ 31KB). 3KB made long INCOMING
                                // DMs undecryptable. PSRAM-backed.
#define WRAP_RESULT_SZ  24576   // was 4096 — decrypted seal JSON, mirrors SEAL_RESULT_SZ
static char* wrapDecryptContent = nullptr;   // (PSRAM, ps_malloc at boot)
static char* wrapDecryptResult  = nullptr;   // raw rumor JSON only (PSRAM, ps_malloc at boot)
static char wrapDecryptSealPub[65] = {0};         // seal author pubkey hex
static char wrapDecryptRecipHint[65] = {0};       // recipient pubkey hint for self-copy recovery
static volatile bool wrapDecryptPending = false;
static volatile bool wrapDecryptReady = false;
static volatile bool wrapDecryptFailed = false;
static volatile unsigned long wrapDecryptStartedMs = 0;   // when the current request was accepted

void handleApiNip17WrapDecrypt() {
  apiAddCORS();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    return;
  }
  if (!wallet.exists || !wallet.unlocked) {
    fsec::apiSend(403, "{\"error\":\"Keys locked\"}");
    return;
  }
  {   // 11au: Manual mode asks before reading; 11fz: so does the reading limit
    int rc = readCheck(READ_PHONE);
    if (rc == READ_NO) { fsec::apiSend(403, "{\"error\":\"Reading refused on the KEY\"}"); return; }
    if (rc == READ_ASK) {
      readGateAsk("Your phone", false, readAskFor(READ_PHONE));
      fsec::apiSend(202, "{\"status\":\"read-approval\",\"retry_ms\":1500}");
      return;
    }
  }
  if (wrapDecryptPending) {
    // 10 Oct 2026: a finished result the phone never collected (its poll timed
    // out, the tab reloaded) used to hold the lock for ever -- every later
    // wrap-decrypt got 409 until reboot. A finished-but-uncollected result is
    // evicted here and the new request proceeds; only a decrypt that is
    // actually running answers busy, and it says for how long.
    if (wrapDecryptReady || wrapDecryptFailed) {
      Serial.printf("[wrap-dec] evicting uncollected result %s\n", wrapDecryptId);
      wrapDecryptReady = false; wrapDecryptFailed = false; wrapDecryptPending = false;
      wrapDecryptResult[0] = 0; wrapDecryptSealPub[0] = 0; wrapDecryptId[0] = 0;
    } else {
      String busy = String("{\"error\":\"Wrap-decrypt busy\",\"pending_id\":\"") + wrapDecryptId +
                    "\",\"age_ms\":" + String((unsigned long)(millis() - wrapDecryptStartedMs)) + "}";
      fsec::apiSend(409, busy);
      return;
    }
  }

  String body = fsec::apiReadBody();
  // Wrap ciphertext arrives JSON-escaped inside the body (base64 doesn't
  // escape, so ~1× plus wrapper). Heap String — no fixed buffer.
  if (body.length() > WRAP_CONTENT_SZ + 4096) {
    fsec::apiSend(400, "{\"error\":\"Body too large\"}");
    return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, body)) {
    fsec::apiSend(400, "{\"error\":\"Invalid JSON\"}");
    return;
  }
  const char* reqId = doc["id"] | "";
  const char* wrapPubHex = doc["wrap_pubkey"] | "";
  const char* wrapContent = doc["wrap_content"] | "";
  const char* recipHint = doc["recipient_hint"] | "";
  if (strlen(reqId) < 8 || strlen(reqId) > 36) {
    fsec::apiSend(400, "{\"error\":\"Invalid id\"}");
    return;
  }
  if (strlen(wrapPubHex) != 64) {
    fsec::apiSend(400, "{\"error\":\"Bad wrap_pubkey\"}");
    return;
  }
  size_t contentLen = strlen(wrapContent);
  if (contentLen == 0 || contentLen >= WRAP_CONTENT_SZ) {
    fsec::apiSend(400, "{\"error\":\"Bad wrap_content\"}");
    return;
  }
  uint8_t tmpHex[32];
  if (!fromHex(wrapPubHex, tmpHex, 32)) {
    fsec::apiSend(400, "{\"error\":\"Pubkey not hex\"}");
    return;
  }

  strncpy(wrapDecryptId, reqId, 36); wrapDecryptId[36] = 0;
  strncpy(wrapDecryptPubkey, wrapPubHex, 64); wrapDecryptPubkey[64] = 0;
  strncpy(wrapDecryptContent, wrapContent, WRAP_CONTENT_SZ - 1);
  wrapDecryptContent[WRAP_CONTENT_SZ - 1] = 0;
  // Self-copy recovery: when the seal turns out to be authored by us, we
  // can't ECDH(self,self) to read it — we need the original recipient's
  // pubkey. The PWA supplies it as recipient_hint (from the wrap's
  // 'recipient' tag). Store it for the main-loop decrypt; empty if absent.
  if (strlen(recipHint) == 64) { strncpy(wrapDecryptRecipHint, recipHint, 64); wrapDecryptRecipHint[64] = 0; }
  else { wrapDecryptRecipHint[0] = 0; }
  wrapDecryptResult[0] = 0;
  wrapDecryptReady = false;
  wrapDecryptFailed = false;
  wrapDecryptStartedMs = millis();
  wrapDecryptPending = true;

  String resp = String("{\"status\":\"signing\",\"id\":\"") + wrapDecryptId + "\"}";
  fsec::apiSend(202, resp);
}

void handleApiNip17WrapDecryptResult() {
  apiAddCORS();
  if (!fsec::apiCheckAuth2()) {
    fsec::apiSend(401, "{\"error\":\"Unauthorized\"}");
    return;
  }
  // 19 Oct 2026 (N8): keep the String alive for the whole handler. The old
  // httpIo.arg("id").c_str() pointed into a temporary freed at the end of
  // the statement, so every strcmp below read freed heap.
  String reqIdArg = httpIo.arg("id");
  const char* reqId = reqIdArg.c_str();
  if (!reqId || strlen(reqId) == 0) {
    fsec::apiSend(400, "{\"error\":\"Missing id\"}");
    return;
  }
  if (wrapDecryptReady && strcmp(reqId, wrapDecryptId) == 0) {
    String body = String("{\"status\":\"approved\",\"rumor\":") + wrapDecryptResult
                + ",\"seal_pubkey\":\"" + wrapDecryptSealPub + "\"}";
    wrapDecryptReady = false;
    wrapDecryptPending = false;
    wrapDecryptResult[0] = 0;
    wrapDecryptSealPub[0] = 0;
    wrapDecryptId[0] = 0;
    fsec::apiSend(200, body);
    return;
  }
  if (wrapDecryptFailed && strcmp(reqId, wrapDecryptId) == 0) {
    wrapDecryptFailed = false;
    wrapDecryptPending = false;
    wrapDecryptId[0] = 0;
    fsec::apiSend(200, "{\"status\":\"failed\"}");
    return;
  }
  if (wrapDecryptPending && strcmp(reqId, wrapDecryptId) == 0) {
    fsec::apiSend(200, "{\"status\":\"pending\"}");
    return;
  }
  fsec::apiSend(200, "{\"status\":\"expired\"}");
}


void handleApiSign(){
  apiAddCORS();
  pwrBoost();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");pwrIdle();return;}
  if(!wallet.exists||!wallet.unlocked){fsec::apiSend(403,"{\"error\":\"Keys locked\"}");pwrIdle();return;}
  if(iosSignPending){fsec::apiSend(409,"{\"error\":\"Pending\"}");pwrIdle();return;}
  if(pendingAutoSign){fsec::apiSend(409,"{\"error\":\"Pending\"}");pwrIdle();return;}
  // PSRAM allocator: a long kind:1 note parses into a large JsonDocument; on the
  // default allocator that chews scarce INTERNAL heap (same failure mode as the
  // old kind:3 path). Route it to PSRAM like the other signing docs.
  JsonDocument doc(&g_psramJson);
  if(deserializeJson(doc,fsec::apiReadBody())){fsec::apiSend(400,"{\"error\":\"Invalid JSON\"}");return;}
  const char* reqId=doc["id"]|""; JsonObject evt=doc["event"];
  if(!evt||!strlen(reqId)){fsec::apiSend(400,"{\"error\":\"Missing id or event\"}");return;}
  if(!evt.containsKey("pubkey")){char ph[65];toHex(wallet.pub,32,ph);evt["pubkey"]=String(ph);}
  if(!evt.containsKey("created_at")||(long)evt["created_at"]==0){time_t now;time(&now);evt["created_at"]=(long)now;}
  if(!evt.containsKey("tags")) evt["tags"].to<JsonArray>();
  size_t evLen=serializeJson(evt,iosSignEvent,EVENT_JSON_SZ);
  if(evLen==0||evLen>=EVENT_JSON_SZ-1){fsec::apiSend(413,"{\"error\":\"Event too large for /api/sign; use /api/sig\"}");return;}
  strncpy(iosSignId,reqId,36);iosSignId[36]=0;iosSignResult[0]=0;
  // 11an (audit finding 1): the KEY computes the event id itself and checks
  // the phone's pre_id against it before anything is shown or signed. Until
  // 11an the pre_id was signed unchecked. A missing pre_id is fine (the KEY's
  // id is used); a wrong one is refused here with 400.
  const char* preId = doc["pre_id"]|"";
  {
    uint8_t keyId[32];
    if(!computeEventId(iosSignEvent,keyId)){
      iosPreEventId[0]=0;
      fsec::apiSend(400,"{\"error\":\"Event cannot be hashed the way clients hash it (non-integer number, object in tags, or NUL in a string)\"}");
      return;
    }
    char keyIdHex[65]; toHex(keyId,32,keyIdHex);
    uint8_t claimed[32];
    if(strlen(preId)==64 && (!fromHex(preId,claimed,32) || memcmp(claimed,keyId,32)!=0)){
      LOG_SIG("[sign] REFUSED /api/sign: pre_id %.16s... is not the id of the event sent (%.16s...)\n", preId, keyIdHex);
      iosPreEventId[0]=0;
      fsec::apiSend(400,"{\"error\":\"pre_id does not match the event\"}");
      return;
    }
    memcpy(iosPreEventId,keyIdHex,64); iosPreEventId[64]=0;
  }
  int evKind=evt["kind"]|0;
  buildApprovalLines(evt);
  if(signingModeAutoApprove(evKind)){
    // Auto-sign INLINE in the API handler. Previously this set
    // pendingAutoSign=true and deferred to the main loop, but that
    // had two problems:
    //   1. Main loop's pendingAutoSign branch only runs in the state
    //      dispatch — so signing hung if the device was inside any
    //      sub-menu (Settings, Network, etc.)
    //   2. Wasted 150-450ms of poll latency for a sign that needs no
    //      user input
    // Now the camServerTask signs synchronously and returns the result
    // in the same 200 response. PWA's first poll never has to fire.
    iosSignPending=true;
    if(signNostrEvent(iosSignEvent,iosSignResult,EVENT_JSON_SZ)){
      iosSignApproved=true;
      // Display-only flag — main loop will render the dispAutoSigning
      // tick whenever it next reaches the dispatch. Doesn't block this
      // response or sign anything (that's already done).
      strncpy((char*)pendingAutoSignLabel,approvalLine1,sizeof(pendingAutoSignLabel)-1);
      pendingAutoSignDisplay=true;
      lastActivity=millis();
      // Build the same response handleApiSignResult would have built
      static char* autoRespBuf = nullptr;   // EVENT_JSON_SZ+256 — PSRAM, lazy alloc
      if(!autoRespBuf){ autoRespBuf=(char*)ps_malloc(EVENT_JSON_SZ + 256); if(!autoRespBuf) autoRespBuf=(char*)malloc(EVENT_JSON_SZ + 256); }
      if(!autoRespBuf){ fsec::apiSend(500,"{\"error\":\"OOM\"}"); iosSignPending=false; pwrIdle(); return; }
      size_t len = strlen(iosSignResult);
      bool resultValid = (len > 2) && (iosSignResult[0] == '{') && (iosSignResult[len-1] == '}');
      if(resultValid){
        snprintf(autoRespBuf, EVENT_JSON_SZ + 256,
          "{\"status\":\"approved\",\"id\":\"%s\",\"signed_event\":%s,\"sig\":\"%s\",\"event_id\":\"%s\"}",
          iosSignId, iosSignResult, iosSignSigHex, iosPreEventId);
      } else {
        snprintf(autoRespBuf, EVENT_JSON_SZ + 256,
          "{\"status\":\"approved\",\"id\":\"%s\",\"signed_event\":null,\"sig\":\"%s\",\"event_id\":\"%s\"}",
          iosSignId, iosSignSigHex, iosPreEventId);
      }
      // Clear state so next sign starts fresh — the PWA doesn't need
      // to poll /sign/result for this one because the response above
      // already contains the result.
      iosSignApproved=false;
      iosSignPending=false;
      iosPreEventId[0]=0;
      fsec::apiSend(200,autoRespBuf);
      pwrIdle(); return;
    }
    // Sign failed — fall through to manual approval path
    iosSignPending=false;
  }
  iosSignPending=true;iosSignApproved=false;iosSignRejected=false;pendingApproval=true;lastActivity=millis();buzzerSignRequest();
  fsec::apiSend(202,String("{\"status\":\"pending\",\"id\":\"")+iosSignId+"\"}");
}
// Lightweight sign endpoint — accepts only the precomputed event hash,
// not the full event. Used for events that exceed MAX_JSON_SIZE (kind:3
// contact lists with thousands of follows produce 100+ KB of JSON, which
// can't be parsed safely on a device with constrained heap).
// PWA already has the unsigned event and computes the SHA256 itself; it
// only needs the device to sign the hash and return the sig.
void handleApiSignHash(){
  apiAddCORS();
  pwrBoost();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");pwrIdle();return;}
  if(!wallet.exists||!wallet.unlocked){fsec::apiSend(403,"{\"error\":\"Keys locked\"}");pwrIdle();return;}
  if(iosSignPending){fsec::apiSend(409,"{\"error\":\"Pending\"}");pwrIdle();return;}
  if(pendingAutoSign){fsec::apiSend(409,"{\"error\":\"Pending\"}");pwrIdle();return;}

  // Parse minimal body — should be <500 bytes regardless of event size.
  // Reject anything larger to defend against PWAs accidentally hitting
  // this endpoint with a full event body.
  String body = fsec::apiReadBody();
  if (body.length() > 1024) {
    fsec::apiSend(400, "{\"error\":\"Body too large for sign-hash\"}");
    pwrIdle();
    return;
  }

  JsonDocument doc;
  if(deserializeJson(doc, body)){
    fsec::apiSend(400,"{\"error\":\"Invalid JSON\"}");
    pwrIdle();
    return;
  }

  const char* reqId = doc["id"] | "";
  const char* preId = doc["pre_id"] | "";
  int evKind = doc["kind"] | -1;
  int tagCount = doc["tag_count"] | 0;
  const char* contentPreview = doc["content_preview"] | "";

  if(!strlen(reqId) || strlen(preId) != 64 || evKind < 0){
    fsec::apiSend(400, "{\"error\":\"Missing id, kind, or pre_id\"}");
    pwrIdle();
    return;
  }

  // Set up state for approval flow — same shape as handleApiSign but
  // iosSignEvent stays empty since we don't have the full event.
  iosSignEvent[0] = 0;
  strncpy(iosSignId, reqId, 36); iosSignId[36] = 0;
  iosSignResult[0] = 0;
  strncpy(iosPreEventId, preId, 64); iosPreEventId[64] = 0;

  // 11an (audit finding 1): the KEY has only a hash here. Everything else in
  // the request (kind, tag count, preview) is the phone's claim and cannot be
  // checked, so the screen says so instead of presenting the claims as the
  // event. The body is rebuilt too: before 11an this path left approvalBody
  // holding the previous event's text.
  g_signKind = evKind;   // carry kind to the contextual success icon
  approvalLine1[0] = 0;
  approvalLine2[0] = 0;
  approvalExtrasClear();
  snprintf(approvalLine1, sizeof(approvalLine1), "Hash only");
  const char* kindName = evKind == 3 ? "contact list" : evKind == 0 ? "profile update" : evKind == 1 ? "note"
                       : evKind == 30023 ? "long-form post" : "event";
  snprintf(approvalLine2, sizeof(approvalLine2), "kind %d %s, not checked", evKind, kindName);
  approvalBody[0] = 0;
  {
    char b[256];
    snprintf(b, sizeof(b), "The phone sent only the hash of this event, so the KEY cannot read what it says.\n\nThe phone says it is a %s (kind %d)", kindName, evKind);
    approvalBodyAppend(b);
    if(evKind == 3){ snprintf(b, sizeof(b), " with %d follows", tagCount); approvalBodyAppend(b); }
    else if(tagCount > 0){ snprintf(b, sizeof(b), " with %d tags", tagCount); approvalBodyAppend(b); }
    approvalBodyAppend(".");
    if(contentPreview[0]){ approvalBodyAppend("\n\nPreview, as claimed:\n"); approvalBodyAppend(contentPreview); }
    snprintf(b, sizeof(b), "\n\nid %.16s...", preId); approvalBodyAppend(b);
  }

  if (signingModeAutoApproveHash(evKind)) {   // 11ev (#76): the kind is the client's word
    // Auto-sign path — sign the hash directly, no approval screen needed.
    iosSignPending = true;
    uint8_t msg[32];
    if (!fromHex(iosPreEventId, msg, 32)) {
      fsec::apiSend(500, "{\"error\":\"Bad pre_id hex\"}");
      iosSignPending = false;
      pwrIdle();
      return;
    }
    uint8_t sig[64]; bool ok = favilla::se_schnorr_sign(msg, sig);
    if (!ok) {
      fsec::apiSend(500, "{\"error\":\"Sign failed\"}");
      iosSignPending = false;
      pwrIdle();
      return;
    }
    char sig_hex[129];
    toHex(sig, 64, sig_hex);
    strncpy(iosSignSigHex, sig_hex, 128); iosSignSigHex[128] = 0;
    iosSignApproved = true;
    strncpy((char*)pendingAutoSignLabel, approvalLine1, sizeof(pendingAutoSignLabel) - 1);
    pendingAutoSignDisplay = true;
    lastActivity = millis();
    static char autoRespBuf[512];
    snprintf(autoRespBuf, sizeof(autoRespBuf),
      "{\"status\":\"approved\",\"id\":\"%s\",\"sig\":\"%s\",\"event_id\":\"%s\"}",
      iosSignId, iosSignSigHex, iosPreEventId);
    fsec::apiSend(200, autoRespBuf);
    iosSignApproved = false;
    iosSignPending = false;
    iosPreEventId[0] = 0;
    pwrIdle();
    return;
  }

  // Manual approval path — set pending flag, return 202, wait for user button
  iosSignPending = true;
  iosSignApproved = false;
  iosSignRejected = false;
  pendingApproval = true;
  lastActivity = millis();
  buzzerSignRequest();
  fsec::apiSend(202, String("{\"status\":\"pending\",\"id\":\"") + iosSignId + "\"}");
  pwrIdle();
}

void handleApiSignResult(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  String id=httpIo.arg("id");
  if(id!=String(iosSignId)){fsec::apiSend(404,"{\"error\":\"Unknown id\"}");return;}
  bool hasSignedEvent = strlen(iosSignResult) > 0;
  bool hasSig = strlen(iosSignSigHex) == 128;
  if(iosSignApproved && (hasSignedEvent || hasSig)){
    static char* respBuf = nullptr;   // EVENT_JSON_SZ+256 — PSRAM, lazy alloc
    if(!respBuf){ respBuf=(char*)ps_malloc(EVENT_JSON_SZ + 256); if(!respBuf) respBuf=(char*)malloc(EVENT_JSON_SZ + 256); }
    if(!respBuf){ fsec::apiSend(500,"{\"error\":\"OOM\"}"); return; }
    // Return BOTH signed_event (for backwards compat) AND sig hex separately.
    // The PWA can prefer sig — the device only knows how to re-serialize
    // events up to EVENT_JSON_SZ (16KB), which truncates for kind-3 follow
    // lists with many tags. The PWA already has the unsigned event and the
    // pre-computed event id, so it can assemble the final signed event
    // itself given just the 64-byte sig.

    // Sanity check: if iosSignResult was truncated (event larger than
    // EVENT_JSON_SZ), the embedded JSON is invalid and would corrupt the
    // outer response. Detect by checking it ends in } — true for any
    // valid JSON object. Emit null for signed_event in that case; the
    // PWA falls back to sig + event_id assembly.
    // Sign-hash mode: iosSignResult is intentionally empty (no event body
    // exists on device), iosSignSigHex contains the sig.
    size_t len = strlen(iosSignResult);
    bool resultValid = (len > 2) && (iosSignResult[0] == '{') && (iosSignResult[len-1] == '}');
    if(resultValid){
      snprintf(respBuf, EVENT_JSON_SZ + 256,
        "{\"status\":\"approved\",\"id\":\"%s\",\"signed_event\":%s,\"sig\":\"%s\",\"event_id\":\"%s\"}",
        iosSignId, iosSignResult, iosSignSigHex, iosPreEventId);
    } else {
      LOG_SIG("[sign] sig-only response (sign-hash or truncated): sig=%.16s...\n", iosSignSigHex);
      snprintf(respBuf, EVENT_JSON_SZ + 256,
        "{\"status\":\"approved\",\"id\":\"%s\",\"signed_event\":null,\"sig\":\"%s\",\"event_id\":\"%s\"}",
        iosSignId, iosSignSigHex, iosPreEventId);
    }
    iosSignApproved=false;
    iosSignPending=false;
    iosSignApprovedAt=0;
    // Clear the PWA pre-computed event id now that the PWA has read
    // the result. Without this, the id leaks into subsequent unrelated
    // signs (e.g. kind 10002 bootstrap when bunker activates next),
    // which then sign with the wrong canonical hash and get rejected.
    iosPreEventId[0] = 0;
    fsec::apiSend(200,respBuf);
    return;
  }
  if(iosSignRejected){
    iosSignRejected=false;
    iosPreEventId[0] = 0;  // PWA flow is over; don't leak to next sign
    fsec::apiSend(200,"{\"status\":\"rejected\"}");
    return;
  }
  if(!iosSignPending){
    iosPreEventId[0] = 0;  // PWA flow is over; don't leak to next sign
    fsec::apiSend(200,"{\"status\":\"expired\"}");
    return;
  }
  fsec::apiSend(200,"{\"status\":\"pending\"}");
}
void handleApiStatus(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  String s="idle";
  if(iosSignPending) s="awaiting_approval";
  if(!wallet.unlocked) s="locked";
  // 19 Oct 2026 (review N24): "pwa" = the shell build this KEY serves. The
  // PWA trusts a build id only from this SEALED reply when deciding to
  // re-fetch its cached shell; the open /api/info copy is display-only.
  fsec::apiSend(200,String("{\"state\":\"")+s+"\",\"unlocked\":"+(wallet.unlocked?"true":"false")+",\"pwa\":\""+PWA_BUILD_ID+"\"}");
}

// Returns the current bunker URL so the PWA can display it on the
// profile page for copy/QR. The URL contains a signing secret and is
// only meaningful when bunker mode is active — when bunkerActive is
// false, returns {"active":false} so the PWA can show a "tap KEY to
// activate" placeholder instead of a stale URL.
void handleApiBunkerUrl(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  // 19 Oct 2026 (N7): same two gates as handleApiNwcGet. The URL carries the live
  // bunker master secret= : a paired phone must not pull it off a LOCKED key.
  if(!fsec::apiReqSealed()){
    fsec::apiSend(403,"{\"error\":\"Requires the encrypted session channel\"}");
    return;
  }
  if(!wallet.unlocked){
    fsec::apiSend(403,"{\"error\":\"Device locked\",\"locked\":true}");
    return;
  }
  if(!bunkerActive && !btbOn()){   // 10p: running through the phone in the NOSTR Bluetooth life
    fsec::apiSend(200,"{\"active\":false}");
    return;
  }
  String url = bunkerURI();
  // Be paranoid — bunkerURI() returns "No keys" string if wallet doesn't
  // exist. We don't want to leak that as if it were a URL.
  if(!wallet.exists || url.startsWith("No keys")){
    fsec::apiSend(200,"{\"active\":false}");
    return;
  }
  // Construct response. Manually JSON-escape the URL just in case.
  String resp = "{\"active\":true,\"url\":\"";
  for(unsigned i=0;i<url.length();i++){
    char c = url[i];
    if(c=='\\' || c=='"') resp += '\\';
    resp += c;
  }
  resp += "\"}";
  fsec::apiSend(200,resp);
}

// ── Bunker pairings over the LOCAL channel (5 Oct 2026) ─────────────────────
// The paired phone (sealed session, device unlocked) gets the same control
// plane the remote master client has over NIP-46: mint a one-time SLAVE
// token, list the slave pairings, revoke one. Same gates as the NWC secret:
// the AEAD channel and an unlocked wallet. A token minted while REMOTE is off
// is fine - it is consumed when the app connects, which needs REMOTE on; the
// response says so (active:false) so the PWA can tell the user.
static bool apiBunkerGate(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){ fsec::apiSend(401,"{\"error\":\"Unauthorized\"}"); return false; }
  if(!fsec::apiReqSealed()){ fsec::apiSend(403,"{\"error\":\"Requires the encrypted session channel\"}"); return false; }
  if(!wallet.exists || !wallet.unlocked){ fsec::apiSend(403,"{\"error\":\"Device locked\",\"locked\":true}"); return false; }
  return true;
}
static String apiJsonStr(const String& in){
  String out; out.reserve(in.length() + 8);
  for(unsigned i = 0; i < in.length(); i++){ char c = in[i]; if(c == '\\' || c == '"') out += '\\'; if((uint8_t)c < 0x20) continue; out += c; }
  return out;
}
void handleApiBunkerMint(){
  if(!apiBunkerGate()) return;
  String body = fsec::apiReadBody();
  JsonDocument d; deserializeJson(d, body);
  const char* label = d["label"].as<const char*>();
  char lbl[BP_LABEL_MAX] = {0};
  if(label){ strncpy(lbl, label, BP_LABEL_MAX - 1); for(char* q = lbl; *q; q++) if((uint8_t)*q < 0x20) *q = ' '; }
  char secret[33];
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  // 11jh (30 Dec 2026, the owner's ruling): over Bluetooth the KEY is beside the phone, so
  // a new app needs ENTER on it. Over Wi-Fi it may be a bunker left at home: no press. The
  // page asks again every second until the answer; the link is made by the press.
  if(g_nostrBtLife){
    const int st = bunkerMintAsk(lbl[0] ? lbl : "app", secret);
    if(st != 1){
      fsec::apiSend(200, st == 0 ? "{\"asking\":true,\"error\":\"Press ENTER on the KEY, then tap Create again\"}"
                       : st == 2 ? "{\"error\":\"Declined on the KEY\"}" : st == 3 ? "{\"error\":\"Nobody pressed ENTER on the KEY\"}"
                       : st == 5 ? "{\"error\":\"16 apps are connected. Remove one first.\"}"
                       : st == 6 ? "{\"error\":\"Give the app a name with letters or numbers\"}" : "{\"error\":\"The KEY is busy. Try again in a moment.\"}");
      return;
    }
  } else
#endif
  if(bpMintToken(BP_ROLE_SLAVE, lbl[0] ? lbl : "app", secret) < 0){
    fsec::apiSend(503,"{\"error\":\"No free pairing slot or entropy unavailable\"}"); return;
  }
  String url = bunkerURIForToken(String(secret));
  mbedtls_platform_zeroize(secret, sizeof(secret));
  bunkerSetBanner(lbl[0] ? (String("Minting: ") + lbl).c_str() : "Minting pairing");
  LOG_NIP46("[BPAIR] local mint label=%s\n", lbl[0] ? lbl : "(none)");
  String resp = String("{\"ok\":true,\"active\":") + ((bunkerActive || btbOn()) ? "true" : "false") + ",\"label\":\"" + apiJsonStr(lbl) + "\",\"url\":\"" + apiJsonStr(url) + "\"}";
  fsec::apiSend(200, resp);
}
void handleApiBunkerPairings(){
  if(!apiBunkerGate()) return;
  int pending = 0; for(int i = 0; i < BP_TOK_MAX; i++) if(bpTokens[i].secretHex[0] && !bpTokens[i].consumed && bpTokens[i].role == BP_ROLE_SLAVE) pending++;
  String resp = String("{\"active\":") + ((bunkerActive || btbOn()) ? "true" : "false") + ",\"pending\":" + pending + ",\"pairings\":" + bpPairingsJson() + ",\"waiting\":" + bpWaitingJson() + "}";   // 11hy: waiting links
  fsec::apiSend(200, resp);
}
void handleApiBunkerRevoke(){
  if(!apiBunkerGate()) return;
  String body = fsec::apiReadBody();
  JsonDocument d; deserializeJson(d, body);
  const char* pk = d["pubkey"].as<const char*>();
  if(!pk || strlen(pk) != 64){ fsec::apiSend(400,"{\"error\":\"pubkey required\"}"); return; }
  bool ok = bpRevokeSlaveByPubkey(pk);   // slaves only: a master is never revoked remotely
  if(ok){ bunkerSetBanner("Revoked pairing"); LOG_NIP46("[BPAIR] local revoke %.12s\n", pk); }
  fsec::apiSend(ok ? 200 : 404, ok ? "{\"ok\":true}" : "{\"error\":\"Not a slave pairing\"}");
}
// 11hx (3 Dec 2026): messages on or off for one paired app. Body
// {"pubkey":<64 hex>,"on":true|false}. Same gates as revoke (sealed channel,
// unlocked). Off: the KEY answers that app's encrypt, decrypt and unwrap
// requests with an error; it can still sign.
// 11hy (3 Dec 2026): cancel a waiting link. Body {"id":<12 hex from "waiting">}.
void handleApiBunkerCancel(){
  if(!apiBunkerGate()) return;
  String body = fsec::apiReadBody();
  JsonDocument d; deserializeJson(d, body);
  const char* id = d["id"].as<const char*>();
  if(!id || strlen(id) != 12){ fsec::apiSend(400,"{\"error\":\"id required\"}"); return; }
  const bool ok = bpCancelWaiting(id);
  if(ok) LOG_NIP46("[BPAIR] waiting link %s cancelled\n", id);
  fsec::apiSend(ok ? 200 : 404, ok ? "{\"ok\":true}" : "{\"error\":\"No waiting link with that id\"}");
}
void handleApiBunkerDms(){
  if(!apiBunkerGate()) return;
  String body = fsec::apiReadBody();
  JsonDocument d; deserializeJson(d, body);
  const char* pk = d["pubkey"].as<const char*>();
  if(!pk || strlen(pk) != 64 || !d["on"].is<bool>()){ fsec::apiSend(400,"{\"error\":\"pubkey and on required\"}"); return; }
  const int i = bpClientFind(pk);
  if(i < 0 || bpClients[i].role != BP_ROLE_SLAVE){ fsec::apiSend(404,"{\"error\":\"Not a paired app\"}"); return; }
  const bool on = d["on"].as<bool>();
  if(!bpDmSet(pk, !on)){ fsec::apiSend(500,"{\"error\":\"Could not save\"}"); return; }
  LOG_NIP46("[BPAIR] messages %s for %.12s (%s)\n", on ? "on" : "off", pk, bpClients[i].label);
  fsec::apiSend(200, on ? "{\"ok\":true,\"dms\":true}" : "{\"ok\":true,\"dms\":false}");
}

void handleApiNwcGet(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  // The NWC connect string is a spendable credential. Two gates, mirroring the
  // secret-bearing handlers (unlock, dm/cache-key):
  //  1) apiReqSealed(): the response must ride the AEAD channel, never cleartext
  //     even to a LAN MITM.
  //  2) wallet.unlocked: never hand the spend credential off a LOCKED device.
  //     Without this, a paired session could pull it cold, with the owner
  //     absent — the worst form of the stolen-kv_phone_id finding. This mirrors
  //     handleApiDmCacheKey, which already gates on wallet.unlocked.
  if(!fsec::apiReqSealed()){
    fsec::apiSend(403,"{\"error\":\"Requires the encrypted session channel\"}");
    return;
  }
  if(!wallet.unlocked){
    fsec::apiSend(403,"{\"error\":\"Device locked\",\"locked\":true}");
    return;
  }
  Preferences p; p.begin("nwc", true, NVSPART_SEC);
  String nwc=p.getString("string",""); p.end();
  String resp="{\"nwc\":\""+nwc+"\"}";
  fsec::apiSend(200,resp);
}

void handleApiNwcSet(){
  apiAddCORS();
  if(!fsec::apiCheckAuth2()){fsec::apiSend(401,"{\"error\":\"Unauthorized\"}");return;}
  // 19 Oct 2026 (N7): same two gates as handleApiNwcGet. Writing the NWC string
  // swaps the wallet a zap pays from: owner present (unlocked) only.
  if(!fsec::apiReqSealed()){
    fsec::apiSend(403,"{\"error\":\"Requires the encrypted session channel\"}");
    return;
  }
  if(!wallet.unlocked){
    fsec::apiSend(403,"{\"error\":\"Device locked\",\"locked\":true}");
    return;
  }
  String body=fsec::apiReadBody();
  // Expect {"nwc":"nostr+walletconnect://..."}
  int start=body.indexOf("\"nwc\":");
  if(start<0){fsec::apiSend(400,"{\"error\":\"Missing nwc field\"}");return;}
  start=body.indexOf("\"",start+6)+1;
  int end=body.indexOf("\"",start);
  if(start<=0||end<=start){fsec::apiSend(400,"{\"error\":\"Bad format\"}");return;}
  String nwc=body.substring(start,end);
  Preferences p; p.begin("nwc", false, NVSPART_SEC);
  if(nwc.length()==0) p.remove("string");
  else p.putString("string",nwc.c_str());
  p.end();
  LOG_NWC("[NWC] Saved to NVS (%d chars)\n",nwc.length());
  fsec::apiSend(200,"{\"ok\":true}");
}
void handleApiOptions(){apiAddCORS();httpIo.send(204);}
static void camServerTask(void* arg){
  WebServer* srv=(WebServer*)arg;
  for(;;){
    g_httpPath[0] = 0;                       // cleared each pass; set only if a request ran
    uint32_t t0 = millis();
    srv->handleClient();
    uint32_t dt = millis() - t0;
    if(g_httpPath[0] && dt >= HTTP_SLOW_MS)
      LINK_LOG("[HTTP] %s  took=%lums  rssi=%ld  heap=%u\n",
               g_httpPath, (unsigned long)dt, (long)WiFi.RSSI(),
               (unsigned)ESP.getFreeHeap());
    // 11cp (dark census 22 Nov, Wi-Fi life: 293 naps a second, every one a
    // timer, camSrv the busiest task): a 5 ms poll is 200 wakes a second. Dark
    // and with no request for 6 s, poll every 100 ms; the first request after
    // a quiet spell waits at most that long, and the ones after it run at 5 ms.
    const bool quiet = dimActive && (millis() - g_httpStart) > 6000UL;
    vTaskDelay(pdMS_TO_TICKS(quiet ? 100 : 5));
  }
}
// SEC_1: streamTask() and handleStream() DELETED — see the /stream removal note
// in the route-registration block. They implemented an unauthenticated live
// MJPEG camera feed with no legitimate consumer. streamTaskRunning is retained
// (harmlessly always-zero now) so cameraStop()'s defer guard is untouched.
// 8z (5 Nov 2026, bench: the full PWA, 855 KB gzip, took 13.4 s, about 64 KB/s).
// The stock core's lwIP gives each TCP socket a 5,744-byte send buffer (four
// segments), compiled in. A phone in Wi-Fi power save answers in bursts, so
// with only four segments in flight the KEY waits on almost every round trip.
// lwIP's own per-socket counter (pcb->snd_buf, the free send space) is raised
// for the PWA download only, inside the lwIP core lock, to 11 segments. It is
// a byte count, not an allocation: segments still queue at most 16 pbufs
// (TCP_SND_QUEUELEN), and the pbufs come from PSRAM on this core
// (CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP). Acks add back to the counter with no
// cap, so the larger window holds for the rest of the connection.
extern "C" {
#include "lwip/priv/sockets_priv.h"
}
#include "lwip/priv/tcpip_priv.h"
#include "lwip/tcp.h"
#include "lwip/api.h"
struct PwaGrow { struct tcpip_api_call_data call; struct netconn* conn; uint32_t want; uint32_t before, after; };
static err_t pwaGrowCb(struct tcpip_api_call_data* d){
  PwaGrow* g = (PwaGrow*)d;
  // 8z bench (5 Nov): the server's sockets are dual-stack, so the type is
  // NETCONN_TCP_IPV6; the group macro accepts both. Each refusal says why.
  if(!g->conn){ g->before = 1; return ERR_ARG; }
  if(NETCONNTYPE_GROUP(g->conn->type) != NETCONN_TCP){ g->before = 2; g->after = (uint32_t)g->conn->type; return ERR_VAL; }
  struct tcp_pcb* pcb = g->conn->pcb.tcp;
  if(!pcb){ g->before = 3; return ERR_CONN; }
  if(pcb->state != ESTABLISHED){ g->before = 4; g->after = (uint32_t)pcb->state; return ERR_CONN; }
  g->before = pcb->snd_buf;
  if(pcb->snd_buf < g->want) pcb->snd_buf = (tcpwnd_size_t)g->want;
  g->after = pcb->snd_buf;
  return ERR_OK;
}
static void pwaGrowSend(NetworkClient& c){
#ifndef PWA_SEND_SEGS
#define PWA_SEND_SEGS 11
#endif
  c.setNoDelay(true);
  int fd = c.fd(); if(fd < 0){ LINK_LOG("[HTTP] PWA send window not raised: no fd\n"); return; }
  struct lwip_sock* sk = lwip_socket_dbg_get_socket(fd);
  if(!sk || !sk->conn){ LINK_LOG("[HTTP] PWA send window not raised: no socket for fd %d\n", fd); return; }
  PwaGrow g = {}; g.conn = sk->conn; g.want = (uint32_t)PWA_SEND_SEGS * TCP_MSS; if(g.want > 0xFFFF) g.want = 0xFFFF;
  err_t e = tcpip_api_call(pwaGrowCb, &g.call);
  if(e == ERR_OK) LINK_LOG("[HTTP] PWA send window %lu -> %lu bytes (ok)\n", (unsigned long)g.before, (unsigned long)g.after);
  else if(g.before != 4)   // 8z6: a connection the phone already closed (state 7) is normal; not logged
    LINK_LOG("[HTTP] PWA send window not raised: %s (%lu)\n", g.before == 1 ? "no netconn" : g.before == 2 ? "not TCP, type" : g.before == 3 ? "no pcb" : "not established, state", (unsigned long)g.after);
}
// 8z6 (6 Nov 2026): big static files are written here, not with send_P.
// Bench (hotspot, KEY beside the phone): any body bigger than one send buffer
// stopped after the first buffer (5,409 bytes of a splash PNG, nothing of the
// 855 KB shell for 10 s) and NetworkClient::write gave up after its 10 x 1 s
// select() tries, cutting the page off. Bodies that fit in one buffer (fonts,
// after the window raise) always arrived. This writes with send(MSG_DONTWAIT)
// and polls every 5 ms instead of waiting on select(), allows 30 s without
// progress, and logs the longest gap so the bench shows which side stalls.
static void bigSendP(int code, const char* type, const uint8_t* p, size_t len, const char* tag, volatile uint32_t* prog = nullptr){
  camServer.setContentLength(len);
  camServer.send(code, type, "");               // status line + headers, Content-Length = len
  NetworkClient c = camServer.client();
  const int fd = c.fd();
  if(fd < 0){ LINK_LOG("[HTTP] %s: no socket for the body\n", tag); return; }
  size_t done = 0; const uint32_t t0 = millis(); uint32_t lastProg = t0, maxGap = 0, waits = 0; int err = 0;
  while(done < len){
    size_t n = len - done; if(n > 8192) n = 8192;
    int r = ::send(fd, p + done, n, MSG_DONTWAIT);
    if(r > 0){ uint32_t now = millis(), gap = now - lastProg; if(gap > maxGap) maxGap = gap; lastProg = now; done += (size_t)r; if(prog) *prog = (uint32_t)done; continue; }
    if(r < 0 && errno != EAGAIN && errno != EWOULDBLOCK){ err = errno; break; }
    if(millis() - lastProg > 30000UL){ err = -1; break; }
    waits++; vTaskDelay(pdMS_TO_TICKS(5));
  }
  if(done >= len) LINK_LOG("[HTTP] %s: %u bytes in %lu ms, longest gap %lu ms, %lu waits\n", tag, (unsigned)len, (unsigned long)(millis() - t0), (unsigned long)maxGap, (unsigned long)waits);
  else LINK_LOG("[HTTP] %s: STOPPED at %u of %u bytes after %lu ms (%s %d), longest gap %lu ms\n", tag, (unsigned)done, (unsigned)len, (unsigned long)(millis() - t0),
                err == -1 ? "no progress for 30 s" : "socket error", err, (unsigned long)maxGap);
}
