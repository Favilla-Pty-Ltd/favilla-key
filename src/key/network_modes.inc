// key/network_modes.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Hotspot, joining networks, and switching between them.

// ── AP bring-up — shared by boot path and runtime auto-transitions ───────
// Brings up the FavillaKey-XXXX softAP with DHCP-DNS pointing at Cloudflare
// (so phone DNS queries fall back to cellular for public hosts but stay on
// WiFi for FAVILLA itself). After this call:
//   - WiFi is in WIFI_AP mode
//   - currentIP is "192.168.4.1"
//   - wifiConnected is true
//   - mDNS is registered as favilla.local
//   - camServer is started (PWA + API reachable on the AP interface)
//
// This deliberately does NOT draw the welcome screen — that's a boot-only
// presentation concern. Mid-session transitions show their own brief
// status message and let the main loop redraw the regular UI from there.
// ── AP password: generated per-device on FIRST hotspot use (V23) ──────────
// Replaces the fleet-wide default ("favillakey"): a shared, documented default
// means anyone in radio range of ANY key can join its AP. Generated once from
// hardware RNG, persisted (NVS sys/appass) so it stays stable across boots,
// and shown on-screen wherever the AP is presented — it's a proximity
// credential the user reads off the glass, not a secret they memorise.
// Alphabet omits 0/O/1/l/I for on-glass legibility. 10 chars over 54 symbols
// ≈ 57 bits — far beyond WPA2-handshake brute-force practicality.
char g_apPass[12] = {0};
const char* apEnsurePass(){
  if (g_apPass[0]) return g_apPass;
  Preferences p; p.begin("sys", false);
  String stored = p.getString("appass", "");
  if (stored.length() >= 8 && stored.length() < sizeof(g_apPass)) {
    strlcpy(g_apPass, stored.c_str(), sizeof(g_apPass));
  } else {
    static const char AB[] = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    for (int i = 0; i < 10; i++) g_apPass[i] = AB[esp_random() % (sizeof(AB)-1)];
    g_apPass[10] = 0;
    p.putString("appass", g_apPass);
    LOG_BOOT("[AP] generated per-device AP password\n");
  }
  p.end();
  return g_apPass;
}

void apBringUp(){
  LOG_BOOT("[DBG] AP1 enter\n"); Serial.flush();
  uint8_t mac[6] = {0};
  // Always use the STA MAC from efuse for consistent SSID across boots
  // and across any WiFi mode the chip might be in when this is called.
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char apName[32]; snprintf(apName,sizeof(apName),"FavillaKey-%02X%02X",mac[4],mac[5]);
  const char* apPass = apEnsurePass();

  LOG_BOOT("[DBG] AP2 wifi cfg\n"); Serial.flush();
  WiFi.setAutoReconnect(false);
  WiFi.persistent(false);
  WiFi.disconnect(true); delay(200);
  LOG_BOOT("[DBG] AP3 mode(AP)\n"); Serial.flush();
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_AP);
  LOG_BOOT("[DBG] AP4 softAPConfig\n"); Serial.flush();
  WiFi.softAPConfig(IPAddress(192,168,4,1),IPAddress(192,168,4,1),IPAddress(255,255,255,0));
  LOG_BOOT("[DBG] AP5 softAP\n"); Serial.flush();
  WiFi.softAP(apName, apPass);
  delay(400);
  // TX power: global to the radio (AP and STA alike), and the driver resets it
  // on every start — so re-apply here. Capped at WIFI_TX_CAP_Q for RF-exposure
  // compliance; user level set in Settings > Device > Advanced > WiFi power.
  //
  // HISTORY (V21.1): an earlier attempt to trim AP power broke STA-leg TLS to
  // relays, because esp_wifi_set_max_tx_power() is NOT per-interface — in
  // WIFI_AP_STA it throttled the uplink to the router too. The cap is now low
  // enough that both legs run at the same reduced level by design, rather than
  // one being starved to suit the other. Bench relay/bunker/PWA links after ANY
  // change to WIFI_TX_CAP_Q — that is the leg that fails first.
  wifiApplyTxPower();
  // CPU: AP sessions run in blocking while(true){tick...} loops, so loop() never
  // runs and the boost-inversion safety net at the bottom of loop() never fires.
  // Whatever frequency we arrive at is what we keep for the WHOLE session — and
  // we often arrive straight from the camera path, which calls pwrBoost()
  // (240MHz, ~60mA more than 80MHz). Serving a captive portal / PWA needs
  // nothing like that. Drop to idle explicitly.
  pwrIdle();
  // Beacon interval: default 100ms. Doubling to 200ms halves beacon TX airtime.
  // Modest saving — the AP receiver stays on continuously regardless (that is
  // what an AP IS), so beacons are a small slice of AP draw, not the bulk.
  // Read-modify-write so the SSID/password/channel softAP() just set survive.
  // Tradeoff: a scanning phone must catch a beacon, so discovery is marginally
  // slower. Acceptable here — the user is holding the phone next to the device.
  {
    wifi_config_t apcfg;
    if(esp_wifi_get_config(WIFI_IF_AP, &apcfg) == ESP_OK){
      apcfg.ap.beacon_interval = 200;   // ms; valid range 100–60000
      esp_err_t be = esp_wifi_set_config(WIFI_IF_AP, &apcfg);
      LOG_BOOT("[AP] beacon_interval=200ms set=%d\n", (int)be);
    }
  }
  LOG_BOOT("[DBG] AP6 netif/dhcps\n"); Serial.flush();

  // Deliberately do NOT advertise any DNS server in DHCP. Earlier
  // versions advertised 1.1.1.1 hoping the phone would route DNS
  // queries via WiFi — but the AP has no upstream route, so the
  // queries dropped into a hole and the phone waited on timeouts
  // before falling back to cellular.
  //
  // With no DNS advertised by the AP's DHCP, modern phones use their
  // carrier-provided DNS over cellular for any non-mDNS lookup. mDNS
  // resolution (favilla-XXXX.local) doesn't need a DNS server because
  // it's multicast-based — both iOS and Android (12+) handle it via
  // a separate code path. Net effect: phone reaches favilla-XXXX.local
  // over WiFi instantly, and reaches everything else over cellular
  // without timeouts. Standard IoT-AP pattern.
  esp_netif_t* ap_netif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (ap_netif) {
    LOG_BOOT("[DBG] AP6a dhcps_stop\n"); Serial.flush();
    esp_netif_dhcps_stop(ap_netif);

    // Don't advertise any DNS server. mDNS resolution for favilla-XXXX
    // .local works without DNS (it's multicast-based). For everything
    // else, the phone falls back to its carrier DNS over cellular.
    LOG_BOOT("[DBG] AP6b dhcps_option(DNS)\n"); Serial.flush();
    uint8_t offer_dns = 0;
    esp_netif_dhcps_option(ap_netif, ESP_NETIF_OP_SET,
                           ESP_NETIF_DOMAIN_NAME_SERVER,
                           &offer_dns, sizeof(offer_dns));

    // CRITICAL for cellular fallback: do NOT advertise a default gateway
    // (DHCP option 3, "router"). When clients receive no gateway, they
    // route packets to 192.168.4.x via WiFi (local subnet) and route
    // everything else via cellular (which has its own gateway). Without
    // this, phones think 192.168.4.1 is their gateway to the internet,
    // try to push all traffic through us, and the traffic dies because
    // we have no upstream — but the phone doesn't realize that fast
    // enough to switch to cellular.
    //
    // We achieve this by using esp_netif_set_ip_info to set the AP's
    // own gateway to 0.0.0.0. The DHCP server reads from this struct
    // when offering leases; a 0.0.0.0 gateway means "no gateway option
    // in the DHCP offer," which is exactly what we want.
    LOG_BOOT("[DBG] AP6c set_ip_info\n"); Serial.flush();
    esp_netif_ip_info_t ip_info;
    IP4_ADDR(&ip_info.ip, 192, 168, 4, 1);
    IP4_ADDR(&ip_info.gw, 0, 0, 0, 0);  // ← critical: no gateway
    IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
    esp_netif_set_ip_info(ap_netif, &ip_info);

    LOG_BOOT("[DBG] AP6d dhcps_start\n"); Serial.flush();
    esp_netif_dhcps_start(ap_netif);
    LOG_BOOT("[DBG] AP6e dhcps done\n"); Serial.flush();
  } else {
    LOG_BOOT("[DBG] AP6 ap_netif NULL\n"); Serial.flush();
  }

  strncpy(currentIP, "192.168.4.1", 19);
  wifiConnected = true;

  fsec::phonesLoad();          // encrypted-transport: load trusted phone pubkeys
  fsec::deviceIdentityInit();  // derive SE-rooted device static identity (works while locked)
  startCamServer();
  // mDNS uses the same per-device hostname as NETWORK mode so URLs
  // stay valid across mode transitions. User can keep favilla-abcd1234
  // bookmarked in their browser and it works whether the device is
  // serving the PWA over local AP or over home WiFi.
  //
  // Always end any existing responder before starting a new one. Without
  // this, mode transitions stack responders — each MDNS.begin without a
  // matching MDNS.end leaves the old responder running. The chip ends up
  // advertising the hostname multiple times with different addresses,
  // confusing iOS/Android resolver caches. MDNS.end() on an inactive
  // responder is a safe no-op.
  mdnsEnd();
  delay(50); // small delay to let the responder shut down cleanly
  char mdnsName[32];
  makeMdnsHostname(mdnsName, sizeof(mdnsName));
  if(mdnsBegin(mdnsName)) {
    MDNS.addService("http","tcp",80);
    strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
    currentMdnsName[sizeof(currentMdnsName)-1] = 0;
    LOG_NET("[mDNS] AP mode: http://%s.local\n", mdnsName);
  } else {
    LOG_NET("[mDNS] AP mode: FAILED to begin %s\n", mdnsName);
    currentMdnsName[0] = 0;
  }
}

// ── AUTO mode state ─────────────────────────────────────────────────────────
// Tracks when we last did a HOTSPOT→NETWORK recheck scan. Reset to millis()
// whenever entering HOTSPOT mode (boot or transition) so the first scan
// happens 90 seconds after entering the AP state, not immediately.
unsigned long lastHotspotRecheck = 0;

// ── Hotspot idle-off ─────────────────────────────────────────────────────────
void apPark(){
  if(g_apParked || effectiveMode!=MODE_HOTSPOT) return;
  if(g_emcHold) return;                       // EMC lab hold: keep the hotspot up
  LOG_NET("[AP] idle %lus - hotspot OFF (session kept; any button restores)\n",
          (unsigned long)((millis()-lastActivity)/1000UL));
  mdnsEnd();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_OFF);
  wifiConnected = false;
  currentIP[0] = 0;
  currentMdnsName[0] = 0;
  g_apParked = true;                 // footer glyph / status dot dim on their next 2 s tick
  g_apParkedMs = millis();
  lastHotspotRecheck = millis() - (90000UL - 30000UL);   // first parked scan in 30 s
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
  accel.tapArm();                    // double-tap the case to bring the hotspot back
#endif
}
void apUnpark(){
  if(!g_apParked) return;
  g_apParked = false;
  lastActivity = millis();           // restart the idle clock: it parks again after another HOTSPOT_IDLE_MS
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
  accel.tapDisarm();
#endif
  LOG_NET("[AP] button - hotspot back ON\n");
  apBringUp();                       // SSID, IP, mDNS; camServer start is guarded
  // AUTO: the first thing a woken KEY should do is look for its saved network
  // (the scan is async, it does not block the hotspot). 5 s, not 90.
  lastHotspotRecheck = millis() - (90000UL - 5000UL);
}
void tickHotspotIdle(){
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
  if(g_apParked){
    // Parked: a double tap on the case is the same as a button (wakes the
    // screen, which brings the AP back via idleDimWake -> apUnpark).
    if(accel.tapPollDouble()){
      LOG_NET("[AP] double tap - hotspot back ON\n");
      if(dimActive) idleDimWake(); else apUnpark();
    }
    return;
  }
#endif
  {
    static unsigned long lastDiag = 0;
    if(millis() - lastDiag > 30000){
      lastDiag = millis();
      wifi_ps_type_t dps = WIFI_PS_NONE; esp_wifi_get_ps(&dps);
      LOG_NET("[AP] idle-off: mode=%d(hotspot=%d) limit=%lus idle=%lus api=%lus pend=%d st=%d scan=%d usb=%d dim=%d | wl=%d ps=%s cpu=%u hold=%d lsHeld=%ld\n",
              effectiveMode, (int)(effectiveMode==MODE_HOTSPOT), HOTSPOT_IDLE_MS/1000UL,
              (millis()-lastActivity)/1000UL, g_sessionApiMs ? (millis()-g_sessionApiMs)/1000UL : 9999UL,
              (int)pendingApproval, (int)currentState,
              (int)!autoNetIdle(), (int)batteryCharging(), (int)dimActive,
              (int)WiFi.status(), dps==WIFI_PS_NONE ? "NONE" : dps==WIFI_PS_MIN_MODEM ? "MIN" : "MAX",
              (unsigned)getCpuFrequencyMhz(), (int)pmManualHold,
              (long)((int32_t)(g_wifiHoldUntil - millis()) > 0 ? (int32_t)(g_wifiHoldUntil - millis())/1000 : 0));
    }
  }
  if(g_apParked || HOTSPOT_IDLE_MS==0 || effectiveMode!=MODE_HOTSPOT) return;
  // 28 Sep 2026 (Josh: "X minutes of inactivity, no sigs"): idle means no
  // BUTTON and no SIGN REQUEST - both stamp lastActivity. Ordinary HTTP is
  // deliberately NOT activity any more: the PWA polls the device on its own
  // timers while open, and phones fire captive-portal probes at a hotspot
  // with no internet, and either kept the AP up forever. Nor does this wait
  // for the dim or care about USB: the rule should read the same on the bench
  // as in the field. A sign request that arrives mid-count still resets it.
  if(pendingApproval) return;
  if(currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN) return;
  if(!autoNetIdle()) return;                    // a scan is mid-flight
  unsigned long now = millis();
  unsigned long idle = now - lastActivity;
  if(idle < HOTSPOT_IDLE_MS) return;
  // Sealed session traffic counts too (signing, decrypting, unlocking from the
  // phone) - the heartbeat, /api/info and captive-portal probes do not.
  if(g_sessionApiMs && now - g_sessionApiMs < HOTSPOT_IDLE_MS) return;
  apPark();
}

// Per-device mDNS hostname. Same scheme used in both HOTSPOT and NETWORK
// modes so the URL on the QR code stays valid across mode transitions:
// the user can keep the PWA tab open and reconnect by hostname after a
// home/away switch.
//
// Format: favilla-<8 hex chars> where the suffix is the last 4 bytes of
// the WiFi STA MAC. MAC-based naming makes the hostname identity-stable:
// the same physical device always advertises the same URL regardless of
// what key is loaded, whether the device is locked or unlocked, or
// whether the user has wiped and re-created their key. Bookmarking the
// URL on the phone is reliable.
//
// Earlier versions of this used the wallet pubkey as the suffix, which
// caused the URL to change whenever the user changed keys, and also
// produced a different URL between locked-no-wallet and unlocked-with-
// wallet states on the same physical device.
//
// out must be at least 32 bytes.
void makeMdnsHostname(char* out, size_t outLen){
  uint8_t mac[6] = {0};
  // Use esp_read_mac with explicit ESP_MAC_WIFI_STA rather than the
  // Arduino WiFi.macAddress() helper. WiFi.macAddress() returns the
  // currently-active interface's MAC, which differs between STA mode
  // (base MAC) and AP mode (base+1). Using esp_read_mac with a fixed
  // interface gives us a stable device-identity MAC regardless of
  // current WiFi mode — same physical chip → same hostname always.
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(out, outLen, "favilla-%02x%02x%02x%02x", mac[2],mac[3],mac[4],mac[5]);
}

// silent: if true, skip the full-screen "Switching to Hotspot…" splash.
// Used for AUTO-mode auto-fallback (WiFi dropped) where the user didn't
// ask for the transition and a status-bar mode-dot change is enough
// feedback. Explicit/user-initiated transitions should pass false (the
// default) so the user sees the transition is happening.
void transitionToHotspot(bool silent){
  LOG_NET("[AUTO] transition: NETWORK → HOTSPOT%s\n", silent ? " (silent)" : "");
  // Stop the WS bunker — it can't function without internet
  webSocket.disconnect(); webSocket2.disconnect();
  wsStarted = false; wsInitialised = false; ws2Initialised = false;
  bunkerActive = false;
  ecdhCacheClear();   // transport ECDH cache dies with the bunker session
  // Brief on-screen status. Skipped in silent mode (AUTO fallback) so the
  // user's current screen is preserved — the status bar mode dot will
  // flip on its next refresh tick which is sufficient feedback.
  if(!silent){
    spr.fillSprite(C_BG);
    fSet(F_HEAD); spr.setTextColor(C_AMBER);
    fDrawCentre("WiFi lost", 120, 90); fEnd();
    fSet(F_BODY); spr.setTextColor(C_DIM);
    fDrawCentre("Switching to Hotspot...", 120, 130); fEnd();
    dispPush();
  }
  // The caller is responsible for halting any in-flight STA connection
  // attempts BEFORE invoking us — see the auto-mode fallback in the
  // main loop. Here we just need to clean up mDNS and bring up the AP.
  mdnsEnd();
  WiFi.disconnect(true);
  delay(500);
  wifiConnected = false;
  currentIP[0] = 0;
  currentMdnsName[0] = 0;
  // esp_wifi_start re-initializes the WiFi task. It's safe to call
  // even if WiFi was already started — returns ESP_ERR_WIFI_NOT_INIT
  // or already-started, both harmless.
  esp_wifi_start();
  delay(200);
  apBringUp();
  effectiveMode = MODE_HOTSPOT;
  lastHotspotRecheck = millis();  // start the recheck timer fresh
  if(!silent){
    delay(800); // let user see the message before main loop redraws
    // Redraw the appropriate screen so our transition splash gets cleared.
    // The status bar will update automatically with the new mode/IP info.
    // BUT not while the pairing PIN overlay is up — it owns the screen.
    if(pendingDisplayMsg || pendingReturnToMenu){ /* PIN overlay owns the screen */ }
    else if(currentState == ST_MENU && nextState == ST_MENU) dispMenu();
    else if(currentState == ST_BUNKER_STATUS) dispBunkerStatus();
    // Other states will refresh themselves on next interaction.
  } else {
    // Silent path: force a status-bar repaint so the mode dot updates
    // promptly instead of waiting up to 2s for the next periodic refresh.
    // The user's current screen is preserved otherwise.
    if(pendingDisplayMsg || pendingReturnToMenu){ /* PIN overlay owns the screen */ }
    else if(currentState == ST_MENU && nextState == ST_MENU) dispMenu();
    else if(currentState == ST_PIN_ENTRY) dispPin();   // full-bleed footer, not the status bar
    else {
      DISP_LOCK();
      uiFooter();
      spr.pushSprite(0,0);
      DISP_UNLOCK();
    }
  }
}

// silent: if true, skip the full-screen "Network found / Joining WiFi…"
// splash. Used for AUTO-mode auto-promotion (saved WiFi appeared) where
// the user didn't ask for the transition — the status-bar mode dot
// flipping from amber to green is enough feedback.
void transitionToNetwork(int networkIdx, bool silent){
  LOG_NET("[AUTO] transition: HOTSPOT → NETWORK (network %d)%s\n",
          networkIdx, silent ? " (silent)" : "");
  // Show transition message — unless we're doing this silently from the
  // auto-mode background recheck, where the user didn't ask.
  if(!silent){
    spr.fillSprite(C_BG);
    fSet(F_HEAD); spr.setTextColor(C_BLUE);
    fDrawCentre("Network found", 120, 90); fEnd();
    fSet(F_BODY); spr.setTextColor(C_DIM);
    fDrawCentre("Joining WiFi...", 120, 130); fEnd();
    dispPush();
  }
  // Tear down AP cleanly, mirroring the working manual path.
  mdnsEnd();
  WiFi.softAPdisconnect(true);
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_STA);
  delay(500);  // generous settle window before WiFi.begin()
  wifiConnected = false;
  currentIP[0] = 0;
  currentMdnsName[0] = 0;
  // Connect to the specific network we found
  bool ok = wifiConnectSpecific(networkIdx, 8000);
  if(ok){
    wifiConnected = true;
    pwrWifiSave();
    strncpy(currentIP, WiFi.localIP().toString().c_str(), 19);
    char mdnsName[32];
    makeMdnsHostname(mdnsName, sizeof(mdnsName));
    if(mdnsBegin(mdnsName)){
      MDNS.addService("http","tcp",80);
      strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
    }
    effectiveMode = MODE_NETWORK;
  } else {
    // Failed — bring AP back up so we don't end up in a no-network state
    LOG_NET("[AUTO] transition failed, reverting to AP\n");
    apBringUp();
    effectiveMode = MODE_HOTSPOT;
    lastHotspotRecheck = millis();
  }
  if(!silent){
    delay(800);
    // Redraw the appropriate screen so our transition splash gets cleared.
    // Not while the pairing PIN overlay is up — it owns the screen.
    if(pendingDisplayMsg || pendingReturnToMenu){ /* PIN overlay owns the screen */ }
    else if(currentState == ST_MENU && nextState == ST_MENU) dispMenu();
    else if(currentState == ST_BUNKER_STATUS) dispBunkerStatus();
  } else {
    // Silent path: force a status-bar repaint so the mode dot and IP
    // update promptly. Preserve whatever screen the user is on.
    if(pendingDisplayMsg || pendingReturnToMenu){ /* PIN overlay owns the screen */ }
    else if(currentState == ST_MENU && nextState == ST_MENU) dispMenu();
    else if(currentState == ST_PIN_ENTRY) dispPin();   // full-bleed footer, not the status bar
    else {
      DISP_LOCK();
      uiFooter();
      spr.pushSprite(0,0);
      DISP_UNLOCK();
    }
  }
}

// ══════════════════════════════════════════════════════════════════════════
// ── ASYNC AUTO-MODE NETWORK STATE MACHINE ─────────────────────────────────
// ══════════════════════════════════════════════════════════════════════════
//
// Why this exists: the sync transitionToHotspot() / transitionToNetwork()
// functions above block the main loop for 2-9 seconds during a WiFi
// reconfigure. The user can't scroll menus, see button feedback, or do
// anything UI-related during that window. For an explicit user-initiated
// mode change that's acceptable — the user is watching a splash screen
// anyway. For AUTO-mode silent transitions (background promote when home
// WiFi appears, fallback when WiFi drops) it isn't — the user is
// navigating menus and the UI freezing is jarring.
//
// The fix: split the work into small phases, each driven by one call to
// tickAutoNetwork() per main-loop iteration. Each tick does at most a
// few ms of blocking work — the actual WiFi API calls that have no
// non-blocking equivalent — then returns. Waits between phases are
// timed against millis() rather than delay(). The async scan API
// (WiFi.scanNetworks(true, ...)) replaces the 3-second blocking scan.
// WiFi.begin() is naturally async; we poll status from the tick.
//
// Net effect: the main loop never blocks for more than ~10ms during a
// transition. Menus scroll smoothly, button presses register instantly,
// the periodic status bar refresh ticks normally. The transition itself
// takes about the same wall-clock time (~3-4s end to end) but is
// completely invisible from a UI standpoint.
//
// Defer-when-active: if the user pressed a button within the last
// AUTO_NET_ACTIVE_GUARD_MS, we don't START a new scan. In-flight
// transitions still complete — we only delay new ones to avoid the very
// rare case where the recheck timer fires the instant the user picks up
// the device. The 90s recheck timer re-arms; we'll try again on the
// next idle window.

enum AutoNetState : uint8_t {
  ANS_IDLE = 0,            // not doing anything
  // Promote (HOTSPOT → NETWORK)
  ANS_SCANNING,            // async scan in flight
  ANS_PROMOTE_TEAR,        // softAPdisconnect, settle window
  ANS_PROMOTE_BEGIN,       // call WiFi.begin()
  ANS_PROMOTE_WAIT,        // polling status for WL_CONNECTED + DHCP
  // Fallback (NETWORK → HOTSPOT, used on STA drop)
  ANS_FALLBACK_DRAIN,      // long settle after esp_wifi_stop
  ANS_FALLBACK_TEAR,       // STA teardown settle
  ANS_FALLBACK_AP,         // bring AP up
  // Boot-time NETWORK bring-up (was synchronous in setup(); now background).
  // Connect → mDNS+server → NTP kick → ready, all off the boot path so the
  // menu appears in ~2s regardless of WiFi/router/NTP health.
  ANS_BOOT_BEGIN,          // call WiFi.begin() with best saved network
  ANS_BOOT_WAIT,           // polling status for WL_CONNECTED + DHCP
  ANS_BOOT_SERVER,         // mDNS + startCamServer + NTP kick
  ANS_BOOT_FAILED,         // STA connect failed at boot — no network this session
  // V22: boot-time PRE-AP scan. AUTO does a fast passive scan at boot BEFORE
  // committing to AP; if a saved network is in range (strongest, ≥-80dBm) it
  // promotes straight to NETWORK, otherwise it brings up AP. Avoids the boot
  // AP→NETWORK flip-flop when home, and the wasted attempt when away.
  ANS_BOOT_SCAN,
};

static AutoNetState autoNetState = ANS_IDLE;
static unsigned long autoNetPhaseStart = 0;     // when we entered current phase
static int           autoNetTargetIdx = -1;     // saved-network index to connect to
static const int     AUTO_NET_CONNECT_TIMEOUT_MS = 8000;

// Boot-NETWORK connect window. Longer than the AUTO promote timeout because
// at boot we have no AP fallback running — we want to give the home router a
// fair chance before declaring the session offline-until-retry. The reconnect
// loop in loop() takes over retries once wifiConnected has been true.
static const unsigned long NET_BOOT_CONNECT_TIMEOUT_MS = 9000;

// True once NTP has been kicked this session (configTime called). The actual
// sync resolves in the background; signing paths read time() which returns 0
// (boot-relative) until then. We only need to call configTime once.
static bool ntpKicked = false;

// True once the clock holds a plausibly-real wall time (NTP has synced).
// Before sync, time() returns boot-relative seconds (small numbers), which
// produce garbage created_at timestamps that relays reject. Threshold =
// 2024-01-01 (1704067200); any real Unix time is far above it.
bool timeIsSynced(){
  time_t now; time(&now);
  return (long)now > 1704067200L;
}

// In AUTO mode the device runs WIFI_AP_STA — both the AP (192.168.4.1, no
// upstream) and the station (home WiFi, has internet) are up. The IP stack's
// DEFAULT interface decides where non-local outbound traffic goes, and when
// the AP comes up it can become the default — so device-initiated connections
// (NTP, the BTC blockstream proxy, HTTP time) route out the AP and fail
// ("connection refused" / no sync) even though the relay WebSocket works.
// Forcing the STA as the default netif sends all outbound internet traffic the
// right way. Safe to call repeatedly; no-op if the STA netif isn't up yet.
void preferStationRoute(){
  esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if(sta){
    esp_netif_set_default_netif(sta);
    LOG_NET("[NET] default route -> STA (AP_STA outbound fix)\n");
  }
}

// Fetch wall-clock time from an HTTP server's Date header and set the system
// clock. Fallback for when SNTP doesn't sync — which happens in WIFI_AP_STA if
// SNTP binds to the AP interface (no upstream) or the network blocks UDP/123.
// HTTP rides TCP/80 over the same station route that the relay TLS uses, so it
// works whenever the relay connection does. Returns true if the clock was set.
bool fetchTimeHTTP(){
  if(WiFi.status()!=WL_CONNECTED) return false;
  // 10e (bench 9 Nov 2026: the boot froze 10.6 s on the PIN screen here). It
  // looked up www.google.com, and a slow or failing DNS answer held the boot
  // loop until every timeout ran out. Now Cloudflare's anycast addresses, no
  // DNS (the same reason SNTP uses IP addresses only, see configTime), each
  // with a 1.5 s connect limit and 2 s for the headers: at most about 7 s if
  // both are unreachable, usually well under a second. Any HTTP answer carries
  // a Date header (a redirect is fine).
  static const IPAddress HOSTS[2] = { IPAddress(1,1,1,1), IPAddress(1,0,0,1) };
  WiFiClient client;
  bool up = false;
  for(int i = 0; i < 2 && !up; i++){ const uint32_t tc = millis(); up = client.connect(HOSTS[i], 80, 1500); if(!up) LOG_NET("[NTP] HTTP time: %s did not answer (%lu ms)\n", HOSTS[i].toString().c_str(), (unsigned long)(millis() - tc)); }
  if(!up) return false;
  client.setTimeout(2000);
  client.print("HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n");
  unsigned long t0=millis();
  time_t parsed=0;
  while(client.connected() && millis()-t0<2000){
    String line=client.readStringUntil('\n');
    if(line.startsWith("Date:") || line.startsWith("date:")){
      // Format: "Date: Sat, 30 May 2026 12:34:56 GMT"
      struct tm tmv={0};
      char mon[4]={0};
      // skip "Date: " then "Wdy, "
      const char* p=line.c_str()+5;
      while(*p==' ')p++;
      // strptime isn't always reliable on Arduino; parse the fixed RFC1123 form.
      int day,year,hh,mm,ss;
      if(sscanf(p,"%*3s, %d %3s %d %d:%d:%d",&day,mon,&year,&hh,&mm,&ss)==6){
        static const char* M="JanFebMarAprMayJunJulAugSepOctNovDec";
        const char* mp=strstr(M,mon);
        if(mp){
          tmv.tm_mday=day; tmv.tm_year=year-1900; tmv.tm_mon=(mp-M)/3;
          tmv.tm_hour=hh; tmv.tm_min=mm; tmv.tm_sec=ss;
          parsed=mktime(&tmv);   // tmv is UTC; TZ is set to UTC (configTime 0,0)
        }
      }
      break;
    }
    if(line.length()<=1) break;  // end of headers
  }
  client.stop();
  if(parsed>1704067200L){
    struct timeval tv={ .tv_sec=parsed, .tv_usec=0 };
    settimeofday(&tv,nullptr);
    LOG_NET("[NTP] HTTP Date fallback set clock: %ld\n",(long)parsed);
    return true;
  }
  return false;
}

// Forward decls for the boot-connect kick (defined with the SM below).
void netBootStartConnect();

// User-active throttle. If the last button press was within this window,
// don't START a new scan/promote. In-flight transitions continue.
#define AUTO_NET_ACTIVE_GUARD_MS 15000UL

// True if the user has interacted recently enough that we should defer
// starting a new auto-network action. Returns false if lastButtonPress is
// 0 (no presses since boot — device is idle).
//
// Uses lastButtonPress, NOT lastActivity, because lastActivity gets set
// to millis() during boot init (auto-sleep housekeeping) and that would
// falsely make every recheck within the first 15s of boot get deferred,
// which is exactly when users at home most want the auto-transition to
// fire.
bool autoNetUserBusy(){
  if(lastButtonPress == 0) return false;
  return (millis() - lastButtonPress) < AUTO_NET_ACTIVE_GUARD_MS;
}

// True if it's currently unsafe to reconfigure radio (signing in flight,
// PIN displayed, etc). Same guard list as the original synchronous path.
bool autoNetBusy(){
  return iosSignPending || pendingAutoSign;
}

// True if the state machine is sitting in ANS_IDLE — no in-flight work.
bool autoNetIdle(){
  return autoNetState == ANS_IDLE;
}

// Cancel any in-flight async transition. Used by user-initiated paths
// (applyModeChange) that want to take over radio control. Safe to call
// from IDLE — no-op in that case.
void autoNetCancel(){
  if(autoNetState == ANS_IDLE) return;
  LOG_NET("[AUTO] cancel from state %d\n", (int)autoNetState);
  if(autoNetState == ANS_SCANNING) WiFi.scanDelete();
  else if(autoNetState == ANS_BOOT_SCAN) WiFi.scanDelete();   // V22: boot pre-AP scan
  else if(autoNetState >= ANS_PROMOTE_TEAR && autoNetState <= ANS_PROMOTE_WAIT){
    WiFi.disconnect(true);
  }
  // Boot-connect states (ANS_BOOT_WAIT) may have a WiFi.begin() attempt in
  // flight — drop it so a user-initiated mode change takes clean radio control.
  else if(autoNetState == ANS_BOOT_WAIT){
    WiFi.disconnect(true);
  }
  autoNetState = ANS_IDLE;
  autoNetTargetIdx = -1;
}

// Refresh the visible UI without disturbing other screen content. Used
// when effectiveMode / currentIP changes mid-transition so the user
// sees the new state right away. dispMenu() if we're on the main menu,
// otherwise just the status bar strip.
static void autoNetRefreshUI(){
  if(currentState == ST_MENU && nextState == ST_MENU && !msPending(blockingMenuScreenUntil)){   // 11gv: wrap-safe
    // Only repaint the home grid if we're actually settled on ST_MENU. If a
    // transition is pending (e.g. just left the Nostr menu via Apps, heading
    // to ST_BUNKER_STATUS), a relay/network event firing here would otherwise
    // flash the home grid before the state machine applies the transition.
    dispMenu();
  } else if(currentState == ST_PIN_ENTRY){
    // PIN entry is full-bleed (own WiFi-fan + battery footer, no status bar).
    // Repaint it so the mode change shows in the fan without the old status
    // bar flashing over the clean footer during AP/STA rotation.
    dispPin();
  } else {
    DISP_LOCK();
    uiFooter();
    spr.pushSprite(0,0);
    DISP_UNLOCK();
  }
}

// Kick off the recheck. Called from the main-loop AUTO recheck block
// when the 90s timer fires. Does not block — sets state and returns.
// The actual scan progresses across subsequent ticks of tickAutoNetwork.
void autoNetStartScan(){
  // 1 Oct 2026: a PARKED hotspot (idle-off) still looks for saved networks.
  // Before this it returned here, so once the AP parked the AUTO recheck
  // never scanned again and the KEY sat in a dead hotspot until a reboot.
  // Parked: scan STA-only (no AP), and on a miss the radio goes straight
  // back OFF (see ANS_SCANNING) so parking keeps its power saving.
  // AP_STA lets us scan without dropping AP clients. Mode switch is
  // synchronous internal state on ESP32 — no settle wait needed.
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(g_apParked ? WIFI_STA : WIFI_AP_STA);
  // async=true is the key: returns immediately. Channel dwell 300ms
  // gives reliable detection; active scan (passive=false) is faster
  // than passive since we initiated the channel-switch already via
  // AP_STA mode change.
  WiFi.scanNetworks(true /*async*/, false /*show hidden*/,
                    false /*passive*/, 300 /*ms per ch*/);
  autoNetState = ANS_SCANNING;
  autoNetPhaseStart = millis();
  LOG_NET("[AUTO] async scan started\n");
}

// V22: boot-time pre-AP scan for AUTO mode. Same async scan as autoNetStartScan,
// but tagged ANS_BOOT_SCAN so its result handler knows there is NO AP up yet:
// found a saved network → promote to NETWORK; found nothing → bring up AP now.
void netBootStartScan(){
  if(wifiNetworkCount <= 0){
    // Nothing saved to look for — go straight to AP, skip the scan entirely.
    LOG_NET("[AUTO] boot: no saved networks, AP directly\n");
    apBringUp();
    autoNetState = ANS_IDLE;
    return;
  }
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_STA);   // pure STA for the scan; AP not up yet at boot
  WiFi.scanNetworks(true /*async*/, false /*hidden*/, false /*passive*/, 300 /*ms/ch*/);
  autoNetState = ANS_BOOT_SCAN;
  autoNetPhaseStart = millis();
  LOG_NET("[AUTO] boot scan started (pre-AP)\n");
}

// Kick off the fallback path: NETWORK → HOTSPOT after WiFi dropped.
// Called from the STA reconnect loop when AUTO-mode retries exhaust.
// Like autoNetStartScan, sets state and returns — work happens across
// ticks.
//
// Note: there's an unavoidable synchronous esp_wifi_stop here because
// the WiFi driver doesn't expose an async-stop API and skipping the
// stop risks stale callback crashes. We accept this ~200ms hit; it's
// dramatically smaller than the original 2500ms+ block.
void autoNetStartFallback(){
  LOG_NET("[AUTO] fallback → HOTSPOT (drain-then-AP)\n");
  webSocket.disconnect(); webSocket2.disconnect();
  wsStarted = false; wsInitialised = false; ws2Initialised = false;
  bunkerActive = false;
  // Synchronous radio halt — necessary, no async equivalent in IDF.
  esp_wifi_disconnect();
  delay(200);
  esp_wifi_stop();
  // Long drain window runs async — main loop pumps during it.
  autoNetState = ANS_FALLBACK_DRAIN;
  autoNetPhaseStart = millis();
}

// ── Boot-time NETWORK connect (background) ───────────────────────────────────
// Replaces the synchronous wifiConnectBest()+mDNS+server+NTP block that used
// to run in setup() for NETWORK mode (and gated the menu for up to ~7s). Called
// once from setup() after offline init; the menu then appears immediately and
// this state machine drives the connect across loop() ticks.
//
// Mirrors wifiConnectBest's "try each saved network in order" logic, but
// non-blocking: ANS_BOOT_WAIT polls one network, advances autoNetTargetIdx on
// timeout, and declares ANS_BOOT_FAILED after cycling through all of them once.
// Once wifiConnected goes true the normal loop() reconnect path owns retries.
void netBootStartConnect(){
  if(wifiNetworkCount <= 0){
    LOG_NET("[NET] boot connect: no saved networks\n");
    autoNetState = ANS_BOOT_FAILED;
    autoNetPhaseStart = millis();
    return;
  }
  // If AUTO already established a connection during an earlier probe, skip
  // straight to the server-bring-up phase rather than reconnecting.
  if(WiFi.status() == WL_CONNECTED && WiFi.localIP()[0] != 0){
    LOG_NET("[NET] boot connect: already associated, skipping to server\n");
    autoNetState = ANS_BOOT_SERVER;
    autoNetPhaseStart = millis();
    return;
  }
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_STA);
  autoNetTargetIdx = 0;
  LOG_NET("[NET] boot connect: trying %s\n", wifiNetworks[0].ssid);
  WiFi.begin(wifiNetworks[0].ssid, wifiNetworks[0].pass);
  autoNetState = ANS_BOOT_WAIT;
  autoNetPhaseStart = millis();
}

// True while the boot-time NETWORK connect is actively in flight (associating
// or bringing up servers). Used by the status bar to show "connecting...".
bool netBootConnecting(){
  return autoNetState == ANS_BOOT_WAIT || autoNetState == ANS_BOOT_SERVER;
}

// True while boot connect has failed and is between retries — the device is
// effectively searching for a saved network. Status bar shows "searching...".
bool netBootFailed(){
  return autoNetState == ANS_BOOT_FAILED;
}

// Process scan results when WiFi.scanComplete() reports done. Returns
// best matching saved-network index (>= -80 dBm), or -1 if none.
// Always frees the scan buffer.
static int autoNetPickBestFromScan(){
  int n = WiFi.scanComplete();
  int bestIdx = -1;
  int bestRssi = -100;
  for(int i = 0; i < n; i++){
    String foundSsid = WiFi.SSID(i);
    int rssi = WiFi.RSSI(i);
    for(int j = 0; j < wifiNetworkCount; j++){
      if(foundSsid == wifiNetworks[j].ssid){
        if(rssi > bestRssi){
          bestRssi = rssi;
          bestIdx = j;
        }
      }
    }
  }
  WiFi.scanDelete();
  if(bestIdx >= 0 && bestRssi >= -80){
    LOG_NET("[AUTO] scan found %s @ %d dBm\n",
            wifiNetworks[bestIdx].ssid, bestRssi);
    return bestIdx;
  }
  if(bestIdx >= 0){
    LOG_NET("[AUTO] scan found %s but weak (%d dBm), skipping\n",
            wifiNetworks[bestIdx].ssid, bestRssi);
  } else {
    LOG_NET("[AUTO] scan found no saved networks\n");
  }
  return -1;
}

// Begin the promote transition (HOTSPOT → NETWORK). Called from the
// SCANNING phase after a viable target is identified.
static void autoNetStartPromote(int idx){
  autoNetTargetIdx = idx;
  // Tear down AP cleanly — mirrors the sync transitionToNetwork path.
  // softAPdisconnect blocks ~100-300ms; unavoidable atom.
  mdnsEnd();
  WiFi.softAPdisconnect(true);
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_STA);
  wifiConnected = false;
  currentIP[0] = 0;
  currentMdnsName[0] = 0;
  autoNetState = ANS_PROMOTE_TEAR;
  autoNetPhaseStart = millis();
}

// Main-loop tick. Call once per loop iteration. Returns quickly: no-op
// when idle, or a short slice of work in the current phase.
//
// Per-tick budget: ~10ms worst case (the radio-API calls that lack
// async equivalents). Settle waits are non-blocking polls against
// millis(). The compounding effect is that the main loop stays
// responsive throughout a transition.
void tickAutoNetwork(){
  // V22 FIX (AUTO-only scan crash): while the camera is active, FREEZE the
  // network state machine. The camBusyForAuto gate (main loop) only stops a
  // NEW recheck from starting — but this switch otherwise keeps ADVANCING any
  // in-flight transition (promote / scan / boot-server mDNS rebuild) every
  // loop, and each of those allocates/frees large internal-RAM chunks in the
  // WiFi stack. That churn fragments the contiguous block the camera's DMA
  // init needs → "Insufficient RAM", but ONLY in AUTO (NETWORK/HOTSPOT are
  // static, nothing in flight here). autoNetCancel() on scan entry clears most
  // in-flight work; this is the belt-and-braces hold so nothing advances if a
  // transition slips in. Boot-connect WAIT/SERVER is allowed through only when
  // the camera is NOT active — checked below per-mode.
  bool camActiveForNet = (currentState==ST_SCANNING || currentState==ST_AIRGAP_SIGN);
  if(camActiveForNet){
    // Let a passive scan finish/clean up if one is mid-flight (scanComplete is
    // cheap and not allocating), but do NOT start promotes / begins / server
    // bringups that churn the stack. Simplest safe behaviour: just return —
    // the transition resumes next tick once the scan screen exits.
    return;
  }

  // Gate: AUTO mode drives all states (scan/promote/fallback + boot). NETWORK
  // mode only uses the boot-connect states (ANS_BOOT_*), which it enters via
  // netBootStartConnect() at startup. OFFLINE/HOTSPOT never have in-flight
  // work here. So: tick whenever AUTO, OR whenever a boot-connect state is
  // active (covers NETWORK). When idle in non-AUTO modes this is a no-op.
  if(deviceMode != MODE_AUTO){
    bool bootActive = (autoNetState == ANS_BOOT_BEGIN ||
                       autoNetState == ANS_BOOT_WAIT  ||
                       autoNetState == ANS_BOOT_SERVER ||
                       autoNetState == ANS_BOOT_FAILED);
    if(!bootActive) return;
  }

  switch(autoNetState){
    case ANS_IDLE:
      // Nothing to do. Main loop's AUTO recheck block decides when to
      // call autoNetStartScan() based on the 90s timer.
      return;

    // ── Boot-time NETWORK bring-up (background) ───────────────────────────
    case ANS_BOOT_BEGIN:
      // Unused as a resting state — netBootStartConnect transitions directly
      // to ANS_BOOT_WAIT. Present for completeness / future use.
      return;

    case ANS_BOOT_WAIT: {
      if(WiFi.status() == WL_CONNECTED && WiFi.localIP()[0] != 0){
        // Associated + DHCP lease landed. Capture connection identity; the
        // server/mDNS/NTP bring-up happens in ANS_BOOT_SERVER so this tick
        // stays short.
        wifiConnected = true;
        pwrWifiSave();
        strncpy(wifiSSID, wifiNetworks[autoNetTargetIdx].ssid, 63);
        strncpy(wifiPass, wifiNetworks[autoNetTargetIdx].pass, 63);
        strncpy(currentIP, WiFi.localIP().toString().c_str(), 19);
        LOG_NET("[NET] boot connect OK — %s (%s)\n", wifiSSID, currentIP);
        autoNetState = ANS_BOOT_SERVER;
        autoNetPhaseStart = millis();
        autoNetRefreshUI();
        return;
      }
      // Per-network timeout — advance to the next saved network, cycling
      // once through all of them (mirrors wifiConnectBest ordering).
      if(millis() - autoNetPhaseStart > NET_BOOT_CONNECT_TIMEOUT_MS){
        LOG_NET("[NET] boot connect timeout on %s — status=%d localIP=%s freeInt=%u largest=%u\n",
                wifiNetworks[autoNetTargetIdx].ssid,
                (int)WiFi.status(),
                WiFi.localIP().toString().c_str(),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        WiFi.disconnect(true);
        autoNetTargetIdx++;
        if(autoNetTargetIdx >= wifiNetworkCount){
          LOG_NET("[NET] boot connect: all networks failed\n");
          autoNetState = ANS_BOOT_FAILED;
          autoNetPhaseStart = millis();
          autoNetTargetIdx = -1;
          autoNetRefreshUI();
          return;
        }
        LOG_NET("[NET] boot connect: trying %s\n",
                wifiNetworks[autoNetTargetIdx].ssid);
        WiFi.begin(wifiNetworks[autoNetTargetIdx].ssid,
                   wifiNetworks[autoNetTargetIdx].pass);
        autoNetPhaseStart = millis();
        return;
      }
      return;
    }

    case ANS_BOOT_SERVER: {
      // STA is up. Bring up mDNS + HTTP/cam server, then kick NTP. mDNS.begin
      // and startCamServer are short synchronous atoms (the heap-heavy work,
      // urAirgapDec, lives in PSRAM — see session history). configTime is
      // fire-and-forget; NTP resolves in the background and time() returns
      // boot-relative until then, which signing paths tolerate.
      char mdnsName[32];
      makeMdnsHostname(mdnsName, sizeof(mdnsName));
      preferStationRoute();   // route outbound (NTP, BTC proxy) via STA, not AP
      mdnsEnd();
      if(mdnsBegin(mdnsName)){
        MDNS.addService("http","tcp",80);
        strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
        currentMdnsName[sizeof(currentMdnsName)-1] = 0;
        LOG_NET("[mDNS] http://%s.local\n", mdnsName);
      } else {
        LOG_NET("[mDNS] FAILED\n");
        currentMdnsName[0] = 0;
      }
      fsec::phonesLoad();          // encrypted-transport: trusted phone pubkeys
      fsec::deviceIdentityInit();  // SE-rooted device static identity
      startCamServer();
      if(!ntpKicked){
        // Use hostnames AND a hardcoded IP fallback. In AUTO (WIFI_AP_STA) the
        // station's DNS can be unreliable, and if pool.ntp.org won't resolve,
        // NTP silently never syncs — leaving time() boot-relative and every
        // signed event stamped with a garbage created_at that relays reject
        // ("we only accept event on 1 minute time frame"). The IP fallback
        // (Google/Cloudflare anycast NTP) works without DNS.
        //
        // 20 Oct 2026: IP ADDRESSES ONLY, no hostname. A bench crash on bunker
        // start ("assert failed: ip4_route ... Required to lock TCPIP core
        // functionality!") decoded to: the bunker's TLS connect ->
        // NetworkManager::hostByName (Arduino core) -> dns_clear_cache(), which
        // the core calls WITHOUT the lwIP core lock when the IPv6 state of the
        // interface changes -> dns_call_found() runs every pending lookup's
        // callback on our task -> SNTP's pending lookup of pool.ntp.org ->
        // sntp_send_request -> udp_sendto -> assert. With no hostname SNTP
        // never has a lookup pending, so that path has nothing unsafe to call.
        // Google (216.239.35.0/.4) and Cloudflare (162.159.200.1/.123) NTP are
        // anycast addresses published for exactly this use.
        configTime(0,0,"162.159.200.1","216.239.35.0","162.159.200.123");
        ntpKicked = true;
        LOG_NET("[NTP] configTime kicked (IP servers only)\n");
        // 10f (Josh, 9 Nov 2026: "extremely clunky, freezing the KEY at boot"):
        // no HTTP time fetch here any more. It ran the moment SNTP was asked,
        // before SNTP could answer, and held the boot loop on the network
        // (10.6 s on the bench). SNTP sets the clock in the background; the
        // HTTP fallback (fetchTimeHTTP) still runs where the time is needed and
        // SNTP has not answered: the bunker's NIP-46 replies. The PWA's own
        // events carry the phone's time.
      }
      effectiveMode = MODE_NETWORK;
      autoNetState = ANS_IDLE;
      LOG_NET("[NET] boot bring-up complete — server + mDNS + NTP\n");
#ifdef FAVILLA_ENTROPY_DUMP
      entropyDumpRfOn();   // same source, RF subsystem now live
#endif
      autoNetRefreshUI();
      return;
    }

    case ANS_BOOT_FAILED:
      // STA connect failed at boot (no saved network reachable yet). The menu
      // is fully usable offline; the status bar shows the searching state. We
      // do NOT block or show an error screen. Retry the whole connect cycle on
      // a backoff so the device picks up WiFi if it comes into range later
      // (e.g. router rebooting, user walking home). NETWORK mode has no AP
      // fallback, so retrying here is the only path back to connected.
      if(millis() - autoNetPhaseStart > 15000){
        LOG_NET("[NET] boot connect: retrying after backoff\n");
        netBootStartConnect();
      }
      return;

    case ANS_SCANNING: {
      int rc = WiFi.scanComplete();
      // -1 = still scanning, -2 = failed, >=0 = done with N networks.
      if(rc == -1){ // WIFI_SCAN_RUNNING
        // Belt-and-braces: scans typically finish in ~3-4s. If we hit
        // 8s we abort — something inside the WiFi driver got stuck.
        if(millis() - autoNetPhaseStart > 8000){
          LOG_NET("[AUTO] scan stuck >8s, aborting\n");
          WiFi.scanDelete();
          g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
          WiFi.mode(g_apParked ? WIFI_OFF : WIFI_AP);
          autoNetState = ANS_IDLE;
        }
        return;
      }
      if(rc == -2){ // WIFI_SCAN_FAILED
        LOG_NET("[AUTO] scan failed\n");
        g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
        WiFi.mode(g_apParked ? WIFI_OFF : WIFI_AP);
        autoNetState = ANS_IDLE;
        return;
      }
      // Scan done. Pick a target.
      int best = autoNetPickBestFromScan();
      if(best < 0){
        g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
        WiFi.mode(g_apParked ? WIFI_OFF : WIFI_AP);  // back to pure AP (or stay parked) — no usable target
        if(g_apParked) LOG_NET("[AUTO] parked scan: no saved network in range - radio stays off\n");
        autoNetState = ANS_IDLE;
        return;
      }
      // Defer the transition only if a sign request is in flight or a
      // pairing PIN is on screen — those are genuine "don't reconfigure
      // radio right now" conditions. We deliberately do NOT defer for
      // mere user activity here: the async state machine doesn't block
      // the UI, so the user can keep navigating while we promote.
      if(autoNetBusy()){
        LOG_NET("[AUTO] system busy at promote time, deferring\n");
        g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
        WiFi.mode(g_apParked ? WIFI_OFF : WIFI_AP);
        autoNetState = ANS_IDLE;
        return;
      }
      if(g_apParked) LOG_NET("[AUTO] parked scan found a saved network - joining\n");
      autoNetStartPromote(best);
      return;
    }

    case ANS_BOOT_SCAN: {
      // V22: boot-time pre-AP scan result. Like ANS_SCANNING, but on any
      // "no usable network" outcome we bring up AP (none is up yet at boot).
      int rc = WiFi.scanComplete();
      if(rc == -1){ // still scanning
        if(millis() - autoNetPhaseStart > 8000){
          LOG_NET("[AUTO] boot scan stuck >8s — AP fallback\n");
          WiFi.scanDelete();
          apBringUp();
          autoNetState = ANS_IDLE;
        }
        return;
      }
      if(rc == -2){ // scan failed
        LOG_NET("[AUTO] boot scan failed — AP fallback\n");
        apBringUp();
        autoNetState = ANS_IDLE;
        return;
      }
      // Scan done — pick strongest saved network (≥-80dBm) if present.
      int best = autoNetPickBestFromScan();
      if(best < 0){
        LOG_NET("[AUTO] boot scan: no saved network in range — AP\n");
        apBringUp();
        autoNetState = ANS_IDLE;
        return;
      }
      // Saved network in range → go straight to NETWORK via the boot connect
      // path (handles WiFi.begin → DHCP → mDNS/server/NTP across ticks).
      LOG_NET("[AUTO] boot scan: %s in range — connecting to NETWORK\n",
              wifiNetworks[best].ssid);
      effectiveMode = MODE_NETWORK;
      autoNetTargetIdx = best;
      WiFi.scanDelete();
      g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
      WiFi.mode(WIFI_STA);
      WiFi.begin(wifiNetworks[best].ssid, wifiNetworks[best].pass);
      autoNetState = ANS_BOOT_WAIT;
      autoNetPhaseStart = millis();
      return;
    }

    case ANS_PROMOTE_TEAR:
      // Settle window after softAPdisconnect / mode switch. 500ms
      // matches the sync path value (chosen empirically for reliable
      // STA reconfigure after AP teardown).
      if(millis() - autoNetPhaseStart < 500) return;
      autoNetState = ANS_PROMOTE_BEGIN;
      autoNetPhaseStart = millis();
      return;

    case ANS_PROMOTE_BEGIN:
      // WiFi.begin() is non-blocking — queues the connect attempt and
      // returns. We poll status in the next phase.
      WiFi.begin(wifiNetworks[autoNetTargetIdx].ssid,
                 wifiNetworks[autoNetTargetIdx].pass);
      autoNetState = ANS_PROMOTE_WAIT;
      autoNetPhaseStart = millis();
      return;

    case ANS_PROMOTE_WAIT: {
      // Connected AND DHCP lease landed?
      if(WiFi.status() == WL_CONNECTED && WiFi.localIP()[0] != 0){
        // Capture all the connection state.
        wifiConnected = true;
        pwrWifiSave();
        strncpy(wifiSSID, wifiNetworks[autoNetTargetIdx].ssid, 63);
        strncpy(wifiPass, wifiNetworks[autoNetTargetIdx].pass, 63);
        strncpy(currentIP, WiFi.localIP().toString().c_str(), 19);
        char mdnsName[32];
        makeMdnsHostname(mdnsName, sizeof(mdnsName));
        if(mdnsBegin(mdnsName)){
          MDNS.addService("http","tcp",80);
          strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
        }
        effectiveMode = MODE_NETWORK;
        g_apParked = false;     // on a network now; the parked-hotspot state is over
        lastActivity = millis();
        autoNetState = ANS_IDLE;
        autoNetTargetIdx = -1;
        preferStationRoute();   // outbound (BTC proxy, NTP) via STA, not AP
        LOG_NET("[AUTO] promote OK — %s\n", currentIP);
        autoNetRefreshUI();
        return;
      }
      // Connect timed out — fall back to AP. Same threshold as the
      // sync path so behaviour is consistent.
      if(millis() - autoNetPhaseStart > AUTO_NET_CONNECT_TIMEOUT_MS){
        // DIAG: capture WHY we timed out. status() codes: 3=WL_CONNECTED,
        // 1=WL_NO_SSID_AVAIL, 4=WL_CONNECT_FAILED, 6=WL_DISCONNECTED, 0=IDLE.
        // A -31 dBm network timing out is NOT a signal issue — this tells us
        // whether association failed (bad pass / radio not settled) or DHCP
        // never landed (status==3 but localIP==0).
        LOG_NET("[AUTO] promote timed out — status=%d localIP=%s freeInt=%u largest=%u\n",
                (int)WiFi.status(),
                WiFi.localIP().toString().c_str(),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        WiFi.disconnect(true);
        if(g_apParked){
          // Was parked when we tried: stay parked (radio off) rather than
          // waking the hotspot nobody asked for; the next recheck tries again.
          g0DoorRadioGuard();
          WiFi.mode(WIFI_OFF);
        } else {
          apBringUp();
        }
        effectiveMode = MODE_HOTSPOT;
        lastHotspotRecheck = millis();
        autoNetState = ANS_IDLE;
        autoNetTargetIdx = -1;
        autoNetRefreshUI();
        return;
      }
      // Otherwise keep waiting. Tick returns immediately.
      return;
    }

    case ANS_FALLBACK_DRAIN:
      // Long drain after esp_wifi_stop. The 1500ms value matches the
      // sync path's empirically-chosen drain window — shorter values
      // risked a LoadProhibited crash from stale WiFi callbacks. We
      // can't shorten this, but we *can* run the main loop normally
      // during it — which is the whole point of the async refactor.
      if(millis() - autoNetPhaseStart < 1500) return;
      mdnsEnd();
      WiFi.disconnect(true);
      wifiConnected = false;
      currentIP[0] = 0;
      currentMdnsName[0] = 0;
      autoNetState = ANS_FALLBACK_TEAR;
      autoNetPhaseStart = millis();
      return;

    case ANS_FALLBACK_TEAR:
      // STA teardown settle. Same 500ms as the sync path.
      if(millis() - autoNetPhaseStart < 500) return;
      esp_wifi_start();
      autoNetState = ANS_FALLBACK_AP;
      autoNetPhaseStart = millis();
      return;

    case ANS_FALLBACK_AP:
      // Short settle then bring up the AP. apBringUp itself blocks
      // ~200ms — unavoidable atom that we accept.
      if(millis() - autoNetPhaseStart < 200) return;
      apBringUp();
      effectiveMode = MODE_HOTSPOT;
      lastHotspotRecheck = millis();
      autoNetState = ANS_IDLE;
      LOG_NET("[AUTO] fallback complete\n");
      autoNetRefreshUI();
      return;
  }
}

// AUTO-mode network maintenance for BLOCKING menu sub-loops. The main loop's
// recheck trigger + tickAutoNetwork() only run in loop(), which doesn't execute
// while a run*Menu() while() loop has control — so in AUTO mode the device would
// never re-scan or switch from the HOTSPOT fallback back to a real network while
// the user sits in a menu. This mirrors the loop() logic (minus the camera-busy
// guard, which can't apply inside a menu — no scan ceremony is active here).
// Called once per iteration via tickStatusBarInMenu().
void tickAutoNetInMenu(){
  if(deviceMode==MODE_AUTO && effectiveMode==MODE_HOTSPOT &&
     wifiNetworkCount > 0 && autoNetIdle() && !autoNetBusy()){
    if(lastHotspotRecheck == 0) lastHotspotRecheck = millis();
    if(millis() - lastHotspotRecheck > 90000){
      lastHotspotRecheck = millis();
      LOG_NET("[AUTO] recheck (in-menu) — kicking off async scan\n");
      autoNetStartScan();
    }
  }
  tickAutoNetwork();   // advance the async scan/connect state machine
}

// ── Live mode change ────────────────────────────────────────────────────────
// Switches between Offline/Hotspot/Network/Auto without rebooting. Called
// from the Settings menu after the user picks a new mode. Compared to a
// full reboot this saves ~3-4 seconds and keeps the user's current
// state (PIN unlocked, key cache, etc) intact.
//
// The transition is structured as: tear down whatever's currently active,
// then start whatever the new mode needs. effectiveMode is updated to
// match the resulting runtime state. For AUTO mode we do a fresh probe
// just like the boot path does — same logic, same outcome.
//
// Bunker connections are torn down whenever we leave NETWORK mode. They
// can't function in Offline or Hotspot (no upstream internet) and re-
// establishing them when returning to NETWORK happens via the user's
// usual menu flow rather than auto-reconnect. This is intentional: a
// surprise mid-session bunker reconnect could publish events the user
// wasn't expecting.
void applyModeChange(int newMode){
  LOG_NET("[mode] change %d → %d (effective was %d)\n",
          deviceMode, newMode, effectiveMode);

  // V21_2: crossing the OFFLINE boundary (offline<->WiFi, either direction)
  // reboots immediately. Rationale: offline/airgap needs a clean contiguous
  // internal-RAM block for the camera; WiFi modes need that RAM back without
  // camera/DMA fragments. A reboot guarantees a pristine heap on each side and
  // makes camera+WiFi coexistence structurally impossible (the deep cause of
  // the airgap multi-scan RAM saga). WiFi-to-WiFi (AP/Network/Auto) does NOT
  // cross the boundary and continues with the live, no-reboot teardown below.
  // We persist the new mode FIRST so the boot path (loadDeviceMode ->
  // effectiveMode=deviceMode) comes up in the chosen mode.
  bool crossesOffline = ((newMode==MODE_OFFLINE) != (deviceMode==MODE_OFFLINE));
  if(crossesOffline){
    autoNetCancel();
    saveDeviceMode(newMode);   // persist; boot reads this into effectiveMode
    delay(120);                // let NVS commit settle before reset
    ESP.restart();
    return;                    // unreachable
  }

  // Cancel any in-flight async AUTO transition first. The user has
  // explicitly chosen a mode, so any scan/promote/fallback the state
  // machine was doing in the background is now obsolete. Without this
  // cancel, the state machine would continue advancing in parallel
  // with this sync transition, racing on radio state.
  autoNetCancel();

  // Show transition message early so the user has feedback during teardown
  spr.fillSprite(C_BG);
  fSet(F_HEAD); spr.setTextColor(C_AMBER);
  fDrawCentre("Changing mode...", 120, 100); fEnd();
  fSet(F_BODY); spr.setTextColor(C_DIM);
  fDrawCentre(modeName(newMode), 120, 130); fEnd();
  dispPush();

  // ── Teardown stage ─────────────────────────────────────────────────────
  // V21_2: the camera now stays resident across airgap signs (kept up at the
  // menu for instant, leak-free re-entry). Any mode change away from airgap —
  // especially into a WiFi mode — must free it first: the camera's ~36KB
  // internal RAM + DMA line buffers would otherwise contend with WiFi bring-up
  // (the documented camera+WiFi heap-fragmentation issue). cameraStop() is a
  // no-op if the camera isn't running, so this is safe on every transition.
  cameraStop();
  // Stop any active bunker connections — they're STA-mode-only.
  webSocket.disconnect();
  webSocket2.disconnect();
  wsStarted = false;
  wsInitialised = false;
  ws2Initialised = false;
  bunkerActive = false;

  // Tear down WiFi based on what's currently running. We deliberately
  // don't stop camServer — same WebServer instance works regardless of
  // whether WiFi is in STA or AP mode, just bound to whatever interface
  // is up.
  //
  // mDNS gets torn down unconditionally so the next setup phase starts
  // from a clean responder. Skipping this would stack responders on
  // every mode change — the device would advertise its hostname multiple
  // times with conflicting addresses, confusing phone resolver caches.
  mdnsEnd();
  if(effectiveMode == MODE_NETWORK){
    WiFi.disconnect(true);
  } else if(effectiveMode == MODE_HOTSPOT){
    WiFi.softAPdisconnect(true);
  } else if(effectiveMode == MODE_OFFLINE){
    // Nothing was running — just clear the WIFI_OFF state
    g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
    WiFi.mode(WIFI_STA); // any non-OFF will do, gets overridden below
  }
  delay(200);
  wifiConnected = false;
  currentIP[0] = 0;
  currentMdnsName[0] = 0;

  // Save the new user preference. effectiveMode gets set by the per-mode
  // setup blocks below.
  deviceMode = newMode;
  saveDeviceMode(newMode);

  // ── Setup stage ────────────────────────────────────────────────────────
  if(newMode == MODE_OFFLINE){
    WiFi.mode(WIFI_OFF);
    effectiveMode = MODE_OFFLINE;
    // No services needed beyond what's already running. Status bar
    // will pick up the new state on its next refresh.

  } else if(newMode == MODE_HOTSPOT){
    apBringUp();
    effectiveMode = MODE_HOTSPOT;
    lastHotspotRecheck = millis();

  } else if(newMode == MODE_NETWORK){
    if(wifiNetworkCount == 0){
      // No saved networks. Set provision flag and reboot — provisioning
      // captive portal needs the boot-time wfile lock-in flow because
      // the rest of the firmware shouldn't be running while the user
      // is entering credentials. This is the one case where a reboot
      // is genuinely needed.
      Preferences p; p.begin("device", false, NVSPART_SEC);
      p.putBool("provision", true);
      p.end();
      delay(400);
      ESP.restart();
      return;
    }
    g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
    WiFi.mode(WIFI_STA);
    delay(150);
    bool connected = wifiConnectBest(8000);
    if(connected){
      wifiConnected = true;
      pwrWifiSave();
      strncpy(currentIP, WiFi.localIP().toString().c_str(), 19);
      mdnsEnd(); // defensive — clear any lingering responder
      char mdnsName[32];
      makeMdnsHostname(mdnsName, sizeof(mdnsName));
      if(mdnsBegin(mdnsName)){
        MDNS.addService("http","tcp",80);
        strncpy(currentMdnsName, mdnsName, sizeof(currentMdnsName)-1);
      }
      effectiveMode = MODE_NETWORK;
    } else {
      // Couldn't connect to any saved network. Fall back to AP so the
      // user isn't stuck. They can retry later or pick AUTO instead.
      LOG_NET("[mode] NETWORK requested but no networks reachable, falling to AP\n");
      apBringUp();
      effectiveMode = MODE_HOTSPOT;
      lastHotspotRecheck = millis();
    }

  } else if(newMode == MODE_AUTO){
    // Match the new boot AUTO behavior: AP first (instant), background
    // recheck transitions to NETWORK if any saved network is reachable.
    // First recheck fires ~5s after entering HOTSPOT (much sooner than
    // the standard 90s) so users get a quick transition at home.
    apBringUp();
    effectiveMode = MODE_HOTSPOT;
    lastHotspotRecheck = millis() - (90000 - 5000);
  }

  delay(400); // let user see the message before menu redraws
}

void startCamServer(){
  // Guard: setup runs exactly once per boot. Calling this multiple times
  // (e.g., from each apBringUp during mode transitions) spawns duplicate
  // camServerTask instances which race on the same WebServer state and
  // eventually crash the device. The server itself doesn't care which
  // network interface is up — it binds to INADDR_ANY and serves clients
  // on whichever interface is active at the time.
  static bool started = false;
  if(started) return;
  started = true;

  camServer.on("/",handleRoot);
  camServer.on("/zxing_reader.wasm", HTTP_GET, handleZxingWasm);  // SEC_2: vendored, replaces CDN
  // SEC_1: /stream route REMOVED. It served an unauthenticated MJPEG live
  // camera feed (multipart/x-mixed-replace, ACAO:*) to anyone on the network —
  // no session, no PIN. On a signing device the camera sees seed QRs and PSBTs,
  // so this was a live seed-exposure surface. No client (PWA or bunker) ever
  // consumed it; it was a bring-up debug leftover. Deleted outright rather than
  // auth-gated, to remove the surface entirely.
  camServer.on("/manifest.json",[](){
    apiAddCORS();
    httpIo.send(200,"application/json",
      "{\"name\":\"FAVILLA KEY\",\"short_name\":\"Favilla\","
      "\"start_url\":\"/\",\"display\":\"standalone\","
      "\"background_color\":\"#000000\",\"theme_color\":\"#000000\","
      "\"icons\":["
        "{\"src\":\"/icon-512.png?v=6\",\"sizes\":\"512x512\",\"type\":\"image/png\",\"purpose\":\"any\"},"
        "{\"src\":\"/icon-512.png?v=6\",\"sizes\":\"512x512\",\"type\":\"image/png\",\"purpose\":\"maskable\"},"
        "{\"src\":\"/icon.svg?v=6\",\"sizes\":\"any\",\"type\":\"image/svg+xml\"}"
      "]}");
  });

  // ── App icon assets ───────────────────────────────────────────────────────
  // Browser-tab favicon uses the crisp SVG (scales to any DPI, ~1.5KB).
  // Home-screen icon (iOS apple-touch-icon + Android maskable manifest icon)
  // needs a raster PNG — Safari ignores SVG for the home-screen tile. The PNG
  // is a full square; iOS/Android apply their own rounded-rect mask. Both the
  // SVG (FAVILLA_ICON_SVG) and PNG (FAVILLA_ICON_PNG) are file-scope PROGMEM
  // so these handlers stay plain, reliable byte-sends.
  auto sendIconPng = [](){
    apiAddCORS();
    httpIo.sendHeader("Cache-Control","no-cache, must-revalidate");
    bigSendP(200,"image/png",(const uint8_t*)FAVILLA_ICON_PNG,FAVILLA_ICON_PNG_LEN,"icon");
  };
  auto sendIconSvg = [](){
    apiAddCORS();
    httpIo.sendHeader("Cache-Control","no-cache, must-revalidate");
    httpIo.send_P(200,"image/svg+xml",FAVILLA_ICON_SVG);
  };

  camServer.on("/icon.svg",            HTTP_GET, sendIconSvg);
  camServer.on("/favicon.ico",         HTTP_GET, sendIconPng);  // PNG bytes; browsers accept it for .ico
  camServer.on("/favicon.svg",         HTTP_GET, sendIconSvg);
  camServer.on("/icon-512.png",        HTTP_GET, sendIconPng);
  // iOS: a native 180x180 so Safari never resamples it (ringing on cell edges).
  auto sendIconPng180 = [](){
    apiAddCORS();
    httpIo.sendHeader("Cache-Control","no-cache, must-revalidate");
    bigSendP(200,"image/png",(const uint8_t*)FAVILLA_ICON_PNG_180,FAVILLA_ICON_PNG_180_LEN,"icon 180");
  };
  camServer.on("/apple-touch-icon.png",HTTP_GET, sendIconPng180);
  // iOS sometimes requests the precomposed variant — serve the same asset.
  camServer.on("/apple-touch-icon-precomposed.png",HTTP_GET, sendIconPng180);
  // ── iPhone launch images (16 Oct 2026) ────────────────────────────────────
  // Safari ignores the manifest's background_color for the launch screen and
  // shows white until first paint unless an apple-touch-startup-image matches
  // the device's exact pixel size. One black PNG with the ember mark per
  // device class (splash_data.h, ~90 KB total). iOS fetches them once, when
  // the app is added to the home screen; immutable so a browser never asks again.
  for (int i = 0; i < SPLASH_IMG_COUNT; i++) {
    String path = String("/splash/") + SPLASH_IMGS[i].name;
    camServer.on(path.c_str(), HTTP_GET, [i](){
      apiAddCORS();
      httpIo.sendHeader("Cache-Control","public, max-age=31536000, immutable");
      bigSendP(200,"image/png",(const uint8_t*)SPLASH_IMGS[i].data,SPLASH_IMGS[i].len,"splash");
    });
  }
  // ── Brand fonts for the PWA (Entropy Ember rebrand, 5 Oct 2026) ──────────
  // Archivo 300/400/600/700 woff2 from pwa_fonts.h. Immutable: cache for a
  // year so the four requests happen once per browser, not per page load.
  auto sendFont = [](const uint8_t* d, uint32_t n){
    apiAddCORS();
    httpIo.sendHeader("Cache-Control","public, max-age=31536000, immutable");
    { NetworkClient c = camServer.client(); pwaGrowSend(c); }   // 8z: fonts took 12 s on the bench
    bigSendP(200,"font/woff2",d,n,"font");
  };
  camServer.on("/fonts/Archivo-300.woff2", HTTP_GET, [sendFont](){ sendFont(FAVILLA_FONT_ARCHIVO_300, FAVILLA_FONT_ARCHIVO_300_LEN); });
  camServer.on("/fonts/Archivo-400.woff2", HTTP_GET, [sendFont](){ sendFont(FAVILLA_FONT_ARCHIVO_400, FAVILLA_FONT_ARCHIVO_400_LEN); });
  camServer.on("/fonts/Archivo-600.woff2", HTTP_GET, [sendFont](){ sendFont(FAVILLA_FONT_ARCHIVO_600, FAVILLA_FONT_ARCHIVO_600_LEN); });
  camServer.on("/fonts/Archivo-700.woff2", HTTP_GET, [sendFont](){ sendFont(FAVILLA_FONT_ARCHIVO_700, FAVILLA_FONT_ARCHIVO_700_LEN); });
  camServer.on("/fonts/JetBrainsMono-400.woff2", HTTP_GET, [sendFont](){ sendFont(FAVILLA_FONT_JBMONO_400, FAVILLA_FONT_JBMONO_400_LEN); });
  // Note: we deliberately do NOT register handlers for connectivity-
  // probe URLs (/hotspot-detect.html, /generate_204, /ncsi.txt, etc).
  //
  // Earlier versions of this code returned "success" responses to these
  // probes to suppress the captive-portal popup. The unintended side
  // effect was that phones believed the AP had real internet access and
  // tried to push ALL traffic (including relay WebSockets) over WiFi —
  // which then silently failed because the AP isn't actually a router.
  //
  // By NOT responding to these URLs at all, the probes 404 instantly.
  // The phone's connectivity check fails cleanly. iOS marks the network
  // as "no internet" and routes external traffic over cellular while
  // keeping WiFi for local PWA access. Android / Samsung mark it as
  // "limited connectivity" with the same effect. This is the standard
  // pattern for IoT configuration APs that are intentionally offline.
  apiServerBegin_register();
  camServer.begin();
  // 11ak (12 Nov 2026, bench over the live log): on the bench build in Wi-Fi
  // mode the server task's 8 KB stack failed to allocate ("[ALLOC] FAILED
  // 8192 bytes ... internal free 15116 largest 7156") and nothing noticed:
  // the listening socket existed, no task ever served it, and the PWA could
  // not connect at all. The camera's 36 KB block is the one thing we can
  // give back here (a scan in Wi-Fi mode tears Wi-Fi down when RAM is short
  // anyway), so: check the result, release the block, try again, and say so.
  // 11as: check the room first. The 8 KB task stack needs one internal block;
  // with the camera's reserve held there was often none, the first create
  // failed with an [ALLOC] FAILED line at every Wi-Fi boot (11ao bench), and
  // the retry below did the work. Release ahead of time instead.
  // 11dv (23 Nov 2026, bench): the room check only looked at the largest block.
  // A Network boot came up with a 10.2 KB block but only 10.5 KB internal free
  // in all, so the reserve was kept, the task started, and then the PWA's own
  // requests failed for want of a few hundred bytes ([ALLOC] FAILED 124 / 478
  // bytes, "the PWA doesn't load"). Serving the page needs room besides the
  // stack: release unless there is plenty left with the reserve held.
  if(g_camReserve && (heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) < 8192 + 2048
                      || heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < 32 * 1024))
    camReserveRelease("web server task, room checked first");
  BaseType_t ok = xTaskCreatePinnedToCore(camServerTask,"camSrv",8192,&camServer,1,NULL,0);
  if(ok != pdPASS){
    camReserveRelease("web server task");
    ok = xTaskCreatePinnedToCore(camServerTask,"camSrv",8192,&camServer,1,NULL,0);
    LOG_BOOT("[HTTP] server task %s after releasing the camera's block | internal free %u largest %u\n", ok == pdPASS ? "started" : "STILL NOT STARTED",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  }
}
