// key/wifi_setup.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The Wi-Fi setup hotspot and its page.

// ── WiFi Provisioning AP ───────────────────────────────────────────────────
WebServer provServer(80);
static unsigned long apStartMs=0;
// V21.1: gates the hold-BACK-to-exit on the captive-portal screen. Reset to
// false on every startProvisioningAP() so the press that entered the screen
// can't auto-trigger an exit; set true once BACK is observed released.
static bool apExitArmed=false;
// Set by the portal save handler once WiFi credentials are stored. The portal
// loop (tickProvisioningAP) picks this up on the main thread and runs mode
// selection there (drawing/polling from inside an HTTP handler is unsafe).
static volatile bool provCredsSaved=false;
#define AP_TIMEOUT_MS (5*60*1000)

static const char PORTAL_HTML[] PROGMEM = R"(<!DOCTYPE html>
<html><head><meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1,viewport-fit=cover'>
<title>Favilla KEY - WiFi</title>
<style>
/* Design tokens mirror the PWA. NOTE: this portal runs on an OFFLINE AP, so
   webfonts can never load - system stacks only, no external requests. */
:root{
  --bg:#fff; --bg2:#f7f7f7; --panel:#fff; --border:#e6e6e6; --border2:#d0d0d0;
  --acid:#b5873a; --acid2:#966e28; --dim:#aaa; --muted:#666; --danger:#dc3545; --text:#333;
}
@media(prefers-color-scheme:dark){
  :root{
    --bg:#000; --bg2:#0d0d0d; --panel:#000; --border:#2f3336; --border2:#3a3d40;
    --acid:#c9a84c; --acid2:#a07830; --dim:#4a4f54; --muted:#71767b; --danger:#dc3545; --text:#e7e9ea;
  }
}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent;}
body{background:var(--bg);color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  display:flex;flex-direction:column;align-items:center;min-height:100vh;
  padding:24px 16px calc(24px + env(safe-area-inset-bottom));}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
h1{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:19px;letter-spacing:5px;font-weight:600;margin-top:12px;}
.sub{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:10px;letter-spacing:3px;color:var(--muted);margin:6px 0 22px;}
.card{width:100%;max-width:380px;border:1px solid var(--border);border-radius:14px;
  padding:18px;background:var(--panel);margin-bottom:14px;}
.card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;}
.card-title{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:10px;letter-spacing:2.5px;color:var(--muted);}
label{font-size:11px;letter-spacing:1px;color:var(--muted);display:block;margin-bottom:6px;}
select,input{width:100%;background:var(--bg2);border:1px solid var(--border2);color:var(--text);
  padding:12px;font-family:inherit;font-size:15px;border-radius:10px;margin-bottom:14px;outline:none;}
select:focus,input:focus{border-color:var(--acid);}
.pw-wrap{position:relative;}
.pw-wrap input{padding-right:64px;}
.pw-toggle{position:absolute;right:8px;top:8px;background:none;border:none;color:var(--muted);
  font-size:11px;letter-spacing:1px;padding:6px 8px;cursor:pointer;width:auto;margin:0;}
.divider{display:flex;align-items:center;gap:10px;margin-bottom:14px;}
.divider span{font-size:9px;letter-spacing:2px;color:var(--dim);white-space:nowrap;}
.divider::before,.divider::after{content:'';flex:1;border-top:1px solid var(--border);}
button.primary{width:100%;background:var(--acid);border:none;color:#000;padding:14px;
  font-family:inherit;font-size:14px;font-weight:600;border-radius:9999px;cursor:pointer;}
button.primary:active{background:var(--acid2);}
.mini{background:none;border:1px solid var(--border2);color:var(--muted);
  font-size:10px;letter-spacing:1.5px;padding:5px 11px;border-radius:9999px;cursor:pointer;width:auto;}
.net-row{display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:11px 13px;border:1px solid var(--border);border-radius:10px;margin-bottom:7px;}
.net-name{font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.del-btn{background:none;border:1px solid rgba(220,53,69,0.35);color:var(--danger);
  font-size:10px;letter-spacing:1.5px;padding:5px 11px;border-radius:9999px;cursor:pointer;
  width:auto;flex-shrink:0;}
.empty{font-size:12px;color:var(--dim);padding:10px 0;text-align:center;}
.msg{margin-top:12px;font-size:12px;color:var(--muted);text-align:center;line-height:1.5;}
.msg.err{color:var(--danger);}
.hint{font-size:11px;color:var(--dim);line-height:1.5;margin-top:10px;}
</style></head><body>

<h1>FAVILLA</h1><div class='sub'>WIFI SETUP</div>

<div class='card'>
  <div class='card-head'><div class='card-title'>SAVED NETWORKS</div></div>
  <div id='saved-list'><div class='empty'>Loading...</div></div>
</div>

<div class='card'>
  <div class='card-head'>
    <div class='card-title'>ADD NETWORK</div>
    <button type='button' class='mini' id='rescan'>RESCAN</button>
  </div>
  <form method='POST' action='/save' id='wf'>
    <label>NEARBY NETWORKS</label>
    <select name='ssid' id='ssid-select'><option value=''>Scanning...</option></select>
    <div class='divider'><span>OR ENTER MANUALLY</span></div>
    <label>NETWORK NAME</label>
    <input type='text' name='ssid_manual' id='ssid-manual' placeholder='Exact name, case sensitive'
      autocomplete='off' autocorrect='off' autocapitalize='none' spellcheck='false'>
    <label>PASSWORD</label>
    <div class='pw-wrap'>
      <input type='password' name='pass' id='pw' placeholder='Leave blank if open'
        autocomplete='off' autocorrect='off' autocapitalize='none' spellcheck='false'>
      <button type='button' class='pw-toggle' id='pw-toggle'>SHOW</button>
    </div>
    <button type='submit' class='primary'>Add and connect</button>
  </form>
  <div class='msg' id='msg'></div>
  <div class='hint'>Network names are case sensitive. The KEY restarts after saving.</div>
</div>

<script>
function el(id){return document.getElementById(id);}

function loadSaved(){
  fetch('/networks').then(function(r){return r.json();}).then(function(nets){
    var box=el('saved-list'); box.textContent='';
    if(!nets.length){
      var e=document.createElement('div'); e.className='empty';
      e.textContent='No networks saved yet'; box.appendChild(e); return;
    }
    nets.forEach(function(n){
      var row=document.createElement('div'); row.className='net-row';
      var nm=document.createElement('span'); nm.className='net-name';
      nm.textContent=n.ssid;                    /* textContent: an SSID is attacker-controlled */
      var b=document.createElement('button'); b.className='del-btn';
      b.textContent='REMOVE'; b.setAttribute('data-idx',n.idx);
      row.appendChild(nm); row.appendChild(b); box.appendChild(row);
    });
  }).catch(function(){
    var box=el('saved-list'); box.textContent='';
    var e=document.createElement('div'); e.className='empty';
    e.textContent='Could not load saved networks'; box.appendChild(e);
  });
}

/* Delegated, so no inline onclick and no SSID interpolated into markup. */
el('saved-list').addEventListener('click',function(ev){
  var b=ev.target.closest('.del-btn'); if(!b) return;
  b.disabled=true; b.textContent='...';
  var fd=new FormData(); fd.append('idx',b.getAttribute('data-idx'));
  fetch('/remove',{method:'POST',body:fd}).then(loadSaved).catch(loadSaved);
});

function scan(){
  var sel=el('ssid-select');
  sel.innerHTML='<option value="">Scanning...</option>';
  el('msg').textContent=''; el('msg').className='msg';
  fetch('/scan').then(function(r){return r.json();}).then(function(nets){
    sel.textContent='';
    var first=document.createElement('option');
    first.value=''; first.textContent=nets.length? 'Select a network' : 'None found - type below';
    sel.appendChild(first);
    nets.sort(function(a,b){return b.rssi-a.rssi;}).forEach(function(n){
      var o=document.createElement('option');
      o.value=n.ssid;                            /* value + textContent, never innerHTML */
      o.textContent=n.ssid+'   '+n.rssi+'dBm';
      sel.appendChild(o);
    });
  }).catch(function(){
    sel.style.display='none';
    var m=el('msg'); m.className='msg err'; m.textContent='Scan failed - enter the name manually';
  });
}

el('rescan').addEventListener('click',scan);

el('pw-toggle').addEventListener('click',function(){
  var i=el('pw'); var show=i.type==='password';
  i.type=show?'text':'password'; this.textContent=show?'HIDE':'SHOW';
});

/* Typing a name by hand beats the dropdown. Swap which field carries the
   ssid name; the server also prefers ssid_manual, so this still works if
   the script never runs. */
el('wf').addEventListener('submit',function(e){
  var manual=el('ssid-manual').value.trim();
  var sel=el('ssid-select').value;
  if(!manual&&!sel){
    e.preventDefault();
    var m=el('msg'); m.className='msg err'; m.textContent='Choose a network or type its name';
    return;
  }
  if(manual){ el('ssid-select').setAttribute('name',''); el('ssid-manual').setAttribute('name','ssid'); }
  var m2=el('msg'); m2.className='msg'; m2.textContent='Saving and restarting...';
});

loadSaved(); scan();
</script></body></html>)";

static const char SAVED_HTML[] PROGMEM = R"(<!DOCTYPE html>
<html><head><meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Favilla KEY</title>
<style>*{margin:0;padding:0;box-sizing:border-box;}
body{background:#050402;color:#ffb300;font-family:'Courier New',monospace;
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  min-height:100vh;text-align:center;padding:20px;}
h1{font-size:18px;letter-spacing:4px;margin-bottom:12px;}
p{font-size:11px;letter-spacing:2px;color:rgba(255,179,0,0.5);line-height:2;}
</style></head><body>
<h1>CREDENTIALS SAVED</h1>
<p>Device connecting...<br>Reconnect to your network.</p>
</body></html>)";

void handleProvScan(){
  // Temporarily enable station mode just for scanning
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_AP_STA);
  delay(100);
  int n=WiFi.scanNetworks();
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_AP); // back to pure AP — prevents auto-reconnect
  String json="[";
  for(int i=0;i<n&&i<20;i++){
    if(i>0)json+=",";
    json+="{\"ssid\":\""+WiFi.SSID(i)+"\",\"rssi\":"+WiFi.RSSI(i)+"}";
  }
  json+="]";
  provServer.sendHeader("Access-Control-Allow-Origin","*");
  provServer.send(200,"application/json",json);
}

// Return saved networks list (SSIDs only, no passwords)
void handleProvNetworks(){
  String json="[";
  for(int i=0;i<wifiNetworkCount;i++){
    if(i>0)json+=",";
    json+="{\"ssid\":\""+String(wifiNetworks[i].ssid)+"\",\"idx\":"+i+"}";
  }
  json+="]";
  provServer.sendHeader("Access-Control-Allow-Origin","*");
  provServer.send(200,"application/json",json);
}

// Remove a saved network by index
void handleProvRemove(){
  int idx = provServer.arg("idx").toInt();
  wifiRemoveNetwork(idx);
  provServer.sendHeader("Access-Control-Allow-Origin","*");
  provServer.send(200,"application/json","{\"ok\":true}");
}

void handleProvRoot(){provServer.send_P(200,"text/html",PORTAL_HTML);}

void handleProvSave(){
  // Manual entry takes priority over dropdown selection
  String ssid = provServer.arg("ssid");
  String ssidManual = provServer.arg("ssid_manual");
  if(ssidManual.length() > 0) ssid = ssidManual;
  String pass = provServer.arg("pass");
  provServer.send_P(200,"text/html",SAVED_HTML);
  if(ssid.length()>0){
    wifiSaveCredentials(ssid.c_str(),pass.c_str());
    // Defer the rest to the portal loop on the main thread: it will run mode
    // selection (with explanations), save the chosen mode, then restart.
    provCredsSaved=true;
  }
}
static DNSServer dnsServer;

// ── Post-onboarding WiFi step ────────────────────────────────────────────────
// Shown once after a wallet is created/restored. Offers WiFi setup as an
// optional step. Choosing it sets the provision flag and reboots into the
// captive portal (which itself has a clean hold-BACK exit to offline). Skipping
// commits OFFLINE mode and returns so the caller can drop to the menu — the
// device is fully usable offline (airgap QR signing), and the user can enable
// WiFi later from Settings. This never traps the user in a setup loop.
static void obIconWifi(int x, int y, uint16_t c, uint16_t bg){   // the footer's WiFi fan, for a 22 px card icon slot
  blitA4(FAN_FULL_A4, FAN_FULL_W, FAN_FULL_H, FAN_FULL_ROWBYTES, x + 11, y + 11, c, bg);
}
void drawModeBluetooth(int x, int y, uint16_t col);
static void obIconBt(int x, int y, uint16_t c, uint16_t){ drawModeBluetooth(x - 1, y + 1, c); }   // the footer's Bluetooth rune in the card's icon slot
void offerWifiSetup(){
  // 29 Oct 2026 (page language): a question and cards instead of an amber
  // pill pair. Say what each choice means; all can be changed later.
  // 23 Nov 2026 (Josh: "more people will likely use BLE"): Bluetooth first.
  // It saves the NOSTR Bluetooth life and restarts; after the PIN, pairing
  // with the Favilla app opens by itself (sys/pairnext, read after unlock).
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  const bool bt = true;
#else
  const bool bt = false;
#endif
  const int N = bt ? 3 : 2;
  int c = 0;
  clearButtonPending();
  while(true){
    spr.fillSprite(C_BG);
    uiAsk("Go online?", "Change it any time in Settings");
    int k = 0;
    if(bt){ ppCard(46, 62, "BLUETOOTH", "Pair the Favilla app", c==k, C_EB_BRASS, obIconBt); k++; }
    ppCard(bt ? 114 : 62, bt ? 62 : 66, "WIFI", "Your phone asks it to sign", c==k, C_EB_BRASS, obIconWifi); k++;
    ppCard(bt ? 182 : 134, bt ? 56 : 66, "STAY OFFLINE", "Sign by scanning QR codes", c==k, C_EB_BRASS, ppIconQr);
    dispPush();
    bool picked = false;
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      if(btn1.isPressed()){ c = (c + 1) % N; break; }
      if(btn3.isPressed()){ c = (c + N - 1) % N; break; }
      if(btn2.isPressed()){ picked = true; break; }
      esp_task_wdt_reset(); delay(10);
    }
    if(picked) break;
    delay(150);
  }
  if(bt && c == 0){
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
    blek::settingSet(true);            // Bluetooth on
    nbtSave(true);                     // the NOSTR Bluetooth life
    saveDeviceMode(MODE_OFFLINE);      // Wi-Fi stays off; the saved Wi-Fi mode for the way back
    { Preferences p; if(p.begin("sys", false)){ p.putUChar("pairnext", 1); p.end(); } }
    LOG_BOOT("[ONBOARD] Bluetooth chosen: NOSTR Bluetooth life, pairing opens after the PIN\n");
    spr.fillSprite(C_BG);
    uiTrackLabel("CONNECT", 120, 14, C_EB_GREY);
    ebMarkSmall(101, 40, 6, 2);
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
    spr.drawString("Restarting", 120 - spr.textWidth("Restarting")/2, 94);
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    spr.drawString("into Bluetooth pairing.", 120 - spr.textWidth("into Bluetooth pairing.")/2, 136);
    fEndHard(); dispPush();
    delay(700);
    ESP.restart();
#endif
  }
  if(c == (bt ? 1 : 0)){
    // Reboot into the captive portal. The device now has a key, so the boot
    // provision-flag branch will open WiFi setup; its hold-BACK exit commits
    // offline cleanly (no reloop).
    Preferences p; p.begin("device", false, NVSPART_SEC);
    p.putBool("provision",true);
    p.end();
    nbtSave(false);   // 11fr (bench 26 Nov): a NOSTR Bluetooth life left from before the wipe made the next boot air-gap, and the guard refused WiFi setup
    spr.fillSprite(C_BG);
    uiTrackLabel("CONNECT", 120, 14, C_EB_GREY);
    ebMarkSmall(101, 40, 6, 2);
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
    spr.drawString("Restarting", 120 - spr.textWidth("Restarting")/2, 94);
    fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    spr.drawString("into WiFi setup.", 120 - spr.textWidth("into WiFi setup.")/2, 136);
    fEndHard(); dispPush();
    delay(700);
    ESP.restart();
  }
  // Skip → run offline for now. Commit OFFLINE so boot is deterministic and the
  // first-boot mode prompt doesn't fire; the user can switch modes in Settings.
  saveDeviceMode(MODE_OFFLINE);
  nbtSave(false);   // 11fr: offline means offline, not a Bluetooth life left from before the wipe
}

// ── WiFi setup screens (29 Oct 2026, Emberwill page language) ───────────────
// One way to join, not two numbered steps. W1 (nobody joined): a large WIFI:
// join QR, SCAN WITH YOUR PHONE, and the SSID + password small in mono for
// anyone joining by hand (mono so I/l and 0/O can't be confused). W2 (a phone
// has joined the hotspot): Connected, and only now the portal address, for
// phones whose captive portal does not pop by itself. tickProvisioningAP
// swaps between them on the AP station count. Brass only, Archivo throughout.
// The bottom band (y 218..236) is the hold-BACK hint; the hold overlay in
// tickProvisioningAP draws over it and restores it from the sprite.
static void apUseFont(const uint8_t* f){ fEndHard(); spr.loadFont(f); }
static void apCentre(const char* t, int y){ spr.drawString(t, (240 - spr.textWidth(t)) / 2, y); }
static void apDrawSetup(bool joined){
  uint8_t mac[6] = {0}; esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char ssid[24]; snprintf(ssid, sizeof(ssid), "FavillaKey-%02X%02X", mac[4], mac[5]);
  spr.fillSprite(C_BG);
  uiTrackLabel("WIFI SETUP", 120, 10, C_EB_GREY);
  if(!joined){
    char payload[72]; apJoinQrString(payload, sizeof(payload));
    QRCode qr; uint8_t qrData[qrcode_getBufferSize(4)];
    if(qrcode_initText(&qr, qrData, 4, ECC_LOW, payload) == 0){
      const int BORDER = 5;
      int sc = 3, dim = (int)qr.size * sc;            // v4 = 33 modules -> 99 px
      int ox = (240 - dim) / 2, oy = 34;
      spr.fillRoundRect(ox-BORDER, oy-BORDER, dim+BORDER*2, dim+BORDER*2, 6, C_QR_WHITE);
      for(int y=0; y<(int)qr.size; y++)
        for(int x=0; x<(int)qr.size; x++)
          if(qrcode_getModule(&qr,x,y)) spr.fillRect(ox+x*sc, oy+y*sc, sc, sc, C_QR_DARK);
    }
    uiTrackLabel("SCAN WITH YOUR PHONE", 120, 146, C_EB_BRASS);
    apUseFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    apCentre("or join by hand", 166);
    fSet(F_MONO); spr.setTextColor(C_EB_INK);   apCentre(ssid, 184);
    spr.setTextColor(C_TEXT2); apCentre(apEnsurePass(), 201);
  } else {
    ebMarkSmall(101, 38, 6, 2);
    apUseFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
    apCentre("Connected", 92);
    apUseFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
    apCentre("Setup should open by itself.", 132);
    apCentre("If not, open", 150);
    fSet(F_TITLE); spr.setTextColor(C_EB_BRASS); apCentre("192.168.4.1", 172);
  }
  apUseFont(FONT_Archivo_Regular_13); spr.setTextColor(C_VDIM);
  apCentre("Hold BACK to skip", 221);
  fEndHard();
  dispPush();
}

void startProvisioningAP(){
  uint8_t mac[6] = {0};
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  char apName[32]; snprintf(apName,sizeof(apName),"FavillaKey-%02X%02X",mac[4],mac[5]);
  const char* apPass = apEnsurePass();  // per-device WPA2 password, shown on screen
  // Fully disable station mode and auto-reconnect before starting AP
  // Without this the IDF WiFi stack auto-reconnects to cached networks
  WiFi.setAutoReconnect(false);
  WiFi.persistent(false);  // don't save/restore WiFi config from flash
  WiFi.disconnect(true);
  delay(500);
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(IPAddress(192,168,4,1),IPAddress(192,168,4,1),IPAddress(255,255,255,0));
  WiFi.softAP(apName, apPass); delay(500);
  dnsServer.setErrorReplyCode(DNSReplyCode::NoError);
  dnsServer.start(53,"*",IPAddress(192,168,4,1));
  provServer.on("/",handleProvRoot); provServer.on("/scan",handleProvScan);
  provServer.on("/save",HTTP_POST,handleProvSave);
  provServer.on("/networks",handleProvNetworks);
  provServer.on("/remove",HTTP_POST,handleProvRemove);
  provServer.on("/hotspot-detect.html",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/library/test/success.html",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/success.txt",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });   // Firefox probe: must NOT say "success"
  provServer.on("/generate_204",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/gen_204",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/connecttest.txt",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/redirect",[](){ provServer.sendHeader("Location","http://192.168.4.1/"); provServer.send(302,"text/plain",""); });
  provServer.on("/ncsi.txt",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });   // Windows NCSI: must NOT echo the expected string
  provServer.on("/generate204",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/mobile/status.php",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.on("/kindle-wifi/wifistub.html",[](){ provServer.send_P(200,"text/html",PORTAL_HTML); });
  provServer.onNotFound([](){ provServer.sendHeader("Location","http://192.168.4.1/"); provServer.send(302,"text/plain",""); });
  provServer.begin();
  apStartMs=millis();
  apExitArmed=false;   // V21.1: require a fresh BACK release before exit can fire

  apDrawSetup(false);
}
void tickProvisioningAP(){
  // 25 Dec 2026 (bench): this screen never returns to loop() and reads BACK's pin
  // directly, so nothing fed the 60 s watchdog and the KEY restarted a minute into
  // Wi-Fi setup, every time, in the middle of typing a password on the phone.
  esp_task_wdt_reset();
  dnsServer.processNextRequest(); provServer.handleClient();

  // W1 <-> W2: a phone joining the hotspot moves the screen on (and back if it
  // leaves). Polled at 4 Hz; never while the hold-BACK overlay is up.
  {
    static uint32_t lastJoinPoll = 0; static int shownJoined = -1;
    if(millis() - lastJoinPoll > 250 && digitalRead(BTN_ENGINE_BACK_GPIO) != LOW){
      lastJoinPoll = millis();
      int j = WiFi.softAPgetStationNum() > 0 ? 1 : 0;
      if(shownJoined < 0) shownJoined = 0;            // startProvisioningAP drew W1
      if(j != shownJoined){ shownJoined = j; apDrawSetup(j); if(j) buzzerOK(); }
    }
  }

  // This runs inside a blocking while(true) in setup(), so loop() never runs:
  // no [FREQ]/[DIMDIAG] diagnostics, and no boost-inversion safety net. Print
  // the frequency here so the AP session is observable, and hold the CPU at
  // 80MHz — arriving from the camera path leaves it boosted at 240MHz (~60mA).
  {
    static uint32_t lastApFreqLog = 0;
    if(millis() - lastApFreqLog > 2000){
      lastApFreqLog = millis();
      if(getCpuFrequencyMhz() > 80) pwrIdle();
      LOG_BOOT("[FREQ-AP] cpu=%uMHz\n", (unsigned)getCpuFrequencyMhz());
    }
  }

  // ── Credentials saved → choose a boot mode, then restart ─────────────────
  // The user just configured WiFi, so rebooting offline would waste that.
  // Show the mode selector (Auto recommended) with explanations, commit the
  // choice, clear the provision flag, and restart into that mode.
  if(provCredsSaved){
    provCredsSaved=false;
    // Tear down the AP so mode selection runs cleanly.
    provServer.stop(); dnsServer.stop();
    WiFi.softAPdisconnect(true);
    spr.fillSprite(C_BG);
    uiHeader("WIFI SETUP",C_EB_BRASS);
    fSet(F_HEAD); spr.setTextColor(C_EB_BRASS);
    fDrawCentre("WiFi saved",120,104); fEnd();
    uiFooter(); dispPush();
    delay(700);
    int chosen = runModeSelection();   // Auto highlighted by default
    Preferences p; p.begin("device", false, NVSPART_SEC);
    p.remove("provision");
    p.putInt("mode", chosen);
    p.end();
    // No mode-announcement ceremony — just a quiet restart beat (the device
    // boots straight into the chosen mode, same as offline boots silently).
    spr.fillSprite(C_BG);
    fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre("Starting...",120,116); fEnd();
    dispPush();
    delay(700);
    ESP.restart();
  }

  // ── Hold-to-exit ─────────────────────────────────────────────────────────
  // Either button held >1500ms cleanly exits the AP and reboots into
  // normal mode. Short taps do nothing (prevents accidental exit while
  // the user is interacting with the device for other reasons). Reboot
  // is the cleanest exit path because the AP-mode entry happens before
  // normal init runs — to get back to a working state we need the boot
  // sequence to start from scratch with the provision flag cleared.
  //
  // Visual feedback: draws a small progress bar inside the hint area
  // (y=224..228, the 4px strip where the hint text sits) using direct
  // tft writes. This is purely an overlay — the sprite isn't updated,
  // so on full repaint the hint text would reappear correctly.
  static unsigned long btnHoldStart = 0;
  static bool overlayActive = false;
  // V21.1: arm the hold-to-exit ONLY after we've seen the BACK button
  // released at least once (apExitArmed, reset in startProvisioningAP).
  // Without this, the Enter/Back press that navigated INTO this captive-
  // portal screen lingers as a held button and the 1500ms hold "completes"
  // instantly, auto-exiting before the user can connect.
  // Exit is a deliberate hold of the BACK button (IO9) ONLY — Enter (IO4)
  // must not exit.
  bool backDown = (digitalRead(BTN_ENGINE_BACK_GPIO) == LOW);
  if (!apExitArmed) {
    if (!backDown) apExitArmed = true;   // first clean release arms it
    btnHoldStart = 0;
  }
  bool btnDown = apExitArmed && backDown;
  if (btnDown) {
    if (btnHoldStart == 0) btnHoldStart = millis();
    unsigned long held = millis() - btnHoldStart;
    if (held > 200) {
      // Draw the hold-progress overlay in the hint band. Clear once on
      // first draw, then update the bar each tick.
      if (!overlayActive) {
        overlayActive = true;
        DISP_LOCK();
        tft.fillRect(0, 220, 240, 12, C_BG);
        DISP_UNLOCK();
      }
      int holdPct = (int)((held - 200) * 240 / 1300);
      if (holdPct > 240) holdPct = 240;
      DISP_LOCK();
      tft.fillRect(0, 224, 240, 4, C_PANEL);
      tft.fillRect(0, 224, holdPct, 4, C_EB_BRASS);
      DISP_UNLOCK();
    }
    if (held >= 1500) {
      // Long press confirmed — exit WiFi setup cleanly. Clear the provision
      // flag AND commit OFFLINE as the device mode, so the next boot does not
      // (a) re-enter provisioning, or (b) hit the first-boot MODE_UNSET path
      // that re-prompts mode selection — either of which would loop the user
      // straight back into setup. Exiting WiFi setup means "I'm done; run
      // offline for now"; the user can pick a network mode later from settings.
      Preferences p; p.begin("device", false, NVSPART_SEC);
      p.remove("provision");
      p.putInt("mode", MODE_OFFLINE);   // commit offline so boot is deterministic
      p.end();
      deviceMode = MODE_OFFLINE;
      DISP_LOCK();
      tft.fillScreen(C_BG);
      DISP_UNLOCK();
      // Reuse the sprite to render the exit message cleanly
      spr.fillSprite(C_BG);
      fSet(F_HEAD); spr.setTextColor(C_EB_BRASS);
      fDrawCentre("Offline mode", 120, 104); fEnd();
      fSet(F_BODY); spr.setTextColor(C_MUTED);
      fDrawCentre("Starting...", 120, 128); fEnd();
      dispPush();
      delay(600);
      ESP.restart();
    }
  } else {
    // Button released. If we'd started showing the overlay, restore the
    // hint text from the sprite (which still has the original content).
    if (overlayActive) {
      overlayActive = false;
      dispPushRegion(0, 218, 240, 14);
    }
    btnHoldStart = 0;
  }

  // AP/hotspot no-client timeout REMOVED (user decision): the device no longer
  // auto-sleeps just because no client connected to the hotspot within a fixed
  // window. Only the user-configured inactivity auto-sleep (AUTO_SLEEP_MS) ever
  // sleeps the device — nothing more, nothing less. The hotspot stays up until
  // the user acts or their auto-sleep timer elapses. (Countdown bar removed too.)
}
