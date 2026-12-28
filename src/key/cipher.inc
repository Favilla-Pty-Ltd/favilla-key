// key/cipher.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The CIPHER game and its daily block.

// ══════════════════════════════════════════════════════════════════════════
// ── CIPHER GAME ───────────────────────────────────────────────────────────
// ══════════════════════════════════════════════════════════════════════════

// The game lives in its own file — see the dependency notes in its header.
// This include must stay exactly here: everything CIPHER uses is declared
// above this line, and runCipherGame() is called below it.
#include "cipher_game.h"
// 11bs (issue #39 stage 3): today's CIPHER block from favillakey.io over
// Wi-Fi. GET /api/cipher/day answers "<height>,<80-byte header hex>". TLS is
// not what makes it trustworthy: cgDayOffer() checks the header's proof of
// work against a difficulty floor and its age, so a wrong or forged answer
// is simply refused (the certificate is therefore not pinned). One short
// request, only when DAILY is opened without a current block.
#include <WiFiClientSecure.h>
// 11bt (issue #39): or through the phone in the NOSTR Bluetooth life: the KEY
// raises bit2 of the nudge, the app fetches the same URL and sends the answer
// as CIPHER_DAY 0x50 (ble_app.inc), checked the same way.
static int cipherDayRoute(){
  if(wifiConnected) return 1;
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  if(g_nostrBtLife && ag::appLinkUp()) return 2;
#endif
  return 0;
}
static bool cipherDayPushed(char* out, size_t n){
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  return ag::cgDayTake(out, n);
#else
  (void)out; (void)n; return false;
#endif
}
static bool cipherFetchDay(char* out, size_t n){
  if(n < 2) return false;
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  if(!wifiConnected && g_nostrBtLife && ag::appLinkUp()){
    if(ag::cgDayTake(out, n)) return true;
    ag::cgDayAskPhone();
    LOG_BOOT("[CIPHER] day block: asked the phone (nudge bit2)\n");
    const uint32_t t0 = millis();
    while(millis() - t0 < 8000UL){
      if(ag::cgDayTake(out, n)){ LOG_BOOT("[CIPHER] day block: the phone sent it in %lu ms\n", (unsigned long)(millis() - t0)); return true; }
      delay(50);
    }
    ag::cgDayAskDrop();
    LOG_BOOT("[CIPHER] day block: no answer from the phone in 8 s\n");
    return false;
  }
#endif
  if(!wifiConnected) return false;
  WiFiClientSecure c; c.setInsecure(); c.setTimeout(8000);   // 11bt: milliseconds on this core (11bs passed 8, so it never waited for the answer)
  if(!c.connect("favillakey.io", 443)) { LOG_BOOT("[CIPHER] day block: connect failed\n"); return false; }
  c.print("GET /api/cipher/day HTTP/1.0\r\nHost: favillakey.io\r\nUser-Agent: FavillaKEY\r\nConnection: close\r\n\r\n");
  { const uint32_t t0 = millis(); while(!c.available() && c.connected() && millis() - t0 < 8000UL) delay(10); }
  String status = c.readStringUntil('\n'); status.trim();
  if(status.indexOf(" 200") < 0){ LOG_BOOT("[CIPHER] day block: %s\n", status.length() ? status.c_str() : "no answer from favillakey.io in 8 s"); c.stop(); return false; }
  while(c.connected() || c.available()){ String h = c.readStringUntil('\n'); if(h == "\r" || h.length() == 0) break; }
  size_t k = 0; unsigned long t0 = millis();
  while((c.connected() || c.available()) && k < n - 1 && millis() - t0 < 8000){
    int ch = c.read(); if(ch < 0){ delay(5); continue; } out[k++] = (char)ch;
  }
  out[k] = 0; c.stop();
  LOG_BOOT("[CIPHER] day block: %u bytes\n", (unsigned)k);
  return k > 0;
}
// 11bu: the block the app sends after each connect is taken at once, as the
// newest (the app fetched it from favillakey.io within the last 10 minutes).
static void cgDayPumpPhone(){
#if defined(FAVILLA_BLE_KBD) && defined(FAVILLA_PK_RESTORABLE)
  char pb[200];
  if(ag::cgDayTake(pb, sizeof pb)) cgDayOffer(pb, true);
#endif
}
static const bool s_cgFetchHookSet = (cipherFetchDayHook = cipherFetchDay, cipherDayRouteHook = cipherDayRoute, cipherDayPushedHook = cipherDayPushed, true);
// 11bk (issue #39): the step counter (cipher_steps.h) is gone with the ember economy.
