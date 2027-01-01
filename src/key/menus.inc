// key/menus.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Menus and icons: Nostr, Wi-Fi, network, screen, battery, radio test, security, main menu.

// 9p: switching between the NOSTR Wi-Fi life and the NOSTR Bluetooth life is a
// restart (Bluetooth or Wi-Fi is decided once, at boot: the controller choke
// point and the "no Wi-Fi" guarantee are per boot). The door stays NOSTR across
// the soft reset (doorSave, and the G0 holds it). ENTER restarts, BACK cancels.
static bool nostrRadioRestartAsk(int to){   // MODE_BLUETOOTH, MODE_USB, or a Wi-Fi mode
  const bool toBt = to == MODE_BLUETOOTH, toUsb = to == MODE_USB;
  spr.fillSprite(C_BG);
  uiHeader("CHANGE MODE", C_EB_BRASS);
  fSet(F_BODY);
  spr.setTextColor(C_EB_INK); fDrawCentre(toUsb ? "Restart in USB mode?" : toBt ? "Restart in Bluetooth mode?" : "Restart in Wi-Fi mode?", 120, 92);
  spr.setTextColor(C_MUTED);  fDrawCentre(toUsb ? "No Wi-Fi and no Bluetooth." : toBt ? "Wi-Fi stays off. The Favilla" : g_nostrUsbLife ? "Websites cannot ask over USB" : "Bluetooth stays off until", 120, 120);
                              fDrawCentre(toUsb ? "Plug the KEY into the computer." : toBt ? "app reaches the KEY instead." : g_nostrUsbLife ? "until you switch back." : "you switch back.", 120, 140);
  fEnd();
  uiCornerAnswers("CANCEL", "RESTART");   // 11cw: the answers in the corners
  dispPush(); clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); delay(10);
    if(btn4.isPressed()) return false;
    if(btn2.isPressed()) return true;
  }
}

// ── One list page (29 Dec 2026, 11iv) ──────────────────────────────────────
// Every page of the Nostr and Settings menus: draws the rows, waits, and returns the row ENTER was pressed on,
// PICK_BACK, or PICK_AWAY when something else needs the screen (a lock, a request from the phone, an approval).
// nextState is set for PICK_AWAY; the caller returns true so every page above it lets go too.
enum { PICK_BACK = -1, PICK_AWAY = -2 };
static int menuPick(const char* title, uint8_t titleIcon, const char* const* names, const char* const* descs,
                    const uint8_t* icons, int n, int& sel, int dangerIdx = -1);

// Returns false if the function exited because of a pending API event
// (pairing PIN, pair-confirmed splash) that runStateMachine needs to
// render. Callers should propagate the false return — repainting their
// own menu over the top would clobber the PIN overlay.
bool dispNpub(){
  if(!wallet.exists||!wallet.unlocked){ dispError("Unlock device first");errorPause(); return true; }
  char npubStr[70]={0};
  bech32Encode("npub",wallet.pub,32,npubStr);
  LOG_BOOT("[NPUB] %s\n", npubStr);

  spr.fillSprite(C_BG);

  QRCode qrN; uint8_t qrNBuf[qrcode_getBufferSize(5)];
  if(qrcode_initText(&qrN,qrNBuf,4,ECC_LOW,npubStr)==0){
    int dim=qrN.size;
    // Full-bleed: no header/footer, so the QR can use most of the 240×240
    // screen. Target ~200px and centre it.
    int sc=200/dim;
    if(sc<1) sc=1;
    int px=dim*sc;
    int ox=(240-px)/2;
    int oy=(240-px)/2;
    spr.fillRoundRect(ox-8,oy-8,px+16,px+16,8,C_QR_WHITE);
    for(int y=0;y<dim;y++) for(int x=0;x<dim;x++)
      if(qrcode_getModule(&qrN,x,y))
        spr.fillRect(ox+x*sc,oy+y*sc,sc,sc,C_QR_DARK);
  }

  dispPush();

  while(true){
    btn1.poll(); btn2.poll(); btn4.poll();
    if(btn2.isPressed() || btn4.isPressed()) return true;   // ENTER or BACK → back to Nostr cards
    // Yield to pairing PIN / pair-confirmed splash. Returning false signals
    // the caller that we exited because of a pending API event — the caller
    // must NOT repaint over the top, or the PIN overlay drawn by
    // runStateMachine on the next loop iteration will be clobbered.
    if(pendingDisplayMsg || pendingReturnToMenu) return false;
    delay(10);
  }
}

// ── Generic sub-menu renderer ──────────────────────────────────────────────
// Scrolls the visible window when the item count exceeds what fits on
// screen. Shows a thin amber scroll thumb on the right edge in that case.
// 29 Oct 2026: dispSubMenu() removed with runBitcoinMenu(), its only caller (old panel-bar list style).

// ── NOSTR sub-menu ─────────────────────────────────────────────────────────

// Native LOCAL icon — a phone. Rounded-rect body, speaker line near the top,
// and a small round home button at the bottom. Drawn in the device's smooth
// primitive style (fillRoundRect + fillSmoothCircle) to match the key logo /
// success-ring aesthetic.
//   cx,cy = centre of the icon. col = stroke/fill colour.
// ── Nostr ostrich logo — 4-bit ANTI-ALIASED coverage mask, baked from logo ──
// Each pixel is a 4-bit coverage value (0..15), two pixels per byte (high
// nibble = even x). drawNostrLogo blends the tint colour toward the supplied
// background by that coverage, so curved edges are smooth, not stair-stepped.
#define NOSTR_LOGO_W 39
#define NOSTR_LOGO_H 44
#define NOSTR_LOGO_ROWBYTES 20
static const uint8_t NOSTR_LOGO_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x4B,0xA3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0xBD,0xDC,0x84,0x10,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,
  0xCD,0xDC,0xDC,0x50,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x02,0xCC,0x83,0x22,0x10,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xAD,0x50,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x4D,0xC5,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0xDD,0x80,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x4B,0xE8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0xCD,0x40,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x5E,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x3D,0xA0,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x13,0x44,0x42,0x10,0x00,0x00,0x00,0x00,
  0x4D,0xA0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x59,0xBC,0xDD,
  0xDD,0xB7,0x20,0x00,0x00,0x00,0x9E,0x70,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x02,0x7C,0xDD,0xDD,0xDD,0xCC,0xDE,0xC5,0x11,0x11,0x27,0xDD,0x20,
  0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x7C,0xED,0xDD,0xDD,0xDD,0xDD,0xDD,
  0xDD,0xBB,0xCB,0xCD,0xE7,0x00,0x00,0x00,0x00,0x02,0x43,0x46,0x8C,0xED,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xA1,0x00,0x00,0x04,
  0x78,0x68,0xDD,0xDE,0xED,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
  0xDD,0xD9,0x10,0x00,0x01,0x8D,0xED,0xDC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDC,0x50,0x00,0x00,0x09,0xED,0xDD,0xCC,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xB2,0x00,
  0x00,0x00,0x6E,0xCC,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
  0xDD,0xDD,0xDD,0xDE,0x90,0x00,0x00,0x00,0x99,0xBD,0xDD,0xDC,0xDD,0xDD,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0x90,0x00,0x00,0x00,
  0x11,0xDC,0xCD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,
  0xDD,0xCD,0x70,0x00,0x00,0x00,0x03,0xC2,0xAE,0xA8,0x55,0xBE,0xDD,0xDD,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDD,0xDC,0xDD,0x30,0x00,0x00,0x00,0x00,0x10,
  0x95,0x00,0x00,0x16,0xAC,0xDD,0xDD,0xDD,0xDD,0xDD,0xCD,0xDD,0xDD,0xD6,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x68,0xCD,0xDD,
  0xDD,0xDD,0xDD,0xDD,0xDA,0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x01,0xCD,0xDD,0xDD,0xDA,0x87,0x64,0x10,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1A,0xED,0x97,0xCE,0xA1,
  0x00,0x02,0x67,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x02,0xAE,0xB4,0x06,0xE8,0x01,0x48,0xBE,0xEE,0x90,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x4C,0xE9,0x10,0x1B,0xC5,0x8C,0xED,0xA6,
  0x6C,0xD5,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x19,0xDD,0x60,
  0x00,0x4D,0xDD,0xD9,0x52,0x00,0x07,0x5B,0x20,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x6E,0xE8,0x00,0x00,0x2C,0xA5,0x10,0x00,0x00,0x00,0x03,
  0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xBE,0x81,0x00,0x00,0x01,
  0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x07,0xE6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x4E,0x80,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0xCB,0x10,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x08,0xD3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x5E,0x40,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x03,0xD8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x03,0x9C,0xB1,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2C,0xDE,0x30,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x09,0xD6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2D,0x80,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x6B,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x43,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};

// Generic 4-bit AA blitter: blend `col` over `bg` by each pixel's coverage.
static void blitA4(const uint8_t* bits, int W, int H, int rowBytes,
                   int cx, int cy, uint16_t col, uint16_t bg){
  int ox = cx - W/2, oy = cy - H/2;
  for(int y=0;y<H;y++){
    const uint8_t* row = &bits[y*rowBytes];
    for(int x=0;x<W;x++){
      uint8_t nib = (x&1) ? (row[x>>1] & 0x0F) : (row[x>>1] >> 4);
      if(!nib) continue;
      uint8_t a = (uint8_t)(nib*17);          // 0..15 → 0..255
      uint16_t px = (a>=255) ? col : blend565(col, bg, a);
      spr.drawPixel(ox+x, oy+y, px);
    }
  }
}

// Half-scale blit of the same 4-bit masks (44 px logos -> 22 px card icons),
// averaging each 2x2 block's alpha so the anti-aliasing survives. Used so the
// small card icons are the SAME artwork as the home tiles (25 Sep 2026).
static void blitA4Half(const uint8_t* bits, int W, int H, int rowBytes,
                       int cx, int cy, uint16_t col, uint16_t bg){
  int w = W/2, h = H/2, ox = cx - w/2, oy = cy - h/2;
  auto nib = [&](int x, int y)->int{ const uint8_t* row = &bits[y*rowBytes]; return (x&1) ? (row[x>>1] & 0x0F) : (row[x>>1] >> 4); };
  for(int y=0;y<h;y++) for(int x=0;x<w;x++){
    int sum = nib(2*x,2*y) + nib(2*x+1,2*y) + nib(2*x,2*y+1) + nib(2*x+1,2*y+1);   // 0..60
    if(!sum) continue;
    uint8_t a = (uint8_t)((sum*255)/60);
    spr.drawPixel(ox+x, oy+y, (a>=255) ? col : blend565(col, bg, a));
  }
}
void drawScanLogoSmall(int cx, int cy, uint16_t col, uint16_t bg);   // defined after SCAN_LOGO_A4

// Nostr logo, anti-aliased. `bg` is the colour behind the icon (card fill) so
// edge blending is correct in both selected/unselected states.
void drawNostrLogo(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4(NOSTR_LOGO_A4, NOSTR_LOGO_W, NOSTR_LOGO_H, NOSTR_LOGO_ROWBYTES, cx, cy, col, bg);
}

// ── Bitcoin ₿ logo — 4-bit ANTI-ALIASED coverage mask, baked from SVG ───────
#define BTC_LOGO_W 33
#define BTC_LOGO_H 44
#define BTC_LOGO_ROWBYTES 17
static const uint8_t BTC_LOGO_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xEB,0x73,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0xFF,0xFB,0x00,
  0x14,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0A,
  0xFE,0xF7,0x00,0x5F,0xDB,0x50,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x0D,0xFF,0xF3,0x00,0x9F,0xFF,0x90,0x00,0x00,0x00,0x00,0x00,
  0x00,0x16,0x30,0x00,0x00,0x3F,0xFF,0xE1,0x00,0xDF,0xFF,0x40,0x00,0x00,
  0x00,0x00,0x00,0x00,0x4F,0xFD,0xA6,0x30,0x6F,0xFF,0xB0,0x03,0xFF,0xFE,
  0x20,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xFF,0xFD,0xEF,0xFF,0x70,
  0x06,0xFF,0xFC,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xCF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xDA,0x6B,0xFF,0xF8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x59,
  0xCF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF6,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x04,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xA3,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xB4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9F,0xFF,0xFF,0xFE,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x70,0x00,0x00,0x00,0x00,0x00,0x00,0xCF,
  0xFF,0xFF,0xE1,0x37,0xBE,0xFF,0xFF,0xFF,0xFF,0xF7,0x00,0x00,0x00,0x00,
  0x00,0x01,0xEF,0xFF,0xFF,0xB0,0x00,0x02,0x7E,0xFF,0xFF,0xFF,0xFF,0x40,
  0x00,0x00,0x00,0x00,0x04,0xFF,0xFF,0xFF,0x70,0x00,0x00,0x02,0xDF,0xFF,
  0xFF,0xFF,0xA0,0x00,0x00,0x00,0x00,0x08,0xFF,0xFF,0xFF,0x40,0x00,0x00,
  0x00,0x4F,0xFF,0xFF,0xFF,0xE0,0x00,0x00,0x00,0x00,0x0B,0xFF,0xFF,0xFE,
  0x10,0x00,0x00,0x00,0x0C,0xFF,0xFF,0xFF,0xF0,0x00,0x00,0x00,0x00,0x1E,
  0xFF,0xFF,0xFB,0x00,0x00,0x00,0x00,0x0C,0xFF,0xFF,0xFF,0xE0,0x00,0x00,
  0x00,0x00,0x4F,0xFF,0xFF,0xF6,0x00,0x00,0x00,0x00,0x3F,0xFF,0xFF,0xFF,
  0xB0,0x00,0x00,0x00,0x00,0x7F,0xFF,0xFF,0xF9,0x31,0x00,0x00,0x03,0xCF,
  0xFF,0xFF,0xFF,0x60,0x00,0x00,0x00,0x00,0xBF,0xFF,0xFF,0xFF,0xFE,0xCB,
  0x99,0xBF,0xFF,0xFF,0xFF,0xFD,0x10,0x00,0x00,0x00,0x01,0xEF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xE4,0x00,0x00,0x00,0x00,0x04,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xEA,0x30,0x00,0x00,
  0x00,0x00,0x07,0xFF,0xFF,0xFF,0x98,0xBE,0xFF,0xFF,0xFF,0xFF,0xFF,0xB1,
  0x00,0x00,0x00,0x00,0x00,0x0B,0xFF,0xFF,0xFF,0x20,0x01,0x49,0xEF,0xFF,
  0xFF,0xFF,0xFD,0x30,0x00,0x00,0x00,0x00,0x1E,0xFF,0xFF,0xFD,0x00,0x00,
  0x00,0x29,0xFF,0xFF,0xFF,0xFF,0xE2,0x00,0x00,0x00,0x00,0x4F,0xFF,0xFF,
  0xF9,0x00,0x00,0x00,0x00,0x5F,0xFF,0xFF,0xFF,0xFA,0x00,0x00,0x00,0x00,
  0x7F,0xFF,0xFF,0xF6,0x00,0x00,0x00,0x00,0x07,0xFF,0xFF,0xFF,0xFF,0x20,
  0x01,0x41,0x00,0xBF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,0x02,0xFF,0xFF,
  0xFF,0xFF,0x50,0x07,0xFE,0xBC,0xFF,0xFF,0xFF,0xD0,0x00,0x00,0x00,0x00,
  0x01,0xEF,0xFF,0xFF,0xFF,0x50,0x0C,0xFF,0xFF,0xFF,0xFF,0xFF,0x90,0x00,
  0x00,0x00,0x00,0x04,0xFF,0xFF,0xFF,0xFF,0x30,0x5F,0xFF,0xFF,0xFF,0xFF,
  0xFF,0x81,0x00,0x00,0x00,0x00,0x1C,0xFF,0xFF,0xFF,0xFE,0x10,0xCF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFE,0xB7,0x53,0x22,0x36,0xCF,0xFF,0xFF,0xFF,0xFA,
  0x00,0x47,0xBE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xF4,0x00,0x00,0x01,0x48,0xCE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xC0,0x00,0x00,0x00,0x00,0x08,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0x20,0x00,0x00,0x00,0x00,0x0B,
  0xFF,0xF8,0x48,0xDF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xD4,0x00,0x00,0x00,
  0x00,0x00,0x1E,0xFF,0xF3,0x00,0xAF,0xFF,0xDD,0xEF,0xFF,0xFE,0xC8,0x10,
  0x00,0x00,0x00,0x00,0x00,0x4F,0xFF,0xD1,0x01,0xEF,0xFF,0x30,0x23,0x34,
  0x32,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8F,0xEF,0xA0,0x04,0xFF,0xFD,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xCF,0xFF,0x60,
  0x07,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x7B,0xEF,0x30,0x0B,0xFE,0xF6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x13,0x00,0x1E,0xFF,0xF3,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x7C,0xD1,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,
};

void drawBtcLogo(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4(BTC_LOGO_A4, BTC_LOGO_W, BTC_LOGO_H, BTC_LOGO_ROWBYTES, cx, cy, col, bg);
}

// ── Scan icon — 4-bit ANTI-ALIASED, baked from the QR-viewfinder reference ──
// Rounded viewfinder brackets + QR finder squares. Baked (not primitives) so
// the fine data modules and bracket curves stay crisp + smooth at icon size.
#define SCAN_LOGO_W 44
#define SCAN_LOGO_H 44
#define SCAN_LOGO_ROWBYTES 22
static const uint8_t SCAN_LOGO_A4[] = {
  0x00,0x03,0x67,0x77,0x77,0x77,0x73,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x37,0x77,0x77,0x77,0x76,0x30,0x00,0x00,0x8E,0xFF,0xFF,0xFF,0xFF,
  0xF9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9F,0xEF,0xFF,0xFF,0xFF,
  0xE8,0x10,0x08,0xFA,0x44,0x44,0x44,0x44,0x41,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x14,0x44,0x44,0x44,0x44,0xAF,0x80,0x3E,0xA0,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x0A,0xE2,0x5F,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0xF5,0x6F,0x40,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x04,0xF6,0x6F,0x40,0x00,0x38,0x77,0x77,0x77,0x77,
  0x77,0x78,0x30,0x03,0x87,0x77,0x77,0x77,0x77,0x77,0x83,0x00,0x04,0xF5,
  0x6F,0x40,0x00,0x9F,0xEF,0xFF,0xFF,0xFF,0xFF,0xEF,0x90,0x09,0xFE,0xFF,
  0xFF,0xFF,0xFF,0xFE,0xFA,0x00,0x04,0xF5,0x6F,0x40,0x00,0x9D,0x32,0x22,
  0x22,0x22,0x22,0x4E,0x90,0x09,0xD3,0x22,0x22,0x22,0x22,0x23,0xD9,0x00,
  0x04,0xF5,0x6F,0x40,0x00,0x9D,0x10,0x00,0x00,0x00,0x00,0x1E,0x90,0x09,
  0xE1,0x00,0x00,0x00,0x00,0x01,0xD9,0x00,0x04,0xF5,0x6F,0x40,0x00,0x9D,
  0x10,0x9C,0xCC,0xCC,0x90,0x2E,0x90,0x09,0xE2,0x09,0xCC,0xCC,0xCA,0x01,
  0xD9,0x00,0x04,0xF5,0x6F,0x40,0x00,0x9D,0x10,0xDD,0xCC,0xCE,0xC0,0x1E,
  0x90,0x09,0xE2,0x0C,0xEC,0xCC,0xDD,0x11,0xD9,0x00,0x04,0xF5,0x6F,0x40,
  0x00,0x9D,0x10,0xD9,0x00,0x0B,0xC0,0x1E,0x90,0x09,0xE2,0x0C,0xA0,0x10,
  0x9D,0x01,0xD9,0x00,0x04,0xF6,0x39,0x10,0x00,0x9D,0x10,0xD9,0x00,0x0B,
  0xC0,0x1E,0x90,0x09,0xE2,0x0C,0xB0,0x00,0x9D,0x01,0xD9,0x00,0x02,0x93,
  0x00,0x00,0x00,0x9D,0x10,0xD9,0x00,0x0A,0xC0,0x1E,0x90,0x09,0xE2,0x0C,
  0xA0,0x00,0x9D,0x01,0xD9,0x00,0x00,0x00,0x00,0x00,0x00,0x9D,0x10,0xDB,
  0x77,0x7C,0xC0,0x1E,0x90,0x09,0xE1,0x0C,0xC7,0x77,0xBD,0x01,0xD9,0x00,
  0x00,0x00,0x00,0x00,0x00,0x9D,0x10,0xCF,0xFF,0xFF,0xB0,0x2E,0x90,0x09,
  0xE2,0x0B,0xFF,0xFF,0xEC,0x01,0xD9,0x00,0x00,0x00,0x00,0x00,0x00,0x9D,
  0x10,0x23,0x22,0x23,0x10,0x2E,0x90,0x09,0xE2,0x01,0x32,0x22,0x32,0x01,
  0xD9,0x00,0x00,0x00,0x00,0x00,0x00,0x9D,0x10,0x00,0x00,0x00,0x00,0x2D,
  0x90,0x09,0xE2,0x00,0x00,0x00,0x00,0x01,0xD9,0x00,0x00,0x00,0x00,0x00,
  0x00,0xAF,0xDD,0xDD,0xDD,0xDD,0xDD,0xDF,0x90,0x09,0xFD,0xDD,0xDD,0xDD,
  0xDD,0xDD,0xFA,0x00,0x00,0x00,0x00,0x00,0x00,0x6B,0xBB,0xBB,0xBB,0xBB,
  0xBB,0xBB,0x50,0x05,0xBA,0xBB,0xBB,0xBB,0xBB,0xBB,0xB6,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x6B,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0x50,0x05,
  0x90,0x03,0xA2,0x00,0x00,0x00,0x86,0x00,0x00,0x00,0x00,0x00,0x00,0xAF,
  0xDD,0xDD,0xDD,0xDD,0xDD,0xDE,0x90,0x07,0xE0,0x03,0xF2,0x00,0x00,0x00,
  0xD9,0x00,0x00,0x00,0x00,0x00,0x00,0x9D,0x10,0x00,0x00,0x00,0x00,0x2D,
  0x90,0x06,0xD0,0x79,0x4A,0x50,0x07,0xA9,0x62,0x00,0x00,0x00,0x00,0x00,
  0x00,0xAD,0x10,0x12,0x22,0x23,0x10,0x2D,0x90,0x07,0xE0,0xAC,0x0D,0x70,
  0x0A,0xFF,0x20,0x00,0x00,0x00,0x00,0x00,0x00,0xAD,0x10,0xCE,0xFF,0xFF,
  0xB0,0x2D,0x90,0x02,0x69,0x66,0x9D,0xB8,0x96,0x55,0x10,0x00,0x00,0x00,
  0x00,0x00,0x00,0xAD,0x10,0xDB,0x77,0x7C,0xC0,0x1D,0x90,0x00,0x1F,0x32,
  0xFD,0xEE,0xF4,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xAD,0x10,0xD9,
  0x00,0x0A,0xC0,0x1E,0x90,0x00,0x15,0x88,0x6C,0xDC,0x68,0x99,0x20,0x00,
  0x00,0x00,0x39,0x20,0x00,0xAD,0x10,0xD9,0x01,0x0B,0xC0,0x1D,0x90,0x00,
  0x00,0xBC,0x0C,0xFD,0x0A,0xFF,0x20,0x00,0x02,0x93,0x6F,0x40,0x00,0xAD,
  0x10,0xD9,0x00,0x0B,0xC0,0x1E,0x90,0x04,0x81,0x47,0x96,0x66,0x97,0x65,
  0x95,0x00,0x04,0xF6,0x5F,0x40,0x00,0xAD,0x11,0xDD,0xCC,0xCE,0xC0,0x1E,
  0x90,0x08,0xF0,0x02,0xF1,0x01,0xF4,0x00,0xE9,0x00,0x04,0xF5,0x5F,0x40,
  0x00,0xAD,0x10,0x9C,0xCC,0xCC,0x90,0x2E,0x90,0x02,0x50,0x79,0x5A,0x51,
  0x59,0x80,0x43,0x00,0x04,0xF5,0x5F,0x40,0x00,0xAD,0x10,0x00,0x00,0x00,
  0x00,0x1E,0x90,0x00,0x00,0xAB,0x0E,0x80,0x0B,0xC0,0x00,0x00,0x04,0xF5,
  0x5F,0x40,0x00,0xAD,0x32,0x22,0x22,0x22,0x32,0x4D,0x90,0x00,0x18,0xCA,
  0x04,0x79,0x96,0x59,0x20,0x00,0x04,0xF5,0x5F,0x40,0x00,0x9F,0xEF,0xFF,
  0xFF,0xFE,0xFF,0xEF,0x90,0x00,0x2F,0xFB,0x00,0x7F,0xF4,0x3F,0x30,0x00,
  0x04,0xF5,0x5F,0x40,0x00,0x38,0x77,0x77,0x77,0x77,0x77,0x78,0x30,0x00,
  0x15,0x54,0x00,0x35,0x52,0x15,0x10,0x00,0x04,0xF5,0x6F,0x40,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x04,0xF5,0x5F,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0xF5,0x2E,0xA0,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0A,0xE2,0x08,0xFA,0x44,0x33,0x33,0x33,0x41,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x33,0x33,0x33,0x44,0xAF,0x80,
  0x00,0x8E,0xFF,0xFF,0xFF,0xFE,0xF9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x9F,0xEF,0xFF,0xFF,0xEF,0xE8,0x10,0x00,0x03,0x67,0x77,0x77,0x77,
  0x73,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x47,0x77,0x77,0x77,0x76,
  0x30,0x00,
};

void drawScanLogo(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4(SCAN_LOGO_A4, SCAN_LOGO_W, SCAN_LOGO_H, SCAN_LOGO_ROWBYTES, cx, cy, col, bg);
}
void drawScanLogoSmall(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4Half(SCAN_LOGO_A4, SCAN_LOGO_W, SCAN_LOGO_H, SCAN_LOGO_ROWBYTES, cx, cy, col, bg);
}

// ── Settings cog — 4-bit ANTI-ALIASED, baked from the outline-cog reference ─
// Outline (hollow) cog — matches the visual weight of the other baked icons.
#define SETTINGS_LOGO_W 44
#define SETTINGS_LOGO_H 44
#define SETTINGS_LOGO_ROWBYTES 22
static const uint8_t SETTINGS_LOGO_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2C,0xDD,0xDD,0xDD,0xDD,0xC2,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x6E,0xBA,0xAA,0xAA,0xAB,0xE6,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9D,0x20,0x00,0x00,
  0x02,0xD9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0xCB,0x00,0x00,0x00,0x00,0xBC,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xE8,0x00,
  0x00,0x00,0x00,0x8E,0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x06,0xE5,0x00,0x00,0x00,0x00,0x5E,0x60,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x7D,
  0xD2,0x00,0x00,0x00,0x00,0x2D,0xD7,0x10,0x00,0x00,0x00,0x10,0x00,0x00,
  0x00,0x00,0x3D,0xB8,0x42,0x00,0x6C,0xEC,0x50,0x00,0x00,0x00,0x00,0x05,
  0xCE,0xC6,0x00,0x14,0x8B,0xD3,0x00,0x00,0x00,0x00,0xBD,0xBE,0xED,0xAA,
  0xFC,0x51,0x00,0x00,0x00,0x00,0x00,0x00,0x15,0xCE,0xAA,0xDE,0xEB,0xDB,
  0x00,0x00,0x00,0x06,0xF8,0x03,0x6A,0xDE,0x91,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x19,0xED,0xA6,0x30,0x8F,0x50,0x00,0x00,0x1C,0xC1,0x00,
  0x00,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x21,0x00,
  0x00,0x1C,0xC1,0x00,0x00,0x8E,0x50,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0xF8,0x00,0x03,0xEB,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0xBE,0x30,0x0A,0xE3,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x03,0x67,0x87,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x3E,0xA0,
  0x6E,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0xAE,0xEE,0xEE,0xEC,0x71,
  0x00,0x00,0x00,0x00,0x00,0x00,0x08,0xE5,0x7E,0x91,0x00,0x00,0x00,0x00,
  0x00,0x00,0x7E,0xD9,0x42,0x23,0x7C,0xFB,0x20,0x00,0x00,0x00,0x00,0x00,
  0x19,0xE7,0x08,0xFA,0x10,0x00,0x00,0x00,0x00,0x07,0xEB,0x30,0x00,0x00,
  0x01,0x7E,0xB1,0x00,0x00,0x00,0x00,0x01,0xAF,0x80,0x00,0x8E,0xB1,0x00,
  0x00,0x00,0x00,0x4E,0xB1,0x00,0x00,0x00,0x00,0x06,0xE9,0x00,0x00,0x00,
  0x00,0x1B,0xF8,0x00,0x00,0x07,0xEB,0x10,0x00,0x00,0x00,0xAE,0x30,0x00,
  0x00,0x00,0x00,0x00,0x9E,0x30,0x00,0x00,0x01,0xBE,0x70,0x00,0x00,0x00,
  0x7F,0x50,0x00,0x00,0x02,0xE9,0x00,0x00,0x00,0x00,0x00,0x00,0x3E,0x80,
  0x00,0x00,0x05,0xF7,0x00,0x00,0x00,0x00,0x5E,0x40,0x00,0x00,0x06,0xF5,
  0x00,0x00,0x00,0x00,0x00,0x00,0x0C,0xB0,0x00,0x00,0x04,0xE5,0x00,0x00,
  0x00,0x00,0x7E,0x30,0x00,0x00,0x07,0xE3,0x00,0x00,0x00,0x00,0x00,0x00,
  0x0A,0xC1,0x00,0x00,0x03,0xE7,0x00,0x00,0x00,0x00,0x7E,0x30,0x00,0x00,
  0x07,0xE3,0x00,0x00,0x00,0x00,0x00,0x00,0x0A,0xC1,0x00,0x00,0x03,0xE7,
  0x00,0x00,0x00,0x00,0x5E,0x40,0x00,0x00,0x05,0xF5,0x00,0x00,0x00,0x00,
  0x00,0x00,0x0C,0xB0,0x00,0x00,0x04,0xE5,0x00,0x00,0x00,0x00,0x7E,0x50,
  0x00,0x00,0x03,0xE9,0x00,0x00,0x00,0x00,0x00,0x00,0x3E,0x80,0x00,0x00,
  0x05,0xF7,0x00,0x00,0x00,0x07,0xEB,0x10,0x00,0x00,0x00,0xAE,0x30,0x00,
  0x00,0x00,0x00,0x00,0x9E,0x30,0x00,0x00,0x01,0xBE,0x70,0x00,0x00,0x8E,
  0xB1,0x00,0x00,0x00,0x00,0x4E,0xB1,0x00,0x00,0x00,0x00,0x06,0xE9,0x00,
  0x00,0x00,0x00,0x1B,0xE8,0x00,0x08,0xFA,0x10,0x00,0x00,0x00,0x00,0x07,
  0xEB,0x30,0x00,0x00,0x01,0x7E,0xB1,0x00,0x00,0x00,0x00,0x01,0xAF,0x80,
  0x7E,0xA1,0x00,0x00,0x00,0x00,0x00,0x00,0x7E,0xE9,0x42,0x23,0x7C,0xFB,
  0x20,0x00,0x00,0x00,0x00,0x00,0x19,0xE7,0x6E,0x80,0x00,0x00,0x00,0x00,
  0x00,0x00,0x04,0xAE,0xEE,0xEE,0xEC,0x71,0x00,0x00,0x00,0x00,0x00,0x00,
  0x08,0xE6,0x0A,0xE3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x67,0x87,
  0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x3E,0xA0,0x03,0xEB,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0xAE,0x30,0x00,0x8F,0x50,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0xF8,0x00,0x00,0x1C,
  0xC1,0x00,0x00,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x21,0x00,0x00,0x1C,0xC1,0x00,0x00,0x06,0xE8,0x03,0x6A,0xDE,0x81,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0xED,0xA6,0x30,0x8F,0x60,0x00,
  0x00,0x00,0xBD,0xBE,0xED,0xAA,0xEC,0x51,0x00,0x00,0x00,0x00,0x00,0x00,
  0x15,0xCF,0xAA,0xDE,0xEB,0xDB,0x00,0x00,0x00,0x00,0x3D,0xB8,0x41,0x00,
  0x6C,0xEC,0x50,0x00,0x00,0x00,0x00,0x05,0xCE,0xC6,0x00,0x24,0x8C,0xD3,
  0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x7D,0xD2,0x00,0x00,0x00,
  0x00,0x2D,0xD7,0x10,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x06,0xE5,0x00,0x00,0x00,0x00,0x5E,0x60,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xE8,0x00,
  0x00,0x00,0x00,0x8E,0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0xCB,0x00,0x00,0x00,0x00,0xBC,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x9E,0x20,0x00,0x00,0x02,0xE9,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x6E,0xBA,0xAA,0xAA,0xAB,0xE6,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x2C,0xDD,0xDD,0xDD,0xDD,0xC2,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,
};

void drawSettingsLogo(int cx, int cy, uint16_t col, uint16_t bg){
  blitA4(SETTINGS_LOGO_A4, SETTINGS_LOGO_W, SETTINGS_LOGO_H, SETTINGS_LOGO_ROWBYTES, cx, cy, col, bg);
}

// CIPHER — the game's snake as a block-grid glyph: nine 8px cells with 1px
// gaps snaking left-to-right, down, right-to-left, down, tail at bottom-left.
// The head carries a 2px "eye" in the card background. Same footprint as the
// other baked tiles (35 x 35) so the 2x2 grid stays balanced. 23 Sep 2026.
void drawCipherLogo(int cx, int cy, uint16_t col, uint16_t bg){
  const int C = 8, G = 1, N = 4;                  // cell, gap, grid
  const int W = N*C + (N-1)*G;                    // 35
  int ox = cx - W/2, oy = cy - W/2;
  // path (col,row): head at (3,0) end, tail at (0,3)
  static const uint8_t path[][2] = { {0,3},{1,3},{2,3},{3,3},{3,2},{2,2},{1,2},{0,2},{0,1},{1,1},{2,1},{3,1},{3,0},{2,0},{1,0},{0,0} };
  const int len = 11;                             // draw 11 cells: tail (0,3) … head (2,1)
  for(int i=0;i<len;i++){
    int x = ox + path[i][0]*(C+G), y = oy + path[i][1]*(C+G);
    spr.fillRoundRect(x, y, C, C, 2, col);
  }
  // eye on the head cell (last drawn)
  { int hx = ox + path[len-1][0]*(C+G), hy = oy + path[len-1][1]*(C+G);
    spr.fillRect(hx + 5, hy + 2, 2, 2, bg); }
}

void drawIconPhone(int cx, int cy, uint16_t col){
  const int w = 26, h = 40, r = 6;
  int x = cx - w/2, y = cy - h/2;
  // Body outline (2px ring: outer fill in col, inner fill in bg leaves a stroke)
  spr.fillRoundRect(x, y, w, h, r, col);
  spr.fillRoundRect(x+2, y+2, w-4, h-4, r-2, C_BG);
  // Speaker slot near the top — short horizontal rounded bar
  spr.fillRoundRect(cx-5, y+6, 10, 3, 1, col);
  // Home button — small smooth dot near the bottom
  spr.fillSmoothCircle(cx, y+h-7, 3, col, C_BG);
}

#ifdef FAVILLA_RF_TEST
// 11gb (lab build only): the RF TEST tile replaces CIPHER on the home grid.
// A mast with a head dot and two waves each side, the same arc convention as
// the others; about 36 x 32 px, centred on (cx,cy) like the other
// tiles (mocked 27 Nov 2026).
void drawRfTestLogo(int cx, int cy, uint16_t col, uint16_t bg){
  const int oy = cy - 4;                                 // wave centre / head dot
  spr.fillRect(cx - 1, oy, 3, cy + 16 - oy, col);        // mast
  spr.fillSmoothCircle(cx, oy, 3, col, bg);
  spr.drawSmoothArc(cx, oy, 11, 8, 45, 135, col, bg);
  spr.drawSmoothArc(cx, oy, 18, 15, 45, 135, col, bg);
  spr.drawSmoothArc(cx, oy, 11, 8, 225, 315, col, bg);
  spr.drawSmoothArc(cx, oy, 18, 15, 225, 315, col, bg);
}
#endif
// Nostr Connect / NIP-46 share glyph — three nodes connected by two lines (the
// standard "share" mark used for nostrconnect). One node upper-right, one
// lower-left (the hub), one lower-right; lines run from the hub to each of the
// other two. Drawn with smooth primitives so it stays crisp at small sizes.
//   cx,cy = centre; col = stroke/fill.
// IDENTITY card — baked front-bust (avatar) silhouette. Centered at (cx,cy).
#define BUST_ICON_W 38
#define BUST_ICON_H 40
#define BUST_ICON_ROWBYTES 19
static const uint8_t BUST_ICON_A4[] = {
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x17,0xCE,0xFF,0xEC,0x71,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x06,0xDF,0xFF,0xFF,0xFF,0xFD,0x60,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x9F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x0A,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA0,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x6F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF6,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x01,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0x10,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x06,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x60,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0B,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xB0,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xD0,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x1E,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xE2,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x2F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x2F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x2F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x2F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x1E,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xE1,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0D,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xD0,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x0A,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA0,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x07,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x70,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x02,0xEF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x20,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0xAF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x3F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xF2,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x07,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x80,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0xAF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFA,0x10,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x3F,0xFF,0xFF,0xFF,0xFF,0xFF,0xF3,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x4F,0xFF,0xFF,0xFF,0xFF,0xFF,0xF4,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x4F,0xFF,0xFF,0xFF,0xFF,0xFF,0xF4,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x3F,0xFF,0xFF,0xFF,0xFF,0xFF,0xF3,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x01,0xBF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x0B,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA0,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0xBF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFA,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x1B,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xA1,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x01,0xBF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFB,0x10,0x00,0x00,0x00,
  0x00,0x00,0x00,0x05,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x50,0x00,0x00,0x00,
  0x00,0x00,0x00,0x01,0xCF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,0x10,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x2C,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC1,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x01,0xCF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,0x10,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x2C,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC1,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x02,0xBF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFB,0x10,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x07,0xEF,0xFF,0xFF,0xFF,0xFD,0x70,0x00,0x00,0x00,0x00,0x00,0x00,
  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x27,0xCE,0xFF,0xEC,0x71,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};
void drawIconQrGlyph(int cx, int cy, uint16_t col){
  const int r = 16;                 // layout radius from centre
  const int node = 5;               // node circle radius
  // Node positions (a wide "<" opening right): hub on the left, two on right.
  int hubX = cx - r,        hubY = cy;            // left hub
  int trX  = cx + r,        trY  = cy - r;        // top-right
  int brX  = cx + r,        brY  = cy + r;        // bottom-right
  // Connecting lines first (so nodes sit on top).
  spr.drawWideLine(hubX, hubY, trX, trY, 3, col);
  spr.drawWideLine(hubX, hubY, brX, brY, 3, col);
  // Three nodes.
  spr.fillSmoothCircle(hubX, hubY, node, col, C_BG);
  spr.fillSmoothCircle(trX,  trY,  node, col, C_BG);
  spr.fillSmoothCircle(brX,  brY,  node, col, C_BG);
}

// ── Main-menu grid icons ───────────────────────────────────────────────────
// All centred at (cx,cy); col = stroke/fill. Sized to read at ~36px in a grid
// cell. Outline style to match the phone/share glyphs.

// SCAN — a camera/viewfinder: rounded body with corner brackets + lens.
// ── Icon drawing kit ───────────────────────────────────────────────────────
// A small set of stroke-based helpers so every icon shares one weight and the
// set reads as a coherent family. The win over fill-and-mask: consistent,
// anti-aliased edges and rounded line caps via drawWideLine / drawSmoothArc.
#define ICON_STROKE 3   // unified stroke weight for the menu icon family

// Stroked (outline) rounded rectangle at the family weight. Drawn as nested
// drawRoundRect rings so the line has thickness without filling the centre.
static void strokeRoundRect(int x, int y, int w, int h, int r, int t, uint16_t col){
  for(int k=0;k<t;k++) spr.drawRoundRect(x+k, y+k, w-2*k, h-2*k, r-k > 0 ? r-k : 0, col);
}
// Stroked full circle (ring) at a given thickness, anti-aliased.
static void strokeCircle(int cx, int cy, int r, int t, uint16_t col){
  spr.drawSmoothArc(cx, cy, r, r - t, 0, 359, col, C_BG);
}

// SCAN — a viewfinder: four bold corner brackets + a centre lens dot. The
// brackets (not a full box) are what make it read as "scan / capture".
void drawIconScan(int cx, int cy, uint16_t col){
  const int s = 34;                  // viewfinder box size
  const int arm = 9;                 // bracket arm length
  const int t = ICON_STROKE;
  int L = cx - s/2, T = cy - s/2, R = cx + s/2, B = cy + s/2;
  // Each corner = two wide lines meeting at a right angle (rounded caps).
  // Top-left
  spr.drawWideLine(L, T, L+arm, T, t, col);  spr.drawWideLine(L, T, L, T+arm, t, col);
  // Top-right
  spr.drawWideLine(R, T, R-arm, T, t, col);  spr.drawWideLine(R, T, R, T+arm, t, col);
  // Bottom-left
  spr.drawWideLine(L, B, L+arm, B, t, col);  spr.drawWideLine(L, B, L, B-arm, t, col);
  // Bottom-right
  spr.drawWideLine(R, B, R-arm, B, t, col);  spr.drawWideLine(R, B, R, B-arm, t, col);
  // Centre lens — a small filled dot.
  spr.fillSmoothCircle(cx, cy, 4, col, C_BG);
}

// BTC — the Bitcoin "₿": vertical spine, two stacked bowls (upper smaller),
// and the two serif ticks top & bottom. Bowls use drawSmoothArc so the curves
// are clean rather than blocky.
void drawIconBtc(int cx, int cy, uint16_t col){
  const int t = ICON_STROKE;
  const int h = 30;
  int top = cy - h/2, bot = cy + h/2, mid = cy;
  int spineX = cx - 7;
  // Vertical spine.
  spr.drawWideLine(spineX, top, spineX, bot, t, col);
  // Top & bottom horizontal bars of the B, plus the middle bar.
  int barR = cx + 5;
  spr.drawWideLine(spineX, top, barR-3, top, t, col);   // top bar
  spr.drawWideLine(spineX, mid, barR-1, mid, t, col);   // middle bar
  spr.drawWideLine(spineX, bot, barR-3, bot, t, col);   // bottom bar
  // Two bowls: right-opening half-rings (arc spans ~0..180 through the right).
  // Upper bowl centred between top and mid; lower between mid and bot.
  int upCy = (top + mid)/2, loCy = (mid + bot)/2;
  int bowlR = (mid - top)/2;
  // 0deg=top, clockwise: a right-opening "D" spans 0..180.
  spr.drawSmoothArc(barR-3, upCy, bowlR, bowlR - t, 0, 180, col, C_BG);
  spr.drawSmoothArc(barR-3, loCy, bowlR, bowlR - t, 0, 180, col, C_BG);
  // Serif ticks above and below the spine.
  spr.drawWideLine(cx - 3, top - 5, cx - 3, top, t-1 > 1 ? t-1 : 1, col);
  spr.drawWideLine(cx + 1, top - 5, cx + 1, top, t-1 > 1 ? t-1 : 1, col);
  spr.drawWideLine(cx - 3, bot, cx - 3, bot + 5, t-1 > 1 ? t-1 : 1, col);
  spr.drawWideLine(cx + 1, bot, cx + 1, bot + 5, t-1 > 1 ? t-1 : 1, col);
}

// SETTINGS — a cog: a stroked hub ring with eight teeth radiating out, plus a
// small centre hole. Teeth are wide lines from just inside the ring to the tip.
void drawIconCog(int cx, int cy, uint16_t col){
  const int rTip  = 18;      // tooth tip radius
  const int rRing = 12;      // gear body ring radius
  const int t = ICON_STROKE;
  // Eight teeth at 45° steps (rounded caps from drawWideLine).
  for(int k=0;k<8;k++){
    float a = (float)k * 0.7853981634f;
    int x1 = cx + (int)(cosf(a) * (rRing - 1));
    int y1 = cy + (int)(sinf(a) * (rRing - 1));
    int x2 = cx + (int)(cosf(a) * rTip);
    int y2 = cy + (int)(sinf(a) * rTip);
    spr.drawWideLine(x1, y1, x2, y2, t + 2, col);   // teeth a touch fatter than the ring
  }
  // Gear body ring (stroked, not filled).
  strokeCircle(cx, cy, rRing, t, col);
  // Centre hole — a small stroked ring reads better than a filled dot.
  strokeCircle(cx, cy, 4, 2, col);
}

// Non-blocking bunker activation. Kicks off the relay WebSocket connection and
// returns immediately — the actual TCP/TLS/subscribe handshake then advances in
// the background via webSocket.loop() (driven each iteration by the main state
// machine). The bunker status screen reflects progress live in its top bubble
// ("Connecting" with a small spinner → "Connected" once EOSE confirms), so
// there's no separate full-screen spinner page anymore. Returns true if
// activation started (WiFi present), false if there's no WiFi.
bool bunkerActivateNonBlocking(){
  bunkerActive=true;
  bunkerLastClientResponseMs = 0;  // fresh activation
  LOG_WS("[BUNKER] Activating (non-blocking)...\n");
  LOG_WS("[BUNKER] WiFi: %s, wsStarted: %d\n", wifiConnected?"yes":"no", wsStarted);
  LOG_WS("[BUNKER] pre-TLS heap: free8=%u internalFree=%u internalLargest=%u dmaFree=%u dmaLargest=%u\n",
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
    (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_DMA),
    (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DMA));
  if(!wifiConnected){
    LOG_WS("[BUNKER] No WiFi!\n");
    bunkerActive=false;
    return false;
  }
  // RAM barrier: the camera and TLS can't share contiguous internal RAM. Stop
  // the camera (if resident) and verify the block came back before we try the
  // relay TLS handshake. If it can't be reclaimed, refuse — otherwise every
  // relay connection would fail the handshake and cycle forever.
  if(!ensureContigForTLS()){
    LOG_WS("[BUNKER] insufficient contiguous RAM for TLS — activation refused\n");
    bunkerActive=false;
    return false;
  }
  wsStarted=false; wsInitialised=false; ws2Initialised=false;
  signerEoseReceived=false;  // reset: must re-confirm with relay
  initWS();                  // begins the relay connection; advances in bg
  LOG_WS("[BUNKER] initWS called\n");
  bunkerRequestCount = 0;
  bunkerSignedCount = 0;
  esp_task_wdt_reset();
  return true;
}

// ── The NOSTR page (29 Dec 2026, 11iv; the owner chose it from drawings) ───
// Phone, Apps, My npub (until then LOCAL, REMOTE, IDENTITY). Each opens what it says:
//   Phone    over Bluetooth, Settings > Phones; on Wi-Fi, the KEY's page in the phone's browser, step by step
//   Apps     signing for other Nostr apps (NIP-46, "the bunker" in this code): on Wi-Fi the KEY does it by itself, over
//            Bluetooth the phone app carries the requests, so the page says where its switch is
//   My npub  the npub as a QR code
// Phone on Wi-Fi: true = this page must let go of the screen (nextState says to whom).
static bool nostrPhoneBrowser(){
    // Guided phone pairing over Wi-Fi.
    // Three steps, driven by the phone rather than by guesswork:
    //   1. show the URL QR and wait for the PWA to announce itself
    //   2. tell them to add to the Home Screen (guidance, not a gate)
    //   3. open the camera to scan the phone's FK1 pairing QR
    // Only hellos that arrive AFTER this screen opens count — a stale
    // timestamp from an earlier visit must not skip step 1.
    const uint32_t helloBefore = pwaHelloAt;
    // Hotspot (17 Sep 2026): if no phone has joined the AP yet, open on the
    // WiFi-join QR (scan = join, no typing) and flip to the URL QR once a
    // station appears. UP/DOWN toggles the two by hand at any time.
    bool showJoin = (effectiveMode==MODE_HOTSPOT && WiFi.softAPgetStationNum()==0);
    if(showJoin) dispApJoinQr(); else dispIPScreen();
    clearButtonPending();   // the press that chose Phone may still be down
    bool advanced = false;
    // 11ew: the app download, as it happens (only one that starts after this page opened)
    uint32_t shellSeen = g_shellStartAt; int shellPct = -1; bool shellDone = false, shellShown = false;

    // Step 1 — waiting for the phone to open the page.
    while(true){
      pumpInputs(); btn4.poll();
      if(btn4.isPressed()) break;                 // BACK → the Nostr page
      if(btn2.isPressed()) { advanced = true; break; }  // let them skip ahead
      if(g_shellStartAt != shellSeen){ shellSeen = g_shellStartAt; shellShown = true; shellPct = -1; shellDone = false; }   // 11ew: a download started
      if(shellShown){
        const uint32_t len = g_shellLen, sent = g_shellSent, endAt = g_shellEndAt;
        const bool full = len && sent >= len;
        if(endAt && !full){ shellShown = false; if(showJoin) dispApJoinQr(); else dispIPScreen(); }   // it stopped: back to the QR to try again
        else {
          const int pct = len ? (int)((uint64_t)sent * 100 / len) : 0;
          if(pct != shellPct || full != shellDone){ shellPct = pct; shellDone = full; dispShellProgress(pct, full); }
        }
      }
      if(effectiveMode==MODE_HOTSPOT && !shellShown){
        if(btn1.isPressed() || btn3.isPressed()){ showJoin = !showJoin; if(showJoin) dispApJoinQr(); else dispIPScreen(); }
        else if(showJoin && WiFi.softAPgetStationNum()>0){ showJoin = false; dispIPScreen(); buzzerOK(); }
      }
      // The existing /api/pair path still wins if the phone uses it:
      // returning lets runStateMachine paint the PIN overlay.
      if(pendingDisplayMsg || pendingReturnToMenu){ nextState = ST_MENU; return true; }
      if(pwaHelloAt != helloBefore){              // the PWA said hello
        buzzerOK();
        advanced = true;
        break;
      }
      delay(10);
    }

    // Step 2 — Add to Home Screen. NEXT always advances; a second hello
    // (the installed app relaunching) must not skip this or bounce us on.
    if(advanced){
      const bool alreadyPaired = pwaHelloPaired;
      dispPairAddHome(alreadyPaired);
      clearButtonPending();   // don't let the press that got us here advance again
      while(true){
        pumpInputs(); btn4.poll();
        if(btn4.isPressed()){ advanced = false; break; }   // BACK → the Nostr page
        if(btn2.isPressed()) break;                        // NEXT → camera
        if(pendingDisplayMsg || pendingReturnToMenu){ nextState = ST_MENU; return true; }
        delay(10);
      }
      // Step 3 — scan the phone's FK1 QR. Skip if it told us it is already
      // paired: there would be nothing to enrol and the camera is a cost.
      if(advanced && !alreadyPaired){
        // Claim the scan. Without userScanActive the safety net in loop()
        // ("stale ST_SCANNING with no owner") fires on the very next tick
        // and shuts the camera immediately — which looked exactly like the
        // NEXT press closing it, but is nothing to do with buttons.
        autoNetCancel();
        scanRouterMode  = SCAN_UNIVERSAL;   // FK1 is handled by the universal router
        userScanActive  = true;
        lastHotspotRecheck = millis();
        clearButtonPending();               // NEXT may still be physically held
        scanStart = millis();
        nextState = ST_SCANNING;
        return true;
      }
    }
    return false;
}
// Apps. true = the status page has the screen (or something else needs it).
#ifdef FAVILLA_NOSTR_USB
static int chanPairedCount();              // passkey_life.inc
static void runBrowsersPage(uint32_t& lp);
static void browsersLine(char* d, size_t n){ const int c = chanPairedCount(); snprintf(d, n, c ? "%d paired" : "None paired", c); }
// 11jl (#185): the websites and apps this KEY signs for. Each has its own switch for the
// owner's messages (off for a website until it is turned on here) and can be removed.
static bool nostrSites(){
  int idx = 0;
  while(true){
    const char* names[BP_ALLOW_MAX]; const char* descs[BP_ALLOW_MAX]; uint8_t icons[BP_ALLOW_MAX]; char pub[BP_ALLOW_MAX][65]; int n = 0;
    static char label[BP_ALLOW_MAX][BP_LABEL_MAX];
    for(int i = 0; i < BP_ALLOW_MAX; i++) if(bpClients[i].pubHex[0] && bpClients[i].role == BP_ROLE_SLAVE){
      strlcpy(pub[n], bpClients[i].pubHex, 65); strlcpy(label[n], bpClients[i].label[0] ? bpClients[i].label : "app", BP_LABEL_MAX);
      names[n] = label[n]; descs[n] = bpDmOff(pub[n]) ? "Cannot read messages" : "Can read messages"; icons[n] = MI_BROWSER; n++; }
    if(!n){
      spr.fillSprite(C_BG);
      uiHeaderIcon("Apps", C_EB_BRASS, MI_APPS);
      fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre("None yet", 120, 76); fEnd();
      fSet(F_BODY); spr.setTextColor(C_MUTED);
      fDrawCentre("On a website, by USB: choose", 120, 112); fDrawCentre("Sign in with extension.", 120, 130);
      if(g_nostrBtLife){ fDrawCentre("On your phone: the Favilla app,", 120, 158); fDrawCentre("Settings, Sign for other apps.", 120, 176); } fEnd();
      uiCornerAnswers("BACK", "");
      dispPush(); clearButtonPending();
      while(true){
        btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
        tickStatusBarInMenu(false); esp_task_wdt_reset();
        if(btn4.isPressed() || btn2.isPressed()) return false;
        tickAutoSignSubMenu(); if(subMenuShouldYieldForApi() || pendingApproval) return false;
        delay(10);
      }
    }
    const int k = menuPick("Apps", MI_APPS, names, descs, icons, n, idx);
    if(k < 0) return k == PICK_AWAY;
    int s = 0;
    while(true){
      const bool off = bpDmOff(pub[k]);
      const char* const an[] = {"Messages", "Remove"};
      const char* const ad[] = {off ? "Off. It cannot read them" : "On. It can read them", "It has to ask again"};
      static const uint8_t ai[] = {MI_EYE, MI_TRASH};
      const int a = menuPick(label[k], MI_BROWSER, an, ad, ai, 2, s, 1);
      if(a == PICK_AWAY) return true;
      if(a < 0) break;
      if(a == 0){ if(!bpDmSet(pub[k], !off)){ dispError("Not saved"); errorPause(); } }
      else {
        static const char* const rn[] = {"Keep it", "Remove it"}; const char* const rd[] = {"Nothing changes", "It has to ask again"};
        static const uint8_t ri[] = {MI_BROWSER, MI_TRASH}; int rs = 0;
        drainButtonsAfterTransition();
        const int c = menuPick(label[k], MI_BROWSER, rn, rd, ri, 2, rs, 1);
        if(c == PICK_AWAY) return true;
        if(c == 1){ bpRevokeSlaveByPubkey(pub[k]); LOG_NIP46("[BPAIR] \"%s\" removed on the KEY\n", label[k]); break; }
      }
      drainButtonsAfterTransition();
    }
    drainButtonsAfterTransition();
  }
}
#endif
static bool nostrApps(){
#ifdef FAVILLA_NOSTR_USB
  if(nostrCarried()) return nostrSites();   // 11jm: the phone's apps and the websites, one list
#endif
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  if(g_nostrBtLife){   // the phone carries the requests in this life
    spr.fillSprite(C_BG);
    uiHeaderIcon("Apps", C_EB_BRASS, MI_APPS);
    fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre("Use the Favilla app", 120, 76); fEnd();
    fSet(F_BODY); spr.setTextColor(C_MUTED);
    fDrawCentre("On your phone, open Settings,", 120, 112); fDrawCentre("then Sign for other apps.", 120, 130); fEnd();
    uiCornerAnswers("BACK", "");
    dispPush(); clearButtonPending();
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      tickStatusBarInMenu(false); esp_task_wdt_reset();
      if(btn4.isPressed() || btn2.isPressed()) return false;
      tickAutoSignSubMenu(); if(subMenuShouldYieldForApi() || pendingApproval) return false;   // the list we go back to lets go
      delay(10);
    }
  }
#endif
  if(effectiveMode!=MODE_NETWORK){ dispError("Needs Wi-Fi"); errorPause(); return false; }
  if(!wallet.exists||!wallet.unlocked){ dispError("Unlock keys first"); errorPause(); return false; }
  // Transition EAGERLY: currentState and the page BEFORE initWS() starts the relay, so the connection's background
  // events (which repaint by currentState) never see ST_MENU and flash the home grid. The page says "Connecting"
  // until the handshake reaches EOSE.
  const bool wasOn = bunkerActive;
  bunkerStatusSel = 0;
  currentState = ST_BUNKER_STATUS; nextState = ST_BUNKER_STATUS;
  bunkerActive = true;
  btn1.resetHold(); btn2.resetHold();   // (mirror the ST_BUNKER_STATUS entry resets)
  dispBunkerStatus();
  if(wasOn || bunkerActivateNonBlocking()) return true;
  bunkerActive = false;                 // no Wi-Fi: undo
  currentState = ST_MENU; nextState = ST_MENU;
  dispError("No Wi-Fi"); errorPause();
  return false;
}
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
static void btPhonesLine(char* d, size_t n);   // passkey_life.inc: "1 paired"
#endif
void runNostrMenu(){
  const char* const names[] = {g_nostrUsbLife ? "Browser" : "Phone", "Apps", "My npub"};
  const uint8_t icons[] = {(uint8_t)(g_nostrUsbLife ? MI_BROWSER : MI_PHONE), MI_APPS, MI_QR};
  int idx = 0;
  while(true){
    char phone[24] = "In the phone's browser";
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
    if(g_nostrBtLife) btPhonesLine(phone, sizeof phone);
#endif
#ifdef FAVILLA_NOSTR_USB
    if(g_nostrUsbLife) browsersLine(phone, sizeof phone);
#endif
    const char* const descs[] = {phone, nostrCarried() ? "Websites and phone apps" : "Sign for other apps", "Show it as a QR code"};
    const int k = menuPick("Nostr", MI_NOSTR, names, descs, icons, 3, idx);
    if(k == PICK_BACK){ nextState = ST_MENU; return; }
    if(k == PICK_AWAY) return;
    if(k == 0){
      if(nostrCarried()){ if(runNetworkMenu()) return; }
      else if(nostrPhoneBrowser()) return;
    }
    else if(k == 1){ if(nostrApps()) return; }
    else if(!dispNpub()){ nextState = ST_MENU; return; }   // a pairing PIN or splash is waiting: runStateMachine paints it
    drainButtonsAfterTransition();
  }
}


// ── WIFI sub-menu ──────────────────────────────────────────────────────────
// Lists all saved networks, lets the user switch to any of them, and
// includes "+ ADD NEW" (triggers captive portal) and "Back" rows.
//
// Controls:
//   BTN1 (tap)          — cycle selection
//   BTN2 (tap)          — activate selected row
//   BTN2 (hold ≥1000ms) — delete selected network (with hold-bar feedback)
//
// ── Bunker mini-menu ──────────────────────────────────────────────────────
// Opened by BTN2 from ST_BUNKER_STATUS. Three items only — kept minimal
// so it stays navigable even during NIP-46 bursts. No relays, WiFi,
// settings — those require bunker to be off.
BunkerMiniAction runBunkerMiniMenu(){
  const char* items[] = {"Show URL", "Deactivate", "Back"};
  const int N = 3;
  int sel = 0;

  auto draw = [&](){
    spr.fillSprite(C_BG);
    uiHeader("BUNKER", C_BLUE);

    int yStart = HEADER_H + 24;
    int rowH = 36;
    for(int i = 0; i < N; i++){
      int y = yStart + i * rowH;
      bool s = (i == sel);
      // Selection bar on the left
      if(s) spr.fillRect(0, y - 2, 3, rowH - 4, C_BLUE);
      fSet(F_HEAD);
      uint16_t col = s ? C_FG : C_DIM;
      if(i == 1) col = s ? C_RED : C_DIM;  // deactivate hint
      spr.setTextColor(col);
      spr.drawString(items[i], 16, y + 5);
      fEnd();
    }

    spr.drawFastHLine(0, 212, 240, C_BORDER);

    uiFooter();
    dispPush();
  };

  draw();

  // Wait for entry button release. Subtle issue: a single tap-and-release
  // of BTN2 can produce multiple "pending" events if the button bounces,
  // and the existing isPressed() consume only handles one of them. So we
  // wait for BTN2 to be observably HIGH for a sustained window, then
  // drain any pending events accumulated during entry, only THEN start
  // accepting input. This stops the "press BTN2 to enter, cursor jumps
  // from Show URL to Deactivate" symptom.
  unsigned long releaseStableSince = 0;
  bool entryReleased = false;
  while(true){
    btn1.poll(); btn2.poll();
    pumpInputs();

    if(!entryReleased){
      if(btn2.stable == HIGH){
        if(releaseStableSince == 0) releaseStableSince = millis();
        if(millis() - releaseStableSince > 80){
          // Drain any pending events that accumulated from bounce
          // during the entry press. Both buttons just to be safe.
          btn1.isPressed();
          btn2.isPressed();
          entryReleased = true;
        }
      } else {
        releaseStableSince = 0;
      }
      delay(10);
      continue;
    }

    if(btn1.isPressed()){            // SCROLL DOWN
      sel = (sel + 1) % N;
      draw();
    }
    if(btn3.isPressed()){            // SCROLL UP (V21.1)
      sel = (sel - 1 + N) % N;
      draw();
    }
    if(btn4.isPressed()){            // BACK (V21.1)
      return BMA_BACK;
    }
    if(btn2.isPressed()){
      switch(sel){
        case 0: return BMA_SHOW_URL;
        case 1: return BMA_DEACTIVATE;
        case 2: return BMA_BACK;
      }
    }
    // Yield to pairing PIN / pair-confirmed splash. Without this the PIN
    // would render but immediately get repainted by the menu redraw loop.
    // Returning BMA_NONE lets the caller treat this as a soft cancel and
    // fall back to the bunker status screen, where the state-machine's
    // own pendingDisplayMsg handler can render the PIN.
    if(pendingDisplayMsg || pendingReturnToMenu) return BMA_NONE;
    delay(10);
  }
}


// Press semantics: short tap fires on RELEASE (not press-down) so that a
// long-press to delete doesn't also trigger the short-tap action.
// Returns true if the caller should re-enter (e.g. after a delete left us
// with a stale visible item count), false if the user navigated away
// (BACK, ADD NEW, or successful connect).
// ── Entropy Ember card list + choice (7 Oct 2026) ──────────────────────────
// One scrolling list of black cards (4 visible, 46 px, 3 px gap) used by the
// Security / Network / Device / WiFi pages. names/descs are parallel arrays;
// upper=true tracks-caps the names (menu items), false leaves them as typed
// (SSIDs). checkIdx marks the item in use with a tick; dangerIdx is red.
static void dispCardList(const char* title, const char* const* names, const char* const* descs,
                         int count, int sel, uint16_t accent, bool upper = true,
                         int checkIdx = -1, int dangerIdx = -1,
                         const uint8_t* icons = nullptr, uint8_t titleIcon = MI_NONE, const char* no = "LEAVE"){
  spr.fillSprite(C_BG);
  if(titleIcon) uiIconTitle(title, 14, C_EB_BRASS, titleIcon);   // 26 Dec 2026: the page's icon beside its name
  else { char up[28]; uiTrackLabel(uiUpper(title, up, sizeof up), 120, 14, C_EB_BRASS); }   // 16 Dec 2026: the dev-unit warning is on About   // 11cy: centred, no ember
  static const void* lastKey = nullptr; static int off = 0;
  if(lastKey != (const void*)title){ lastKey = (const void*)title; off = 0; }
  // 11cy: plain rows (uiRows) instead of cards; 11go: uiRows puts the names in caps
  (void)upper; (void)accent;
  uiRows(title, names, descs, count, sel, off, no, checkIdx, dangerIdx, true, icons);
  dispPush();
}
static int menuPick(const char* title, uint8_t titleIcon, const char* const* names, const char* const* descs,
                    const uint8_t* icons, int n, int& sel, int dangerIdx){
  if(sel < 0 || sel >= n) sel = 0;
  bool draw = true;
  while(true){
    tickAutoSignSubMenu();
    if(subMenuShouldYieldForApi()){ nextState = ST_MENU; return PICK_AWAY; }
    if(pendingApproval){ nextState = ST_APPROVAL; dispApproval(); return PICK_AWAY; }
    if(draw){ draw = false; uiNoHeader(); dispCardList(title, names, descs, n, sel, C_EB_BRASS, true, -1, dangerIdx, icons, titleIcon); }
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // battery, motion lock and phone requests stay live; no footer on a list
    esp_task_wdt_reset(); if(wsStarted){ webSocket.loop(); webSocket2.loop(); nip46ReplyPump(); }
    if(btn1.isPressed()){ sel = (sel + 1) % n; draw = true; }        // DOWN
    else if(btn3.isPressed()){ sel = (sel + n - 1) % n; draw = true; }   // UP
    else if(btn4.isPressed()) return PICK_BACK;
    else if(btn2.isPressed()) return sel;
    delay(10);
  }
}
// Blocking 2..4 option chooser on the same cards. Returns the index, or -1 on BACK.
static int ebCardChoice(const char* title, const char* const* names, const char* const* descs,
                        int n, uint16_t accent, int dangerIdx = -1){
  int sel = 0;
  clearButtonPending();
  while(btn2.stable == LOW){ btn2.poll(); delay(5); }
  btn2.isPressed(); clearButtonPending();
  g_rowsYes = "CHOOSE";   // 11cy
  struct R { ~R(){ g_rowsYes = "OPEN"; } } rr;
  dispCardList(title, names, descs, n, sel, accent, true, -1, dangerIdx);
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    esp_task_wdt_reset(); if(wsStarted){ webSocket.loop(); webSocket2.loop(); nip46ReplyPump();} delay(5);
    if(btn1.isPressed()){ sel = (sel + 1) % n; dispCardList(title, names, descs, n, sel, accent, true, -1, dangerIdx); }
    if(btn3.isPressed()){ sel = (sel + n - 1) % n; dispCardList(title, names, descs, n, sel, accent, true, -1, dangerIdx); }
    if(btn4.isPressed()) return -1;
    if(btn2.isPressed()) return sel;
    delay(10);
  }
}
// Hero value page (the Brightness grammar): ember swatch, big value, up to three
// grey lines, and a tracked-caps hint that flips to SAVED after a save.
static void ebHeroPage(const char* title, const char* val, const char* l1, const char* l2, const char* l3, bool saved){
  spr.fillSprite(C_BG);
  uiHeader(title, C_EB_BRASS);
  ebMarkSmall(96, 42, 8, 2);
  fSet(F_TITLE); spr.setTextColor(C_EB_INK); fDrawCentre(val, 120, 108); fEnd();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  if(l1) fDrawCentre(l1, 120, 146);
  if(l2) fDrawCentre(l2, 120, 163);
  if(l3) fDrawCentre(l3, 120, 180);
  fEnd();
  pinDrawLabel(saved ? "SAVED" : "ENTER TO SAVE", 208, saved ? C_EB_BRASS : C_EB_GREY);
  dispPush();
}
static void secToggleDraw(const char* title, int sel, const char* offDesc, const char* onDesc,
                          const char* n1, const char* n2, const char* n3);

#define WIFI_UI_MAX 14   // saved networks + Add + Back shown in the list
bool runWifiNetworksMenu(){
  if(g_airgapLife){   // 7b (4 Nov 2026, Josh's bench: offline still joined a network from this menu)
    dispError("Air-gap mode has no Wi-Fi. Change the mode to go online.");
    errorPause();
    return false;
  }
  // Disable autoreconnect while the user is browsing the network list.
  // Without this, transient WiFi drops (sometimes triggered by heavy
  // display SPI activity) cause the system to silently rejoin the
  // last network — which looks like "I went into the menu and it
  // auto-connected without me asking." Restored on exit.
  WiFi.setAutoReconnect(false);

  // Items: [0..wifiNetworkCount-1]=saved networks, then ADD NEW, FORGET ALL, BACK
  // (19 Oct 2026: Forget all - a Delete Key keeps the networks, so this is the
  // step before handing a KEY on.)
  const int ADD_IDX    = wifiNetworkCount;
  const int FORGET_IDX = wifiNetworkCount + 1;
  const int BACK_IDX   = wifiNetworkCount + 2;
  const int totalItems = wifiNetworkCount + 3;

  int selIdx = 0;
  // If currently connected, start selection on the active network
  if(wifiConnected && wifiSSID[0]){
    for(int i=0; i<wifiNetworkCount; i++){
      if(strcmp(wifiNetworks[i].ssid, wifiSSID)==0){ selIdx = i; break; }
    }
  }

  auto isCurrent = [&](int i){
    return wifiConnected && wifiSSID[0] && i < wifiNetworkCount &&
           strcmp(wifiNetworks[i].ssid, wifiSSID)==0;
  };

  auto draw = [&](){
    const char* nm[WIFI_UI_MAX];
    const char* ds[WIFI_UI_MAX];
    static char ssidBuf[WIFI_UI_MAX][24];
    int n = totalItems; if(n > WIFI_UI_MAX) n = WIFI_UI_MAX;
    int cur = -1;
    for(int i = 0; i < n; i++){
      if(i < wifiNetworkCount){
        strncpy(ssidBuf[i], wifiNetworks[i].ssid, 23); ssidBuf[i][23] = 0;
        nm[i] = ssidBuf[i];
        bool c = isCurrent(i); if(c) cur = i;
        ds[i] = c ? "Connected" : "Saved network";
      } else if(i == ADD_IDX){ nm[i] = "Add new"; ds[i] = "Set up another network"; }
      else if(i == FORGET_IDX){ nm[i] = "Forget all"; ds[i] = "Remove every saved network"; }
      else { nm[i] = "Back"; ds[i] = nullptr; }
    }
    // SSIDs stay as typed; the two action rows are caps like every menu.
    spr.fillSprite(C_BG);
    dispCardList("WIFI", nm, ds, n, selIdx, C_EB_BRASS, false, cur);
  };

  // Connect to networks[idx] with the animated spinner. Returns true on
  // success. Factored out of the old tap path unchanged.
  auto connectTo = [&](int idx) -> bool {
    char target[64];
    strncpy(target, wifiNetworks[idx].ssid, 63); target[63]=0;

    WiFi.disconnect(true); delay(100);
    LOG_NET("[WiFi] Switching to: %s\n", target);
    WiFi.begin(wifiNetworks[idx].ssid, wifiNetworks[idx].pass);

    unsigned long connStart = millis();
    bool ok = false;

    // Ember noise (flickering random squares) while we wait; on success
    // dispSuccessFor() resolves that same noise into the lit ember.
    dispEmberWorking("Connecting", "CONNECTING", target);
    {
      BgSpin _spin(C_EB_BRASS);
      while(millis() - connStart < 8000){
        if(WiFi.status() == WL_CONNECTED){ ok = true; break; }
        esp_task_wdt_reset();
        delay(8);
      }
    }

    if(ok){
      strncpy(wifiSSID, wifiNetworks[idx].ssid, 63);
      strncpy(wifiPass, wifiNetworks[idx].pass, 63);
      wifiConnected = true;
      IPAddress ip = WiFi.localIP();
      snprintf(currentIP, sizeof(currentIP), "%d.%d.%d.%d", ip[0],ip[1],ip[2],ip[3]);
      wsInitialised = false; ws2Initialised = false;
      wsStarted = false;
      // Full ring sweep-in + animated tick (continuous with the spinner above).
      dispSuccessFor("Connected", target, C_GREEN);
    } else {
      WiFi.disconnect(true);
      dispError("Connect failed");
      errorPause();
    }
    return ok;
  };

  // Delete networks[idx]. Returns true if the menu should re-enter (list
  // changed but not empty), false if it should exit (list now empty).
  auto deleteAt = [&](int idx) -> bool {
    char delName[64];
    strncpy(delName, wifiNetworks[idx].ssid, 63); delName[63]=0;

    bool wasActive = isCurrent(idx);
    wifiRemoveNetwork(idx);
    if(wasActive){
      WiFi.disconnect(true);
      wifiConnected = false;
      wifiSSID[0] = 0;
      currentIP[0] = 0;
      wsInitialised = false; ws2Initialised = false;
    }

    spr.fillSprite(C_BG);
    uiNoHeader();   // 16 Dec 2026: the words say it
    fSet(F_HEAD); spr.setTextColor(C_EB_INK); fDrawCentre("Network removed", 120, 96); fEnd();
    fSet(F_BODY); spr.setTextColor(C_DIM); fDrawCentre(delName, 120, 122); fEnd();
    uiFooter();
    dispPush();
    buzzerOK();
    delay(800);

    return (wifiNetworkCount > 0);
  };

  draw();

  // Drain the menu-entry press (BTN2 is what opened this screen — wait for the
  // finger to lift before treating any press as a fresh action, so the leaked
  // press-down doesn't auto-fire on the highlighted row).
  while(btn2.stable == LOW){ btn2.poll(); delay(5); }
  btn2.isPressed();   // consume the leaked event
  clearButtonPending();

  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    pumpInputs(); // wdt + WS pump (signing requests can interrupt)

    tickAutoSignSubMenu();
    if(subMenuShouldYieldForApi()){
      nextState=ST_MENU; return false;
    }
    if(pendingApproval){
      WiFi.setAutoReconnect(true);
      nextState=ST_APPROVAL; dispApproval(); return false;
    }

    // BTN4: hardware BACK — exit to Network menu.
    if(btn4.isPressed()){
      WiFi.setAutoReconnect(true);
      return false;
    }

    // BTN1 / BTN3: cycle selection (down / up)
    if(btn1.isPressed()){ selIdx = (selIdx + 1) % totalItems; draw(); }
    if(btn3.isPressed()){ selIdx = (selIdx - 1 + totalItems) % totalItems; draw(); }

    // BTN2: enter the highlighted row.
    if(btn2.isPressed()){
      if(selIdx < wifiNetworkCount){
        // Saved network → Select / Delete choice.
        char ssid[24];
        strncpy(ssid, wifiNetworks[selIdx].ssid, 23); ssid[23]=0;
        static const char* opts[] = { "Select", "Delete" };
        static const char* optDesc[] = { "Connect to this network", "Remove it from the Key" };
        int choice = ebCardChoice(ssid, opts, optDesc, 2, C_EB_BRASS, 1);
        if(choice == 0){
          // SELECT → connect
          connectTo(selIdx);
          draw();
        } else if(choice == 1){
          // DELETE → remove, then re-enter (or exit if list now empty)
          if(deleteAt(selIdx)){
            return true;   // re-enter so the menu rebuilds with the new list
          } else {
            WiFi.setAutoReconnect(true);
            return false;  // list empty — back to Network menu
          }
        } else {
          // BACK from the choice → just repaint the list
          draw();
        }
      } else if(selIdx == ADD_IDX){
        // + Add new → captive portal (reboots into WiFi setup)
        WiFi.setAutoReconnect(true);
        { Preferences p; p.begin("device", false, NVSPART_SEC); p.putBool("provision",true); p.end(); }
        spr.fillSprite(C_BG);
        uiHeader("WIFI SETUP",C_EB_BRASS);
        fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre("Opening WiFi setup...",120,116); fEnd();
        dispPush();
        delay(800);
        cleanRestart();
        return false;
      } else if(selIdx == FORGET_IDX){
        static const char* fOpts[] = { "Keep", "Forget all" };
        static const char* fDesc[] = { "Leave the saved networks", "Passwords too. Cannot be undone" };
        int c = ebCardChoice("FORGET ALL?", fOpts, fDesc, 2, C_EB_BRASS, 1);
        if(c == 1){
          int n = wifiNetworkCount;
          wifiConnected = false; currentIP[0] = 0;
          wsInitialised = false; ws2Initialised = false;
          wifiClearCredentials();
          LOG_NET("[WiFi] forgot all %d saved networks\n", n);
          spr.fillSprite(C_BG);
          uiNoHeader();   // 16 Dec 2026: the words say it
          fSet(F_HEAD); spr.setTextColor(C_EB_INK);
          fDrawCentre("All networks removed", 120, 108);
          fEnd(); uiFooter(); dispPush();
          buzzerOK(); delay(900);
          WiFi.setAutoReconnect(true);
          return false;   // list is empty: back to the Network menu
        }
        draw();
      } else {
        // Back row
        WiFi.setAutoReconnect(true);
        return false;
      }
    }

    delay(10);
  }
}


// ── NETWORK sub-menu ───────────────────────────────────────────────────────
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
static void btPairScreen(uint32_t& lp);   // passkey_life.inc: PAIR A PHONE (the bond, then the app)
static void btForgetScreen(uint32_t& lp);   // 11aj: FORGET PHONES
void btPairAtNostrUnlock();                 // 27 Dec 2026: the question after the PIN
#endif
// Wi-Fi networks. true = the KEY is restarting.
static bool networkWifi(){
  if(wifiNetworkCount == 0){   // nothing saved yet: straight to the setup page
    { Preferences p; p.begin("device", false, NVSPART_SEC); p.putBool("provision",true); p.end(); }
    spr.fillSprite(C_BG);
    uiHeader("WIFI SETUP",C_EB_BRASS);
    fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre("Opening WiFi setup...",120,116); fEnd();
    dispPush();
    delay(800);
    cleanRestart(); return true;
  }
  while(runWifiNetworksMenu()){   // again after a delete, so the owner can keep tidying the list
    if(wifiNetworkCount == 0) break;
  }
  return false;
}
// Change mode: Wi-Fi, offline or Bluetooth. Between Wi-Fi and Bluetooth is a restart. true = the KEY is restarting.
static bool networkChangeMode(){
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  const bool offerBt = g_nostrBtLife || (blek::settingOn() && g_doorChoice == DOOR_NOSTR);   // 9p: the NOSTR Bluetooth life, where Bluetooth can start
#else
  const bool offerBt = false;
#endif
#ifdef FAVILLA_NOSTR_USB
  const bool offerUsb = g_nostrUsbLife || (g_doorChoice == DOOR_NOSTR && !blek::settingOn());   // 11jm (#185): Bluetooth mode has the cable too, so this is only for an owner who keeps Bluetooth off
#else
  const bool offerUsb = false;
#endif
  const int chosen = runModeSelection(true, offerBt, offerUsb);   // BACK cancels
#ifdef FAVILLA_NOSTR_USB
  if(chosen == MODE_USB){
    if(g_nostrUsbLife || !nostrRadioRestartAsk(MODE_USB)) return false;
    nusSave();   // the Wi-Fi mode stays saved for the way back
    LOG_BOOT("[MODE] -> NOSTR USB: restarting (no radio)\n");
    delay(120); cleanRestart(); return true;
  }
#endif
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  if(chosen == MODE_BLUETOOTH){
    if(g_nostrBtLife || !nostrRadioRestartAsk(MODE_BLUETOOTH)) return false;
    nbtSave(true);   // the Wi-Fi mode stays saved for the way back
    LOG_BOOT("[MODE] %s -> NOSTR Bluetooth: restarting (Wi-Fi stays off)\n", g_nostrUsbLife ? "NOSTR USB" : modeName(deviceMode));
    delay(120); cleanRestart(); return true;
  }
  if(chosen >= 0 && nostrCarried()){   // back to a Wi-Fi mode (or Offline) is a restart
    if(!nostrRadioRestartAsk(chosen)) return false;
    saveDeviceMode(chosen); nbtSave(false);
    LOG_BOOT("[MODE] NOSTR %s -> %s: restarting\n", g_nostrUsbLife ? "USB" : "Bluetooth", modeName(chosen));
    delay(120); cleanRestart(); return true;
  }
#endif
  if(chosen >= 0 && chosen != deviceMode) applyModeChange(chosen);   // live; the list stays open to carry on
  return false;
}
// Settings > Phones over Bluetooth (named as in VAULT mode's Settings, so the app gives one path for both), Settings >
// Network on Wi-Fi. Also what NOSTR > Phone opens over Bluetooth. true = let go of the screen.
bool runNetworkMenu(){
  int idx = 0;
#ifdef FAVILLA_NOSTR_USB
  if(g_nostrUsbLife){   // 11jl: no network in this life, only the cable
    static const char* const names[] = {"Browsers", "Change mode"};
    char line[24]; static const uint8_t icons[] = {MI_BROWSER, MI_RADIO};
    while(true){
      browsersLine(line, sizeof line);
      const char* const descs[] = {line, "USB, Wi-Fi, Bluetooth"};
      const int k = menuPick("USB", MI_USB, names, descs, icons, 2, idx);
      if(k < 0) return k == PICK_AWAY;
      uint32_t lp = millis();
      if(k == 0) runBrowsersPage(lp);
      else if(networkChangeMode()) return true;
      drainButtonsAfterTransition();
    }
  }
#endif
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  if(g_nostrBtLife){   // 9k: no Wi-Fi in this life
#ifdef FAVILLA_NOSTR_USB
    char bl[24]; const int N = 4;
    static const char* const names[] = {"Pair a phone", "Forget phones", "Browsers", "Change mode"};
    static const uint8_t icons[] = {MI_PHONE, MI_FORGET, MI_BROWSER, MI_RADIO};
#else
    const int N = 3;
    static const char* const names[] = {"Pair a phone", "Forget phones", "Change mode"};
    static const uint8_t icons[] = {MI_PHONE, MI_FORGET, MI_RADIO};
#endif
    while(true){
#ifdef FAVILLA_NOSTR_USB
      browsersLine(bl, sizeof bl);   // 11jm: the computer's browser, by USB
      const char* const descs[] = {"With the Favilla app", "They can pair again", bl, "Bluetooth, Wi-Fi, offline"};
#else
      static const char* const descs[] = {"With the Favilla app", "They can pair again", "Bluetooth, Wi-Fi, offline"};
#endif
      const int k = menuPick("Phones", MI_PHONE, names, descs, icons, N, idx);
      if(k < 0) return k == PICK_AWAY;
      uint32_t lp = millis();
      if(k == 0) btPairScreen(lp);
      else if(k == 1) btForgetScreen(lp);
#ifdef FAVILLA_NOSTR_USB
      else if(k == 2) runBrowsersPage(lp);
#endif
      else if(networkChangeMode()) return true;
      drainButtonsAfterTransition();
    }
  }
#endif
  static const char* const names[] = {"Wi-Fi networks", "Relays", "Change mode"};
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
  static const char* const descs[] = {"Join, switch or remove", "Nostr relays on or off", "Wi-Fi, offline, Bluetooth"};
#else
  static const char* const descs[] = {"Join, switch or remove", "Nostr relays on or off", "Network, hotspot, offline"};
#endif
  static const uint8_t icons[] = {MI_WIFI, MI_RELAYS, MI_RADIO};
  while(true){
    const int k = menuPick("Network", MI_WIFI, names, descs, icons, 3, idx);
    if(k < 0) return k == PICK_AWAY;
    if(k == 0){ if(networkWifi()) return true; }
    else if(k == 1){ relaySelIdx=0; nextState=ST_RELAYS; return true; }
    else if(networkChangeMode()) return true;
    drainButtonsAfterTransition();
  }
}

// ── DEVICE sub-menu ────────────────────────────────────────────────────────
void runAutoSleepMenu(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  int mins = p.getInt("autosleep",0);
  p.end();

  unsigned long savedFlashUntil = 0; // show "Saved" briefly after a save

  auto draw = [&](){
    char buf[16];
    if(mins==0) snprintf(buf,sizeof buf,"Never"); else snprintf(buf,sizeof buf,"%d min",mins);
    ebHeroPage("AUTO SLEEP", buf, "Sleeps after inactivity", nullptr, nullptr, millis() < savedFlashUntil);
  };

  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
    // Clear the "Saved" flash when it expires.
    if(savedFlashUntil && millis() >= savedFlashUntil){ savedFlashUntil = 0; draw(); }
    if(btn1.isPressed()){            // DOWN = increment (wraps at 30->0)
      mins = (mins >= 30) ? 0 : mins + 1;
      draw();
    }
    if(btn3.isPressed()){            // UP = decrement (wraps 0->30)
      mins = (mins <= 0) ? 30 : mins - 1;
      draw();
    }
    if(btn4.isPressed()){            // BACK
      return;
    }
    if(btn2.isPressed()){            // SAVE — stay in menu, flash confirmation
      saveAutoSleep(mins);
      buzzerOK();
      savedFlashUntil = millis() + 1200;
      draw();
    }
    delay(10);
  }
}

// ── Device menu -> Hotspot idle ─────────────────────────────────────────────
// Same controls as Auto sleep: DOWN +1, UP -1, ENTER saves, BACK leaves.
void runHotspotIdleMenu(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  int mins = p.getInt("apidle",2);
  p.end();
  unsigned long savedFlashUntil = 0;
  auto draw = [&](){
    char buf[16];
    if(mins==0) snprintf(buf,sizeof buf,"Never"); else snprintf(buf,sizeof buf,"%d min",mins);
    ebHeroPage("HOTSPOT IDLE", buf, "Hotspot off after inactivity", "Any button turns it back on", "Session stays unlocked", millis() < savedFlashUntil);
  };

  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
    if(savedFlashUntil && millis() >= savedFlashUntil){ savedFlashUntil = 0; draw(); }
    if(btn1.isPressed()){ mins = (mins >= 30) ? 0 : mins + 1; draw(); }
    if(btn3.isPressed()){ mins = (mins <= 0) ? 30 : mins - 1; draw(); }
    if(btn4.isPressed()) return;
    if(btn2.isPressed()){
      saveHotspotIdle(mins);
      buzzerOK();
      savedFlashUntil = millis() + 1200;
      draw();
    }
    delay(10);
  }
}

// ── Key clicks toggle (30 Sep 2026) ───────────────────────────────────────
void runKeyClickMenu(){
  int sel = g_keyClick ? 1 : 0;
  while(true){
    secToggleDraw("KEY CLICKS", sel, "Events only", "Haptic tick on every press",
                  "Events: confirm, error,", "sign and wake.", nullptr);
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      tickStatusBarInMenu(false);
      esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
      if(btn4.isPressed()) return;
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){
        keyClickSet(sel == 1);
        dispSuccessFor(sel == 1 ? "Key clicks on" : "Key clicks off", "Saved", C_EB_BRASS);
        return;
      }
      delay(10);
    }
  }
}

// ── Haptic auto-calibration page (30 Sep 2026) ────────────────────────────
// Runs DRV2605 auto-cal on ENTER and shows the stored values. Do it with the
// KEY fully assembled — the case mass is part of what is measured.
void runHapticCalPage(){
  int lastResult = -1;   // -1 none, 0 fail, 1 ok
  auto draw = [&](){
    spr.fillSprite(C_BG);
    uiHeader("HAPTIC CAL",C_EB_BRASS);
    char buf[40];
    fSet(F_BODY);
    if(!haptic.ok){
      spr.setTextColor(C_RED); fDrawCentre("Driver not detected",120,90); fEnd();
    } else {
      spr.setTextColor(haptic.calValid ? C_EB_BRASS : C_EB_GREY);
      fDrawCentre(haptic.calValid ? "Calibrated" : "Not calibrated",120,78); fEnd();
      fSet(F_BODY); spr.setTextColor(C_EB_GREY);
      if(haptic.calValid){
        snprintf(buf,sizeof buf,"comp %02X  bemf %02X  gain %d",haptic.calComp,haptic.calBemf,haptic.calGain);
        fDrawCentre(buf,120,104);
      }
      fDrawCentre("ENTER = calibrate (buzzes)",120,126);
      fEnd();
      fSet(F_BODY); spr.setTextColor(haptic.openLoop ? C_EB_BRASS : C_EB_GREY);
      fDrawCentre(haptic.openLoop ? "Open loop: ON (no cal needed)" : "Open loop: off  (scroll = toggle)",120,150);
      fEnd();
      if(lastResult==1){ fSet(F_BODY); spr.setTextColor(C_EB_BRASS); fDrawCentre("Saved",120,178); fEnd(); }
      if(lastResult==0){
        fSet(F_BODY); spr.setTextColor(C_RED); fDrawCentre("Failed - check mounting",120,178); fEnd();
        snprintf(buf,sizeof buf,"st %02X go %02X c %02X b %02X",haptic.lastStatus,haptic.lastGo,haptic.lastComp,haptic.lastBemf);
        fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre(buf,120,198); fEnd();
      }
    }
    dispPush();
  };
  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
    if(btn4.isPressedSilent()) return;
    if((btn1.isPressedSilent() || btn3.isPressedSilent()) && haptic.ok){
      I2C_LOCK(); haptic.setOpenLoop(!haptic.openLoop); I2C_UNLOCK();
      delay(50); haptic.click();
      draw();
    }
    if(btn2.isPressedSilent() && haptic.ok){
      spr.fillSprite(C_BG); uiHeader("HAPTIC CAL",C_EB_BRASS);
      fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre("Calibrating...",120,110); fEnd(); dispPush();
      bool okc;
      { I2C_LOCK(); okc = haptic.autoCal(); I2C_UNLOCK(); }
      lastResult = okc ? 1 : 0;
      delay(150);
      if(okc) haptic.success(); else haptic.error();
      draw();
    }
    delay(10);
  }
}

// ── Haptic effect browser (30 Sep 2026) ───────────────────────────────────
// Scroll = effect 1..123 from the DRV2605 library, ENTER = play. Bench aid
// for picking the click/confirm/error effects by feel.
void runHapticTestPage(){
  int fx = HAPTIC_FX_CLICK;
  auto draw = [&](){
    spr.fillSprite(C_BG);
    uiHeader("HAPTIC TEST",C_EB_BRASS);
    char buf[24];
    fSet(F_HEAD); spr.setTextColor(C_EB_BRASS);
    snprintf(buf,sizeof buf,"Effect %d",fx); fDrawCentre(buf,120,80); fEnd();
    fSet(F_BODY); spr.setTextColor(C_EB_GREY);
    fDrawCentre("Scroll = pick   ENTER = play",120,118);
    fDrawCentre("1 strong click  4 sharp click",120,140);
    fDrawCentre("10 double  24 tick  47 buzz",120,158);
    fEnd();
    fSet(F_BODY); spr.setTextColor(C_EB_GREY);
    fDrawCentre(haptic.calValid ? "calibrated" : "NOT calibrated",120,184); fEnd();
    dispPush();
  };
  draw();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();} delay(5);
    if(btn1.isPressedSilent()){ fx = (fx >= 123) ? 1 : fx + 1; draw(); }
    if(btn3.isPressedSilent()){ fx = (fx <= 1) ? 123 : fx - 1; draw(); }
    if(btn4.isPressedSilent()) return;
    if(btn2.isPressedSilent()){ I2C_LOCK(); haptic.play((uint8_t)fx); I2C_UNLOCK(); }
    delay(10);
  }
}

// ── Feedback mode menu ────────────────────────────────────────────────────
const char* feedbackModeName(FeedbackMode m) {
  switch (m) {
    case FEEDBACK_OFF:    return "Off";
    case FEEDBACK_QUIET:  return "Quiet";
    case FEEDBACK_NORMAL: return "Normal";
    case FEEDBACK_LOUD:   return "Loud";
    default:              return "Quiet";
  }
}
const char* feedbackModeDesc(FeedbackMode m) {
  switch (m) {
    case FEEDBACK_OFF:    return "Silent - no haptic";
    case FEEDBACK_QUIET:  return "Haptic only - silent";
    case FEEDBACK_NORMAL: return "Haptic + alerts beep";
    case FEEDBACK_LOUD:   return "Haptic + every beep";
    default:              return "";
  }
}

// Small checkmark glyph for the active feedback card (square-capped, matches
// the device's tick style). Local to main.cpp; mirrors sgnDrawCheck in the
// signing .inc.
static void fbkDrawCheck(int cx, int cy, uint16_t col){
  spr.drawWideLine(cx - 5, cy - 1, cx - 1, cy + 4, 3, col);  // short down-stroke
  spr.drawWideLine(cx - 1, cy + 4, cx + 7, cy - 7, 3, col);  // long up-stroke
}

void dispFeedbackSettings(int sel) {
  spr.fillSprite(C_BG);
  uiHeader("FEEDBACK MODE", C_EB_BRASS);

  // Four mode cards. Active (saved) mode marked with a checkmark; selected
  // (highlighted) card gets the coloured border. No Current row / dividers /
  // hint / footer — cleaned up to match the Signing page.
  const FeedbackMode modes[4] = { FEEDBACK_OFF, FEEDBACK_QUIET, FEEDBACK_NORMAL, FEEDBACK_LOUD };
  const uint16_t colors[4] = { C_DIM, C_AMBER, C_BLUE, C_GREEN };

  for (int i = 0; i < 4; i++) {
    int y = 50 + i * 48;
    bool active = (i == sel);
    bool current = (modes[i] == feedbackMode);
    uint16_t col = colors[i];

    // 7 Oct 2026 (Entropy Ember): the shared list card, each in its mode colour.
    char nm[16];
    uiListCard(12, y, 216, 44, active, col, uiUpper(feedbackModeName(modes[i]), nm, sizeof nm), feedbackModeDesc(modes[i]), 24);

    // Active mode → checkmark on the right (in the card's colour).
    if (current) {
      fbkDrawCheck(212, y + 22, active ? col : C_EB_GREY);
    }
  }

  dispPush();
}

void runFeedbackMenu() {
  int sel = 0;
  // Start selection on current mode
  const FeedbackMode modes[4] = { FEEDBACK_OFF, FEEDBACK_QUIET, FEEDBACK_NORMAL, FEEDBACK_LOUD };
  for (int i = 0; i < 4; i++) {
    if (modes[i] == feedbackMode) { sel = i; break; }
  }

  dispFeedbackSettings(sel);

  while (true) {
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen

    if (btn1.isPressed()) {          // SCROLL DOWN
      sel = (sel + 1) % 4;
      dispFeedbackSettings(sel);
    }
    if (btn3.isPressed()) {          // SCROLL UP
      sel = (sel - 1 + 4) % 4;
      dispFeedbackSettings(sel);
    }
    if (btn4.isPressed()) {          // BACK
      return;
    }
    if (btn2.isPressed()) {          // SELECT — set active mode, stay in menu
      feedbackSetMode(modes[sel]);   // applies the mode immediately
      dispFeedbackSettings(sel);     // repaint so the ✓ moves to this card
      // Preview: play the confirm feedback in the just-chosen mode so the user
      // feels what they picked (silent for Off, haptic/beep per level).
      buzzerOK();
    }

    delay(10);
  }
}

// ── Device menu -> UI (11gn, 28 Nov 2026, Josh) ──────────────────────────────
// BRASS (the default): every grid's selected tile in the Favilla brass.
// COLOUR: each tile in its own colour, as before 11gn. The tick marks the one
// in use; ENTER picks and saves at once, BACK leaves.
// 11hu (2 Dec 2026, Josh): LIGHT MODE, a third row with its own tick. ENTER
// turns it on or off at once (the page itself is the preview) and saves it.
// Rows as every menu (uiListCard: 44 px rows at 44 + 48 n), the four-tile
// preview of the grid style under them.
static void dispUiColour(int sel){
  spr.fillSprite(C_BG);
  uiHeader("APPEARANCE", C_EB_BRASS);   // 16 Dec 2026: was "UI"
  static const char* const nm[4] = { "BRASS", "COLOUR", "TILE TINT", "LIGHT MODE" };
  static const char* const ds[4] = { "Every menu in Favilla brass", "Each tile in its own colour", "The chosen tile washed in colour", "Dark text on a light screen" };
  for(int i = 0; i < 4; i++){   // 16 Dec 2026: four rows (TILE TINT), 42 apart
    const int y = 36 + i * 42;
    uiListCard(12, y, 216, 40, i == sel, C_EB_BRASS, nm[i], ds[i], 24);
    const bool on = i < 2 ? i == (int)g_uiColour : i == 2 ? g_uiTint != 0 : g_uiLight != 0;
    if(on) fbkDrawCheck(210, y + 20, i == sel ? C_EB_BRASS : C_EB_GREY);
  }
  // A small preview of the four main menu colours in the picked style.
  { const uint16_t own[4] = { C_GREEN, C_PURPLE, C_EB_BRASS, C_BLUE };
    const int style = sel < 2 ? sel : g_uiColour;
    for(int k = 0; k < 4; k++){
      const uint16_t c = style == 1 ? own[k] : C_EB_BRASS;
      spr.drawRoundRect(72 + k * 26, 210, 20, 20, 4, c); if(g_uiTint) spr.fillRoundRect(75 + k * 26, 213, 14, 14, 3, ebMix(C_BG, c, 60)); } }
  dispPush();
}
void runUiColourMenu(){
  int sel = g_uiColour;
  dispUiColour(sel);
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    if(btn1.isPressed()){ sel = (sel + 1) % 4; dispUiColour(sel); }
    if(btn3.isPressed()){ sel = (sel + 3) % 4; dispUiColour(sel); }
    if(btn4.isPressed()) return;
    if(btn2.isPressed()){
      if(sel == 2){ g_uiTint = g_uiTint ? 0 : 1; uiColourSave(); }   // 16 Dec 2026
      else if(sel == 3){ g_uiLight = g_uiLight ? 0 : 1; uiLightSave(); uiLightApply(); }   // 11hu: at once, the page is the preview
      else if(g_uiColour != (uint8_t)sel){ g_uiColour = (uint8_t)sel; uiColourSave(); }
      dispUiColour(sel); buzzerOK();
    }
    delay(10);
  }
}

// ── Device menu -> Brightness (5 Oct 2026) ──────────────────────────────────
// Backlight level 1..10, applied LIVE so the screen itself is the preview:
// the lit ember as the swatch, the percentage, a 10-segment bar. btn1 = up,
// btn3 = down, BACK saves once if changed. Persists across sleep and reboot.
static void dispBrightness(){
  spr.fillSprite(C_BG);
  uiHeader("BRIGHTNESS", C_EB_BRASS);
  ebMarkSmall(96, 44, 8, 2);   // the lit ember as the swatch (48 px, same cell/gap as the PIN mark)
  fSet(F_TITLE); spr.setTextColor(C_EB_INK);
  char v[8]; snprintf(v, sizeof(v), "%d%%", blLevel * 10);
  fDrawCentre(v, 120, 112); fEnd();
  {
    int bx = 24, by = 160, seg = 18, gap = 2;
    for(int i = 0; i < 10; i++)
      spr.fillRoundRect(bx + i*(seg+gap), by, seg, 8, 2, (i < blLevel) ? C_EB_BRASS : C_EB_LINE);
  }
  fSet(F_SMALL); spr.setTextColor(C_EB_GREY);
  fDrawCentre(blLevel <= 3 ? "Lower levels extend battery" : "", 120, 184); fEnd();
  dispPush();
}
void runBrightnessMenu(){
  uint8_t entry = blLevel;
  dispBrightness();
  ledcWrite(TFT_BL_PIN, blTargetDuty());
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    if(btn1.isPressed()){ if(blLevel < 10){ blLevel++; ledcWrite(TFT_BL_PIN, blTargetDuty()); dispBrightness(); } }
    if(btn3.isPressed()){ if(blLevel > 1){  blLevel--; ledcWrite(TFT_BL_PIN, blTargetDuty()); dispBrightness(); } }
    if(btn4.isPressed()){ if(blLevel != entry) blSave(); return; }
    delay(10);
  }
}

// ── Device menu -> QR brightness ────────────────────────────────────────────
// Adjusts the whiteness of the light modules / quiet zone on every QR the
// device displays (C_QR_WHITE resolves through qrWhiteLevel). Live preview:
// a sample QR redraws at the new level on every step, so the user judges
// glare against the real thing. btn3 = brighter, btn1 = dimmer, btn4 = back
// (saves once, only if changed). No on-screen hints — matches the no-hints UI.
static void dispQrBrightness(){
  spr.fillSprite(C_BG);
  uiHeader("QR BRIGHTNESS", C_EB_BRASS);
  // Sample QR — static content, purely a swatch to judge brightness with.
  QRCode q; uint8_t qb[qrcode_getBufferSize(2)];
  if(qrcode_initText(&q,qb,2,ECC_LOW,"FAVILLA KEY")==0){
    int sc=5, dim=(int)q.size*sc;        // v2 = 25 modules -> 125 px
    int ox=(240-dim)/2, oy=42;
    int qm=sc*2;                         // quiet-zone margin, rounded card
    spr.fillRoundRect(ox-qm,oy-qm,dim+2*qm,dim+2*qm,qm,C_QR_WHITE);
    for(int y=0;y<(int)q.size;y++) for(int x=0;x<(int)q.size;x++)
      if(qrcode_getModule(&q,x,y)) spr.fillRect(ox+x*sc,oy+y*sc,sc,sc,C_QR_DARK);
  }
  // Level bar, motion-sensitivity style: 8 segments (levels 3..10), lit up to
  // the current level, numeric value on the right.
  {
    const int NSEG = QR_WHITE_LVL_MAX-QR_WHITE_LVL_MIN+1;
    int bx=24, by=204, seg=18, gap=2;
    for(int i=0;i<NSEG;i++){
      bool on = (QR_WHITE_LVL_MIN+i <= qrWhiteLevel);
      spr.fillRoundRect(bx + i*(seg+gap), by, seg, 8, 2, on?C_EB_BRASS:C_EB_LINE);
    }
    fSet(F_BODY); spr.setTextColor(C_EB_GREY);
    char b[8]; snprintf(b,sizeof(b),"%u",qrWhiteLevel);
    fDrawRight(b, 216, by-22); fEnd();
  }
  dispPush();
}
void runQrBrightnessMenu(){
  uint8_t entry=qrWhiteLevel;
  dispQrBrightness();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen
    if(btn1.isPressed()){          // upper button = brighter
      if(qrWhiteLevel<QR_WHITE_LVL_MAX){ qrWhiteLevel++; dispQrBrightness(); }
    }
    if(btn3.isPressed()){          // lower button = dimmer
      if(qrWhiteLevel>QR_WHITE_LVL_MIN){ qrWhiteLevel--; dispQrBrightness(); }
    }
    if(btn4.isPressed()){          // BACK — persist once, only if changed
      if(qrWhiteLevel!=entry) qrWhiteSave();
      return;
    }
    delay(10);
  }
}

// ── Device menu -> WiFi power ───────────────────────────────────────────────
// 8 levels, hard-capped at WIFI_TX_CAP_Q for RF-exposure compliance (see the
// WIFI_TX_CAP_Q block near qrWhiteSave). Live: applies on every step through
// wifiApplyTxPower() so the user can watch the link react against the real
// radio. Shows live RSSI when associated, so walking away from the router
// while this screen is open shows the actual cost of a lower level.
// btn3 = up, btn1 = down, btn4 = back (saves once, only if changed).
static void dispWifiPower(){
  spr.fillSprite(C_BG);
  uiHeader("WIFI POWER", C_EB_BRASS);

  // Large dBm readout — the value the user is actually choosing.
  fSet(F_TITLE); spr.setTextColor(C_EB_INK);
  char v[16]; snprintf(v,sizeof(v),"%.1f dBm", wifiTxDbm(wifiTxLevel));
  fDrawCentre(v, 120, 92); fEnd();

  // Sub-line. IMPORTANT: RSSI is the RX direction (how well WE hear the router)
  // and is NOT affected by this slider, which sets TX. Showing RSSI alone made
  // the screen look broken — the number sits at -80 no matter what you pick.
  // Label it explicitly as "rx" so the two directions can't be confused, and
  // show the mode when there's no station link to report.
  fSet(F_BODY); spr.setTextColor(C_EB_GREY);
  char r[28];
  if(WiFi.status()==WL_CONNECTED) snprintf(r,sizeof(r),"tx set / rx %d dBm",(int)WiFi.RSSI());
  else if(WiFi.getMode()==WIFI_AP || WiFi.getMode()==WIFI_AP_STA) snprintf(r,sizeof(r),"hotspot");
  else snprintf(r,sizeof(r),"radio idle");
  fDrawCentre(r, 120, 132); fEnd();

  // Level bar — same geometry as QR brightness / motion sensitivity.
  {
    const int NSEG = WIFI_TX_LVL_MAX-WIFI_TX_LVL_MIN+1;
    int bx=24, by=204, seg=18, gap=2;
    for(int i=0;i<NSEG;i++){
      bool on = (WIFI_TX_LVL_MIN+i <= wifiTxLevel);
      spr.fillRoundRect(bx + i*(seg+gap), by, seg, 8, 2, on?C_EB_BRASS:C_EB_LINE);
    }
    fSet(F_BODY); spr.setTextColor(C_EB_GREY);
    char b[8]; snprintf(b,sizeof(b),"%u",wifiTxLevel);
    fDrawRight(b, 216, by-22); fEnd();
  }
  dispPush();
}
void runWifiPowerMenu(){
  uint8_t entry=wifiTxLevel;
  dispWifiPower();
  uint32_t lastLive=millis();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen
    // This screen invites the user to LINGER (watching the live RSSI readout
    // while walking around), unlike the other slider menus which are in-and-out
    // in seconds. A blocking loop held that long trips the task WDT, so feed it
    // here the same way runDeviceMenu does.
    esp_task_wdt_reset();
    if(btn1.isPressed()){          // upper button = more power
      if(wifiTxLevel<WIFI_TX_LVL_MAX){ wifiTxLevel++; wifiApplyTxPower(); dispWifiPower(); }
    }
    if(btn3.isPressed()){          // lower button = less power
      if(wifiTxLevel>WIFI_TX_LVL_MIN){ wifiTxLevel--; wifiApplyTxPower(); dispWifiPower(); }
    }
    if(btn4.isPressed()){          // BACK — persist once, only if changed
      if(wifiTxLevel!=entry) wifiTxSave();
      return;
    }
    // Repaint on a 1s tick so the rx readout stays live. Note this tracks the
    // RX path only — it moves as you walk, not as you change the slider.
    if(millis()-lastLive>1000){ lastLive=millis(); dispWifiPower(); }
    delay(10);
  }
}

// ── Device menu -> Battery ──────────────────────────────────────────────────
// Live view of what the cell is doing. On KeyV4 the INA232 in the BATT+ lead
// gives current, so the page samples it directly at 4 Hz (independent of the
// 3 s battRead() throttle) and shows: the draw right now, a 54 s trace, the
// displayed % against the coulomb SOC, cell voltage against the IR-compensated
// Voc, the drain rate expressed the way you'd time it with a stopwatch
// ("1% per 1m45"), the runtime left at the session-average draw, and the mAh
// consumed since the page was opened (a bench integrator: open the page, do
// the thing, read the cost). Charging flips the sign, the colour and the
// "left" estimate to time-to-full. V3 boards (MAX17048, no current sense)
// get the voltage/percent rows and an honest "no current sensor" note.
// btn4 = back. No footer: the sparkline uses that room.
#define BATT_PG_N 108                        // 2 px per sample across a 216 px trace
static float    battPgTrace[BATT_PG_N];      // mA, ring
static int      battPgHead = 0, battPgCnt = 0;
static float    battPgSum = 0, battPgMin = 0, battPgMax = 0, battPgMah = 0;
static uint32_t battPgSamples = 0;
static float    battPgSmooth[8]; static int battPgSmN = 0;

static void battPgFmtDur(char* o, size_t n, float sec){
  if(sec < 0 || sec > 3600.0f*99) { snprintf(o, n, "--"); return; }
  int s = (int)(sec + 0.5f);
  if(s >= 3600) snprintf(o, n, "%dh%02dm", s/3600, (s%3600)/60);
  else if(s >= 60) snprintf(o, n, "%dm%02ds", s/60, s%60);
  else snprintf(o, n, "%ds", s);
}
static void battPgRow(int y, const char* k, const char* v, uint16_t vcol = C_FG){
  fSet(F_BODY); spr.setTextColor(C_MUTED); spr.drawString(k, 14, y); fEnd();
  fSet(F_MONO); spr.setTextColor(vcol); fDrawRight(v, 226, y); fEnd();
}
// 11cf (power, 21 Nov 2026): the Battery page's second view (ENTER): the last
// dark stretch, from the dark census. Rows are label left, value right in mono.
static void dispBatteryCensus(){
  spr.fillSprite(C_BG);
  uiHeader("DARK STRETCH", C_EB_BRASS);
  char a[40], c[24];
  if(!g_dk.ready){
    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    fDrawCentre("Nothing measured yet.", 120, 96);
    fDrawCentre("Let the screen go dark here", 120, 116);
    fDrawCentre("for a minute, then wake it.", 120, 132); fEnd();
    { const int k = pmHoldsText(a, sizeof a); battPgRow(176, "Holds now", a, k ? C_AMBER : C_FG); }   // 11ck
    fSet(F_SMALL); spr.setTextColor(C_DIM); fDrawCentre("ENTER: battery   BACK: leave", 120, 222); fEnd();
    dispPush(); return;
  }
  const uint32_t ms = g_dk.t1 - g_dk.t0; const double win = ms / 1000.0;
  int y = 33; const int P = 16;   // 11ck: room for "Holds now"; 11cn: 16, room for "Timers"
  { const int k = pmHoldsText(a, sizeof a); battPgRow(y, "Holds now", a, k ? C_AMBER : C_FG); y += P; }
  battPgFmtDur(c, sizeof c, (float)win); battPgRow(y, "Dark for", c); y += P;
  if(g_dk.mAN) snprintf(a, sizeof a, "%.1f mA", g_dk.mASum / g_dk.mAN); else snprintf(a, sizeof a, "page not open");
  battPgRow(y, "Average", a, g_dk.mAN ? C_FG : C_DIM); y += P;
  if(g_dk.pm){ snprintf(a, sizeof a, "%.0f%%  %.1f naps/s", 100.0 * g_dk.sleptS / win, g_dk.naps / win); battPgRow(y, "Asleep", a); }
  else battPgRow(y, "Asleep", "no light sleep", C_DIM);
  y += P;
  if(g_dk.pm && g_dk.wkN[0]){
    if(g_dk.wkN[1]) snprintf(a, sizeof a, "%s %.1f %s %.1f", g_dk.wk[0], g_dk.wkN[0] / win, g_dk.wk[1], g_dk.wkN[1] / win);
    else snprintf(a, sizeof a, "%s %.1f/s", g_dk.wk[0], g_dk.wkN[0] / win);
    battPgRow(y, "Woken by", a);
  } else battPgRow(y, "Woken by", "--", C_DIM);
  y += P;
  // Held by: up to three power locks, each with the share of the dark it was held.
  if(g_dk.pm && g_dk.nTop){
    for(int i = 0; i < g_dk.nTop; i++){
      snprintf(a, sizeof a, "%.12s %.0f%%", g_dk.top[i].n, g_dk.top[i].us / (win * 1e4));
      battPgRow(y, i == 0 ? "Held by" : "", a, g_dk.top[i].us > win * 5e5 ? C_AMBER : C_FG); y += P;
    }
  } else { battPgRow(y, "Held by", g_dk.pm ? "nothing" : "--", C_DIM); y += P; }
  if(g_dk.pm && g_dk.nBusy){ snprintf(a, sizeof a, "%.10s %.1f%%", g_dk.busy[0], g_dk.busyPct[0]); battPgRow(y, "Busiest", a); }
  else battPgRow(y, "Busiest", "--", C_DIM);
  y += P;
  // 11cn: the timers that fired most, per second
  if(g_dk.pm && g_dk.nTmr){
    if(g_dk.nTmr > 1) snprintf(a, sizeof a, "%.8s %.0f %.6s %.0f", g_dk.tmr[0], g_dk.tmrN[0] / win, g_dk.tmr[1], g_dk.tmrN[1] / win);   // 11co: shorter, it ran into the label
    else snprintf(a, sizeof a, "%.16s %.1f/s", g_dk.tmr[0], g_dk.tmrN[0] / win);
    battPgRow(y, "Timers", a);
  } else battPgRow(y, "Timers", g_dk.pm ? "none fired" : "--", C_DIM);
  y += P;
  { const double stopPct = 100.0 * (g_dk.g0Stop1 - g_dk.g0Stop0) / (double)ms;
    snprintf(a, sizeof a, "Stop %.0f%%  %lu wakes", stopPct, (unsigned long)(g_dk.g0Wk1 - g_dk.g0Wk0));
    battPgRow(y, "Signer", a, stopPct < 80 ? C_AMBER : C_FG); y += P; }
#ifdef FAVILLA_BLE_KBD
  // 11cs: with a phone connected, the link it agreed to replaces the Motion row
  if(blek::linkInfo(a, sizeof a)){ battPgRow(y, "Link now", a); y += P; }
  else
#endif
  {
#ifdef FAVILLA_BOARD_V4
  snprintf(a, sizeof a, "%.1f reads/s  %lu over", (g_dk.acD1 - g_dk.acD0) / win, (unsigned long)(g_dk.acO1 - g_dk.acO0));
  battPgRow(y, "Motion", a); y += P;
#endif
  }
  fSet(F_SMALL); spr.setTextColor(C_DIM); fDrawCentre("ENTER: battery   BACK: leave", 120, 222); fEnd();
  dispPush();
}
static void dispBatteryPage(){
  spr.fillSprite(C_BG);
  uiHeader("BATTERY", C_EB_BRASS);
  char a[40], b[32], c[24], d[24];
#ifdef FAVILLA_BOARD_V4
  if(!ina.ok){
    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    fDrawCentre("INA232 not responding", 120, 100);
    fDrawCentre("no battery readings", 120, 118); fEnd();
    dispPush(); return;
  }
  // 2 s smoothed value for the big number, so it reads rather than flickers.
  float now_mA = 0; { int n = battPgSmN < 8 ? battPgSmN : 8; for(int i=0;i<n;i++) now_mA += battPgSmooth[i]; if(n) now_mA /= n; }
  float avg_mA = battPgSamples ? battPgSum / (float)battPgSamples : 0;
  bool chg = now_mA < -10.0f;
  uint16_t col = chg ? C_AMBER : C_GREEN;
  // Big readout: signed mA, then what it means.
  fSet(F_TITLE); spr.setTextColor(col);
  snprintf(a, sizeof a, "%.0f mA", fabsf(now_mA));
  fDrawCentre(a, 120, 36); fEnd();
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  if(battFull)      snprintf(b, sizeof b, "full   avg %.0f mA", fabsf(avg_mA));
  else if(chg)      snprintf(b, sizeof b, "charging   avg %.0f mA", fabsf(avg_mA));
  else              snprintf(b, sizeof b, "draw   avg %.0f mA", avg_mA);
  fDrawCentre(b, 120, 66); fEnd();
  // Trace: last 54 s of current, newest on the right, zero line if it crosses.
  {
    const int tx = 12, ty = 86, tw = 216, th = 40;
    uiPanel(tx, ty, tw, th, C_PANEL, C_BORDER2);
    float lo = 0, hi = 20;
    for(int i=0;i<battPgCnt;i++){ float v = battPgTrace[i]; if(v<lo) lo=v; if(v>hi) hi=v; }
    float span = hi - lo; if(span < 1) span = 1;
    int y0 = ty + th - 3 - (int)((0 - lo) / span * (th - 6));
    if(lo < 0) spr.drawFastHLine(tx+1, y0, tw-2, C_BORDER2);
    int px = -1, py = -1;
    for(int i=0;i<battPgCnt;i++){
      int idx = (battPgHead - battPgCnt + i + BATT_PG_N) % BATT_PG_N;
      float v = battPgTrace[idx];
      int x = tx + tw - 2 - (battPgCnt - 1 - i) * 2;
      int y = ty + th - 3 - (int)((v - lo) / span * (th - 6));
      if(px >= 0) spr.drawLine(px, py, x, y, v < -10.0f ? C_AMBER : C_GREEN);
      px = x; py = y;
    }
    fSet(F_SMALL); spr.setTextColor(C_DIM);
    snprintf(c, sizeof c, "%.0f", hi); spr.drawString(c, tx+3, ty+2);
    fEnd();
    // Bench aid: the tap engine is armed while this page is open, so the
    // double-tap gesture can be tuned with serial attached (USB blocks the
    // hotspot from parking, which is the only other time it is armed).
    if(accel.tapArmed && accel.tapLastMs && millis() - accel.tapLastMs < 1500){
      bool dbl = accel.tapLastSrc & 0x10;
      fSet(F_HEAD_SM); spr.setTextColor(dbl ? C_GREEN : C_AMBER);
      fDrawRight(dbl ? "DOUBLE TAP" : "TAP", tx+tw-4, ty+2); fEnd();
    }
  }
  // Rows.
  int y = 132; const int P = 15;   // 2 Oct 2026: 7 rows must fit above y=240 (the 7th was drawn off-screen at 17 px)
  snprintf(a, sizeof a, "%d%%  soc %.1f", battPercent, battSocC < 0 ? (float)battPercent : battSocC);
  battPgRow(y, "Level", a); y += P;
  snprintf(a, sizeof a, "%.3f V  oc %.3f", battVoltage, battVoltage + battAmps * INA_R_INT_OHMS);
  battPgRow(y, "Cell", a); y += P;
  // Rate: seconds per 1% at the session-average draw (5 mAh per % on 500 mAh).
  if(avg_mA > 1.0f){
    battPgFmtDur(c, sizeof c, 3600.0f * (BATT_CAP_MAH / 100.0f) / avg_mA);
    snprintf(a, sizeof a, "1%% per %s", c);
  } else if(avg_mA < -1.0f){
    battPgFmtDur(c, sizeof c, 3600.0f * (BATT_CAP_MAH / 100.0f) / (-avg_mA * BATT_CHG_EFF));
    snprintf(a, sizeof a, "+1%% per %s", c);
  } else snprintf(a, sizeof a, "--");
  battPgRow(y, "Rate", a); y += P;
  {
    float soc = battSocC < 0 ? (float)battPercent : battSocC;
    if(avg_mA > 1.0f){
      battPgFmtDur(c, sizeof c, soc / 100.0f * BATT_CAP_MAH / avg_mA * 3600.0f);
      snprintf(a, sizeof a, "%s at %.0f mA", c, avg_mA);
      battPgRow(y, "Left", a, soc < 15 ? C_RED : C_FG);
    } else if(avg_mA < -1.0f && !battFull){
      battPgFmtDur(c, sizeof c, (100.0f - soc) / 100.0f * BATT_CAP_MAH / (-avg_mA * BATT_CHG_EFF) * 3600.0f);
      snprintf(a, sizeof a, "%s to full", c);
      battPgRow(y, "Left", a, C_AMBER);
    } else battPgRow(y, "Left", battFull ? "full" : "--");
    y += P;
  }
  battPgFmtDur(d, sizeof d, (millis() - g_battPgOpenedMs) / 1000.0f);   // 11cf: samples are no longer 0.25 s apart in the dark
  snprintf(a, sizeof a, "%.1f mAh  %s", battPgMah, d);
  battPgRow(y, "Used here", a); y += P;
  snprintf(a, sizeof a, "%.0f / %.0f mA", battPgMin, battPgMax);
  battPgRow(y, "Min / max", a); y += P;
  // 2 Oct 2026 (bench): radio + sleep state at a glance.
  //   PM  = automatic light sleep configured (PM build) / "off" on the stock build
  //   lk  = no-light-sleep lock depth (USB power / boot grace / camera) - must be 0 to sleep
  //   ps  = WiFi driver power-save: MIN = modem sleep (good), NONE = radio pinned awake
  //   wl  = WiFi.status() (3 = connected)   cpu = MHz
  { wifi_ps_type_t dps = WIFI_PS_NONE; esp_wifi_get_ps(&dps);
    extern bool g_usbHold; extern char g_usbHoldWhy[4];
    snprintf(a, sizeof a, "PM %s lk%d%s%s %s wl%d %uM",   // 11cl: "ps" label dropped for the hold reasons
               // 11ch: "c" = the camera's hold; 11cj: "u" = USB or the first 60 s
             pmLightSleepIsActive() ? "on" : "off", (int)pmManualHold, g_camHold ? "c" : "", g_usbHold ? (g_usbHoldWhy[0] ? g_usbHoldWhy : "u") : "",
             dps==WIFI_PS_NONE ? "NONE" : dps==WIFI_PS_MIN_MODEM ? "MIN" : "MAX",
             (int)WiFi.status(), (unsigned)getCpuFrequencyMhz()); }
  battPgRow(y, "Sleep", a);
#else
  (void)b; (void)c; (void)d;
  fSet(F_TITLE); spr.setTextColor(C_GREEN);
  snprintf(a, sizeof a, "%d%%", battPercent); fDrawCentre(a, 120, 44); fEnd();
  fSet(F_BODY); spr.setTextColor(C_MUTED);
  fDrawCentre("no current sensor on this board", 120, 78); fEnd();
  int y = 120; const int P = 17;
  snprintf(a, sizeof a, "%.3f V", battVoltage);
  battPgRow(y, "Cell", a); y += P;
  battPgRow(y, "Charging", batteryCharging() ? "yes" : "no");
#endif
  dispPush();
}
void runBatteryPage(){
  battPgHead = battPgCnt = 0; battPgSum = battPgMah = 0; battPgSamples = 0; battPgSmN = 0;
  battPgMin = 1e9f; battPgMax = -1e9f;
  uint32_t lastSample = 0, lastPaint = 0; (void)lastSample;
  bool census = false;            // 11cf: ENTER flips to the dark census view
  g_battPgOpenedMs = millis();
  bool wasDark = dimActive;
  g_battPgOpen = true;            // 11cf: this page owns the gauge's mode while open
#ifdef FAVILLA_BOARD_V4
  ina.setMode(INA232_CONFIG_RUN);
#endif
  dispBatteryPage();
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
  bool tapWasArmed = accel.tapArmed;
  if(!tapWasArmed) accel.tapArm();     // bench aid, see dispBatteryPage()
#endif
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    // (2 Oct 2026 bench-only "never dim here" guard removed - the page dims like
    // any other, so the trace can show the real dimmed floor.)
    tickStatusBarInMenu(false);   // keeps battRead()/motion-lock/API ticks alive; no footer
    esp_task_wdt_reset(); if(wsStarted){ webSocket.loop(); webSocket2.loop(); nip46ReplyPump();}
    if(btn4.isPressed()){
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
      if(!tapWasArmed) accel.tapDisarm();
#endif
      g_battPgOpen = false; inaDarkMode(dimActive);   // 11cf: back to the screen's own gauge mode
#ifdef FAVILLA_BOARD_V4
      if(!dimActive) ina.setMode(INA232_CONFIG_RUN);
#endif
      return;
    }
    if(btn2.isPressed()){ census = !census; if(census) dispBatteryCensus(); else dispBatteryPage(); lastPaint = millis(); }   // 11cf
    uint32_t now = millis();
#ifdef FAVILLA_BOARD_V4
    // 11cf: dark, the gauge averages ~2.15 s per reading (see INA232_CONFIG_LONGAVG),
    // so the trace and the dark census show the true floor, radio bursts included.
    if(dimActive != wasDark){ wasDark = dimActive; ina.setMode(dimActive ? INA232_CONFIG_LONGAVG : INA232_CONFIG_RUN); lastSample = now; if(!dimActive){ if(census) dispBatteryCensus(); else dispBatteryPage(); lastPaint = now; } }
#endif
#if defined(FAVILLA_BOARD_V4) && FAVILLA_TAP_WAKE
    if(accel.tapPollDouble()) dispBatteryPage();   // repaint at once so the flash is visible
#endif
#ifdef FAVILLA_BOARD_V4
    if(ina.ok && now - lastSample >= (dimActive ? 2150UL : 250UL)){   // 11cf: one long-average reading per window in the dark
      const float dtS = lastSample ? (now - lastSample) / 1000.0f : 0.25f;
      lastSample = now;
      if(ina.read()){
        float mA = ina.amps * 1000.0f;
        battPgSmooth[battPgSmN % 8] = mA; battPgSmN++;
        battPgSum += mA; battPgSamples++;
        battPgMah += mA * (dtS / 3600.0f);            // discharge positive, charge negative (11cf: by the real interval)
        if(dimActive && g_dk.on){ g_dk.mASum += mA; g_dk.mAN++; }   // 11cf: the dark census's average
        if(mA < battPgMin) battPgMin = mA;
        if(mA > battPgMax) battPgMax = mA;
        if(battPgSamples % 2 == 0){                     // trace at 2 Hz = 54 s across
          battPgTrace[battPgHead] = mA; battPgHead = (battPgHead + 1) % BATT_PG_N;
          if(battPgCnt < BATT_PG_N) battPgCnt++;
        }
      }
    }
#endif
    // Dimmed: panel is asleep, so skip the 2 Hz repaint (SPI into a dark GRAM
    // costs CPU time = fewer naps) and yield longer. Sampling above continues at
    // 4 Hz so Min/max/avg/trace measure the real dimmed floor, same as any page.
    if(dimActive){ vTaskDelay(pdMS_TO_TICKS(200)); continue; }   // 4 Hz INA sample above still runs each pass
    if(now - lastPaint >= 500){ lastPaint = now; if(census) dispBatteryCensus(); else dispBatteryPage(); }
    delay(10);
  }
}

#ifdef FAVILLA_RF_TEST
// ── Device menu -> RF test (20 Oct 2026, built for the EMC lab) ─────────────
// Continuous modulated transmit on a fixed channel and data rate at the
// PRODUCTION power cap, through the production radio path: the normal Wi-Fi
// driver, the same esp_wifi_set_max_tx_power() cap that wifiApplyTxPower()
// enforces, raw 802.11 frames pushed through esp_wifi_80211_tx() back to back.
// No certification-mode PHY build, so the transmitter the lab measures is the
// one that ships. A receive-only mode (promiscuous on the channel) covers the
// receiver spurious test. Leaving the page restarts the KEY: the network state
// machine has been bypassed and a clean boot is the only honest way back.
//
// Lab notes: production firmware limits transmit power to WIFI_TX_CAP_Q/4 dBm
// (8.5 dBm) on every radio start; this page applies the same cap. Frames are
// 1064 bytes with a pseudo-random payload. At 1 Mbps that is ~9 ms on air per
// frame, so the duty cycle is close to 100 %; at MCS7 the frame is ~0.2 ms and
// inter-frame spacing brings the duty cycle to roughly 50 %.
//
// BLE (15 Nov 2026, favilla_key_fido_rftest only): three rows run the
// controller's LE transmitter test (HCI LE Enhanced Transmitter Test) on one
// fixed channel, low 2402 / mid 2440 / high 2480 MHz (BLE channels 0, 19, 39),
// 1M PHY, 255-byte PRBS9 payload, at +9 dBm (set and read back). The test
// sends a packet every 2.5 ms; a 255-byte packet is on air for 2.12 ms, so the
// duty cycle is about 85 %, which is as continuous as the controller allows.
// Wi-Fi is stopped while a BLE row runs, so the coexistence scheduler gives
// the radio to Bluetooth alone.
static const uint8_t rfChans[] = {1, 6, 11, 13};
struct RfMode { const char* name; wifi_phy_rate_t rate; };
static const RfMode rfModes[] = {
  {"11b 1 Mbps",  WIFI_PHY_RATE_1M_L},
  {"11g 6 Mbps",  WIFI_PHY_RATE_6M},
  {"11g 54 Mbps", WIFI_PHY_RATE_54M},
  {"11n MCS0",    WIFI_PHY_RATE_MCS0_LGI},
  {"11n MCS7",    WIFI_PHY_RATE_MCS7_LGI},
};
enum { RF_IDLE = 0, RF_TX, RF_RX, RF_BLE };
#ifdef FAVILLA_BLE_KBD
static const uint16_t rfBleMhz[] = {2402, 2440, 2480};
static int  rfBleI = 0;              // which row is running
static bool rfBleRx = false;         // 11fy: the row is a receiver test (no transmission)
static int  rfBleDbm = -99;          // read back at the start
static bool rfWifiStopped = false;
// Bluetooth up for the lab pages. In a NOSTR Wi-Fi life that needs one restart
// (see g_rfBtKept); asks first, never restarts on its own.
static bool rfBtEnsure(){
  if(blek::s_up){ blek::rfPowerSet(); return true; }
  if(!g_rfBtKept && !g_btLife){
    static const char* n[] = {"Cancel", "Restart"};
    static const char* d[] = {"Back to the page", "Bluetooth ready next start"};
    if(ebCardChoice("BLUETOOTH", n, d, 2, C_EB_BRASS, 1) == 1){
      rfBtFlagSet(true);
      LOG_NET("[RFTEST] restart to keep Bluetooth memory for the lab pages\n");
      delay(100); ESP.restart();
    }
    return false;
  }
  // 11ga (bench 27 Nov): with the hotspot and its web server up, the largest
  // internal block was 12 KB and the controller init hit the interrupt
  // watchdog. Refuse with a message rather than crash.
  { const size_t big = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if(big < 40000){
      LOG_NET("[RFTEST] Bluetooth not started: largest internal block %u B with Wi-Fi up (needs 40000)\n", (unsigned)big);
      dispError("Not enough memory for Bluetooth with Wi-Fi on. Choose LAB MODE > BLUETOOTH.");
      errorPause();
      return false;
    } }
  spr.fillSprite(C_BG); uiHeader("BLUETOOTH", C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_EB_INK); fDrawCentre("Starting Bluetooth", 120, 110); fEnd(); dispPush();
  blek::startAsync();
  for(uint32_t t0 = millis(); !blek::s_up && millis() - t0 < 15000; ){ esp_task_wdt_reset(); if(g_btCrumbs.stage == 99) break; delay(50); }
  LOG_NET("[RFTEST] Bluetooth %s\n", blek::s_up ? "up" : "did not start");
  return blek::s_up;
}
// 11hg (lab, 30 Nov 2026, issue #105): BLE LOW said ON, the analyser saw
// nothing, while mode F's advertising showed on all three channels. NimBLE's
// ble_gap_dtm_* send the LE test commands WITHOUT waiting for the controller's
// answer (ble_hs_hci_cmd_tx_no_rsp), so "rc 0" only meant "queued": a refusal
// (most likely Command Disallowed, the link layer not idle) was never seen.
// Now each command waits for the controller's status, advertising is stopped
// with the host call and confirmed off, the KEY's own advertising restarts
// (screen dim/wake, the 30 s step) are held while a test runs, the enhanced
// (v2) command falls back to the original (v1, 37 B), and the page says ON
// only when the controller accepted. A refusal is shown with its code.
// 11hi (30 Nov 2026, #105): 11hg sent these with ble_hs_hci_cmd_tx and waited
// for the answer, but ESP's NimBLE hands the answer to every LE test command
// to the GAP event listeners (BLE_GAP_EVENT_TEST_UPDATE), not to the waiting
// command. The wait ran out after 2 s, NimBLE reset the host, and every test
// command after it was turned away as "not synced" (rc 22). Now the stock
// ble_gap_dtm_* calls send them and a GAP listener catches the controller's
// status. Test End's packet count comes up through NimBLE as its low 8 bits
// only (it reads one byte), so the receive count shows "heard" vs "none".
static struct ble_gap_event_listener rfDtmL;
static bool rfDtmLOn = false;
static volatile int rfDtmSt = -1, rfDtmEvt = -1;
static volatile uint16_t rfDtmPkts = 0;
static int rfDtmCb(struct ble_gap_event* e, void*){
  if(e->type == BLE_GAP_EVENT_TEST_UPDATE){ rfDtmPkts = e->dtm_state.num_pkt; rfDtmEvt = e->dtm_state.update_evt; rfDtmSt = e->dtm_state.status; }
  return 0;
}
static void rfDtmArm(){
  if(!rfDtmLOn){ ble_gap_event_listener_register(&rfDtmL, rfDtmCb, nullptr); rfDtmLOn = true; }
  rfDtmSt = -1; rfDtmEvt = -1;
}
// The controller's status for the command just sent: 0 accepted, 0x01-0xFF its
// HCI error, 0x1000 + rc when NimBLE would not send it, -1 when no answer came.
static int rfDtmWait(int rc, int want){
  if(rc != 0) return 0x1000 + rc;
  for(int k = 0; k < 100; k++){ if(rfDtmSt >= 0 && rfDtmEvt == want) return rfDtmSt; delay(5); }
  return -1;
}
// 11hk (#105): 11hj still got 0x0C with advertising, scan and links all off in
// the host's view. Two further steps, each only when the controller says 0x0C:
// first switch advertising and scanning off at the controller directly (in case
// the controller's state and the host's differ), then an HCI Reset, which puts
// the controller in standby whatever it was doing. After a reset the host's
// picture is stale, so Bluetooth only works again after a restart (leaving the
// page restarts the KEY already). These commands are not LE test commands, so
// their answers do come back to the waiting call.
extern "C" int ble_hs_hci_cmd_tx(uint16_t opcode, const void* cmd, uint8_t cmd_len, void* rsp, uint8_t rsp_len);
static bool rfCtrlWasReset = false;
static int rfCtrlRaw(uint16_t op, const uint8_t* cp, uint8_t n){ return ble_hs_hci_cmd_tx(op, cp, n, nullptr, 0); }
static void rfCtrlQuiet(){
  const uint8_t off = 0; const uint8_t scanOff[2] = {0, 0};
  const int a = rfCtrlRaw(0x200A, &off, 1);      // LE Set Advertising Enable: off
  const int b = rfCtrlRaw(0x200C, scanOff, 2);   // LE Set Scan Enable: off
  LOG_NET("[RFTEST] controller told directly: advertising off (rc 0x%X), scan off (rc 0x%X)\n", a, b);
}
static void rfCtrlReset(){
  const int rc = rfCtrlRaw(0x0C03, nullptr, 0);  // HCI Reset
  rfCtrlWasReset = (rc == 0);
  LOG_NET("[RFTEST] controller reset (rc 0x%X)%s\n", rc, rc == 0 ? ": Bluetooth comes back when the KEY restarts" : "");
  blek::rfPowerSet();
}
static char rfBleHow[32] = "";
// LE Test End: also returns the packets the receiver test heard (low 8 bits).
static int rfBleEnd(uint16_t* pkts = nullptr){
  rfDtmArm(); rfDtmPkts = 0;
  const int st = rfDtmWait(ble_gap_dtm_stop(), BLE_GAP_DTM_END_EVT);
  if(pkts) *pkts = rfDtmPkts;
  return st;
}
// 11hj (#105): 11hi's answer was 0x0C, Command Disallowed: the link layer was
// not idle with advertising off. In the NOSTR Bluetooth life the paired iPhone
// is usually connected (the app channel), and a connection keeps the link layer
// busy. The phone's links are now closed and any scan cancelled; advertising
// stays off (restarts held), so the phone cannot come back until the test ends.
extern "C" void ble_gap_conn_foreach_handle(int (*cb)(uint16_t, void*), void* arg);
struct RfConns { uint16_t h[8]; int n; };
static int rfConnCb(uint16_t h, void* a){ RfConns* c = (RfConns*)a; if(c->n < 8) c->h[c->n++] = h; return 0; }
static int rfConnList(RfConns& c){ c.n = 0; ble_gap_conn_foreach_handle(rfConnCb, &c); return c.n; }
// The link layer idle: advertising off (host call, then confirmed), no scan,
// no connections, any earlier test ended.
static bool rfBleIdle(){
  blek::rfDtm(true);
  BLEDevice::getAdvertising()->stop();
  ble_gap_adv_stop();
  if(ble_gap_disc_active()) ble_gap_disc_cancel();
  RfConns c;
  const int had = rfConnList(c);
  for(int k = 0; k < c.n; k++) ble_gap_terminate(c.h[k], BLE_ERR_REM_USER_CONN_TERM);
  for(int k = 0; k < 300 && (ble_gap_adv_active() || ble_gap_disc_active() || rfConnList(c) > 0); k++) delay(10);
  rfBleEnd();
  const int left = rfConnList(c);
  LOG_NET("[RFTEST] link layer: advertising %s, scan %s, links %d closed, %d left\n",
          ble_gap_adv_active() ? "ON" : "off", ble_gap_disc_active() ? "ON" : "off", had, left);
  if(ble_gap_adv_active() || ble_gap_disc_active() || left > 0){ LOG_NET("[RFTEST] the link layer would not go idle: LE test not started\n"); return false; }
  return true;
}
static void rfBleRefused(const char* what, int st){
  char why[40];
  if(st == -1) strlcpy(why, "no answer", sizeof why);
  else if(st == -2) strlcpy(why, "Bluetooth would not go idle", sizeof why);
  else if(st >= 0x1000) snprintf(why, sizeof why, "not sent, NimBLE rc %d", st - 0x1000);
  else snprintf(why, sizeof why, "HCI status 0x%02X", st);
  LOG_NET("[RFTEST] %s refused (%s)\n", what, why);
  char m[112]; snprintf(m, sizeof m, "The Bluetooth chip refused the %s (%s). Send the serial log.", what, why);
  dispError(m); errorPause();
  blek::rfDtm(false);
}
static void rfBleStop(){
  uint16_t n = 0;
  int rc = rfBleEnd(&n);
  if(rfBleRx) LOG_NET("[RFTEST] BLE test stop (status %d): test packets heard, low 8 bits %u (%s)\n", rc, (unsigned)n, n ? "HEARD" : "0: none, or a multiple of 256");
  else LOG_NET("[RFTEST] BLE test stop (status %d)\n", rc);
  // 11hm (#105): after a controller reset the host's picture is stale, and the
  // advertising watchdog then "restarted" advertising every 2 s for nothing (bench
  // 1 Dec: 40 times in two minutes). Advertising stays held until the KEY restarts,
  // which leaving the page does.
  if(!rfCtrlWasReset) blek::rfDtm(false);
}
static bool rfBleStart(int i){
  if(!rfBtEnsure()) return false;
  if(!rfWifiStopped){ esp_wifi_stop(); rfWifiStopped = true; }
  if(!rfBleIdle()){ rfBleRefused("transmit test", -2); return false; }
  blek::rfPowerSet();
  rfBleDbm = blek::rfPowerDbm();
  const uint8_t ch = (uint8_t)((rfBleMhz[i] - 2402) / 2);
  int rc = -1;
  for(int pass = 0; pass < 3; pass++){
    if(pass == 1) rfCtrlQuiet();
    if(pass == 2) rfCtrlReset();
    rfDtmArm();
    rc = rfDtmWait(ble_gap_dtm_enh_tx_start(ch, 255, 0x00 /* PRBS9 */, 0x01 /* 1M PHY */), BLE_GAP_DTM_TX_START_EVT);
    strlcpy(rfBleHow, "LE test  PRBS9  255 B  1M PHY", sizeof rfBleHow);
    if(rc != 0){
      LOG_NET("[RFTEST] BLE TX v2 (255 B) refused (status %d): trying the original command, 37 B\n", rc);
      rfDtmArm();
      rc = rfDtmWait(ble_gap_dtm_tx_start(ch, 37, 0x00 /* PRBS9 */), BLE_GAP_DTM_TX_START_EVT);
      strlcpy(rfBleHow, "LE test  PRBS9  37 B  1M", sizeof rfBleHow);
    }
    if(rc != 0x0C) break;   // only Command Disallowed is worth the next step
  }
  LOG_NET("[RFTEST] BLE TX %u MHz (channel %u) %s, %+d dBm: controller status %d (0 = transmitting)\n", rfBleMhz[i], ch, rfBleHow, rfBleDbm, rc);
  if(rc != 0){ rfBleRefused("transmit test", rc); return false; }
  rfBleI = i; rfBleRx = false;
  return true;
}
// 11fy (26 Nov 2026, AS/NZS 4268 receiver spurious emissions): the controller's
// LE receiver test on one fixed channel, 1M PHY, standard modulation index. The
// radio listens continuously and transmits nothing. Wi-Fi is stopped as for TX.
static bool rfBleStartRx(int i){
  if(!rfBtEnsure()) return false;
  if(!rfWifiStopped){ esp_wifi_stop(); rfWifiStopped = true; }
  if(!rfBleIdle()){ rfBleRefused("receive test", -2); return false; }
  const uint8_t ch = (uint8_t)((rfBleMhz[i] - 2402) / 2);
  int rc = -1;
  for(int pass = 0; pass < 3; pass++){
    if(pass == 1) rfCtrlQuiet();
    if(pass == 2) rfCtrlReset();
    rfDtmArm();
    rc = rfDtmWait(ble_gap_dtm_enh_rx_start(ch, 0x00 /* standard modulation index */, 0x01 /* 1M PHY */), BLE_GAP_DTM_RX_START_EVT);
    if(rc != 0){ LOG_NET("[RFTEST] BLE RX v2 refused (status %d): trying the original command\n", rc); rfDtmArm(); rc = rfDtmWait(ble_gap_dtm_rx_start(ch), BLE_GAP_DTM_RX_START_EVT); }
    if(rc != 0x0C) break;
  }
  LOG_NET("[RFTEST] BLE RX %u MHz (channel %u) 1M PHY, receive only: controller status %d (0 = listening)\n", rfBleMhz[i], ch, rc);
  if(rc != 0){ rfBleRefused("receive test", rc); return false; }
  rfBleI = i; rfBleRx = true;
  return true;
}
static void rfWifiBack(){ if(rfWifiStopped){ esp_wifi_start(); delay(200); esp_wifi_set_max_tx_power(WIFI_TX_CAP_Q); rfWifiStopped = false; } }
#endif
static volatile uint32_t rfRxCount = 0;
static uint32_t rfTxCount = 0, rfTxErr = 0;
static uint8_t  rfFrame[1100]; static size_t rfFrameLen = 0;
static void rfRxCb(void* buf, wifi_promiscuous_pkt_type_t t){ (void)buf; (void)t; rfRxCount++; }
static void rfBuildFrame(){
  uint8_t mac[6] = {0}; esp_wifi_get_mac(WIFI_IF_STA, mac);
  size_t n = 0;
  rfFrame[n++] = 0x40; rfFrame[n++] = 0x00;          // probe request
  rfFrame[n++] = 0;    rfFrame[n++] = 0;             // duration
  memset(rfFrame + n, 0xff, 6); n += 6;              // DA: broadcast
  memcpy(rfFrame + n, mac,  6); n += 6;              // SA: our MAC
  memset(rfFrame + n, 0xff, 6); n += 6;              // BSSID: wildcard
  rfFrame[n++] = 0; rfFrame[n++] = 0;                // sequence (driver fills)
  rfFrame[n++] = 0x00; rfFrame[n++] = 0x00;          // SSID IE: wildcard
  static const uint8_t rates[] = {0x01,0x08,0x82,0x84,0x8b,0x96,0x0c,0x12,0x18,0x24};
  memcpy(rfFrame + n, rates, sizeof rates); n += sizeof rates;
  // Vendor IEs carrying a pseudo-random payload, so the spectrum is that of
  // data rather than a repeating pattern. 4 x 257 B brings the frame to 1064 B ([RFTEST] entered prints it).
  uint32_t x = 0x9E3779B9;
  while(n + 2 + 255 <= sizeof(rfFrame)){
    rfFrame[n++] = 0xdd; rfFrame[n++] = 255;
    for(int i = 0; i < 255; i++){ x ^= x << 13; x ^= x >> 17; x ^= x << 5; rfFrame[n++] = (uint8_t)x; }
  }
  rfFrameLen = n;
}
// 11hh (lab, 30 Nov 2026): the lab's Ch6 scan showed bursts around 2412 MHz
// (channel 1's centre), not a solid block at 2437. The set result was never
// checked, so a refused set left the radio on channel 1 unseen. Now the set is
// checked and read back; the page and the log show the channel the radio reports.
static uint8_t rfChNow = 0;
static void rfApplyChannel(uint8_t ch){
  const esp_err_t e = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  uint8_t pri = 0; wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
  esp_wifi_get_channel(&pri, &sec);
  rfChNow = pri;
  if(e != ESP_OK || pri != ch) LOG_NET("[RFTEST] channel %u asked, radio reports %u (%s)\n", ch, pri, esp_err_to_name(e));
}
#ifdef FAVILLA_BLE_KBD
// 11hh: with Bluetooth up in this life (a BLE row was used), its advertising
// shares the radio with the Wi-Fi rows, so the coexistence scheduler cuts the
// Wi-Fi test into bursts and adds Bluetooth to a Wi-Fi receive scan. Advertising
// is stopped and its restarts held while a Wi-Fi row runs.
static void rfBtQuiet(){
  if(!blek::s_up) return;
  const bool ok = rfBleIdle();
  LOG_NET("[RFTEST] Bluetooth advertising %s for the Wi-Fi rows\n", ok ? "stopped" : "would NOT stop");
}
#endif
static void rfStop(int& state){
  if(state == RF_RX){ esp_wifi_set_promiscuous(false); }
#ifdef FAVILLA_BLE_KBD
  if(state == RF_BLE){ rfBleStop(); }
#endif
  state = RF_IDLE;
}
static void rfStartTx(int& state, uint8_t ch, const RfMode& m){
  rfStop(state);
#ifdef FAVILLA_BLE_KBD
  rfWifiBack();
  rfBtQuiet();
#endif
  rfApplyChannel(ch);
  esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
  esp_wifi_config_80211_tx_rate(WIFI_IF_STA, m.rate);
  esp_wifi_set_max_tx_power(WIFI_TX_CAP_Q);        // the production cap, not the user slider
  rfTxCount = 0; rfTxErr = 0;
  state = RF_TX;
}
static void rfStartRx(int& state, uint8_t ch){
  rfStop(state);
#ifdef FAVILLA_BLE_KBD
  rfWifiBack();
  rfBtQuiet();
#endif
  rfApplyChannel(ch);
  rfRxCount = 0;
  esp_wifi_set_promiscuous_rx_cb(rfRxCb);
  esp_wifi_set_promiscuous(true);
  rfApplyChannel(ch);                                // promiscuous start can reset it
  state = RF_RX;
}
// Transmit back to back for `ms`; the driver blocks when its queue is full,
// so this is as close to continuous as the MAC allows (DIFS + backoff only).
static void rfTxBurst(uint32_t ms){
  uint32_t t0 = millis();
  while(millis() - t0 < ms){
    esp_err_t e = esp_wifi_80211_tx(WIFI_IF_STA, rfFrame, rfFrameLen, true);
    if(e == ESP_OK) rfTxCount++; else { rfTxErr++; delay(1); }
  }
}
// Rows: Wi-Fi CHANNEL, MODE, TRANSMIT, RECEIVE, then (Bluetooth builds) BLE
// LOW, MID, HIGH, then STOP. Five show at once; the window follows the
// selection, same card size and type as before.
#ifdef FAVILLA_BLE_KBD
static const int RF_ROWS = 11, RF_ROW_STOP = 10;   // 11fy: + BLE RX LOW / MID / HIGH
static const char* const rfRows[RF_ROWS] = {"CHANNEL", "MODE", "TRANSMIT", "RECEIVE", "BLE LOW", "BLE MID", "BLE HIGH", "BLE RX LOW", "BLE RX MID", "BLE RX HIGH", "STOP"};
#else
static const int RF_ROWS = 5, RF_ROW_STOP = 4;
static const char* const rfRows[RF_ROWS] = {"CHANNEL", "MODE", "TRANSMIT", "RECEIVE", "STOP"};
#endif
static void dispRfTest(int sel, int state, int chI, int modeI){
  spr.fillSprite(C_BG);
  uiHeader("RF TEST", C_EB_BRASS);
  char v[24];
  const int top = sel < 5 ? 0 : sel - 4;
  for(int r = 0; r < 5 && top + r < RF_ROWS; r++){
    const int i = top + r;
    int y = 38 + r * 35;
    uint16_t bg = uiListCard(12, y, 216, 31, sel == i, C_EB_BRASS, rfRows[i], nullptr, 24);
    (void)bg;
    const char* val = nullptr;
    if(i == 0){ snprintf(v, sizeof v, "%u", rfChans[chI]); val = v; }
    else if(i == 1) val = rfModes[modeI].name;
    else if(i == 2 && state == RF_TX) val = "ON";
    else if(i == 3 && state == RF_RX) val = "ON";
#ifdef FAVILLA_BLE_KBD
    else if(i >= 4 && i <= 6){ if(state == RF_BLE && !rfBleRx && rfBleI == i - 4) val = "ON"; else { snprintf(v, sizeof v, "%u MHz", rfBleMhz[i - 4]); val = v; } }
    else if(i >= 7 && i <= 9){ if(state == RF_BLE && rfBleRx && rfBleI == i - 7) val = "ON"; else { snprintf(v, sizeof v, "%u MHz", rfBleMhz[i - 7]); val = v; } }
#endif
    if(val){ fSet(F_MONO); spr.setTextColor(sel == i ? C_EB_INK : C_EB_GREY); fDrawRight(val, 218, y + 9); fEnd(); }
  }
  fSet(F_BODY);
  char st[40];
#ifdef FAVILLA_BLE_KBD
  if(state == RF_BLE && rfBleRx){
    spr.setTextColor(C_AMBER);
    snprintf(st, sizeof st, "BLE RX ch %u  %u MHz", (unsigned)((rfBleMhz[rfBleI] - 2402) / 2), rfBleMhz[rfBleI]);
    fDrawCentre(st, 120, 216);
    snprintf(st, sizeof st, "LE receiver test  1M PHY");
  } else if(state == RF_BLE){
    spr.setTextColor(C_GREEN);
    snprintf(st, sizeof st, "BLE ch %u  %u MHz  %+d dBm", (unsigned)((rfBleMhz[rfBleI] - 2402) / 2), rfBleMhz[rfBleI], rfBleDbm);
    fDrawCentre(st, 120, 216);
    snprintf(st, sizeof st, "%s", rfBleHow);
  } else
#endif
  if(state == RF_TX){
    spr.setTextColor(C_GREEN);
    snprintf(st, sizeof st, "TX ch %u  %s  8.5 dBm", rfChNow, rfModes[modeI].name);
    fDrawCentre(st, 120, 216);
    snprintf(st, sizeof st, "%lu frames  %lu err", (unsigned long)rfTxCount, (unsigned long)rfTxErr);
  } else if(state == RF_RX){
    spr.setTextColor(C_AMBER);
    snprintf(st, sizeof st, "RX ch %u", rfChNow);
    fDrawCentre(st, 120, 216);
    snprintf(st, sizeof st, "%lu packets heard", (unsigned long)rfRxCount);
  } else {
    spr.setTextColor(C_EB_GREY);
    fDrawCentre("Idle  -  BACK restarts the KEY", 120, 216);
    st[0] = 0;
  }
  if(st[0]){ fSet(F_SMALL); spr.setTextColor(C_EB_GREY); fDrawCentre(st, 120, 230); }
  fEnd();
  dispPush();
}
void runRfTest(){
  {
    static const char* n[] = {"Cancel", "Enter test"};
    static const char* d[] = {"Back to Device", "Radio runs continuously"};
    if(ebCardChoice("RF TEST MODE", n, d, 2, C_EB_BRASS, 1) != 1) return;
  }
  // 27 Nov 2026 (11ga, bench): in the NOSTR Bluetooth life the page runs the
  // Bluetooth rows only. Bluetooth is already up there and Wi-Fi never starts,
  // so no restart and no shared RAM: starting Bluetooth on top of a running
  // hotspot (the Wi-Fi life route) left 12 KB contiguous and the controller
  // init hit the interrupt watchdog (crash at Bluetooth stage 2).
  const bool btOnly = g_nostrBtLife;
  pmHoldWake();
  pmLabHold();   // 11ho: its own lock as well (the shared count was found at 0 on battery)
  if(btOnly){
#ifdef FAVILLA_BLE_KBD
    rfWifiStopped = true;                    // never started this life
#endif
    LOG_NET("[RFTEST] entered in the NOSTR Bluetooth life: Bluetooth rows only (Wi-Fi is off this power-on)\n");
  } else {
  // Take the radio away from everything else. Bunker, PWA links and the
  // network state machine are all off; leaving restarts the KEY.
  if(wsStarted){ webSocket.disconnect(); webSocket2.disconnect(); }
  wsStarted = false; wsInitialised = false; ws2Initialised = false; bunkerActive = false;
  WiFi.setAutoReconnect(false);
  WiFi.disconnect(true, false);
  delay(100);
  g0DoorRadioGuard();
  WiFi.mode(WIFI_STA);                       // driver up, never associated; STA_START re-applies the cap
  delay(300);
  {
    // Channels 1-13 explicitly, so 12/13 are not passive-only (world code).
    wifi_country_t cc = {}; memcpy(cc.cc, "AU", 3); cc.schan = 1; cc.nchan = 13;
    cc.max_tx_power = WIFI_TX_CAP_Q; cc.policy = WIFI_COUNTRY_POLICY_MANUAL;
    esp_wifi_set_country(&cc);
  }
  esp_wifi_set_ps(WIFI_PS_NONE);
  esp_wifi_set_max_tx_power(WIFI_TX_CAP_Q);
  rfBuildFrame();
  LOG_NET("[RFTEST] entered: cap=%d (%.2f dBm) frame=%u B\n", WIFI_TX_CAP_Q, WIFI_TX_CAP_Q * 0.25f, (unsigned)rfFrameLen);
  }

  int sel = 2, state = RF_IDLE, chI = 1, modeI = 0;
  dispRfTest(sel, state, chI, modeI);
  uint32_t lastPaint = millis();
  clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset();
    bool repaint = false;
    if(btn1.isPressed()){ sel = (sel + 1) % RF_ROWS; repaint = true; }
    if(btn3.isPressed()){ sel = (sel + RF_ROWS - 1) % RF_ROWS; repaint = true; }
    if(btn2.isPressed()){
#ifdef FAVILLA_BLE_KBD
      if(sel >= 4 && sel <= 6){
        rfStop(state);
        if(rfBleStart(sel - 4)) state = RF_BLE;
        dispRfTest(sel, state, chI, modeI); clearButtonPending(); continue;
      }
      if(sel >= 7 && sel <= 9){   // 11fy
        rfStop(state);
        if(rfBleStartRx(sel - 7)) state = RF_BLE;
        dispRfTest(sel, state, chI, modeI); clearButtonPending(); continue;
      }
#endif
      if(sel == RF_ROW_STOP){ rfStop(state); LOG_NET("[RFTEST] stop\n"); repaint = true; }
      else if(btOnly && sel <= 3){   // 11ga: a Wi-Fi row in the Bluetooth life
        rfStop(state);
        LOG_NET("[RFTEST] Wi-Fi rows need Hotspot mode (this life is Bluetooth only)\n");
        dispError("Wi-Fi is off in Bluetooth mode. For the Wi-Fi rows choose LAB MODE > WI-FI.");
        errorPause();
        repaint = true;
      }
      else switch(sel){
        case 0: chI = (chI + 1) % (int)(sizeof rfChans / sizeof rfChans[0]);
                if(state == RF_TX) rfStartTx(state, rfChans[chI], rfModes[modeI]);
                else if(state == RF_RX) rfStartRx(state, rfChans[chI]);
                break;
        case 1: modeI = (modeI + 1) % (int)(sizeof rfModes / sizeof rfModes[0]);
                if(state == RF_TX) rfStartTx(state, rfChans[chI], rfModes[modeI]);
                break;
        case 2: rfStartTx(state, rfChans[chI], rfModes[modeI]);
                LOG_NET("[RFTEST] TX ch %u (radio reports %u) %s\n", rfChans[chI], rfChNow, rfModes[modeI].name); break;
        case 3: rfStartRx(state, rfChans[chI]);
                LOG_NET("[RFTEST] RX ch %u (radio reports %u)\n", rfChans[chI], rfChNow); break;
      }
      repaint = true;
    }
    if(btn4.isPressed()){
      static const char* n[] = {"Stay", "Restart KEY"};
      static const char* d[] = {"Keep testing", "Leave RF test mode"};
      rfStop(state);
      int r = ebCardChoice("LEAVE RF TEST?", n, d, 2, C_EB_BRASS, 1);
      if(r == 1){ LOG_NET("[RFTEST] exit -> restart\n"); delay(100); ESP.restart(); }
      repaint = true;
    }
    if(state == RF_TX) rfTxBurst(100);
    { static uint32_t tRun = 0, since = 0;   // 11ho: proof in the log that a long run kept going
      if(state == RF_IDLE){ since = 0; }
      else {
        if(!since){ since = millis(); tRun = millis(); }
        if(millis() - tRun >= 60000){
          tRun = millis();
          LOG_NET("[RFTEST] still running %lu min: %s | battery %.0f mA %s | sleep lock %s | %d%%\n",
                  (unsigned long)((millis() - since) / 60000), state == RF_TX ? "Wi-Fi TX" : state == RF_RX ? "Wi-Fi RX" :
#ifdef FAVILLA_BLE_KBD
                  (rfBleRx ? "BLE RX" : "BLE TX"),
#else
                  "BLE",
#endif
                  fabsf(battAmps) * 1000.0f, battAmps < 0 ? "charging" : "from the battery", pmLabHoldState() == 1 ? "held" : pmLabHoldState() == 0 ? "NOT held" : "n/a", (int)battPercent);
        }
      } }
    { static uint32_t tLog = 0, lastN = 0, lastE = 0;   // 11hh: how continuous the transmit really is
      if(rfTxCount < lastN || rfTxErr < lastE){ lastN = 0; lastE = 0; }   // 11hn: a new TRANSMIT zeroes the counters (bench 1 Dec: 4294888653)
      if(state == RF_TX && millis() - tLog >= 2000){
        LOG_NET("[RFTEST] TX ch %u: %lu frames, %lu refused in the last 2 s\n", rfChNow, (unsigned long)(rfTxCount - lastN), (unsigned long)(rfTxErr - lastE));
        tLog = millis(); lastN = rfTxCount; lastE = rfTxErr;
      } else if(state != RF_TX){ lastN = rfTxCount; lastE = rfTxErr; } }
    if(repaint || millis() - lastPaint > 500){ lastPaint = millis(); dispRfTest(sel, state, chI, modeI); }
    delay(state == RF_TX ? 1 : 10);
  }
}
#endif

#ifdef FAVILLA_RF_TEST
// ── Device menu -> EMC tests (20 Oct 2026, for the EMC lab's "normal operation"
// unit). Operating modes the lab can hold the product in for an
// emissions sweep or an immunity test, each exercising the production code
// path for that noise source. Mode A is a hold (dim, auto-sleep and hotspot
// idle-off suspended until restart) so the unit stays where it is put.
// F and G (15 Nov 2026, favilla_key_fido_rftest only): F = BLE advertising
// held at the fast interval (20 to 30 ms, the 30 s slowdown off), G = F plus
// mode D's UDP traffic, both radios at once through the coexistence scheduler.
#ifdef FAVILLA_BLE_KBD
static const int EMC_N = 7;
#else
static const int EMC_N = 5;
#endif
static void emcDrawList(int sel){
  static const char* n[] = {"A  Hold screen", "B  Display stress", "C  Camera live", "D  Radio traffic", "E  Charging", "F  BLE advertising", "G  BLE + Wi-Fi"};
  static const char* dOff[] = {"Dim and sleep off", "Full redraws, max backlight", "Live preview running", "Broadcast on WiFi or hotspot", "Plug USB, shows live current", "20 to 30 ms, +9 dBm", "F and D together"};
  static const char* dOn[]  = {"HOLD ON until restart", "Full redraws, max backlight", "Live preview running", "Broadcast on WiFi or hotspot", "Plug USB, shows live current", "20 to 30 ms, +9 dBm", "F and D together"};
  dispCardList("EMC tests", n, g_emcHold ? dOn : dOff, EMC_N, sel, C_EB_BRASS, true, g_emcHold ? 0 : -1);
}
#ifdef FAVILLA_BLE_KBD
// F and G: Bluetooth up (one restart the first time, see rfBtEnsure), the
// KEY's own advertising (the production set, connectable, "Favilla KEY") at
// 20 to 30 ms and held there.
static bool emcBleAdvStart(){
  if(!rfBtEnsure()) return false;
  rfBleEnd(); blek::rfDtm(false);   // 11hg: any LE test ended, the controller's answer awaited
  blek::rfHoldFast(true);
  blek::advFast();
  LOG_NET("[EMC] BLE advertising held at 20-30 ms, %+d dBm\n", blek::rfPowerDbm());
  return true;
}
static void emcBleAdvStop(){
  blek::rfHoldFast(false);
  BLEDevice::getAdvertising()->stop();
  LOG_NET("[EMC] BLE advertising stopped\n");
}
static void emcBleAdvertising(){
  if(!emcBleAdvStart()) return;
  pmHoldWake();
  uint32_t t0 = millis(), lastHud = 0;
  while(true){
    btn4.poll(); btn2.poll();
    esp_task_wdt_reset();
    if(btn4.isPressed()) break;
    if(millis() - lastHud > 500){
      lastHud = millis();
      if(!blek::s_conn && !BLEDevice::getAdvertising()->isAdvertising()) blek::advFast();   // a phone that connected and left: back on air
      spr.fillSprite(C_BG); uiHeader("EMC  F", C_EB_BRASS);
      fSet(F_HEAD); spr.setTextColor(C_FG); fDrawCentre("BLE advertising", 120, 70); fEnd();
      char b[40];
      fSet(F_BODY); spr.setTextColor(C_TEXT2);
      snprintf(b, sizeof b, "20 to 30 ms  %+d dBm", blek::rfPowerDbm()); fDrawCentre(b, 120, 104);
      snprintf(b, sizeof b, "37 / 38 / 39   %lu s", (unsigned long)((millis() - t0) / 1000)); fDrawCentre(b, 120, 124);
      if(blek::s_conn){ spr.setTextColor(C_AMBER); fDrawCentre("A phone connected", 120, 150); }
      spr.setTextColor(C_EB_GREY); fDrawCentre("BACK to stop", 120, 200); fEnd();
      dispPush();
    }
    delay(10);
  }
  emcBleAdvStop();
  pmReleaseWake();
}
#endif

// B: every pixel changes every frame, backlight at full. SPI and PWM at their
// busiest, which is the display's worst case for emissions.
static void emcDisplayStress(){
  pmHoldWake();
  ledcWrite(TFT_BL_PIN, 1023);
  uint32_t x = 0xA5A5F00D, frames = 0, t0 = millis(), lastHud = 0;
  while(true){
    btn4.poll(); btn2.poll();
    esp_task_wdt_reset();
    if(btn4.isPressed()) break;
    for(int y = 0; y < 240; y += 8){
      for(int xx = 0; xx < 240; xx += 8){
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        spr.fillRect(xx, y, 8, 8, (uint16_t)x);
      }
    }
    frames++;
    if(millis() - lastHud > 500){
      lastHud = millis();
      char b[32]; snprintf(b, sizeof b, "B  %lu fps", (unsigned long)(frames * 1000UL / (millis() - t0 + 1)));
      spr.fillRect(60, 110, 120, 22, C_BG); fSet(F_HEAD); spr.setTextColor(C_FG); fDrawCentre(b, 120, 113); fEnd();
    }
    dispPush();
  }
  ledcWrite(TFT_BL_PIN, blTargetDuty());
  pmReleaseWake();
}
// C: the scan preview, kept up until BACK.
static void emcCameraLive(){
  pmHoldWake();
  cameraStart();
  while(true){
    btn4.poll(); btn2.poll();
    esp_task_wdt_reset();
    if(btn4.isPressed()) break;
    dispPreview(false);
    delay(5);
  }
  cameraStop();
  pmReleaseWake();
}
// D: 1200-byte UDP broadcasts through the normal stack on whatever interface is
// up (station, or the hotspot which transmits broadcast frames with no client
// attached). Brings the hotspot up if nothing is.
static void emcRadioTraffic(bool withBle = false){
  if(g_nostrBtLife){   // 11ga: Wi-Fi never starts in the Bluetooth life (the air-gap guard would halt)
    LOG_NET("[EMC] %s needs Wi-Fi: not in the Bluetooth life\n", withBle ? "G" : "D");
    dispError("Wi-Fi is off in Bluetooth mode. For D choose LAB MODE > WI-FI.");
    errorPause();
    return;
  }
#ifdef FAVILLA_BLE_KBD
  if(withBle && !emcBleAdvStart()) return;
#else
  (void)withBle;
#endif
  pmHoldWake();
  if(WiFi.status() != WL_CONNECTED && !(WiFi.getMode() & WIFI_MODE_AP)){
    g0DoorRadioGuard();
    apBringUp();
    delay(800);
  }
  bool viaAp = !(WiFi.status() == WL_CONNECTED);
  IPAddress bc = viaAp ? IPAddress(192,168,4,255) : WiFi.broadcastIP();
  static uint8_t buf[1200];
  uint32_t x = 0x1234ABCD; for(size_t i = 0; i < sizeof buf; i++){ x ^= x << 13; x ^= x >> 17; x ^= x << 5; buf[i] = (uint8_t)x; }
  WiFiUDP udp; udp.begin(4747);
  uint32_t sent = 0, fail = 0, lastHud = 0;
  LOG_NET("[EMC] %s radio traffic via %s to %s\n", withBle ? "G" : "D", viaAp ? "hotspot" : "station", bc.toString().c_str());
  while(true){
    btn4.poll(); btn2.poll();
    esp_task_wdt_reset();
    if(btn4.isPressed()) break;
    for(int i = 0; i < 10; i++){
      if(udp.beginPacket(bc, 4747) && udp.write(buf, sizeof buf) == sizeof buf && udp.endPacket()) sent++; else fail++;
      delay(2);
    }
    if(millis() - lastHud > 500){
      lastHud = millis();
      spr.fillSprite(C_BG); uiHeader(withBle ? "EMC  G" : "EMC  D", C_EB_BRASS);
      fSet(F_HEAD); spr.setTextColor(C_FG); fDrawCentre(viaAp ? "Hotspot broadcast" : "WiFi broadcast", 120, 70); fEnd();
      char b[40];
      snprintf(b, sizeof b, "%lu packets  %lu failed", (unsigned long)sent, (unsigned long)fail);
      fSet(F_BODY); spr.setTextColor(C_TEXT2); fDrawCentre(b, 120, 104);
      snprintf(b, sizeof b, "1200 B each, 8.5 dBm cap");
      fDrawCentre(b, 120, 124);
#ifdef FAVILLA_BLE_KBD
      if(withBle){
        if(!blek::s_conn && !BLEDevice::getAdvertising()->isAdvertising()) blek::advFast();
        snprintf(b, sizeof b, "+ BLE adv 20-30 ms  %+d dBm", blek::rfPowerDbm()); fDrawCentre(b, 120, 144);
      }
#endif
      spr.setTextColor(C_EB_GREY); fDrawCentre("BACK to stop", 120, 200); fEnd();
      dispPush();
    }
  }
  udp.stop();
#ifdef FAVILLA_BLE_KBD
  if(withBle) emcBleAdvStop();
#endif
  pmReleaseWake();
}
// ── 11gb (27 Nov 2026, the lab's ask: "an easy mode-change option to switch
// between Wi-Fi, BT and Camera + screen"). The home tile opens this list. Each
// of the first three is a power-on life of its own; picking one the KEY is not
// in saves that mode and restarts (one confirm), and picking it again after
// the restart opens its page. The tick marks the life the KEY is in now.
//   Wi-Fi           Hotspot mode   -> RF test (Wi-Fi rows)
//   Bluetooth       NOSTR Bluetooth -> RF test (Bluetooth rows)
//   Camera + screen Offline mode   -> EMC C, live preview, no radio
static int labLifeNow(){
  if(g_nostrBtLife) return 1;
  if(g_airgapLife)  return 2;
  return 0;
}
static bool labRestartInto(int which){
  static const char* titles[] = {"WI-FI MODE", "BLUETOOTH MODE", "CAMERA MODE"};
  static const char* n[] = {"Cancel", "Restart"};
  static const char* d[] = {"Back to the list", "Then choose it again"};
  if(ebCardChoice(titles[which], n, d, 2, C_EB_BRASS, 1) != 1) return false;
  if(which == 1) nbtSave(true);                                    // the Wi-Fi mode stays saved for the way back
  else { saveDeviceMode(which == 0 ? MODE_HOTSPOT : MODE_OFFLINE); nbtSave(false); }
  LOG_BOOT("[LAB] restarting into %s\n", which == 0 ? "Wi-Fi (Hotspot)" : which == 1 ? "Bluetooth" : "camera + screen (Offline)");
  delay(120); cleanRestart();
  return true;
}
void runEmcTests();
void runLabMode(){
  static const char* n[] = {"Wi-Fi", "Bluetooth", "Camera + screen", "EMC tests"};
  static const char* d[] = {"Hotspot, RF test Wi-Fi rows", "RF test Bluetooth rows", "Live preview, radios off", "Operating modes A to F"};
  const int N = 4;
  int sel = labLifeNow();
  dispCardList("Lab mode", n, d, N, sel, C_EB_BRASS, true, labLifeNow());
  clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); delay(10);
    if(btn4.isPressed()) return;
    if(btn1.isPressed()){ sel = (sel + 1) % N; dispCardList("Lab mode", n, d, N, sel, C_EB_BRASS, true, labLifeNow()); }
    if(btn3.isPressed()){ sel = (sel + N - 1) % N; dispCardList("Lab mode", n, d, N, sel, C_EB_BRASS, true, labLifeNow()); }
    if(btn2.isPressed()){
      if(sel == 3) runEmcTests();
      else if(sel != labLifeNow()){ if(labRestartInto(sel)) return; }
      else if(sel == 2){ LOG_NET("[LAB] camera + screen\n"); emcCameraLive(); }
      else runRfTest();                                            // leaving it restarts the KEY
      drainButtonsAfterTransition();
      dispCardList("Lab mode", n, d, N, sel, C_EB_BRASS, true, labLifeNow());
    }
  }
}
void runEmcTests(){
  int sel = 0;
  emcDrawList(sel);
  clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    esp_task_wdt_reset(); if(wsStarted){webSocket.loop();webSocket2.loop();nip46ReplyPump();}
    if(btn1.isPressed()){ sel = (sel + 1) % EMC_N; emcDrawList(sel); }
    if(btn3.isPressed()){ sel = (sel + EMC_N - 1) % EMC_N; emcDrawList(sel); }
    if(btn4.isPressed()) return;
    if(btn2.isPressed()){
      switch(sel){
        case 0: g_emcHold = !g_emcHold; lastActivity = millis();
                LOG_NET("[EMC] A hold %s\n", g_emcHold ? "ON" : "off"); break;
        case 1: LOG_NET("[EMC] B display stress\n"); emcDisplayStress(); break;
        case 2: LOG_NET("[EMC] C camera live\n");    emcCameraLive();    break;
        case 3: emcRadioTraffic(); break;
        case 4: LOG_NET("[EMC] E charging page\n");  runBatteryPage();   break;
#ifdef FAVILLA_BLE_KBD
        case 5: LOG_NET("[EMC] F BLE advertising\n"); emcBleAdvertising(); break;
        case 6: LOG_NET("[EMC] G BLE + Wi-Fi\n");     emcRadioTraffic(true); break;
#endif
      }
      drainButtonsAfterTransition();
      emcDrawList(sel);
    }
    delay(10);
  }
}
#endif

// Cover mode toggle. Enabling it is a deliberate two-step: the gesture is
// shown and must be acknowledged, because someone who enables this and then
// forgets how to get out has a game console instead of a signer. The gesture
// is identical on every unit so support can always tell someone what it is.
// Shared by the two on/off pages under Security: header, an OFF card and an ON
// card (selected one framed in brass), then up to three note lines beneath.
static void secToggleDraw(const char* title, int sel, const char* offDesc, const char* onDesc,
                          const char* n1, const char* n2, const char* n3){
  fEnd();
  spr.fillSprite(C_BG);
  uiHeader(title, C_EB_BRASS);
  uiListCard(12, 40, 216, 46, sel == 0, C_EB_BRASS, "OFF", offDesc, 24);
  uiListCard(12, 90, 216, 46, sel == 1, C_EB_BRASS, "ON",  onDesc,  24);
  fSet(F_BODY);
  if(n1){ spr.setTextColor(C_EB_BRASS); fDrawCentre(n1, 120, 150); }
  spr.setTextColor(C_EB_GREY);
  if(n2) fDrawCentre(n2, 120, 170);
  if(n3) fDrawCentre(n3, 120, 188);
  fEnd();
  dispPush();
}

// Cover mode toggle. Enabling it is a deliberate two-step: the gesture is
// shown and must be acknowledged, because someone who enables this and then
// forgets how to get out has a game console instead of a signer. The gesture
// is identical on every unit so support can always tell someone what it is.
void runCoverModeMenu(){
  int sel = BOOT_TO_CIPHER ? 1 : 0;
  while(true){
    secToggleDraw("COVER MODE", sel, "Normal boot", "Boot into the CIPHER game",
                  "Leave it: hold ENTER + BACK 3s",
                  "Hides the device from a glance.",
                  "Your PIN is still the security.");
    while(true){
      pumpInputs(); btn4.poll();
      if(btn4.isPressed()) return;                       // BACK, no change
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){
        saveBootToCipher(sel==1);
        dispSuccessFor(sel==1 ? "Cover mode on" : "Cover mode off",
                       sel==1 ? "Restart to take effect" : "Normal boot restored", C_EB_BRASS);
        return;
      }
      delay(10);
    }
  }
}

#ifdef FAVILLA_FIDO_PROBE
// 11u (11 Nov 2026): Settings > Device > Advanced > Flash mode. The channel builds have no
// USB serial port, so esptool's reset pattern never reaches the KEY; this is
// the same reboot (fido::restartToUsjLoader) from the screen. The KEY comes
// back on its normal flashing COM port and waits there for `pio run -t upload`
// or a power cycle. Nothing is written.
static void runFlashModePage();   // 11ci: defined after work_page.inc, which it draws with
#endif

// ── 11gc (27 Nov 2026): the electronic label. ACMA lets a product with a
// built-in display show the RCM mark on it; the printed instructions must say
// where it is: Settings > Device > Regulatory in NOSTR mode, three presses from
// the home grid. That path is printed on the info card: never move or rename it.
// The mark is Favilla's SVG of the RCM (docs/rcm-mark.svg), 64 px tall, about
// 7 mm on this panel; ACMA's minimum is 3 mm.
// 11gd: the RCM mark as Favilla's SVG (docs/rcm-mark.svg, viewBox 200 x 130):
// a rounded triangle, an open circle (gap at the upper right) and a tick.
// Drawn here from the same coordinates, scaled; wide lines with round ends
// keep the joins smooth. x, y: the viewBox's top-left; sc: pixels per unit.
static void drawRcmMark(int x, int y, float sc, uint16_t col){
  auto L = [&](float x0, float y0, float x1, float y1, float w){
    spr.drawWideLine(x + x0 * sc, y + y0 * sc, x + x1 * sc, y + y1 * sc, w, col);
  };
  auto Q = [&](float x0, float y0, float cx, float cy, float x1, float y1, float w){   // quadratic, 8 steps
    float px = x0, py = y0;
    for(int i = 1; i <= 8; i++){ float t = i / 8.0f, u = 1 - t;
      float nx = u*u*x0 + 2*u*t*cx + t*t*x1, ny = u*u*y0 + 2*u*t*cy + t*t*y1;
      L(px, py, nx, ny, w); px = nx; py = ny; }
  };
  const float wt = 11 * sc, wc = 9 * sc;
  // triangle: corners (100,8) (192,122) (8,122), each rounded over 16 units
  L(110.05f, 20.45f, 181.95f, 109.55f, wt); Q(181.95f, 109.55f, 192, 122, 176, 122, wt);
  L(176, 122, 24, 122, wt);                 Q(24, 122, 8, 122, 18.05f, 109.55f, wt);
  L(18.05f, 109.55f, 89.95f, 20.45f, wt);   Q(89.95f, 20.45f, 100, 8, 110.05f, 20.45f, wt);
  // circle: centre (98,76), r 30, from -5 deg clockwise round to 288 deg (gap upper right)
  { const float cx = 98, cy = 76, r = 30; float a = -5 * DEG_TO_RAD, px = cx + r * cosf(a), py = cy + r * sinf(a);
    for(int i = 1; i <= 36; i++){ float b = (-5 + i * (293.0f / 36)) * DEG_TO_RAD; float nx = cx + r * cosf(b), ny = cy + r * sinf(b); L(px, py, nx, ny, wc); px = nx; py = ny; } }
  // tick
  L(85, 75, 94, 87, wc); L(94, 87, 114, 61, wc);
}
static void regTracked(const char* t, int x, int y, uint16_t col){   // tracked caps, left aligned (spaces 5 px)
  spr.setTextColor(col);
  for(const char* q = t; *q; q++){ if(*q == ' '){ x += 5; continue; } char c[2] = {*q, 0}; spr.drawString(c, x, y); x += spr.textWidth(c) + 1; }
}
// One page (29 Dec 2026, the owner): no FCC ID and no Part 15 statement until the KEY has its own FCC approval. The
// module's FCC ID was shown here until 11iy; an approval of the KEY brings its own.
static void regDraw(){
  spr.fillSprite(C_BG); uiHeader("REGULATORY", C_EB_BRASS);
  drawRcmMark(71, 48, 0.49f, C_EB_INK);   // 98 x 64 px, about 7 mm tall
  auto mid = [&](const char* s, int y){ spr.drawString(s, 120 - spr.textWidth(s) / 2, y); };
  fSet(F_BRAND_B14); { int w = -1; for(const char* q = "FAVILLA KEY"; *q; q++){ char c[2] = {*q, 0}; w += *q == ' ' ? 5 : spr.textWidth(c) + 1; } regTracked("FAVILLA KEY", 120 - w / 2, 132, C_EB_INK); } fEnd();
  fSet(F_BODY); spr.setTextColor(C_MUTED); mid("Model FK V4 2026-09", 156); mid("Favilla Pty Ltd", 174); fEnd();
  uiCornerAnswers("BACK", "");
  dispPush();
}
// ── About (16 Dec 2026, Josh): what used to sit on the splash ──────────────
// The drop flashed, the version, the app build, the signer's version and
// whether this is a production KEY. A development or audit unit (the G0's
// readout lock is not RDP level 2) says so in red, as the splash used to.
static void dispAbout(){
  spr.fillSprite(C_BG);
  uiHeader("ABOUT", C_EB_BRASS);
  char a[24];
  int y = 44; const int P = 24;
  battPgRow(y, "Firmware", FAVILLA_BENCH_DROP); y += P;
  battPgRow(y, "Version", FAVILLA_FW_VERSION); y += P;
  { const esp_app_desc_t* d = esp_app_get_description();
    for (int i = 0; i < 4; i++) snprintf(a + 2*i, 3, "%02x", d->app_elf_sha256[i]);
    battPgRow(y, "Build", a); y += P; }
  { uint8_t v = g0_selftest_ver();
    if(v) snprintf(a, sizeof a, "v%u", (unsigned)v); else strlcpy(a, "not read", sizeof a);
    battPgRow(y, "Signer", a, v ? C_FG : C_MUTED); y += P; }
  if(g_g0Rdp == 0)        battPgRow(y, "Unit", "not reported", C_MUTED);
  else if(g_g0Rdp == 0xCC) battPgRow(y, "Unit", "Production");
  else                    battPgRow(y, "Unit", "DEV UNIT", C_RED);
  y += P;
  if(devUnitUnlocked()){
    fSet(F_SMALL); spr.setTextColor(C_RED);
    fDrawCentre(g_g0Rdp == 0xAA ? "The signer chip is not read-locked." : "The signer chip is locked at level 1.", 120, y + 6);
    fDrawCentre("For development and audit only.", 120, y + 22);
    fEnd();
  }
  uiCornerAnswers("BACK", "");
  dispPush();
}
void runAbout(){
  dispAbout();
  clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); delay(10);
    if(btn4.isPressed() || btn2.isPressed()) return;
  }
}
void runRegulatory(){
  regDraw();
  clearButtonPending();
  while(true){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    esp_task_wdt_reset(); delay(10);
    if(btn4.isPressed() || btn2.isPressed()) return;
  }
}

// ── Settings > Device (29 Dec 2026, 11iv) ─────────────────────────────────
// Until then one list of every setting. Now what an owner looks for is on the first page, and what is rarely needed is
// under Advanced. Regulatory stays on this page: the label must be three presses from the home grid.
// Each returns true when something else needs the screen.
static bool runScreenMenu(){
  static const char* const names[] = {"Brightness", "QR brightness", "Colours"};
  static const char* const descs[] = {"Screen backlight", "QR glare level", "Menu colours, light mode"};
  static const uint8_t icons[] = {MI_SCREEN, MI_QR, MI_COLOURS};
  int idx = 0;
  while(true){
    const int k = menuPick("Screen", MI_SCREEN, names, descs, icons, 3, idx);
    if(k < 0) return k == PICK_AWAY;
    if(k == 0) runBrightnessMenu(); else if(k == 1) runQrBrightnessMenu(); else runUiColourMenu();
    drainButtonsAfterTransition();
  }
}
static bool runSoundMenu(){
  static const char* const names[] = {"Feedback", "Key clicks"};
  static const char* const descs[] = {"Haptic and beep level", "Haptic tick on press"};
  static const uint8_t icons[] = {MI_SOUND, MI_TOUCH};
  int idx = 0;
  while(true){
    const int k = menuPick("Sound and touch", MI_SOUND, names, descs, icons, 2, idx);
    if(k < 0) return k == PICK_AWAY;
    if(k == 0) runFeedbackMenu(); else runKeyClickMenu();
    drainButtonsAfterTransition();
  }
}
static bool runSleepMenu(){
  static const char* const names[] = {"Sleep now", "Auto sleep"};
  static const char* const descs[] = {"Put the KEY to sleep", "Sleep after inactivity"};
  static const uint8_t icons[] = {MI_SLEEP, MI_TIMER};
  int idx = 0;
  while(true){
    const int k = menuPick("Sleep", MI_SLEEP, names, descs, icons, 2, idx);
    if(k < 0) return k == PICK_AWAY;
    if(k == 0){ goSleep(); return true; }   // draws its own page and does not come back
    runAutoSleepMenu();
    drainButtonsAfterTransition();
  }
}
// One row, one line here: the name, its description, its icon, where it applies and what it opens cannot drift apart.
struct AdvRow { const char* name; const char* desc; uint8_t icon; bool wifiOnly; void (*open)(); };
static const AdvRow kAdvRows[] = {
#ifdef FAVILLA_FIDO_PROBE
  {"Flash mode", "To update the firmware", MI_FLASH, false, []{ runFlashModePage(); }},   // 11u: the flashing port, when no serial port is there for esptool to toggle
#endif
  {"Haptic cal", "Calibrate the motor", MI_HAPTIC, false, []{ runHapticCalPage(); }},
  {"Haptic test", "Try the effects", MI_HAPTIC, false, []{ runHapticTestPage(); }},
#ifdef FAVILLA_PK_RESTORABLE
  {"Passkeys", "No-username sign-ins", MI_PASSKEY, false, []{ runPasskeysNostr(); }},   // v19: the backup, and where the passkeys are
#endif
  {"Hotspot idle", "Hotspot off after idle", MI_TIMER, true, []{ runHotspotIdleMenu(); }},
  {"Wi-Fi power", "Radio transmit power", MI_WIFI, true, []{ runWifiPowerMenu(); }},
  // Test and lab builds only, from here down.
#ifdef FAVILLA_DICE_ROLL
  {"Dice roll", "Verifiable dice entropy", MI_DICE, false, []{ runDiceRoll(99); }},   // 99 rolls = 255.9 bits
#endif
#ifdef FAVILLA_ENTROPY_CAPTURE
  {"Entropy cap", "Raw dump, test only", MI_DICE, false, []{ runEntropyCapture(); }},
#endif
#ifdef FAVILLA_ENTROPY_OVERLAY
  {"Overlay seed", "XOR overlay ceremony", MI_DICE, false, []{ runEntropyOverlay(); }},
#endif
#ifdef FAVILLA_ENTROPY_RESTART
  {"Restart cap", "800-90B datasets", MI_DICE, false, []{ runEntropyRestart(); }},
#endif
#ifdef FAVILLA_BENCH_PROBES
  {"RCE sim", "Hacked ESP32, bench only", MI_CHIP, false, []{ runRceSim(); }},
  {"RAM test", "Boot scrub, bench only", MI_CHIP, false, []{ runRamTest(); }},
  {"Seed card test", "Read words, bench only", MI_SCAN, false, []{ runSeedCardTest(); }},
  {"Camera test", "Focus and QR, bench only", MI_SCAN, false, []{ runCameraTest(); }},
#endif
#ifdef FAVILLA_EMBERWILL
  {"Emberwill", "BETA: plan, Pulse now", MI_TIMER, false, []{ emwStatusScreen(); }},
#endif
#ifdef FAVILLA_RF_TEST
  {"RF test", "EMC lab: continuous TX", MI_RADIO, false, []{ runRfTest(); }},
  {"EMC tests", "EMC lab: modes A to G", MI_RADIO, false, []{ runEmcTests(); }},
#endif
};
static bool runAdvancedMenu(){
  constexpr int MAXN = (int)(sizeof kAdvRows / sizeof kAdvRows[0]);
  const char* names[MAXN]; const char* descs[MAXN]; uint8_t icons[MAXN], row[MAXN]; int n = 0, idx = 0;
  for(int i = 0; i < MAXN; i++){
    const AdvRow& r = kAdvRows[i];
    if(r.wifiOnly && nostrCarried()) continue;   // Wi-Fi never starts in this life
    names[n] = r.name; descs[n] = r.desc; icons[n] = r.icon; row[n++] = (uint8_t)i;
  }
  while(true){
    const int k = menuPick("Advanced", MI_ADVANCED, names, descs, icons, n, idx);
    if(k < 0) return k == PICK_AWAY;
    kAdvRows[row[k]].open();
    drainButtonsAfterTransition();
  }
}
bool runDeviceMenu(){
  static const char* const names[] = {"Screen", "Sound and touch", "Sleep", "Battery", "About", "Regulatory", "Advanced"};
  static const uint8_t icons[] = {MI_SCREEN, MI_SOUND, MI_SLEEP, MI_BATTERY, MI_INFO, MI_LABEL, MI_ADVANCED};
  int idx = 0;
  while(true){
    char slp[24] = "Auto sleep is off", bat[24] = "Live draw and charge";
    const unsigned mins = (unsigned)(AUTO_SLEEP_MS / 60000UL);
    if(mins) snprintf(slp, sizeof slp, "After %u minute%s", mins, mins == 1 ? "" : "s");
    if(battPercent >= 0) snprintf(bat, sizeof bat, "%d%%", battPercent > 100 ? 100 : battPercent);
    const char* const descs[] = {"Brightness, colours", "Beeps, clicks", slp, bat, "Firmware and unit", "RCM mark and model", "You rarely need these"};
    const int k = menuPick("Device", MI_DEVICE, names, descs, icons, 7, idx);
    if(k < 0) return k == PICK_AWAY;
    bool away = false;
    switch(k){
      case 0: away = runScreenMenu(); break;
      case 1: away = runSoundMenu(); break;
      case 2: away = runSleepMenu(); break;
      case 3: runBatteryPage(); break;
      case 4: runAbout(); break;
      case 5: runRegulatory(); break;
      default: away = runAdvancedMenu(); break;
    }
    if(away) return true;
    drainButtonsAfterTransition();
  }
}

// ── Security menu → Motion auto-lock ────────────────────────────────────────
// Rebuilt from the retired Fast/Balanced/Paranoid cache-policy screen. Three
// rows: Enable (on/off), Arm delay (preset cycle), Sensitivity (0–10 bar).
//   btn1 = scroll down   btn3 = scroll up   btn2 = adjust/toggle selected row
//   btn4 = back & save   hold btn1 = back & save
// Adjusting any row takes effect live; everything is saved on exit.

// Arm-delay presets (ms). btn2 on the delay row cycles through these.
static const uint32_t ML_DELAY_PRESETS[] = {
  10000UL, 30000UL, 60000UL, 120000UL, 300000UL, 600000UL
};
static const char* ML_DELAY_LABELS[] = {
  "10 sec", "30 sec", "1 min", "2 min", "5 min", "10 min"
};
static const int ML_DELAY_N = 6;

static int mlDelayIndexFor(uint32_t ms){
  int best = 3; uint32_t bestErr = 0xFFFFFFFF;  // default 2 min
  for(int i=0;i<ML_DELAY_N;i++){
    uint32_t e = ms > ML_DELAY_PRESETS[i] ? ms-ML_DELAY_PRESETS[i] : ML_DELAY_PRESETS[i]-ms;
    if(e<bestErr){bestErr=e;best=i;}
  }
  return best;
}

void dispSecuritySettings(int sel) {
  // 7 Oct 2026 (Entropy Ember): three list cards, brass accent; the value sits
  // top-right of each card, the sensitivity bar fills the description line.
  spr.fillSprite(C_BG);
  uiHeader("MOTION-LOCK", C_EB_BRASS);
  const int CH = 48, PITCH = 52, Y0 = 42;
  const char* names[3] = { "ENABLE", "ARM DELAY", "SENSITIVITY" };
  const char* descs[3] = {
    accel.ok ? "Lock on movement once armed" : "Sensor not detected",
    "Stillness before it arms",
    " " };
  for(int i = 0; i < 3; i++){
    int y = Y0 + i * PITCH; bool a = (sel == i);
    uiListCard(12, y, 216, CH, a, C_EB_BRASS, names[i], descs[i], 24);
    char vb[12]; const char* val; uint16_t vc;
    if(i == 0){ val = accel.featureEnabled ? "ON" : "OFF"; vc = accel.featureEnabled ? C_EB_BRASS : C_EB_GREY; }
    else if(i == 1){ val = ML_DELAY_LABELS[mlDelayIndexFor(accel.armDelayMs)]; vc = a ? C_EB_INK : C_EB_GREY; }
    else { snprintf(vb, sizeof vb, "%u", accel.sensitivity); val = vb; vc = a ? C_EB_INK : C_EB_GREY; }
    fSet(F_BODY); spr.setTextColor(vc); fDrawRight(val, 216, y + 6); fEnd();
    if(i == 2){
      const int seg = 16, gap = 2, bx = 24, by = y + 31;
      for(int k = 0; k < 10; k++){
        bool on = (k < accel.sensitivity);
        spr.fillRoundRect(bx + k * (seg + gap), by, seg, 7, 2, on ? (a ? C_EB_BRASS : C_EB_GREY) : C_EB_LINE);
      }
    }
  }
  dispPush();
}

void runSecuritySettings() {
  int sel = 0;
  dispSecuritySettings(sel);

  bool dirty = false;   // any change made → save on exit

  while (true) {
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen — don't repaint it

    if (btn1.isPressed()) {            // SCROLL DOWN
      sel = (sel + 1) % 3;
      dispSecuritySettings(sel);
    }
    if (btn3.isPressed()) {            // SCROLL UP
      sel = (sel - 1 + 3) % 3;
      dispSecuritySettings(sel);
    }

    if (btn2.isPressed()) {            // ADJUST selected row
      if (sel == 0) {
        accel.featureEnabled = !accel.featureEnabled;
        // Re-enter / leave the state machine live so the change is honest.
        if (accel.featureEnabled && wallet.unlocked) accel.motionOnUnlock();
        else accel.motionOnLock();
      } else if (sel == 1) {
        int di = mlDelayIndexFor(accel.armDelayMs);
        di = (di + 1) % ML_DELAY_N;
        accel.armDelayMs = ML_DELAY_PRESETS[di];
        if (accel.featureEnabled && wallet.unlocked) accel.motionOnUnlock(); // restart settling
      } else { // sel == 2 — sensitivity, wraps 0..10
        accel.sensitivity = (accel.sensitivity >= 10) ? 0 : accel.sensitivity + 1;
        accel.applySensitivity();
      }
      dirty = true;
      dispSecuritySettings(sel);
    }

    if (btn4.isPressed()) {            // BACK (save if changed)
      if (dirty) saveMotionLock();
      return;
    }

    delay(10);
  }
}

// ── Settings > Security ─────────────────────────────────────────────────────
// Delete key is the one row that destroys something: last, and in red.
static void runLockChordMenu();
static void runReadLimitMenu();
// Delete key: a question, then ENTER held for 5 seconds. Comes back only if it was not done.
static void runDeleteKeyPage(){
  // ── Screen 1: confirm ──────────────────────────────────────────
  // No footer (this is a serious page), no divider. Warning in F_HEAD
  // (bolder + larger). Cancel = BACK (btn4, the natural decline),
  // Delete = ENTER (btn2). This matches the device's button language;
  // the old mapping put Cancel on btn1 which fought muscle memory.
  spr.fillSprite(C_BG); uiHeader("DELETE KEY",C_RED);
  fSet(F_HEAD); spr.setTextColor(C_EB_INK);
  fDrawCentre("Permanently",120,50); fDrawCentre("erase key?",120,72); fEnd();
  fSet(F_BODY); spr.setTextColor(C_RED);
  fDrawCentre("This cannot be undone.",120,104); fEnd();
  uiListCard(12, 134, 216, 46, false, C_EB_BRASS, "CANCEL", "Press BACK", 24);
  uiListCard(12, 184, 216, 46, true,  C_RED,      "DELETE", "Press ENTER, then hold", 24, C_RED);
  dispPush();

  bool proceed=false, cancelled=false;
  clearButtonPending();
  while(!proceed && !cancelled){
    btn2.poll(); btn4.poll();
    tickStatusBarInMenu(false);   // no footer on this screen
    if(btn4.isPressed()) cancelled=true;   // BACK = Cancel
    if(btn2.isPressed()) proceed=true;     // ENTER = Delete → hold step
    delay(10);
  }
  if(cancelled) return;

  // ── Screen 2: hold-to-erase (5s) ───────────────────────────────
  // Deliberate, abortable: hold ENTER (btn2) for 5s. Releasing or BACK
  // aborts. 11hd (Josh, 30 Nov 2026): the red hold bar, not the ember
  // going out; drawn once, then only the bar moves. The falling tick
  // per 13th of the hold stays.
  HoldBar hb; holdBarBegin(hb, "HOLD ENTER TO ERASE", C_RED);
  spr.fillSprite(C_BG); uiHeader("DELETE KEY", C_RED);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_20_full); spr.setTextColor(C_EB_INK);
  { const char* a1 = "Permanently"; const char* a2 = "erase this key?";
    spr.drawString(a1, 120 - spr.textWidth(a1) / 2, 62); spr.drawString(a2, 120 - spr.textWidth(a2) / 2, 88); }
  fEndHard();
  fSet(F_BODY); spr.setTextColor(C_EB_GREY); fDrawCentre("This cannot be undone.", 120, 124); fEnd();
  uiHoldFooter("HOLD ENTER TO ERASE", "BACK cancels", 0.0f, C_RED);
  dispPush(); holdBarDrawn(hb);

  const unsigned long HOLD_MS = 5000;
  unsigned long holdStart = 0;
  bool committed=false;
  int lastOut = 0;
  clearButtonPending();
  while(true){
    btn2.poll(); btn4.poll();
    tickStatusBarInMenu(false);
    if(btn4.isPressed()){ break; }                 // BACK aborts
    float pct = 0.0f;
    if(btn2.stable == LOW){
      if(holdStart==0) holdStart = millis();
      pct = (float)(millis()-holdStart)/(float)HOLD_MS;
      if(pct>1.0f) pct=1.0f;
      int out = (int)(pct * EB_HOLD_CELLS + 0.0001f); if(out > EB_HOLD_CELLS) out = EB_HOLD_CELLS;
      if(out != lastOut){
        lastOut = out;
        // falling ladder: 1800 Hz down to ~600 Hz across the 13 steps
        if(feedbackMode >= FEEDBACK_NORMAL) buzzerTone(1800 - (uint32_t)(out * 92), 18);
      }
    } else { holdStart = 0; lastOut = 0; }   // released early: the bar empties
    holdBarTick(hb, pct, "BACK cancels", "Let go to cancel");
    if(holdStart && millis()-holdStart >= HOLD_MS){ committed=true; break; }
    delay(5);
  }
  holdBarLog(hb, "delete key", committed ? "erase" : "cancelled");

  if(!committed) return;
  delay(400);   // let the full bar sit for a beat before the wipe screen

  // ── Commit ─────────────────────────────────────────────────────
  deleteSlot(0);
  // 23 Sep 2026: no soft restart after a wipe — onboarding needs the
  // G0's physical-boot one-shot, so the user must power cycle. See
  // dispRestartForever.
  LOG_BOOT("[wipe] key deleted - holding the restart screen (power cycle before onboarding)\n");
  dispRestartForever("KEY DELETED", "The key has been wiped.", "Restart before setting up again.");   // never returns
}
bool runSecurityMenu(){
  static const char* const names[] = {"Motion-lock", "Lock shortcut", "Cover mode", "Reconnect confirm", "Reading limit", "Delete key"};
  static const char* const descs[] = {"Lock when it is moved", "ENTER + DOWN together", "Boot into the CIPHER game", "Approve each new phone", "Ask if an app reads a lot", "Erase the key for good"};
  static const uint8_t icons[] = {MI_MOTION, MI_LOCK, MI_GAME, MI_PHONE, MI_LIMIT, MI_TRASH};
  int idx = 0;
  while(true){
    const int k = menuPick("Security", MI_SHIELD, names, descs, icons, 6, idx, 5);
    if(k < 0) return k == PICK_AWAY;
    switch(k){
      case 0: runSecuritySettings(); break;
      case 1: runLockChordMenu(); break;          // 11bz
      case 2: runCoverModeMenu(); break;
      case 3: runReconnectConfirmMenu(); break;   // one phone at a time, each approved
      case 4: runReadLimitMenu(); break;          // 11fz
      default: runDeleteKeyPage(); break;
    }
    drainButtonsAfterTransition();
  }
}

// ── Settings ────────────────────────────────────────────────────────────────
// 29 Dec 2026 (11iv): a list like every other page, not four tiles. Only the home page has tiles.
void runSettingsMenu(){
  int idx = 0;
  clearButtonPending();
  while(true){
    const char* first = "Network"; char line[24] = "Wi-Fi, relays, mode"; uint8_t icon = MI_WIFI;
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_BLE_KBD)
    if(g_nostrBtLife){ first = "Phones"; icon = MI_PHONE; btPhonesLine(line, sizeof line); }   // no network in this life, only the phone
#endif
#ifdef FAVILLA_NOSTR_USB
    if(g_nostrUsbLife){ first = "USB"; icon = MI_USB; strlcpy(line, "Browsers, mode", sizeof line); }   // 11jl
#endif
    const char* const names[] = {first, "Security", "Signing", "Device"};
    const char* const descs[] = {line, "Locks, delete the key", "What it asks you about", "Screen, sound, sleep"};
    const uint8_t icons[] = {icon, MI_SHIELD, MI_SIGNING, MI_DEVICE};
    const int k = menuPick("Settings", MI_GEAR, names, descs, icons, 4, idx);
    if(k == PICK_BACK){ nextState = ST_MENU; return; }
    if(k == PICK_AWAY) return;
    if(k == 0){ if(runNetworkMenu()) return; }
    else if(k == 1){ if(runSecurityMenu()) return; }
    else if(k == 2) runSigningSettings();
    else if(runDeviceMenu()) return;
    drainButtonsAfterTransition();
  }
}


// ── Main menu ──────────────────────────────────────────────────────────────
void dispMenu(){
  updateMenuForMode();
  spr.fillSprite(C_BG);

  // ── Entropy Ember main menu (5 Oct 2026) ─────────────────────────────────
  // Full-bleed: no header, no rule - the grid owns the screen and the brand is
  // on the enclosure and the boot. The door we are in sits in the footer next
  // to the mode glyph. Colour: each tile keeps its function accent (Josh's
  // call, 5 Oct 2026), shown only on the SELECTED tile - frame, icon and a
  // low-alpha fill of the same hue, ink label. Idle tiles are charcoal-framed
  // with grey icon and label, so colour still means "this one". The footer
  // stays brass.

  // menuIndex is a CLOCKWISE ring index: 0=top-left, 1=top-right, 2=bottom-
  // right, 3=bottom-left. BTN1 clockwise, BTN3 anticlockwise (see ST_MENU).
  // Cipher is hidden behind a long-press of BACK (BTN4).
  {
    const int gap = 8;
    const int MXg = 12;
    const int gridTop = 12;
    const int gridBot = 208;                       // sit above the slim footer
    const int cw  = (240 - MXg*2 - gap) / 2;       // 104
    const int chh = (gridBot - gridTop - gap) / 2; // 94

    const int    cCol[4]   = {0, 1, 1, 0};
    const int    cRow[4]   = {0, 0, 1, 1};
#ifdef FAVILLA_RF_TEST
    const char*  cLabel[4] = {"SCAN", "NOSTR", "LAB MODE", "SETTINGS"};   // 11gb: the lab hub in CIPHER's place
#else
    const char*  cLabel[4] = {"SCAN", "NOSTR", "CIPHER", "SETTINGS"};   // 23 Sep 2026: BTC tile retired — Bitcoin lives behind its own door
#endif
    const uint16_t cAcc[4] = {C_GREEN, C_PURPLE, C_EB_BRASS, C_BLUE};   // function accents (cipher = brass, the game is the brand's)

    for(int i=0;i<4;i++){
      int cx0 = MXg + cCol[i] * (cw + gap);
      int cy0 = gridTop + cRow[i] * (chh + gap);
      bool sel = (menuIndex == i);
      uint16_t accent = uiAcc(cAcc[i]);   // 11gn: brass unless Settings > Device > UI says colour
      int icx, icy;
      uint16_t cardBg = uiGridTile(cx0, cy0, cw, chh, sel, accent, cLabel[i], &icx, &icy);
      uint16_t icol = sel ? accent : C_EB_GREY;
      switch(i){
        case 0: drawScanLogo(icx, icy, icol, cardBg); break;
        case 1: drawNostrLogo(icx, icy, icol, cardBg); break;
#ifdef FAVILLA_RF_TEST
        case 2: drawRfTestLogo(icx, icy, icol, cardBg); break;
#else
        case 2: drawCipherLogo(icx, icy, icol, cardBg); break;
#endif
        case 3: drawSettingsLogo(icx, icy, icol, cardBg); break;
      }
    }
  }

  // ── Slim footer: mode glyph (left) + battery (right) ───────────────────────
  g_footerHome = true;   // 16 Dec 2026: a home grid
  uiFooter();

  dispPush();
}

// ── PIN entry ──────────────────────────────────────────────────────────────
// ── PIN screen chrome (Entropy Ember rebrand, 5 Oct 2026) ───────────────────
// Shared by dispPin() (entry), ufDrawChrome() (unlock animation) and the
// wrong-PIN shake. Layout, top to bottom, on the 240x240 panel:
//   y 32..80   ember mark (5x5, cell 8 px, gap 2 -> 48 px square, centred);
//              it is the lock-state element and animates (see g_pinMark)
//   y 96       label, grey, tracked caps ("ENTER PIN" / "NOSTR PIN" / ...)
//   y 124      PIN position squares (10 px, 21 px pitch, re-centred for length)
//   y 178      hero digit centre (PIN_INK_CY); the ready/unlocking/failed
//              labels sit at y 170 in this zone, attempts-left at 196.
//   No chevrons, no hint line, no menu footer: the lock screen is a gate,
//   not a page — matches the Wake board.
// Squares, not dots: the kit's cells are square and the entered state is a
// filled brass cell, the active position a brass frame with a core, the empty
// positions a brass-2 frame.
#define PIN_INK_CY   178
#define PIN_SQ       10
#define PIN_SQ_PITCH 21
#define PIN_SQ_Y     124
// ── The mark's state. The ember above the label is the lock-state element:
// it resolves, bursts, goes out and shakes. Callers set this before drawing
// the chrome; dispPin() resets it to the resting state.
//   lockP  0..1  cells start as noise and lock outside-in as lockP rises
//                (1.0 = complete ember) — the boot draw-on grammar.
//   flashP 0..1  white wave rolling out from the centre (unlock burst);
//                0 or >=1 = none.
//   alpha  0..255 brightness.
//   fail   cells pulled to red, centre extinguished (charcoal): the ember is out.
//   xoff   horizontal shake offset, px (mark only; label/squares stay put).
struct PinMarkState { float lockP; float flashP; uint8_t alpha; bool fail; int xoff; };
static int  g_ebMarkOX = 96, g_ebMarkOY = 32;   // where ebMarkDraw paints (PIN screen default; sign screen moves it)
static bool g_ebMarkWhite = false;              // every lit cell ink-white (the zap strobe)
static PinMarkState g_pinMark = { 1.0f, 0.0f, 255, false, 0 };
#define PIN_MARK_OX g_ebMarkOX
#define PIN_MARK_OY g_ebMarkOY
static void ebMarkDraw(const PinMarkState& m){
  static uint16_t cur[5][5];
  static uint32_t lastStep = 0;
  static bool seeded = false;
  uint32_t now = millis();
  bool step = (now - lastStep) >= 50;
  if(step) lastStep = now;
  for(int r = 0; r < 5; r++) for(int c = 0; c < 5; c++){
    int d = abs(r-2) + abs(c-2);
    if(!seeded || (step && m.lockP < 1.0f && (esp_random() % 100) >= (uint32_t)(70.0f * m.lockP)))
      cur[r][c] = ((esp_random() % 100) < 4) ? C_EB_BRASS : EB_NOISE[esp_random() & 7];
    float thr = (d == 0) ? 0.95f : 0.05f + (float)(4 - d) * 0.22f;   // corners first, centre last
    uint16_t col;
    if(m.lockP >= thr){
      col = ebTarget(r, c);
      if(g_ebMarkWhite && col != C_EB_CHAR) col = C_EB_INK;
      if(m.fail){ col = (d == 0) ? C_EB_CHAR : ebMix(col, C_RED, 170); }
      if(m.flashP > 0.0f && m.flashP < 1.0f){
        float wave = m.flashP * 3.2f;
        float dd   = sqrtf((float)((r-2)*(r-2) + (c-2)*(c-2)));
        float g    = expf(-((dd - wave) * (dd - wave)) / 0.35f);
        float k    = 0.85f * g * (1.0f - 0.35f * m.flashP);
        if(k > 0.004f) col = ebMix(col, C_EB_INK, (uint8_t)(k * 255.0f));
      }
    } else {
      col = cur[r][c];
    }
    if(m.alpha < 255) col = ebMix(C_BG, col, m.alpha);
    spr.fillRect(PIN_MARK_OX + m.xoff + c*10, PIN_MARK_OY + r*10, 8, 8, col);   // cell 8, gap 2
  }
  seeded = true;
}
// Caps label drawn glyph-by-glyph with +1 px tracking (TFT_eSPI has none).
static void pinDrawLabel(const char* s, int y, uint16_t col){
  fSet(F_HEAD_SM); spr.setTextColor(col);
  int w = 0;
  for(const char* p = s; *p; p++){ char ch[2] = {*p, 0}; w += spr.textWidth(ch) + 1; }
  int x = 120 - (w - 1) / 2;
  for(const char* p = s; *p; p++){ char ch[2] = {*p, 0}; spr.drawString(ch, x, y); x += spr.textWidth(ch) + 1; }
  fEnd();
}
// filled : number of entered positions (pinTargetLen = all)
// active : index of the position being edited (-1 = none)
// accent : colour of the filled/active cells (brass on unlock, green on setup,
//          red on failure)
static void pinDrawChrome(const char* label, uint16_t accent, int filled, int active, int len = -1){
  if(len < 0) len = pinTargetLen;
  if(bgSpinnerRunning) bgSpinnerStop();   // a full PIN-screen paint owns the mark cell again
  spr.fillSprite(C_BG);
  ebMarkDraw(g_pinMark);
  pinDrawLabel(uiHeaderCaps(label), 96, C_EB_GREY);
  const int x0 = 120 - (PIN_SQ_PITCH * (len - 1)) / 2;
  for(int i = 0; i < len; i++){
    int cx = x0 + i * PIN_SQ_PITCH, l = cx - PIN_SQ/2, t = PIN_SQ_Y - PIN_SQ/2;
    if(i < filled){
      spr.fillRect(l, t, PIN_SQ, PIN_SQ, accent);
    } else if(i == active){
      spr.drawRect(l, t, PIN_SQ, PIN_SQ, accent);
      spr.drawRect(l+1, t+1, PIN_SQ-2, PIN_SQ-2, accent);
      spr.fillRect(cx-2, PIN_SQ_Y-2, 4, 4, accent);
    } else {
      spr.drawRect(l, t, PIN_SQ, PIN_SQ, C_EB_BRASS2);
    }
  }
}


void dispPin(){
  // Leaving the lock screen: once the unlock has succeeded and nextState has
  // moved on, nothing may repaint PIN entry (the silent network-mode repaint
  // and the mode-change path both call dispPin() while currentState is still
  // ST_PIN_ENTRY, which flashed a fresh "0" entry frame between UNLOCKED and
  // the menu — seen on video 5 Oct 2026). The lock paths that ARRIVE here set
  // nextState=ST_PIN_ENTRY before calling, so they still draw.
  if(currentState == ST_PIN_ENTRY && nextState != ST_PIN_ENTRY) return;
  const uint16_t accentCol  = C_EB_BRASS;   // 29 Oct 2026: setup was green; brass everywhere, the label names the phase

  // Two-door: during new-PIN setup the label names which PIN + entry/confirm.
  // The unlock screen is always the NOSTR door (a BTC life never shows it:
  // the ceremony boot routes straight to the door, which asks for the BTC
  // PIN on its own screen — psbtDrawSpendPin, same chrome, "BTC PIN").
  const char* hdr = "Nostr PIN";
  if(pinModeNew){
    switch(pinPhase){
      case PINPHASE_DAILY_SET:     hdr="Nostr PIN";        break;
      case PINPHASE_DAILY_CONFIRM: hdr="Confirm Nostr";    break;
      case PINPHASE_SPEND_SET:     hdr="BTC PIN";          break;
      case PINPHASE_SPEND_CONFIRM: hdr="Confirm BTC";      break;
      case PINPHASE_PASSKEY_SET:     hdr="Vault PIN";      break;   // 30 Oct 2026
      case PINPHASE_PASSKEY_CONFIRM: hdr="Confirm Vault"; break;
      default:                     hdr="New Key";          break;
    }
  }
  // Mini ember + label + position squares + footer (shared with the unlock
  // animation so the entry screen resolves into it without a layout jump).
  if(!pinConfirm) g_pinMark = { 1.0f, 0.0f, 255, false, 0 };   // resting: complete ember
  else            g_pinMark = { 1.0f, 0.0f, 150, false, 0 };   // armed: dimmed, waiting for the press
  pinDrawChrome(hdr, accentCol, pinConfirm ? pinTargetLen : pinDigit, pinConfirm ? -1 : pinDigit);

  // ── Hero digit (editing) or confirm prompt ──────────────────────────────
  // Editing path centres the digit's visible ink on INK_CY (defined in that
  // branch) with chevrons placed symmetrically about the same centre; confirm
  // path shows a centred prompt + pill.
  if(pinConfirm){
    // All digits entered — ready to act. The dots above already show the
    // fully-entered state. dispPin() has drawn the header + dots + footer; we
    // only draw the centre element here, centred on the same INK_CY the digit
    // used so entering the last digit resolves into this element.
    const int RDY_CY = PIN_INK_CY;
    if(!pinModeNew){
      // UNLOCK ready: a CLOSED padlock (not yet verified, so not yet open) with
      // a dim track ring around it. The unlock submit handler animates this
      // through the working arc → tick after the button press (see
      // dispUnlockFrame). Label is the action, no separate "PIN ready" head.
      (void)RDY_CY;
      uiTrackLabel("ENTER TO UNLOCK", 120, 172, accentCol);   // 29 Oct 2026: tracked caps, names the button
    } else {
      // SETUP save — same padlock-in-ring element as unlock (V23 unification),
      // worded for the act. Green accent (pinModeNew) already distinguishes
      // setup from the amber unlock; the header names the exact phase.
      uiTrackLabel("ENTER TO SAVE", 120, 172, accentCol);
    }
  } else {
    // Editing — live digit, vertically centred in the zone between the dot row
    // and the footer. fDrawCentre's y is the glyph-box TOP (TFT_eSPI top-left
    // datum), so the box top is derived from INK_CY minus the ink's offset
    // within the box (DIGIT_IN_BOX).
    // ── Vertical layout: one source of truth ─────────────────────────────
    // INK_CY is where the digit's VISIBLE centre should land (midway between
    // the dot row at y≈58 and the footer at y≈220 → ~138). Everything else is
    // derived from it, so the digit and both chevrons stay locked together.
    //
    // Tuning on hardware (only two numbers):
    //   • INK_CY        — move the whole digit+chevron group up/down together.
    //   • DIGIT_IN_BOX  — ink-centre offset below the drawString y. DERIVED
    //                     from the actual .vlw metrics (not guessed):
    //                       JetBrainsMono-Bold-24: ascent=24, digit dY=18,
    //                       digit height=18 (no descender → ink bottom on
    //                       baseline). TFT_eSPI top-left datum puts the
    //                       baseline at y+ascent, so ink spans (y+6 .. y+24)
    //                       and its centre is y+15. Hence DIGIT_IN_BOX=15
    //                       lands the ink centre exactly on INK_CY.
    //                     Increase → digit moves UP; decrease → digit moves DOWN.
    const int INK_CY       = PIN_INK_CY;
    const int DIGIT_IN_BOX = 15;            // = (24 + (24-18))/2, from .vlw metrics
    const int DIGIT_TOP_Y  = INK_CY - DIGIT_IN_BOX;   // top-left y for drawString
    const int CHEV_X       = 120;

    // ── Commit pulse (effect C) ──────────────────────────────────────────
    // Subtle: the glyph ramps accent→near-white then back over the window.
    // No expanding box — just the white flash on the digit itself.
    uint16_t digitCol = C_EB_INK;      // ink digit; the commit pulse flashes it to the accent
    bool fxActive = (pinFxMs != 0);
    uint32_t fxEl = fxActive ? (millis() - pinFxMs) : 0;
    float lit = 0.0f, p = 0.0f;
    if(fxActive && fxEl < PIN_FX_DUR){
      p   = (float)fxEl / (float)PIN_FX_DUR;
      lit = (p < 0.30f) ? (p / 0.30f) : (1.0f - (p - 0.30f) / 0.70f);
      if(lit < 0) lit = 0;
      digitCol = blend565(accentCol, C_EB_INK, (uint8_t)(lit * 255.0f));
    } else if(fxActive){
      pinFxMs = 0;   // window elapsed — next redraw is clean
    }

    fSet(F_TITLE); spr.setTextColor(digitCol);
    char ch[2] = { pinBuf[pinDigit], 0 };
    fDrawCentre(ch, CHEV_X, DIGIT_TOP_Y);
    fEnd();

    // No chevrons, no hint (5 Oct 2026): the digit alone in the centre zone.
  }

  dispPush();
}
