// key/restore.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Setup and restore: seed words, the BIP-39 passphrase, first-run screens, making a seed.

// ── Seed restore functions ────────────────────────────────────────────────
// All placed here: after dispPreview, qrResultBuf, dispLoading are defined

int bip39FindPrefix(const char* prefix, int skip){
  int found=0;
  for(int i=0;i<2048;i++){
    if(strncmp(BIP39_WORDS[i],prefix,strlen(prefix))==0){
      if(found==skip) return i;
      found++;
    }
  }
  return -1;
}

int bip39CountPrefix(const char* prefix){
  int n=0;
  for(int i=0;i<2048;i++)
    if(strncmp(BIP39_WORDS[i],prefix,strlen(prefix))==0) n++;
  return n;
}

// Enter one word using BTN1=next letter, BTN2=confirm/cycle
// Returns true and sets word_out on success, false to cancel
static const char* g_wordTitle = "RESTORE SEED";   // the page's title: PASSPHRASE when a passphrase card's word is fixed
bool enterOneWord(int word_num, int total_words, char* word_out){
  char confirmedPrefix[9]={0};
  int confirmedLen=0;
  char currentLetter='a';
  bool letterStarted=false;
  int wordCursor=0;
  const int WORD_MODE_THRESHOLD=10;

  // Flush buttons on entry so a leaked press from the method screen or the
  // previous word doesn't immediately act here.
  delay(250);
  btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
  btn1.resetHold(); btn2.resetHold(); btn3.resetHold(); btn4.resetHold();
  clearButtonPending();

  while(true){
    char prefix[9]={0};
    strncpy(prefix, confirmedPrefix, 8);
    if(letterStarted && confirmedLen<8){
      prefix[confirmedLen]=currentLetter;
      prefix[confirmedLen+1]=0;
    }

    int confirmedMatches=bip39CountPrefix(confirmedPrefix);
    int displayMatches=letterStarted ? bip39CountPrefix(prefix) : confirmedMatches;
    bool wordMode=(confirmedMatches>0 && confirmedMatches<=WORD_MODE_THRESHOLD && !letterStarted);

    // ── Draw ─────────────────────────────────────────────────────
    spr.fillSprite(C_BG);
    uiHeader(g_wordTitle,C_EB_BRASS);
    char wc[16]; snprintf(wc,16,"Word %d / %d",word_num,total_words);
    fSet(F_BODY); spr.setTextColor(C_DIM); fDrawCentre(wc,120,34); fEnd();
    uiRule(48,C_VDIM);

    // The thing you're building — confirmed prefix + the letter under the
    // cursor — is the hero of this screen. Render it large in F_TITLE (24px
    // mono): monospace keeps each character distinct for letter-by-letter
    // scanning and makes the trailing cursor line up cleanly.
    { char dispC[10]={0}; strncpy(dispC,confirmedPrefix,8);
      char dispL[3]={0};
      if(letterStarted){ dispL[0]=currentLetter; dispL[1]='_'; }
      else strcpy(dispL,"_");
      fSet(F_TITLE);
      int cw=confirmedLen>0?spr.textWidth(dispC):0;
      int lw=spr.textWidth(dispL);
      int sx=120-(cw+lw)/2;
      if(confirmedLen>0){ spr.setTextColor(C_FG); spr.drawString(dispC,sx,66); }
      spr.setTextColor(C_AMBER); spr.drawString(dispL,sx+cw,66);
      fEnd();
    }

    if(wordMode){
      if(wordCursor>=confirmedMatches) wordCursor=0;
      int idx=bip39FindPrefix(confirmedPrefix,wordCursor);
      if(idx>=0){
        // Candidate word — second-most-important, bumped to F_HEAD (16px).
        fSet(F_HEAD); spr.setTextColor(C_GREEN);
        fDrawCentre(BIP39_WORDS[idx],120,108); fEnd();
        char mc[24]; snprintf(mc,24,"%d of %d",wordCursor+1,confirmedMatches);
        fSet(F_BODY); spr.setTextColor(C_VDIM); fDrawCentre(mc,120,134); fEnd();
      }
    } else if(letterStarted){
      if(displayMatches==0){
        fSet(F_HEAD); spr.setTextColor(C_RED); fDrawCentre("no match",120,108); fEnd();
      } else {
        int idx=bip39FindPrefix(prefix,0);
        if(idx>=0){
          fSet(F_HEAD); spr.setTextColor(displayMatches==1?C_GREEN:C_DIM);
          fDrawCentre(BIP39_WORDS[idx],120,108); fEnd();
        }
        char mc[16]; snprintf(mc,16,"%d matches",displayMatches);
        fSet(F_BODY); spr.setTextColor(C_VDIM); fDrawCentre(mc,120,134); fEnd();
      }
    } else {
      if(confirmedLen>0){
        char mc[16]; snprintf(mc,16,"%d matches",confirmedMatches);
        fSet(F_BODY); spr.setTextColor(C_VDIM); fDrawCentre(mc,120,112); fEnd();
      }
    }
    uiFooter(); dispPush();

    // ── Input — four-button scheme ──────────────────────────────────────
    //   SCROLL DOWN (btn1) = next letter / next word  (forward)
    //   SCROLL UP   (btn3) = prev letter / prev word  (backward)
    //   ENTER (btn2)       = accept letter / confirm word
    //   BACK  (btn4)       = delete last letter; if none, return to prev word
    // btn3/btn1 auto-repeat while held so long scans aren't tedious.
    bool redraw=false;
    unsigned long loopStart=millis();

    // Advance currentLetter to the next valid first-extension letter, in the
    // given direction (+1 forward, -1 backward), wrapping a..z. Only lands on
    // letters that still yield at least one BIP-39 match for the prefix.
    auto cycleLetter=[&](int dir){
      char test[9]; strncpy(test,confirmedPrefix,8);
      for(int step=0; step<26; step++){
        char c = currentLetter + dir*(step+1);
        while(c<'a') c+=26; while(c>'z') c-=26;
        test[confirmedLen]=c; test[confirmedLen+1]=0;
        if(bip39CountPrefix(test)>0){ currentLetter=c; return; }
      }
    };
    // Pick the first valid letter (used when starting letter entry).
    auto firstValidLetter=[&]()->bool{
      char test[9]; strncpy(test,confirmedPrefix,8); test[confirmedLen+1]=0;
      for(char c='a';c<='z';c++){
        test[confirmedLen]=c;
        if(bip39CountPrefix(test)>0){ currentLetter=c; letterStarted=true; return true; }
      }
      return false;
    };
    // Acknowledge an accepted word so the user registers it landed, instead of
    // the screen jumping straight to the next word. Shows the word large in
    // green with a tick, a short success beat, then a brief hold.
    auto confirmWordFlash=[&](const char* w){
      buzzerOK();
      spr.fillSprite(C_BG);
      uiHeader("RESTORE SEED",C_EB_BRASS);
      char wcf[16]; snprintf(wcf,16,"Word %d / %d",word_num,total_words);
      fSet(F_BODY); spr.setTextColor(C_DIM); fDrawCentre(wcf,120,34); fEnd();
      uiRule(48,C_VDIM);
      // Centred green tick above the accepted word.
      int cx=120, cy=82;
      spr.drawWideLine(cx-9,cy, cx-2,cy+8, 5, C_GREEN);
      spr.drawWideLine(cx-2,cy+8, cx+12,cy-9, 5, C_GREEN);
      fSet(F_TITLE); spr.setTextColor(C_GREEN);
      fDrawCentre(w,120,116); fEnd();
      fSet(F_BODY); spr.setTextColor(C_MUTED); fDrawCentre("Saved",120,150); fEnd();
      uiFooter(); dispPush();
      delay(750);
      clearButtonPending();
    };

    while(!redraw && millis()-loopStart<30000){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();

      // Auto-repeat for scroll buttons when held (smooth fast scanning).
      float hDown=btn1.holdProgress(500);
      float hUp  =btn3.holdProgress(500);

      // ── SCROLL DOWN (forward) ──
      if(btn1.isPressed() || hDown>=1.0f){
        if(wordMode){
          wordCursor=(wordCursor+1)%confirmedMatches;
        } else if(!letterStarted){
          firstValidLetter();          // begin letter entry at first valid
        } else {
          cycleLetter(+1);
        }
        redraw=true; delay(hDown>=1.0f?45:120); continue;
      }
      // ── SCROLL UP (backward) ──
      if(btn3.isPressed() || hUp>=1.0f){
        if(wordMode){
          wordCursor=(wordCursor-1+confirmedMatches)%confirmedMatches;
        } else if(!letterStarted){
          // Start letter entry on the LAST valid letter when scrolling up.
          if(firstValidLetter()) cycleLetter(-1);
        } else {
          cycleLetter(-1);
        }
        redraw=true; delay(hUp>=1.0f?45:120); continue;
      }

      // ── ENTER (accept letter / confirm word) ──
      if(btn2.isPressed()){
        if(wordMode){
          if(wordCursor>=confirmedMatches) wordCursor=0;
          int idx=bip39FindPrefix(confirmedPrefix,wordCursor);
          if(idx>=0){
            strncpy(word_out,BIP39_WORDS[idx],11); word_out[11]=0;
            confirmWordFlash(word_out);
            return true;
          }
        } else if(letterStarted){
          char test[9]; strncpy(test,confirmedPrefix,8);
          test[confirmedLen]=currentLetter; test[confirmedLen+1]=0;
          if(bip39CountPrefix(test)>0){
            confirmedPrefix[confirmedLen++]=currentLetter;
            confirmedPrefix[confirmedLen]=0;
            letterStarted=false; wordCursor=0;
            clearButtonPending();
            redraw=true; continue;
          }
        } else if(confirmedMatches==1){
          int idx=bip39FindPrefix(confirmedPrefix,0);
          if(idx>=0){
            strncpy(word_out,BIP39_WORDS[idx],11); word_out[11]=0;
            confirmWordFlash(word_out);
            return true;
          }
        }
        delay(120); redraw=true; continue;
      }

      // ── BACK (delete last letter; if none, go to previous word) ──
      if(btn4.isPressed()){
        if(letterStarted){
          // Abandon the in-progress letter without deleting a confirmed one.
          letterStarted=false; wordCursor=0;
          clearButtonPending();
          redraw=true; continue;
        } else if(confirmedLen>0){
          confirmedPrefix[--confirmedLen]=0;
          wordCursor=0;
          clearButtonPending();
          redraw=true; continue;
        } else {
          // Nothing entered for this word → step back to the previous word.
          clearButtonPending();
          return false;
        }
      }

      delay(10);
    }
  }
}

// BIP-39 passphrase: picker, QR path, validation, fingerprint confirm. Lives
// in its own file; it is a slice of this one (needs every helper above).
#include "passphrase.h"

// 29 Oct 2026 (board N2): onboarding asks "24 words / 12 words / seed QR /
// nsec" in ONE list and presets the method here (0 words, 1 seed QR, 2 nsec, 3 seed card),
// so the restore flow skips its own method screen. -1 = ask (other callers).
static int g_restoreMethodPreset = -1;

// 11fp (26 Nov 2026): restore's NOSTR ACCOUNT page. Shows the npub these words
// give on the standard NIP-06 path, the same four-line layout as the signer
// image. YES keeps it, BACK abandons the restore. Holding UP for 5 s (no word,
// no menu, on purpose) switches to the pre-Dec 2026 Favilla path, marked
// "Before Dec 2026"; another 5 s hold switches back. On YES the chosen key is
// left in priv/pub. Returns false on BACK.
static void restoreNostrDraw(const uint8_t pub[32], bool old){
  char np[100]; bech32Encode("npub", pub, 32, np);
  fEnd(); spr.fillSprite(C_BG);
  uiTrackLabel("NOSTR ACCOUNT", 120, 40, C_EB_GREY);
  fEndHard(); fSet(F_BRAND_B14); spr.setTextColor(C_EB_BRASS);
  const size_t n = strlen(np);
  const size_t cut[5] = { 0, 16, 32, 48, n };   // "npub1" + 11, then 16, 16, the rest
  for(int r = 0; r < 4; r++){
    char t[20] = {0}; const size_t a = cut[r] < n ? cut[r] : n, b = cut[r + 1] < n ? cut[r + 1] : n;
    memcpy(t, np + a, b - a);
    spr.drawString(t, 120 - spr.textWidth(t) / 2, 62 + r * 24);
  }
  fEnd(); fEndHard(); spr.loadFont(FONT_Archivo_Regular_13);
  if(old){ spr.setTextColor(C_EB_GREY); const char* t = "Before Dec 2026"; spr.drawString(t, 120 - spr.textWidth(t) / 2, 162); }
  spr.setTextColor(C_EB_INK);
  { const char* t = "Is this your account?"; spr.drawString(t, 120 - spr.textWidth(t) / 2, old ? 180 : 168); }
  fEndHard();
  uiCornerAnswers("BACK", "YES");
  dispPush();
}
static bool restoreNostrPick(uint8_t priv[32], uint8_t pub[32], const uint8_t privOld[32], const uint8_t pubOld[32]){
  bool old = false;
  restoreNostrDraw(pub, false); clearButtonPending();
  unsigned long since = millis();
  for(;;){
    btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll(); esp_task_wdt_reset();
    if(holdSince(btn3, since, 5000) >= 1.0f){
      old = !old; since = millis();   // the next switch needs a fresh hold
      restoreNostrDraw(old ? pubOld : pub, old);
      LOG_KEY("[NOSTR] restore page: %s path\n", old ? "pre-Dec 2026 Favilla" : "standard NIP-06");
    }
    if(btn4.isPressed()){ LOG_KEY("[NOSTR] restore page: BACK, restore abandoned\n"); return false; }
    if(btn2.isPressed()){
      if(old){ memcpy(priv, privOld, 32); memcpy(pub, pubOld, 32); }
      LOG_KEY("[NOSTR] restore: %s path kept\n", old ? "pre-Dec 2026 Favilla" : "standard NIP-06");
      return true;
    }
    btn1.isPressed(); btn3.isPressed();
    delay(10);
  }
}

bool runRestoreFlow(int word_count, uint8_t* priv_out, uint8_t* pub_out){
  // Method selection as a proper highlighted-pill selector (scroll to choose,
  // ENTER to select, BACK to cancel). Replaces the old hold-BTN1-for-nsec
  // mechanic, which was undiscoverable.
  // Three cards rather than uiPillSelect, to match the rest of onboarding.
  // Three at 84px would not fit under a question block, so they run at 62px —
  // still taller than the Nostr menu's 68px cards feel, because these carry a
  // description line each and Nostr's carry an icon instead.
  int m = 0;
  if(g_restoreMethodPreset >= 0){ m = g_restoreMethodPreset; g_restoreMethodPreset = -1; }
  else { bool mdone = false, mback = false;
    while(!mdone && !mback){
      spr.fillSprite(C_BG);
      uiAsk("Restore wallet", "How do you have your key?");
      ppCard(46, 62, "SEED WORDS", "Type them in",        m==0, C_EB_BRASS, ppIconWords);
      ppCard(114,62, "SEED QR",    "Scan a backup QR",    m==1, C_EB_BRASS, ppIconQr);
      ppCard(182,56, "NSEC",       "Nostr key only",      m==2, C_EB_BRASS,  ppIconKey);
      dispPush();
      while(true){
        btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
        if(btn1.isPressed()){ m = (m + 1) % 3; break; }
        if(btn3.isPressed()){ m = (m + 2) % 3; break; }
        if(btn2.isPressed()){ mdone = true; break; }
        if(btn4.isPressed()){ mback = true; break; }
        esp_task_wdt_reset(); delay(10);
      }
      delay(200);
    }
    if(mback) return false;   // BACK = cancel restore
  }
  bool useQR   = (m==1);
  bool useNsec = (m==2);
  const bool useCard = (m==3);   // 22 Dec 2026: read from a hand-printed card by the camera
  // Flush any queued press before the next screen takes input.
  clearButtonPending();

  char mnemonic_in[300]={0};

  // SEC_1 finding 6: this function handles raw key material — the scanned
  // nsec or mnemonic lands in qrResultBuf (PSRAM) and mnemonic_in (stack).
  // Previously only the success path zeroed mnemonic_in, and qrResultBuf was
  // never wiped at all (it kept the full nsec/mnemonic until the NEXT scan
  // truncated it). RAII guard: destructor runs on every return, success or
  // error, so no exit path can forget.
  struct RestoreWipe {
    char* mn; size_t mnLen;
    ~RestoreWipe(){
      mbedtls_platform_zeroize(mn, mnLen);
      if(qrResultBuf) mbedtls_platform_zeroize(qrResultBuf, QR_RESULT_SZ);
    }
  } _restoreWipe{ mnemonic_in, sizeof(mnemonic_in) };

  if(useNsec){
    // nsec import via QR scan
    spr.fillSprite(C_BG);
    uiAsk("Import nsec", "Nostr key only - no Bitcoin");
    fSet(F_HEAD); spr.setTextColor(C_FG);
    fDrawCentre("Scan your nsec QR",120,84); fEnd();
    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    fDrawCentre("Show it on your phone",120,118); fEnd();
    fSet(F_BODY); spr.setTextColor(C_VDIM);
    fDrawCentre("Back to cancel",120,204); fEnd();
    dispPush(); delay(800);
    // V22.x: mirror the ST_SCANNING / ST_AIRGAP_SIGN entry sequence exactly —
    // this loop previously skipped it and inherited whatever clock was current.
    // At 80MHz (pwrIdle inherited from a static screen) the grab + 5x5 morpho
    // close + quirc full-image scan + per-pixel preview push runs at ~1/3 speed,
    // so the live view updates at ~1fps and reads as a FROZEN screen. Known
    // regression pattern — see the smart-scan pwrBoost note in ST_SCANNING.
    pwrBoost();       // grab+decode+preview MUST run at 240MHz
    camHoldWake();    // camera DMA capture can't tolerate light sleep (10q: the scan's own hold)
    cameraStart(); qrFound=false;
    if(!cameraRunning) return false;   // start failed — error screen already shown
    // Stale-frame flush (matches ST_SCANNING): with fb_count=1 + resident camera
    // the buffer can still hold the LAST frame from a previous scan session.
    for(int _f=0; _f<4; _f++){
      camera_fb_t* _sf=esp_camera_fb_get();
      if(_sf) esp_camera_fb_return(_sf);
      vTaskDelay(pdMS_TO_TICKS(25));
    }
    qrResultBuf[0]=0;   // clear any leftover decode result
    qrDiagReset(); qrDumpReset();
    // V22.x FIX (no live view on restore scans): this loop still used the OLD
    // background-task scanner (triggerQRScan/qrScanTask) + dispPreview. With the
    // resident camera (fb_count=1 + GRAB_LATEST) the main-loop dispPreview and the
    // cross-core task race each other on esp_camera_fb_get — the preview gets
    // NULL/torn frames only, so the screen froze on the "Starting camera..."
    // placeholder. Migrated to the proven synchronous qrScanOnce() pattern used by
    // ST_SCANNING / ST_AIRGAP_SIGN: one context owns the camera, and qrScanOnce
    // draws the live feed itself (g_airgapLivePreview).
    g_airgapLivePreview=true; g_airgapUrGot=0; g_airgapUrTotal=0;
    unsigned long ns=millis();
    LOG_CAM("[RESTORE] nsec sync-scan loop ENTER (qrScanOnce path) running=%d hwReady=%d\n",
            (int)cameraRunning,(int)cameraHwReady);
    unsigned long lastNsecQR=0;
    while(millis()-ns<30000){
      btn4.poll();
      if(btn4.isPressed()){ g_airgapLivePreview=false; cameraStop(); return false; }   // BACK = cancel
      if(!qrFound&&(millis()-lastNsecQR>QR_AIRGAP_SCAN_INTERVAL_MS)){
        qrScanOnce();          // grabs, draws the live preview, decodes; sets qrFound
        lastNsecQR=millis();   // stamp AFTER the scan (V22.2: true inter-scan gap)
        delay(5);              // brief yield so the camera ISR/DMA can quiesce
      }
      if(qrFound){
        qrFound=false; g_airgapLivePreview=false; cameraStop();
        clearButtonPending();  // drop presses queued during the blocking scan
        // NEVER log the QR content here — on this path it IS the user's
        // Nostr private key (nsec/hex). Length only. (SEC_1 finding 1 class,
        // worst instance: full key material to serial.)
        LOG_CAM("[NSEC] QR scanned (%d chars)\n", strlen(qrResultBuf));
        // Parse nsec - bech32 (nsec1...) or raw 64-char hex
        String raw=String(qrResultBuf);
        raw.trim();
        LOG_CAM("[NSEC] trimmed length: %d (need 63 for nsec1 or 64 for hex)\n", raw.length());
        String data;                 // hoisted from the bech32 branch so the wipe guard covers it
        uint8_t privBytes[32]={0};
        uint8_t bits5[64]={0};       // hoisted for the same reason
        bool parsed=false;
        // SEC_1 finding 6: raw/data are heap String copies of the user's
        // private key; privBytes/bits5 hold it decoded. Wipe on EVERY exit —
        // the destructor runs on success and on each early error return.
        struct NsecWipe {
          String &r, &d; uint8_t *pb, *b5;
          ~NsecWipe(){
            wipeString(r); wipeString(d);
            mbedtls_platform_zeroize(pb, 32);
            mbedtls_platform_zeroize(b5, 64);
          }
        } _nsecWipe{ raw, data, privBytes, bits5 };

        if(raw.startsWith("nsec1")||raw.startsWith("NSEC1")){
          // Bech32 decode
          // Bech32 charset
          const char* CHARSET="qpzry9x8gf2tvdw0s3jn54khce6mua7l";
          // Convert bech32 string to 5-bit values, then to 8-bit bytes
          data=raw.substring(5); // skip "nsec1"
          data.toLowerCase();
          // Remove checksum (last 6 chars)
          if(data.length()<40){ dispError("nsec too short");errorPause(); return false; }
          data=data.substring(0,data.length()-6);
          // Decode each char to 5-bit value
          int n5=0;
          bool ok=true;
          for(int i=0;i<(int)data.length()&&n5<64;i++){
            const char* p=strchr(CHARSET,data[i]);
            if(!p){ ok=false; break; }
            bits5[n5++]=(uint8_t)(p-CHARSET);
          }
          if(!ok){ dispError("Bad nsec chars");errorPause(); return false; }
          // Convert 5-bit groups to 8-bit bytes
          uint32_t acc=0; int bits=0; int outLen=0;
          for(int i=0;i<n5;i++){
            acc=(acc<<5)|bits5[i]; bits+=5;
            while(bits>=8&&outLen<32){
              privBytes[outLen++]=(acc>>(bits-8))&0xFF;
              bits-=8;
            }
          }
          if(outLen==32) parsed=true;
          else{ dispError("nsec decode failed");errorPause(); return false; }
        } else if(raw.length()==64){
          // Raw hex private key
          if(fromHex(raw.c_str(),privBytes,32)) parsed=true;
        }
        LOG_CAM("[NSEC] parsed=%d\n", parsed);  // never log key bytes, even one
        if(!parsed){ dispError("Invalid nsec format");errorPause(); return false; }
        // Derive public key
        if(!curve_xonly_key(privBytes,pub_out)){ dispError("Key derive failed");errorPause(); return false; }
        memcpy(priv_out,privBytes,32);
        keyIsNsecImport=true;
        return true;
      }
      delay(10);
    }
    g_airgapLivePreview=false; cameraStop(); return false;   // timeout
  } else if(useQR){
    // Seed phrase QR scan path
    spr.fillSprite(C_BG);
    uiHeader("SCAN SEED QR",C_EB_BRASS);
    fSet(F_BODY); spr.setTextColor(C_DIM);
    fDrawCentre("Scan your seed phrase QR",120,80); fEnd();
    uiCornerAnswers("BACK", "");   // 16 Dec 2026: the corner word, as on the other pages
    dispPush(); delay(800);
    // V22.x: same entry sequence as the nsec path above — pwrBoost is the fix
    // for the frozen-preview symptom (80MHz cut the scan+preview rate to ~1/3).
    pwrBoost();
    camHoldWake();    // 10q
    cameraStart(); qrFound=false;
    if(!cameraRunning) return false;   // start failed — error screen already shown
    for(int _f=0; _f<4; _f++){          // stale-frame flush (fb_count=1 resident)
      camera_fb_t* _sf=esp_camera_fb_get();
      if(_sf) esp_camera_fb_return(_sf);
      vTaskDelay(pdMS_TO_TICKS(25));
    }
    qrResultBuf[0]=0;
    qrDiagReset(); qrDumpReset();
    // V22.x FIX: same no-live-view bug as the nsec path above — migrated from the
    // dead triggerQRScan/dispPreview background-task pattern to synchronous
    // qrScanOnce(), which draws the live feed itself. See the nsec loop comment.
    g_airgapLivePreview=true; g_airgapUrGot=0; g_airgapUrTotal=0;
    LOG_CAM("[RESTORE] seed sync-scan loop ENTER (qrScanOnce path) running=%d hwReady=%d\n",
            (int)cameraRunning,(int)cameraHwReady);
    unsigned long qs=millis();
    unsigned long lastSeedQR=0;
    while(millis()-qs<30000){
      btn4.poll();
      if(btn4.isPressed()){ g_airgapLivePreview=false; cameraStop(); return false; }   // BACK = cancel
      if(!qrFound&&(millis()-lastSeedQR>QR_AIRGAP_SCAN_INTERVAL_MS)){
        qrScanOnce();          // grabs, draws the live preview, decodes; sets qrFound
        lastSeedQR=millis();   // stamp AFTER the scan (V22.2: true inter-scan gap)
        delay(5);
      }
      if(qrFound){
        qrFound=false; g_airgapLivePreview=false; cameraStop();
        clearButtonPending();  // drop presses queued during the blocking scan
        strncpy(mnemonic_in,qrResultBuf,sizeof(mnemonic_in)-1); break;
      }
      delay(10);
    }
    if(!mnemonic_in[0]){ g_airgapLivePreview=false; cameraStop(); return false; }   // timeout
  } else {
    // Word entry path
    char words[24][12]={};
    // Guard rather than trailing memset: the cancel path below returns
    // mid-entry with words[] partially filled (SEC_1 finding 6).
    struct WordsWipe { void* w; size_t n; ~WordsWipe(){ mbedtls_platform_zeroize(w,n); } }
      _wordsWipe{ words, sizeof(words) };
    if(useCard){ if(!scRestoreFromCard(word_count, words)) return false; }
    else for(int w=0;w<word_count;w++){
      if(!enterOneWord(w+1,word_count,words[w])){
        if(w>0){ w-=2; continue; }
        return false;
      }
    }
    for(int w=0;w<word_count;w++){ if(w>0) strcat(mnemonic_in," "); strcat(mnemonic_in,words[w]); }
  }

  // F4: VALIDATE THE BIP-39 CHECKSUM BEFORE DERIVING. This path previously
  // went straight from words to PBKDF2, so a mistyped word that happens to
  // exist in the wordlist restored a DIFFERENT, PERFECTLY VALID WALLET with
  // no error. The user then sees an empty balance and cannot tell a typo
  // from a theft. Catch it here, while they can still fix it.
  {
    // Validate mnemonic_in, NOT the word-entry array: `words` is scoped to the
    // manual-entry branch, and the QR-scan path populates mnemonic_in without
    // ever touching it. Both paths converge here.
    char _mtmp[300]; strncpy(_mtmp, mnemonic_in, sizeof(_mtmp)-1);
    _mtmp[sizeof(_mtmp)-1] = 0;
    const char* _wp[24]; int _wc = 0;
    for(char* t = strtok(_mtmp, " "); t && _wc < 24; t = strtok(NULL, " "))
      _wp[_wc++] = t;
    bool _mok = (_wc == 12 || _wc == 24) && bip39_validate_mnemonic(_wp, _wc);
    mbedtls_platform_zeroize(_mtmp, sizeof(_mtmp));
    if(!_mok){
      dispError("Checksum failed - check words");
      errorPause();
      return false;
    }
  }

  uint8_t seed[64]={0};
  // SEC_1 finding 6: the three error returns inside the derive block below
  // previously left a (possibly fully derived) seed on the stack. Guard
  // wipes it on every exit; the success path's explicit memset stays as
  // belt-and-braces.
  struct SeedWipe { uint8_t* s; ~SeedWipe(){ mbedtls_platform_zeroize(s,64); } }
    _seedWipe{ seed };

  // ── BIP-39 passphrase (optional) + fingerprint confirm ─────────────────
  // Words checksum-valid; now ask whether the wallet used a passphrase, then
  // derive and show the master fingerprint BEFORE anything is sealed. A
  // wrong passphrase (or wrong words that still pass the checksum) is
  // caught here by the owner comparing the number, not by an empty balance
  // later. BACK on the fingerprint screen returns to the passphrase choice
  // with the words kept; BACK on the choice abandons the restore.
  {
    char pass[PP_MAX+1]={0};
    uint8_t seedWords[64]={0}, fpW[4]={0}, fpF[4]={0};
    struct PassWipe { char* p; uint8_t* sw; ~PassWipe(){
      mbedtls_platform_zeroize(p,PP_MAX+1); mbedtls_platform_zeroize(sw,64); } }
      _passWipe{ pass, seedWords };
    int ppMode = PP_MODE_NONE;
    while(true){
      bool rehearsed=false;
      int m = ppCollectMode(pass, sizeof pass, true, &rehearsed);
      if(m<0) return false;                        // abandon restore
      ppMode = m;
      bool hasPass = (ppMode==PP_MODE_BAKED) || (ppMode==PP_MODE_SESSION && rehearsed);
      dispEmberWorking("Restoring","DERIVING KEY",nullptr);
      {
        BgSpin _spin(C_EB_BRASS);
        // Words-only seed first: it is the final seed when there is no
        // passphrase, and the "words only" fingerprint when there is one.
        if(!bip39_mnemonic_to_seed(mnemonic_in,"",seedWords)){ dispError("Seed failed");errorPause(); return false; }
#ifdef FAVILLA_PK_RESTORABLE
        pkrPendingFromSeed(seedWords);   // restorable passkeys follow the words, never the passphrase
#endif
        if(!ppMasterFingerprint(seedWords,fpW)){ dispError("Fingerprint failed");errorPause(); return false; }
        if(hasPass){
          if(!bip39_mnemonic_to_seed(mnemonic_in,pass,seed)){ dispError("Seed failed");errorPause(); return false; }
          if(!ppMasterFingerprint(seed,fpF)){ dispError("Fingerprint failed");errorPause(); return false; }
        } else {
          memcpy(seed, seedWords, 64); memcpy(fpF, fpW, 4);
        }
      }
      LOG_KEY("[PASS] restore: passphrase=%s fp=%02x%02x%02x%02x\n",
              hasPass?"yes":"no", fpF[0],fpF[1],fpF[2],fpF[3]);
      if(ppFingerprintConfirm(fpW, fpF, hasPass, true)) break;
      // Back to the passphrase choice: forget this derivation.
      mbedtls_platform_zeroize(seed,64);
      mbedtls_platform_zeroize(pass,sizeof pass);
    }
    // v4: per-session wallet. What gets sealed is the ENTROPY; the Nostr
    // identity derives from the words alone; the rehearsal passphrase (if
    // any) was only for the fingerprint screen and is forgotten here.
    pendingRestoreMode = (uint8_t)ppMode;
    mbedtls_platform_zeroize(pendingRestoreEntropy, sizeof(pendingRestoreEntropy)); pendingRestoreWc=0;
    if(ppMode==PP_MODE_SESSION){
      memcpy(seed, seedWords, 64);
      char _mt[300]; strncpy(_mt, mnemonic_in, sizeof(_mt)-1); _mt[sizeof(_mt)-1]=0;
      const char* _wp[24]; int _wc=0;
      for(char* t=strtok(_mt," "); t && _wc<24; t=strtok(NULL," ")) _wp[_wc++]=t;
      int elen=0;
      bool eok = bip39_words_to_entropy(_wp, _wc, pendingRestoreEntropy, &elen);
      mbedtls_platform_zeroize(_mt, sizeof(_mt));
      if(!eok || !(elen==16 || elen==32)){ dispError("Entropy failed");errorPause(); return false; }
      pendingRestoreWc=_wc;
    }
  }

  dispEmberWorking("Restoring","DERIVING KEY",nullptr);
  // 11fp (26 Nov 2026): both Nostr keys from the words, the standard NIP-06
  // one and the pre-Dec 2026 Favilla one, then the owner sees the npub before
  // anything is saved. The old one is reached only by holding UP for 5 s.
  uint8_t pOld[32], pubOld[32];
  struct OldWipe { uint8_t* a; uint8_t* b; ~OldWipe(){ fav_wipe(a, 32); fav_wipe(b, 32); } } _oldWipe{ pOld, pubOld };
  {
    // Live spinner during the derivation. return false on any failure
    // unwinds this scope (stopping the spinner) before returning from the fn.
    BgSpin _spin(C_EB_BRASS);
    if(!nostr_key_from_seed(seed, false, priv_out) || !nostr_key_from_seed(seed, true, pOld)){ dispError("Derive failed");errorPause(); return false; }
    if(!curve_xonly_key(priv_out,pub_out) || !curve_xonly_key(pOld,pubOld)){ dispError("Key setup failed (E3)");errorPause(); return false; }
  }
  if(!restoreNostrPick(priv_out, pub_out, pOld, pubOld)) return false;   // BACK: the restore is abandoned, nothing saved
  keyIsNsecImport=false;
  // Stash the seed for the ST_PIN_ENTRY save step. We can't save now
  // because the new PIN (needed to encrypt) hasn't been chosen yet. The
  // pending buffer is zeroised on save, on sleep, and on any restore-
  // abort path (see calls to memset(pendingRestoreSeed,...)).
  memcpy(pendingRestoreSeed, seed, 64);
  pendingRestoreSeedValid = true;
  fav_wipe(seed, sizeof(seed)); fav_wipe(mnemonic_in, sizeof(mnemonic_in));
  return true;
}


// ── First-run onboarding ────────────────────────────────────────────────────
// Shown once at boot when no key is stored. Two clean choices that route into
// the existing flows. Sets nextState and returns. No BACK target (there's
// nothing behind first-run), so the selector is drawn without a back action.
// ── First impression ────────────────────────────────────────────────────────
// The wordmark alone (Archivo lockup), on black. No header, no footer,
// no chrome of any kind — this is the first thing an owner ever sees and the
// product's whole argument is restraint. Everything else on this screen exists
// only to say "press this".
// 29 Oct 2026 (page language): the end-of-setup page. Tracked label, the lit
// ember, one headline (Archivo Bold 28), up to two grey lines, and the action
// as a tracked footer. No pill, no status footer. Waits for ENTER.
static void obFinishPage(const char* label, const char* head, const char* l1, const char* l2,
                         const char* action, uint16_t l1col = C_EB_GREY){
  spr.fillSprite(C_BG);
  uiTrackLabel(label, 120, 14, C_EB_GREY);
  ebMarkSmall(101, 40, 6, 2);
  fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
  spr.drawString(head, 120 - spr.textWidth(head)/2, 94);
  fEndHard(); spr.loadFont(FONT_Archivo_Regular_13);
  if(l1){ spr.setTextColor(l1col);    spr.drawString(l1, 120 - spr.textWidth(l1)/2, 136); }
  if(l2){ spr.setTextColor(C_EB_GREY); spr.drawString(l2, 120 - spr.textWidth(l2)/2, 154); }
  fEndHard();
  uiTrackLabel(action, 120, 204, C_EB_BRASS);
  dispPush();
  clearButtonPending();
  bool d=false; while(!d){ btn1.poll();btn2.poll();btn3.poll();btn4.poll();
    if(btn2.isPressed()) d=true; esp_task_wdt_reset(); delay(20); }
  buzzerOK();
}
static void obWelcome(){
  while(true){
    spr.fillSprite(C_BG);
    int wTotal = ebDrawWordmark(78, 255);   // brand lockup (4 Oct 2026)
    int x0     = (240 - wTotal) / 2;
    // Hairline under the wordmark, inset to its width — a rule the full width
    // of the screen would frame the text; this one underlines it.
    spr.drawFastHLine(x0, 122, wTotal, C_BORDER2);
    // A FACT, not a slogan. "Your keys, your device" is the most recycled line
    // in Bitcoin and says nothing this device does not share with every other
    // one. The radios are genuinely down for the whole of setup, so say that
    // instead — it is checkable, it is the actual behaviour, and no competitor's
    // first screen can claim it.
    //
    // Rendered as a STATUS, in the device's own vocabulary: accent dot plus a
    // small caps label, the same pattern uiHeader uses for mode everywhere else.
    // A sentence here would read as marketing; a status reads as instrumentation.
    {
      fSet(F_HEAD_SM); spr.setTextColor(C_EB_BRASS);
      const char* st = "AIR-GAPPED SETUP";
      int tw = spr.textWidth(st);
      int x0 = (240 - (tw + 14)) / 2;
      spr.drawString(st, x0 + 14, 138);
      fEnd();
      spr.fillSmoothCircle(x0 + 4, 143, 3, C_EB_BRASS, C_BG);
    }
    ebMarkSmall(101, 28, 6, 2);   // 29 Oct 2026 (board O1): the ember above the lockup
    uiTrackLabel("PRESS ANY BUTTON", 120, 204, C_EB_BRASS);   // any button does begin
    dispPush();
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      if(btn1.isPressed()||btn2.isPressed()||btn3.isPressed()||btn4.isPressed()) return;
      esp_task_wdt_reset(); delay(10);
    }
  }
}

// ── The four buttons, drawn where they physically are ───────────────────────
// A KEY has no labels on the case. Rather than explain the buttons in prose on
// every screen, show them once, in plan view, with each label sitting at the
// corner its button occupies. Physical map (see BTN*_GPIO): BTN4 top-left =
// scroll up, BTN3 top-right = scroll down, BTN2 bottom-left = back, BTN1
// bottom-right = enter.
static void obButtons(){
  const int BX = 80, BY = 80, BW = 80, BH = 80;   // device body — SQUARE, centred
  while(true){
    spr.fillSprite(C_BG);
    uiAsk("Four buttons", "One at each corner");   // 29 Oct 2026: page language

    // The device, in plan view: body, screen, and a dot at each corner where a
    // button actually is.
    spr.drawRoundRect(BX, BY, BW, BH, 10, C_BORDER2);
    spr.fillRoundRect(BX + 12, BY + 12, BW - 24, BH - 24, 4, C_PANEL);
    const int dx1 = BX + 6,  dx2 = BX + BW - 6;
    const int dy1 = BY + 6,  dy2 = BY + BH - 6;
    spr.fillSmoothCircle(dx1, dy1, 3, C_EB_BRASS, C_BG);
    spr.fillSmoothCircle(dx2, dy1, 3, C_EB_BRASS, C_BG);
    spr.fillSmoothCircle(dx1, dy2, 3, C_EB_BRASS, C_BG);
    spr.fillSmoothCircle(dx2, dy2, 3, C_EB_BRASS, C_BG);

    // Leaders from each dot out to its label, so the mapping is unambiguous.
    spr.drawFastHLine(40, dy1, dx1 - 43, C_BORDER2);
    spr.drawFastHLine(dx2 + 3, dy1, 200 - dx2 - 3, C_BORDER2);
    spr.drawFastHLine(40, dy2, dx1 - 43, C_BORDER2);
    spr.drawFastHLine(dx2 + 3, dy2, 200 - dx2 - 3, C_BORDER2);

    fSet(F_HEAD_SM);
    spr.setTextColor(C_EB_BRASS);
    spr.drawString("SCROLL", 10, dy1 - 18);
    { const char* r = "SCROLL"; int w = spr.textWidth(r); spr.drawString(r, 230 - w, dy1 - 18); }
    spr.setTextColor(C_EB_GREY);
    spr.drawString("BACK", 10, dy2 + 6);
    { const char* r = "ENTER"; int w = spr.textWidth(r); spr.drawString(r, 230 - w, dy2 + 6); }
    fEnd();

    fSet(F_BODY); spr.setTextColor(C_TEXT2);
    fDrawCentre("Enter accepts. Back undoes.", 120, 190); fEnd();
    uiTrackLabel("ENTER TO CONTINUE", 120, 196, C_EB_BRASS);   // 11iw: in ENTER's corner, clear of the line above
    dispPush();
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      if(btn2.isPressed()) return;      // engine btn2 = physical ENTER
      esp_task_wdt_reset(); delay(10);
    }
  }
}

// 11jc: is this KEY genuine, asked before anything else. A fake would want the PINs and,
// worse, the recovery words of somebody restoring, so the check comes before both.
// The attestation key is made in the factory: no PIN, no words and no radio are needed.
static void obIconCheck(int x, int y, uint16_t c, uint16_t bg){ blitA4(MENU_ICON_32_VERIFY, 32, 32, 16, x + 16, y + 16, c, bg); }
static void obIconArrow(int x, int y, uint16_t c, uint16_t){
  spr.drawWideLine(x + 7, y + 16, x + 25, y + 16, 2, c);
  spr.drawWideLine(x + 16, y + 7, x + 25, y + 16, 2, c); spr.drawWideLine(x + 16, y + 25, x + 25, y + 16, 2, c);
}
// One question, two cards. Returns 0 or 1, or -1 for BACK.
static int obTwoCards(const char* label, const char* ask, const char* t0, const char* d0, void (*i0)(int,int,uint16_t,uint16_t),
                      const char* t1, const char* d1, void (*i1)(int,int,uint16_t,uint16_t)){
  int sel = 0;
  clearButtonPending();
  while(true){
    spr.fillSprite(C_BG);
    uiTrackLabel(label, 120, 14, C_EB_GREY);
    fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
    spr.drawString(ask, 120 - spr.textWidth(ask)/2, 38);
    fEndHard();
    ppCard32(88,  64, t0, d0, sel == 0, C_EB_BRASS, i0);
    ppCard32(160, 64, t1, d1, sel == 1, C_EB_BRASS, i1);
    dispPush();
    while(true){
      btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
      if(btn1.isPressed() || btn3.isPressed()){ sel ^= 1; break; }
      if(btn2.isPressed()){ delay(200); return sel; }
      if(btn4.isPressed()){ delay(200); return -1; }
      esp_task_wdt_reset(); delay(10);
    }
    delay(200);
  }
}
// Leaves when the KEY has shown its reply (the phone says the result) or on SKIP.
static void obGenuine(){
  while(true){
    int c = obTwoCards("BEFORE YOU START", "Is it genuine?", "CHECK IT", "With your phone", obIconCheck, "SKIP", "Straight to set up", obIconArrow);
    if(c == 1) return;
    if(c == 0 && runAttestFlow()) return;
  }
}
// "Set up as new", not "new wallet": the words are behind Nostr and the vault as well as Bitcoin.
static int obNewOrRestore(){
  while(true){
    int c = obTwoCards("SET UP", "New or restore?", "SET UP AS NEW", "New recovery words", ppIconNewWallet32, "RESTORE", "Words, QR or nsec", ppIconRestore32);
    if(c >= 0) return c;
    obGenuine();   // BACK: the page before
  }
}

void runOnboarding(){
  obWelcome();
  obButtons();
  obGenuine();
  while(true){
    int choice = obNewOrRestore();

    if(choice==0){
      // Create new wallet → fresh BIP-39 seed. Routes through ST_PIN_ENTRY with
      // pinModeNew=true (the new-key generation runs after the PIN is set).
      // ── Two-PIN explainer ───────────────────────────────────────────────
      // The spend explainer used to appear AFTER the daily PIN was already
      // set, so the first code was chosen by someone who did not yet know a
      // second one existed. State the model once, here, before either.
      {
        bool tp=false;
        while(!tp){
          // 29 Oct 2026 (board O2): an explainer, so no cards (two cards
          // read as a choice). Label, two named PINs with what each opens.
          spr.fillSprite(C_BG);
#ifdef FAVILLA_PASSKEY_DOOR
          // 30 Oct 2026: three PINs. Same label + headline pair per PIN, the
          // descriptions dropped so three fit above the footer (rows 54 px).
          uiTrackLabel("THREE PINS", 120, 14, C_EB_GREY);
          const char* nm[3] = {"NOSTR PIN", "BTC PIN", "VAULT PIN"};
          const char* hd[3] = {"Opens Nostr", "Moves Bitcoin", "Signs you in"};
          for(int i = 0; i < 3; i++){
            int y = 40 + i * 54;
            uiTrackLabel(nm[i], 120, y, C_EB_BRASS);
            fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
            spr.drawString(hd[i], 120 - spr.textWidth(hd[i])/2, y + 16); fEndHard();
          }
#else
          uiTrackLabel("TWO PINS", 120, 14, C_EB_GREY);
          const char* nm[2] = {"NOSTR PIN", "BTC PIN"};
          const char* hd[2] = {"Opens Nostr", "Moves Bitcoin"};
          const char* ds[2] = {"Every day. Notes and messages.", "Only for sending. Kept different."};
          for(int i = 0; i < 2; i++){
            int y = 44 + i * 74;
            uiTrackLabel(nm[i], 120, y, C_EB_BRASS);
            fEndHard(); spr.loadFont(FONT_Archivo_Bold_28_full); spr.setTextColor(C_EB_INK);
            spr.drawString(hd[i], 120 - spr.textWidth(hd[i])/2, y + 16);
            fEndHard(); spr.loadFont(FONT_Archivo_Regular_13); spr.setTextColor(C_EB_GREY);
            spr.drawString(ds[i], 120 - spr.textWidth(ds[i])/2, y + 50); fEndHard();
          }
#endif
          uiTrackLabel("ENTER TO SET THEM", 120, 204, C_EB_BRASS);

          dispPush();
          while(true){ btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
            if(btn2.isPressed()){ tp=true; break; }
            esp_task_wdt_reset(); delay(10); }
          delay(200);
        }
      }
      fav_wipe(pinBuf, sizeof(pinBuf)); pinDigit=0; pinConfirm=false;
      pinModeNew=true; restoringKey=false; prefer24Words=true;
      // Two-door: begin the 4-phase PIN capture (daily set/confirm, spend
      // set/confirm). Clear captured-PIN buffers so a re-entered onboarding
      // never inherits stale digits.
      pinPhase=PINPHASE_DAILY_SET; spendExplainerShown=false;
      fav_wipe(dailyPinBuf, sizeof(dailyPinBuf)); fav_wipe(spendPinBuf, sizeof(spendPinBuf)); fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf));
      clearButtonPending();
      nextState=ST_PIN_ENTRY;
      return;
    }

    // Restore wallet → pick word count, run the restore flow, then set the PIN
    // (mirrors the Key-menu restore path exactly).
    // Same card language as the create path. This screen is the ONLY thing a
    // restoring owner sees before typing 24 words, so it should not be the one
    // screen in the flow that looks like the old product.
    //
    // Unlike the create path, 24 is NOT preselected here: the user already HAS
    // a phrase and is telling us its length, not choosing a strength. Starting
    // on 12 would be equally arbitrary, so the order matches the create screen
    // (24 on top) but the highlight is simply where the cursor starts, and
    // getting it wrong costs a press, not a weaker key.
    // 29 Oct 2026 (board N2): one list - 24 WORDS, 12 WORDS, SEED QR, NSEC -
    // instead of "how many words" then "how do you have your key". Three
    // cards show at a time; NSEC is one press below. Cursor starts on 24.
    int rwc = 24;
    { int rsel = 0; bool rdone = false, rback = false;
      // 22 Dec 2026: SEED CARD, the words printed by hand on the card, read by the camera.
      const int RN = 5;
      static const char* rN[RN] = {"24 WORDS", "12 WORDS", "SEED CARD", "SEED QR", "NSEC"};
      static const char* rD[RN] = {"Type them in", "Type them in", "Scan your written words", "Scan a backup QR", "Nostr key only"};
      while(!rdone && !rback){
        spr.fillSprite(C_BG);
        uiTrackLabel("RESTORE", 120, 14, C_EB_GREY);
        int top = rsel < 3 ? 0 : rsel - 2;   // three show at a time
        for(int k = 0; k < 3; k++){
          int i = top + k;
          void (*ic)(int,int,uint16_t,uint16_t) = (i < 3) ? ppIconWords : (i == 3 ? ppIconQr : ppIconKey);
          ppCard(40 + k * 60, 54, rN[i], rD[i], rsel == i, C_EB_BRASS, ic);
        }
        if(top < 2){ fSet(F_SMALL); spr.setTextColor(C_EB_GREY); fDrawCentre(top == 0 ? "2 more below" : "1 more below", 120, 222); }
        dispPush();
        while(true){
          btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
          if(btn1.isPressed()){ rsel = (rsel + 1) % RN; break; }
          if(btn3.isPressed()){ rsel = (rsel + RN - 1) % RN; break; }
          if(btn2.isPressed()){ rdone = true; break; }
          if(btn4.isPressed()){ rback = true; break; }   // BACK → top-level choice
          esp_task_wdt_reset(); delay(10);
        }
        delay(200);
      }
      if(rback) continue;
      rwc = (rsel == 1) ? 12 : 24;
      g_restoreMethodPreset = (rsel <= 1) ? 0 : (rsel == 2 ? 3 : rsel == 3 ? 1 : 2);
      if(rsel == 2){   // the card: how many words are on it
        int c = 0; bool go = false, no = false;
        while(!go && !no){
          spr.fillSprite(C_BG);
          uiTrackLabel("SEED CARD", 120, 14, C_EB_GREY);
          ppCard(60,  62, "24 WORDS", "Two cards, four sides", c == 0, C_EB_BRASS, ppIconWords);
          ppCard(130, 62, "12 WORDS", "One card, two sides",   c == 1, C_EB_BRASS, ppIconWords);
          dispPush();
          while(true){
            btn1.poll(); btn2.poll(); btn3.poll(); btn4.poll();
            if(btn1.isPressed() || btn3.isPressed()){ c ^= 1; break; }
            if(btn2.isPressed()){ go = true; break; }
            if(btn4.isPressed()){ no = true; break; }
            esp_task_wdt_reset(); delay(10);
          }
          delay(200);
        }
        if(no){ g_restoreMethodPreset = -1; continue; }
        rwc = c == 1 ? 12 : 24;
      }
    }
    uint8_t rpriv[32]={0},rpub[32]={0};
    if(runRestoreFlow(rwc,rpriv,rpub)){
      memcpy(pendingRestoreKey,rpriv,32);
      memcpy(wallet.pub,rpub,32);
      fav_wipe(wallet.priv, 32);
      wallet.exists=false; wallet.unlocked=false; UV_FORGET();
      fav_wipe(pinBuf, sizeof(pinBuf)); pinDigit=0; pinConfirm=false; pinModeNew=true; restoringKey=true;
      pinPhase=PINPHASE_DAILY_SET; spendExplainerShown=false;
      fav_wipe(dailyPinBuf, sizeof(dailyPinBuf)); fav_wipe(spendPinBuf, sizeof(spendPinBuf)); fav_wipe(passkeyPinBuf, sizeof(passkeyPinBuf));
      clearButtonPending();
      nextState=ST_PIN_ENTRY;
      return;
    }
    // Restore cancelled or failed (runRestoreFlow paints its own errors) →
    // loop back to the onboarding choice so the user can try again.
  }
}
