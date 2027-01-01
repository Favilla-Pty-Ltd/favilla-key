// key/scan.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Scanning QR codes; includes the bench-only entropy, camera and RAM tests.

// ── V21_2: SYNCHRONOUS scan (main-loop, no task) ───────────────────────────
// Root-cause history: driving the camera from a pinned task (core 1) produced a
// persistent "cam_hal: FB-SIZE: 0" wall — fb_get never completed a frame from
// that context, then the heap corrupted. The warmup grab from the MAIN context
// always returns a full frame first try, so the camera + fb_get path is healthy
// from the main loop. This function runs the exact same grab+quirc decode as
// qrScanTask, synchronously, on the main loop's (large, proven) stack. One
// camera owner, one context, deterministic — the solid path for airgap signing.
// Returns true if a QR payload was decoded into qrResultBuf (qrFound also set).
// qrScanTask is retained below but unused (reversible).
//
// V21_2: persistent quirc instance, reused across frames within a scan session.
// Created lazily in qrScanOnce(), freed by quircScanFree() from cameraStop().
static struct quirc* g_scanQuirc=NULL;
static int g_scanQuircW=0, g_scanQuircH=0;
// (g_airgapLivePreview / g_airgapUrGot / g_airgapUrTotal moved up beside
//  qrTaskRunning — see "Camera preview" section — so runRestoreFlow can use them.)
static void quircScanFree(){
  // V22.3 FIX (contiguous-RAM erosion across scan restarts -> camera starved ->
  // id=0 flood): do NOT destroy the persistent scan quirc here anymore. Creating
  // and destroying its ~128KB PSRAM working buffer on every scan session was
  // fragmenting PSRAM (free returned the block to a non-contiguous gap, so the
  // largest contiguous block shrank each cycle) and the camera driver's matching
  // alloc/free churn eroded contiguous INTERNAL RAM the same way (86KB->61KB->...
  // observed), dropping below the OV2640 DMA floor (~40KB) so the sensor produced
  // torn/garbage frames and quirc could no longer even locate the finder patterns.
  // Fix: allocate g_scanQuirc EXACTLY ONCE (lazily in qrScanOnce) and keep it for
  // the life of the process. 128KB held permanently out of 8MB PSRAM is free in
  // practice, and the big block is now allocated once ever -> zero per-scan
  // fragmentation. This is what gets capture back to a clean state (id=1 c=53),
  // which is the prerequisite for the rounded-module read to be testable at all.
  // (Kept as a function, now a no-op, so all existing call sites stay valid.)
}
// V22.3: explicit teardown for the rare cases that truly need the PSRAM back
// (none in the normal scan path). Not called from cameraStop anymore.
static void quircScanDestroy(void) __attribute__((unused));
static void quircScanDestroy(){
  if(g_scanQuirc){
    quirc_destroy(g_scanQuirc); g_scanQuirc=NULL; g_scanQuircW=0; g_scanQuircH=0;
  }
}
#ifdef FAVILLA_DICE_ROLL
#include "dice_roll.h"
#endif
#ifdef FAVILLA_ENTROPY_CAPTURE
#include "entropy_capture.h"
#endif
#ifdef FAVILLA_ENTROPY_RESTART
#include "entropy_restart.h" // needs cameraPowerUp/Down + cameraSuspendHW/ResumeHW
#endif
#ifdef FAVILLA_ENTROPY_OVERLAY
#include "entropy_overlay.h" // needs showQR, camera, se_random
#endif
#ifdef FAVILLA_BENCH_PROBES
#include "rce_sim.h"         // 19 Oct 2026: Settings > Device > Advanced > RCE sim (bench env only)
#include "ram_test.h"        // 19 Oct 2026: Settings > Device > Advanced > RAM test (bench env only)
#include "memscan.h"        // 11fk (issue #77): mem scan <words> (bench env only)
#endif
bool qrScanOnce(){
  // 10q: the scan record. One call = one grab (+ decode + preview).
  // 10y: on the first grab of each scan, measure what the sensor really sends.
  // (10w/10x were wrong: on the S3 the sensor clock is not an LEDC timer, it
  // is the LCD_CAM peripheral's own CAM_CLK, routed to the XCLK pin.)
#ifdef FAVILLA_CAM_MEASURE   // 1 Jan 2027: it held back the first picture of every scan by half a second; for a bench that asks
  if(g_scanRec.on && g_scanRec.calls == 0 && cameraRunning){
    const uint32_t t0 = micros(); int v = gpio_get_level((gpio_num_t)CAM_PIN_VSYNC), edges = 0, pclkToggles = 0, pc = gpio_get_level((gpio_num_t)CAM_PIN_PCLK);
    while(micros() - t0 < 500000){
      const int nv = gpio_get_level((gpio_num_t)CAM_PIN_VSYNC); if(nv && !v) edges++; v = nv;
      const int np = gpio_get_level((gpio_num_t)CAM_PIN_PCLK); if(np != pc) pclkToggles++; pc = np;
    }
    g_scanRec.vsyncPerSec = edges * 2; g_scanRec.pclkSeen = pclkToggles;
    g_scanRec.camClkSel = LCD_CAM.cam_ctrl.cam_clk_sel; g_scanRec.camClkDiv = LCD_CAM.cam_ctrl.cam_clkm_div_num;
  }
#endif
  struct ScanCall { uint32_t t0 = micros(); ~ScanCall(){
    if(!g_scanRec.on) return;
    const uint32_t now = millis(), us = micros() - t0;
    g_scanRec.calls++; g_scanRec.callUs += us;
    if(us / 1000 > g_scanRec.maxCallMs) g_scanRec.maxCallMs = us / 1000;
    if(g_scanRec.lastEnd){ const int32_t gap = (int32_t)(now - us / 1000 - g_scanRec.lastEnd); if(gap > (int32_t)g_scanRec.maxGapMs) g_scanRec.maxGapMs = (uint32_t)gap; }
    g_scanRec.lastEnd = now;
    const int mhz = (int)getCpuFrequencyMhz(); if(mhz < g_scanRec.minMhz) g_scanRec.minMhz = mhz; if(mhz > g_scanRec.maxMhz) g_scanRec.maxMhz = mhz;
    const uint32_t fi = heap_caps_get_free_size(MALLOC_CAP_INTERNAL); if(fi < g_scanRec.minInt) g_scanRec.minInt = fi;
  } } _scanCall;
  // 1 Jan 2027, the OV5640: pictures whose lines slip (cam5640.h). They are not shown, and three in a row change the
  // sensor's output drive. After six changes it is shown as it is: a frozen picture would say nothing.
  static uint32_t ovfAt = 0; static uint8_t ovfRun = 0, ovfCures = 0;
  const bool is56 = camIs5640(esp_camera_sensor_get());
  if(g_scanRec.calls == 0 || !is56){ ovfAt = g_cam_fb_ovf; ovfRun = ovfCures = 0; }
  if(ovfRun >= 3 && ovfCures < 6){ cam5640Redrive(esp_camera_sensor_get(), ovfCures++); ovfAt = g_cam_fb_ovf; ovfRun = 0; }
  qrFound=false;
  esp_task_wdt_reset();   // V21_2: scan loop can be long; keep loopTask WDT fed
  // V22.x: CONDITIONAL stale-frame drain. With fb_count=1 + GRAB_LATEST, fb_get
  // can hand back the SAME buffer as last cycle (the frame still showing the
  // PREVIOUS UR part) — so on a static aim the collection wouldn't advance until
  // the user moved the camera. BUT draining EVERY cycle halves the capture rate
  // and made animated collection choppy / drop parts. Compromise: only drain when
  // the LAST cycle found nothing (qrScanLastFound==false) — i.e. we're genuinely
  // stuck on a stale/blank frame and need to force a fresh capture. When parts are
  // actively flowing (last cycle decoded a QR), skip the drain and keep full rate.
  static bool qrScanLastFound=false;
  if(g_camScanZoom && !g_camScanZoomApplied){
    // First scan of this camera session: crop the sensor. QR paths only — the
    // entropy captures never come through qrScanOnce, so the full field the
    // NIST campaign characterised is untouched for them. Drain two frames so
    // the first decode attempt is on a cropped capture, not a mid-switch one.
    camApplyScanZoom(esp_camera_sensor_get());
    g_camScanZoomApplied=true; g_qrMissStreak=0; g_qrAecIdx=0;
    if(!camIs5640(esp_camera_sensor_get())) for(int _z=0;_z<2;_z++){   // the OV5640 is not cropped: nothing to wait out
       camera_fb_t* zf=esp_camera_fb_get(); if(zf) esp_camera_fb_return(zf); vTaskDelay(pdMS_TO_TICKS(30)); }
  }
  if(!qrScanLastFound){
    camera_fb_t* stale=esp_camera_fb_get();
    if(stale) esp_camera_fb_return(stale);
  }
  // V22.9 (14 Sep 2026) STALE-FRAME FINGERPRINT. The conditional drain above
  // only fires when the LAST cycle decoded nothing — so after a SUCCESSFUL
  // decode the next fb_get could hand back the very same buffer, we decoded the
  // same UR part again (rc=0 duplicate), that still counted as "found", and the
  // drain was skipped again. On an animated QR from Sparrow the collection then
  // advanced only when the user's hand made a decode FAIL. Log signature:
  // "[UR] feed got=1/4" three times in a row, then 2/4 three times...
  // Fix: fingerprint each frame with a sparse hash (every 61st byte, ~1.3K
  // reads at QVGA, microseconds) and if the buffer we just fetched is
  // byte-identical to the one we last decoded, hand it back and fetch again.
  // This drains ONLY when the frame is genuinely stale, so a moving stream
  // keeps full capture rate.
  static uint32_t qrLastFrameHash=0; static bool qrLastFrameHashValid=false;
  auto frameHash=[](const camera_fb_t* f)->uint32_t{
    uint32_t h=2166136261u; for(size_t i=0;i<f->len;i+=61){ h^=f->buf[i]; h*=16777619u; }
    return h ^ (uint32_t)f->len;
  };
  uint32_t _t0=micros(), _tA;
  camera_fb_t* fb=NULL;
  for(int tries=0; tries<8; tries++){
    fb=esp_camera_fb_get();
    if(!fb){ esp_task_wdt_reset(); delay(10); continue; }
    if(fb->format==PIXFORMAT_GRAYSCALE && fb->len==(size_t)fb->width*fb->height){
      if(!QR_SCAN_LEGACY && QR_SCAN_HASH_DRAIN && qrLastFrameHashValid && frameHash(fb)==qrLastFrameHash){
        g_qrHashDrained++;
        // same pixels we already decoded: stale buffer, not a new capture
        esp_camera_fb_return(fb); fb=NULL; esp_task_wdt_reset(); delay(15); continue;
      }
      break; // full, fresh frame
    }
    esp_camera_fb_return(fb); fb=NULL;            // torn/partial — discard, retry
    esp_task_wdt_reset(); delay(10);
  }
  const uint32_t ovfNow = g_cam_fb_ovf - ovfAt; ovfAt += ovfNow;
  ovfRun = ovfNow ? ovfRun + 1 : 0;
  const bool slipped = is56 && ovfNow && ovfCures < 6;
  if(g_scanRec.on) g_scanRec.ovf += ovfNow;
  if(g_scanRec.on) g_scanRec.grabUs += micros() - _t0;   // 10t: time spent waiting for the camera
  if(g_scanRec.on){ if(fb){ if(!g_scanRec.frames) g_scanRec.firstFrameMs = millis() - g_scanRec.t0; g_scanRec.frames++; } else g_scanRec.noFrame++; }   // 10q; 10s: time to the first frame
  if(!fb){
    qrDiagTorn=true; qrDiagIdentified=0; qrDiagCells=0; qrDiagOk=false;
    qrScanLastFound=false;   // no frame -> drain next cycle to force a fresh capture
    // BAR FLICKER FIX: all 8 grab attempts were torn, so we never reach the
    // dispAirgapPreviewFrame() call at the end of this function — meaning the
    // header/footer (progress bar) are not redrawn this cycle. With intermittent
    // DVP tearing, good cycles draw the bar and all-torn cycles don't, which read
    // as the bar flashing on/off during capture. Repaint the header+footer here
    // (frame-independent) so the bar is steady regardless of capture success.
    // Pass a NULL fb: dispAirgapPreviewFrame now renders a neutral camera band
    // when the frame isn't drawable, but still paints the strips.
    if(g_airgapLivePreview) dispAirgapPreviewFrameRaw(NULL, 0, 0, g_airgapUrGot, g_airgapUrTotal);
    return false;
  }
  qrDiagTorn=false;
  // V21_2/V22.3: reuse ONE persistent quirc across frames AND across scan
  // sessions. Originally quirc_new()+resize()+destroy() ran EVERY frame (~150KB
  // PSRAM churn every 150ms) — fixed in V21_2 to once-per-session. V22.3 goes
  // further: it is now allocated ONCE for the life of the process and never
  // destroyed (quircScanFree is a no-op), because even once-per-session churn
  // fragmented PSRAM + internal RAM across scan restarts and starved the camera.
  if(!g_scanQuirc){
    g_scanQuirc=quirc_new();
    if(!g_scanQuirc){ esp_camera_fb_return(fb); return false; }
    g_scanQuircW=0; g_scanQuircH=0;
  }
  // 16 Sep 2026 SCAN CROP: quirc analyses the CENTRAL QR_SCAN_CROP x QR_SCAN_CROP
  // window of the frame, not all 320x240. The viewfinder box maps to roughly
  // sensor rows 34..206 / cols 70..250, well inside a centred 224 window, and
  // quirc_end() scales with pixel count (measured 280 ms full-frame from PSRAM).
  // A 224x224 image (50 KB) also lets quirc.c place it in INTERNAL RAM. The
  // live preview still shows the full frame (copied from fb, not from quirc).
  // 16 Sep 2026 bench: 224 crop + internal RAM took quirc_end only 280 -> 215
  // (quirc is CPU-bound, not PSRAM-bound) and CLIPPED the code as naturally
  // held (INVALID_ECC 16 -> 37, false grids at cells=29, nudging needed again).
  // 0 = full frame, as before. Kept for a future session that first maps the
  // viewfinder box to sensor coordinates properly.
  #ifndef QR_SCAN_CROP
  #define QR_SCAN_CROP 0
  #endif
  const int fbW=(int)fb->width, fbH=(int)fb->height;
  const int cw = (QR_SCAN_CROP>0 && QR_SCAN_CROP<fbW) ? QR_SCAN_CROP : fbW;
  const int ch = (QR_SCAN_CROP>0 && QR_SCAN_CROP<fbH) ? QR_SCAN_CROP : fbH;
  const int cox=(fbW-cw)/2, coy=(fbH-ch)/2;
  if(g_scanQuircW!=cw || g_scanQuircH!=ch){
    int iB=heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    int pB=(int)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    if(quirc_resize(g_scanQuirc,cw,ch)<0){ esp_camera_fb_return(fb); return false; }
    g_scanQuircW=cw; g_scanQuircH=ch;
    int iA=heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    int pA=(int)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    LOG_CAM("[QMEM] quircAlloc(%dx%d crop of %dx%d): internal %d->%d (%d)  psram %d->%d (%d)\n",
      cw,ch,fbW,fbH, iB,iA,iA-iB, pB,pA,pA-pB);
  }
  struct quirc* qr=g_scanQuirc;
  qrLastFrameHash=frameHash(fb); qrLastFrameHashValid=true;   // this frame is now "seen"
  uint8_t* buf=quirc_begin(qr,NULL,NULL);
  // CRASH GUARD: under heap pressure quirc's image buffer can fail to allocate
  // and quirc_begin() returns NULL (observed when the camera leaves internal RAM
  // fragmented down to ~31KB). The memcpy below would then write to address 0 —
  // a double-exception. Skip this frame cleanly instead; the next frame retries
  // once the heap settles.
  if(!buf){
    LOG_CAM("[QMEM] quirc_begin returned NULL — skipping frame (internalLargest=%d)\n",
            (int)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
    // Reset the cached quirc so the NEXT frame rebuilds it from scratch — by then
    // the post-camera-init heap churn may have settled and the alloc can succeed.
    // Without this, g_scanQuirc stays cached in its bad state and every frame
    // returns NULL forever (scan silently never decodes).
    if(g_scanQuirc){ quirc_destroy(g_scanQuirc); g_scanQuirc=NULL; g_scanQuircW=0; g_scanQuircH=0; }
    esp_camera_fb_return(fb);
    return false;
  }
#if QR_HIST_STRETCH
  {
    // crop-aware (16 Sep 2026): quirc's buffer is cw x ch, not the full frame
    const uint8_t* src=fb->buf; int n=cw*ch;
    uint32_t hist[256]={}; for(int y=0;y<ch;y++){ const uint8_t* r=src+(y+coy)*fbW+cox; for(int x=0;x<cw;x++) hist[r[x]]++; }
    int lo_cut=n/50,hi_cut=n/50,lo=0,hi=255,acc=0;
    for(int v=0;v<256;v++){acc+=hist[v];if(acc>=lo_cut){lo=v;break;}} acc=0;
    for(int v=255;v>=0;v--){acc+=hist[v];if(acc>=hi_cut){hi=v;break;}}
    if(hi-lo<20){lo=0;hi=255;}
    (void)n;
    float scale=(hi>lo)?255.0f/(float)(hi-lo):1.0f;
    for(int y=0;y<ch;y++){ const uint8_t* r=src+(y+coy)*fbW+cox; uint8_t* o=buf+y*cw;
      if(lo==0&&hi==255) memcpy(o,r,(size_t)cw);
      else for(int x=0;x<cw;x++){int v=(int)((r[x]-lo)*scale);o[x]=(uint8_t)(v<0?0:v>255?255:v);} }
  }
#else
  if(cw==fbW && ch==fbH) memcpy(buf, fb->buf, (size_t)fbW*fbH);                      // full frame: one copy
  else for(int y=0;y<ch;y++) memcpy(buf + y*cw, fb->buf + (y+coy)*fbW + cox, (size_t)cw);   // central crop
#endif
  // V22.4 GDMA-OVF FIX: the framebuffer is now fully copied into `buf` (quirc's
  // own PSRAM image). Everything below (morphology, quirc_end Otsu+scan) operates
  // ONLY on `buf` — fb's pixels are no longer needed. With fb_count=1, holding fb
  // across that ~tens-of-ms pipeline left the DVP with nowhere to land the next
  // frame -> EV-VSYNC-OVF -> the driver's ISR resets/orphans the GDMA channel
  // (the "gdma_disconnect: no peripheral connected" + zero-reclaim deinit). Return
  // the single DMA buffer NOW so the DVP has it back within ~1ms and can't overrun.
  // Snapshot the dimensions we still need; the live preview is drawn from `buf`
  // (pre-morphology snapshot below) instead of fb so we don't touch fb after this.
  const int qrFrameW = cw;   // quirc works on the crop
  const int qrFrameH = ch;
  // V22.4 DIAG (strip before ship): log the ACTUAL frame geometry the module
  // reports, ONCE. A 3-way split preview means the real width differs from what
  // we sample with — this tells us the true width/height/len. If len != W*H the
  // pixel format isn't 1 byte/px as assumed; if W != 320 the new module runs a
  // different active-array width and CAM_W must follow fb->width (it does) — so
  // a persistent split points at len/stride, not width.
  {
    static bool dimLogged=false;
    if(!dimLogged){
      dimLogged=true;
      LOG_CAM("[CAMDIM] new-module frame: width=%d height=%d len=%u W*H=%d fmt=%d\n",
        (int)fb->width,(int)fb->height,(unsigned)fb->len,
        (int)fb->width*(int)fb->height,(int)fb->format);
    }
  }
  // Snapshot the clean (pre-morphology) frame for the live preview before the
  // morphological close mutates `buf`. Reuses a persistent PSRAM buffer.
  static uint8_t* g_previewBuf=nullptr; static int g_previewCap=0;
  bool previewReady=false;
  static uint8_t previewSkip=0;   // push the live preview every SECOND frame (~24 ms saved per frame)
  if(g_airgapLivePreview && ((previewSkip++)&1)==0){
    int pn=fbW*fbH;   // the preview shows the FULL frame, copied from fb before it is returned
    if(g_previewCap<pn){ if(g_previewBuf) free(g_previewBuf);
                         g_previewBuf=(uint8_t*)ps_malloc(pn);
                         g_previewCap=(g_previewBuf?pn:0); }
    if(g_previewBuf){ memcpy(g_previewBuf, fb->buf, pn); previewReady=true; }
  }
  esp_camera_fb_return(fb); fb=NULL;   // DVP gets its buffer back immediately
  esp_task_wdt_reset();
  _tA=micros(); g_qrT_fetch+=_tA-_t0; _t0=_tA;   // (fetch + copy + stretch counted here; stretch split below if enabled)
#if QR_SQUARE_MODULES
  // Square up ROUNDED FINDER corners before quirc sees them. Per device testing the
  // data modules are square; Blue Wallet rounds the three finder patterns. Rounded
  // finder corners shift quirc's finder-centroid estimate frame-to-frame, so version/
  // grid estimation JITTERS (cells=[37..53]) and even when it locks 53 the whole grid
  // is registered with a sub-module offset -> every sample biased -> id=1 ECC fail.
  // Fix: a morphological CLOSE (dilate-dark=min, then erode-dark=max) with a structuring
  // element big enough to actually FILL the finder corner notches. A 3x3 barely reached
  // them; the finders are the largest black features in the code, so a 5x5 close fills
  // their rounded notches decisively while a 1-module-wide data cell is grown then eroded
  // back to ~itself (size + inter-module gaps preserved). Separable (1D H then 1D V) so a
  // (2R+1)x(2R+1) element costs 2*(2R+1) compares/pixel, not (2R+1)^2.
  // QR_CLOSE_RADIUS: 2 => 5x5 (try first). Bump to 3 => 7x7 if finders still under-filled.
  #ifndef QR_CLOSE_RADIUS
  #define QR_CLOSE_RADIUS 2
  #endif
  // Operates on GRAYSCALE (no pre-threshold — quirc's own Otsu runs in quirc_end).
  {
    const int R=QR_CLOSE_RADIUS;
    int W=qrFrameW, H=qrFrameH, N=W*H;
    static uint8_t* t1=nullptr; static uint8_t* t2=nullptr; static int tCap=0;
    if(tCap<N){ if(t1)free(t1); if(t2)free(t2);
                t1=(uint8_t*)ps_malloc(N); t2=(uint8_t*)ps_malloc(N);
                tCap=((t1&&t2)?N:0); }
    if(t1&&t2){
      // ---- CLOSE = MIN (dilate dark) then MAX (erode dark), each done separably ----
      // MIN pass: horizontal min (buf->t1), then vertical min (t1->t2)
      for(int y=0;y<H;y++){
        const uint8_t* r=&buf[y*W]; uint8_t* o=&t1[y*W];
        for(int x=0;x<W;x++){
          int x0=x-R<0?0:x-R, x1=x+R>=W?W-1:x+R; uint8_t m=255;
          for(int k=x0;k<=x1;k++) if(r[k]<m) m=r[k];
          o[x]=m;
        }
      }
      for(int x=0;x<W;x++){
        for(int y=0;y<H;y++){
          int y0=y-R<0?0:y-R, y1=y+R>=H?H-1:y+R; uint8_t m=255;
          for(int k=y0;k<=y1;k++){ uint8_t v=t1[k*W+x]; if(v<m) m=v; }
          t2[y*W+x]=m;
        }
      }
      // MAX pass: horizontal max (t2->t1), then vertical max (t1->buf) — completes CLOSE
      for(int y=0;y<H;y++){
        const uint8_t* r=&t2[y*W]; uint8_t* o=&t1[y*W];
        for(int x=0;x<W;x++){
          int x0=x-R<0?0:x-R, x1=x+R>=W?W-1:x+R; uint8_t m=0;
          for(int k=x0;k<=x1;k++) if(r[k]>m) m=r[k];
          o[x]=m;
        }
      }
      for(int x=0;x<W;x++){
        for(int y=0;y<H;y++){
          int y0=y-R<0?0:y-R, y1=y+R>=H?H-1:y+R; uint8_t m=0;
          for(int k=y0;k<=y1;k++){ uint8_t v=t1[k*W+x]; if(v>m) m=v; }
          buf[y*W+x]=m;
        }
      }
    }
  }
#endif
  _tA=micros(); g_qrT_close+=_tA-_t0; _t0=_tA;
  qrDumpSnapshot(buf, qrFrameW, qrFrameH);  // V22.x: hold pre-quirc_end pixels
  quirc_end(qr);
  _tA=micros(); g_qrT_quirc+=_tA-_t0; _t0=_tA;
  // V22.4: preview is drawn from the pre-morphology snapshot taken right after
  // the memcpy (g_previewBuf), NOT from fb — fb was already returned above to
  // keep the DVP fed. dispAirgapPreviewFrameRaw draws from a plain buffer+dims.
  if(slipped) { /* the last good picture stays up */ }
  else if(g_airgapLivePreview && previewReady)
    dispAirgapPreviewFrameRaw(g_previewBuf, fbW, fbH, g_airgapUrGot, g_airgapUrTotal);
  else if(g_airgapLivePreview && !g_previewBuf)   // never had a frame: draw the empty viewfinder once
    dispAirgapPreviewFrameRaw(NULL, 0, 0, g_airgapUrGot, g_airgapUrTotal);
  esp_task_wdt_reset();   // V21_2: quirc_end (full-image threshold+scan) is the heavy step
  _tA=micros(); g_qrT_preview+=_tA-_t0; _t0=_tA;
  int count=quirc_count(qr);
  qrDiagIdentified=count; qrDiagCells=0; qrDiagOk=false;
  // V22.x: record into the deferred accumulator instead of printing live (serial
  // during scan corrupts the camera). Flushed by qrDiagFlush() on scan exit.
  qrDiagFrames++;
  if(count>0) qrDiagIdFrames++;
  // 2 Nov 2026: 12.9 KB moved from internal RAM to PSRAM, taken on the first
  // scan and kept (CPU-only work, no DMA). The decoded payload is wiped after
  // it is copied out, since a scan can carry a SeedQR.
  static struct quirc_code* s_qcode = nullptr; static struct quirc_data* s_qdata = nullptr;
  if(!s_qcode) s_qcode = (struct quirc_code*)psBootCalloc(sizeof(struct quirc_code));
  if(!s_qdata) s_qdata = (struct quirc_data*)psBootCalloc(sizeof(struct quirc_data));
  if(!s_qcode || !s_qdata) count = 0;
  struct quirc_code& code = *s_qcode; struct quirc_data& data = *s_qdata;
  // 1 Jan 2027: a code that was found and does not read is read once more with its grid laid anew (qr_dense.inc): in this
  // picture, or for a dense one in the same picture at twice the size. Coracle's sign-in code (69 by 69) was read in 3
  // pictures of 60 on the host and about 15 s on the bench; now in about 50 of 60. 11kh: one extra look a picture, the
  // one that suits the code (quirc_plan), and none on some when it keeps failing, so the viewfinder keeps moving. Not
  // twice the size in the middle of a code in parts that is coming in: its next part is worth more than this one again.
  static struct quirc* s_big = nullptr; static uint8_t partMiss = 0, viewMiss = 0;
  const bool parts = g_airgapUrTotal > 0;
  int biggest = 0, plan = 0;
  auto tryRead = [&](int i, int t) -> bool {
    if(!quirc_extract_try(qr,i,&code,t)) return false;
    if(code.size > biggest) biggest = code.size;
    if(i==0){
      qrDiagCells=code.size;
      if(code.size>0){
        if(code.size<qrDiagCellMin) qrDiagCellMin=code.size;
        if(code.size>qrDiagCellMax) qrDiagCellMax=code.size;
      }
    }
    quirc_decode_error_t derr=quirc_decode(&code,&data);
    if((int)derr>=0 && (int)derr<8) qrDiagErrCounts[(int)derr]++;
    // V22.x DE-RISK: capture a LOCATED-but-FAILED frame for the desktop ZXing test.
    // quirc jitters between error codes (INVALID_ECC / INVALID_GRID / INVALID_VERSION)
    // on the rounded code, so commit on ANY non-success decode of a located code —
    // not just index 4 — to guarantee we grab a frame. qrDumpCommit() keeps only the
    // first, so an early grid-fail frame is fine; the snapshot above is this frame.
    if(derr!=QUIRC_SUCCESS){
      qrDumpCommit();
      const char* es=quirc_strerror(derr);
      strncpy(qrDiagLastErr, es?es:"?", sizeof(qrDiagLastErr)-1);
      qrDiagLastErr[sizeof(qrDiagLastErr)-1]=0;
      return false;
    }
    qrDiagOk=true; qrDiagCells=code.size;
    size_t len=data.payload_len<QR_RESULT_SZ-1?data.payload_len:QR_RESULT_SZ-1;
    memcpy(qrResultBuf,data.payload,len);qrResultBuf[len]=0;qrFound=true;
    if(plan) LOG_CAM("[QR] dense: %d cells read with the grid laid anew%s, miss %u\n", code.size, plan == 2 ? ", at twice the size" : "", (unsigned)viewMiss);
    return true;
  };
  for(int i=0;i<count&&!qrFound;i++) tryRead(i,0);
  const bool inView = biggest > 0 || (s_qcode && s_qdata && quirc_corners_seen(qr) >= 2);
  if(!qrFound && inView){
    plan = quirc_plan(biggest, quirc_corners_seen(qr), viewMiss);
    if(plan == 2 && parts && partMiss < 3) plan = biggest ? 1 : 0;
    const uint32_t p0 = millis();
    if(plan == 2){
      if(!s_big){ s_big = quirc_new(); if(s_big && quirc_resize(s_big, 2*cw, 2*ch) < 0){ quirc_destroy(s_big); s_big = nullptr; } }
      if(s_big && quirc_begin_double(qr, s_big)){ qr = s_big; esp_task_wdt_reset(); quirc_end(qr); esp_task_wdt_reset(); count = quirc_count(qr); }
      else count = 0;
    }
    if(plan) for(int i=0;i<count&&i<2&&!qrFound;i++){ tryRead(i,1); esp_task_wdt_reset(); }
    if(plan){ const uint32_t ms = millis() - p0; uint32_t* m = g_qrExtra[plan - 1]; m[0]++; m[1] += ms; if(ms > m[2]) m[2] = ms; }
  }
  viewMiss = qrFound || !inView ? 0 : viewMiss + (viewMiss < 200);
  partMiss = qrFound || !parts ? 0 : partMiss + (partMiss < 9);
  if(qrFound){   // the pictures a code was read from are not kept (a scan can carry a seed)
    if(s_big && qr == s_big) memset(quirc_begin(s_big,nullptr,nullptr), 0, (size_t)4*cw*ch);
    quirc_forget();
  }
  if(s_qdata) memset(s_qdata, 0, sizeof(struct quirc_data));   // 2 Nov 2026: never leave a decoded payload behind
  if(s_qcode) memset(s_qcode, 0, sizeof(struct quirc_code));
  // NOTE: do NOT quirc_destroy(qr) here — g_scanQuirc persists across frames
  // and is freed by quircScanFree() from cameraStop() when the scan ends.
  _tA=micros(); g_qrT_decode+=_tA-_t0; g_qrT_n++;
  qrScanLastFound = qrFound;   // drive next cycle's conditional drain
  // V22.9: exposure dither on miss streaks + jittered gap for the next scan.
  if(qrFound){ g_qrMissStreak = 0; }
  else if(g_qrExposureDither && ++g_qrMissStreak >= 3){
    g_qrAecIdx = (g_qrAecIdx + 1) & 3;
    sensor_t* sd = esp_camera_sensor_get();
    if(sd && sd->set_aec_value) sd->set_aec_value(sd, g_qrAecTab[g_qrAecIdx]);
  }
  // 16 Sep 2026: gap cut from 60..150 to 20..40 ms. Measured: the loop was
  // ~550 ms/frame and the gap was a fifth of it; button polling is fine at 20.
  qrScanGapCur = QR_SCAN_LEGACY ? 90 : (QR_SCAN_JITTER ? 20 + (int)(esp_random() % 21) : 30);
  return qrFound;
}

// ── DEPRECATED (V22.x): no callers left. The restore-flow seed/nsec loops were
// the last users of this background-task scanner and have been migrated to the
// synchronous qrScanOnce() pattern. Do NOT re-adopt this path: with the resident
// camera (fb_count=1 + GRAB_LATEST) the cross-core fb_get race starves the
// main-loop preview (FB-SIZE:0 wall) and corrupts the heap when internal RAM is
// tight — see the ST_SCANNING comment. Kept temporarily for reference; safe to
// delete along with qrScanTask and dispPreview in the pre-ship strip pass.
void triggerQRScan(){
  if(qrTaskRunning) return;
  qrTaskRunning=true;
  // V21_2 FIX: stack was 32768. After camera init the largest CONTIGUOUS
  // internal block falls to ~26KB (camera fb is in internal RAM), so a 32KB
  // task stack can't be allocated -> xTaskCreate returns -1 forever. quirc's
  // image buffers live on the heap (quirc_new/quirc_resize), NOT this stack,
  // so 8KB is ample for the task's call frames + locals. Log the contiguous
  // block at create-time so a future starve is obvious in one line.
  Serial.printf("[AIRDIAG] qrscan create: largestInternal=%u\n",
    (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  BaseType_t r=xTaskCreatePinnedToCore(qrScanTask,"qrscan",8192,NULL,1,NULL,1);
  Serial.printf("[AIRDIAG] xTaskCreatePinnedToCore -> %d (pdPASS=%d)\n",(int)r,(int)pdPASS);
  if(r!=pdPASS){ qrTaskRunning=false; Serial.printf("[AIRDIAG] task create FAILED — qrTaskRunning reset\n"); }
}

// ── HTTP API ───────────────────────────────────────────────────────────────
// iosSignEvent (EVENT_JSON_SZ, PSRAM, ps_malloc at boot) is declared next to iosPreEventId above: signNostrEvent needs it (11an)
static char* iosSignResult = nullptr;  // EVENT_JSON_SZ — PSRAM, ps_malloc at boot
WebServer camServer(80);
// ── 9k (7 Nov 2026, issue #7): the HTTP API without Wi-Fi ───────────────────
// Every /api handler reaches the request and the reply through httpIo, which
// is camServer itself, except while a request tunnelled over the Bluetooth app
// channel runs (apiTunnelRun, NOSTR Bluetooth life): then the method, path,
// query, the three X-Favilla headers and the body come from that request, and
// the status, type and body are kept for the answer. Headers the handlers add
// (CORS, caching) mean nothing over Bluetooth and are dropped. The routes are
// the ones apiServerBegin_register gives camServer (apiOn keeps a copy).
struct ApiRoute { String path; HTTPMethod m; std::function<void(void)> fn; };
static std::vector<ApiRoute> g_apiRoutes;
static std::function<void(void)> g_apiNotFound;
struct HttpIo {
  bool tun = false;
  HTTPMethod tm = HTTP_GET; String tpath, tquery, tbody, tSess, tAuth, tCtr;
  // 9l (issue #8): the paired app client the call came from (its MAC verified on the app channel)
  bool tAppSet = false; uint8_t tApp[8] = {0};
  int rcode = 0; String rtype, rbody; bool rsent = false;
  String queryArg(const String& n) const {
    int i = 0; const int L = tquery.length();
    while(i < L){ int a = tquery.indexOf('&', i); if(a < 0) a = L; int e = tquery.indexOf('=', i); if(e < 0 || e > a) e = a;
      if(tquery.substring(i, e) == n) return urlDecodeQ(tquery.substring(e < a ? e + 1 : a, a)); i = a + 1; }
    return String();
  }
  static String urlDecodeQ(const String& v){ String o; o.reserve(v.length()); for(unsigned i = 0; i < v.length(); i++){ char c = v[i];
      if(c == '+') c = ' '; else if(c == '%' && i + 2 < v.length()){ char h[3] = { v[i+1], v[i+2], 0 }; c = (char)strtol(h, nullptr, 16); i += 2; } o += c; } return o; }
  String arg(const String& n){ if(!tun) return camServer.arg(n); return n == "plain" ? tbody : queryArg(n); }
  bool hasArg(const String& n){ if(!tun) return camServer.hasArg(n); return n == "plain" ? tbody.length() > 0 : tquery.indexOf(n + "=") >= 0 || tquery == n; }
  String header(const String& n){ if(!tun) return camServer.header(n);
    if(n.equalsIgnoreCase("X-Favilla-Session")) return tSess; if(n.equalsIgnoreCase("X-Favilla-Auth")) return tAuth; if(n.equalsIgnoreCase("X-Favilla-Ctr")) return tCtr; return String(); }
  bool hasHeader(const String& n){ if(!tun) return camServer.hasHeader(n); return header(n).length() > 0; }
  HTTPMethod method(){ return tun ? tm : camServer.method(); }
  String uri(){ return tun ? tpath : camServer.uri(); }
  // 11bv (issue #47 item 3): the query in canonical form for the sealed AAD:
  // "k=v&k=v", decoded, in the order sent ("" when none). The PWA builds the
  // same from URLSearchParams (FSEC._aad), so a changed ?id= breaks the MAC.
  String canonQuery(){
    String o;
    if(tun){
      int i = 0; const int L = tquery.length();
      while(i < L){ int a = tquery.indexOf('&', i); if(a < 0) a = L; int e = tquery.indexOf('=', i); if(e < 0 || e > a) e = a;
        if(a > i){ if(o.length()) o += '&'; o += urlDecodeQ(tquery.substring(i, e)); o += '='; if(e < a) o += urlDecodeQ(tquery.substring(e + 1, a)); }
        i = a + 1; }
      return o;
    }
    for(int k = 0; k < camServer.args(); k++){ const String n = camServer.argName(k); if(n == "plain") continue;
      if(o.length()) o += '&'; o += n; o += '='; o += camServer.arg(k); }
    return o;
  }
  void sendHeader(const String& n, const String& v, bool first = false){ if(!tun) camServer.sendHeader(n, v, first); }
  void setContentLength(size_t n){ if(!tun) camServer.setContentLength(n); }
  void keep(int c, const char* t, const char* b, size_t n){ if(rsent) return; rcode = c; rtype = t ? t : ""; rbody = String(); if(b && n) rbody.concat(b, n); rsent = true; }
  void send(int c){ if(!tun){ camServer.send(c); return; } keep(c, nullptr, nullptr, 0); }
  void send(int c, const char* t, const String& b){ if(!tun){ camServer.send(c, t, b); return; } keep(c, t, b.c_str(), b.length()); }
  void send(int c, const String& t, const String& b){ if(!tun){ camServer.send(c, t, b); return; } keep(c, t.c_str(), b.c_str(), b.length()); }
  void send(int c, const char* t, const char* b){ if(!tun){ camServer.send(c, t, b); return; } keep(c, t, b, b ? strlen(b) : 0); }
  void send_P(int c, PGM_P t, PGM_P b){ if(!tun){ camServer.send_P(c, t, b); return; } keep(c, t, b, b ? strlen(b) : 0); }
};
static HttpIo httpIo;
static void apiOn(const char* path, HTTPMethod m, std::function<void(void)> fn){ g_apiRoutes.push_back({ String(path), m, fn }); camServer.on(path, m, fn); }
static void apiOnAny(const char* path, std::function<void(void)> fn){ g_apiRoutes.push_back({ String(path), HTTP_ANY, fn }); camServer.on(path, fn); }
static void apiOnNotFound(std::function<void(void)> fn){ g_apiNotFound = fn; camServer.onNotFound(fn); }


// Origin check — request must be from the device itself, a private network
// (RFC1918), or have no Origin header at all (some clients omit it). This
// prevents random websites that the user visits from being able to invoke
// the API even if they somehow learn the session key. Returns true if the
// origin is acceptable.
//
// Allowed:
//   - No Origin header (curl, native apps, same-origin GETs)
//   - 192.168.x.x, 10.x.x.x, 172.16-31.x.x (RFC1918 private networks)
//   - 169.254.x.x (link-local, used during AP setup)
//   - localhost / 127.0.0.1
//   - .local (mDNS)
// Blocked:
//   - Public-internet origins like https://example.com
//   - Anything else
bool apiCheckOrigin(){
  String origin = httpIo.header("Origin");
  if(origin.length() == 0) return true;  // no Origin = not from a browser, allow

  // Strip scheme
  int schemeEnd = origin.indexOf("://");
  if(schemeEnd < 0) return false;  // malformed Origin
  String host = origin.substring(schemeEnd + 3);
  // Strip port if present
  int colonIdx = host.indexOf(':');
  if(colonIdx >= 0) host = host.substring(0, colonIdx);

  // Allowed host patterns
  if(host == "localhost") return true;
  if(host.endsWith(".local")) return true;
  // 11bl (issue #47 item 4): a private address only as a dotted IPv4 literal.
  // The prefix test passed names like 10.attacker.com and 192.168.attacker.com,
  // which could then read /api/info from a page on the open internet.
  int o[4]; int n = 0; const char* p = host.c_str();
  while(n < 4){
    if(*p < '0' || *p > '9') return false;
    int v = 0, d = 0;
    while(*p >= '0' && *p <= '9' && d < 4){ v = v * 10 + (*p - '0'); p++; d++; }
    if(d > 3 || v > 255) return false;
    o[n++] = v;
    if(n < 4){ if(*p != '.') return false; p++; }
  }
  if(*p) return false;
  if(o[0] == 127) return true;
  if(o[0] == 10) return true;
  if(o[0] == 192 && o[1] == 168) return true;
  if(o[0] == 169 && o[1] == 254) return true;
  if(o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;   // 172.16.0.0 - 172.31.255.255
  return false;
}

void apiAddCORS(){
  httpReqMark(httpIo.uri().c_str());   // [HTTP] request timing marker
  { String ip = httpIo.tun ? String("bluetooth") : camServer.client().remoteIP().toString(); strncpy(g_httpLastIp, ip.c_str(), sizeof(g_httpLastIp)-1); g_httpLastIp[sizeof(g_httpLastIp)-1]=0; }

  // Echo the Origin header back when present and allowed, instead of "*".
  // "*" disables CORS protections like cookie/credential propagation
  // and means we can't use Allow-Credentials. Echoing the specific origin
  // preserves the browser's same-origin sanity checks while permitting
  // the legitimate cross-origin calls (PWA on different IP, captive
  // portal flow). If origin check fails, we don't add the header at all
  // and the browser blocks the response.
  String origin = httpIo.header("Origin");
  if(origin.length() > 0 && apiCheckOrigin()){
    httpIo.sendHeader("Access-Control-Allow-Origin", origin);
    httpIo.sendHeader("Vary", "Origin");
  } else if(origin.length() == 0){
    // No Origin = not a CORS request, no header needed
  }
  // If origin is set but not allowed, omit Allow-Origin entirely — the
  // browser will block the response, which is what we want.
  httpIo.sendHeader("Access-Control-Allow-Methods","GET,POST,OPTIONS");
  httpIo.sendHeader("Access-Control-Allow-Headers","Content-Type,Authorization,X-Favilla-Session,X-Favilla-Auth,X-Favilla-Ctr");
  httpIo.sendHeader("Access-Control-Allow-Private-Network","true");
}

// ── Encrypted transport (ECDH-IK session + AEAD) ────────────────────────────
// Included here, after camServer / apiAddCORS / apiCheckOrigin
// / Wallet are all in scope. Provides fsec::handleApiSession,
// handleApiSession, apiCheckAuth2, apiReadBody, apiSend. See session_sec.h.
#include "session_sec.h"
#include "session_sec_http.h"
