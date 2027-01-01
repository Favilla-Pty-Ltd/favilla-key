// key/camera.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The camera: power, start, stop, warm-up.

// ═══ V22.7: RESIDENT CAMERA — init once, rail-gate the sensor ════════════════
// esp_camera_deinit() on this board is the proven liability: its GDMA teardown
// races (gdma_disconnect errors), it has hung ~8s, and even a "successful"
// deinit can leave a small internal-RAM block behind that BISECTS the big
// contiguous region (observed on the bench: largest stuck at 31732 after one
// init/deinit cycle while TOTAL free returned to ~91K) — after which every
// re-init fails the 34000 gate ("start blocked") even though plenty of RAM is
// free. The per-scan init/deinit churn is the disease; V22.7 removes it.
//
// New model (offline mode): esp_camera_init() runs ONCE at boot while the heap
// is clean, and the driver stays RESIDENT for the whole session.
//   "Camera off" = SUSPEND: quiesce the sensor (PWDN), park the ESP-side pins,
//                  cut the rail via the TCA9554 (SGM2553 CAM_EN switch).
//   "Camera on"  = RESUME:  unpark, rail up, SCCB re-init the sensor (a rail
//                  cycle wipes every register), warm up.
// No heap traffic in either direction, so the fragmentation trap is
// unreachable in normal use. esp_camera_deinit() survives in exactly TWO
// places, both once-per-session events routed through cameraRelease() with the
// sensor already quiesced and pins parked (best-case teardown conditions): the
// cam<->TLS RAM barrier, and the deep-sleep path.
//
// PIN PARKING — mandatory, not an optimisation: with the driver resident the
// S3 keeps driving XCLK (20MHz) into the OV2640's XVCLK pad. If the rail is
// off, that clock BACKFEEDS the sensor through its ESD diodes: it phantom-
// powers the dead rail at ~2.7V, draws mA-scale current from the GPIO, risks
// latch-up when the real rail returns, and defeats the point of the SGM2553.
// So before EN-low we detach the XCLK pad from whatever peripheral feeds it
// (LEDC on classic ESP32/S2, LCD_CAM on S3 — we save/restore the pad's raw
// GPIO-matrix routing register, so this code doesn't care which) and drive it
// LOW. The DVP lines (D0-7/VSYNC/HREF/PCLK) are ESP INPUTS and can't backfeed,
// but an unpowered sensor's outputs FLOAT — floating PCLK/VSYNC noise can
// clock garbage edges into the LCD_CAM peripheral — so they get pulled DOWN
// for the duration. SCCB (SIOD/SIOC, dedicated bus 10/11) needs nothing: the
// ESP side is open-drain (released = high-Z) and the module's 2.8V pull-ups
// hang off the SWITCHED rail, so the lines sit quietly at 0V during suspend.
// (V2-spin board check if sleep current ever reads high: if those SCCB pull-
// ups are in fact fed from an always-on 2.8V, they'd source ~0.5mA into the
// dead sensor — move them to the switched rail.)
static bool     camSuspended = false;      // driver resident, sensor rail OFF, pins parked
static bool     camPinsParked = false;
static uint32_t camXclkOutSelSaved = 0;    // XCLK pad's FUNC_OUT_SEL_CFG before parking

static const gpio_num_t CAM_DVP_INPUTS[] = {
  (gpio_num_t)CAM_PIN_D0,(gpio_num_t)CAM_PIN_D1,(gpio_num_t)CAM_PIN_D2,(gpio_num_t)CAM_PIN_D3,
  (gpio_num_t)CAM_PIN_D4,(gpio_num_t)CAM_PIN_D5,(gpio_num_t)CAM_PIN_D6,(gpio_num_t)CAM_PIN_D7,
  (gpio_num_t)CAM_PIN_VSYNC,(gpio_num_t)CAM_PIN_HREF,(gpio_num_t)CAM_PIN_PCLK,
};

static void camParkPins(){
  if(camPinsParked) return;
  // XCLK: save the exact matrix routing (signal index + inversion + OE-select
  // bits — one raw register), then take the pad over as plain GPIO, output LOW.
  // Restoring the raw register on unpark reconnects whichever peripheral was
  // generating the clock, immune to esp32-camera changing its XCLK source.
  camXclkOutSelSaved = REG_READ(GPIO_FUNC0_OUT_SEL_CFG_REG + 4*CAM_PIN_XCLK);
  esp_rom_gpio_connect_out_signal(CAM_PIN_XCLK, SIG_GPIO_OUT_IDX, false, false);
  gpio_set_direction((gpio_num_t)CAM_PIN_XCLK, GPIO_MODE_OUTPUT);
  gpio_set_level((gpio_num_t)CAM_PIN_XCLK, 0);
  // DVP inputs: pull DOWN so nothing floats against the LCD_CAM input stage
  // while the sensor is unpowered. Pulls are an IO-MUX pad feature — the input
  // matrix routing is untouched, so unparking is just dropping the pulls.
  for(size_t i=0;i<sizeof(CAM_DVP_INPUTS)/sizeof(CAM_DVP_INPUTS[0]);i++){
    gpio_pullup_dis(CAM_DVP_INPUTS[i]);
    gpio_pulldown_en(CAM_DVP_INPUTS[i]);
  }
  camPinsParked = true;
  LOG_CAM("[CAM] pins parked (XCLK matrix saved=0x%08X, DVP pulled down)\n",
          (unsigned)camXclkOutSelSaved);
}

static void camUnparkPins(){
  if(!camPinsParked) return;
  for(size_t i=0;i<sizeof(CAM_DVP_INPUTS)/sizeof(CAM_DVP_INPUTS[0]);i++){
    gpio_pulldown_dis(CAM_DVP_INPUTS[i]);
  }
  REG_WRITE(GPIO_FUNC0_OUT_SEL_CFG_REG + 4*CAM_PIN_XCLK, camXclkOutSelSaved);
  camPinsParked = false;
  LOG_CAM("[CAM] pins unparked (XCLK matrix restored)\n");
}

// Sensor-quiesce = step 1 of cameraPowerDown as a standalone: PWDN high + RES
// low with the RAIL STILL ON, so the OV2640 stops driving PCLK/DVP cleanly
// (OV app note §3.2.4 order: PWDN first, THEN stop the clock) before any
// parking or power removal.
extern framesize_t g_camFrameSize;
#include "cam5640.h"   // 1 Jan 2027: the OV5640, a test
static void camSensorQuiesce(){
  if(camIs5640(esp_camera_sensor_get())){ cam5640Rest(esp_camera_sensor_get()); cam_stop(); }   // the lens down first; its VSYNC pin is let go in power-down: nothing may listen to it then
  I2C_LOCK();
  uint8_t out = (uint8_t)((0xFF & ~TCA_P0_CAM_RES) | TCA_P1_CAM_PWRDN); // RES=0,PWDN=1,EN=1
  tca9554Write(TCA9554_REG_OUTPUT, out);
  I2C_UNLOCK();
}

// V21.1-proven bus-state refresh before an expander write burst (the scan-path
// write NACK'd when preceded by other traffic; a clean re-begin fixed it).
static void camBusRefresh(){
  I2C_LOCK();
  Wire.end();
  delay(10);
  Wire.begin(6,5);
  delay(10);
  I2C_UNLOCK();
  delayMicroseconds(50);   // let the bus go fully idle before the first write
}

// Sensor tuning — the full exposure/gain baseline + the PCLK /2 DVP-margin fix.
// Factored out of cameraStart so RESUME can re-apply it after every rail cycle
// (a rail cycle returns the sensor factory-fresh). Pure SCCB traffic: no heap.
#define CAM_PCLK_DIV2 1
// ── V22.9 SCAN ZOOM: sensor-side 2x centre crop ─────────────────────────────
// Measured 14 Sep 2026 on a Sparrow PSBT: 111 frames, 17 located, 4 decoded —
// the code is too SMALL in the frame (finder patterns not found; when found,
// modules sub-3px). VGA capture crashed on internal RAM, so instead the OV2640
// delivers the CENTRAL 640x480 of its SVGA (800x600 binned) mode, DSP-scaled to
// the same 320x240 buffer: 2x the pixels per module for the identical 76,800-
// byte framebuffer. quirc, the preview and every buffer are untouched; the
// preview simply shows the crop, so the user aims a smaller box.
// set_res_raw() for the OV2640 maps to set_window(mode, offX, offY, winW, winH,
// outW, outH): startX carries the MODE enum (1 = OV2640_MODE_SVGA).
// Runtime toggle so the A/B is one line (log the [QRDIAG-SUM] with and without).
// 14 Sep 2026 bench: with the crop "applied" the decode rate COLLAPSED (2 feeds
// then nothing for 2 min) and the scan loop slowed ~25% — the SVGA-window path
// is not delivering clean frames on this module. OFF by default; kept for a
// future bench session with the preview watched.
static bool g_camScanZoom = false;
// 18 Dec 2026: the frame size a cold init and a resume ask for. QVGA always,
// except while the bench seed card test is open (one still picture, so the
// frame rate that ruled VGA out for QR scanning does not matter): it releases
// the driver, starts it at VGA, and puts QVGA back when it closes.
framesize_t g_camFrameSize = FRAMESIZE_QVGA;
static bool g_camScanZoomApplied = false;   // per camera session; reset in cameraStop
static void camApplyScanZoom(sensor_t* s){
  if(!s) return;
  if(!g_camScanZoom || !s->set_res_raw || s->id.PID == OV5640_PID){ return; }
  // mode=SVGA(1), offset (80,60), window 640x480, output 320x240, scale on, bin on
  int rc = s->set_res_raw(s, 1 /*OV2640_MODE_SVGA*/, 0, 0, 0, 80, 60, 640, 480, 320, 240, true, true);
  LOG_CAM("[CAM] scan zoom 2x (SVGA centre 640x480 -> 320x240): %s\n", rc==0 ? "applied" : "FAILED, full field");
  if(rc!=0 && s->set_framesize) s->set_framesize(s, FRAMESIZE_QVGA);   // restore full field
}
// Exposure dither: while decodes are landing the exposure stays put; after 3
// consecutive frames with no decode it steps 40 -> 28 -> 56 -> 80 -> 40, one
// step per frame, and holds wherever a decode lands. Turns the fixed operating
// point into a self-correcting one without retuning the baseline.
// 14 Sep 2026 bench: stepping exposure EVERY frame once misses start meant only
// 1 frame in 4 ran at the known-good baseline (aec 40); with an already-low hit
// rate that cut the decode rate further. OFF by default. If re-enabled, hold
// each step for several frames rather than one.
static bool g_qrExposureDither = false;
static int g_qrMissStreak = 0, g_qrAecIdx = 0;
static const int g_qrAecTab[4] = { 40, 28, 56, 80 };

static void camApplySensorTuning(sensor_t* s){
  if(camIs5640(s)){ cam5640Tune(s, true); return; }   // nothing below is meant for it
  if(!(s && s->set_brightness && s->set_contrast && s->set_saturation)){
    LOG_CAM("[CAM] WARNING: sensor handle/vtable incomplete — skipping sensor config\n");
    return;
  }
  cam5640Saw(false);
  // Let the sensor finish coming up before writing registers. Immediately
  // after init/reset the OV2640's SCCB/clock may not be fully settled; a brief
  // delay before the first set_* avoids a write into a not-ready sensor.
  delay(50);
  s->set_brightness(s, 0);
  s->set_contrast(s, 2);
  s->set_saturation(s, -2);
  if(s->set_sharpness) s->set_sharpness(s, 3);          // V22: crisper module edges off a screen
  // These exposure/gain values are IDENTICAL to the working Arduino-IDE build
  // (nostr_signer_v21_2.ino: aec 40, ae_level -1, gain 0). Known-good baseline;
  // do not re-tune these to chase driver differences.
  if(s->set_exposure_ctrl) s->set_exposure_ctrl(s, 0);  // manual exposure (auto overrides aec_value)
  if(s->set_aec2)          s->set_aec2(s, 0);
  if(s->set_ae_level)      s->set_ae_level(s, -1);
  if(s->set_aec_value)     s->set_aec_value(s, 40);     // known-good Arduino baseline
  if(s->set_gain_ctrl)     s->set_gain_ctrl(s, 0);      // manual gain
  if(s->set_agc_gain)      s->set_agc_gain(s, 0);
  if(s->set_gainceiling)   s->set_gainceiling(s, (gainceiling_t)0);
  if(s->set_bpc)           s->set_bpc(s, 1);
  if(s->set_wpc)           s->set_wpc(s, 1);
  if(s->set_raw_gma)       s->set_raw_gma(s, 1);
  if(s->set_lenc)          s->set_lenc(s, 0);
  // New camera modules are mounted rotated 180° vs the old part: without
  // correction, an object entering from the top appeared from the bottom and
  // left appeared as right. hmirror+vflip together = 180° rotation, done
  // in-sensor (readout scan direction) — zero CPU/framebuffer cost, applies
  // to both the live preview and the frames quirc decodes.
  if(s->set_hmirror)       s->set_hmirror(s, 1);
  if(s->set_vflip)         s->set_vflip(s, 1);
  // ── PCLK /2 (DVP tearing mitigation) ────────────────────────────────────
  // Halve the OUTPUT pixel clock for DVP timing margin while XCLK stays at
  // full rate. OV2640 REG32 (0x32, SENSOR bank) bits [7:6] = PCLK divider:
  // 00=/1, 10=/2, 11=/4. Lower bits are HSYNC config → read-modify-write.
  #if CAM_PCLK_DIV2
  // 18 Dec 2026: only at QVGA. The driver's own VGA setting is /1 (REG32 0x09);
  // forced to /2 at VGA no picture arrived at all (seed card test, bench).
  if(g_camFrameSize != FRAMESIZE_QVGA){
    LOG_CAM("[CAM] PCLK /2: left at the driver's setting (VGA)\n");
  } else if(s->set_reg && s->get_reg){
    delay(5);
    s->set_reg(s, 0xFF, 0xFF, 0x01);          // ensure SENSOR bank
    delay(2);
    int r32 = s->get_reg(s, 0x32, 0xFF);
    if(r32 >= 0){
      int r32n = (r32 & 0x3F) | 0x80;          // clear [7:6], set 10 = /2
      s->set_reg(s, 0x32, 0xFF, r32n);
      delay(2);
      int rb = s->get_reg(s, 0x32, 0xFF);
      LOG_CAM("[CAM] PCLK /2: REG32 0x%02X -> 0x%02X (readback 0x%02X)\n",
              r32 & 0xFF, r32n & 0xFF, rb & 0xFF);
    } else {
      LOG_CAM("[CAM] PCLK /2: REG32 read failed (%d) — skipped\n", r32);
    }
  }
  #endif
}

// Discard frames until one comes back full-size, so the scan task starts
// against a live pipeline (V21_2 FB-SIZE:0 wall fix). Non-fatal on timeout —
// the scan task has its own retries. Each discarded fb MUST be returned or
// fb_count=1 starves immediately.
static bool camWarmup(){
  const size_t want = g_camFrameSize == FRAMESIZE_VGA ? 640u*480u : 320u*240u;   // grayscale full frame (VGA only in the seed card test)
  for(int i=0;i<(g_camFrameSize == FRAMESIZE_VGA ? 3 : 20);i++){   // up to ~20 frames / ~600ms (3 at VGA: a missing frame waits 4 s each)
    camera_fb_t* wf=esp_camera_fb_get();
    if(wf){
      bool full=(wf->len==want);
      esp_camera_fb_return(wf);
      if(full){ LOG_CAM("[CAM] warmup OK after %d frame(s)\n",i+1); return true; }
    } else if(camIs5640(esp_camera_sensor_get())) break;   // a picture that never comes waits 4 s: once is enough
    vTaskDelay(pdMS_TO_TICKS(30));      // let AEC/AGC + reg set settle
  }
  LOG_CAM("[CAM] warmup: no full frame in 20 tries (continuing)\n");
  return false;
}

// Full resume from suspend: pins back, rail up (expander re-latched from
// scratch — it has been observed to lose its config mid-session), sensor
// re-initialised over SCCB, pipeline warmed. NO driver/heap traffic — the DMA
// descriptors, line buffers and cam_task all sat out the suspend untouched.
static void cameraSuspendHW();
static bool cameraResumeHW(){
  LOG_CAM("[CAM] resume: unpark + rail up + sensor re-init (internalLargest=%d — irrelevant, no alloc)\n",
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  camBusRefresh();
  if(camIs5640(esp_camera_sensor_get())) cam_stop();   // until its registers are in (cam5640Ready below)
  camUnparkPins();   // XCLK must be free-running BEFORE PWDN release (datasheet:
                     // XVCLK present + >1ms after power stable). The ~15ms of
                     // clock into the still-dead rail during powerUp's settle is
                     // a normal controlled bring-up, not the sustained backfeed
                     // that parking exists to prevent.
  if(!cameraPowerUp()){
    LOG_CAM("[CAM] resume: expander did not ack — retrying once\n");
    cameraPowered=false;
    delay(5);
    if(!cameraPowerUp()) return false;
  }
  sensor_t* s = esp_camera_sensor_get();
  if(!s || !s->reset){
    LOG_CAM("[CAM] resume: no sensor handle/vtable — driver state bad\n");
    return false;
  }
  // Rail cycle = factory-fresh sensor. reset() reloads the driver's default
  // register tables over SCCB; then re-select the capture format and re-apply
  // the tuning baseline. None of this allocates.
  // s->reset() is the FIRST SCCB traffic after the rail cycle; a marginal
  // sensor wake makes its opening bank-select (reg 0xff) time out. Probe the
  // sensor first with a cheap SCCB read and retry a few times with a short
  // settle, rather than hanging the seed path on one missed reset. Using a
  // register READ as the probe avoids depending on reset()'s return type
  // (which differs across esp32-camera versions). s->id.PID is known
  // (0x26 for the OV2640 on this board, per boot preinit); if the sensor
  // answers, reset() will land.
  {
    bool alive = false;
    for(int attempt=0; attempt<3 && !alive; attempt++){
      if(s->get_reg){
        int v = s->get_reg(s, 0x0A, 0xff);   // 0x0A = PIDH in sensor bank; any ACKing read proves SCCB
        if(v >= 0){ alive = true; break; }
      } else {
        alive = true;   // no probe available on this driver — fall through and try reset
        break;
      }
      LOG_CAM("[CAM] resume: sensor SCCB probe attempt %d silent — retrying\n", attempt+1);
      delay(30);
    }
    if(!alive){
      LOG_CAM("[CAM] resume: sensor did not answer SCCB after 3 tries — camera unavailable\n");
      return false;   // fail closed; the entropy overlay path already fails closed on this
    }
  }
  s->reset(s);
  if(s->set_pixformat) s->set_pixformat(s, PIXFORMAT_GRAYSCALE);
  if(s->set_framesize) s->set_framesize(s, g_camFrameSize);
  camApplySensorTuning(s);
  if(camIs5640(s)){
    if(!cam5640Ready(s)){ camSensorQuiesce(); camParkPins(); cameraPowerDown(); return false; }   // camSuspended stays true: the next try starts clean
    // 11jt: a distorted start is not shown. The sensor is switched off and on again, twice at most, as
    // closing and opening the scan by hand does; after that the picture is shown as it is.
    static uint8_t again = 0;
    camSuspended = false;
    if(!cam5640Start(s) && again < 2){
      again++;
      LOG_BOOT("[CAM] OV5640: restarting the camera by itself (%u of 2)\n", (unsigned)again);
      cameraSuspendHW(); delay(150);
      const bool up = cameraResumeHW();
      again = 0;
      return up;
    }
    return true;
  }
  camSuspended = false;
  camWarmup();
  return true;
}

// Counterpart: sensor quiet → in-flight frame drained → pins parked → rail
// off. The driver stays fully resident (cameraHwReady remains true).
static void cameraSuspendHW(){
  if(camSuspended) return;
  camSensorQuiesce();      // PWDN high, rail still on — sensor stops driving DVP
  delay(60);               // > one QVGA frame period: in-flight frame clocks
                           // out fully, DVP/GDMA go idle
  // V22.7b FREEZE FIX: do NOT drain with esp_camera_fb_get() here. The sensor
  // is quiesced, so once the queue is empty the "final" fb_get — the one meant
  // to return NULL — instead BLOCKS inside the driver for its full frame-wait
  // timeout (~4s) on the main loop: buttons dead, UI frozen. That was the
  // multi-second stall 8s after leaving a scan (warm-idle → stop → here).
  // esp_camera_return_all() hands every outstanding framebuffer back to the
  // driver without waiting — with fb_count=1 there is at most one, and any
  // stale queued frame is simply discarded by the next resume's warmup.
  esp_camera_return_all();
  camParkPins();           // XCLK stops (app-note order: PWDN first, then clock)
  cameraPowerDown();       // RES low + PWDN high held on the dead pins, EN low
  camSuspended = true;
  LOG_CAM("[CAM] suspended (driver resident, rail off) internalLargest=%d\n",
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
}

// FULL teardown — the only remaining esp_camera_deinit() call sites route
// through here: the cam<->TLS RAM barrier and the deep-sleep path. Both are
// once-per-session events, and both arrive with the sensor quiesced and pins
// parked, so the GDMA channel is torn down against a completely idle
// peripheral — the best conditions this driver ever gets. Post-release heap
// fragmentation is acceptable at these sites: the offline-boundary reboot rule
// means the next scan session boots fresh into cameraPreInit's clean heap.
void cameraRelease(){
  LOG_CAM("[CAM] release ENTER: running=%d hwReady=%d suspended=%d internalLargest=%d\n",
    (int)cameraRunning,(int)cameraHwReady,(int)camSuspended,
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  cameraRunning=false;
  if(cameraHwReady && !camSuspended){
    camSensorQuiesce();
    delay(60);
    esp_camera_return_all();   // V22.7b: non-blocking — see cameraSuspendHW note
    camParkPins();
  }
  if(cameraHwReady){
    int before=heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    esp_camera_deinit();
    cameraHwReady=false;
    int after=heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    LOG_CAM("[CAM] release: deinited. internalLargest %d -> %d (%+d)\n",
      before, after, after-before);
    camReserveTake("after release");   // 21 Oct 2026: keep the DMA region whole for the next cold init
  }
  // Leave XCLK as GPIO-low and the DVP pulls as-is — a future esp_camera_init
  // reconfigures every pad itself. Do NOT restore the saved matrix routing:
  // it is stale once the driver is gone. Just forget the parked state.
  camPinsParked = false;
  cameraPowerDown();       // rail off (idempotent if already off)
  camSuspended = false;    // no resident driver left to resume
  lastCameraStopMs = millis();
}

// Shared "camera couldn't come up" screen (resume + cold-init failure paths).
static bool g_camQuiet = false;   // a try that has another behind it (scOpen): a failure is logged and not shown
static void camShowUnavailable(const char* line1, const char* line2){
  if(g_camQuiet){ cameraRunning=false; LOG_CAM("[CAM] did not start; the caller tries another way\n"); return; }
  cameraRunning=false; nextState=ST_MENU;
  spr.fillSprite(C_BG);
  uiHeader("CAMERA UNAVAILABLE",C_EB_BRASS);
  fSet(F_BODY); spr.setTextColor(C_DIM);
  fDrawCentre(line1,120,104);
  fDrawCentre(line2,120,124); fEnd();
  dispPush();
  errorPause();
}
// ═══ end V22.7 resident-camera machinery ═════════════════════════════════════

static camera_config_t makeCamCfg(pixformat_t fmt,framesize_t size,int quality,int fb_count){
  camera_config_t cfg={};
  // 10w/10y: the Arduino core hands LEDC timers out first come, first served,
  // so the piezo owns timer 0. On the S3 the camera driver does not clock the
  // sensor from LEDC at all (LCD_CAM makes CAM_CLK), so this timer is unused;
  // it is kept off timer 0 anyway so the two can never meet.
  cfg.ledc_channel=LEDC_CHANNEL_0;cfg.ledc_timer=CAM_LEDC_TIMER;
  cfg.pin_d0=CAM_PIN_D0;cfg.pin_d1=CAM_PIN_D1;cfg.pin_d2=CAM_PIN_D2;cfg.pin_d3=CAM_PIN_D3;
  cfg.pin_d4=CAM_PIN_D4;cfg.pin_d5=CAM_PIN_D5;cfg.pin_d6=CAM_PIN_D6;cfg.pin_d7=CAM_PIN_D7;
  cfg.pin_xclk=CAM_PIN_XCLK;cfg.pin_pclk=CAM_PIN_PCLK;
  cfg.pin_vsync=CAM_PIN_VSYNC;cfg.pin_href=CAM_PIN_HREF;
  cfg.pin_sscb_sda=CAM_PIN_SIOD;cfg.pin_sscb_scl=CAM_PIN_SIOC;
  cfg.pin_pwdn=CAM_PIN_PWDN;cfg.pin_reset=CAM_PIN_RESET;
  // XCLK now from CAM_XCLK_HZ (tunable, see define near camera pins). The old
  // hardcoded 20MHz was the proven value for the previous sensor; the OV2640
  // on this board needs sweeping — start at 16MHz per the board-change note.
  cfg.xclk_freq_hz=CAM_XCLK_HZ;cfg.pixel_format=fmt;
  cfg.frame_size=size;cfg.jpeg_quality=quality;
  cfg.fb_count=fb_count;cfg.fb_location=CAMERA_FB_IN_PSRAM;
  cfg.grab_mode=CAMERA_GRAB_LATEST;
  return cfg;
}
// V1.1/WROOM-N16R8: pre-initialise the camera at BOOT, before WiFi/SSL/
// WebSocket fragment internal RAM. The camera DMA buffers need a large
// contiguous internal-RAM block; at boot that block is clean, so init
// succeeds easily. After this, cameraStart() sees cameraHwReady=true and
// skips re-init, so on-demand scanning works even though internal RAM is
// fragmented by then. (On the old N4R2/2MB board the camera was inited
// on-demand to save RAM; on 8MB PSRAM holding it permanently is fine and
// is what the Seeed Sense reference design does.)
// Returns true if the camera is ready. Boot context: logs only, no UI.
bool cameraPreInit(){
  if(cameraHwReady) return true;
  // V22.7: preinit is now the ONE-AND-ONLY esp_camera_init() of a normal
  // offline session. It runs before WiFi/SSL ever exist (this function is
  // gated to MODE_OFFLINE in setup), so:
  //   • the heap is clean — the driver's DMA descriptors/line buffers land in
  //     a >100K contiguous region, no gate needed;
  //   • the V21.1 objection ("boot-time camera init perturbed WiFi bring-up")
  //     does not apply — WiFi never comes up on this boot path at all.
  // After init + a tuning pass the camera is immediately SUSPENDED (pins
  // parked, rail off): boot cost is the init itself (~200ms), zero idle
  // current, and every subsequent cameraStart() is an allocation-free
  // cameraResumeHW() that CANNOT hit the fragmentation gate.
  if(!cameraPowerUp()){
    LOG_CAM("[CAM] preinit: TCA9554 expander did not ack — deferring to cold-init at scan time\n");
    return false;
  }
  LOG_CAM("[CAM] preinit - Free heap: %d, Largest internal: %d, Free PSRAM: %d\n",
    ESP.getFreeHeap(),
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
    ESP.getFreePsram());
  // fb_count=1, QVGA grayscale — the pinned known-good scan config (V22 FIX:
  // fb_count=2 drops a DMA line on this OV2640 regardless of heap headroom).
  camera_config_t cfg = makeCamCfg(PIXFORMAT_GRAYSCALE, FRAMESIZE_QVGA, 10, 1);
  if(esp_camera_init(&cfg)!=ESP_OK){
    LOG_CAM("[CAM] preinit: esp_camera_init FAILED — deferring to cold-init at scan time\n");
    cameraHwReady=false;
    cameraPowerDown();               // don't leave the sensor powered on a dead init
    return false;
  }
  sensor_t* s=esp_camera_sensor_get();
  LOG_CAM("[CAM] preinit sensor handle s=%p\n",(void*)s);
  if(s){
    LOG_CAM("[CAM] preinit sensor id: PID=0x%02X VER=0x%02X MIDH=0x%02X MIDL=0x%02X\n",
            (unsigned)s->id.PID, (unsigned)s->id.VER,
            (unsigned)s->id.MIDH, (unsigned)s->id.MIDL);
    Serial.flush();
  }
  camApplySensorTuning(s);           // re-applied on every resume anyway, but a
                                     // boot-time pass validates SCCB right now
  cameraHwReady=true;
  LOG_CAM("[CAM] preinit: driver RESIDENT (largest internal now %d) — suspending until first scan\n",
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  // Straight into suspend: no warmup here (resume warms up per-scan after its
  // own rail cycle — frames warmed now would be thrown away), pins parked,
  // rail off. Zero camera current until the first scan.
  cameraSuspendHW();
  return true;
}

// 11da (bench 22 Nov: BTC Wallets > Import and NOSTR Device > Overlay seed
// could not use the camera; the BTC sign scan could). Since 10q/11b every
// scan that works takes the scan's own hold first (camHoldWake: no light
// sleep, the CPU and APB frequency locks, the clock safety net standing
// aside); the multisig and address-book scans, Sign with address, the entropy
// overlay, grid, quad and capture pages never did, so on the light-sleep
// build the clock could drop to 80 MHz and the chip nap mid-capture (scans
// 20-40x slower, frames timing out). The hold now belongs to cameraStart()
// itself, so every camera user has it; cameraStop() already releases it, and
// a start that fails releases it here.
static void cameraStartInner();
// A camera left running holds the last scan's picture: four are taken and dropped before a new scan reads any. Not after
// an OV5640 has just started: its own check ends on new pictures (1 Jan 2027, about 0.4 s of every scan).
static void camFlushStale(){
  if(!cameraRunning || (camIs5640(esp_camera_sensor_get()) && g_cam56FreshAt && millis() - g_cam56FreshAt < 500)) return;
  for(int f = 0; f < 4; f++){ camera_fb_t* sf = esp_camera_fb_get(); if(sf) esp_camera_fb_return(sf); vTaskDelay(pdMS_TO_TICKS(25)); }
}
void cameraStart(){
  if(cameraRunning) return;
  camHoldWake();                       // idempotent: a caller that took it first keeps one hold
  cameraStartInner();
  if(!cameraRunning) camReleaseWake("start failed");
}
static void cameraStartInner(){

  // ── V22.7 RESIDENT FAST PATHS ──────────────────────────────────────────
  // Normal offline life lives entirely in these two branches: the driver was
  // inited once at boot (cameraPreInit) and never deinits, so starting the
  // camera is pin/rail/SCCB work only. NO allocation happens here, which is
  // why neither branch consults the 34000 contiguous gate — a fragmented heap
  // is irrelevant to a resume, and blocking on it was exactly the old bug
  // ("start blocked — only 31732 contiguous" with 90K genuinely free).
  if(cameraHwReady && camSuspended){
    // Suspended (rail off, pins parked) — the normal "camera off" state.
    if(!cameraResumeHW()){
      camShowUnavailable("The camera did not wake.","Try again.");
      return;
    }
    esp_task_wdt_reset();
    cameraRunning=true;
    return;
  }
  if(cameraHwReady && !camSuspended){
    // Paused-resident (cameraPause: sensor deliberately left powered so a
    // confirm-screen round trip resumes instantly). Verify the expander
    // hasn't drifted; if it has, the sensor's power state is unknown —
    // recover with a full rail-cycle resume (suspend then cameraResumeHW),
    // NOT the old esp_camera_deinit()+reinit: the DRIVER is fine, only the
    // SENSOR is stale, and deinit is the fragmentation/GDMA-race hazard this
    // whole architecture exists to avoid.
    uint8_t cfgEntry=0xFF;
    I2C_LOCK(); bool rdEntry=tca9554Read(TCA9554_REG_CONFIG,&cfgEntry); I2C_UNLOCK();
    bool okCfg = rdEntry && ((cfgEntry & TCA_CAM_OUTPUTS)==0);
    if(!okCfg){
      LOG_CAM("[CAM] resume-from-pause: expander drifted (rd=%d cfg=0x%02X) — full rail-cycle resume\n",
        (int)rdEntry,cfgEntry);
      camSensorQuiesce();
      delay(20);
      camParkPins();
      cameraPowerDown();
      camSuspended=true;
      if(!cameraResumeHW()){
        camShowUnavailable("The camera did not wake.","Try again.");
        return;
      }
    }
    esp_task_wdt_reset();
    cameraRunning=true;
    return;
  }
  // ── end fast paths ───────────────────────────────────────────────────────

  // ── LEGACY COLD-INIT PATH ────────────────────────────────────────────────
  // Reached only when no driver is resident: a WiFi-mode boot (preinit is
  // gated to MODE_OFFLINE), a preinit failure, or a scan after cameraRelease()
  // (post-TLS in the same session). Behaviour below is unchanged: dwell
  // guard, contiguous gate, expander dance, esp_camera_init.
  // RE-ENTRY DWELL GUARD: rapid stop→start cycling at the tight contiguous-RAM
  // margin (scan-in-place) was crashing — the GDMA/DVP teardown from the last
  // cameraStop hadn't fully settled and the heap hadn't coalesced before reinit,
  // so a DMA buffer landed badly and EV-VSYNC-OVF corrupted the stack (Double
  // exception in ROM memcpy). Enforce a minimum gap since the last stop so the
  // peripheral is idle and the contiguous block is clean before we init again.
  {
    const unsigned long CAM_REENTRY_MIN_MS = 150;
    unsigned long since = millis() - lastCameraStopMs;
    if(lastCameraStopMs != 0 && since < CAM_REENTRY_MIN_MS){
      unsigned long waitMs = CAM_REENTRY_MIN_MS - since;
      LOG_CAM("[CAM] re-entry dwell: waiting %lums for GDMA/heap to settle\n", waitMs);
      delay(waitMs);
    }
  }
  // Scanning is allowed in ALL modes. On good hardware the framebuffer and quirc
  // live in PSRAM; only the camera's small DMA line buffers need contiguous
  // internal RAM (~40KB). The ST_SCANNING dispatch tears down WiFi BEFORE calling
  // us IF contiguous internal RAM is too low, so by the time we run there should
  // be enough. As a final safety net, refuse the init (gracefully) only if the
  // contiguous internal block is genuinely below what esp_camera_init needs —
  // attempting a doomed init is what left GDMA half-torn-down and tripped the WDT.
  camReserveRelease("cold init");   // 21 Oct 2026: the block we kept for exactly this
#ifdef FAVILLA_BLE_KBD
  // 8t: Bluetooth breaks up the block the cold start needs; it comes back after
  // the scan. 11ai (11 Nov 2026): only when it has to. 11c halved the DMA
  // buffer to 16 KB on the rebuilt core, and the bench shows 20 KB contiguous
  // with Bluetooth up, so a scan can run with the phone still connected (the
  // pairing QR, a setup key or recovery codes scanned without dropping the
  // link). The stop stays as the fallback when the block is not there.
  if(g_btLife && blek::s_up){
    const size_t have = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if(have >= CAM_CONTIG_NEED + 2048) LOG_CAM("[CAM] Bluetooth stays up for this scan: %u contiguous internal, need %u\n", (unsigned)have, (unsigned)CAM_CONTIG_NEED);
    else blek::pauseForCamera();
  }
#endif
  {
    size_t contig = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    const size_t CAM_MIN_CONTIG = CAM_CONTIG_NEED;   // 11c
    if(contig < CAM_MIN_CONTIG){
      LOG_CAM("[CAM] start blocked — only %u contiguous internal (need %u)\n",
              (unsigned)contig, (unsigned)CAM_MIN_CONTIG);
      cameraHwReady=false;
      cameraRunning=false;
      if(g_camQuiet) return;
      nextState=ST_MENU;
      spr.fillSprite(C_BG);
      uiHeader("CAMERA UNAVAILABLE",C_EB_BRASS);
      fSet(F_BODY); spr.setTextColor(C_DIM);
      fDrawCentre("Low memory.",120,104);
      fDrawCentre("Try again.",120,124); fEnd();
      dispPush();
      errorPause();
      return;
    }
  }
  esp_task_wdt_reset();
  // V21.1: only touch the expander if not already released from boot pre-init.
  // After WiFi/WebSocket are up, free heap is low and an I2C write to the
  // expander can fail simply because the I2C driver can't allocate a buffer.
  // Pre-init released the camera while heap was healthy (cameraPowered=true),
  // so normally we skip this.
  // V21.1 FIX: the boot "latch once, skip at scan time" assumption is FALSE on
  // this hardware — [TCADIAG] proved the TCA9554 reads back 0xFF (power-on
  // default: P0/P1 = INPUTS, so PWDN floats high = OV2640 held in power-down)
  // by scan time, even with cameraPowered==1. The expander loses its config
  // between boot and scan (most likely a brownout/glitch on a WiFi TX current
  // spike). So we RE-ASSERT every scan. Wire was begun once at boot and stays
  // up all session (battery gauge + haptic use it continuously), so this 2-byte
  // transaction needs NO heap allocation — the old "I2C write fails under low
  // heap" fear was a misdiagnosis of THIS same expander problem.
  {
    // Read the expander state ON ENTRY, before we touch it. If it's already
    // wrong here AND a driver was previously inited, that driver was brought up
    // against a held-in-power-down sensor and is poisoned — it must be torn
    // down and re-inited after we fix the expander below.
    uint8_t cfgEntry = 0xFF;
    I2C_LOCK(); bool rdEntry = tca9554Read(TCA9554_REG_CONFIG, &cfgEntry); I2C_UNLOCK();
    // "Configured" now means all three camera lines (RES/PWDN/EN) are outputs.
    bool wasConfigured = rdEntry && ((cfgEntry & TCA_CAM_OUTPUTS)==0);

    // V21.1 FIX: the ATECC sign path (getUnmaskedKey -> ateccReinit) runs
    // Wire.end()+Wire.begin()+ECCX08.begin() right before a scan, which leaves
    // the shared I2C bus (SDA6/SCL5) in a state where the NEXT write NACKs
    // (proven: scan write = NOT-LATCHED, boot write = LATCHED; the only
    // difference is an ATECC op precedes the scan). Reads tolerate it; the
    // expander WRITE does not. Give the expander the same clean bus the ATECC
    // gives itself: re-begin Wire immediately before powering the camera.
    {
      I2C_LOCK();
      Wire.end();
      delay(10);
      Wire.begin(6,5);
      delay(10);
      I2C_UNLOCK();
    }
    delayMicroseconds(50);  // V21.1: let the I2C bus go fully idle after the
                            // entry read before cameraPowerUp's first write.
    bool puOk = cameraPowerUp();
    // Verify the config actually took (write may ack but not retain). Read the
    // CONFIG reg: P0/P1 must read as outputs (their bits = 0).
    uint8_t cfgChk = 0xFF;
    I2C_LOCK(); bool rd = tca9554Read(TCA9554_REG_CONFIG, &cfgChk); I2C_UNLOCK();
    bool configured = rd && ((cfgChk & TCA_CAM_OUTPUTS)==0);
    if(!puOk || !configured){
      LOG_CAM("[CAM] expander re-assert weak (puOk=%d rd=%d cfg=0x%02X) — retrying once\n",
        (int)puOk,(int)rd,cfgChk);
      cameraPowered=false;            // clear stale hint
      delay(5);
      cameraPowerUp();                // one retry
    }
    // V22.7: the old "expander drifted on entry with driver up → deinit+reinit"
    // branch is gone. On this path cameraHwReady is false by construction (the
    // resident-driver cases returned in the fast paths above); drift with a
    // resident driver is now handled up there with a rail-cycle resume, never
    // a deinit. Keep the entry read for the [TCADIAG] picture only.
    (void)wasConfigured;
  }
  if(!cameraHwReady){
    HEAPCK(scanApiPending ? "cam-init PWA-scan" : "cam-init local-scan");
    heapIntegrity("pre-camera-init");   // DIAG: last check before the camera DMA alloc that crashes
    LOG_CAM("[CAM] Before init - Free heap: %d, Max alloc: %d, Free PSRAM: %d, Largest internal: %d, DMA free: %d\n",
      ESP.getFreeHeap(), ESP.getMaxAllocHeap(), ESP.getFreePsram(),
      heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
      heap_caps_get_free_size(MALLOC_CAP_DMA));
    Serial.flush();
    delay(cam5640Seen() ? 20 : 200);   // the driver resets the sensor and waits 300 ms itself; not tried shorter with the OV2640
    // V21.1 FIX: fb_count=1 (was 2), matching v20 — which produced clean frames
    // in network mode. The handover marked fb_count a dead end ("buffers are in
    // PSRAM"), but that conflates two different allocations: the FRAMEBUFFERS are
    // in PSRAM (free to double), but the driver's DMA descriptors / line buffers
    // are in INTERNAL RAM and scale with the number of in-flight frames. With
    // WiFi+webserver already carving internal RAM down to a fragmented ~51KB,
    // fb_count=2's extra DMA infrastructure pushed the contiguous demand past
    // what fits -> the driver ran short of line-buffer space -> one DMA line
    // dropped -> FB-SIZE 69120 != 76800. v20 fit because fb_count=1 needed less.
    // Tradeoff: single buffer can be contended between driver/preview/QR (the
    // original reason it was raised to 2) -> watch for FB-OVF; if that returns
    // worse than the short-frame, the real fix is reclaiming internal RAM (Fix
    // A WiFi deinit-refresh), not buffer count.
    // V21.1: ADAPTIVE fb_count. fb_count=2 (double-buffer) gives a smoother
    // preview (sensor fills one buffer while we read the other), but its DMA
    // line buffers need more CONTIGUOUS INTERNAL RAM. In a fragmented heap
    // (~49KB, e.g. WiFi up) that overflows and drops a DMA line -> FB-SIZE
    // 69120!=76800 torn frames. In a clean heap (offline/fresh boot, ~118KB)
    // it fits fine. So choose by the contiguous block available right now:
    //   >= 70KB  -> 2 (smooth, safe — the normal offline-scan case)
    //   <  70KB  -> 1 (safety fallback, never tears)
    // This gives smooth double-buffering in the offline airgap scan flow while
    // making it impossible to reintroduce the torn-frame regression.
    // V22 FIX: the adaptive >=70KB threshold was wrong. It measures contig BEFORE
    // init, so a clean offline-scan heap (~90KB) picks fb_count=2 — but the OV2640
    // on this board drops a DMA line at fb_count=2 regardless of headroom (the
    // line-buffer alloc happens DURING init, after the check). Result: FB-SIZE
    // 69120!=76800 torn frames + quirc garbage grid estimates (cells=69). v21.1
    // already proved fb_count=1 never tears. Pin it to 1 for the scan path.
    size_t contigNow = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    int fbCount = 1;
    // VGA was tried here to get more px/module for dense QRs — but on this OV2640
    // + DVP timing it made decoding WORSE (torn/dropped frames at the larger frame
    // size, lower effective frame rate on animated QRs). Reverted to QVGA baseline.
    framesize_t scanSize = g_camFrameSize; const char* scanSizeName = g_camFrameSize == FRAMESIZE_QVGA ? "QVGA" : "VGA (seed card test)"; size_t ramGuard = CAM_CONTIG_NEED;   // 11c; 18 Dec: g_camFrameSize
    LOG_CAM("[CAM] fb_count=%d size=%s (contig internal=%u)\n",
      fbCount, scanSizeName, (unsigned)contigNow);
    camera_config_t cfg=makeCamCfg(PIXFORMAT_GRAYSCALE,scanSize,10,fbCount);
    // QVGA grayscale — matches v20 (which produced clean frames) and the boot
    // pre-init that reserved the DMA region. QQVGA gave torn frames on this
    // OV2640 + DVP timing. Framebuffer is in PSRAM; only small line/DMA buffers
    // sit in internal RAM. Guard catches a genuinely starved heap (normally we
    // never reach here — pre-init already reserved the region at boot).
    // ── V21.1 DIAG ([TCADIAG], strip before ship) ──────────────────────────
    // Read the expander's ACTUAL state immediately before esp_camera_init, so a
    // single torn-frame scan tells us WHICH hardware variable is biting:
    //   • heap  → see the [HEAPCK]/[CAM] Before-init numbers logged just above
    //   • expander drift → if RES/PWDN here are NOT in the released state, the
    //     boot latch did not hold and the camera is being inited while held in
    //     reset / powered down (v20 hardwired these, so it never had this risk).
    // Expected released state: input port P0(RES)=1 run, P1(PWDN)=0 awake,
    // P2(EN)=1 rail on; config P0/P1/P2 = 0 (outputs). Anything else = drift.
    {
      I2C_LOCK();
      uint8_t inp=0, outp=0, cfgp=0;
      bool ri = tca9554Read(0x00, &inp);   // input port = real pin levels
      bool ro = tca9554Read(TCA9554_REG_OUTPUT, &outp);
      bool rc = tca9554Read(TCA9554_REG_CONFIG, &cfgp);
      I2C_UNLOCK();
      if(ri && ro && rc){
        bool resRun   = (inp & TCA_P0_CAM_RES);      // 1 = running (good)
        bool pwdnDown = (inp & TCA_P1_CAM_PWRDN);     // 1 = powered down (bad)
        bool railOn   = (inp & TCA_P2_CAM_EN);        // 1 = rail on (good)
        bool p0Out    = !(cfgp & TCA_P0_CAM_RES);     // config 0 = output
        bool p1Out    = !(cfgp & TCA_P1_CAM_PWRDN);
        bool p2Out    = !(cfgp & TCA_P2_CAM_EN);
        LOG_CAM("[TCADIAG] in=0x%02X out=0x%02X cfg=0x%02X | RES=%s PWDN=%s RAIL=%s | P0out=%d P1out=%d P2out=%d | cameraPowered=%d | %s\n",
          inp, outp, cfgp,
          resRun?"RUN":"RESET", pwdnDown?"DOWN":"AWAKE", railOn?"ON":"OFF",
          p0Out, p1Out, p2Out, (int)cameraPowered,
          (resRun && !pwdnDown && railOn && p0Out && p1Out && p2Out) ? "OK-released" : "DRIFT!");
      } else {
        LOG_CAM("[TCADIAG] expander read FAILED (ri=%d ro=%d rc=%d) — bus contended / no ack\n",
          (int)ri,(int)ro,(int)rc);
      }
    }
    // ── end TCADIAG ─────────────────────────────────────────────────────────
    size_t largestInternal = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    if(largestInternal < ramGuard){
      LOG_CAM("[CAM] Insufficient RAM: %d bytes contiguous internal (need %u for %s)\n",
        largestInternal, (unsigned)ramGuard, scanSizeName);
      // VGA was requested but the heap shrank between the check and here — retry
      // once at QVGA rather than failing the scan outright.
      if(false && scanSize==FRAMESIZE_VGA && largestInternal >= 40000){   // 18 Dec: off, the seed card test needs VGA or nothing
        LOG_CAM("[CAM] falling back VGA->QVGA\n");
        scanSize=FRAMESIZE_QVGA; scanSizeName="QVGA"; ramGuard=40000;
        cfg=makeCamCfg(PIXFORMAT_GRAYSCALE,scanSize,10,fbCount);
      } else {
        cameraHwReady=false; cameraRunning=false;
        if(g_camQuiet) return;
        nextState=ST_MENU;
        spr.fillSprite(C_BG); uiHeader("CAMERA ERROR",C_EB_BRASS);
        fSet(F_BODY); spr.setTextColor(C_DIM);
        fDrawCentre("Insufficient RAM",120,112); fEnd();
        dispPush(); errorPause(); return;
      }
    }
    const uint32_t initAt = millis();
    const esp_err_t initErr = esp_camera_init(&cfg);
    LOG_BOOT("[%lu] [CAM] driver start took %lu ms\n", (unsigned long)millis(), (unsigned long)(millis() - initAt));
    if(initErr!=ESP_OK){
      LOG_CAM("[CAM] FAILED\n");
      cameraHwReady=false;
      cameraRunning=false;
      if(g_camQuiet) return;
      nextState=ST_MENU;
      spr.fillSprite(C_BG);
      uiHeader("CAMERA ERROR",C_EB_BRASS);
      fSet(F_BODY); spr.setTextColor(C_DIM);
      fDrawCentre("Camera unavailable",120,112); fEnd();
      dispPush();
      errorPause();
      return;
    }
    sensor_t* s=esp_camera_sensor_get();
    HEAPCK("post cam-init");
    // DIAG + GUARD: SE051 build crashes here (null deref, EXCVADDR=0) configuring
    // the sensor, where the ATECC build does not. Log the sensor handle + a couple
    // of its function pointers so we can see whether `s` is null or its vtable is
    // unpopulated, and guard the calls so a null pointer logs instead of crashing.
    LOG_CAM("[CAM] sensor handle s=%p set_brightness=%p set_reg=%p\n",
            (void*)s,
            (void*)(s?(void*)s->set_brightness:nullptr),
            (void*)(s?(void*)s->set_reg:nullptr));
    // KEY DIAG: the detected sensor PID. If esp_camera_init mis-detected the
    // sensor (PID=0 or not 0x26/0x42 for OV2640), the driver hands back a vtable
    // whose set_* internally deref NULL state — exactly the crash we see. Logged
    // with an explicit flush so it survives even if the next call faults.
    if(s){
      LOG_CAM("[CAM] sensor id: PID=0x%02X VER=0x%02X MIDH=0x%02X MIDL=0x%02X\n",
              (unsigned)s->id.PID, (unsigned)s->id.VER,
              (unsigned)s->id.MIDH, (unsigned)s->id.MIDL);
      Serial.flush();
    }
    // V22.7: sensor tuning (exposure/gain baseline + PCLK /2 DVP-margin fix)
    // factored into camApplySensorTuning() so the resident-driver resume path
    // re-applies the identical configuration after every rail cycle. Same
    // register writes, same order, same delays as the inline block it replaced.
    camApplySensorTuning(s);
#if QR_REGDUMP
    // OV2640 register dump — to diff the working Arduino (IDF 4.4) build against
    // the PlatformIO (IDF 5.1) build and find which regs the new driver sets
    // differently (the suspected Blue Wallet image-quality regression). The
    // OV2640 is BANKED: reg 0xFF selects DSP bank (0x00) or SENSOR bank (0x01).
    // Dump both. Run on BOTH builds, diff the [REGDUMP] lines. Strip after.
    if(s && s->set_reg && s->get_reg){
      delay(50);  // let the settings above settle into the sensor
      for(int bank=0; bank<=1; bank++){
        s->set_reg(s, 0xFF, 0xFF, bank);   // select bank
        delay(2);
        Serial.printf("[REGDUMP] === bank %d ===\n", bank);
        for(int r=0x00; r<=0xFF; r+=8){
          int v0=s->get_reg(s,r+0,0xFF), v1=s->get_reg(s,r+1,0xFF);
          int v2=s->get_reg(s,r+2,0xFF), v3=s->get_reg(s,r+3,0xFF);
          int v4=s->get_reg(s,r+4,0xFF), v5=s->get_reg(s,r+5,0xFF);
          int v6=s->get_reg(s,r+6,0xFF), v7=s->get_reg(s,r+7,0xFF);
          Serial.printf("[REGDUMP] b%d %02X: %02X %02X %02X %02X %02X %02X %02X %02X\n",
            bank, r,
            v0&0xFF,v1&0xFF,v2&0xFF,v3&0xFF,v4&0xFF,v5&0xFF,v6&0xFF,v7&0xFF);
        }
      }
      s->set_reg(s, 0xFF, 0xFF, 0x01);   // leave sensor bank selected (driver default)
      Serial.printf("[REGDUMP] done\n");
    }
#endif
    cameraHwReady=true;
    // V21_2 FIX (FB-SIZE: 0 wall): after esp_camera_init + the manual exposure/
    // gain register writes above, the OV sensor needs several frame periods to
    // apply the new config and start clocking valid pixels into DMA. With no
    // warmup, qrScanTask's first fb_get hits this cold window and gets 0-length
    // frames for all its retries (cam_hal: FB-SIZE: 0 != 76800), exits, and
    // re-triggers forever. Discard frames here until one comes back full-size
    // (or we time out), so the scan task starts against a live pipeline. Each
    // discarded fb MUST be returned or fb_count=1 starves immediately.
    // 19 Oct 2026: a cold init that went straight into streaming gave a frozen
    // first scan on the bench (one frame, then esp_camera_fb_get timing out
    // ~5 s per frame), in BOTH doors, even with a clean heap; closing and
    // reopening always worked, and that second open is the resume path (rail
    // cycle + sensor re-init + warmup). So a cold init now ends exactly like a
    // boot pre-init: suspend at once, then take the proven resume path. Costs a
    // rail cycle (a few hundred ms) on the first scan of a session only.
    // 1 Jan 2027: the OV5640 takes over a second to go round again, so it is looked at as it is first, and goes
    // round only if no whole picture comes.
    bool live = false;
    if(camIs5640(esp_camera_sensor_get())){ cam_stop(); if(cam5640Ready(esp_camera_sensor_get())) live = cam5640Start(esp_camera_sensor_get()); }
    if(!live) cameraSuspendHW();
    if(!live && !cameraResumeHW()){
      LOG_CAM("[CAM] cold init: resume after suspend FAILED\n");
      camShowUnavailable("The camera did not wake.","Try again.");
      return;
    }
    LOG_CAM("[CAM] init OK (cold path, then suspend+resume)\n");
  }
  cameraRunning=true;
}
void cameraStop(){
  scanWaitEnd();
  g_camScanZoomApplied=false;   // V22.9: next session re-applies the scan crop (resume resets the sensor)
  camReleaseWake("stopped");   // 10q: scan over - only the hold a scan took
  qrDiagFlush();     // V22.x: dump the deferred scan diagnostics now (serial safe — scan ended)
  qrDumpFlush();     // V22.x: base64 the captured failing frame now (serial safe — scan ended)
  LOG_CAM("[CAM] stop ENTER: running=%d hwReady=%d suspended=%d internalLargest=%d\n",
    (int)cameraRunning,(int)cameraHwReady,(int)camSuspended,
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
  // ── V22.7: stop = SUSPEND, never deinit ──────────────────────────────────
  // The per-scan esp_camera_deinit() this function used to do was the whole
  // disease: GDMA teardown races, the ~8s hang variant, and the fragmentation
  // bomb (a deinit leaving one small block that bisects the contiguous region
  // → every later init fails the 34000 gate with 90K genuinely free). The
  // driver now stays RESIDENT for the session; this function just quiesces the
  // sensor, parks the pins, and cuts the rail (cameraSuspendHW). The DMA
  // descriptors/line buffers are deliberately KEPT — they were allocated into
  // the clean boot heap and holding them is what guarantees the next scan.
  // Internal-RAM reclaim for TLS/bunker goes through cameraRelease() instead
  // (the cam<->TLS barrier), the one place a real deinit still happens.
  //
  // We still do NOT use SCCB software-standby (COM2/0x09): on the OV2640 it
  // holds SIO_D low until a power cycle (OmniVision app note; esp32-camera
  // issue #101). The rail cut makes it moot anyway.
  if(cameraRunning){
    cameraRunning=false;
    quircScanFree();   // V21_2: release the persistent scan quirc (~150KB PSRAM)
  }
  if(streamTaskRunning>0){
    // Live MJPEG stream on its own task — don't yank the sensor/pins under it.
    // The stream's exit path stops polling; a later stop/release finishes up.
    LOG_CAM("[CAM] stop: %d stream task(s) live — deferring suspend\n", streamTaskRunning);
    lastCameraStopMs = millis();
    return;
  }
  if(cameraHwReady && !camSuspended){
    // Covers both the normal scan exit AND stop-after-cameraPause (running
    // already false but the sensor was left powered for the fast resume).
    cameraSuspendHW();
  } else if(!cameraHwReady){
    // No resident driver (cold-init path was used and released, or preinit
    // failed) — just make sure the sensor isn't left burning the rail.
    cameraPowerDown();
  }
  // (cameraHwReady && camSuspended → already exactly where we want to be.)
  lastCameraStopMs = millis();   // for the cold-path re-entry dwell guard
}

// V22.x: LIGHT stop for screens that don't use the camera but where a full
// cameraStop() is wrong. esp_camera_deinit() on this board hangs ~8s trying to
// tear down the GDMA channel while XCLK is still clocking (gdma_disconnect: no
// peripheral connected), and reclaims 0 — so the Nostr confirm path stalled 8s
// and the next scan hit "Insufficient RAM". Instead, keep the driver RESIDENT
// (cameraHwReady stays true, like the NETWORK-mode scan path already does) and
// just (a) stop the main loop from grabbing frames (cameraRunning=false) and
// (b) power the sensor down so the EV-VSYNC-OVF flood stops jamming the loop.
// cameraStart() resumes instantly (it early-returns on !cameraRunning re-init,
// and skips hardware init because cameraHwReady is still true). No deinit, no
// GDMA teardown, no 8s hang, no RAM reclaim needed (the block was never freed).
void cameraPause(){
  camReleaseWake("paused");   // 10q
  if(!cameraRunning) return;
  cameraRunning=false;
  quircScanFree();                 // release the PSRAM scan quirc
  // V22.7b: non-blocking buffer handback (see cameraSuspendHW note). The old
  // fb_get drain loop here was worse than useless with the sensor still LIVE:
  // it never saw NULL (fresh frames kept arriving) and spun until the 20-frame
  // cap — up to ~1.3s of pointless grabbing on a path that exists for speed.
  esp_camera_return_all();
  // IMPORTANT: do NOT cameraPowerDown() here — pause's entire purpose is the
  // instant resume. With the sensor left powered (and the expander config
  // intact), the next cameraStart() takes the paused-resident fast path: one
  // expander CONFIG read, then cameraRunning=true — no rail cycle, no SCCB
  // re-init, no warmup. If the sensor should actually go dark (leaving the
  // scan flow, warm-idle timeout), that's cameraStop() → suspend instead. The
  // EV-VSYNC-OVF lines that continue are harmless driver-ISR logging (no reader,
  // single fb in PSRAM); they do not jam the loop now that we've stopped grabbing
  // and stopped the live-preview redraw (g_airgapLivePreview=false on this path).
  LOG_CAM("[CAM] paused (resident, no deinit, sensor left powered) internalLargest=%d\n",
    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
}

// ── cam <-> bunker RAM barrier ───────────────────────────────────────────────
// The camera DMA and the TLS handshake both need a large CONTIGUOUS internal-RAM
// block, and this chip does not have enough for both at once with WiFi up. They
// each work alone; the failure mode is starting one while the other still holds
// the block (observed: camera deinit racing bunker bring-up left contiguous
// stranded at 31732, so every relay TLS handshake then failed). This barrier is
// called before bunker activates: if the camera is resident it is fully stopped
// (esp_camera_deinit reclaims its DMA RAM), then we wait briefly and verify the
// contiguous block actually came back above the TLS need. Returns false if it
// could not be reclaimed, so the caller refuses cleanly instead of limping into
// a relay-handshake-fails loop.
#ifndef TLS_MIN_CONTIG
#define TLS_MIN_CONTIG 34000   // contiguous internal block for the TLS handshake.
                               // Lowered from 40000: with CONFIG_MBEDTLS_DYNAMIC_BUFFER
                               // active the handshake allocates incrementally (PSRAM-
                               // capable), so the persistent contiguous-internal need is
                               // lower than the old conservative 40K. The first connect
                               // succeeded; WS disconnect frees ~43KB but fragments it, so
                               // re-activations see ~38900 contiguous — above this floor.
                               // If a connect fails at this level, raise it; if it works,
                               // the 40K was simply too cautious.
#endif
bool ensureContigForTLS(){
  // PROVEN BY MEASUREMENT (see boot log analysis): the relay TLS handshake
  // connects fine at internalLargest=31732 — the framework's precompiled
  // ssl_client/mbedtls allocates its 16K content buffers with dynamic buffering,
  // so the real contiguous-internal need is BELOW 31732. The old secureRestart
  // was NOT a real allocation failure — it was this barrier's own 34000 gate
  // refusing preemptively and rebooting. Removing that gate lets the handshake
  // proceed, and it succeeds.
  //
  // We also DROPPED the boot-time TLS arena: it reserved ~44K of internal DRAM
  // permanently, which starved the camera below its 34000 scan gate ("Low memory
  // — try again" / "Insufficient RAM"). The arena was catching only ~280 bytes of
  // mbedtls bookkeeping (the big buffers never routed through it), so it cost the
  // camera ~44K to buy TLS almost nothing. Net: remove the arena, give that RAM
  // back to the camera, and make this barrier non-fatal.

  // Stop a resident camera before opening the relay: frees its DMA descriptors,
  // stops the DVP, and keeps the camera task from competing with the TLS task.
  // (The framebuffer is in PSRAM; this is about not running both at once.)
  // 2 Nov 2026: a vault link leaves a suspended camera resident (the bench ran
  // two backups at 11,252 largest internal with the driver resident; TLS is in
  // PSRAM), so the next scan stays warm. A running camera is still released.
  if(cameraRunning || (cameraHwReady && !g_tlsKeepCamReserve)){
    // V22.7: full release, not just suspend — TLS needs the driver's internal
    // DMA RAM back. This is one of the two sanctioned esp_camera_deinit()
    // sites; cameraRelease() quiesces + parks first so the GDMA teardown runs
    // against a completely idle peripheral (kills the gdma_disconnect race).
    LOG_CAM("[BARRIER] camera resident — RELEASING it before TLS/bunker\n");
    cameraRelease();
    esp_task_wdt_reset();
  }

  size_t contig = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
  // 21 Oct 2026: the camera's boot-time reserve is never needed by TLS (mbedTLS
  // is in PSRAM; the handshake was proven at 31.7 KB contiguous before that),
  // but if a future core change ever leaves TLS short, the camera yields.
  // 26 Oct 2026: release it UNCONDITIONALLY when the bunker comes up. On the
  // bench the contig<32000 test was true on every bunker start anyway (pre-TLS
  // internalLargest 22516), so this changes nothing today; it just stops the
  // behaviour depending on a fragmentation number. The camera and the bunker
  // are mutually exclusive already (a scan with the bunker up closes the WS
  // first and cold-inits from whatever is free; proven at 34804 on 26 Oct),
  // and after the first barrier the re-take never lands, so holding the block
  // through a bunker session buys the camera nothing. NOTE: releasing it did
  // NOT lift the NIP-46 heap floor — bunker-only free heap was 22.4 KB with
  // the reserve already released. See SAFETY_MARGIN in handleNip46Request.
  if(g_camReserve && !g_tlsKeepCamReserve){
    camReserveRelease(contig < 32000 ? "TLS short of contiguous internal"
                                     : "bunker up: heap back to NIP-46");
    contig = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
  }
  LOG_WS("[BARRIER] proceeding to TLS (contig internal=%u) — no gate, no reboot\n",
         (unsigned)contig);
  // Always proceed. If a future relay/handshake genuinely needs more contiguous
  // than is available, beginSSL() will fail its connect and the failover logic
  // rotates relays / retries — a recoverable soft failure, NOT a reboot. That is
  // strictly better UX than the old crash-looking ROM dump.
  return true;
}


// ── RF diagnostic ───────────────────────────────────────────────────────────
// Boot-time radio health check, serial only. Runs a passive scan (measures the
// RX path independent of connection logic) and reports TX power. Compare the
// SAME build on WROOM vs MINI in the SAME spot vs the SAME AP: a consistent
// RSSI gap > ~6-8 dB on a common network indicates an antenna/layout problem,
// not firmware. Rotate each board 90/180 deg — a large RSSI swing means the
// PCB antenna is detuned or shadowed (e.g. by the EMI shield or ground pour).
// Call after wifiLoadCredentials() and before any connect attempt.
void wifiRadioDiag(){
  g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true);
  delay(200);

  int8_t txq = 0;
  esp_wifi_get_max_tx_power(&txq);
  Serial.printf("[RFDIAG] === radio diagnostic ===\n");
  Serial.printf("[RFDIAG] max_tx_power: %d (%.2f dBm)\n", txq, txq * 0.25f);

  unsigned long t0 = millis();
  int n = WiFi.scanNetworks();   // blocking passive scan
  Serial.printf("[RFDIAG] scan: %d networks in %lu ms\n", n, millis()-t0);
  for(int i=0;i<n && i<20;i++){
    Serial.printf("[RFDIAG]  %2d  %4d dBm  ch%2d  %s\n",
      i, WiFi.RSSI(i), WiFi.channel(i),
      WiFi.SSID(i).length()? WiFi.SSID(i).c_str() : "(hidden)");
  }
  WiFi.scanDelete();
  Serial.printf("[RFDIAG] === end ===\n");
  Serial.flush();
}

// V21_2: DEPRECATED / UNUSED. Airgap scanning is now offline-only and the device
// never auto-transitions offline->online, so the airgap path no longer restores
// WiFi anywhere — every call site was removed. Going online is a manual menu
// action only. Function retained (uncalled) for reference; safe to delete in the
// pre-ship cleanup pass. Was: restart WiFi after an airgap scan (STA reconnect /
// AP bring-up; OFFLINE left WiFi off).
void airgapRestoreWifi(){
  if(effectiveMode==MODE_OFFLINE) return;  // never had WiFi up
  // V21.1 FIX A: the scan did WiFi.mode(WIFI_OFF) (full deinit), so esp_wifi_start
  // alone won't bring it back — re-init through the Arduino layer with WiFi.mode.
  if(effectiveMode==MODE_HOTSPOT){
    apBringUp();          // self-contained: AP + cam server + mDNS
  } else {
    g0DoorRadioGuard();   // 24 Sep 2026: commit NOSTR to the G0 before any radio
    WiFi.mode(WIFI_STA);
    delay(150);
    if(wifiConnectBest(6000)){
      strncpy(currentIP, WiFi.localIP().toString().c_str(), 19);
      mdnsEnd();
      char mdnsName[32]; makeMdnsHostname(mdnsName,sizeof(mdnsName));
      if(mdnsBegin(mdnsName)){ MDNS.addService("http","tcp",80);
        strncpy(currentMdnsName,mdnsName,sizeof(currentMdnsName)-1);
        currentMdnsName[sizeof(currentMdnsName)-1]=0;
        LOG_NET("[mDNS] airgap restore: http://%s.local\n", mdnsName); }
      wifiConnected=true;
    } else {
      LOG_NET("[CAM] airgap restore: reconnect failed, will retry via maintenance loop\n");
      wifiConnected=false; reconnecting=true;
    }
  }
}
// Histogram contrast-stretch. ON alongside the squaring close: the close fixed
// the grid geometry (cells now lock at 53 = correct v9) but ECC still fails —
// modules sampled slightly wrong. The stretch widens contrast so each module's
// centre sample lands decisively black/white, cutting bit errors. Close = geometry,
// stretch = contrast; stacked they cover both halves of the rounded-QR problem.
#define QR_HIST_STRETCH 0
// Morphological squaring of rounded "designer" QR modules (see qrScanOnce).
// ON: confirmed fix — the same Blue Wallet UR data regenerated with square corners
// scans fine, proving the rounded rendering is the cause. Now a proper close
// (min then max) that fills corner notches without merging dense neighbours.
#define QR_SQUARE_MODULES 0
// OV2640 register dump (both banks) — was for diffing drivers, no longer needed
// (old Arduino build failed Blue Wallet too, so there is no driver regression).
#define QR_REGDUMP 0
// V22.x DE-RISK: capture ONE failing (INVALID_ECC) grayscale frame during a scan
// and base64-dump it over serial AFTER the scan ends (serial-during-scan corrupts
// the camera, so capture is silent + deferred, exactly like QRDIAG). Purpose: feed
// the EXACT pixels quirc choked on to desktop ZXing-cpp's ZXingReader on a laptop
// (no laptop camera needed) to decide whether the V2 ZXing port is justified.
// OFF for ship. The decoder side wraps the bytes as ImageView(Lum,W,H).
#define QR_DUMP_FRAME 0
static volatile bool qrFound=false;
static volatile bool qrReady=false;
#define QR_RESULT_SZ 1024
static char* qrResultBuf = nullptr;   // (PSRAM, ps_malloc at boot)
static void qrScanTask(void* arg){
  Serial.printf("[AIRDIAG] qrScanTask: enter\n");
  qrFound=false;
  // V21.1: grab a COMPLETE frame. The OV2640 + DMA can deliver torn/partial
  // frames (len < width*height) under bus contention; feeding a short buffer
  // to quirc wastes a whole scan cycle on garbage. Retry a few times until we
  // get a full frame, returning the torn ones immediately. Expected full size
  // = width*height for grayscale (QVGA = 76800).
  camera_fb_t* fb=NULL;
  for(int tries=0; tries<8; tries++){
    fb=esp_camera_fb_get();
    if(!fb) { vTaskDelay(pdMS_TO_TICKS(10)); continue; }
    if(fb->format==PIXFORMAT_GRAYSCALE && fb->len==(size_t)fb->width*fb->height) break; // full frame
    esp_camera_fb_return(fb); fb=NULL;            // torn/partial — discard, retry
    vTaskDelay(pdMS_TO_TICKS(10));
  }
  if(!fb){
    Serial.printf("[AIRDIAG] qrScanTask: no full frame after 8 tries — torn/null\n");
    qrDiagTorn=true; qrDiagIdentified=0; qrDiagCells=0; qrDiagOk=false; qrTaskRunning=false;vTaskDelete(NULL);return;
  }
  Serial.printf("[AIRDIAG] qrScanTask: got frame %ux%u len=%u\n",(unsigned)fb->width,(unsigned)fb->height,(unsigned)fb->len);
  qrDiagTorn=false;
  struct quirc* qr=quirc_new();
  if(!qr||quirc_resize(qr,fb->width,fb->height)<0){if(qr)quirc_destroy(qr);esp_camera_fb_return(fb);qrTaskRunning=false;vTaskDelete(NULL);return;}
  uint8_t* buf=quirc_begin(qr,NULL,NULL);
  // CRASH GUARD: quirc_begin can return NULL under heap pressure (see the other
  // scan path). Bail this frame cleanly rather than memcpy to NULL.
  if(!buf){
    LOG_CAM("[QMEM] quirc_begin NULL (qrTask) — skipping frame\n");
    quirc_destroy(qr); esp_camera_fb_return(fb); qrTaskRunning=false; vTaskDelete(NULL); return;
  }
#if QR_HIST_STRETCH
  {
    const uint8_t* src=fb->buf; int n=(int)fb->len;
    uint32_t hist[256]={}; for(int i=0;i<n;i++) hist[src[i]]++;
    int lo_cut=n/50,hi_cut=n/50,lo=0,hi=255,acc=0;  // 2% clip — more aggressive stretch for screen QRs
    for(int v=0;v<256;v++){acc+=hist[v];if(acc>=lo_cut){lo=v;break;}} acc=0;
    for(int v=255;v>=0;v--){acc+=hist[v];if(acc>=hi_cut){hi=v;break;}}
    if(hi-lo<20){lo=0;hi=255;}  // lower threshold — apply stretch even on low-contrast frames
    if(lo==0&&hi==255) memcpy(buf,src,n);
    else{float scale=255.0f/(float)(hi-lo);for(int i=0;i<n;i++){int v=(int)((src[i]-lo)*scale);buf[i]=(uint8_t)(v<0?0:v>255?255:v);}}
  }
#else
  // Raw passthrough — let quirc's own adaptive threshold handle a clean,
  // already-high-contrast screen image without our clip corrupting modules.
  memcpy(buf, fb->buf, (size_t)fb->len);
#endif
  quirc_end(qr); esp_camera_fb_return(fb);
  int count=quirc_count(qr);
  // V21_2: record diagnostic state for the on-screen readout (USB serial is
  // unusable on the bench — it contends with camera DMA and breaks scanning).
  qrDiagIdentified=count; qrDiagCells=0; qrDiagOk=false;
  // ── V21.1 DIAG ([QRDIAG], strip before ship) ───────────────────────────────
  // Measures the device's READABLE ceiling for multi-part QR fragment sizing.
  // For each code quirc IDENTIFIES (locates the finder pattern + grid), log its
  // grid size (px → version) and whether the DECODE step then succeeds. Hold
  // progressively denser codes at the camera; the last version that logs OK is
  // the per-fragment ceiling. cells = code.size (pixels of the sampled grid);
  // version derives from a successful decode only (FAIL = grid found, data not
  // recovered, i.e. just past the readable limit). 'identified=0' = quirc could
  // not even find a code (too small/blurry/far). Grep-removable before ship.
  LOG_CAM("[QRDIAG] identified=%d\n", count);
  // ── end QRDIAG ──────────────────────────────────────────────────────────────
  for(int i=0;i<count&&!qrFound;i++){
    struct quirc_code code; struct quirc_data data;
    quirc_extract(qr,i,&code);
    if(i==0) qrDiagCells=code.size;   // V21_2: first located grid size for on-screen diag
    quirc_decode_error_t derr=quirc_decode(&code,&data);
    if(derr==QUIRC_SUCCESS){
      qrDiagOk=true; qrDiagCells=code.size;   // V21_2: a code decoded
      // ── V21.1 DIAG ([QRDIAG], strip before ship) ─────────────────────────────
      { const char* eccs="MLHQ"; char ec=(data.ecc_level>=0&&data.ecc_level<4)?eccs[data.ecc_level]:'?';
        LOG_CAM("[QRDIAG] OK   ver=%d ecc=%c bytes=%d cells=%d\n",
          data.version, ec, (int)data.payload_len, code.size); }
      // ── end QRDIAG ────────────────────────────────────────────────────────────
      size_t len=data.payload_len<QR_RESULT_SZ-1?data.payload_len:QR_RESULT_SZ-1;
      memcpy(qrResultBuf,data.payload,len);qrResultBuf[len]=0;qrFound=true;
    } else {
      // ── V21.1 DIAG ([QRDIAG], strip before ship) ─────────────────────────────
      // Grid located but data not recovered → at/just past the readable limit.
      // cells→version: version ≈ (cells-17)/4. quirc_strerror gives the stage.
      LOG_CAM("[QRDIAG] FAIL cells=%d (~ver=%d) err=%s\n",
        code.size, (code.size>=21)?((code.size-17)/4):0, quirc_strerror(derr));
      // ── end QRDIAG ────────────────────────────────────────────────────────────
    }
  }
  // V21_2: inversion retry DISABLED for the scan path. Screen QRs are always
  // dark-on-light (never colour-inverted), so the inverted re-decode never helps
  // here — but it re-runs a full quirc_count()+decode on exactly the frames that
  // already failed (the smeared mid-transition frames a fast animator produces),
  // roughly doubling decode time and lowering the effective sample rate. Dropping
  // it lets the next clean frame come round sooner. Flip to 1 only if a genuinely
  // inverted source ever needs supporting (paper white-on-black, etc.).
#define QR_INVERT_RETRY 0
#if QR_INVERT_RETRY
  if(!qrFound&&count>0){
    int w2,h2; uint8_t* ibuf=quirc_begin(qr,&w2,&h2);
    for(int i=0;i<w2*h2;i++) ibuf[i]^=0xFF;
    quirc_end(qr); int count2=quirc_count(qr);
    for(int i=0;i<count2&&!qrFound;i++){
      struct quirc_code code; struct quirc_data data;
      quirc_extract(qr,i,&code);
      if(quirc_decode(&code,&data)==QUIRC_SUCCESS){
        size_t len=data.payload_len<QR_RESULT_SZ-1?data.payload_len:QR_RESULT_SZ-1;
        memcpy(qrResultBuf,data.payload,len);qrResultBuf[len]=0;qrFound=true;
      }
    }
  }
#endif
  // V21_2: HWM = words of stack left UNUSED at peak. x4 = bytes. If this stays
  // comfortably >512 words at stack=8192, the shrink has margin. If it dips low,
  // bump the stack in triggerQRScan. Strip before ship.
  Serial.printf("[AIRDIAG] qrscan stack HWM=%u words (~%u bytes free)\n",
    (unsigned)uxTaskGetStackHighWaterMark(NULL),
    (unsigned)(uxTaskGetStackHighWaterMark(NULL)*4));
  quirc_destroy(qr); qrTaskRunning=false; vTaskDelete(NULL);
}
