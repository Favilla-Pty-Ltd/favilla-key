// key/wifi_networks.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Saved Wi-Fi networks and choosing one.

// Try each saved network, skipping the failed one first (try it last)
bool wifiConnectBestSkipping(const char* skipSsid, int timeoutPerNetwork){
  for(int i = 0; i < wifiNetworkCount; i++){
    if(strcmp(wifiNetworks[i].ssid, skipSsid)==0) continue;
    LOG_NET("[WiFi] Trying: %s\n", wifiNetworks[i].ssid);
    WiFi.begin(wifiNetworks[i].ssid, wifiNetworks[i].pass);
    unsigned long start = millis();
    while(WiFi.status() != WL_CONNECTED && millis()-start < (unsigned long)timeoutPerNetwork){ esp_task_wdt_reset(); delay(200); }
    if(WiFi.status() == WL_CONNECTED){
      strncpy(wifiSSID, wifiNetworks[i].ssid, 63);
      strncpy(wifiPass, wifiNetworks[i].pass, 63);
      wifiApplyTxPower();   // driver resets TX power on start — re-apply the cap
      return true;
    }
    WiFi.disconnect(true); delay(200);
  }
  // Last resort: retry the network that dropped
  for(int i = 0; i < wifiNetworkCount; i++){
    if(strcmp(wifiNetworks[i].ssid, skipSsid)!=0) continue;
    LOG_NET("[WiFi] Retrying: %s\n", wifiNetworks[i].ssid);
    WiFi.begin(wifiNetworks[i].ssid, wifiNetworks[i].pass);
    unsigned long start = millis();
    while(WiFi.status() != WL_CONNECTED && millis()-start < (unsigned long)timeoutPerNetwork){ esp_task_wdt_reset(); delay(200); }
    if(WiFi.status() == WL_CONNECTED){
      strncpy(wifiSSID, wifiNetworks[i].ssid, 63);
      strncpy(wifiPass, wifiNetworks[i].pass, 63);
      wifiApplyTxPower();   // driver resets TX power on start — re-apply the cap
      return true;
    }
    WiFi.disconnect(true); delay(200);
  }
  return false;
}

// Try each saved network in order, return true if connected
bool wifiConnectBest(int timeoutPerNetwork){
  for(int i = 0; i < wifiNetworkCount; i++){
    LOG_NET("[WiFi] Trying: %s\n", wifiNetworks[i].ssid);
    WiFi.begin(wifiNetworks[i].ssid, wifiNetworks[i].pass);
    unsigned long start = millis();
    while(WiFi.status() != WL_CONNECTED && millis()-start < (unsigned long)timeoutPerNetwork){
      esp_task_wdt_reset();   // V21.1: blocking wait was tripping the task WDT on slow association
      delay(200);
    }
    if(WiFi.status() == WL_CONNECTED){
      strncpy(wifiSSID, wifiNetworks[i].ssid, 63);
      strncpy(wifiPass, wifiNetworks[i].pass, 63);
      // Re-apply the capped user level: the driver resets TX power on start,
      // so association is the point at which it has to be set again.
      wifiApplyTxPower();
      int8_t txq=0; esp_wifi_get_max_tx_power(&txq);
      LOG_NET("[RFDIAG] connected: RSSI %d dBm, max_tx_power %d (%.2f dBm)\n",
        WiFi.RSSI(), txq, txq*0.25f);
      return true;
    }
    WiFi.disconnect(true); delay(200);
  }
  return false;
}

// Force-connect to a specific saved network by index. Disconnects first
// to clear any in-progress connection. Returns true on success.
// Use for manual network switching from the WIFI submenu.
bool wifiConnectSpecific(int idx, int timeoutMs){
  if(idx < 0 || idx >= wifiNetworkCount) return false;
  WiFi.disconnect(true); delay(200);
  LOG_NET("[WiFi] Switching to: %s\n", wifiNetworks[idx].ssid);
  WiFi.begin(wifiNetworks[idx].ssid, wifiNetworks[idx].pass);
  unsigned long start = millis();
  while(WiFi.status() != WL_CONNECTED && millis()-start < (unsigned long)timeoutMs){ esp_task_wdt_reset(); delay(200); }
  if(WiFi.status() == WL_CONNECTED){
    strncpy(wifiSSID, wifiNetworks[idx].ssid, 63);
    strncpy(wifiPass, wifiNetworks[idx].pass, 63);
    return true;
  }
  return false;
}

// ── Runtime mode transitions (Auto mode only) ─────────────────────────────
// These are called from the main loop when the environment changes, NOT
// from the boot dispatcher (which has its own one-shot setup logic).
// Both update effectiveMode at the end so all runtime gates that key off
// effectiveMode (status bar, bunker availability, captive probe handler,
// reconnect logic) flip automatically.

// ── nostrconnect session ───────────────────────────────────────────────────
struct NostrConnectSession {
  char clientPubkey[65]=""; char secret[65]="";
  char relay1[128]=""; char relay2[128]=""; char relay3[128]="";
  char name[24]="";       // 11jh: what the app calls itself, already cleaned for the screen
  bool active=false;
  bool allowed=false;     // 11jh: the owner said yes; the answer goes when the relay is up
} ncSession;

// ── Camera pins (V1.1 — OV2640) ─────────────────────────────────────────────
// Rail EN, RES and PWDN are NOT on the ESP32 — they hang off a TCA9554 I2C
// expander on the MAIN bus (P0=CAM_RES active-low, P1=CAM_PWRDN active-high,
// P2=CAM_EN rail active-high). The camera SCCB is its OWN bus (SIOD=10/SIOC=11)
// with 2.8V pull-ups.
#define CAM_PIN_PWDN  -1   // via TCA9554 P1 (see cameraPowerUp)
#define CAM_PIN_RESET -1   // via TCA9554 P0 (see cameraPowerUp)
#define CAM_PIN_XCLK  21
#define CAM_PIN_SIOD  10
#define CAM_PIN_SIOC  11
#define CAM_PIN_D7    14   // Y9
#define CAM_PIN_D6    47   // Y8
#define CAM_PIN_D5    48   // Y7
#define CAM_PIN_D4    38   // Y6
#define CAM_PIN_D3    40   // Y5
#define CAM_PIN_D2    42   // Y4
#define CAM_PIN_D1    41   // Y3
#define CAM_PIN_D0    39   // Y2
#define CAM_PIN_VSYNC 12
#define CAM_PIN_HREF  13
#define CAM_PIN_PCLK  45
// V21.1 camera XCLK — TUNABLE. Sensor is OV2640 (same family that ran fine at
// 20MHz in v20), so 20MHz is the proven value — do NOT lower it without reason;
// the earlier "OV3660 / 16MHz" comments in this file were wrong. Kept as a
// single constant only so it can be swept on hardware if ever needed.
// 11c: the camera's one big internal-RAM need is its DMA buffer, which is
// CONFIG_CAMERA_DMA_BUFFER_SIZE_MAX (32 KB in the standard core; 16 KB in the
// light-sleep builds, which build the driver themselves since 10z). The gates
// were a fixed 34,000; in a Bluetooth life the largest block after Bluetooth
// stops came back at 32,756 and the scan was refused ("start blocked").
#ifdef CONFIG_CAMERA_DMA_BUFFER_SIZE_MAX
#define CAM_CONTIG_NEED ((size_t)CONFIG_CAMERA_DMA_BUFFER_SIZE_MAX + 1232)
#else
#define CAM_CONTIG_NEED ((size_t)34000)
#endif
#define CAM_LEDC_TIMER LEDC_TIMER_3   // 10w: unused by the S3 camera driver (LCD_CAM makes the sensor clock); kept off the piezo's timer 0
#define CAM_XCLK_HZ  20000000   // 20MHz: bumped from 8M to test capture margin at
                                // full pixel clock. WARNING (from this board's own
                                // history): 20M previously produced continuous
                                // EV-VSYNC-OVF -> cam_task stack overflow / ROM
                                // memcpy double-exception on fresh-boot scans. The
                                // suspected root is electrical (DVP PCLK signal
                                // integrity), which no XCLK value fully fixes. If
                                // fresh-boot scan tears/crashes at 20M, step DOWN:
                                // 20M -> 16M -> 12M -> 8M. The highest value that
                                // boots-and-scans cleanly is this board's ceiling.
                                // Higher XCLK = higher frame rate = more capture
                                // attempts/sec at the coordinator's QR — the win we
                                // want — but only if frames don't tear.
                                 // on this board (continuous EV-VSYNC-OVF -> cam_task
                                 // stack overflow at 20M). Lower pixel clock = more
                                 // timing margin on a marginal DVP path. If this runs
                                 // clean, the 20M flood was a signal-integrity issue.
                                 // Tradeoff: ~half the frame rate (slower animated-QR
                                 // capture). Restore to 20000000 if the board's DVP is good.

// V22.4: preview rotation for swapped OV2640 modules. Some OV2640 modules
// mount the sensor die rotated 180° relative to others, so the live preview
// comes out upside-down (decode is unaffected — quirc is rotation-tolerant).
// Set to 1 for the new modules (image was upside-down on the bench), 0 for the
// original. Only affects dispAirgapPreviewFrameRaw's on-screen draw, NOT the
// buffer quirc decodes — so flipping this never changes scan reliability.
// favilla board: preview came out rotated 180° both ways (motion in from top
// showed at bottom, in from right showed at left) -> set 0 to un-rotate.
#ifndef CAM_PREVIEW_ROT180
#define CAM_PREVIEW_ROT180 0
#endif

// V22.4: horizontal preview alignment for swapped OV2640 modules. The new
// modules' active image starts at a different column than the original, so
// a strip of one side wraps to the other. This shifts the sampled column to
// re-centre the image. Positive values shift the visible image one way,
// negative the other — start at 0, then nudge by ±10 until the wrapped strip
// disappears. Preview-only; never affects the decoded buffer.
// NOTE: the -64 value was tuned for CAM_PREVIEW_ROT180=1. With ROT180 now 0 the
// horizontal sampling direction is reversed, so that offset no longer applies —
// reset to 0 and re-tune on the bench for this orientation.
#ifndef CAM_PREVIEW_X_OFF
#define CAM_PREVIEW_X_OFF 0
#endif
