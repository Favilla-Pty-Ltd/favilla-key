// ======================================================================
// NOSTR OFFLINE SIGNER – VERSION 21.1 — V1.1 BOARD (ESP32-S3-WROOM-1 N16R8)
// Display: ST7789 240x240 via TFT_eSPI
// SPI (V1.1): SCLK=16, MOSI=15, CS=17, DC=18, RST=7, BL=8
// Buttons (V1.1): IO4 (BTN1), IO9 (BTN2), IO1 (BTN3 - CIPHER), IO2 (BTN4)
// Main I2C (V1.1): SDA=6, SCL=5  -> TCA9554 0x20, MAX17048 0x36,
//                                    DRV2605L 0x5A, ATECC608B 0x60
// Camera (favilla): OV2640, own SCCB bus SDA=10/SCL=11; power+RES/PWDN via TCA9554
//   P0=CAM_RES (active-low), P1=CAM_PWRDN (active-high), P2=CAM_EN (rail, active-high).
//   (Was V1.1: P0=CAM_RES, P1=CAM_PWRDN, camera rail always on.) XCLK=20MHz.
//
// V21.1 board changes vs V21:
//   - full pin remap to V1.1 layout (buttons, piezo, haptic EN, camera)
//   - camera RES/PWDN moved behind TCA9554 I2C expander (P0/P1)
//   - OV2640 sensor (OV5640 footprint, OV3660 mislabel — both corrected); XCLK 20MHz
//   - TFT RES/CS/BL now fully ESP-controlled (see User_Setup.h)
//
// FONTS: Roboto Mono embedded from PROGMEM
//   OR_Bold16    — headers, titles
//   OR_Bold24    — large values, PIN digits, mode names
//   OR_Regular12 — body text, menu items, status
//   OR_Regular10 — labels, hints, secondary text
// ======================================================================


#include <Arduino.h>
#include <esp_system.h>   // esp_reset_reason() for the two-door cold-boot fork
#include "fav_wipe.h"      // 11ev (#77): wipes the compiler cannot drop
#include "nip_crypto.h"

#include <time.h>
#include "quirc.h"
#include <FS.h>
#include <WebServer.h>
#include <TFT_eSPI.h>
#include <SPI.h>
#include <esp_sleep.h>
#include <driver/rtc_io.h>
#include <driver/gpio.h>   // gpio_wakeup_enable for light-sleep button wake
#include <driver/uart.h>   // 11u: uart_set_loop_back, the channel build's log capture
#include "esp_rom_gpio.h"       // esp_rom_gpio_connect_out_signal — camera XCLK park/restore
#include "soc/gpio_reg.h"       // GPIO_FUNCn_OUT_SEL_CFG raw save/restore (XCLK matrix routing)
#include "soc/gpio_sig_map.h"   // SIG_GPIO_OUT_IDX — detach any peripheral from the XCLK pad
#include <esp_camera.h>
#include <WiFi.h>
#include <esp_wifi.h>  // for esp_wifi_set_ps / WIFI_PS_MAX_MODEM
#include <WiFiUdp.h>   // 16 Oct 2026: unsolicited mDNS announce (tickMdnsAnnounce)
#include <esp_pm.h>    // for esp_pm_configure (automatic light sleep, if CONFIG_PM_ENABLE)
#include "soc/usb_serial_jtag_reg.h"
#include "nostr_canon.h" // 11an (12 Nov 2026, audit finding 1): the event id preimage written as JSON.stringify writes it; host-tested. Every build signs events (15 Nov: was inside FAVILLA_FIDO_PROBE, which broke the plain builds)
#ifdef FAVILLA_FIDO_PROBE
#include "fido_hid.h"   // passkey door step 1 (29 Oct 2026): FIDO HID + getInfo, env:favilla_key_fido only
#include "kbd_hid.h"    // 3 Nov 2026 (Vault phase 4): the KEY as a USB keyboard, its own interface next to FIDO
#include "ble_kbd.h"    // 4 Nov 2026 (Vault phase 6): the KEY as a Bluetooth keyboard, PASSKEY life only, setting off by default
#include "pwgen.h"      // 3 Nov 2026 (Vault phase 4): the password generator (pure; host-tested)
// Step 3a (30 Oct 2026): true while a website is waiting for a press. The
// prompt is an overlay that owns the display, like the reconnect-approve
// screen: menus yield to it, footers and Emberwill do not paint over it.
// 2 Nov 2026: a passkey request was refused because passkeys are closed in
// this life. The FIDO task sets the request; fidoUiTick shows why, as a short
// overlay (menus yield to it like a prompt).
static volatile bool g_fidoRefusedReq = false;
static volatile unsigned long g_fidoRefusedAt = 0;   // a refusal older than 10 s (the owner was in a menu) is not shown
static bool g_fidoNoticeOn = false;
static inline bool fidoPromptActive(){ return fido::g_up.state == 1 || g_fidoNoticeOn; }   // review: only a notice that is drawn holds the screen
// 31 Oct 2026 (Vault spec D3): user verification. The PIN of the open life,
// entered ON THE KEY (the NOSTR unlock or the PASSKEY door), noted here so a
// website asking for UV within 10 minutes gets it with a press, and after that
// the KEY asks for the PIN again on its own screen. A phone (remote) unlock
// does not count. Defined with the FIDO glue.
void uvNotePin(const char* pin);
void uvForgetPin();   // on every lock: UV needs the PIN on the KEY again (a phone unlock never restores it)
#define UV_FORGET() uvForgetPin()
#else
#define UV_FORGET() do{}while(0)
static inline bool fidoPromptActive(){ return false; }
#endif  // USB_SERIAL_JTAG_FRAM_NUM_REG — SOF counter = physical "host attached" signal (pmUsbSerialTick)
#include <driver/ledc.h>
#include "soc/lcd_cam_struct.h"   // 10y: LCD_CAM.cam_ctrl (the sensor clock the camera peripheral makes)
#include <esp_idf_version.h>
#include <esp_mac.h>   // for esp_read_mac / ESP_MAC_WIFI_STA
#include <esp_netif.h> // for DHCP DNS option configuration
#include <ESPmDNS.h>
#include <DNSServer.h>
#include <string.h>
#include <Wire.h>
#include "se_signer.h"   // SE051 driver (replaces ArduinoECCX08.h) — migration Stage 1
#include "g0_signer.h"   // STM32G0 isolated Nostr signer — the scalar never enters this chip
#include "pk_restorable.h"   // 30 Oct 2026: restorable passkeys (FAVILLA_PK_RESTORABLE)
#include "pk_records.h"      // 2 Nov 2026: passwordless passkey records (Vault spec phase 2)
#include "nostr_verify.h"    // 11bl: received events checked (issues #41, #45)
#include "cipher_block.h"    // 11bt: CIPHER's day block, checked by the app channel (ble_app.inc) and the game
#include "vault_backup.h"    // 2 Nov 2026: relay backup of the records (Vault spec phase 3)
#include "mbedtls/base64.h"
#ifdef FAVILLA_PK_RESTORABLE
static void runPasskeysPage();   // Settings > Device > Advanced > Passkeys (ruling P4), defined with the FIDO glue
static void runPasskeysNostr();  // 2 Nov 2026 (2b): the same entry in the NOSTR life (v19, #131: it says where the vault and its backup are)
#endif
#include "mbedtls/platform_util.h"  // mbedtls_platform_zeroize — SEC_1 finding 6 wipes
#include <Preferences.h>
#include "nv_domains.h"   // storage isolation: partition labels + game flush engine
#include <ArduinoJson.h>
#include <WebSocketsClient_Generic.h>
#include "qrcode.h"
#include "pwa_data.h"
#include "zxing_wasm.h"   // SEC_2: vendored QR-decoder wasm, served at /zxing_reader.wasm
#include "menu_icons.h"   // 26 Dec 2026: one icon per page (docs/brand/menu)
#include "icon_data.h"
#include "esp_app_desc.h"
#ifndef FAVILLA_BENCH_DROP
#define FAVILLA_BENCH_DROP "11kl"   // the bench drop name, printed at boot ([BUILD] line)
const char g_fwDrop[] = FAVILLA_BENCH_DROP;   // 8y: for ble_kbd.h (included earlier)
#endif
#include "usb_cable.h"   // 11is (issue #154)
#include "vchan_hid.h"   // 4 Nov 2026 (Vault phase 5 stage 2 PROBE): the Favilla channel for the extension (WebHID); envs favilla_key_fido_vchan and favilla_key_fido_pmv
// 11u (11 Nov 2026): where the console's typed lines come from. On a channel
// build (no USB serial port) the bench console arrives over the channel
// (vchan CON reports); Serial's RX is the log loopback and must not be read.
#if defined(FAVILLA_VCHAN) && defined(FAVILLA_BENCH_PROBES)
  #define CON_AVAILABLE() vchan::conAvailable()
  #define CON_READ()      vchan::conRead()
#elif defined(FAVILLA_VCHAN) && defined(FAVILLA_RELEASE)
  // 25 Nov 2026 (#74): a release image with the channel has no console. Serial
  // would be the UART pins here; nothing is read from them.
  #define CON_AVAILABLE() 0
  #define CON_READ()      (-1)
#else
  #define CON_AVAILABLE() Serial.available()
  #define CON_READ()      Serial.read()
#endif
#ifndef FAVILLA_FW_VERSION
#define FAVILLA_FW_VERSION "v21"   // 29 Oct 2026: one place for the version (was hardcoded at 4 sites); -D to override
#endif
#include "fonts_vault.h"  // 11cv: Archivo Bold 20, the step under Bold 28 for long site names
#include "fonts_ember.h"  // 29 Oct 2026: Archivo 13 / 28 / 60 (brand kit). Unused arrays are dropped by the linker.
#include "splash_data.h"   // 16 Oct 2026: iPhone launch images (apple-touch-startup-image)
#include "pwa_fonts.h"    // Archivo woff2 for the PWA (/fonts/*), Entropy Ember rebrand 5 Oct 2026

// Favilla Key app icon as inline SVG (browser-tab favicon + mask-icon).
// File-scope PROGMEM so the icon route handlers can reference it directly.
static const char FAVILLA_ICON_SVG[] PROGMEM =   // byte-identical to favillakey.io/icon.svg
  "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\" shape-rendering=\"crispEdges\"><rect width=\"100\" height=\"100\" fill=\"#000000\"/><path d=\"M43 7h14v14H43zM43 79h14v14H43zM7 43h14v14H7zM79 43h14v14H79z\" fill=\"#5C4A2C\"/><path d=\"M25 25h14v14H25zM61 25h14v14H61zM25 61h14v14H25zM61 61h14v14H61z\" fill=\"#7A6238\"/><path d=\"M43 25h14v14H43zM43 61h14v14H43zM25 43h14v14H25zM61 43h14v14H61z\" fill=\"#C9A45C\"/><path d=\"M43 43h14v14H43z\" fill=\"#F4F2EE\"/></svg>";
// LittleFS removed: fonts are now embedded in the signed firmware image
// (fonts_data.h, generated by tools/gen_fonts.py). Nothing else used the
// filesystem, so there is no writable/unsigned flash region left to poison —
// a persistence route closed, and ~94 KB of RAM reclaimed (fonts read in place
// from memory-mapped flash instead of copied into PSRAM).
#include "fonts_data.h"
#include "fonts_brand.h"   // 4 Oct 2026: Archivo 700/300 @ 28 px for the Entropy Ember wordmark (brand kit)
#include "bip39.h"
#include "bip84.h"
#include "nostr_key.h"   // 11fo: the standard NIP-06 path, and the pre-Dec 2026 one for restore only
#include "ur_psbt.h"   // V22: airgap Bitcoin — UR (crypto-psbt) decode/encode + finalize
#include <esp_task_wdt.h>
#include <esp_heap_caps.h>      // heap_caps_get_largest_free_block — TLS/camera contiguity logging
#include <alloca.h>             // bootScrubStack() (19 Oct 2026)

// ── Power management — forward declarations ────────────────────────────────
void pwrBoost();    // 240MHz — use for CIPHER, signing, heavy HTTP
void pwrBoostHold(uint32_t ms);   // 240 MHz that screens' pwrIdle() cannot drop until ms pass
void pwrHoldEnd();
void pwrHoldAtLeast(uint32_t ms);   // 11gl: 240 MHz for at least ms more, never shortening a hold already set
void pressBoost();   // 11ez: 240 MHz for PRESS_BOOST_MS after every press the screens take
void pwrIdleSafetyNet();
void hapticStandbyTick();
void tryOfflineLightSleep();
void pwrIdle();     // 80MHz  — use when waiting/idle (~60mA saving vs 240MHz)
void pwrWifiSave(); // enable WiFi modem sleep (~60mA saving when idle)
void pmInit();         // configure automatic light sleep (Stage 2)
void pmBacklightTick(); // PM build: no light sleep while the backlight is on
void pmUsbSerialTick();
void usbCableTick();   // 11is: the USB pull-up follows the cable (usb_cable.h)
void pmCensusPrint();   // 9w: the power census report
extern volatile bool g_wakeRepaint;   // 11cf: a dark-to-lit wake asks for one footer repaint
// 11j (9 Nov 2026 bench): twice today the main I2C bus died with everything on
// it (gauge, camera expander, G0) not answering, and the bus clear did not
// bring it back. The G0 is the one device on the bus that goes into Stop mode
// and stretches SCL on its wake, so for this bench drop it stays awake when the
// screen dims (costs about 2.5 mA dark). If the bus stays alive, that is the cause.
#define FAVILLA_G0_STOP_ON_DIM 1   // 11k: back on; the bus users now wake the G0 first (see I2C_LOCK)
static bool g_rkMountPending = false;   // 10g: nvs_vault mounted after the PIN (rkMountTick)
// (two-door MODE_PCR selftest is favilla::mode_pcr_selftest, declared in se_signer.h)
extern volatile int pmManualHold;   // manual light-sleep hold count (see pmHoldWake)
// 11ck: every hold carries a tag (the function that took it, or a name), so the
// Battery page's dark view can say WHICH hold is up when lk stays above 0.
void pmHoldWakeTag(const char* tag);     // hold off light sleep (camera/signing-critical)
void pmReleaseWakeTag(const char* tag);  // release the hold
int  pmHoldsText(char* out, size_t n);   // the tags up now, for the screen
#define pmHoldWake()    pmHoldWakeTag(__func__)
void pmLabHold();                        // 11ho: the lab pages' own no-light-sleep lock, never released (leaving restarts)
int  pmLabHoldState();                   // 11ho: 1 held, 0 not, -1 no light-sleep framework
#define pmReleaseWake() pmReleaseWakeTag(__func__)
// 10q (9 Nov 2026, Josh: on battery the pairing scan hung, then showed a frame
// every 5 s; faster with the cable in). Two faults:
//  1. A web request handled on the other core (sign, NIP-44, /api/sig...) ends
//     with pwrIdle(), which took the WHOLE chip to 80 MHz in the middle of a
//     scan: the documented "~1 fps, looks frozen" pattern. While a scan holds
//     the camera, pwrIdle() now leaves the clock alone.
//  2. cameraStop()/cameraPause() released a light-sleep hold whether or not a
//     scan had taken one; the one at boot released the USB hold's count. The
//     scan's hold is now a flag of its own (camHoldWake), released once.
// And a record of each scan (frames, time per frame, clock, naps, RAM), kept
// for the cable: it prints when a monitor is back, with the census, or on "pm".
static bool g_camHold = false;
#if CONFIG_PM_ENABLE
static esp_pm_lock_handle_t g_camPmLocks[2] = { nullptr, nullptr };   // 11b: CPU_FREQ_MAX, APB_FREQ_MAX for a scan
#endif
static TaskHandle_t g_camHoldTask = nullptr;   // the task that runs the scan (the main loop)
static bool g_scanUnprinted = false;           // a scan record made on battery, not yet seen on a monitor
void camHoldWake();
static void camReleaseWake(const char* how);   // 11da: cameraStart() lets go if the start fails
static void camReleaseWake(const char* how);
// A pwrIdle() from ANOTHER task (a web handler) while a scan runs: refused.
static inline bool camOwnsClock(){ return g_camHold && g_camHoldTask && xTaskGetCurrentTaskHandle() != g_camHoldTask; }
struct ScanRec { bool on; uint32_t t0, calls, frames, noFrame, maxCallMs, maxGapMs, lastEnd, minInt, http0, naps0, idleRefused, firstFrameMs, ovf, vsyncPerSec, pclkSeen, camClkSel, camClkDiv; uint64_t callUs, grabUs; int minMhz, maxMhz; };
static ScanRec g_scanRec = {};
static char* g_scanReport = nullptr;   // PSRAM, the last scan's record
static volatile uint32_t g_pwrIdleRefused = 0;
uint32_t pmNapCount();                  // light-sleep naps so far (0 without the census hooks)
static void scanRecEnd(const char* how);
static void scanRecPrint();             // 10q: defined with the census (pmCensusTick calls it first)
// 10t: which tasks used the CPU during the scan, and the camera driver's own
// warnings (cam_hal "...OVF": a frame lost because nobody emptied the buffer
// in time), sent to the USB console while a scan runs and counted.
void scanTasksStart();
size_t scanTasksEnd(char* out, size_t cap);
#include "esp_log.h"
static vprintf_like_t g_prevVprintf = nullptr;
static int scanLogVprintf(const char* fmt, va_list ap){
  if(fmt && strstr(fmt, "OVF")) g_scanRec.ovf++;
  char b[200]; va_list cp; va_copy(cp, ap); int n = vsnprintf(b, sizeof b, fmt, cp); va_end(cp);
  if(n > 0) Serial.write((const uint8_t*)b, (size_t)n < sizeof b ? (size_t)n : sizeof b - 1);
  return n;
}
void wifiRadioDiag(); // boot-time RF scan + TX-power report (serial only)
bool spinTick();    // defined later (~5508); called earlier in menus/CIPHER
void initWS();      // defined later (~6623); called earlier in bunker flow
void connectActiveRelay();   // single-active-relay (re)connect
void relayFailover();        // advance to next relay + reconnect
void nip46ReplyPump();       // 20 Oct 2026: send replies built by the NIP-46 worker task
extern bool wifiBoosted;        // adaptive WiFi TX/PS boost state
void wifiAdaptiveLinkTick();    // periodic RSSI-driven TX/PS adjustment

#include "key/declarations.inc"
#include "key/feedback.inc"
#include "key/radio_power.inc"
#include "key/wifi_networks.inc"
#include "key/camera_settings.inc"
#include "key/buttons.inc"
#include "key/state.inc"
#include "key/pin.inc"
#include "key/phone_requests.inc"
#include "key/bunker_pairing.inc"
#include "nip46_throttle.h"
#include "nip46_order.h"
#include "key/bunker.inc"
#include "key/battery_dim.inc"
#include "key/pairing_screens.inc"
#include "key/door_guard.inc"
#include "key/brand.inc"
#include "key/menus.inc"
#include "key/doors_lock.inc"
#include "key/unlock.inc"
#include "key/approval.inc"
#include "key/preview_qr.inc"
#include "key/relays.inc"
#include "key/camera.inc"
#include "key/restore.inc"
#include "key/scan.inc"
#include "key/session.inc"
#include "key/api.inc"
#include "key/web_pages.inc"
#include "key/network_modes.inc"
#include "key/wifi_setup.inc"
#include "key/sleep.inc"
#include "key/state_machine.inc"
#include "key/flash_mode.inc"
#include "key/passkeys.inc"
#include "key/bench_watchdog.inc"
#include "key/cipher.inc"
#include "key/power.inc"
#include "key/setup.inc"
#include "key/press.inc"   // 29 Dec 2026: no touch, no signature (U375 signer)
#include "key/loop.inc"

// ---- Arduino-tab concatenation: compile these as part of main's translation
// unit so they see main's globals/types, exactly as the Arduino IDE did. ----
#include "signing_settings.inc"
#include "ceremony.inc"
#include "bitcoin_menu.inc"
#include "seed_card_test.h"   // 18 Dec 2026: Settings > Device > Advanced > Seed card test (bench env only); needs msPickFrom from bitcoin_menu.inc
#include "passphrase_app.h"   // 1 Jan 2027: BITCOIN > Settings > Passphrase; needs seed_card_test.h and multisig_ui.inc
#include "camera_test.h"      // 1 Jan 2027: Settings > Device > Advanced > Camera test (NOSTR mode) (bench env only); needs seed_card_test.h
#include "ember_bench.inc"   // 28 Oct 2026: Emberwill bench commands (FAVILLA_BENCH_PROBES only)
#include "ember_mvp.inc"     // 28 Oct 2026: Emberwill owner/heir loop (FAVILLA_BENCH_PROBES only for now)