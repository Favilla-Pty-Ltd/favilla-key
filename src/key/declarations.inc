// key/declarations.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// Forward declarations, shared state, and the automatic network state.

// ── Cross-file forward declarations ───────────────────────────────────────
void runSigningSettings();
void runSecuritySettings();
void dispPairConfirm();
void dispPairConfirmPct(float pct);

void dispSasConfirm(const char* code);
void sasConfirmTick();
int bunkerMintAsk(const char* label, char secret[33]);   // 11jh: the page's link over Bluetooth: 0 asking, 1 made, 2 declined, 3 timed out, 4 busy, 5 full, 6 no name
int newAppAsk(const char* name, bool web = false);
bool bpAcceptApp(const char* client, const char* label, const char* secret, uint8_t bunkerPub[32]);
static bool ncRelayOurs(const char* url); void connectActiveRelay();
void scannedApp(const char* uri);           // 11js (#183): a nostrconnect:// code read by the camera in the Bluetooth life
void scannedAppTick();
void newAppTick();                          // 11jg (#182): the phone asks to let one more app sign; the question on the KEY
void runFeedbackMenu();
void runKeyClickMenu();
void runHapticCalPage();
void runHapticTestPage();
void loadSigningMode();
bool signingModeAutoApprove(int);
static void pressArmApproval();              // key/press.inc: names what the approval screen shows, so one press does for both chips (U375)
static void pressArmEvent(const char* json);
static void pressModeTick();
static void pressBenchSerial(const String& s);
static bool pressAsk(const G0PressItem* it, int n);
static void pressArmSlots(int a, int b);     // the login on the screen and its linked code (-1: none)
static void pressArmFolder(const uint8_t* req, size_t n);
bool signingModeAutoApproveHash(int);   // 11ev (#76): hash-only requests auto-sign in Auto mode only
void dispAutoSigning(const char*);
void handleApiUnlock();
void handleApiLock();
void handleApiUnpair();
void goSleep(bool alreadyDimmed=false);
void btcSleepWipe();   // bitcoin_menu.inc: zeroise the sealed-state key/plaintext before sleeping in a BTC life (23 Sep 2026)
void restartPage(const char* label, const char* head, const char* line, uint32_t ms);   // 11kl: the page before a restart, its ember going out
void secureRestart(const char* line1, const char* line2);  // deliberate reboot for clean mode transitions
void tickMenuIdleDim();  // idle-dim + wake for blocking menu sub-loops (def after tickIdleDim)
void apPark();           // hotspot idle-off: radio down, session kept (def after apBringUp)
void apUnpark();         // any button brings the hotspot back
void tickHotspotIdle();  // parks the AP after HOTSPOT_IDLE_MS idle; loop() + menus
void tickWifiIdlePower(); // station power-save policy; loop() + menus (def near wifiApplyPs)
bool timeIsSynced();   // true once NTP has set a real wall clock
bool fetchTimeHTTP();  // HTTP Date-header fallback when SNTP won't sync
void preferStationRoute();  // make STA the default netif (AP_STA outbound fix)
void startProvisioningAP();
void tickProvisioningAP();
void runCipherGame();
void triggerQRScan();
bool qrScanOnce();     // synchronous main-loop scanner; draws live preview when g_airgapLivePreview is set
static void quircScanFree();   // V21_2: defined near qrScanOnce; called by cameraStop
bool loadSlot(int, uint8_t*, uint8_t*);
bool seedExists();
void saveSeed(uint8_t encSeed[64]);
bool loadSeed(uint8_t encSeed_out[64]);
bool runRestoreFlow(int, uint8_t*, uint8_t*);
static bool scRestoreFromCard(int n, char out[24][12]);   // seed_card_test.h: Restore > SEED CARD (22 Dec 2026)
static bool scPassFromCard(char* out, size_t cap, const char* use = "USE IT");      // seed_card_test.h: a passphrase from its card (1 Jan 2027)
bool wifiConnectBest(int timeoutPerNetwork);
bool wifiConnectBestSkipping(const char*, int timeoutPerNetwork);
bool isReqDup(const char*, const char*);
extern volatile bool scanApiPending; // V21.1: true only for PWA-API scans; device scans leave it false
// Guided pairing over Wi-Fi (NOSTR > Phone) — defined next to the other API flags further down, but
// that menu handler reads them well before that point.
// Active bunker relay name for the status screen, which sits ~1500 lines
// before the definition.
static const char* bunkerRelayForIdx(int idx);
extern volatile uint32_t pwaHelloAt;
extern volatile bool     pwaHelloPaired;
void dispPairAddHome(bool paired);

// ── V21.1 HEAP DIAGNOSTICS (strip before ship) ──────────────────────────────
// Prints internal-RAM picture at a labeled checkpoint so we can see exactly
// which subsystem consumes internal heap (the camera needs ~37KB contiguous
// internal to init; the PWA path was reaching the scan starved). PSRAM is
// shown too but it's never the constraint (8MB, barely touched). Call
// HEAPCK("label") at boot transitions and around subsystem starts.
static inline void heapCheckpoint(const char* label){
  Serial.printf("[HEAPCK] %-18s free8=%6u  internalFree=%6u  internalLargest=%6u  dma=%6u  psram=%u\n",
    label,
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
    (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
    (unsigned)heap_caps_get_free_size(MALLOC_CAP_DMA),
    (unsigned)ESP.getFreePsram());
  Serial.flush();
}

// HEAP INTEGRITY PROBE (strip before ship). heap_caps_check_integrity_all()
// walks every heap block and verifies the canary/poison bytes. If a prior block
// was overrun or used-after-free, this returns false. Call it at a few points
// around scan entry: the FIRST checkpoint that reports BAD localizes the
// corruptor to the interval since the previous (GOOD) checkpoint. This is how
// we find a corruptor whose crash surfaces far away (e.g. in the camera DMA
// alloc). print_errors=true dumps the offending block address to serial.
static inline void heapIntegrity(const char* label){
  bool ok = heap_caps_check_integrity_all(true);
  Serial.printf("[HEAPCHK] %-22s integrity=%s\n", label, ok ? "OK" : "*** BAD ***");
  Serial.flush();
}
#define HEAPCK(l) heapCheckpoint(l)
void markReqSeen(const char*, const char*, const char*);
const char* getReqResult(const char*, const char*);
void handleApiScanStart();
void handleApiScanResult();
void runNostrMenu();
bool btcDoorUnlock();     // BTC door entry: spend PIN, latch -> BTC, xpub from seed
void btcSpendPinPreview(); // 10m: the spend PIN pad, drawn at the door hand-off (bitcoin_menu.inc)
void pinAnimSetup(const char* label, int len, const char* working, const char* done, bool attemptsLine);
void pinAnimWorking(); void pinAnimSuccess(); void pinAnimFail(const char* label);
void runBtcDoorMenu();    // BTC door menu (ceremony boot); Send sets ST_AIRGAP_SIGN
bool msImportFromUrBytes(const uint8_t* msg, size_t msg_len);  // multisig_ui.inc: register a
                          // wallet from a scanned ur:bytes config (Sparrow "Keystone Multisig")
void scanShowNpub(const char* npub);       // smart-scan: display a scanned npub
void scanSaveBtcAddress(const char* qr);   // smart-scan: save addr to book (bitcoin_menu.ino)
void btcSignMessageFromQr(const char* qr);   // bitcoin_menu.inc: BIP-137 (15 Oct 2026)
bool btcMsgIsRequestPublic(const char* q);   // bitcoin_menu.inc
int  airgapPsbtConfirmAndSign(const uint8_t* psbt_bytes, size_t psbt_len,
                              uint8_t* out, size_t out_cap, char* errmsg); // V22 airgap
bool psbtConfirmActive();
void psbtTickDraw();
bool psbtTickPoll();
bool runNetworkMenu();   // true: something else needs the screen
bool runWifiNetworksMenu();
enum BunkerMiniAction { BMA_NONE, BMA_SHOW_URL, BMA_DEACTIVATE, BMA_BACK };
BunkerMiniAction runBunkerMiniMenu();
bool runDeviceMenu();   // true: something else needs the screen
#ifdef FAVILLA_RF_TEST
void runRfTest();
void runEmcTests();
void runLabMode();
void cameraStart();            // defined after the EMC page
void dispPreview(bool airgap); // defined after the EMC page (default arg lives on the definition)
#endif
bool runSecurityMenu();   // true: something else needs the screen
void runReconnectConfirmMenu();   // confirm-on-reconnect / single-session toggle
                                  // (defined after session_sec.h so it can call
                                  // fsec::requireReconnectConfirm / set...)
// FAVILLA_DICE_ROLL: verifiable dice-only entropy page (see dice_roll.h /
// dice_entropy.h). Onboarding depends on runDiceRoll(), so this stays defined.
// Must be defined BEFORE the forward declaration just below (its first use).
#define FAVILLA_DICE_ROLL 1
// TEMP (dev only — REMOVE before shipping): compiles in the raw entropy-capture
// tool at Settings > Device > Advanced > Entropy cap. The #warning in entropy_capture.h
// will nag you while this is on. 19 Oct 2026: off in the release env.
#ifndef FAVILLA_RELEASE
#define FAVILLA_ENTROPY_CAPTURE 1
#endif
#ifdef FAVILLA_DICE_ROLL
static void runDiceRoll(int target);    // defined in dice_roll.h (verifiable dice-only entropy page)
#endif
#ifdef FAVILLA_ENTROPY_CAPTURE
static void runEntropyCapture();        // defined in entropy_capture.h (RAW dump for the study — TEST ONLY)
#endif
// 14 Oct 2026: the Entropy grid visualiser and the Quadrant seed preview were
// removed (entropy_grid.h, entropy_quad.h, quad_entropy.h deleted). Neither was
// on the seed path; the shipping seed sources are Dice and the SE051 XOR camera
// overlay.
// FAVILLA_ENTROPY_OVERLAY: the XOR overlay seed ceremony at Settings > Device >
// Overlay seed. board = SE051 grid XOR camera grid; entropy = SHA-256(board).
// This is the function real onboarding must call — there is deliberately no
// separate "verify mode", because a device that knows it is being audited can
// behave differently. Sets g_ovlEntropy / g_ovlValid.
// FAVILLA_ENTROPY_RESTART: camera datasets for NIST SP 800-90B — power probe,
// gain/exposure sweep, sequential 1M samples, and the 1000-restart matrix.
// Rail-cycle restarts via TCA9554 P2, so no relay or switched hub is needed.
// RAW, pre-hash, measurement only — never the seed path.
#ifndef FAVILLA_RELEASE   // 19 Oct 2026: measurement tool, never in a release image
#define FAVILLA_ENTROPY_RESTART 1
#endif
// ── Release guard (19 Oct 2026) ───────────────────────────────────────────────
// Release images are built ONLY with `pio run -e favilla_key_release`, which
// defines FAVILLA_RELEASE. If any bench or test-only switch is on in that build,
// stop the compile: these are exactly the switches that ship by accident.
#ifdef FAVILLA_RELEASE
  #if defined(FAVILLA_BENCH_PROBES)
    #error "FAVILLA_RELEASE build with FAVILLA_BENCH_PROBES (RCE sim, RAM test, serial wipe/poke probes)"
  #endif
  #if defined(FAVILLA_BENCH_RCE_SIM)
    #error "FAVILLA_RELEASE build with FAVILLA_BENCH_RCE_SIM (ignores its own safety checks)"
  #endif
  #if defined(FAVILLA_SE_FACTORY_RESET)
    #error "FAVILLA_RELEASE build with FAVILLA_SE_FACTORY_RESET (SE DeleteAll at boot)"
  #endif
  #if defined(FAVILLA_ENTROPY_CAPTURE) || defined(FAVILLA_ENTROPY_RESTART)
    #error "FAVILLA_RELEASE build with a raw entropy dump tool"
  #endif
#endif
#ifdef FAVILLA_ENTROPY_RESTART
static void runEntropyRestart();        // defined in entropy_restart.h
#endif
#ifdef FAVILLA_BENCH_PROBES
static void runRceSim();                // defined in rce_sim.h (bench env only)
static void rceRunChain_serial();       // serial "rce run" (rce_sim.h)
static void rceRunDec_serial(const char* pin);   // serial "rce dec <pin>" (rce_sim.h)
static void runRamTest();               // ram_test.h (bench env only)
static void runCameraTest();            // camera_test.h (bench env only)
static void runSeedCardTest();          // seed_card_test.h (bench env only), included after bitcoin_menu.inc
static bool emberBenchSerial(const String& line);   // ember_bench.inc (bench env only, 28 Oct 2026)
static void ramTestBootCheck();         // ram_test.h: runs in setup() after the scrub
void memScanSerial(char* words);        // memscan.h: `mem scan <words>` (bench env only, 11fk)
#endif
#ifdef FAVILLA_EMBERWILL   // 11cd (issue #40 C11): Emberwill ships as BETA; its own switch, on in release and bench builds (g0_signer.h)
static void emwTick();                  // ember_mvp.inc: Emberwill owner/heir loop (bench env only, 28 Oct 2026)
static void emwFooter(int footY);       // ember_mvp.inc: footer status while a plan exists
static bool emwKeepG0Awake();           // ember_mvp.inc: plan SILENT and not yet kindled -> the G0's clock must keep running (29 Oct 2026)
static void emwStatusScreen();          // ember_mvp.inc: Settings > Device > Advanced > Emberwill (28 Oct 2026)
static void emwPlanFromPsbt(const uint8_t* psbt, size_t len);   // ember_mvp.inc: scanned PSBT -> plan -> seal
static bool emwScanPlanTake();          // ember_mvp.inc: true once if the door asked for a plan scan
#endif
#define FAVILLA_ENTROPY_OVERLAY 1
#ifdef FAVILLA_ENTROPY_OVERLAY
static bool runEntropyOverlay();        // defined in entropy_overlay.h
#endif
void runSettingsMenu();
bool menuItemEnabled(int);
bool dispNpub();
void showQR(const char* msg, const char* topLabel, const char* botLabel); // forward declare
// Attestation: handle an already-scanned FAVC1: challenge from the universal
// scan router (defined in attest_flow.inc, included far below). Returns true if
// the string was a valid challenge and was handled.
bool attestHandleScanned(const char* scanned);
bool showBunkerQrPager(); // forward declare (defined after QRTFT/qrDisp)
void bunkerPairingsScreen(); // forward declare (revocation UI; defined after qrDisp)
String bunkerURIForToken(const String& tokenHex); // forward declare (used by create_connect_token before its definition)
void bpDumpState(const char* tag); // forward declare (diagnostic state dump)
void showModeSplash(int, const char*);
void deleteSlot(int);
void wipeWalletLinkedState();   // 19 Oct 2026 (N10): defined after session_sec.h
#ifdef FAVILLA_BENCH_PROBES
// 23 Nov 2026 (#57, bench only): "cm lie N [S]" makes the NEXT PSBT scanned claim
// S sats (default 100) less for input N, to prove the coin memory refuses a changed amount.
static int8_t g_cmLieInput = -1;
static uint32_t g_cmLieSats = 100;   // "cm lie N S": S sats less (default 100; must stay below the fee or the PSBT's outputs exceed its inputs)
static void cmBenchSerial(const String& line){   // "cm lie N" / "cm off"; also read in the Bitcoin door menu
  String a = line.substring(3); a.trim();
  if(a == "off") g_cmLieInput = -1;
  else if(a.startsWith("lie ")){
    String r = a.substring(4); r.trim(); int sp = r.indexOf(' ');
    int n = (sp < 0 ? r : r.substring(0, sp)).toInt(); g_cmLieInput = (n >= 0 && n < 8) ? (int8_t)n : -1;
    long sats = sp < 0 ? 100 : r.substring(sp + 1).toInt(); g_cmLieSats = (sats > 0 && sats < 100000000L) ? (uint32_t)sats : 100;
  }
  if(g_cmLieInput >= 0) Serial.printf("[CM-BENCH] next PSBT: input amount lowered by %lu sats\n", (unsigned long)g_cmLieSats);
  else Serial.println("[CM-BENCH] next PSBT: unchanged");
  if(g_cmLieInput >= 0) Serial.printf("[CM-BENCH] input %d. DO NOT BROADCAST anything signed while this is set.\n", g_cmLieInput);
}
void freshBenchSerial(const String& line);   // 17 Dec 2026 (#87): "fresh snap" / "fresh rollback" / "fresh drop" (bitcoin_menu.inc)
#endif
void apBringUp();
void tickSealBuild();
void makeMdnsHostname(char* out, size_t outLen);
void transitionToHotspot(bool silent = false);
void transitionToNetwork(int networkIdx, bool silent = false);
void applyModeChange(int newMode);
extern unsigned long lastHotspotRecheck;
void startCamServer();

// AUTO-mode async network state machine. tickAutoNetwork() is called once
// per main-loop iteration from loop() and advances the state machine in
// small non-blocking phases. autoNetStartScan() and autoNetStartFallback()
// kick off the relevant background flow without blocking. See definitions
// near the sync transition functions for detailed design notes.
void tickAutoNetwork();
void tickAutoNetInMenu();  // drive AUTO-mode recheck+state-machine inside blocking menu loops
void motionLockTick();     // BMA400 motion auto-lock SM tick (runs in loop AND in blocking menus)
void lockChordTick();      // 11bz: ENTER + DOWN together lock (11ca: instant) (same places as motionLockTick)
void remoteLockTick();     // PWA /api/lock|/unlock screen-sync tick (runs in loop AND in blocking menus)
void tickLinkDiag();       // WiFi link dropout / DHCP-move diagnostics ([LINK] serial lines)
void pairPromoteTick();    // Option A: show "Paired ✓" once /api/session proves possession (loop + blocking menus)
// Forward-declare the Option-A promotion flag. It is DEFINED in session_sec_http.h
// (volatile bool fsec::g_pairPromoted = false;), which is #included ~11970 — far
// below where pairPromoteTick() is defined (~7420). Without this fwd decl the
// early definition can't name fsec::g_pairPromoted. extern here = declaration
// only; the header's initialised definition is the single definition.
namespace fsec { extern volatile bool g_pairPromoted; }
void bunkerClearSignState(); // resets shared sign/approval flags on bunker deactivate (defined after flag decls)
void autoNetStartScan();
void netBootStartScan();   // V22: boot-time pre-AP scan (AUTO)
void autoNetStartFallback();
// Boot-time NETWORK background connect (see SM definition). These let UI code
// (status bar) reflect connecting/failed state without touching SM internals.
bool netBootConnecting();   // true while ANS_BOOT_WAIT/SERVER in flight
bool netBootFailed();       // true while ANS_BOOT_FAILED (searching/retry)
bool autoNetUserBusy();
bool autoNetBusy();
bool autoNetIdle();
void autoNetCancel();

// Display helpers — forward declared because Arduino's auto-prototyping
// breaks on functions with default arguments. Without these, callers
// earlier in the file (e.g. runWifiNetworksMenu) fail to compile with
// "not declared in this scope".
//
// The hex defaults must match the C_AMBER / C_GREEN macros defined later:
//   0xF480 = C_AMBER, 0x8660 = C_GREEN
// We use literals here because the colour macros aren't visible yet.
void dispLoading(const char* title, const char* line1, const char* line2 = nullptr, uint16_t col = 0xF480);
void dispSuccess(const char* title, const char* msg, uint16_t col = 0x8660);
// Shared closed-padlock glyph (centred at cx,cy). Defined with the unified
// unlock screen; forward-declared so dispPin()'s confirm branch can reuse it
// (one source of truth — no drifting duplicate).
void drawClosedPadlock(int cx, int cy, uint16_t col);
void dispFailure(const char* title, const char* msg);
void dispLoadingFor(uint32_t ms, const char* title, const char* line1, const char* line2 = nullptr, uint16_t col = 0xF480);
void dispSuccessFor(const char* title, const char* msg, uint16_t col = 0x8660);
bool cgDayOffer(const char* text, bool latest = false);   // 11bs: cipher_game.h (CIPHER's daily block, from a scanned FCD1 QR); 11bu: latest = the site's newest
static void cgDayPumpPhone();   // 11bu: a block the phone sent, taken at once (defined after cipher_game.h)
// Contextual sign-success: shows a per-kind icon (zap/like/note/repost) instead
// of the tick for selected Nostr kinds; falls back to the tick otherwise.
void dispSignSuccessFor(const char* title, const char* msg);
void dispSignWorking(const char* msg);   // ember 'signing' frame (5 Oct 2026); pair with BgSpin
void dispEmberWorking(const char* title, const char* label, const char* msg);   // generic ember working screen; pair with BgSpin
void dispEmberFail(const char* title, const char* label, const char* msg, uint32_t holdMs);
void dispEmberResolve(const char* title, const char* label, const char* msg, bool burst);
void dispEmberBurst(const char* title, const char* label, const char* msg);   // lit ember -> white burst -> hold -> dissolve
void emberWorkingArm(int oy);
void dispFailureFor(const char* title, const char* msg);
void dispError(const char* msg);
bool errorPause(uint32_t timeoutMs = 4000);
void dispMenu();
void drawHoldBar(float pct, const char* label = "Hold");
void drawSpinnerRing(int cx, int cy, int r, int dotR);
void drawSpinnerRingGreen(int cx, int cy, int r, int dotR);
static void paintConnectingFrame(const char* title, const char* msg, uint16_t col, float phase);
void uiHeader(const char* title, uint16_t accentCol = 0xF480);
void uiNoHeader();   // 16 Dec 2026: a screen with no header still stops the background spinner, as uiHeader does
void uiBigTick(int cx, int cy, uint16_t col);   // 16 Dec 2026: a 22 px tick centred on (cx, cy), for the result screens without a header
void uiStatusBar();
void uiFooter();   // new home-screen footer: mode glyph + battery, no IP/divider
// 16 Dec 2026 (Josh): the footer is for the home grid only. dispMenu
// sets this as it paints; any page with a header (or uiNoHeader)
// clears it, so the background repaints no longer stamp it on working pages.
bool g_footerHome = false;
void battRead();   // V21.1: used by tickStatusBarInMenu before its definition
bool battIsChargingNow();   // 24 Sep 2026: charge-animation cadence in tickStatusBarInMenu (defined with battDraw)
bool cameraPreInit();  // V21.1: boot-time camera init before WiFi (defined later)
void cameraStop();     // defined later; needed by the cam<->bunker RAM barrier
extern bool cameraRunning, cameraHwReady;  // camera-resident flags (defined later)
// V22.x: cam and TLS/bunker cannot share this chip's scarce contiguous internal
// RAM. ensureContigForTLS() tears the camera down (if resident) and verifies the
// contiguous block came back above the TLS need before bunker activates. Returns
// true if enough contiguous internal RAM is available, false if it couldn't be
// reclaimed (caller should refuse rather than limp into a failed-handshake state).
bool ensureContigForTLS();
void tlsReserveDrop(const char* why);   // 2 Nov 2026: hand the held internal block back before any TLS connect
void dispBunkerStatus();  // live bunker status screen; repainted by NIP-46 connect/ack handlers
void bunkerConnectedReveal();  // animated 'Connected' + dissolve into live screen (connect/ack)
void dispPush();
void buzzerOK();
void bgSpinnerStart(uint16_t col);
void bgSpinnerStop();

// Full FeedbackMode enum definition placed here (not just a forward decl):
// Arduino's auto-generated prototypes get placed at the top of the file, and
// feedbackSetMode(FeedbackMode) takes it BY VALUE — which needs a COMPLETE
// type, not an incomplete forward declaration. Defining it fully here fixes
// the "FeedbackMode was not declared in this scope" compile error. The old
// definition further down has been removed.
enum FeedbackMode : uint8_t {
  FEEDBACK_OFF    = 0, // fully silent — no haptic, no piezo
  FEEDBACK_QUIET  = 1, // haptic only
  FEEDBACK_NORMAL = 2, // haptic + piezo for important events (success/error/boot)
  FEEDBACK_LOUD   = 3, // both for everything
};
// Explicit prototypes for the FeedbackMode-taking functions. Arduino's IDE
// auto-generates prototypes and inserts them at the top of the file, BEFORE
// the enum — which caused "FeedbackMode was not declared in this scope". With
// these explicit decls present (after the complete enum), the IDE uses them
// instead of generating its own misplaced ones. Keep them here.
void feedbackSetMode(FeedbackMode m);
const char* feedbackModeName(FeedbackMode m);
const char* feedbackModeDesc(FeedbackMode m);


unsigned long lastActivity=0;

// ── mDNS responder bookkeeping (26 Oct 2026) ─────────────────────────────────
// 21 Oct crash, decoded 26 Oct: NETWORK -> AUTO live mode change panicked
// (LoadProhibited, EXCVADDR 0x18e) inside mdns_free() via MDNS.end() called
// from apBringUp(). applyModeChange() had already ended the responder before
// tearing the STA link down; apBringUp() then ended it AGAIN after the
// WIFI_AP switch, so mdns_free() walked its PCB list against a freed responder
// while the STA netif was still going down underneath it. A race, hence one
// hit in many AUTO transitions. Rule: end() runs only while a begin() is
// outstanding, and every site goes through these two wrappers so the second
// end() on any teardown path is a guaranteed no-op. A failed begin() still
// counts as outstanding (the driver may be half-initialised), so the next
// mdnsEnd() still calls MDNS.end() exactly as before.
static bool g_mdnsUp = false;
static bool mdnsBegin(const char* name){
  g_mdnsUp = true;
  return MDNS.begin(name);
}
static void mdnsEnd(){
  if(!g_mdnsUp) return;
  g_mdnsUp = false;
  MDNS.end();
}

// ── HTTP request timing ([HTTP] serial lines) ────────────────────────────────
// Proves or disproves the chain we suspect behind ERR_CONNECTION_REFUSED:
// camServerTask serves ONE connection at a time, so if a single request occupies
// handleClient() for seconds, the lwIP listen backlog fills and every new
// connection is REFUSED (an RST, not a timeout) until it frees up.
// The marker is set at request start; camServerTask reports the elapsed time
// once handleClient() returns. RSSI is logged alongside because a weak link is
// what stretches a transfer out in the first place.
#define HTTP_SLOW_MS 100          // only log requests at least this slow
static volatile uint32_t g_httpStart = 0;
static char g_httpPath[48] = {0};
static volatile uint32_t g_httpCount = 0;      // every request, for the [LINK] status attribution
static char g_httpLastPath[48] = {0};          // last path seen (survives the per-pass clear of g_httpPath)
static char g_httpLastIp[20]   = {0};          // and who sent it
static void httpReqMark(const char* p){
  g_httpStart = millis();
  g_httpCount++;
  strncpy(g_httpPath, (p && *p) ? p : "?", sizeof(g_httpPath)-1);
  g_httpPath[sizeof(g_httpPath)-1] = 0;
  strncpy(g_httpLastPath, g_httpPath, sizeof(g_httpLastPath)-1);
  g_httpLastPath[sizeof(g_httpLastPath)-1] = 0;
  // 10n (Josh, 9 Nov 2026: home-screen icon never loads, the app opens white):
  // every page, icon, splash and manifest request is logged with the internal
  // RAM free, so the bench shows whether the phone reached the KEY at all.
  // /api/ calls are left out (too many).
  if(strncmp(g_httpPath, "/api/", 5) != 0)
    Serial.printf("[HTTP] asked %s (internal free %u, largest %u)\n", g_httpPath,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
}
// WiFi awake hold (28 Sep 2026): work that arrives or leaves over the RELAY
// sockets - a NIP-46 request, a follow-list or note publish - never touches
// the HTTP marker, so in modem-sleep it crawled (the radio only listens at
// DTIM beacons and TLS round-trips stack up). Josh: follow/unfollow only
// worked at full power. Any such moment now holds the radio awake for
// WIFI_HOLD_MS; wifiWantAwake() honours it alongside the HTTP window.
#define WIFI_HOLD_MS 10000UL   // 2 Oct 2026: 30 s -> 10 s; with light sleep every held second is ~90 mA
static volatile uint32_t g_wifiHoldUntil = 0;
static inline void wifiHoldAwake(){ g_wifiHoldUntil = millis() + WIFI_HOLD_MS; }

// ── Reconnect-confirm approve screen state ────────────────────────────────────
// Declared at file scope (not inside sasConfirmTick) so tickStatusBarInMenu() and
// subMenuShouldYieldForApi() — both defined before sasConfirmTick — can check it.
static struct {
  bool  active  = false;  // approve screen is up
  bool  inited  = false;  // buzz + initial render done
  bool  sawRel  = false;  // btn2 seen released → fresh-press guard
  float lastPct = -1.0f;
} g_rcApprove;
// 3 Nov 2026 (Vault phase 4, PWA password page): the KEY's approval, PIN pad or
// import screen for the phone owns the display (vault_api.inc). Checked
// wherever g_rcApprove is.
static volatile bool g_vaultOverlay = false;
// 3 Nov 2026 (bench): the PWA shell is about 850 KB, sent as plain (unsealed)
// HTTP, so it earned no "awake" window and went out with the radio in modem
// sleep; with the screen dark (MAX_MODEM) and a weak signal it ran past the web
// server's send timeout (10 s) again and again and the app never loaded. Big
// sends now hold the radio awake while they run.
static volatile uint32_t g_bigSendUntil = 0;
static void wifiApplyPs(bool force);   // defined with the power policy below
#if defined(FAVILLA_PASSKEY_DOOR) && defined(FAVILLA_PK_RESTORABLE)
void vaultApiRegister();   // vault_api.inc (routes; called with the other /api routes)
#endif
// >0 and recent => a blocking menu sub-loop owns the screen; refresh helpers
// avoid full-screen repaints (e.g. autoNetRefreshUI's dispMenu) that would
// clobber the menu UI. Set each iteration in tickStatusBarInMenu().
unsigned long blockingMenuScreenUntil=0;
// Separate from lastActivity, this tracks ONLY actual button presses (not
// the auto-sleep "set to millis() on first boot iteration" housekeeping
// that lastActivity does). Used by autoNetUserBusy() to defer background
// network rechecks while the user is actively pressing buttons. We can't
// reuse lastActivity for this purpose because it gets set to millis()
// during boot init at line ~11535 — which would falsely block the recheck
// from firing within the first 15 seconds of boot, the most likely
// moment for the user to be "at home with WiFi available". 0 = never
// pressed.
unsigned long lastButtonPress=0;
unsigned long AUTO_SLEEP_MS=0UL;  // 0 = disabled, loaded from NVS
// 20 Oct 2026: EMC lab hold (Settings > Device > Advanced > EMC tests, RF test build only).
// While set, idle dim, auto-sleep and hotspot idle-off are suspended so a unit
// sits in a test mode for the length of a sweep. Always false in release.
bool g_emcHold = false;
// Hotspot idle-off (28 Sep 2026, Josh): a SoftAP cannot power-save - the
// receiver is on whenever the SSID is up, ~110 mA. Auto sleep already kills
// it, but that is deep sleep: reboot, boot animation, PIN. This is the tier
// between: after HOTSPOT_IDLE_MS with no button and no HTTP request, the AP is
// taken down and the session/screen state kept; any button brings it back in
// about a second (apUnpark from idleDimWake). While parked no request can
// arrive - same trade as auto sleep, without the PIN. 0 = disabled.
// FAVILLA_TAP_WAKE: 1 = double-tap on the case restores a parked hotspot.
// OFF (28 Sep 2026, Josh): the shape detector in lis2dw12.h separates knocks
// from handling on the bench but was judged unreliable in the hand; buttons
// only for now. Everything stays compiled behind this flag.
#ifndef FAVILLA_TAP_WAKE
#define FAVILLA_TAP_WAKE 0
#endif
unsigned long HOTSPOT_IDLE_MS=0UL;
static bool g_apParked=false;
static unsigned long g_apParkedMs=0;   // when the hotspot parked (for the adaptive rescan interval)
volatile uint32_t g_sessionApiMs=0;   // last request that passed fsec::apiCheckAuth2 (see session_sec_http.h)

// ── Idle screen dimmer ──────────────────────────────────────────────────────
// Lighter than goSleep: after ~30s of no button activity (and only when NOT
// charging / USB-plugged), fade the backlight to 0% to save battery. Any
// button instantly fades it back up and is consumed (doesn't trigger an
// action). The session stays unlocked — this is a screen-saver, not a security
// lock; the real key-wiping boundary remains the longer AUTO_SLEEP_MS sleep.
#define DIM_TIMEOUT_MS   30000UL   // idle time before fading out
#define BL_PWM_FREQ      5000      // backlight PWM frequency (Hz)
#define BL_PWM_RES       10        // backlight PWM resolution (bits)
#define DIM_FULL         1023      // hardware maximum backlight PWM duty (2^BL_PWM_RES - 1)
// ── Backlight level (5 Oct 2026) ───────────────────────────────────────────
// User-set brightness, 1..10, persisted in NVS "device"/"bl". Every "full on"
// in the firmware goes through blTargetDuty() so fades, wakes and the idle dim
// all land on the chosen level, never on the hardware maximum. The table is
// perceptual (roughly square-law) so each step looks like an even change.
static uint8_t blLevel = 10;
static const uint16_t BL_DUTY[11] = { 0, 40, 90, 150, 220, 310, 420, 550, 700, 860, 1023 };
int blTargetDuty(){ return BL_DUTY[blLevel > 10 ? 10 : blLevel]; }
void blLoad(){ Preferences p; if(p.begin("device", true, NVSPART_SEC)){ uint8_t v = p.getUChar("bl", 10); if(v >= 1 && v <= 10) blLevel = v; p.end(); } }
void blSave(){ Preferences p; if(p.begin("device", false, NVSPART_SEC)){ p.putUChar("bl", blLevel); p.end(); } }
static bool dimActive=false;       // true while the screen is faded out
static unsigned long dimSuppressUntil=0;  // brief guard after a wake
// 11gv: millis() wraps after 49.7 days (a bunker on USB power can stay up that
// long). A plain `millis() < until` set just before the wrap would hold for 49
// days; this compares the difference instead. An unset 0 is never pending, and
// a deadline is cleared the first time it is seen to have passed, so an old one
// can never read as pending again 24.8 days later (callers check often).
static inline bool msPending(unsigned long& until){
  if(!until) return false;
  if((int32_t)((uint32_t)until - (uint32_t)millis()) > 0) return true;
  until = 0; return false;
}

void loadAutoSleep(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  // Default 5 minutes (was 0 = disabled). After 5 min with no button press or
  // signing activity the device deep-sleeps to ~3mA (radio + peripherals off),
  // waking on a button. This is the real fix for AP-mode drain: when idle, stop
  // being a ~110mA access point entirely rather than trying to sleep-while-
  // reachable. NOTE: while asleep the device is OFF the network — incoming sign
  // requests are not received until woken by a button. User-adjustable in
  // Settings (0 disables).
  int mins = p.getInt("autosleep",5);
  p.end();
  AUTO_SLEEP_MS = (unsigned long)mins * 60000UL;
}
void saveAutoSleep(int mins){
  Preferences p; p.begin("device", false, NVSPART_SEC);
  p.putInt("autosleep",mins);
  p.end();
  AUTO_SLEEP_MS = (unsigned long)mins * 60000UL;
}
void loadHotspotIdle(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  int mins = p.getInt("apidle",2);   // default 2 min: well inside the 5 min auto sleep
  p.end();
  HOTSPOT_IDLE_MS = (unsigned long)mins * 60000UL;
}
void saveHotspotIdle(int mins){
  Preferences p; p.begin("device", false, NVSPART_SEC);
  p.putInt("apidle",mins);
  p.end();
  HOTSPOT_IDLE_MS = (unsigned long)mins * 60000UL;
}

// ── Boot to CIPHER (cover mode) ───────────────────────────────────────────
// When enabled the device boots straight into the game and stays there across
// reboots, so a casual observer sees an arcade toy rather than a signer.
//
// SCOPE, stated plainly so this is never oversold: this defeats a thief, a
// nosy guest or a cursory bag search. It does NOT defeat anyone who knows what
// a Favilla KEY is — the case is branded and one search gives the game away.
// Against coercion it is arguably a small negative, since a known game mode is
// something an attacker can simply demand you exit. It is camouflage, not
// duress protection.
//
// The exit therefore lands on the NORMAL boot path, which means the PIN. The
// game is the disguise; the PIN is the security. If exiting dropped straight
// into an unlocked wallet we would have replaced a lock with a secret
// handshake — strictly worse, because handshakes can be watched.
bool BOOT_TO_CIPHER = false;
// TRUE only while the device is actually acting as a cover: set when we boot
// into the game, cleared the moment the exit chord is honoured. BOOT_TO_CIPHER
// is the persistent SETTING and stays true for the next boot, so driving
// behaviour off it directly is wrong — once the user has exited and unlocked,
// opening CIPHER normally from the menu would re-arm the lock-on-chord AND the
// restart-on-death guard, trapping them in the game with no way back.
bool coverModeActive = false;
// 25 Sep 2026: in cover mode a COLD boot must not show SELECT MODE (it names
// the device as surely as the boot animation did). The door choice is
// DEFERRED: the game comes up with no door chosen, and the fork runs after the
// exit chord, before the PIN. Safe because nothing latches until unlock.
bool g_coverDoorPending = false;
void loadBootToCipher(){
  Preferences p; p.begin("device", true, NVSPART_SEC);
  BOOT_TO_CIPHER = p.getBool("bootcipher", false);
  p.end();
}
void saveBootToCipher(bool on){
  Preferences p; p.begin("device", false, NVSPART_SEC);
  p.putBool("bootcipher", on);
  p.end();
  BOOT_TO_CIPHER = on;
}


// Cipher type forward declarations (before Arduino auto-prototypes)
struct CipherPos { int x, y; };
struct CipherTrailCell { CipherPos pos; int ttl; };
struct CipherHeatCell { int x, y, age; };
struct CipherParticle { float x, y, vx, vy, life, dec, r; uint16_t col; };

// ── Cipher type forward declarations (before Arduino auto-prototypes)
// ─────────────────────────────────────────────────────────────────────────

// ── Font headers ───────────────────────────────────────────────────────────

SET_LOOP_TASK_STACK_SIZE(16 * 1024);

// ── Logging ────────────────────────────────────────────────────────────────
// Categorised log macros. Set to 0 in production builds to compile out
// the calls entirely — no Serial.print, no string formatting cost.
//
// LOG_BOOT  — one-shot startup messages (always on; cheap, useful for crash diagnosis)
// LOG_WS    — WebSocket RX/TX, relay connect/disconnect (high frequency during signing)
// LOG_NIP46 — NIP-46 protocol events (high frequency during bunker mode)
// LOG_CAM   — camera/QR scanning (high frequency during scan)
// LOG_KEY   — key operations (NEVER include PIN, key bytes, or seed material)
// LOG_NWC   — Lightning balance polling
// LOG_NET   — WiFi reconnects, IP changes
// LOG_SIG   — signing pipeline status
//
// All categories on by default while bringing v21 up. Flip to 0 individually
// before V1 ship. LOG_BOOT stays on so first-time-boot crashes are diagnosable.
// ── Production build profile (SEC_1 remediation) ───────────────────────────
// Build ship firmware with -DFAVILLA_PRODUCTION (platformio.ini build_flags).
// This forces every debug log category off at compile time — the Serial.printf
// calls are removed entirely, so a production image CANNOT leak diagnostics,
// regardless of what individual DEBUG_LOG_* flags say below. cipher_steps.h
// also keys off this define to strip STEPS_DEBUG. Dev builds are unchanged.
// 11bw (issue #40 B4): a release build is a production build. Until now
// favilla_key_fido_release defined only FAVILLA_RELEASE, so every debug log
// category stayed on in the image meant to ship. The EMC lab build (RF_TEST,
// which extends the release env and never ships) keeps its logs.
#if defined(FAVILLA_RELEASE) && !defined(FAVILLA_RF_TEST) && !defined(FAVILLA_PRODUCTION)
#define FAVILLA_PRODUCTION 1
#endif
#ifdef FAVILLA_PRODUCTION
#define DEBUG_LOG_BOOT  0
#define DEBUG_LOG_WS    0
#define DEBUG_LOG_NIP46 0
#define DEBUG_LOG_CAM   0
#define DEBUG_LOG_KEY   0
#define DEBUG_LOG_NWC   0
#define DEBUG_LOG_NET   0
#define DEBUG_LOG_SIG   0
#else
#define DEBUG_LOG_BOOT  1
#define DEBUG_LOG_WS    1
#define DEBUG_LOG_NIP46 1
#define DEBUG_LOG_CAM   1
#define DEBUG_LOG_KEY   1
#define DEBUG_LOG_NWC   1
#define DEBUG_LOG_NET   1
#define DEBUG_LOG_SIG   1
#endif

#if DEBUG_LOG_BOOT
  // 7 Oct 2026: every boot line carries the uptime so a boot can be timed
  // from a plain serial capture (where do the seconds go before the PIN page).
  #define LOG_BOOT(...)  do { Serial.printf("[%6lu] ", (unsigned long)millis()); Serial.printf(__VA_ARGS__); } while(0)
#else
  #define LOG_BOOT(...)  ((void)0)
#endif
#if DEBUG_LOG_WS
  #define LOG_WS(...)    Serial.printf(__VA_ARGS__)
#else
  #define LOG_WS(...)    ((void)0)
#endif
#if DEBUG_LOG_NIP46
  #define LOG_NIP46(...) Serial.printf(__VA_ARGS__)
#else
  #define LOG_NIP46(...) ((void)0)
#endif
#if DEBUG_LOG_CAM
  #define LOG_CAM(...)   Serial.printf(__VA_ARGS__)
#else
  #define LOG_CAM(...)   ((void)0)
#endif
#if DEBUG_LOG_KEY
  #define LOG_KEY(...)   Serial.printf(__VA_ARGS__)
#else
  #define LOG_KEY(...)   ((void)0)
#endif

// Seed-generation entropy. Included HERE, not at the top of the file:
// seed_entropy.h uses LOG_KEY, which is defined just above. The header
// has an #error guard that fires if this is moved earlier — deliberately
// loud, because a header that silently logs nothing is the same class of
// defect as the COLDCARD #ifndef/#if guard.
#include "seed_entropy.h"
#include "entropy_dump.h"   // TEST BUILD ONLY — no-op unless FAVILLA_ENTROPY_DUMP
#include "entropy_reboot_test.h"   // TEST BUILD ONLY — no-op unless FAVILLA_ENTROPY_REBOOT_TEST
#if DEBUG_LOG_NWC
  #define LOG_NWC(...)   Serial.printf(__VA_ARGS__)
#else
  #define LOG_NWC(...)   ((void)0)
#endif
#if DEBUG_LOG_NET
  #define LOG_NET(...)   Serial.printf(__VA_ARGS__)
#else
  #define LOG_NET(...)   ((void)0)
#endif
// Link diagnostics (tickLinkDiag) — its OWN switch, default ON, so the
// dropout investigation still logs even when DEBUG_LOG_NET is off. Set to 0
// to silence [LINK] lines once the flakiness is understood.
#define DEBUG_LOG_LINK 1
#if DEBUG_LOG_LINK
  #define LINK_LOG(...)  Serial.printf(__VA_ARGS__)
#else
  #define LINK_LOG(...)  ((void)0)
#endif
#if DEBUG_LOG_SIG
  #define LOG_SIG(...)   Serial.printf(__VA_ARGS__)
#else
  #define LOG_SIG(...)   ((void)0)
#endif

// ── Log-safe secret fingerprint (SEC_1 finding 1 remediation) ───────────────
// NEVER log a secret, or even a prefix of one — a prefix shrinks the
// brute-force space. When a log line needs to identify a token/secret
// (e.g. to correlate mint → consume events), log secretFp(s): the first
// 4 hex chars of SHA-256(secret). Identifies without revealing.
// Returns a pointer to a static buffer — valid until the next call, which
// is fine for single-threaded log formatting (one fp per log line).
__attribute__((unused)) static const char* secretFp(const char* secret){
  static char fp[5];
  if(!secret || !secret[0]){ strcpy(fp, "-"); return fp; }
  uint8_t h[32];
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const uint8_t*)secret, strlen(secret));
  mbedtls_sha256_finish(&ctx, h); mbedtls_sha256_free(&ctx);
  snprintf(fp, sizeof(fp), "%02x%02x", h[0], h[1]);
  return fp;
}

// Best-effort in-place wipe of an Arduino String's live buffer (SEC_1
// finding 6: String heap copies of key material). setCharAt writes the
// backing buffer without reallocating, so this scrubs the current copy.
// LIMITATION: cannot reach buffers already freed by earlier reallocations
// (substring/concat) — the real fix is keeping key material out of String
// entirely, which is a V1.x refactor item. This removes the live copy.
__attribute__((unused)) static void wipeString(String& s){
  for(unsigned int i=0;i<s.length();i++) s.setCharAt(i,'\0');
  s = "";
}

// ── Hardware pins ──────────────────────────────────────────────────────────
#define DEFAULT_SLOT  0
#define MAX_JSON_SIZE 2048  // NIP-46/stack-path scratch only — keep small (some of these live on task stacks)
// NIP-46 big-event budget (7 Oct 2026). A standard sign_event carries the WHOLE
// unsigned event inside the NIP-44 payload; a kind:3 contact list is 60-120 KB.
// Every buffer on that path (request params, canonical preimage, signed-event
// output, dedup replay cache, outbox slot) is PSRAM and sized to this, so a
// third-party app can follow/unfollow through the bunker without the KEY
// dropping the relay. NIP-44 itself caps plaintext at 65535 bytes, so 160 KB
// covers anything a spec-compliant client can send (base64 + JSON envelope).
// The WebSocket library's frame cap is raised to match (lib/WebSockets_Generic).
#define NIP46_BIG_SZ (160 * 1024)
#define EVENT_JSON_SZ 16384 // Full-event staging for /api/sign + NIP-46 sign_event (PSRAM, ps_malloc at
                            // boot — same pattern as PENDING_PARAMS_SZ). Lifts the old 2KB MAX_JSON_SIZE
                            // cap that truncated long kind:1 notes/replies. Events larger than this still
                            // sign correctly via the pre_id / sig-only stub path.
// ── Button scheme (V21.1 four-button) ───────────────────────────────────────
//   BTN1 / IO4 = ENTER / ACCEPT   -> drives btn2 engine (confirm/select)
//   BTN2 / IO9 = BACK / DECLINE   -> btn4 engine (unwind menus, decline dialogs)
//   BTN3 / IO1 = SCROLL DOWN      -> drives btn1 engine (next/scroll)
//   BTN4 / IO2 = SCROLL UP        -> btn3 engine (prev/scroll)
// Rationale: the existing UI is a two-button engine (btn1=next, btn2=confirm)
// referenced at ~129 sites. We keep that engine intact and only repoint which
// PHYSICAL pin feeds each, so Enter + Scroll-Down work everywhere with no
// logic change. btn3 (up) and btn4 (back/decline) are layered on top.
#define BTN1_GPIO  4    // V1.1 physical BTN1 = ENTER/ACCEPT
#define TFT_BL_PIN 8    // V1.1 TFT backlight, ESP-controlled (HIGH=on). Global so
                        // the sleep routine can turn it OFF (was a local #define
                        // in setup, out of scope for sleep -> backlight stayed on
                        // through deep sleep = the bulk of the ~7mA standby leak).
#define BTN2_GPIO  9    // V1.1 physical BTN2 = BACK/DECLINE
#define BTN3_GPIO  1    // V1.1 physical BTN3 = SCROLL DOWN (+ CIPHER hold skill)
#define BTN4_GPIO  2    // V1.1 physical BTN4 = SCROLL UP
// Engine aliases: map the two legacy engines onto the physical pins above.
//   btn1 engine (next/scroll)  <- SCROLL DOWN  (BTN3/IO1)
//   btn2 engine (confirm/enter) <- ENTER       (BTN1/IO4)
#define BTN_ENGINE_NEXT_GPIO     BTN3_GPIO   // IO1  -> btn1
#define BTN_ENGINE_CONFIRM_GPIO  BTN1_GPIO   // IO4  -> btn2
#define BTN_ENGINE_UP_GPIO       BTN4_GPIO   // IO2  -> btn3
#define BTN_ENGINE_BACK_GPIO     BTN2_GPIO   // IO9  -> btn4
#define BTN_L BTN1_GPIO
#define BTN_R BTN2_GPIO
#define BTN_ACT BTN3_GPIO
#define BUZZER_PIN 46   // V1.1 piezo PIEZO_EN (was 12); 100R inline, strap-safe
#define BUZZER_CHANNEL 1  // LEDC channel 1 (camera uses 0)
#define BUZZER_TIMER   1  // LEDC timer 1
