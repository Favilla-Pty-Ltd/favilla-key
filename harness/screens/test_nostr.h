// What the NOSTR page and Settings stand on, for the screen test. The menus themselves are the firmware's own (nostr.h,
// copied out of src/key/menus.inc by extract.py); every page they open is only its name here.
#pragma once
#define FAVILLA_PASSKEY_DOOR
#define FAVILLA_FIDO_PROBE
enum DeviceState { ST_MENU, ST_APPROVAL, ST_RELAYS, ST_BUNKER_STATUS, ST_SCANNING };
static DeviceState nextState = ST_MENU, currentState = ST_MENU;
enum { MODE_NETWORK = 1, MODE_HOTSPOT, MODE_AUTO, MODE_OFFLINE, MODE_BLUETOOTH, MODE_USB };
static int effectiveMode = MODE_NETWORK, deviceMode = MODE_NETWORK, g_doorChoice = 0, relaySelIdx = 9, bunkerStatusSel = 9, battPercent = 82; enum { DOOR_NOSTR = 0 };
#define FAVILLA_NOSTR_USB
#ifndef LOG_NIP46
#define LOG_NIP46(...) ((void)0)
#endif
#define BP_ALLOW_MAX 16
#define BP_LABEL_MAX 24
enum { BP_ROLE_MASTER = 1, BP_ROLE_SLAVE }; struct BpClient { char pubHex[65]; uint8_t role; char label[BP_LABEL_MAX]; }; static BpClient bpClients[BP_ALLOW_MAX];
static std::map<std::string, bool> n_dmOff; static bool bpDmOff(const char* p){ return n_dmOff[p]; } static bool bpDmSet(const char* p, bool off){ n_dmOff[p] = off; return true; }
static bool bpRevokeSlaveByPubkey(const char* p){ for (auto& c : bpClients) if (!strcmp(c.pubHex, p)) { memset(&c, 0, sizeof c); return true; } return false; }
static void runBrowsersPage(uint32_t&); static int chanPairedCount();
static bool g_nostrUsbLife = false, g_nostrBtLife = false, bunkerActive = false, wsStarted = false, pendingApproval = false;
static unsigned long AUTO_SLEEP_MS = 300000;
struct { bool exists = true, unlocked = true; } wallet; struct { void loop(){} } webSocket, webSocket2; static void nip46ReplyPump(){}
static int n_away = -1;   // presses until something else needs the screen, -1 = never
static bool subMenuShouldYieldForApi(){ return n_away >= 0 && (int)g_script.size() <= n_away; }
static void tickAutoSignSubMenu(){} static void tickStatusBarInMenu(bool = true){} static void dispApproval(){ g_opened += "approval;"; }
static bool n_npub = true, n_net = true, n_restart = true; static int n_mode = -1;
static bool dispNpub(){ g_opened += "npub;"; return n_npub; } static bool nostrPhoneBrowser(){ g_opened += "browser;"; return false; }
static void dispBunkerStatus(){ g_opened += "status;"; } static bool bunkerActivateNonBlocking(){ return n_net; }
static bool nostrCarried(){ return g_nostrBtLife || g_nostrUsbLife; }
static bool networkWifi(){ g_opened += "wifi;"; return false; } static int runModeSelection(bool, bool bt, bool usb){ g_opened += bt ? "modes+bt;" : "modes;"; if (!usb) g_opened += "no usb;"; return n_mode; }
static bool nostrRadioRestartAsk(int){ return n_restart; } static void saveDeviceMode(int m){ deviceMode = m; } static int n_bt = -1; static void nbtSave(bool b){ n_bt = b; } static void nusSave(){ n_bt = 2; }
static const char* modeName(int){ return ""; } static void applyModeChange(int m){ g_opened += "applied;"; deviceMode = m; }
#define PAGE(f) static void f(){ g_opened += #f ";"; }
PAGE(runBrightnessMenu) PAGE(runQrBrightnessMenu) PAGE(runUiColourMenu) PAGE(runFeedbackMenu) PAGE(runKeyClickMenu) PAGE(runAutoSleepMenu) PAGE(goSleep) PAGE(runHapticCalPage)
PAGE(runHapticTestPage) PAGE(runPasskeysNostr) PAGE(runHotspotIdleMenu) PAGE(runWifiPowerMenu) PAGE(runBatteryPage) PAGE(runAbout) PAGE(runRegulatory) PAGE(runSecuritySettings)
PAGE(runLockChordMenu) PAGE(runCoverModeMenu) PAGE(runReconnectConfirmMenu) PAGE(runReadLimitMenu) PAGE(runDeleteKeyPage) PAGE(runSigningSettings)
enum { PICK_BACK = -1, PICK_AWAY = -2 };
static int menuPick(const char* title, uint8_t titleIcon, const char* const* names, const char* const* descs, const uint8_t* icons, int n, int& sel, int dangerIdx = -1);
bool runNetworkMenu(); bool runSecurityMenu(); bool runDeviceMenu();
#ifndef DEG_TO_RAD
#define DEG_TO_RAD 0.017453292519943295
#endif
#include "nostr.h"
