// What VAULT mode's menus stand on, for the screen test: counts, settings and a pretend radio. The menus themselves and
// the pairing questions are the firmware's own (vault.h, copied out of src/passkey_life.inc by extract.py).
#pragma once
#include <map>
#define FAVILLA_BLE_KBD
#define FAVILLA_PK_RESTORABLE
#define FAVILLA_VCHAN
#define MALLOC_CAP_SPIRAM 0
#define MALLOC_CAP_8BIT 0
static void* heap_caps_calloc(size_t n, size_t m, int){ return calloc(n, m); }
static int v_keys = 0, v_pw = 0, v_codes = 0, v_apps = 0, v_bonds = 0; static bool v_on = true, v_up = true, v_life = true, v_nvsOk = true;
static std::map<std::string, int> v_sys;   // the "sys" settings
static int v_restarts = 0, v_locks = 0;
#define g_btLife v_life
namespace favilla { enum { RK_UB_MAX = 4, RK_PW_FIELD_MAX = 64 }; struct RkLimit { int now = 0, next = 0; };
  static int rk_count(){ return v_keys; } static int rk_pw_count(){ return v_pw; } static int rk_totp_count(){ return v_codes; } static bool rk_dirty(){ return false; }
  static int rk_ub_list(char (*)[RK_PW_FIELD_MAX + 1], int){ return 3; } static void rk_limit_read(RkLimit*){} }
namespace ag { static int known(){ return v_apps; } }
namespace blek { enum { MAX_PEERS = 4 }; static int peersCount(){ return v_bonds; } static bool settingOn(){ return v_on; } static bool settingSet(bool b){ if (v_nvsOk) v_on = b; return v_nvsOk; }
  static bool kbSettingOn(){ return false; } static bool kbOn(){ return false; } static bool& s_up = v_up; }
struct Preferences { bool begin(const char*, bool){ return true; } void end(){} uint8_t getUChar(const char* k, int d){ auto i = v_sys.find(k); return i == v_sys.end() ? d : i->second; }
  void putUChar(const char* k, uint8_t v){ v_sys[k] = v; } void remove(const char* k){ v_sys.erase(k); } };
static bool dimActive = false; static void idleDimWake(){}
static void pumpInputs(){ idle(); } static void pkSerialTick(){} static void pkTripwire(){} static bool pkMenuLeave(uint32_t&){ return false; } static bool pkLeaveNow(){ return false; }
namespace wp { static void stop(){} }
static const char* g_pkNote = nullptr; static uint16_t g_pkNoteCol = 0; static int32_t g_pkHomeBt = -2; static void pkHomeStatus(){} static const char* g_pkAskNo = nullptr; static const char* g_pkAskYes = nullptr;
static bool vbLastLoad(uint32_t* t, uint16_t* n){ *t = 1798300000; *n = 108; return v_pw > 0; }
static int chanPairedCount(){ return 1; } static bool g0_rdp_present(){ return true; } static bool g0_rdp_state(uint8_t* a, uint8_t* b){ *a = *b = 0; return true; } static int g0_rdp_rank(uint8_t){ return 0; }
static bool g0_update_present(){ return true; }
#define SIGNER_IMAGE_LEN 0
static void btPairScreen(uint32_t&){ g_opened += "pairing;"; if (v_sys.count("test-pairs")) { v_apps = 1; v_bonds = 1; } }
static void btForgetScreen(uint32_t&){ g_opened += "forget;"; } static void btModePicker(uint32_t&){ g_opened += "bluetooth;"; }
static void pkPageMsg(const char*, const char* h, const char*){ g_said = h; } static void pwWaitBack(uint32_t&){} static void pkWorking(const char*, const char*, const char*, const char*){ v_up = true; }
static void passkeyLock(const char*){ v_locks++; } struct Restarted {}; static void cleanRestart(){ v_restarts++; throw Restarted(); }
static void runPasskeysPage(){ g_opened += "passkeys;"; } static void runPasswordsPage(uint32_t&){ g_opened += "passwords;"; } static void runCodesPage(uint32_t&){ g_opened += "codes;"; } static void runVaultBackupPage(uint32_t&){ g_opened += "backup;"; }
static void runUsernamesPage(uint32_t&){ g_opened += "usernames;"; } static void runOpenLimitPage(uint32_t&){ g_opened += "limit;"; } static void runBrowsersPage(uint32_t&){ g_opened += "browsers;"; }
static void runFlashModePage(){ g_opened += "flash;"; } static void runReadoutLockPage(uint32_t&){ g_opened += "readout;"; } static void runSignerUpdatePage(uint32_t&){ g_opened += "signer;"; }
static void regDraw();   // key/menus.inc, copied into nostr.h
// a one-time code's page
namespace favilla { struct RkTotp { int slot; char site[60]; char acct[65]; bool known; }; static std::vector<int> v_gone; static int v_delRc = 0; static int rk_delete(int s){ if (!v_delRc) v_gone.push_back(s); return v_delRc; } static const char* rk_err_name(int){ return "busy"; } }
static void g0_window_batch_begin(){} static void g0_window_batch_end(){}
static void uiCornerTop(const char*, const char*); static bool totpYesNo(uint32_t&);
static void pkFitText(char* s, size_t, int w, bool){ while (spr.textWidth(s) > w && *s) s[strlen(s) - 1] = 0; }
#include "vault.h"
