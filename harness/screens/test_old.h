// The menu of an old password kept by CHANGE PASSWORD, over a pretend vault. The menu, the search for its login and the
// two answers are the firmware's own (old.h, copied out of src/passkey_life.inc by extract.py).
#pragma once
#include <strings.h>
#include <vector>
namespace oldc {
struct Rec { std::string site, user, pass, note; bool unread = false; };
static std::vector<Rec> recs; static std::string msg; static int saves = 0, dels = 0, failSave = 0; static const char* page = "";
namespace favilla {
  enum { RK_SITE_MAX = 199, RK_PW_FIELD_MAX = 128, RK_IDX_SITE = 64, RK_E_FORMAT = -7, RK_E_NVS = -8 };
  struct RkPass { int slot; uint8_t origin; uint32_t updated, created, policy; char site[RK_SITE_MAX + 1], user[RK_PW_FIELD_MAX + 1], pass[RK_PW_FIELD_MAX + 1], note[RK_PW_FIELD_MAX + 1]; };
  struct RkLabel { int slot; char site[RK_SITE_MAX + 1]; char user[RK_PW_FIELD_MAX + 1]; }; struct RkRow { int slot; };
  static int rk_pw_count(){ return (int)recs.size(); }
  static bool rk_pw_site(int i, char* o, size_t c, bool*, bool*){ snprintf(o, c, "%.64s", recs[i].site.c_str()); return !recs[i].unread; }
  static int rk_pw_label(int i, RkLabel* L){ L->slot = i; snprintf(L->site, sizeof L->site, "%s", recs[i].site.c_str()); snprintf(L->user, sizeof L->user, "%s", recs[i].user.c_str()); return 0; }
  static bool rk_pw_row(int i, RkRow* r){ r->slot = i; return true; } static int rk_pw_totp_slot(int){ return -1; }
  static int rk_pw_open(int i, RkPass* p){ memset(p, 0, sizeof *p); p->slot = i; snprintf(p->site, sizeof p->site, "%s", recs[i].site.c_str()); snprintf(p->user, sizeof p->user, "%s", recs[i].user.c_str());
    snprintf(p->pass, sizeof p->pass, "%s", recs[i].pass.c_str()); snprintf(p->note, sizeof p->note, "%s", recs[i].note.c_str()); return 0; }
  static int rk_pw_save(const RkPass* p, int* s){ if (failSave) return failSave; saves++; recs[p->slot] = {p->site, p->user, p->pass, p->note}; *s = p->slot; return 0; }
  static int rk_delete(int s){ dels++; recs[s] = {}; return 0; } static void rk_pw_wipe(RkPass* p){ memset(p, 0, sizeof *p); } static const char* rk_err_name(int){ return "x"; }
}
namespace pwgen { enum : uint32_t { POLICY_PENDING = 1 }; }
#define RK_PIN(x) (x)
#define heap_caps_malloc(n, c) malloc(n)
static const char PW_OLD_TAG[] = " (old)"; static uint8_t g_pwFields = 3; static uint32_t g_pwTypedCount = 0;
static void g0_window_batch_begin(){} static void g0_window_batch_end(){} static void pressArmSlots(int, int){} static const char* pwOpenErr(int){ return "err"; }
static void pkPageMsg(const char*, const char* h, const char*){ msg = h; } static bool totpYesNo(uint32_t& lp){ return btYesNo(lp); }
static void pwType(int, const favilla::RkLabel&, bool, uint32_t&){} static bool pwChange(int, const favilla::RkLabel&, uint32_t&){ return false; } static void pwShowCode(const favilla::RkLabel&, uint32_t&){}
static void pwShowNote(int, const favilla::RkLabel&, uint32_t&){ msg = "NOTE"; } static bool pwEditField(int, const favilla::RkLabel&, bool, uint32_t&){ return false; } static void pwRecovery(int, const favilla::RkLabel&, uint32_t&){}
static bool pwDeleteOne(const favilla::RkLabel&, uint32_t&){ msg = "DELETE"; return true; }
#include "old.h"
#undef RK_PIN
#undef heap_caps_malloc
// Opens MORE on the last record.
static bool more(std::vector<Rec> v, const char* keys, int fail = 0){
  recs = v; msg.clear(); saves = dels = 0; failSave = fail; g_script.clear(); for (const char* k = keys; *k; k++) g_script.push_back({*k, ""}); g_polls = 0;
  favilla::RkLabel L; favilla::rk_pw_label((int)recs.size() - 1, &L); uint32_t lp = 0; bool r = false;
  try { r = pwMore((int)recs.size() - 1, L, lp); } catch (ScriptOver&) {} return r; }
static void test(){
  const std::string N = "Kept by CHANGE PASSWORD until the site takes the new one.";
  const Rec A{"a.io", "me", "new", ""}, O{"a.io (old)", "me", "was", N}, X{"b.io", "me", "x", ""};
  CHECK(more({A, X, O}, "DEE") && msg == "Put back." && recs[0].pass == "was" && recs[2].site.empty(), "both there: the login gets the old password, the copy goes");
  CHECK(more({A, X, O}, "EE") && dels == 1 && recs[0].pass == "new" && recs[2].site.empty(), "both there: NEW ONE WORKS deletes the copy");
  // the bench case: the new login was deleted first
  CHECK(more({X, O}, "EE") && msg == "Put back." && !dels && saves == 1 && recs[1].site == "a.io" && recs[1].pass == "was" && recs[1].note.empty(), "the new login gone: the copy is the login again");
  more({X, O}, ""); save("old-menu"); more({X, O}, "E"); CHECK(has("Put it back?"), "it asks first"); save("old-put-back"); more({A, X, O}, ""); save("old-menu-both");
  CHECK(!more({X, O}, "EB") && !dels && !saves && recs[1].site == "a.io (old)", "CANCEL changes nothing");
  more({X, O}, "DE"); CHECK(msg == "NOTE", "the new login gone: the rows are PUT BACK, NOTE, DELETE");
  CHECK(more({X, O}, "DDE") && msg == "DELETE", "DELETE is still last");
  CHECK(!more({X, O}, "EE", -3) && msg == "Not put back." && recs[1].pass == "was" && recs[1].site == "a.io (old)", "a failed save leaves the copy");
  CHECK(more({{"a.io", "you", "z", ""}, O}, "EE") && recs[0].pass == "z" && recs[1].site == "a.io", "another username's login is not this one");
  Rec m = O; m.note = "my own note"; more({m}, "EE"); CHECK(recs[0].note == "my own note", "the owner's note stays");
  Rec u = X; u.unread = true; CHECK(!more({u, O}, "DEE") && msg == "Nothing was changed." && !saves && !dels, "a login that cannot be read: nothing is guessed");
  CHECK(!more({u, O}, "EE") && msg == "Nothing was changed." && !dels, "nor is the copy deleted");
  const std::string lng = std::string(190, 'l') + ".example"; Rec LL{lng, "me", "new", ""}, LO{lng.substr(0, 193) + " (old)", "me", "was", N};
  CHECK(more({LL, LO}, "DEE") && recs[0].pass == "was", "a very long name still finds its login");
}
}
