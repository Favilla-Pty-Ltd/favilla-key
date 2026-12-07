// dup_tidy.h - one login per site and username (11hl, issue #107; reworked 11hq,
// 2 Dec 2026, owner's ruling).
//
// The rule: a site plus a username is ONE login. A site's addresses fold to its
// savedName (google.com, accounts.google.com and myaccount.google.com are all
// "google.com"). 11hs: a login's other websites (site_also.h, added by the owner
// on the KEY) are its too: an entry named my.telstra.com.au is the same login as
// telstra.com when telstra.com lists my.telstra.com.au. The same site with a different
// username is a different account and stays. Passkeys and codes are not
// password entries and never come in.
//
// When one login is saved more than once, the NEWEST entry wins (the KEY lists
// newest first). The others are EXTRAS: the tidy keeps the password before the
// newest one as the login's old copy ("<site> (old)") and deletes the rest. No
// password is compared to decide this, so nothing has to be opened to count.
//
// An entry with no username belongs to the login on its site when that site has
// exactly one username; with two or more usernames on the site it is left alone.
// Old copies ("<site> (old)") and "New entry N" rows are never touched. Entries
// whose name or username is not read yet are UNKNOWN: counted, left out.
//
// findLogin() applies the same rule to a save: the login a new entry belongs to,
// so the KEY changes it instead of adding a second copy.
//
// Pure C++ (host-tested: tests/dup_tidy_test.cpp).
#pragma once
#include <stdint.h>
#include <string.h>
#include "login_qr.h"
#include "site_also.h"

namespace duptidy {

constexpr int MAXR = 400;   // favilla::RK_MAX
struct Row {
  const char* site;   // full name (nullptr or unknown: known = false)
  const char* user;
  bool known;         // name and username both known in full (not cut, not loading)
  const char* also = nullptr;   // 11hs: the login's other websites (space separated), nullptr or "" for none
};
struct Plan {
  int extras = 0, choices = 0, unknown = 0;   // choices: always 0 since 11hq (kept for the answer's layout)
  int nGroups = 0;              // logins saved more than once
  int16_t group[MAXR];          // row -> group, -1 none; the group's first row is its newest
  char name[MAXR][loginqr::LQ_NAME_MAX];   // savedName of each row it looked at
  char user[MAXR][130];         // username, lower case, or the one an empty username was matched to
};

inline bool isOld(const char* s){ static const char T[] = " (old)"; size_t n = strlen(s), t = sizeof T - 1; return n > t && !strcmp(s + n - t, T); }
inline bool isPending(const char* s){
  if(strncmp(s, "New entry ", 10)) return false;
  const char* p = s + 10; if(!*p) return false;
  for(; *p; p++) if(*p < '0' || *p > '9') return false;
  return true;
}
inline void lowerCopy(const char* in, char* out, size_t cap){ size_t n = 0; for(; in[n] && n + 1 < cap; n++) out[n] = loginqr::lower(in[n]); out[n] = 0; }

// Fills p (zeroed first). rows newest first, as the KEY lists them.
inline void plan(const Row* rows, int n, Plan& p){
  if(n > MAXR) n = MAXR;
  p.extras = p.choices = p.unknown = p.nGroups = 0;
  enum : uint8_t { SKIP = 0, IN = 1, AMBIG = 2 };
  uint8_t st[MAXR];
  for(int i = 0; i < n; i++){
    p.group[i] = -1; p.name[i][0] = 0; p.user[i][0] = 0; st[i] = SKIP;
    const Row& r = rows[i];
    if(r.known && r.site && (isOld(r.site) || isPending(r.site))) continue;   // never touched, not unknown either
    if(!r.known || !r.site || !r.user){ p.unknown++; continue; }
    loginqr::loginName(r.site, p.name[i], sizeof p.name[i]);
    if(!p.name[i][0]){ p.unknown++; continue; }
    lowerCopy(r.user, p.user[i], sizeof p.user[i]);
    st[i] = IN;
  }
  // An empty username takes the site's only username; with two or more it is left alone.
  for(int i = 0; i < n; i++){
    if(st[i] != IN || p.user[i][0]) continue;
    const char* only = nullptr; bool two = false;
    for(int j = 0; j < n; j++){
      if(j == i || st[j] != IN || !rows[j].user[0] || strcmp(p.name[j], p.name[i])) continue;
      if(!only) only = p.user[j]; else if(strcmp(only, p.user[j])) two = true;
    }
    if(two) st[i] = AMBIG;
    else if(only) snprintf(p.user[i], sizeof p.user[i], "%s", only);
  }
  // Groups: same name, same (matched) username. 11hs: or one row's name is a
  // registrable name the other lists among its websites.
  auto sameLogin = [&](int i, int j) -> bool {
    if(strcmp(p.user[j], p.user[i])) return false;
    if(!strcmp(p.name[j], p.name[i])) return true;
    return (rows[i].also && rows[i].also[0] && sitealso::ownsName(nullptr, rows[i].also, p.name[j]))
        || (rows[j].also && rows[j].also[0] && sitealso::ownsName(nullptr, rows[j].also, p.name[i]));
  };
  for(int i = 0; i < n; i++){
    if(st[i] != IN || p.group[i] >= 0) continue;
    int members = 1;
    for(int j = i + 1; j < n; j++) if(st[j] == IN && p.group[j] < 0 && sameLogin(i, j)) members++;
    if(members < 2) continue;
    const int g = p.nGroups++;
    p.group[i] = (int16_t)g;
    for(int j = i + 1; j < n; j++) if(st[j] == IN && p.group[j] < 0 && sameLogin(i, j)) p.group[j] = (int16_t)g;
    p.extras += members - 1;
  }
}

// Whether the kept entry should be renamed to the group's savedName: its site
// is a host (has a dot) that differs from the name, and no entry outside the
// group already has that name and username (ignoring case in the username).
inline bool renameTo(const Row* rows, int n, const Plan& p, int keep){
  const Row& k = rows[keep];
  const char* nm = p.name[keep];
  if(!strchr(k.site, '.') || !strcmp(k.site, nm)) return false;
  char k2[130]; lowerCopy(k.user, k2, sizeof k2);
  for(int j = 0; j < n; j++){
    if(j == keep || (p.group[j] >= 0 && p.group[j] == p.group[keep])) continue;
    if(!rows[j].site || !rows[j].user) continue;
    char u[130]; lowerCopy(rows[j].user, u, sizeof u);
    if(!strcmp(rows[j].site, nm) && !strcmp(u, k2)) return false;
  }
  return true;
}

// The login a save of (site, user) belongs to: the row index of the newest
// entry with the same savedName and username (ignoring case), or -1 for a new
// login. An empty username on either side matches when the site has exactly
// one username. Old copies, "New entry N" and unread rows never match.
inline int findLogin(const Row* rows, int n, const char* site, const char* user){
  if(!site || !*site) return -1;
  char nm[loginqr::LQ_NAME_MAX]; loginqr::loginName(site, nm, sizeof nm);
  if(!nm[0]) return -1;
  char u[130]; lowerCopy(user ? user : "", u, sizeof u);
  if(n > MAXR) n = MAXR;
  int exact = -1, emptyRow = -1; const char* only = nullptr; int onlyRow = -1; bool two = false;
  for(int i = 0; i < n; i++){
    const Row& r = rows[i];
    if(!r.known || !r.site || !r.user || isOld(r.site) || isPending(r.site)) continue;
    char rn[loginqr::LQ_NAME_MAX]; loginqr::loginName(r.site, rn, sizeof rn);
    if(strcmp(rn, nm) && !(r.also && r.also[0] && sitealso::ownsName(nullptr, r.also, nm))) continue;   // 11hs: or one of its websites
    char ru[130]; lowerCopy(r.user, ru, sizeof ru);
    if(!strcmp(ru, u)){ if(exact < 0) exact = i; continue; }
    if(!ru[0]){ if(emptyRow < 0) emptyRow = i; continue; }
    if(!only){ only = r.user; onlyRow = i; } else { char o2[130]; lowerCopy(only, o2, sizeof o2); if(strcmp(o2, ru)) two = true; }
  }
  if(exact >= 0) return exact;
  if(two) return -1;
  if(!u[0]) return onlyRow;                  // no username: the site's only one
  return only ? -1 : emptyRow;               // a username: an entry with none, when the site has no other
}

}  // namespace duptidy
