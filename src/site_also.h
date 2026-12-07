// site_also.h - 11hs (2 Dec 2026, owner's ruling): one login, several websites.
//
// A password entry keeps its name (the site field) and, beside it, the other
// websites the same account signs in on ("also"): my.telstra.com.au on the
// telstra.com login. The owner adds one only on the KEY (a held ENTER): from
// the app (PW_ALSO, PW_MERGE) or from a sign-in on a close name (SAVE ADDRESS).
// Nothing is added by a list built into the KEY: what one company owns is the
// owner's call, seen on the KEY's screen.
//
// "also" travels as text: the websites separated by single spaces, each a host
// in lower case ("my.telstra.com.au signon.telstra.com.au"), at most MAXN of
// them and ALSO_MAX bytes in all. In the sealed record it is a trailing field
// after the record's dates (pk_records.cpp), so the G0 (its site tag, LABEL) and
// older records are unchanged, and it is in every backup.
//
// Pure C++ (host-tested: tests/site_also_test.cpp).
#pragma once
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "login_qr.h"

namespace sitealso {

constexpr size_t ALSO_MAX = 160;   // bytes of text, spaces included
constexpr int    MAXN     = 8;     // websites besides the name
constexpr size_t HOST_MAX = 100;

// A website as kept: the host only, lower case, no scheme, "www.", port or path.
// True when it is a host name with a dot (a-z 0-9 . -, 3..100 characters,
// labels not empty and not starting or ending with '-').
inline bool host(const char* in, char* out, size_t cap){
  if(!in || !out || cap < 2) return false;
  loginqr::norm(in, out, cap);
  const size_t n = strlen(out);
  if(n < 3 || n > HOST_MAX || !strchr(out, '.')) return false;
  char prev = '.';
  for(size_t i = 0; i < n; i++){
    const char c = out[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
    if(!ok) return false;
    if(c == '.' && (prev == '.' || prev == '-')) return false;
    if(c == '-' && prev == '.') return false;
    prev = c;
  }
  return prev != '.' && prev != '-';
}

// Calls f(name, len) for each website in also; stops early when f returns false.
template<typename F> inline void each(const char* also, F f){
  if(!also) return;
  const char* p = also;
  while(*p){
    while(*p == ' ') p++;
    const char* s = p;
    while(*p && *p != ' ') p++;
    if(p > s && !f(s, (size_t)(p - s))) return;
  }
}
inline int count(const char* also){ int n = 0; each(also, [&](const char*, size_t){ n++; return true; }); return n; }

// Whether also (or the name) already holds this website (as host() gives it).
inline bool has(const char* site, const char* also, const char* h){
  char a[loginqr::LQ_NAME_MAX];
  if(site){ loginqr::norm(site, a, sizeof a); if(!strcmp(a, h)) return true; }
  bool hit = false; const size_t hn = strlen(h);
  each(also, [&](const char* s, size_t n){ if(n == hn && !memcmp(s, h, n)){ hit = true; return false; } return true; });
  return hit;
}

// Adds a website. 1 added, 0 already there (the name or an extra), -1 not a
// website, -2 full (MAXN, or ALSO_MAX bytes).
inline int add(const char* site, char* also, size_t cap, const char* web){
  char h[HOST_MAX + 2];
  if(!host(web, h, sizeof h)) return -1;
  if(has(site, also, h)) return 0;
  const size_t cur = strlen(also), hn = strlen(h), need = cur + (cur ? 1 : 0) + hn;
  if(count(also) >= MAXN || need > ALSO_MAX || need + 1 > cap) return -2;
  if(cur) also[cur] = ' ';
  memcpy(also + cur + (cur ? 1 : 0), h, hn + 1);
  return 1;
}

// Removes a website. True if it was there.
inline bool remove(char* also, const char* web){
  char h[HOST_MAX + 2];
  if(!host(web, h, sizeof h)) return false;
  char out[ALSO_MAX + 1]; size_t o = 0; bool hit = false; const size_t hn = strlen(h);
  each(also, [&](const char* s, size_t n){
    if(n == hn && !memcmp(s, h, n)){ hit = true; return true; }
    if(o + (o ? 1 : 0) + n <= ALSO_MAX){ if(o) out[o++] = ' '; memcpy(out + o, s, n); o += n; }
    return true; });
  out[o] = 0;
  if(hit) memcpy(also, out, o + 1);
  return hit;
}

// The best siteMatch of a login (its name, then each extra) for a wanted site.
inline int bestMatch(const char* site, const char* also, const char* want){
  int best = site ? loginqr::siteMatch(site, want) : 0;
  each(also, [&](const char* s, size_t n){
    if(best >= 3 || n > HOST_MAX) return best < 3;
    char w[HOST_MAX + 2]; memcpy(w, s, n); w[n] = 0;
    int m = loginqr::siteMatch(w, want);
    if(m < 2){   // the owner said this website is the login's: its whole registrable domain is
      char x[loginqr::LQ_NAME_MAX], y[loginqr::LQ_NAME_MAX]; loginqr::savedName(w, x, sizeof x); loginqr::savedName(want, y, sizeof y);
      if(x[0] && strchr(x, '.') && !strcmp(x, y)) m = 2;
    }
    if(m > best) best = m;
    return true; });
  return best;
}

// Whether a site's registrable name is one of this login's (its name or an extra).
inline bool ownsName(const char* site, const char* also, const char* want){
  char wn[loginqr::LQ_NAME_MAX], x[loginqr::LQ_NAME_MAX];
  loginqr::savedName(want, wn, sizeof wn);
  if(!wn[0]) return false;
  if(site){ loginqr::savedName(site, x, sizeof x); if(!strcmp(x, wn)) return true; }
  bool hit = false;
  each(also, [&](const char* s, size_t n){
    if(n > HOST_MAX) return true;
    char w[HOST_MAX + 2]; memcpy(w, s, n); w[n] = 0;
    loginqr::savedName(w, x, sizeof x);
    if(!strcmp(x, wn)){ hit = true; return false; }
    return true; });
  return hit;
}

// Every website of b (its name and its extras) added to a's extras, except
// what a already covers (its name's registrable domain, or an extra's).
// Returns how many were added; stops when a is full.
inline int merge(const char* aSite, char* aAlso, size_t cap, const char* bSite, const char* bAlso){
  int n = 0; bool full = false;
  auto one = [&](const char* w){
    char h[HOST_MAX + 2];
    if(full || !host(w, h, sizeof h) || ownsName(aSite, aAlso, h)) return;
    const int r = add(aSite, aAlso, cap, h);
    if(r == 1) n++; else if(r == -2) full = true;
  };
  if(bSite) one(bSite);
  each(bAlso, [&](const char* s, size_t l){
    if(l > HOST_MAX) return true;
    char w[HOST_MAX + 2]; memcpy(w, s, l); w[l] = 0;
    one(w);
    return !full; });
  return n;
}

// Checks the text as it comes from a record or the app: every website valid,
// no repeats, at most MAXN and ALSO_MAX bytes. An empty text is fine.
inline bool valid(const char* also){
  if(!also) return true;
  const size_t n = strlen(also);
  if(n > ALSO_MAX) return false;
  if(n && (also[0] == ' ' || also[n - 1] == ' ' || strstr(also, "  "))) return false;
  char copy[ALSO_MAX + 1]; copy[0] = 0; bool ok = true;
  each(also, [&](const char* s, size_t l){
    char w[HOST_MAX + 2], h[HOST_MAX + 2];
    if(l > HOST_MAX){ ok = false; return false; }
    memcpy(w, s, l); w[l] = 0;
    if(!host(w, h, sizeof h) || strcmp(h, w)){ ok = false; return false; }
    if(add(nullptr, copy, sizeof copy, w) != 1){ ok = false; return false; }
    return true; });
  return ok;
}

}  // namespace sitealso
