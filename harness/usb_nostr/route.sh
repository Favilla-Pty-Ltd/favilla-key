#!/bin/sh
# A phone and a browser at once (11jm): each gets its own replies and drops, never the other's. The outbox is the
# firmware's own, cut out of src/key/bunker.inc. sh harness/usb_nostr/route.sh
set -e
R="$(cd "$(dirname "$0")/../.." && pwd)"; W="$(mktemp -d)"
python3 - "$R/src/key/bunker.inc" > "$W/cut.h" <<'P'
import sys
s=open(sys.argv[1]).read()
def cut(a,b): i=s.index(a); return s[i:s.index(b,i)]
print(cut('#define BTB_OUT_MAX 8','static portMUX_TYPE g_btbInitMux')); print(cut('static void btbExpireLocked(){','void sendNip46Response(')); print(cut('size_t btbBuild(','volatile uint32_t g_btbHanded')); print('uint32_t g_btbHanded=0;'); print(cut('void btbCommit(','// BUNKER_INFO 0xBA'))
P
cat > "$W/t.cpp" <<'C'
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
typedef int* SemaphoreHandle_t; static int mx; 
#define portMAX_DELAY 0
#define MALLOC_CAP_SPIRAM 0
#define MALLOC_CAP_8BIT 0
#define heap_caps_malloc(n,c) malloc(n)
#define LOG_NIP46(...) ((void)0)
static void xSemaphoreTake(int*, int){} static void xSemaphoreGive(int*){} static uint32_t now_ = 1; static uint32_t millis(){ return now_++; }
struct String : std::string { using std::string::string; String(const std::string& s) : std::string(s) {} };
static bool btbInit(); static bool btbBusy(){ return false; }
#include "cut.h"
static bool btbInit(){ g_btbMx = &mx; return true; }
#define T(c, w) do { if (!(c)) { printf("FAIL %s\n", w); return 1; } } while (0)
static std::string got(bool usb, int* n, int* drops){ static uint8_t b[40000]; char* t[8]; size_t l = btbBuild(b, sizeof b, t, usb); btbCommit(t); *n = b[1]; *drops = 0; std::string s; size_t o = 2; for (int i = 0; i < b[1]; i++) { size_t k = b[o] | b[o + 1] << 8; s.append((char*)b + o + 2, k); s += ';'; o += 2 + k; } if (b[0] & 2) { *drops = b[o]; o += 1 + 9 * b[o]; } if (o != l) abort(); return s; }
int main(){
  btbInit(); const std::string web(64, 'a'), phone(64, 'b'); int n, d;
  btbUsbClient(web.c_str()); btbUsbClient(web.c_str()); T(g_btbUsbN == 1 && btbIsUsb(web.c_str()) && !btbIsUsb(phone.c_str()) && !btbIsUsb(nullptr) && !btbIsUsb("zz"), "who came by the cable");
  btbOutAdd(String("P1"), phone.c_str()); btbOutAdd(String("W1"), web.c_str()); btbOutAdd(String("SCORE")); btbOutAdd(String("W2"), web.c_str());
  g_btbCurUsb = true; btbNoteDropId("0102030405060708", 2); g_btbCurUsb = false; btbNoteDropId("1112131415161718", 3); btbNoteDropId("2122232425262728", 1);
  T(btbWaiting() == 2, "the phone is told of its own only");
  T(got(true, &n, &d) == "W1;W2;" && n == 2 && d == 1, "the browser: its two, and its drop"); T(got(true, &n, &d).empty() && d == 0, "once");
  T(got(false, &n, &d) == "P1;SCORE;" && d == 2, "the phone: its own, a score, and its drops"); T(btbWaiting() == 0 && g_btbDropN == 0, "nothing left");
  for (int i = 0; i < 20; i++) { char h[65]; snprintf(h, 65, "%064d", 0); h[0] = 'c'; h[1] = "0123456789abcdef"[i & 15]; h[2] = (char)('0' + i / 16); btbUsbClient(h); } T(g_btbUsbN == 16 && !btbIsUsb(web.c_str()), "16 places, the oldest goes");
  puts("phone and browser: each its own"); return 0; }
C
${CXX:-g++} -std=c++17 -g -fsanitize=address,undefined -Wall -Wno-unused-function -I"$W" -o "$W/t" "$W/t.cpp"; "$W/t"; rm -rf "$W"
