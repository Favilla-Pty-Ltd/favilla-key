// First setup: "Is it genuine?" before "New or restore?". The check itself (camera, secure chip) is a stand-in.
#pragma once
static bool s_replied = true; static int s_checks = 0;
static bool runAttestFlow(){ s_checks++; g_opened += "check;"; return s_replied; }
static void buzzerOK(){}
#define VERIFY_SHOW_MS 100
static volatile bool g_blFadeOutBusy = false; static int s_fades = 0; static void blHandoffFadeOut(){ s_fades++; for (int i = 0; i < 15; i++) { g_now += 10; btn2.poll(); btn4.poll(); } }
#define VERIFY_HOLD_MS 850
struct HoldBar { const char* action; uint16_t col; int lastFill; bool lastHeld; uint32_t shownAt, heldAt, heldMs, fulls, pushes, heldPushes; };
#include "setup.h"
// Hold ENTER and BACK for ms on a PIN screen: what pinVerifyChord answers, and whether the check opened.
static bool holdBoth(unsigned long ms){
  g_opened.clear(); s_fades = 0; spr.words.clear(); shot("before"); btn2.stable = btn4.stable = 0; g_letGoAt = g_now + ms; bool ran = false;
  while (!ran && (btn2.stable == 0 || btn4.stable == 0)) { ran = pinVerifyChord(); btn2.poll(); btn4.poll(); g_now += 5; }
  if (!ran) ran = pinVerifyChord();
  btn2.stable = btn4.stable = 1; g_letGoAt = 0; return ran;
}
static int s_choice = -9;
static void setupPages(){ s_choice = -9; obGenuine(); g_opened += "asked;"; s_choice = obNewOrRestore(); }
