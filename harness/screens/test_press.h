// A pretend U375 signer around the firmware's own "Press ENTER" page (press.h, copied out of src/key/press.inc).
#pragma once
enum G0PressKind : uint8_t { G0_PR_BTC = 1, G0_PR_MSG, G0_PR_NOSTR, G0_PR_PKSIGN, G0_PR_PKNEW, G0_PR_OPEN, G0_PR_FOLDER, G0_PR_MODE };
struct G0PressItem { uint8_t kind; uint8_t item[32]; };
static bool r_arm = true, r_feels = true; static int r_armed = 0, r_cancels = 0;   // does the signer take the list, and does it feel ENTER
static bool g0_press_arm(const G0PressItem*, int n){ if (!r_arm) return false; r_armed = n; return true; }
static bool g0_press_wait(uint32_t){ return r_armed > 0 && r_feels; }
static void g0_press_cancel(){ r_armed = 0; r_cancels++; }
static unsigned long lastActivity = 0; static void bgSpinnerStart(uint16_t){}
static bool g_pressAsking = false; static bool r_otherTask = false; static int r_loopTask = 0;
#define g_loopTaskHandle ((void*)&r_loopTask)
#define xTaskGetCurrentTaskHandle() (r_otherTask ? nullptr : (void*)&r_loopTask)
#include "press.h"
#undef g_loopTaskHandle
#undef xTaskGetCurrentTaskHandle
