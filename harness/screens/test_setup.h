// First setup: "Is it genuine?" before "New or restore?". The check itself (camera, secure chip) is a stand-in.
#pragma once
static bool s_replied = true; static int s_checks = 0;
static bool runAttestFlow(bool firstRun){ s_checks++; g_opened += firstRun ? "check;" : "check-late;"; return s_replied; }
static void buzzerOK(){}
#include "setup.h"
static int s_choice = -9;
static void setupPages(){ s_choice = -9; obGenuine(); g_opened += "asked;"; s_choice = obNewOrRestore(); }
