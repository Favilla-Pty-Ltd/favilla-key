// The moving wait pages (src/work_page.inc) and the page before a restart (src/key/sleep.inc), as the KEY draws them. The
// task that moves them is not run here: a page is looked at as it goes up, with its bar where the test puts it.
#pragma once
#define portMAX_DELAY 0
#define pdMS_TO_TICKS(x) (x)
typedef void* SemaphoreHandle_t; typedef void* TaskHandle_t; typedef int StaticSemaphore_t;
static void* xSemaphoreCreateMutexStatic(StaticSemaphore_t* b){ return b; } static void xSemaphoreTake(void*, int){} static void xSemaphoreGive(void*){}
static void vTaskDelay(int){} static void vTaskDelete(void*){} static void xTaskCreatePinnedToCore(void (*)(void*), const char*, int, void*, int, void**, int){}
struct PinMarkState { float lockP, flashP; uint8_t alpha; bool fail; int xoff; };
static int g_ebMarkOX = 96, g_ebMarkOY = 32; static void ebMarkDraw(const PinMarkState&){}
static const uint16_t EB_NOISE[8] = { 0x18E3, 0x2124, 0x2965, 0x4A04, 0x4A04, 0x7AE5, 0x5204, 0x7AE5 };
struct Tft { void fillRect(int, int, int, int, uint16_t){} void startWrite(){} void endWrite(){} void setAddrWindow(int, int, int, int){} void pushPixels(uint16_t*, int){} };
static Tft tft; static uint32_t g_dispPages = 0;
#ifndef DISP_UNLOCK
#define DISP_UNLOCK() do{}while(0)
#endif
#define TFT_BL_PIN 0
using std::min; static int blTargetDuty(){ return 0; } static void ledcWrite(int, int){} static void buzzerOK();
#define SCANBAR_HOST
#include "scan_bar.h"
#include "work_page.inc"
struct HapticOff { bool ok = false; void play(int){} }; static HapticOff haptic; enum { HAPTIC_FX_CLICK };
#include "work.h"
