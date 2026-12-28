// curve.cpp - see curve.h.
#include "curve.h"
#include "fav_wipe.h"
#include <string.h>
#include <atomic>
extern "C" {
#include "../g0/lib/secp256k1/include/secp256k1.h"
#include "../g0/lib/secp256k1/include/secp256k1_preallocated.h"
#include "../g0/lib/secp256k1/include/secp256k1_ecdh.h"
#include "../g0/lib/secp256k1/include/secp256k1_extrakeys.h"
#include "../g0/lib/secp256k1/include/secp256k1_schnorrsig.h"
}
#ifdef ESP_PLATFORM
#include <Arduino.h>
#include <esp_random.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <esp_heap_caps.h>
#include <esp_cpu.h>
static void blind_bytes(uint8_t* b, size_t n) { esp_fill_random(b, n); }
static void wait_a_moment() { vTaskDelay(1); }
#else
#include <stdlib.h>
static void blind_bytes(uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }   // host tests only
static void wait_a_moment() {}
#endif

// One context for the whole chip, in static internal RAM (never PSRAM: it holds
// the blinding value). It is made and blinded once, by whichever task asks
// first, and only read after that, so tasks can share it.
alignas(16) static uint8_t s_mem[512];
static secp256k1_context* s_ctx = nullptr;
static std::atomic<int> s_state{0};   // 0 not made, 1 being made, 2 ready
static const secp256k1_context* ctx() {
  while (s_state.load(std::memory_order_acquire) != 2) {
    int none = 0;
    if (s_state.compare_exchange_strong(none, 1)) {
      if (secp256k1_context_preallocated_size(SECP256K1_CONTEXT_NONE) > sizeof s_mem) abort();   // a library change: found on the first test, never in the field
      s_ctx = secp256k1_context_preallocated_create(s_mem, SECP256K1_CONTEXT_NONE);
      uint8_t seed[32]; blind_bytes(seed, sizeof seed);
      const int ok = secp256k1_context_randomize(s_ctx, seed);
      fav_wipe(seed, sizeof seed);
      if (!ok) abort();
      s_state.store(2, std::memory_order_release);
    } else wait_a_moment();
  }
  return s_ctx;
}

// ---- stack room ----
// Stack a call takes in the library (the KEY's compiler, -fstack-usage, 25 Dec 2026):
// ECDH 2.1 KB, the public checks 4.7 KB. Several tasks here have 7 to 10 KB in all,
// and on-chip RAM can be down to a 6 KB block with Wi-Fi up. So: with room to spare
// the call runs where it is; without, it runs in a task made for that one call, whose
// stack is given back straight after. A secret's stack is on-chip RAM and is wiped; a
// public check uses PSRAM. No memory: refused, with a line in the log.
#ifdef ESP_PLATFORM
static const size_t NEED_SECRET = 2304 + 512, STACK_SECRET = 3584;   // + 512: interrupts; the task adds its own frame
static const size_t NEED_PUBLIC = 4864 + 512, STACK_PUBLIC = 8192;
template <class F> struct CurveJob { F* f; bool ok; SemaphoreHandle_t done; };
template <class F> static void curveTask(void* p) {
  auto* j = (CurveJob<F>*)p;
  j->ok = (*j->f)();
  xSemaphoreGive(j->done);
  for (;;) vTaskSuspend(nullptr);   // the caller deletes this task
}
template <class F> static bool with_room(bool secret, F f) {
  const size_t left = (size_t)((uint8_t*)esp_cpu_get_sp() - (uint8_t*)pxTaskGetStackStart(nullptr));
  static bool said[2] = { false, false };   // one line each, the first time: what the bench needs to see
  const bool here = left >= (secret ? NEED_SECRET : NEED_PUBLIC);
  if (!said[secret]) { said[secret] = true; Serial.printf("[CURVE] %s in task %s: %u bytes of stack left, %s\n", secret ? "ECDH" : "check", pcTaskGetName(nullptr), (unsigned)left, here ? "runs here" : "runs on a stack of its own"); }
  if (here) return f();
  const size_t size = secret ? STACK_SECRET : STACK_PUBLIC;
  const uint32_t onchip = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
  uint8_t* st = nullptr;
  if (!secret) st = (uint8_t*)heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!st) st = (uint8_t*)heap_caps_malloc(size, onchip);
  StaticTask_t* tcb = (StaticTask_t*)heap_caps_malloc(sizeof(StaticTask_t), onchip);
  StaticSemaphore_t sb; SemaphoreHandle_t done = xSemaphoreCreateBinaryStatic(&sb);
  CurveJob<F> job{&f, false, done};
  bool ok = false;
  if (st && tcb) {
    // On the caller's own core: once the caller runs again, this task cannot be running,
    // so deleting it is immediate and its memory is free to give back.
    TaskHandle_t h = xTaskCreateStaticPinnedToCore(curveTask<F>, "curve", size, &job, uxTaskPriorityGet(nullptr), (StackType_t*)st, tcb, xPortGetCoreID());
    if (h) {
      xSemaphoreTake(done, portMAX_DELAY);
      while (eTaskGetState(h) != eSuspended) vTaskDelay(1);
      vTaskDelete(h);
      ok = job.ok;
    }
  } else Serial.printf("[CURVE] no memory for a %u byte stack: refused | internal free %u largest %u\n", (unsigned)size,
                       (unsigned)heap_caps_get_free_size(onchip), (unsigned)heap_caps_get_largest_free_block(onchip));
  vSemaphoreDelete(done);
  if (st) { if (secret) fav_wipe(st, size); heap_caps_free(st); }
  if (tcb) heap_caps_free(tcb);
  return ok;
}
#else
template <class F> static bool with_room(bool, F f) { return f(); }
#endif

static bool out33(const secp256k1_pubkey* P, uint8_t o[33]) {
  size_t n = 33;
  return secp256k1_ec_pubkey_serialize(ctx(), o, &n, P, SECP256K1_EC_COMPRESSED) == 1 && n == 33;
}
static bool in33(secp256k1_pubkey* P, const uint8_t i[33]) { return secp256k1_ec_pubkey_parse(ctx(), P, i, 33) == 1; }

bool curve_pub33(const uint8_t priv32[32], uint8_t pub33[33]) {
  secp256k1_pubkey P;
  if (secp256k1_ec_pubkey_create(ctx(), &P, priv32) == 1 && out33(&P, pub33)) return true;
  memset(pub33, 0, 33); return false;
}

bool curve_xonly_key(uint8_t priv32[32], uint8_t pub32[32]) {
  uint8_t c[33];
  if (!curve_pub33(priv32, c) || (c[0] == 0x03 && secp256k1_ec_seckey_negate(ctx(), priv32) != 1)) { memset(pub32, 0, 32); return false; }
  memcpy(pub32, c + 1, 32);
  return true;
}

bool curve_xonly_pub(const uint8_t priv32[32], uint8_t pub32[32]) {
  uint8_t c[33];
  if (!curve_pub33(priv32, c)) { memset(pub32, 0, 32); return false; }
  memcpy(pub32, c + 1, 32);
  return true;
}

static int take_x(unsigned char* out, const unsigned char* x32, const unsigned char*, void*) { memcpy(out, x32, 32); return 1; }
bool curve_ecdh_x(const uint8_t priv32[32], const uint8_t peer32[32], uint8_t shared32[32]) {
  uint8_t c[33]; c[0] = 0x02; memcpy(c + 1, peer32, 32);
  secp256k1_pubkey P;
  if (in33(&P, c) && with_room(true, [&] { return secp256k1_ecdh(ctx(), shared32, &P, priv32, take_x, nullptr) == 1; })) return true;
  fav_wipe(shared32, 32); return false;
}

bool curve_priv_add(uint8_t key32[32], const uint8_t tweak32[32]) {
  if (secp256k1_ec_seckey_tweak_add(ctx(), key32, tweak32) == 1) return true;
  fav_wipe(key32, 32); return false;
}

bool curve_schnorr_sign(const uint8_t priv32[32], const uint8_t pub32[32], const uint8_t msg32[32], const uint8_t aux32[32], uint8_t sig64[64]) {
  secp256k1_keypair kp; secp256k1_xonly_pubkey X;
  const bool ok = secp256k1_keypair_create(ctx(), &kp, priv32) == 1 &&
                  secp256k1_schnorrsig_sign32(ctx(), sig64, msg32, &kp, aux32) == 1 &&
                  secp256k1_xonly_pubkey_parse(ctx(), &X, pub32) == 1 &&
                  with_room(false, [&] { return secp256k1_schnorrsig_verify(ctx(), sig64, msg32, 32, &X) == 1; });
  fav_wipe(&kp, sizeof kp);
  if (!ok) memset(sig64, 0, 64);
  return ok;
}

bool curve_pub33_ok(const uint8_t pub33[33]) { secp256k1_pubkey P; return in33(&P, pub33); }

bool curve_pub_add(const uint8_t i33[33], const uint8_t tweak32[32], uint8_t o33[33]) {
  secp256k1_pubkey P;
  if (in33(&P, i33) && with_room(false, [&] { return secp256k1_ec_pubkey_tweak_add(ctx(), &P, tweak32) == 1; }) && out33(&P, o33)) return true;
  memset(o33, 0, 33); return false;
}

bool curve_schnorr_verify(const uint8_t pub32[32], const uint8_t msg32[32], const uint8_t sig64[64]) {
  secp256k1_xonly_pubkey X;
  return secp256k1_xonly_pubkey_parse(ctx(), &X, pub32) == 1 &&
         with_room(false, [&] { return secp256k1_schnorrsig_verify(ctx(), sig64, msg32, 32, &X) == 1; });
}

bool curve_ecdsa_verify(const uint8_t pub33[33], const uint8_t msg32[32], const uint8_t r32[32], const uint8_t s32[32]) {
  uint8_t c[64]; memcpy(c, r32, 32); memcpy(c + 32, s32, 32);
  secp256k1_pubkey P; secp256k1_ecdsa_signature S;
  if (!in33(&P, pub33) || secp256k1_ecdsa_signature_parse_compact(ctx(), &S, c) != 1) return false;
  secp256k1_ecdsa_signature_normalize(ctx(), &S, &S);   // the library verifies low s only
  return with_room(false, [&] { return secp256k1_ecdsa_verify(ctx(), &S, msg32, &P) == 1; });
}
