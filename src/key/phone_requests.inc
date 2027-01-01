// key/phone_requests.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The state of a signing request from the phone, motion lock settings, stored slots.

// ── iOS signing ────────────────────────────────────────────────────────────
static volatile bool iosSignPending=false, iosSignApproved=false, iosSignRejected=false;
// When a manual approval is signed but the PWA has stopped polling (phone
// slept, page closed, or its poll deadline passed while the user was still
// reading a long note on-device), the approved result would previously sit
// unconsumed with iosSignPending=true FOREVER — every later /api/sign got 409
// "Pending" until reboot. Timestamp set on approve; main loop clears stale
// state after 15 min (comfortably beyond the PWA's own 10-min poll window).
static volatile unsigned long iosSignApprovedAt=0;
static char iosSignId[37]={0};
static char iosPreEventId[65]={0}; // pre-computed event id from PWA
static char* iosSignEvent = nullptr;   // EVENT_JSON_SZ — PSRAM, ps_malloc at boot (was 2KB static; truncated long notes)
// Raw 64-byte signature as hex (128 chars + null). Populated by
// signNostrEvent. Separate from the full re-serialized event because
// the latter truncates for events > MAX_JSON_SIZE (e.g. kind-3 follow
// lists with many tags). The PWA reads this and assembles the final
// signed event itself.
static char iosSignSigHex[129]={0};
static StaticSemaphore_t signMutexBuf, i2cMutexBuf;
static SemaphoreHandle_t signMutex=NULL, i2cMutex=NULL;
#define SIGN_LOCK()   do{if(signMutex)xSemaphoreTake(signMutex,portMAX_DELAY);}while(0)
#define SIGN_UNLOCK() do{if(signMutex)xSemaphoreGive(signMutex);}while(0)
// i2cMutex is RECURSIVE: the SE051 driver now self-locks every APDU exchange
// (se_set_bus_lock), and several call sites ALSO wrap SE calls in I2C_LOCK().
// A non-recursive mutex would deadlock when the same task takes it twice; a
// recursive one lets the same task re-enter safely (each take needs a give).
// 11k (9 Nov 2026): the main I2C bus died twice with the G0 in Stop mode (every
// device silent, the 9-pulse clear useless; with the G0 kept awake, 11j, it
// did not happen). In Stop the G0's I2C block wakes on any START on the bus
// and stretches SCL while its clock comes up; a frame for ANOTHER device
// (the gauge, the accelerometer) arriving in that state is what we think
// wedged it. So: every bus user wakes the G0 first, with a frame addressed to
// it (the one wake the G0 is designed for), through the lock macros below.
static volatile bool g_i2cWaking = false;
static volatile bool g_g0QuietWoke = false;   // 11cq: a dark-time bus user woke the G0 just for its own frame
static inline void i2cWakeG0First(){
  if(g_i2cWaking || !g0_is_asleep()) return;
  g_i2cWaking = true; g0_wake_quiet(); g_i2cWaking = false;   // 11cf: counted, not logged (g0DimSleepTick puts it back)
  if(dimActive) g_g0QuietWoke = true;
}
// 11cq (dark census 22 Nov, Wi-Fi: Signer "Stop 71%", 686 wakes in 8 min 40 s):
// the accelerometer drain (1 a second) and the gauge read woke the G0, and it
// went back to Stop only on the next g0DimSleepTick, up to 200 ms later on the
// Battery page. Now the bus user that woke it puts it back as it lets go of
// the bus, if nothing used the G0 meanwhile. Only on the OUTERMOST release:
// putting the G0 to sleep while this task still holds the bus for another
// device is the Stop-mode wedge 11k guards against.
static inline void i2cUnlock(){
  if(i2cMutex) xSemaphoreGiveRecursive(i2cMutex);
  if(g_g0QuietWoke && dimActive && (!i2cMutex || xSemaphoreGetMutexHolder(i2cMutex) != xTaskGetCurrentTaskHandle())){
    g_g0QuietWoke = false;
#if FAVILLA_G0_STOP_ON_DIM
    g0_resleep_if_untouched();
#endif
  }
}
#define I2C_LOCK()    do{if(i2cMutex)xSemaphoreTakeRecursive(i2cMutex,portMAX_DELAY); i2cWakeG0First();}while(0)
#define I2C_UNLOCK()  i2cUnlock()
// 20 Oct 2026: for the main loop's per-tick sensor reads (accelerometer,
// gauge). A G0 operation holds the bus for 0.5-0.8 s; blocking the UI loop
// on it is what froze the screen during PWA/bunker crypto. Skip the read
// instead. Returns false if the bus is busy.
static inline bool i2cTryLock(uint32_t ms){
  if(i2cMutex && xSemaphoreTakeRecursive(i2cMutex, pdMS_TO_TICKS(ms)) != pdTRUE) return false;
  i2cWakeG0First();   // 11k
  return true;
}
#define I2C_TRYLOCK(ms) i2cTryLock(ms)

// ── Boot-time I2C bus scanner (diagnostic) ──────────────────────────────────
// Lists every device that ACKs on the main bus (SDA=6/SCL=5), then probes the
// BMA400's two possible addresses 10x each. The hit rate is the tell:
//   10/10 -> present & solid    0/10 -> fully open joint / dead / unpowered
//   1..9/10 -> INTERMITTENT (cracked LGA joint) — a reflow would very likely fix it
// Set I2C_BOOT_SCAN 0 to remove from production builds.
#ifndef I2C_BOOT_SCAN
#define I2C_BOOT_SCAN 1
#endif
#if I2C_BOOT_SCAN
static void i2cBusScan(){
  I2C_LOCK();
  LOG_BOOT("[I2CSCAN] main bus (SDA=6 SCL=5):\n");
  int found=0;
  for(uint8_t a=0x08; a<=0x77; a++){
    Wire.beginTransmission(a);
    if(Wire.endTransmission()==0){
      const char* name="?";
      switch(a){
        case 0x14: case 0x15: name="BMA400 (accel)"; break;
        case 0x20: name="TCA9554"; break;
        case 0x36: name="MAX17048 (batt)"; break;
        case 0x40: name="INA232 (batt V/I)"; break;
        case 0x18: case 0x19: name="LIS2DW12 (accel)"; break;
        case 0x5A: name="DRV2605L (haptic)"; break;
      }
      LOG_BOOT("[I2CSCAN]   0x%02X ACK  %s\n", a, name);
      found++;
    }
    // 10h: no 1 ms pause per address (112 ms a boot); an empty address NACKs at once
  }
  // 10h (Josh, 9 Nov 2026: "BMA400 is gone, we only use LIS2DW12"): the
  // 20-try BMA400 joint check is gone with it (about 60 ms a boot).
  LOG_BOOT("[I2CSCAN] %d device(s) total\n", found);
  I2C_UNLOCK();
}
#endif

// ── BMA400 accelerometer (Stage 1 bring-up) ────────────────────────────────
// Included here (not at top of file) because bma400.h uses the I2C_LOCK/
// I2C_UNLOCK macros defined directly above. Main I2C bus (Wire, SDA6/SCL5).
// KeyV4 (Sep 2026): -DFAVILLA_BOARD_V4 selects the LIS2DW12 (0x18) in place
// of the BMA400 (0x14) and the INA232 (0x40) in place of the MAX17048 (0x36).
// Both drivers present the same surface, so everything below is board-blind.
#ifdef FAVILLA_BOARD_V4
#include "lis2dw12.h"
#include "ina232.h"
using AccelDrv = LIS2DW12;
INA232 ina;
static int g_inaFails = 0; static uint32_t g_inaRetryAt = 0;   // 11h
#endif
// 11cf (power, 21 Nov 2026): the battery monitor's mode follows the screen.
// Dark: it converts only when battRead() asks (once every 30 s), standby in
// between (TI: 300 uA continuous, 2.2 uA standby). The Battery page sets its
// own mode (it measures the dark floor with a long average), so it is left
// alone while that page is open.
static bool g_battPgOpen = false;
static uint32_t g_battPgOpenedMs = 0;   // 11cf: the Battery page's "Used here" duration
volatile bool g_wakeRepaint = false;   // 11cf: set on a dark-to-lit wake; the loop repaints the footer at once
static void inaDarkMode(bool dark){
#ifdef FAVILLA_BOARD_V4
  if(g_battPgOpen || !ina.ok) return;
  ina.setMode(dark ? INA232_CONFIG_TRIGGER : INA232_CONFIG_RUN);
#else
  (void)dark;
#endif
}
// 11ki (1 Jan 2027, bench: a passkey prompt slow to come up): is another task in the middle of something on the bus? The
// signer's work holds it for up to 2 s, and whoever waits for it on the main loop holds the screen back as long.
static inline bool i2cBusyElsewhere(){ TaskHandle_t h = i2cMutex ? xSemaphoreGetMutexHolder(i2cMutex) : nullptr; return h && h != xTaskGetCurrentTaskHandle(); }
static bool g_wakeBusLater = false;   // the screen woke for a prompt; the sensors' own wake is still to do (wakeBusTick)
static void wakeBusTick(){
#ifdef FAVILLA_BOARD_V4
  if(!g_wakeBusLater || dimActive || i2cBusyElsewhere()) return;
  g_wakeBusLater = false; accel.batchEnd(); inaDarkMode(false);
#endif
}
// 11cf: the dark census (filled in by darkCensusBegin/End, near the power-management code)
struct DkLock { char n[16]; int64_t us; };
struct DarkCensus {
  bool on = false, ready = false;
  uint32_t t0 = 0, t1 = 0;
  double mASum = 0; uint32_t mAN = 0;
  uint32_t g0Stop0 = 0, g0Stop1 = 0, g0Wk0 = 0, g0Wk1 = 0, g0Rs0 = 0, g0Rs1 = 0;
  uint32_t acD0 = 0, acD1 = 0, acS0 = 0, acS1 = 0, acO0 = 0, acO1 = 0;
  bool pm = false;                                    // the light-sleep numbers below are valid
  uint32_t naps = 0; double sleptS = 0;
  char wk[2][12]; uint32_t wkN[2] = {0, 0};
  DkLock top[3]; int nTop = 0;
  char busy[2][16]; float busyPct[2] = {0, 0}; int nBusy = 0;
  char tmr[2][22]; uint32_t tmrN[2] = {0, 0}; int nTmr = 0;   // 11cn: the timers that fired most
};
static DarkCensus g_dk;
void darkCensusBegin(); void darkCensusEnd();
#ifdef FAVILLA_BOARD_V4
// 11h: the I2C bus clear from the boot-time SE recovery, for any stuck device
// on the main bus (SDA 6, SCL 5). Caller holds I2C_LOCK.
static void i2cBusClear(){
  Wire.end();
  // 11j: who is holding the bus? With the driver off and both lines released,
  // SCL low = a slave stretching the clock (the G0 in its Stop-mode wake is the
  // one device here that can), SDA low = a slave stuck mid-byte (the 9 pulses
  // below free that), both high = the ESP32's own driver was the problem.
  pinMode(5, INPUT_PULLUP); pinMode(6, INPUT_PULLUP); delayMicroseconds(20);
  const int sclBefore = digitalRead(5), sdaBefore = digitalRead(6);
  pinMode(5, OUTPUT_OPEN_DRAIN); pinMode(6, INPUT_PULLUP);
  for(int i = 0; i < 9; i++){ digitalWrite(5, LOW); delayMicroseconds(5); digitalWrite(5, HIGH); delayMicroseconds(5); }
  pinMode(6, OUTPUT_OPEN_DRAIN); digitalWrite(6, LOW); delayMicroseconds(5); digitalWrite(5, HIGH); delayMicroseconds(5); digitalWrite(6, HIGH);   // STOP
  pinMode(5, INPUT_PULLUP); delayMicroseconds(20);
  Serial.printf("[I2C] bus clear: before SCL=%d SDA=%d, after SCL=%d SDA=%d (1 = released)%s\n", sclBefore, sdaBefore, digitalRead(5), digitalRead(6),
                !sclBefore ? " - SCL held low by a device: only that device finishing or a power cycle frees it" : "");
  Wire.begin(6,5); Wire.setClock(100000); Wire.setTimeOut(1500);
  delay(20);
}
#else
#include "bma400.h"
using AccelDrv = BMA400;
#endif
AccelDrv accel;   // satisfies the `extern ... accel;` declared in the header

// ── Motion auto-lock: persistence ──────────────────────────────────────────
// Settings live in the "motionlock" NVS namespace. loadMotionLock() runs at
// boot; the device/PWA settings UI calls saveMotionLock() when changed.
// The actual lock ACTION (key-cache clear, seed zeroise) is done inline in
// loop() where the Wallet struct is fully visible — see the motion tick hook.
bool g_lockChordOn = true;   // 11bz: ENTER + SCROLL DOWN together lock (11ca: instant) the KEY (Settings > Security > Lock shortcut)
void loadMotionLock(){
  Preferences p; p.begin("motionlock", true, NVSPART_SEC);
  g_lockChordOn = p.getBool("chord", true);   // 11bz
  accel.featureEnabled = p.getBool("en", false);
  accel.armDelayMs     = p.getUInt("delay", 120000);  // 2 min default
  accel.sensitivity    = (uint8_t)p.getInt("sens", 5); // 0–10, default 5
  p.end();
  accel.applySensitivity();   // derive motionThresh from sensitivity
}
void saveLockChord(){   // 11bz
  Preferences p; p.begin("motionlock", false, NVSPART_SEC);
  p.putBool("chord", g_lockChordOn);
  p.end();
}
void saveMotionLock(){
  Preferences p; p.begin("motionlock", false, NVSPART_SEC);
  p.putBool("en",   accel.featureEnabled);
  p.putUInt("delay", accel.armDelayMs);
  p.putInt("sens",  accel.sensitivity);
  p.end();
  accel.applySensitivity();
}

struct Wallet {
  uint8_t priv[32], pub[32];
  // 64-byte BIP-39 seed buffer. v3 (16 Sep 2026): NEVER populated - the G0
  // derives and signs Bitcoin in its own SE session (see SEED SOURCE in
  // bitcoin_menu.inc); seed_unwrap_to_ram is disabled. Still zeroed on the
  // lock/sleep paths as belt-and-braces. hasSeed
  // is true iff a seed is persisted in NVS (set on save, set on load
  // during unlock). Legacy devices (set up before seed persistence was
  // added) have hasSeed=false and an empty seed buffer — BTC features
  // are unavailable until a fresh setup ceremony.
  uint8_t seed[64];
  bool    hasSeed = false;
  int slot = 0;
  bool unlocked = false, exists = false;
};
Wallet wallet;

// Unmask key into a local buffer, use it, then wipe — call for every signing op
// Usage: uint8_t k[32]; getUnmaskedKey(k); ... use k ... memset(k,0,32);
// Load private key on demand — decrypts from ATECC each call, caller must wipe
static uint8_t ateccSerial[9] = {0}; // stored at boot

// ── Unmasked-key cache ──────────────────────────────────────────────────────
// encryptWithATECC's 101-iteration SHA256 is the hot path inside
// getUnmaskedKey() and costs ~1.5 seconds per call. The resulting unmasked
// key is deterministic from (PIN + ATECC serial + encrypted slot bytes) —
// none of which can change while wallet.unlocked is true. Caching the result
// for the duration of an unlock session turns a burst of N decrypts (e.g.
// scrolling into a DM thread with old messages) from N×1.5s into 1×1.5s +
// (N−1)×130ms, which is the difference between a smooth feed and the
// watchdog firing.
//
// Security envelope: the decrypted key is *already* in RAM during every
// signing operation today (for the duration of schnorr_sign + memset). The
// cache extends that lifetime to cover the unlock session, but pinBuf —
// which is sufficient to derive the key — is already kept in RAM for the
// same lifetime. The cache therefore doesn't widen the attack surface
// meaningfully: anyone with read access to the device's RAM during an
// unlock can derive the key from pinBuf regardless of whether we cache.
//
// On every lock/sleep/unpair/delete-key path we call clearKeyCache() to
// zeroise both the cache and pinBuf so the device returns to a fully
// no-key-in-RAM state.
static uint8_t  cachedUnmaskedKey[32] = {0};
static bool     cachedUnmaskedKeyValid = false;
// PIN that produced the current cached key. Stored so a PIN change (eg
// during PIN re-derivation flows) invalidates the cache automatically.
static char     cachedKeyPin[8] = {0};
// Wall-clock ms of the most recent cache hit OR populate. Used for the
// BALANCED mode's idle-eviction timer. Updated on both cache hit and
// cache populate so any activity counts as "in use."
static unsigned long cachedKeyLastUsed = 0;

// ── Security mode (RETIRED) ─────────────────────────────────────────────────
// The Fast/Balanced/Paranoid cache-policy modes governed the ATECC608B
// unmasked-key RAM cache. That cache is retired under the SE051 (see
// clearKeyCache/tickKeyCache below — the SE PIN session replaces it), so
// the three modes no longer changed any behaviour and were removed. The
// Security menu is now the Motion auto-lock screen (see runSecuritySettings).
// The "security" NVS namespace key "mode" is left orphaned and harmless.

// Forward decl for the BTC cache wipe (lives in bitcoin_menu.ino). Called
// from clearKeyCache so the derived BIP-84 account xprv (which the BTC
// menu caches for fast tap-to-advance) doesn't outlive an unlock session
// — same lifecycle as wallet.priv and wallet.seed.
void btc_invalidate_cache();
// Erase persisted watch-only BTC state (account xpub, fingerprint, recv index).
// Defined in bitcoin_menu.inc; called on every wallet-erase path.
void btc_erase_persisted();
// Persist the account xpub at onboarding (defined in bitcoin_menu.inc, which is
// included at end of file). Called from the create/restore onboarding paths.
bool btc_persist_account_xpub(const uint8_t seed[64]);

void readGateClose();   // 11au, defined with the read gate below
void bkForget();   // 11hf (#91), defined with the bunker pairings
static void clearKeyCache(){
  // SE051: the unmasked-key cache is retired (the SE PIN session replaces it).
  // This function is kept as the canonical "tear down session state" hook so
  // every existing lock/sleep/unpair/delete call site still wipes correctly.
  // It now closes the SE PIN session and the BIP-84 account-xprv cache.
  favilla::se_pin_session_close();
  favilla::se_pin_forget_all();   // PIN mods (13 Dec 2026): the G0's door secrets and the life's stand-ins go with the lock
  memset(cachedUnmaskedKey, 0, sizeof(cachedUnmaskedKey));
  memset(cachedKeyPin, 0, sizeof(cachedKeyPin));
  cachedUnmaskedKeyValid = false;
  cachedKeyLastUsed = 0;
  btc_invalidate_cache();
  readGateClose();   // 11au: a lock or sleep ends the reading window
  bkForget();        // 11hf: unwrapped bunker keys and their transport secrets
}

// Called from main loop. Evicts the cache if BALANCED mode and 60s have
// passed since the last use. Cheap — single comparison most of the time.
static void tickKeyCache(){
  // SE051: no unmasked-key cache to idle-evict. Auto-lock timeout (if added)
  // would live here per the v22 PENDING list. No-op for now.
  return;
}

// ── ateccReinit + getUnmaskedKey removed (SE051 migration Stage 3) ──

// ── Bech32 encoding (for npub display) ────────────────────────────────────
static const char BECH32_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t bech32Polymod(const uint8_t* values, size_t len){
  uint32_t c=1;
  for(size_t i=0;i<len;i++){
    uint32_t c0=c>>25;
    c=((c&0x1ffffff)<<5)^values[i];
    if(c0&1)  c^=0x3b6a57b2;
    if(c0&2)  c^=0x26508e6d;
    if(c0&4)  c^=0x1ea119fa;
    if(c0&8)  c^=0x3d4233dd;
    if(c0&16) c^=0x2a1462b3;
  }
  return c;
}

// Encode 32 bytes as bech32 with given HRP (e.g. "npub" or "nsec")
// out must be at least 100 chars
void bech32Encode(const char* hrp, const uint8_t* data, size_t datalen, char* out){
  // Convert 8-bit data to 5-bit groups
  uint8_t bits5[100]={0};
  int n5=0;
  uint32_t acc=0; int bits=0;
  for(size_t i=0;i<datalen;i++){
    acc=(acc<<8)|data[i]; bits+=8;
    while(bits>=5){ bits-=5; bits5[n5++]=(acc>>bits)&0x1f; }
  }
  if(bits>0) bits5[n5++]=(acc<<(5-bits))&0x1f;

  // Build checksum input: hrpExpand + data5 + 6 zeros
  size_t hrpLen=strlen(hrp);
  uint8_t enc[200]={0}; int ei=0;
  for(size_t i=0;i<hrpLen;i++) enc[ei++]=hrp[i]>>5;
  enc[ei++]=0;
  for(size_t i=0;i<hrpLen;i++) enc[ei++]=hrp[i]&0x1f;
  for(int i=0;i<n5;i++) enc[ei++]=bits5[i];
  for(int i=0;i<6;i++) enc[ei++]=0;
  uint32_t poly=bech32Polymod(enc,ei)^1;

  // Build output string
  int oi=0;
  for(size_t i=0;i<hrpLen;i++) out[oi++]=hrp[i];
  out[oi++]='1';
  for(int i=0;i<n5;i++) out[oi++]=BECH32_CHARSET[bits5[i]];
  for(int i=0;i<6;i++) out[oi++]=BECH32_CHARSET[(poly>>(5*(5-i)))&0x1f];
  out[oi]=0;
}

// ── ATECC encrypt/derive functions removed (SE051 migration Stage 3) ──
#define ATECC_SLOT_ENC  8
#define ATECC_SLOT_PUB  9
#define ATECC_SLOT_MARK 10
static const uint8_t SLOT_MAGIC=0xAB;

// Key storage uses NVS (flash) — encrypted with ATECC608B SHA256 PIN derivation
// ATECC608B has stricter slot access than 608A; NVS is used for compatibility
// Security: key is XOR-encrypted with PIN+serial derived key from ATECC hardware
bool slotExists(int s){
  (void)s;
  Preferences p; p.begin("fvkey", true, NVSPART_SEC);
  bool ex=p.getBool("ex",false);
  p.end(); return ex;
}
void saveSlot(int s,uint8_t* enc,uint8_t* pub){
  (void)s;
  Preferences p; p.begin("fvkey", false, NVSPART_SEC);
  p.putBytes("enc",enc,32);
  p.putBytes("pub",pub,32);
  p.putBool("ex",true);
  p.end();
  LOG_KEY("[saveSlot] Saved to NVS\n");
}
void deleteSlot(int s){
  (void)s;  // legacy ATECC slot index ignored; SE uses fixed object IDs
  // SE051 wallet wipe:
  //   1. Destroy SE objects: PIN + Nostr scalar + AES wrap key. Anonymous
  //      DeleteSecureObject (objects carry self-delete policy), so NO PIN
  //      session is opened and the PIN retry counter is NOT touched.
  //   2. Erase the SE-wrapped seed blob from NVS.
  //   3. Clear the legacy "fvkey" NVS namespace (defence in depth).
  //   4. Reset RAM state.
  // After this, se_object_exists(SE_OBJ_NOSTR_SCALAR) is false, so the next
  // boot routes to onboarding (not PIN entry) — a true erase.
  //
  // ⚠ FUTURE-PROOFING (read before extending this function):
  //   • Two-door (V1.x): when SE_OBJ_PIN_SPEND exists, ADD it to the wipe — it
  //     is a USER key; a wallet reset must destroy both PIN objects.
  //   • Attestation key (V1.x): SE_OBJ_ATTEST_KEY must NEVER be deleted here.
  //     It is DEVICE IDENTITY (Favilla-injected at manufacture). A user wiping
  //     their wallet must not be able to destroy proof the device is genuine.
#ifdef FAVILLA_PK_RESTORABLE
  favilla::rk_wipe_all();   // review 2 Nov 2026: records first, so a power cut after the SE destroy cannot leave them behind
  pk2bWipeAll();            // 2b: the pending inner layer and the gate wish
#endif
  if (!favilla::se_pin_destroy(pinBuf)) {
    LOG_KEY("[deleteSlot] SE PIN destroy failed (continuing)\n");
  }
  if (!favilla::seed_erase_from_nvs()) {
    LOG_KEY("[deleteSlot] SE seed erase failed (continuing)\n");
  }
  { Preferences p; p.begin("fvkey", false, NVSPART_SEC); p.clear(); p.end(); }
  btc_erase_persisted();   // wipe watch-only xpub + recv index too
  wipeWalletLinkedState(); // 19 Oct 2026 (N10)
  fav_wipe(pinBuf, sizeof(pinBuf));
  favilla::se_pin_session_close();
  memset(&wallet,0,sizeof(wallet));
}
bool loadSlot(int s,uint8_t* enc_out,uint8_t* pub_out){
  (void)s;
  if(!slotExists(0)){ LOG_KEY("[loadSlot] No key\n"); return false; }
  Preferences p; p.begin("fvkey", true, NVSPART_SEC);
  bool ok=p.getBytes("enc",enc_out,32)==32 && p.getBytes("pub",pub_out,32)==32;
  p.end();
  LOG_KEY("[loadSlot] ok=%d\n",ok);
  return ok;
}

// ── Seed persistence ──────────────────────────────────────────────────
// The 64-byte BIP-39 seed is stored in the same fvkey NVS namespace as
// the Nostr private key. eraseSlot's p.clear() wipes everything,
// keeping the factory-reset story simple. Encryption uses
// encryptSeedWithATECC which derives an independent keystream from the
// PIN (see definition above).
//
// `seed_ex` is a separate exists-flag from `ex` (which gates the Nostr
// key) so we can detect legacy devices that have a Nostr key but no
// stored seed.
bool seedExists() {
  Preferences p; p.begin("fvkey", true, NVSPART_SEC);
  bool ex = p.getBool("seed_ex", false);
  p.end();
  return ex;
}

void saveSeed(uint8_t encSeed[64]) {
  Preferences p; p.begin("fvkey", false, NVSPART_SEC);
  p.putBytes("seed", encSeed, 64);
  p.putBool("seed_ex", true);
  p.end();
  LOG_KEY("[saveSeed] Saved 64-byte seed to NVS\n");
}

bool loadSeed(uint8_t encSeed_out[64]) {
  if (!seedExists()) { LOG_KEY("[loadSeed] No seed\n"); return false; }
  Preferences p; p.begin("fvkey", true, NVSPART_SEC);
  bool ok = p.getBytes("seed", encSeed_out, 64) == 64;
  p.end();
  LOG_KEY("[loadSeed] ok=%d\n", ok);
  return ok;
}
void eraseSlot(int s){
  (void)s;
  Preferences p; p.begin("fvkey", false, NVSPART_SEC); p.clear(); p.end();
  btc_erase_persisted();   // wipe watch-only xpub + recv index too
}

// ── Hex ────────────────────────────────────────────────────────────────────
void toHex(const uint8_t* b,int len,char* out){for(int i=0;i<len;i++) sprintf(out+i*2,"%02x",b[i]);out[len*2]=0;}
// 23 Nov 2026 (#62 item 3): strict. Exactly 2*len hex digits [0-9a-fA-F], read
// one character at a time, so it stops at the first non-hex character (the NUL
// included) and never reads past a short string. sscanf("%02hhx") took leading
// spaces, a sign, "0x" and single digits, and read past the NUL.
static inline int hexNib(char c){ return (c>='0'&&c<='9') ? c-'0' : (c>='a'&&c<='f') ? c-'a'+10 : (c>='A'&&c<='F') ? c-'A'+10 : -1; }
bool fromHex(const char* hex,uint8_t* out,int len){
  if(!hex || !out || len < 0) return false;
  for(int i=0;i<len;i++){
    int h = hexNib(hex[2*i]); if(h < 0) return false;
    int l = hexNib(hex[2*i+1]); if(l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}

// ── Bunker pairing authority ────────────────────────────────────────────────
// Two persisted structures in NVS namespace "bpair":
//   - token table: one-time pairing OFFERS not yet consumed
//   - allowlist:   client pubkeys allowed to drive the signer (the real gate)
//
// A `connect` presenting a LIVE token consumes it and moves its `from`-pubkey
// into the allowlist. Revocation operates on the allowlist (the pubkey), never
// on the spent token. The master client (index.html) may remotely mint SLAVE
// tokens via the create_connect_token method; slave apps may sign but not mint.
#define BP_TOK_MAX     8     // pending un-consumed tokens
#define BP_ALLOW_MAX   16    // authorised client pubkeys
#define BP_LABEL_MAX   24    // human label ("Amethyst", "Damus", ...)

enum BpRole : uint8_t { BP_ROLE_NONE=0, BP_ROLE_MASTER=1, BP_ROLE_SLAVE=2 };

struct BpToken {
  char     secretHex[33];      // 32 hex + NUL; "" == empty slot
  uint8_t  role;               // BP_ROLE_MASTER | BP_ROLE_SLAVE
  uint8_t  consumed;           // 0 live, 1 spent
  char     label[BP_LABEL_MAX];
  uint32_t createdAt;          // unix; 0 if pre-NTP
};
struct BpClient {
  char     pubHex[65];         // 64 hex + NUL; "" == empty slot
  uint8_t  role;               // MASTER | SLAVE
  char     label[BP_LABEL_MAX];
  uint32_t pairedAt;
  uint32_t lastSeen;
};
BpToken  bpTokens[BP_TOK_MAX];
BpClient bpClients[BP_ALLOW_MAX];

// Retry grace (RAM only, never persisted). A one-time SLAVE token that was just
// consumed stays re-presentable for BP_GRACE_MS by a DIFFERENT client key, because
// web clients (nostr.build etc.) regenerate their ephemeral key on retry/reload
// while reusing the same bunker link. The newest client replaces the previous one
// (only one client ever holds a link), and the window closes on its own.
#define BP_GRACE_MS    180000UL
#define BP_GRACE_MAX   2
#define BP_GRACE_REBINDS 4
struct BpGrace {
  char     secretHex[33];
  uint8_t  role;
  char     label[BP_LABEL_MAX];
  char     lastPub[65];
  uint32_t untilMs;
  uint8_t  rebinds;
};
static BpGrace bpGrace[BP_GRACE_MAX];
static uint8_t bpGraceNext = 0;
