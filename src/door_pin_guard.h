#pragma once
// Wrong-PIN count and wait for the BITCOIN and VAULT doors (22 Dec 2026, issue
// #139; the owner: "all doors should work the same"). The NOSTR door has had
// this since 24 Sep (pinFailCount and friends in main.cpp, which also carries
// the remote path): BITCOIN kept its wait in RAM only, so a power cycle skipped
// it, and VAULT had no wait. The rules, the same on every door:
//   - the attempt is counted, its wait armed and both saved BEFORE the PIN goes
//     to the SE: a power cut in between never gives a try back or skips a wait
//   - what is saved is the seconds STILL to wait; a restart carries on from there
//   - a right PIN clears both; the 9th wrong one closes the door (PIN LOCKED)
// Host test: harness/door_pin_guard.
constexpr int DOOR_PIN_SEND_MAX = 9;    // never the SE's tenth
// Wait after the n-th wrong PIN in a row. None after the 9th: that is PIN LOCKED.
static const uint32_t DOOR_PIN_WAIT_S[DOOR_PIN_SEND_MAX + 1] = { 0, 0, 0, 0, 60, 300, 600, 1800, 3600, 0 };

struct DoorPinGuard {
  const char* ns; const char* kFails; const char* kWait;   // nvs_sec
  int fails; uint32_t waitS; uint32_t at; bool loaded;

  void load(){
    if(loaded) return;
    Preferences p; fails = 0; waitS = 0;
    if(p.begin(ns, true, NVSPART_SEC)){ fails = p.getInt(kFails, 0); waitS = p.getUInt(kWait, 0); p.end(); }
    if(fails < 0) fails = 0;
    if(fails > DOOR_PIN_SEND_MAX) fails = DOOR_PIN_SEND_MAX;
    at = millis(); loaded = true;
  }
  void save(){ Preferences p; if(p.begin(ns, false, NVSPART_SEC)){ p.putInt(kFails, fails); p.putUInt(kWait, waitS); p.end(); } }
  bool spent(){ load(); return fails >= DOOR_PIN_SEND_MAX; }
  uint32_t left(){ load(); if(!waitS) return 0; const uint32_t el = (millis() - at) / 1000UL; return el >= waitS ? 0 : waitS - el; }
  void countBeforeSend(){ load(); if(fails < DOOR_PIN_SEND_MAX) fails++; waitS = DOOR_PIN_WAIT_S[fails]; at = millis(); save(); }
  // already counted; the wait runs from now. closed: the SE or the G0 says this
  // door's PIN is locked in the chip, so another try would be refused whatever is typed.
  void refused(bool closed = false){ load(); at = millis(); if(closed){ fails = DOOR_PIN_SEND_MAX; waitS = 0; save(); } }
  void keepLeft(){ waitS = left(); at = millis(); save(); }   // while counting down, so a restart resumes here
  void ok(){ load(); if(fails || waitS){ fails = 0; waitS = 0; save(); } }
  void forget(){ fails = 0; waitS = 0; at = 0; loaded = true; Preferences p; if(p.begin(ns, false, NVSPART_SEC)){ p.remove(kFails); p.remove(kWait); p.end(); } }   // a new wallet, or a wipe
};
