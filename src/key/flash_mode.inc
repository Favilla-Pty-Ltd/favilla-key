// key/flash_mode.inc: part of src/main.cpp (included there, in order; not compiled on its own).
// The Flash mode page, and declarations of bench functions. Includes work_page.inc and attest_flow.inc.

// ── Serial handler ─────────────────────────────────────────────────────────
// Attestation bench functions (SE-native; defined in se_attest.inc, compiled
// inside se_signer.cpp's `namespace favilla`). Declared here just for the
// temporary `attest` bench command below. Remove before shipping.
namespace favilla {
  bool se_attest_exists();
  bool se_attest_provision();
  void se_attest_selftest();
#ifdef FAVILLA_BENCH_PROBES
  void se_bench_ec_gate_probe();   // ec_gate_probe.inc: passkey door bench check 1 (29 Oct 2026)
  void se_bench_ec_fill_probe();   // ec_gate_probe.inc: passkey door bench check 2 (29 Oct 2026)
  void se_bench_ec_time_probe();   // ec_gate_probe.inc: passkey door bench check 4 (29 Oct 2026)
  void se_bench_ec_import_probe(); // ec_gate_probe.inc: restorable passkeys bench check 2 (30 Oct 2026)
  void se_bench_ec_overwrite_probe(); // ec_gate_probe.inc: restorable passkeys bench check 2b (30 Oct 2026)
  void se_bench_ec_privonly_probe();  // ec_gate_probe.inc: restorable passkeys bench check 2d (30 Oct 2026)
  void se_bench_ec_recover_probe();  // ec_gate_probe.inc: restorable passkeys bench check 2e (30 Oct 2026)
  bool ecgate_verify_p256(const uint8_t pub65[65], const uint8_t hash32[32], const uint8_t sig64[64]);   // ec_gate_verify.cpp
#ifdef FAVILLA_FIDO_PROBE
  // ec_gate_probe.inc: passkey step 2 SE backend (bench door), 30 Oct 2026
  bool se_fido_keygen(uint32_t obj, uint8_t pub65[65], uint16_t* sw);
  bool se_fido_sign(uint32_t obj, const uint8_t hash32[32], uint8_t* der, size_t* derN, uint16_t* sw);
  void se_fido_delete(uint32_t obj);
  int  se_fido_free();
#endif
#endif
}

// On-device attestation QR flow (scan FAVC1 challenge → SE-sign → show FAVR1).
// Defined in attest_flow.inc, included here because it needs main.cpp internals
// (qrScanOnce/showQR/cameraStart/spr/buttons). Provides runAttestFlow().
#include "work_page.inc"     // 11cg (22 Nov 2026): screens that move while the KEY waits
#include "attest_flow.inc"

#ifdef FAVILLA_FIDO_PROBE
static void runFlashModePage(){
  // 11ci: house style, and ENTER repaints before the restart. The ROM loader
  // never drives the panel, so the last frame pushed here is what stays on the
  // screen while the KEY waits for the PC: it has to say so.
  wp::Page& p = wp::small("FLASH MODE", "Flash the KEY");
  snprintf(p.line1, sizeof p.line1, "ENTER restarts it on the");
  snprintf(p.line2, sizeof p.line2, "flashing port for the PC.");
  snprintf(p.foot, sizeof p.foot, "BACK TO KEEP RUNNING");
  wp::show();
  drainButtonsAfterTransition();
  while(true){
    pumpInputs(); btn2.poll(); btn4.poll();
    if(btn4.isPressed()){ wp::stop(); return; }
    if(btn2.isPressed()){
      wp::Page& r = wp::small("FLASH MODE", "Ready to flash");
      snprintf(r.line1, sizeof r.line1, "Run the upload on the PC.");
      snprintf(r.line2, sizeof r.line2, "Power off and on to cancel.");
      snprintf(r.foot, sizeof r.foot, "WAITING FOR THE PC"); r.footCol = C_EB_BRASS;
      wp::show(); wp::stop();          // one still frame: nothing draws over it
      delay(120);                      // let the push land before the reset
      fido::restartToUsjLoader();      // never returns
    }
    delay(10);
  }
}
#endif
