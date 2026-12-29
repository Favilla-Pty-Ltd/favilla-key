/* =============================================================================
 * Favilla KEY signer (STM32G0B1KBU6; STM32U375 on the next board, -DFAV_U3)
 *
 * Holds the keys and signs. It has no radio, no USB and no screen. Its only link is I2C from the main
 * chip (ESP32-S3), which this code treats as hostile. It talks to the secure element (SE051) through the
 * main chip, inside an encrypted and authenticated session (lib/scp03), so the main chip can carry or drop
 * a frame but not read or forge one. Read docs/AUDIT_GUIDE.md first.
 *
 * WHAT MUST ALWAYS HOLD
 *   1. Every input has one fixed length. A write of any other length is dropped (signer/i2c.inc commit_write).
 *   2. A Nostr, Bitcoin or backup signature takes two commands. The nonce is made here, and the main chip
 *      adds a value it had committed to before it saw this chip's nonce point (antiexfil.h). Passkey (P-256)
 *      signatures are the exception: one command (PKSIGN), hedged RFC 6979 nonce, no value from the main chip.
 *   3. The main chip can read only: the status, the outputs of the last command, the self-test report and
 *      frames for the secure element. Every other register reads as zero (signer/i2c.inc tx_next).
 *   4. One door per power-on. The first of NOSTR, BITCOIN or VAULT holds until power is lost, and each
 *      command runs only under its own door (signer/dispatch.inc door_permits).
 *   5. A key in use is in RAM only for that operation and is wiped after it. The seed and the Nostr key are
 *      stored under two layers: the secure element's, opened by the door's PIN, and this chip's, whose key
 *      needs both K_G0 and that same PIN (signer/pins.inc door_key).
 *   6. A Nostr, Bitcoin or backup signature is checked against its public key before it leaves
 *      (signer/nostr.inc do_ae_finish). A passkey signature is not checked here.
 *   7. Commands never run inside the interrupt. The interrupt stores the command; main() runs it.
 *
 * THE FILES, in the order they are compiled. This is one translation unit: each part sees the ones above it.
 *   signer/protocol.inc   registers, commands, lengths
 *   signer/state.inc      everything held in RAM
 *   signer/relay.inc      frames to the secure element, entropy pool, blinding
 *   signer/pins.inc       the stand-in for a PIN, door secrets, the try log
 *   signer/scalar.inc     fetching the Nostr key
 *   pk_glue.inc           passkeys (P-256) and the VAULT PIN check
 *   rdp_glue.inc          the owner's readout lock
 *   vault_glue.inc        password and passkey records: seal, open, tag, one-time codes
 *   vpub_glue.inc         signing vault backups
 *   signer/access.inc     when a command is accepted
 *   signer/latch.inc      the mode latch in the secure element
 *   signer/wipe.inc       the recovery wipe
 *   signer/seed.inc       the seed: sealing, storage, the fetch that burns the latch
 *   signer/bitcoin.inc    account keys, starting a transaction or message signature
 *   signer/nostr.inc      public key, ECDH, starting and finishing signatures
 *   signer/keys.inc       setup, and forgetting
 *   signer/selftest.inc   vectors that must pass at every start
 *   signer/board.inc      memory protection, RAM scrub, clocks (G0; u3/u3_plat.inc for the U375)
 *   signer/i2c.inc        the I2C target: what a write may change, what a read may return
 *   signer/dispatch.inc   which door allows what, clean-up after a command, sleep
 *   main()                below: start-up, then one command at a time
 * Separate files: btc.c (BIP-32, BIP-143), antiexfil.c, p256_det.c, bip39_words.c, totp.c, key_store.c (flash).
 * How it got here, version by version: g0/HISTORY.md and the *_NOTES.md files.
 * ========================================================================== */

#ifdef FAV_U3
#include "u3_plat.h"        /* u3/: the STM32U375 signer board (Dec 2026). Every #ifdef FAV_U3 below is that board; the G0 build is unchanged. */
#else
#include "stm32g0xx_hal.h"
#endif
#include <string.h>

#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "secp256k1_ecdh.h"
#include "secp256k1_preallocated.h"
#include "sha256.h"
#include "aes.h"
#include "bip340_vectors.h"
#include "scp03.h"
#include "se_objects.h"
#include "key_store.h"   /* STEP 5: K_SE/K_G0 persist in the last flash page */
/* Emberwill (28 Oct 2026): parked/ember_glue.inc, included below commit_write's helpers */
static void em_glue_tier1(int nostr);
static void em_glue_wipe_transient(void);
#ifdef FAV_PQV
static void pqv_glue_wipe(void);   /* vault TEST image, parked/pqv_glue.inc */
#endif
#include "btc.h"
#include "bip39_words.h"
#include "pbkdf2.h"         /* v3: BIP-32 / BIP-143 / ECDSA inside the G0 */
#include "antiexfil.h"      /* 27 Oct 2026: host-contributed nonce on every signature */
#include "antiexfil_vectors.h"

#include "signer/protocol.inc"
#include "signer/state.inc"
#include "press_glue.inc"   /* v34 (29 Dec 2026): no touch, no signature. U375 only; a constant yes elsewhere */
#include "signer/relay.inc"
#include "signer/pins.inc"
#include "signer/scalar.inc"
/* v25 (25 Nov 2026): the readout lock (rdp_glue.inc). g_rdp_boot is the RDP byte
 * the option loader gave this power-on, snapshotted first thing in main(). */
static uint8_t g_rdp_boot = 0xAA;
#include "pk_glue.inc"   /* restorable passkeys: PKSIGN / PKSCRUB (30 Oct 2026) */
#include "totp.h"         /* v17: HOTP / TOTP for VAULT op TOTP */
#include "rdp_glue.inc"   /* v25 (25 Nov 2026): the owner's readout lock, RDP level 1 or 2 (VAULT op RDPLOCK) */
#include "vault_glue.inc" /* vault records: VAULT SEAL / OPEN / TAG (2 Nov 2026) */
#include "vpub_glue.inc"  /* v14 (2 Nov 2026): vault backup publishing key, PUBSEAL + VSIGN_INIT */

#include "signer/access.inc"
#include "signer/latch.inc"
#include "signer/wipe.inc"
#include "signer/seed.inc"
#include "signer/bitcoin.inc"
#include "signer/nostr.inc"
#include "signer/keys.inc"
#include "signer/selftest.inc"
#include "signer/board.inc"
#ifdef U3_UPDATE
#include "u3_update.inc"   /* u3/: signer updates, behind the locked bootloader only */
#endif

#include "signer/i2c.inc"
#include "signer/dispatch.inc"
#ifndef FAV_LED   /* the G0 board has no light on the signer (U375: u3/u3_plat.h) */
#define FAV_LED(on)      do { } while (0)
#define FAV_LED_INIT()   do { } while (0)
#endif
int main(void) {
    g_boot_rcc_csr = RCC->CSR;          /* reset-cause flags, before HAL touches anything */
    g_rdp_boot = (uint8_t)(FLASH->OPTR & 0xFFu);   /* v25: the level this power-on loaded (a lock written later shows only at the next) */
    __HAL_RCC_CLEAR_RESET_FLAGS();      /* so the NEXT boot's flags are its own */
    HAL_Init();
    SystemClock_Config();
    ram_scrub_at_boot();                /* nothing from a previous life survives into this one */
    mpu_init();                         /* no-execute RAM/peripherals/key page from here on */
#ifdef FAV_PRESS
    press_init();                       /* v34: ENTER, on this chip's own pin */
#endif
    FAV_LED_INIT();
    se_ena_init();                      /* 13 Oct 2026: take over SE051 ENA (PB2) from the pull-up, driven HIGH (SE on) */

    /* 16 Sep 2026: open the I2C port BEFORE the ~4.8 s self-test and answer
     * BUSY while it runs. Until now the port opened only after the self-test,
     * so an ESP32 booting from the same battery insertion probed 0x42 while
     * the G0 was still computing and logged "NOT FOUND" (fail-closed for the
     * whole boot). BUSY is refused by accepting(), so no register write and no
     * command can land before the crypto is proven; STATUS reads are fine. */
    MX_I2C1_Init();
    g_status = G0_ST_BUSY;
    HAL_I2C_EnableListen_IT(&hi2c1);

    g_ctx = secp256k1_context_preallocated_create(g_ctx_buf, SECP256K1_CONTEXT_NONE);
    int selftest_ok = g_ctx ? run_selftest() : -1;

    /* STEP 5: recover persisted keys. If a valid record is in flash the device
     * is already onboarded — no re-onboard needed after a reboot or reflash of
     * the ESP32. A corrupt/absent record leaves g_keys_valid = 0, so every
     * Nostr op fails closed and the ESP32 routes to onboarding, exactly as an
     * un-onboarded device should. */
    {   uint8_t g = 0xFF;
        if (ks_load(g_kse, g_kg0, g_kmode, &g) && g >= 1 && g <= SE_GEN_MAX) { gen_set(g); g_keys_valid = 1; entropy_mix(NULL, 0);
#ifdef FAV_PRESS
            g_pr_free = ks_nfree_load() == 1;   /* v34: the owner's Auto or Selective */
#endif
            uint8_t L = 0;   /* v24: the vault limit set in Settings (none written: no limit) */
            if (ks_lim_load(&L) && VLT_LIM_OK(L)) { g_vlt_limit = L; g_vlt_limit_next = L; g_vlt_open_left = L; g_vlt_tag_left = L; } }
        else { secure_wipe(g_kse, KSE_LEN); secure_wipe(g_kg0, KG0_LEN); secure_wipe(g_kmode, KMODE_LEN); gen_set(0xFF); } }

    /* Two-door: arm the MODE_RESET one-shot. main() runs ONLY on a physical G0
     * reset (battery cycle), so this is the un-forgeable "fresh power cycle"
     * signal. The first MODE_RESET command consumes it; nothing re-arms it
     * short of another physical boot. */
    g_mode_reset_arm = 1;
    g_pass_budget = PASS_BUDGET_PER_LIFE;   /* v4: passphrase tries per physical boot; never re-armed */
    g_mode_btc_arm   = 1;   /* the BTC-door one-shot: physical boot only, see do_modebtc */
    g_mode_pk_arm    = 1;   /* the PASSKEY-door one-shot (30 Oct 2026): same rule, see do_modedoor */
    /* 16 Oct 2026: a life token in the backup domain lets a NON-power reset
     * (NRST, software, watchdog) keep the door and the spent one-shots instead
     * of re-arming. A POWER reset (PWRRSTF: power-on or brown-out) is a fresh
     * life as before, even if the backup domain still holds a token: the 3V3
     * rail decays slowly off the caps when the battery is pulled (G0 and SE
     * in sleep draw microamps), so a token can survive a 2-3 s pull, and the
     * user must not need a 15 s pull to see the door screen. Brown-out is not
     * a usable gap here: the G0's POR (~1.6 V) sits below the ESP32's brown-
     * out detector (~2.4 V), so any sag that resets this chip has already
     * reset the ESP32; only flash-persistent code could exploit it, and that
     * is secure boot's domain (see the g_door comment). */
    life_bkp_enable();
    if (!(g_boot_rcc_csr & RCC_CSR_PWRRSTF) && life_restore()) g_life_resumed = 1;
    else life_save();

    /* I2C was opened above; only the status changes now that the self-test
     * (and the key load) are done. */
    if (selftest_ok == 0) ctx_reblind();   /* 19 Oct 2026 (C2): never sign with an unblinded context */
    if (selftest_ok == 0) em_glue_boot();  /* Emberwill: plan + state from flash, header clock from the newest settled anchor */
    FAV_LED(0);
    g_status = (selftest_ok == 0) ? G0_ST_IDLE : G0_ST_ERROR;

    for (;;) {
        if (g_reset_pending) {
            g_reset_pending = 0; g_cmd_pending = 0;
            wipe_transient();
            g_status = (selftest_ok == 0) ? G0_ST_IDLE : G0_ST_ERROR;
            continue;
        }
        if (ae_expired()) ae_wipe();        /* anti-exfil: an INIT with no FINISH inside AE_TIMEOUT_MS is forgotten (SysTick wakes this loop every ms) */
        em_glue_tick();                     /* Emberwill: the ceremony's account key is forgotten after EM_CER_TIMEOUT_MS idle */
        uint8_t cmd = g_cmd_pending;
        if (cmd == 0) { FAV_LED(0); __WFI(); continue; }
        g_cmd_pending = 0;
        if (cmd == G0_CMD_SLEEP)     { press_drop(); ae_wipe(); em_glue_abort(); enter_stop_mode(0); continue; }   /* PIN mods, 15 Dec 2026: the door secrets stay. The ESP32 sends SLEEP on every screen dim inside an unlocked life and keeps its PIN, so forgetting here left a dimmed PASSKEY life with no P_3 (0xE3 on the next site). A lock sends PINFORGET; deep sleep sends PINFORGET first (ESP32) and SLEEPDEEP forgets too */  /* returns on wake; no result to send. Stop entry forgets a pending INIT (and a ceremony). */
        if (cmd == G0_CMD_SLEEPDEEP) { press_drop(); ae_wipe(); em_glue_abort(); psec_forget(); enter_stop_mode(1); continue; }  /* same, with the SE cut until the wake */
        secure_wipe(g_sig_out, sizeof(g_sig_out));       /* previous result is gone */
        secure_wipe(g_btc_out, sizeof(g_btc_out));
        if (selftest_ok != 0) { finish(-1); continue; }   /* broken crypto never signs */
        if (!door_permits(cmd)) {
            /* Door memory refusal. MODEBTC answers with its own diag so the
             * ESP32 can show "wrong mode - restart" precisely; everything
             * else fails closed as a plain ERROR (no output). */
            if (cmd == G0_CMD_MODEBTC || cmd == G0_CMD_MODEDOOR) {
                memset(g_sesdiag, 0, 64);
                if (cmd == G0_CMD_MODEBTC) { g_sesdiag[0]='M'; g_sesdiag[1]='B'; g_sesdiag[2]='T'; g_sesdiag[3]='C'; }
                else                       { g_sesdiag[0]='M'; g_sesdiag[1]='D'; g_sesdiag[2]='O'; g_sesdiag[3]='R'; }
                g_sesdiag[4]=3;
                g_sesdiag[5] = 0xED; g_sesdiag[6] = g_door;
                memcpy(g_sig_out, g_sesdiag, 64);
                finish(0);
            } else {
                finish(-3);
            }
            continue;
        }

#ifdef FAV_PQV
        if (cmd != G0_CMD_PQV) { secure_wipe(g_pqv_out, sizeof(g_pqv_out)); g_pqv_out_len = 0; g_pqv_off = 0; }   /* openings never outlive their command */
#endif
        if (cmd != G0_CMD_VAULT) secure_wipe(g_vlt_out, sizeof(g_vlt_out));   /* review 2 Nov 2026: an opened record never outlives its command, even if the ESP32's RESET was lost */
        door_autocommit(cmd);   /* 19 Oct 2026, finding 4: see door_autocommit() */
        if (is_key_op(cmd)) FAV_LED(1);
        if (is_key_op(cmd)) sca_jitter();   /* 19 Oct 2026 (C2): see ctx_reblind() */

        int rc;
        if (em_cmd(cmd)) { rc = do_em(cmd); if (is_key_op(cmd) && ++g_blind_ops >= BLIND_EVERY) ctx_reblind(); finish(rc); continue; }   /* Emberwill */
        switch (cmd) {
        case G0_CMD_SIGN_INIT:   rc = do_sign_init();   break;   /* anti-exfil, 27 Oct 2026 */
        case G0_CMD_AE_FINISH:   rc = do_ae_finish();   break;
        case G0_CMD_PROVISION: rc = do_provision(); break;
        case G0_CMD_ECDH:      rc = do_ecdh();      break;
        case G0_CMD_PUBKEY:    rc = do_pubkey();    break;
        case G0_CMD_SETKEYS:   rc = do_setkeys();   break;
        case G0_CMD_SESSIONTEST: rc = do_sessiontest(); break;
        case G0_CMD_MODERESET:   rc = do_modereset();   break;
        case G0_CMD_MODEBTC:     rc = do_modebtc();     break;
        case G0_CMD_SEEDSEAL:    rc = do_seedseal();    break;   /* v3 */
        case G0_CMD_ENTSEAL:     rc = do_entseal();     break;   /* v4 */
        case G0_CMD_WIPEALL:     rc = do_wipeall();     break;   /* v4.1: door-agnostic, diag is the result */
        case G0_CMD_DOORKEYS:    rc = do_doorkeys();    break;   /* v3 */
        case G0_CMD_BTCSIGN_INIT: rc = do_btcsign_init(); break;   /* v3 + anti-exfil */
        case G0_CMD_WIPEKEYS:
            if (wipekeys_gate() != 0) { finish(-4); continue; }   /* recovery object still on the SE: keys stay */
            wipe_keys(); wipe_transient();
            g_wiped_life = 1; life_save();   /* v22: no SETKEYS until power loss */
            g_status = G0_ST_IDLE; continue;
        case G0_CMD_DOORNOSTR:   rc = do_door(DOOR_NOSTR); break;   /* door memory */
        case G0_CMD_DOORBTC:     rc = do_door(DOOR_BTC);   break;
        case G0_CMD_DOORPASSKEY: rc = do_door(DOOR_PASSKEY); break;   /* generic doors, 30 Oct 2026 */
        case G0_CMD_MODEDOOR:    rc = do_modedoor(g_door); break;     /* the HELD door, never a caller's choice */
        case G0_CMD_SEEDSTORE:   rc = do_seedstore();   break;   /* v5.1 */
        case G0_CMD_SEEDGET:     rc = do_seedget();     break;   /* v5.1 */
        case G0_CMD_DOOR1LOCK:   rc = do_door1lock();   break;   /* v5.1 */
        case G0_CMD_MSGSIGN_INIT: rc = do_msgsign_init(); break;   /* BIP-137 + anti-exfil */
        case G0_CMD_PKSIGN:      rc = do_pksign();      break;   /* restorable passkeys, 30 Oct 2026 */
        case G0_CMD_PKSCRUB:     rc = do_pkscrub();     break;
        case G0_CMD_PKMASTER:    rc = do_pkmaster();    break;   /* onboarding seal window only */
        case G0_CMD_PINKEY:      rc = do_pinkey();      break;   /* PIN mods, 13 Dec 2026 */
        case G0_CMD_PINFORGET:   press_drop(); psec_forget(); rc = 0; break;
        case G0_CMD_PINCHECK:    rc = do_pincheck();    break;
        case G0_CMD_UVSET:       rc = do_uvset();       break;   /* user verification, 31 Oct 2026 */
        case G0_CMD_UVCHECK:     rc = do_uvcheck();     break;
        case G0_CMD_UVCLEAR:     rc = do_uvclear();     break;
        case G0_CMD_VAULT:       rc = do_vault();       break;   /* vault records, 2 Nov 2026 */
        case G0_CMD_RDP:         rc = do_rdp();         break;   /* v25: readout lock */
#ifdef FAV_PRESS
        case G0_CMD_PRESS:       rc = do_press();       break;   /* v34: what the next press approves */
#endif
#ifdef FAV_PQV
        case G0_CMD_PQV:         rc = do_pqv();         break;   /* vault TEST image */
#endif
#ifdef U3_UPDATE
        case G0_CMD_UPD_BEGIN: case G0_CMD_UPD_WRITE: case G0_CMD_UPD_PREPARE: case G0_CMD_UPD_COMMIT:
        case G0_CMD_UPD_RESTART: case G0_CMD_BOOT_REPORT:
                                 rc = do_upd(cmd);      break;   /* u3: signer updates and the bootloader's report */
#endif
        default:               rc = -1;             break;
        }
        if (is_key_op(cmd) && ++g_blind_ops >= BLIND_EVERY) ctx_reblind();   /* 19 Oct 2026 (C2) */
        finish(rc);
    }
}
