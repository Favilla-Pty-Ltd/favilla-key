/* signer/dispatch.inc: part of src/main.c (included there, in order; not compiled on its own).
 * Which commands each door allows, what happens after a command, and sleep. */

/* ---------------------------------------------------------------------------
 * main: run one latched command at a time, from thread context
 * ------------------------------------------------------------------------- */
/* ── Door memory command + gate (24 Sep 2026) ───────────────────────────────
 * DOOR diag on SIG_OUT: "DOOR", [4]=1, [5]= 0 set now / 1 already this door /
 * 0xEE refused: other door already latched, [6]= door now held. Always rc 0
 * so the diagnostic survives finish(). */
static int do_door(uint8_t want) {
    memset(g_sesdiag, 0, 64);
    g_sesdiag[0]='D'; g_sesdiag[1]='O'; g_sesdiag[2]='O'; g_sesdiag[3]='R'; g_sesdiag[4]=1;
    g_seal_window = 0;   /* v5.1: any door commit ends the onboarding seal window */
    if (g_door == DOOR_UNSET)  { g_door = want; g_sesdiag[5] = 0; life_save(); }
    else if (g_door == want)   { g_sesdiag[5] = 1; }
    else                       { g_sesdiag[5] = 0xEE; }
    g_sesdiag[6] = g_door;
    memcpy(g_sig_out, g_sesdiag, 64);
    return 0;
}
/* 1 = this command may run under the door currently held, 0 = refuse. */
static int door_permits(uint8_t cmd) {
    { int e = em_door_permits(cmd); if (e >= 0) return e; }   /* Emberwill, 28 Oct 2026 */
    switch (cmd) {
    case G0_CMD_MODEBTC: case G0_CMD_DOORKEYS: case G0_CMD_BTCSIGN_INIT: case G0_CMD_MSGSIGN_INIT:
#ifdef FAV_PQV
    case G0_CMD_PQV:                               /* vault TEST image: the Bitcoin door, as signing */
#endif
        return g_door == DOOR_BTC;                 /* Bitcoin side: only in a declared BTC life */
    case G0_CMD_MODEDOOR:                          /* 30 Oct 2026: mints for the held door; only doors that have a latch value */
        return g_door == DOOR_BTC || g_door == DOOR_PASSKEY;
    case G0_CMD_SIGN_INIT: case G0_CMD_ECDH: case G0_CMD_PUBKEY:
    case G0_CMD_PROVISION: case G0_CMD_SESSIONTEST:
        /* Nostr side: only in an unset or NOSTR life. 30 Oct 2026: was
         * "!= DOOR_BTC", which would have let them run in a PASSKEY life. */
        return g_door == DOOR_UNSET || g_door == DOOR_NOSTR;
    case G0_CMD_PKSIGN:                            /* restorable passkeys */
    case G0_CMD_VAULT:                             /* vault records */
        /* v19 (13 Nov 2026, one door one PIN): a PASSKEY life only. The NOSTR copy
         * of the master (K_PKN, the "In NOSTR mode" gate) is gone: the master
         * opens with the passkey PIN alone (pk_fetch_master_in). */
        return g_door == DOOR_PASSKEY;
    case G0_CMD_AE_FINISH:                         /* finishes whatever INIT the door already admitted */
        return (g_ae.kind == AE_KIND_SCHNORR) ? (g_ae.vault ? g_door == DOOR_PASSKEY   /* v31: a backup signature, started by VAULT op VSIGN */
                                                            : (g_door == DOOR_UNSET || g_door == DOOR_NOSTR))
             : (g_ae.kind == AE_KIND_NONE)    ? 1          /* nothing pending: refused in do_ae_finish */
             : (g_door == DOOR_BTC);
    default:
        return 1;                                  /* keys, wipe, modereset/del, seedseal, sleep, door: door-agnostic */
    }
}

/* 19 Oct 2026 (review finding 4): no Nostr work in an UNSET life. The first
 * Nostr key command commits the NOSTR door, so a later DOORBTC in the same
 * power-on life hits first-wins and is refused, whatever the ESP32 did or
 * failed to do with its own door commit. PROVISION is not in the list: it only
 * seals bytes it is given (onboarding) and releases nothing. The onboarding
 * seal window is deliberately left as it was. */
static void door_autocommit(uint8_t cmd) {
    if (g_door != DOOR_UNSET) return;
    switch (cmd) {
    case G0_CMD_SIGN_INIT: case G0_CMD_ECDH: case G0_CMD_PUBKEY:
    case G0_CMD_SESSIONTEST: case G0_CMD_EM_PULSE:
        g_door = DOOR_NOSTR; life_save(); break;
    default: break;
    }
}

static void finish(int rc) {
    /* Inputs are single-use whatever the outcome. */
    secure_wipe(g_hash_in, sizeof(g_hash_in)); g_hash_in_valid = 0;
    secure_wipe(g_keys_in, sizeof(g_keys_in)); g_keys_in_valid = 0;
    secure_wipe(g_seed_in, sizeof(g_seed_in)); g_seed_in_valid = 0;   /* v3: single-use */
    secure_wipe(g_btc_in, sizeof(g_btc_in));   g_btc_in_valid = 0;
    secure_wipe(g_ent_in, sizeof(g_ent_in));   g_ent_in_valid = 0;    /* v4: single-use, like SEED_IN */
    secure_wipe(g_pass_in, sizeof(g_pass_in)); g_pass_in_valid = 0;   /* v4: staging consumed or dropped */
    secure_wipe(g_store_in, sizeof(g_store_in)); g_store_in_valid = 0; /* v5.1 */
    secure_wipe(g_ae_in, sizeof(g_ae_in)); g_ae_in_valid = 0;         /* anti-exfil: single-use, like HASH_IN */
    secure_wipe(g_ae_t, sizeof(g_ae_t));   g_ae_t_valid = 0;
    secure_wipe(g_pk_in, sizeof(g_pk_in)); g_pk_in_valid = 0;         /* restorable passkeys: single-use */
    secure_wipe(g_vlt_in, sizeof(g_vlt_in)); g_vlt_in_valid = 0;      /* vault records: single-use */
#ifdef FAV_PQV
    secure_wipe(g_pqv_in, sizeof(g_pqv_in)); g_pqv_in_valid = 0;      /* vault TEST image: single-use */
#endif
    if (rc != 0) { secure_wipe(g_sig_out, sizeof(g_sig_out)); secure_wipe(g_btc_out, sizeof(g_btc_out)); }
    g_status = (rc == 0) ? G0_ST_SIG_READY : G0_ST_ERROR;
}

/* ── Explicit low-power sleep (18 Sep 2026) ────────────────────────────────
 * Entered ONLY on an ESP32-sent G0_CMD_SLEEP, which the ESP32 issues just
 * before its own deep sleep. The G0 drops to Stop mode (~5 uA vs the ~2-4 mA
 * of the WFI idle) and wakes on the next I2C address match — i.e. the moment
 * the ESP32 addresses 0x42 again on the next boot. Because the ESP32 only
 * sends this when it is done talking to the G0, no relay or command is ever
 * in flight across the sleep.
 *
 * SAFETY / WITNESS: Stop mode RETAINS SRAM, so the one-shot arm, the loaded
 * keys and the latch state all survive unchanged. Stop is NOT a reset, so the
 * power-cycle witness is unaffected: a sleep/wake cycle does not re-arm the
 * one-shot. Only a real battery cycle (RCC reset flags) does. SysTick stops in
 * Stop, but nothing that runs mid-command depends on it here; the boot-evidence
 * uptime uses HAL_GetTick, which resumes from where it left off (it undercounts
 * the sleep interval, which only makes a stale one-shot look YOUNGER, never
 * older — it can never forge a fresh power cycle, so it fails safe).
 *
 * On exit the 64 MHz PLL is off (Stop runs the wake on HSI16), so
 * SystemClock_Config() MUST run before any crypto or the next sign is ~4x slow. */
#ifndef FAV_U3
static void MX_I2C1_Init(void);
static void enter_stop_mode(int se_off) {
    /* Route I2C1 from HSI16 so the peripheral can detect an address match
     * while the core is in Stop (PCLK is gated in Stop). Set via the RCCEx
     * struct (the G0 API). We do NOT DeInit/Init the peripheral: that would
     * drop listen mode and tear down the target state. */
    RCC_PeriphCLKInitTypeDef pc = {0};
    pc.PeriphClockSelection = RCC_PERIPHCLK_I2C1;
    pc.I2c1ClockSelection   = RCC_I2C1CLKSOURCE_HSI;
    HAL_RCCEx_PeriphCLKConfig(&pc);
    hi2c1.Instance->CR1 |= I2C_CR1_WUPEN;           /* wake-up from Stop on address match */

    /* The SLEEP command's own write just finished; any STOPF/ADDR left over
     * from it would pop us straight out of Stop. Make sure listen is armed
     * (the ListenCplt path re-arms it after every transfer) and clear stale
     * events, then wait for a REAL address match, re-entering Stop on any
     * spurious wake. This loop is what was missing: Stop exits on ANY enabled
     * interrupt, so a single stray event previously ended the sleep and the
     * G0 fell back to the ~2.5 mA WFI idle. */
    HAL_I2C_EnableListen_IT(&hi2c1);
    __HAL_I2C_CLEAR_FLAG(&hi2c1, I2C_FLAG_STOPF);
    g_addr_wake = 0;
    g_status = G0_ST_IDLE;                           /* answer IDLE up to the last moment */
    if (g_sleep_entries < 255) g_sleep_entries++;
    if (se_off) {
        /* SLEEPDEEP: cut the SE for the whole Stop interval. The ESP32 has
         * already closed its PIN session and will not touch the SE again
         * before its own deep sleep; the next thing on the bus is its boot
         * probe of 0x42, which is also our wake. GPIO output state is
         * retained in Stop, so ENA stays low without any clock running. */
        se_ena_write(0);
        if (g_deep_entries < 255) g_deep_entries++;
    }

    HAL_SuspendTick();
    while (!g_addr_wake) {
        HAL_PWR_EnterSTOPMode(PWR_LOWPOWERREGULATOR_ON, PWR_STOPENTRY_WFI);
        /* woke: if it was not an address match, go straight back down */
    }
    HAL_ResumeTick();
    if (g_sleep_wakes < 255) g_sleep_wakes++;
    /* EVERY Stop exit restores the SE, whether or not this sleep cut it and
     * whatever the bench did with SEPWR_OFF beforehand: an address match
     * means the ESP32 is up and talking, and it will want the SE. This is
     * the fail-safe that makes "SE dark while the ESP32 is awake" impossible
     * to reach by crashing anywhere in goSleep(). */
    se_ena_write(1);

    SystemClock_Config();                            /* restore 64 MHz PLL — mandatory */
    hi2c1.Instance->CR1 &= ~I2C_CR1_WUPEN;
    pc.I2c1ClockSelection = RCC_I2C1CLKSOURCE_PCLK1; /* back to PCLK1 for the 64 MHz timing */
    HAL_RCCEx_PeriphCLKConfig(&pc);
    /* Listen stays armed; the address match that woke us is already being
     * serviced by the ISR (the ESP32's first transaction of the new boot). */
}
#else
#include "u3_plat.inc"   /* u3/: mpu_init, SystemClock_Config, HAL_I2C_MspInit, MX_I2C1_Init, enter_stop_mode, the IRQ handlers */
#endif
