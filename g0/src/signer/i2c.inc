/* signer/i2c.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The I2C target: what a write may change, what a read may return. */

/* ---------------------------------------------------------------------------
 * I2C1 target, PB6/PB7 AF6. Register-select: first byte of a write selects
 * the register; the remaining bytes are its payload; a read streams it.
 * ------------------------------------------------------------------------- */
static I2C_HandleTypeDef hi2c1;
#ifdef FAV_NO_EMBER
#include "signer/parked_off.inc"
#else
#include "ember_glue.inc"   /* Emberwill, parked: g0/parked/ */
#endif
#ifdef FAV_PQV
#include "pqv_glue.inc"     /* quantum-safe vault, TEST image only (env g0_pqv), parked: g0/parked/ */
#endif

#define RX_MAX (1 + 2 + 512)                 /* reg + relay header + payload */
static uint8_t s_rx[RX_MAX];
static volatile uint16_t s_rx_n = 0;       /* bytes received in the current write */
static uint8_t s_rx_sink;                  /* overflow bytes land here and are dropped */
static volatile uint8_t s_writing = 0;
static uint8_t s_reg = 0xFF;
static uint8_t s_tx_zero = 0;
static uint16_t s_tx_idx = 0;

#ifndef FAV_U3
void HAL_I2C_MspInit(I2C_HandleTypeDef *h) {
    if (h->Instance != I2C1) return;
    __HAL_RCC_GPIOB_CLK_ENABLE(); __HAL_RCC_I2C1_CLK_ENABLE();
    GPIO_InitTypeDef g = {0}; g.Pin = GPIO_PIN_6 | GPIO_PIN_7; g.Mode = GPIO_MODE_AF_OD;
    g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_HIGH; g.Alternate = GPIO_AF6_I2C1;
    HAL_GPIO_Init(GPIOB, &g);
    HAL_NVIC_SetPriority(I2C1_IRQn, 0, 0); HAL_NVIC_EnableIRQ(I2C1_IRQn);
}
static void MX_I2C1_Init(void) {
    hi2c1.Instance = I2C1; hi2c1.Init.Timing = 0x10B17DB5;   /* 64 MHz PCLK, 100 kHz */
    hi2c1.Init.OwnAddress1 = (G0_I2C_ADDR << 1); hi2c1.Init.AddressingMode = I2C_ADDRESSINGMODE_7BIT;
    hi2c1.Init.DualAddressMode = I2C_DUALADDRESS_DISABLE; hi2c1.Init.OwnAddress2 = 0;
    hi2c1.Init.OwnAddress2Masks = I2C_OA2_NOMASK; hi2c1.Init.GeneralCallMode = I2C_GENERALCALL_DISABLE;
    hi2c1.Init.NoStretchMode = I2C_NOSTRETCH_DISABLE;
    HAL_I2C_Init(&hi2c1);
    HAL_I2CEx_ConfigAnalogFilter(&hi2c1, I2C_ANALOGFILTER_ENABLE);
    HAL_I2CEx_ConfigDigitalFilter(&hi2c1, 0);
}
#endif

/* A write has ended (STOP, or a repeated START turning into a read). Commit
 * it: select the register and, if it carried a payload of exactly the right
 * length, accept the payload. Wrong length: dropped (invariant 1). */
static void commit_write(size_t n) {
    if (n < 1) return;
    s_reg = s_rx[0];
    size_t plen = n - 1;
    switch (s_reg) {
    case G0_REG_CMD:
        if (plen != 1) break;
        switch (s_rx[1]) {
        case G0_CMD_PROVISION: case G0_CMD_ECDH: case G0_CMD_PUBKEY:   /* SIGN / BTCSIGN / MSGSIGN retired 27 Oct 2026: not accepted here */
        case G0_CMD_SETKEYS: case G0_CMD_WIPEKEYS: case G0_CMD_SESSIONTEST:   /* CACHEKEY retired v27 */
        case G0_CMD_MODERESET: case G0_CMD_MODEBTC:   /* MODEDEL retired 19 Oct 2026 (see the MODEDEL RETIRED note) */
        case G0_CMD_SEEDSEAL: case G0_CMD_DOORKEYS:
        case G0_CMD_SLEEP: case G0_CMD_DOORNOSTR: case G0_CMD_DOORBTC:
        case G0_CMD_DOORPASSKEY: case G0_CMD_MODEDOOR:   /* generic doors, 30 Oct 2026 */
        case G0_CMD_PKSIGN: case G0_CMD_PKSCRUB: case G0_CMD_PKMASTER:   /* restorable passkeys, 30 Oct 2026 */
        case G0_CMD_UVSET: case G0_CMD_UVCHECK: case G0_CMD_UVCLEAR:     /* user verification, 31 Oct 2026 */
        case G0_CMD_PINKEY: case G0_CMD_PINFORGET: case G0_CMD_PINCHECK: /* PIN mods, 13 Dec 2026 */
        case G0_CMD_RDP:                                                 /* v25: readout lock */
        case G0_CMD_VAULT:                                               /* vault records, 2 Nov 2026 */
        case G0_CMD_ENTSEAL: case G0_CMD_WIPEALL: case G0_CMD_SLEEPDEEP:
        case G0_CMD_SEEDSTORE: case G0_CMD_SEEDGET: case G0_CMD_DOOR1LOCK:
        case G0_CMD_SIGN_INIT: case G0_CMD_AE_FINISH: case G0_CMD_BTCSIGN_INIT: case G0_CMD_MSGSIGN_INIT:   /* anti-exfil, 27 Oct 2026 */
        case G0_CMD_EM_HEADER: case G0_CMD_EM_SET: case G0_CMD_EM_CER_INIT: case G0_CMD_EM_CER_FIN:       /* Emberwill, 28 Oct 2026 */
        case G0_CMD_EM_COMMIT: case G0_CMD_EM_PROOF: case G0_CMD_EM_LIFE: case G0_CMD_EM_STATUS:
        case G0_CMD_EM_RELEASE: case G0_CMD_EM_PULSE: case G0_CMD_EM_CLEAR: case G0_CMD_EM_AWAY: case G0_CMD_EM_SAVE:
#ifdef FAV_PQV
        case G0_CMD_PQV:                                                 /* vault TEST image */
#endif
#ifdef FAV_PRESS
        case G0_CMD_PRESS:                                               /* v34, U375 */
#endif
#ifdef U3_UPDATE
        case G0_CMD_UPD_BEGIN: case G0_CMD_UPD_WRITE: case G0_CMD_UPD_PREPARE: case G0_CMD_UPD_COMMIT:   /* u3: signer updates */
        case G0_CMD_UPD_RESTART: case G0_CMD_BOOT_REPORT:
#endif
            if (accepting()) { g_cmd_pending = s_rx[1]; g_status = G0_ST_BUSY; }
            break;
        case G0_CMD_RESET: g_reset_pending = 1; break;
        /* SE power: applied here, in the ISR, with NO status change (see the
         * SEPWR block by the command table). ON is unconditional — it is the
         * safe direction and the ESP32's first word after a wake. */
        case G0_CMD_SEPWR_ON:  se_ena_write(1); break;
        case G0_CMD_SEPWR_OFF: if (accepting()) se_ena_write(0); break;
        default: break;
        }
        break;
    case G0_REG_HASH_IN:
        if (plen == 32 && accepting()) { memcpy(g_hash_in, s_rx + 1, 32); g_hash_in_valid = 1; }
        break;
#ifdef FAV_PRESS
    case G0_REG_PRESS_IN:  /* v34: what the next press approves, exactly 514 or dropped */
        if (plen == PRESS_IN_LEN && accepting()) { memcpy(g_press_in, s_rx + 1, PRESS_IN_LEN); g_press_in_valid = 1; }
        break;
#endif
#ifdef U3_UPDATE
    case G0_REG_UPD_IN:    /* u3: signer update block, exactly 260 or dropped */
        if (plen == UPD_IN_LEN && accepting()) { memcpy(g_upd_in, s_rx + 1, UPD_IN_LEN); g_upd_in_valid = 1; }
        break;
#endif
    case G0_REG_KEYS_IN:
        if (plen == KEYS_LEN && accepting()) { memcpy(g_keys_in, s_rx + 1, KEYS_LEN); g_keys_in_valid = 1; }
        break;
    case G0_REG_SEED_IN:   /* v3, invariant 1: exactly 96 or dropped */
        if (plen == SEED_IN_LEN && accepting()) { memcpy(g_seed_in, s_rx + 1, SEED_IN_LEN); g_seed_in_valid = 1; }
        break;
    case G0_REG_BTC_IN:    /* v3, invariant 1: exactly 416 or dropped */
        if (plen == BTC_REQ_LEN && accepting()) { memcpy(g_btc_in, s_rx + 1, BTC_REQ_LEN); g_btc_in_valid = 1; }
        break;
    case G0_REG_ENT_IN:    /* v4, invariant 1: exactly 96 or dropped */
        if (plen == SEED_IN_LEN && accepting()) { memcpy(g_ent_in, s_rx + 1, SEED_IN_LEN); g_ent_in_valid = 1; }
        break;
    case G0_REG_STORE_IN:  /* v5.1, invariant 1: exactly 97 or dropped */
        if (plen == STORE_IN_LEN && accepting()) { memcpy(g_store_in, s_rx + 1, STORE_IN_LEN); g_store_in_valid = 1; }
        break;
    case G0_REG_PASS_IN:   /* v4, invariant 1: exactly 101 or dropped; content is opaque */
        if (plen == PASS_IN_LEN && accepting()) { memcpy(g_pass_in, s_rx + 1, PASS_IN_LEN); g_pass_in_valid = 1; }
        break;
    case G0_REG_AE_IN:     /* anti-exfil, invariant 1: exactly 64 or dropped; both halves are opaque 32-byte fields */
        if (plen == AE_IN_LEN && accepting()) { memcpy(g_ae_in, s_rx + 1, AE_IN_LEN); g_ae_in_valid = 1; }
        break;
    case G0_REG_PK_IN:     /* restorable passkeys, invariant 1: exactly 97 or dropped */
        if (plen == PK_IN_LEN && accepting()) { memcpy(g_pk_in, s_rx + 1, PK_IN_LEN); g_pk_in_valid = 1; }
        break;
    case G0_REG_PKM_IN:    /* v19: the passkey master's inner layer from the passkey session, exactly 64 or dropped */
        if (plen == PKM_IN_LEN && accepting()) { memcpy(g_pkm_in, s_rx + 1, PKM_IN_LEN); g_pkm_valid = 1; }
        break;
    case G0_REG_VAULT_IN:  /* vault records, invariant 1: exactly 514 or dropped */
        if (plen == VLT_IN_LEN && accepting()) { memcpy(g_vlt_in, s_rx + 1, VLT_IN_LEN); g_vlt_in_valid = 1; }
        break;
    case G0_REG_AE_T:      /* anti-exfil, invariant 1: exactly 32 or dropped */
        if (plen == 32 && accepting()) { memcpy(g_ae_t, s_rx + 1, 32); g_ae_t_valid = 1; }
        break;
    case G0_REG_RELAY_IN:
        /* Only while a frame is out, only a self-consistent length. Accepting it
         * moves STATUS to BUSY right here so the ESP32's next poll cannot re-pump. */
        if (g_status == G0_ST_NEED_RELAY && plen >= 2 + 2 && plen <= 2 + RELAY_MAX &&
            (((size_t)s_rx[1] << 8) | s_rx[2]) == plen - 2) {
            memcpy(g_relay_in, s_rx + 3, plen - 2);
            g_relay_in_len = (uint16_t)(plen - 2);
            g_status = G0_ST_BUSY;
            g_relay_in_ready = 1;
        }
        break;
    default:
#ifdef FAV_PQV
        if (pqv_commit_write(s_reg, s_rx + 1, plen)) break;            /* vault TEST image registers */
#endif
        if (accepting()) (void)em_commit_write(s_reg, s_rx + 1, plen);   /* Emberwill registers, exact lengths */
        break;
    }
    if (plen) secure_wipe(s_rx + 1, plen);
}
/* Bytes are received ONE AT A TIME with our own counter. The HAL zeroes
 * XferCount on the STOP-after-short-write path (it files the early STOP as an
 * AF error and clears the handle before ListenCplt), so it cannot be used to
 * recover the length. Per-byte receive is ~90 us of ISR per byte at 100 kHz
 * on a 64 MHz core — irrelevant. */
/* 11bl (issue #47 item 6): clear what the current write has received. */
static void rx_wipe(void) {
    size_t w = (s_rx_n < RX_MAX) ? s_rx_n : RX_MAX;
    if (w) secure_wipe(s_rx, w);
    s_rx_n = 0;
}
static void rx_arm(I2C_HandleTypeDef *h) {
    uint8_t *dst = (s_rx_n < RX_MAX) ? &s_rx[s_rx_n] : &s_rx_sink;
    HAL_I2C_Slave_Seq_Receive_IT(h, dst, 1, I2C_NEXT_FRAME);
}
static void latch_write(void) {
    if (!s_writing) return;
    s_writing = 0;
    /* review 2 Nov 2026: an overlong write is not cut down to a valid one. It
     * selects its register and its payload is dropped (invariant 1). Before,
     * a 516+ byte write to VAULT_IN (plen = RX_MAX - 1) was accepted as 514. */
    size_t n = (s_rx_n <= RX_MAX) ? s_rx_n : 1;
    commit_write(n);
    /* 11bl (issue #47 item 6): wipe every byte this write put in s_rx, not
     * just an accepted payload. A write of the wrong length, or one longer than
     * RX_MAX, left its bytes (SEED_IN, KEYS_IN, PASS_IN...) in SRAM until the
     * next long write. */
    rx_wipe();
}

static void tx_next(I2C_HandleTypeDef *h) {
    const uint8_t *src = &s_tx_zero;
    switch (s_reg) {
    case G0_REG_STATUS:   src = (const uint8_t *)&g_status; break;
    case G0_REG_SIG_OUT:  if (g_status == G0_ST_SIG_READY && s_tx_idx < 64) src = &g_sig_out[s_tx_idx]; break;
    case G0_REG_SELFTEST:
        /* bytes 14..15 are live Stop-mode counters, refreshed on every read so
         * the ESP32 can see them after a sleep without the G0 rebooting.
         * v4 (23 Sep 2026): bytes 16..18 are the one-shot arms and the key
         * state, also live. The ESP32 reads them BEFORE it offers onboarding:
         * an onboard needs the MODERESET one-shot (canonical NEUTRAL), and on
         * a soft reboot it is already spent — without this the flow ran all
         * the way to "G0 mode reset failed" and looped through wipe+onboard
         * forever. Reporting the arm is not a security hole: reading it does
         * not consume it, and an RCE learns nothing it could not learn by
         * sending MODERESET (which WOULD consume it). */
        g_selftest[14] = g_sleep_entries; g_selftest[15] = g_sleep_wakes;
        g_selftest[16] = g_mode_reset_arm;
        g_selftest[17] = g_mode_btc_arm;
        g_selftest[18] = g_keys_valid;
        g_selftest[19] = g_door;                       /* v5: 0 unset / 1 NOSTR / 2 BTC / 3 PASSKEY (v9), live */
        g_selftest[20] = se_ena_level();               /* v6: SE051 ENA as driven right now (1 = SE powered) */
        g_selftest[21] = g_deep_entries;               /* v6: SLEEPDEEP (SE-cut) entries since the G0 last booted */
        g_selftest[22] = g_gen;                        /* v7 (v5.1): SE object generation, 0xFF = no keys */
        g_selftest[23] = 1;                            /* v8: anti-exfil present (every signing path is INIT + FINISH) */
        g_selftest[24] = g_mode_pk_arm;                /* v9 (30 Oct 2026): PASSKEY-door one-shot, live */
        g_selftest[25] = 1;                            /* v9: generic doors present (door 3 = PASSKEY, MODEDOOR); [19] may now read 3 */
#ifdef FAV_U3
        g_selftest[27] = 0x01                          /* u3: bit 0 = STM32U375 signer */
#ifdef U3_UPDATE
                       | 0x02                          /*     bit 1 = behind the locked bootloader: UPD_* and BOOT_REPORT */
#endif
#ifdef FAV_PRESS
                       | 0x04                          /*     bit 2 = nothing is released without a press felt here (press_glue.inc) */
#endif
                       ;
#endif
        g_selftest[26] = g_rdp_boot;                   /* v19: read protection, 0xAA none, 0xCC level 2, else level 1 (the KEY shows DEV UNIT unless 0xCC); v25: the boot snapshot, since a lock written this power-on may already show in FLASH->OPTR */
        if (s_tx_idx < SELFTEST_LEN) src = &g_selftest[s_tx_idx];
        break;
    case G0_REG_BTC_OUT:  if (g_status == G0_ST_SIG_READY && s_tx_idx < BTC_OUT_LEN) src = &g_btc_out[s_tx_idx]; break;   /* v3 */
    case G0_REG_VAULT_OUT: if (g_status == G0_ST_SIG_READY && s_tx_idx < VLT_OUT_LEN) src = &g_vlt_out[s_tx_idx]; break;   /* vault records */
    case G0_REG_EM_OUT:   if (g_status == G0_ST_SIG_READY && s_tx_idx < 3u + g_em_out_len) src = &g_em_out[s_tx_idx]; break;   /* Emberwill */
#ifdef FAV_PQV
    case G0_REG_PQV_OUT:  { const uint8_t *b = pqv_tx_byte(s_tx_idx); if (b) src = b; } break;   /* vault TEST image */
#endif
    case G0_REG_RELAY_OUT:                    /* header + payload, from byte 0, every read */
        if (g_status == G0_ST_NEED_RELAY && s_tx_idx < 2u + g_relay_out_len) src = &g_relay_out[s_tx_idx];
        break;
    default: break;   /* write-only or unknown registers read as 0x00 (invariant 3) */
    }
    s_tx_idx++;
    HAL_I2C_Slave_Seq_Transmit_IT(h, (uint8_t *)src, 1, I2C_NEXT_FRAME);
}

void HAL_I2C_AddrCallback(I2C_HandleTypeDef *h, uint8_t dir, uint16_t addr) {
    (void)addr;
    g_addr_wake = 1;              /* genuine address match — lets enter_stop_mode() exit its loop */
    if (dir == I2C_DIRECTION_TRANSMIT) {
        if (s_writing) rx_wipe();   /* 11bl: a write cut short by a new START is dropped, and wiped */
        s_writing = 1; s_rx_n = 0;
        rx_arm(h);
    } else {
        latch_write();           /* repeated START after write(reg) */
        s_tx_idx = 0;
        tx_next(h);
    }
}
void HAL_I2C_SlaveTxCpltCallback(I2C_HandleTypeDef *h) { tx_next(h); }
void HAL_I2C_SlaveRxCpltCallback(I2C_HandleTypeDef *h) {
    if (s_rx_n < 0xFFFF) s_rx_n++;
    rx_arm(h);
}
void HAL_I2C_ListenCpltCallback(I2C_HandleTypeDef *h) { latch_write(); HAL_I2C_EnableListen_IT(h); }
void HAL_I2C_ErrorCallback(I2C_HandleTypeDef *h) { HAL_I2C_EnableListen_IT(h); }

#ifndef FAV_U3
void SysTick_Handler(void) { HAL_IncTick(); }
void I2C1_IRQHandler(void) { HAL_I2C_EV_IRQHandler(&hi2c1); HAL_I2C_ER_IRQHandler(&hi2c1); }
#endif
