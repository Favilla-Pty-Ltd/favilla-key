/* =========================================================================
 * v25 (25 Nov 2026): the readout lock, set by the owner of a dev unit.
 *
 * Dev units ship with the G0 unlocked (RDP level 0, option byte 0xAA), so an
 * owner can read the G0 back with an ST-LINK and compare it with the published
 * build (REPRODUCE.md). Settings on the KEY then lets the owner lock it, one
 * way only:
 *   level 1 (0xBB): flash cannot be read over SWD. Going back to level 0 is
 *                   possible with an ST-LINK, but the chip erases all of its
 *                   flash first (the firmware and K_SE / K_G0), so the keys
 *                   are gone with it.
 *   level 2 (0xCC): SWD is off for good. Nothing can read, debug or reflash
 *                   the G0 again, and nothing can undo it. Production units
 *                   are set to level 2 at the factory.
 *
 * Setting it: VAULT op 10 RDPLOCK (vault_glue.inc), data = 1 or 2. Gated as
 * SETLIM: straight after a right UVCHECK (the PIN entered on the KEY), in a
 * PASSKEY life, and only once the passkey master has been read from the SE,
 * which the SE allows only inside the passkey PIN session. So code on the
 * ESP32 cannot lock the G0 without the owner's PIN reaching the SE. Only
 * upward: a level at or below the one already programmed is refused.
 * VAULT out: [0] result (0 ok, 0xE4 not higher, 0xE5 option write failed,
 * 0xE6 did not read back as written, v26: 0xE8 level 2 with an unsafe BOR) [1] level byte at power-on [2] level
 * byte programmed.
 *
 * Reading it: command G0_CMD_RDP 0x2A, no gate. HASH_IN (32) =
 * "FAVILLA-RDP-v1" (14 bytes), two zero bytes, [16] op, [17..31] zero;
 * anything else is refused (0xE1).
 *   op 0 STATE  the level now and the level programmed for the next power-on.
 *   op 1 IMAGE  SHA-256 of this G0's own firmware image, from FLASH_BASE to
 *               the end of the .data load image: the same bytes as
 *               firmware.bin, so it matches the hash REPRODUCE.md publishes.
 *               A convenience check, not a proof: a G0 running other
 *               firmware could report any hash, and the ESP32 draws the
 *               screen. The proof is an ST-LINK read-back before locking.
 * SIG_OUT (64): "RDPL" [4]=1 [5] result [6] level byte at power-on
 *   [7] level byte programmed (takes hold at the next power-on)
 *   [8..11] image length LE [12..43] image SHA-256 (IMAGE only)
 *   v26: [44..47] FLASH->OPTR LE, [48] 1 = BOR safe for level 2.
 * Results: 0 ok, 0xE1 bad request, 0xE7 image length out of range.
 *
 * The new level is written to the option bytes and NOT launched (no
 * OBL_LAUNCH, so no reset here): it is loaded at the next power-on reset,
 * the same physical event the life token and the one-shots already hang on.
 * Until then FLASH->OPTR may already show the written value, so "now" is the
 * snapshot main() took at boot (g_rdp_boot), and "next" is read from the
 * option byte area itself.
 *
 * ========================================================================= */
#define G0_CMD_RDP 0x2A
#define RDP_E_REQ    0xE1
#define RDP_E_LEVEL  0xE4
#define RDP_E_WRITE  0xE5
#define RDP_E_VERIFY 0xE6
#define RDP_E_IMAGE  0xE7
#define RDP_E_BOR    0xE8   /* v26: level 2 refused, the brown-out reset could reset the G0 without the ESP32 */
#ifndef FAV_U3
#define RDP_IMG_MAX  120832u   /* board_upload.maximum_size: the image never reaches the data pages */
#else
#define RDP_IMG_MAX  U3_IMAGE_CAP   /* u3/u3_plat.h, the linker script's FLASH length */
#endif

#ifndef FAV_OB_OPTR_PTR
#define FAV_OB_OPTR_PTR ((volatile const uint32_t *)0x1FFF7800u)   /* RM0444: user and read protection option bytes */
#endif
#ifndef RDP_CLEAR_FLASH_ERRORS
#define RDP_CLEAR_FLASH_ERRORS() (FLASH->SR = FLASH_SR_CLEAR)   /* the HAL's own "every SR error flag and EOP" */
#endif
#ifndef FAV_IMG_BASE
#define FAV_IMG_BASE FLASH_BASE                /* u3: the image may start behind a bootloader */
#endif
#ifndef FAV_IMG_LEN
extern uint32_t _sidata, _sdata, _edata;   /* the startup file copies .data from _sidata: the last bytes firmware.bin holds */
#define FAV_IMG_LEN() ((uint32_t)&_sidata - FLASH_BASE + ((uint32_t)&_edata - (uint32_t)&_sdata))
#endif

static uint8_t rdp_rank(uint8_t b) { return b == 0xAA ? 0 : b == 0xCC ? 2 : 1; }   /* anything that is not AA or CC is level 1 */
static uint8_t rdp_next(void) { return (uint8_t)(*FAV_OB_OPTR_PTR & 0xFFu); }

static void rdp_out(uint8_t res) {
    g_sig_out[0]='R'; g_sig_out[1]='D'; g_sig_out[2]='P'; g_sig_out[3]='L'; g_sig_out[4]=1;
    g_sig_out[5] = res; g_sig_out[6] = g_rdp_boot; g_sig_out[7] = rdp_next();
}

static int rdp_program(uint8_t code) {
    int ok = 0;
    if (HAL_FLASH_Unlock() != HAL_OK) return 0;
    RDP_CLEAR_FLASH_ERRORS();   /* a stale error flag would fail the wait inside OBProgram */
    if (HAL_FLASH_OB_Unlock() == HAL_OK) {
        FLASH_OBProgramInitTypeDef ob; memset(&ob, 0, sizeof ob);
        ob.OptionType = OPTIONBYTE_RDP;              /* RDP only: the HAL keeps every user option bit as it is */
        ob.RDPLevel = code;
        ok = (HAL_FLASHEx_OBProgram(&ob) == HAL_OK);
        HAL_FLASH_OB_Lock();
    }
    HAL_FLASH_Lock();
    return ok;
}

/* v26 (26 Nov 2026, audit #79): level 2 freezes every option byte for good,
 * the brown-out reset (BOR) settings with it. The life token (one-shots, door
 * memory) rests on the G0 only restarting when the ESP32 restarts too: on a
 * dip the ESP32's brown-out detector (level 7) must fire first. The G0's own
 * POR/PDR (~1.6 V) is well below it; an enabled BOR whose falling threshold is
 * level 2 or 3 (~2.5 / ~2.8 V, RM0444) could restart the G0 alone, with the
 * ESP32 (and anything running on it) carrying on. So level 2 needs BOR off, or
 * its falling level at 0 or 1 (~2.0 / ~2.2 V). Level 1 can still be undone,
 * so it does not need this. Exposed for the tests as rdp_bor_ok(). */
#ifndef FAV_OPTR_NOW
#define FAV_OPTR_NOW() (FLASH->OPTR)
#endif
#ifndef FAV_U3
static int rdp_bor_ok(uint32_t optr) {
    if (!(optr & (1u << 8))) return 1;              /* BOR_EN = 0: POR/PDR only */
    return ((optr >> 11) & 3u) <= 1u;               /* BORF_LEV (falling) 0 or 1 */
}
#else
/* U375 (the HAL's OB_BOR_LEVEL_0..4): BOR is always on; BOR_LEV (bits 8..10) 0 = ~1.7 V, 1 = ~2.0 V,
 * 2 = ~2.2 V, 3 = ~2.5 V, 4 = ~2.8 V. The same rule as the G0: level 0 or 1 only. */
static int rdp_bor_ok(uint32_t optr) { return ((optr >> 8) & 7u) <= 1u; }
#endif

/* VAULT op RDPLOCK, after its gate (vault_glue.inc): op 1 or 2. Returns the result byte. */
static uint8_t rdp_lock(uint8_t level) {
    if (level < 1 || level > 2 || level <= rdp_rank(rdp_next())) return RDP_E_LEVEL;   /* already there, higher, or already programmed */
    if (level == 2 && !rdp_bor_ok(FAV_OPTR_NOW())) return RDP_E_BOR;
    const uint8_t code = (level == 2) ? 0xCC : 0xBB;
    if (!rdp_program(code)) return RDP_E_WRITE;
    return rdp_next() == code ? 0 : RDP_E_VERIFY;
}

static int do_rdp(void) {
    static const uint8_t lab[14] = { 'F','A','V','I','L','L','A','-','R','D','P','-','v','1' };
    memset(g_sig_out, 0, 64);
    uint8_t bad = !g_hash_in_valid || memcmp(g_hash_in, lab, 14) != 0 || g_hash_in[14] || g_hash_in[15] || g_hash_in[16] > 1;
    for (int i = 17; i < 32 && !bad; i++) if (g_hash_in[i]) bad = 1;
    if (bad) { rdp_out(RDP_E_REQ); return 0; }
    if (g_hash_in[16] == 1) {
        const uint32_t n = FAV_IMG_LEN();
        if (n < 1024u || n > RDP_IMG_MAX) { rdp_out(RDP_E_IMAGE); return 0; }
        sha256((const uint8_t *)FAV_IMG_BASE, n, g_sig_out + 12);
        g_sig_out[8] = (uint8_t)n; g_sig_out[9] = (uint8_t)(n >> 8); g_sig_out[10] = (uint8_t)(n >> 16); g_sig_out[11] = (uint8_t)(n >> 24);
    }
    { const uint32_t o = FAV_OPTR_NOW(); g_sig_out[44] = (uint8_t)o; g_sig_out[45] = (uint8_t)(o >> 8); g_sig_out[46] = (uint8_t)(o >> 16); g_sig_out[47] = (uint8_t)(o >> 24); }   /* v26: the user option word, for the BOR check */
    g_sig_out[48] = (uint8_t)rdp_bor_ok(FAV_OPTR_NOW());
    rdp_out(0);
    return 0;
}
