/* =============================================================================
 * u3_update.inc: signer firmware updates, the running side (U375 behind the
 * locked bootloader only: make BOOTED=1). Included by src/main.c.
 * =============================================================================
 * Owner's ruling 3 Dec 2026: the signer can be updated, owner-approved, never
 * pushed. The ESP32 carries the new image; this code writes it to the staging
 * area, shows nothing itself, and records the owner's approval only after a
 * FRESH press of ENTER read on PA8 (a press that starts after the request, so
 * the ESP32 cannot fake or reuse one). The bootloader does the rest at the
 * next start (g0/boot/boot_install.c): signature, floor, copy, check.
 *
 * Wire protocol (I2C 0x42, the same framing as every other command):
 *   register UPD_IN 0x40  W, exactly 260 bytes: u32 offset LE || 256 bytes
 *   UPD_BEGIN   0x40  erase staging and the install record. SIG_OUT "UPDB" [4]=1 [5]=rc
 *   UPD_WRITE   0x41  program UPD_IN at staging + offset (offset a multiple of
 *                     256, inside the 416 KB slot, target still erased).
 *                     SIG_OUT "UPDW" [5]=rc [8..11]=offset
 *   UPD_PREPARE 0x42  read the staged header, compute the measured hash M.
 *                     SIG_OUT "UPDP" [5]=rc [8..11]=version [12..15]=floor
 *                     [16..19]=running version [20..51]=M. The ESP32 shows the
 *                     version and the first bytes of M and asks for ENTER.
 *   UPD_COMMIT  0x43  M again (the staged bytes must not have changed since
 *                     PREPARE), a right PINCHECK for an update (the VAULT PIN,
 *                     checked by this chip, HASH_IN[1] = 'U') in the 60 s
 *                     before, used once (14 Dec 2026), then wait up to 30 s for a fresh ENTER press,
 *                     then write the install record. SIG_OUT "UPDC" [5]=rc
 *   UPD_RESTART 0x44  only after a COMMIT this power-on life: reset this chip
 *                     (the ESP32 reads UPDC first). The bootloader installs.
 *   BOOT_REPORT 0x45  what the bootloader found at this start (TAMP BKP2..14):
 *                     SIG_OUT "BOOT" [4]=1 [8..39]=M [40..43]=version
 *                     [44..47]="FB"|key kind|result [48..51]=floor
 *                     [52..55]=locks seen (BL_* in boot_main.c) [56..59]=install result
 * rc: 0 ok, 0xE1 bad request, 0xE2 erase failed, 0xE3 write failed or target not
 *     erased, 0xE4 header not valid, 0xE5 below the floor, 0xE6 changed since
 *     PREPARE (or no PREPARE), 0xE7 no ENTER press in time, 0xE8 aborted (RESET),
 *     0xE9 install record did not read back, 0xEA no VAULT PIN checked just before.
 * ========================================================================== */
#include "boot_image.h"

#define G0_REG_UPD_IN       0x40
#define G0_CMD_UPD_BEGIN    0x40
#define G0_CMD_UPD_WRITE    0x41
#define G0_CMD_UPD_PREPARE  0x42
#define G0_CMD_UPD_COMMIT   0x43
#define G0_CMD_UPD_RESTART  0x44
#define G0_CMD_BOOT_REPORT  0x45
#define UPD_IN_LEN          260u
#define UPD_ENTER_MS        30000u

static uint8_t g_upd_in[UPD_IN_LEN]; static volatile uint8_t g_upd_in_valid = 0;
static uint8_t g_upd_m[32]; static uint32_t g_upd_ver = 0; static uint8_t g_upd_prepared = 0, g_upd_committed = 0;

static uint32_t upd_le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static void upd_put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void upd_out(char c3, uint8_t rc) { g_sig_out[0] = 'U'; g_sig_out[1] = 'P'; g_sig_out[2] = 'D'; g_sig_out[3] = (uint8_t)c3; g_sig_out[4] = 1; g_sig_out[5] = rc; }
static uint32_t upd_floor(void) { return ((TAMP->BKP11R >> 16) == 0x4642u) ? TAMP->BKP12R : 0; }   /* what the bootloader read this start */
/* The VAULT PIN for this COMMIT (main.c, UPD_PIN_MS): one right PINCHECK marked
 * for an update, at most UPD_PIN_MS before, used once. 1 = armed. */
static int upd_pin_take(void) {
    const int ok = g_upd_pin_armed && (uint32_t)(HAL_GetTick() - g_upd_pin_at) <= UPD_PIN_MS;
    g_upd_pin_armed = 0;
    return ok;
}
static uint32_t upd_running_ver(void) { return ((TAMP->BKP11R >> 16) == 0x4642u) ? TAMP->BKP10R : 0; }

/* ---- ENTER on PA8 (KEYPQ1): active low, external 10k pull-up, BAT54WS
 * to the ESP32 so the ESP32 can read the button but never pull it low. ---- */
static void upd_enter_init(void) {
    __HAL_RCC_GPIOA_CLK_ENABLE();
    GPIO_InitTypeDef g = {0}; g.Pin = GPIO_PIN_8; g.Mode = GPIO_MODE_INPUT; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(GPIOA, &g);
}
static int upd_enter_down(void) { return HAL_GPIO_ReadPin(GPIOA, GPIO_PIN_8) == GPIO_PIN_RESET; }
/* A fresh press: nothing counts in the first 300 ms after the request; the
 * button must then be seen up for 50 ms (a press already held does not
 * count), then down for 30 ms. 1 = pressed, 0 = timed out, -1 = RESET. */
static int upd_wait_fresh_enter(uint32_t timeout_ms) {
    upd_enter_init();
    const uint32_t t0 = HAL_GetTick();
    uint32_t up_since = 0, down_since = 0; int armed = 0;
    for (;;) {
        const uint32_t now = HAL_GetTick();
        if (g_reset_pending) return -1;
        if (now - t0 > timeout_ms) return 0;
        if (now - t0 < 300u) { up_since = 0; continue; }
        if (!upd_enter_down()) {
            down_since = 0;
            if (!up_since) up_since = now;
            if (now - up_since >= 50u) armed = 1;
        } else {
            up_since = 0;
            if (!armed) continue;
            if (!down_since) down_since = now;
            if (now - down_since >= 30u) return 1;
        }
    }
}

/* ---- flash: staging (bank 2 pages 0..103) and the record page (104) ---- */
static int upd_erase(uint32_t first_page, uint32_t n) {
    FLASH_EraseInitTypeDef e = {0}; uint32_t err = 0;
    e.TypeErase = FLASH_TYPEERASE_PAGES; e.Banks = FLASH_BANK_2; e.Page = first_page; e.NbPages = n;
    if (HAL_FLASH_Unlock() != HAL_OK) return 0;
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS);
    const int ok = HAL_FLASHEx_Erase(&e, &err) == HAL_OK && err == 0xFFFFFFFFu;
    HAL_FLASH_Lock();
    return ok;
}
static int upd_prog(uint32_t addr, const uint8_t *d, uint32_t n) {   /* n a multiple of 8 */
    if (HAL_FLASH_Unlock() != HAL_OK) return 0;
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS);
    int ok = 1;
    for (uint32_t i = 0; ok && i < n; i += 8) {
        uint64_t dw; memcpy(&dw, d + i, 8);
        if (u3_flash_prog_dw(FLASH_TYPEPROGRAM_DOUBLEWORD, addr + i, dw) != HAL_OK) ok = 0;
    }
    HAL_FLASH_Lock();
    return ok && memcmp((const void *)addr, d, n) == 0;
}
#define UPD_STAGE_PAGE0 ((BI_STAGE_ADDR - 0x08080000u) / BI_PAGE)        /* bank 2 page 0 */
#define UPD_CTRL_PAGE   ((BI_CTRL_ADDR - 0x08080000u) / BI_PAGE)         /* bank 2 page 104 */
typedef char upd_layout[(BI_STAGE_ADDR == 0x08080000u && UPD_CTRL_PAGE == UPD_STAGE_PAGE0 + BI_SLOT_SIZE / BI_PAGE) ? 1 : -1];

/* M of the staged image, the same bytes boot_check hashes. 0 = header not valid. */
static int upd_measure(uint8_t m[32], uint32_t *ver) {
    const uint8_t *h = (const uint8_t *)BI_STAGE_ADDR;
    if (upd_le32(h) != BI_MAGIC || upd_le32(h + 4) != BI_HDR_VER) return 0;
    const uint32_t len = upd_le32(h + 12), sl = upd_le32(h + 16);
    if (len < BI_IMAGE_MIN || len > BI_SLOT_SIZE || sl == 0 || sl > BI_SIG_MAX) return 0;
    if (BI_IMAGE_OFF + ((len + 15u) & ~15u) + sl > BI_SLOT_SIZE) return 0;
    sha256_ctx c; sha256_init(&c);
    sha256_update(&c, (const uint8_t *)BI_LABEL, sizeof(BI_LABEL) - 1);
    sha256_update(&c, h, BI_HDR_LEN);
    sha256_update(&c, h + BI_IMAGE_OFF, len);
    sha256_final(&c, m);
    *ver = upd_le32(h + 8);
    return 1;
}

static int do_upd(uint8_t cmd) {
    memset(g_sig_out, 0, 64);
    switch (cmd) {
    case G0_CMD_UPD_BEGIN:
        g_upd_prepared = 0; g_upd_committed = 0;
        upd_out('B', upd_erase(UPD_STAGE_PAGE0, BI_SLOT_SIZE / BI_PAGE + 1u) ? 0 : 0xE2);   /* staging and the record page */
        return 0;
    case G0_CMD_UPD_WRITE: {
        const uint32_t off = upd_le32(g_upd_in);
        upd_out('W', 0); upd_put32(g_sig_out + 8, off);
        if (!g_upd_in_valid || (off & 0xFFu) || off >= BI_SLOT_SIZE) { g_sig_out[5] = 0xE1; return 0; }
        const uint8_t *t = (const uint8_t *)(BI_STAGE_ADDR + off);
        for (uint32_t i = 0; i < 256; i++) if (t[i] != 0xFF) { g_sig_out[5] = 0xE3; return 0; }
        g_upd_prepared = 0;                                    /* any write cancels an earlier PREPARE */
        if (!upd_prog(BI_STAGE_ADDR + off, g_upd_in + 4, 256)) g_sig_out[5] = 0xE3;
        secure_wipe(g_upd_in, sizeof g_upd_in); g_upd_in_valid = 0;   /* each block is used once */
        return 0; }
    case G0_CMD_UPD_PREPARE: {
        uint32_t v = 0; upd_out('P', 0);
        g_upd_prepared = 0;
        if (!upd_measure(g_upd_m, &v)) { g_sig_out[5] = 0xE4; return 0; }
        const uint32_t fl = upd_floor();
        upd_put32(g_sig_out + 8, v); upd_put32(g_sig_out + 12, fl); upd_put32(g_sig_out + 16, upd_running_ver());
        memcpy(g_sig_out + 20, g_upd_m, 32);
        if (v < fl) { g_sig_out[5] = 0xE5; return 0; }
        g_upd_ver = v; g_upd_prepared = 1;
        return 0; }
    case G0_CMD_UPD_COMMIT: {
        uint8_t m[32]; uint32_t v = 0; upd_out('C', 0);
        if (!g_upd_prepared || !upd_measure(m, &v) || v != g_upd_ver || memcmp(m, g_upd_m, 32)) { g_sig_out[5] = 0xE6; return 0; }
        if (!upd_pin_take()) { g_sig_out[5] = 0xEA; return 0; }   /* 14 Dec 2026: no VAULT PIN checked by this chip just before */
        const int p = upd_wait_fresh_enter(UPD_ENTER_MS);
        if (p <= 0) { g_sig_out[5] = p < 0 ? 0xE8 : 0xE7; return 0; }
        uint8_t rec[BI_CTRL_LEN]; memset(rec, 0, sizeof rec);
        upd_put32(rec, BI_INST_MAGIC); upd_put32(rec + 4, v); memcpy(rec + 8, m, 32); upd_put32(rec + 40, ~BI_INST_MAGIC);
        const uint8_t *r = (const uint8_t *)BI_CTRL_ADDR;
        int empty = 1; for (uint32_t i = 0; i < BI_CTRL_LEN; i++) if (r[i] != 0xFF) empty = 0;
        if (!empty && !upd_erase(UPD_CTRL_PAGE, 1)) { g_sig_out[5] = 0xE9; return 0; }
        if (!upd_prog(BI_CTRL_ADDR, rec, BI_CTRL_LEN)) { g_sig_out[5] = 0xE9; return 0; }
        g_upd_committed = 1; g_upd_prepared = 0;
        return 0; }
    case G0_CMD_UPD_RESTART:
        if (!g_upd_committed) { upd_out('R', 0xE1); return 0; }
        HAL_Delay(20);
        NVIC_SystemReset();                                     /* the bootloader installs; the life token survives a reset */
        return 0;
    case G0_CMD_BOOT_REPORT: {
        g_sig_out[0] = 'B'; g_sig_out[1] = 'O'; g_sig_out[2] = 'O'; g_sig_out[3] = 'T'; g_sig_out[4] = 1;
        const volatile uint32_t *b = &TAMP->BKP2R;
        for (int i = 0; i < 13; i++) upd_put32(g_sig_out + 8 + 4 * i, b[i]);
        return 0; }
    default:
        return -1;
    }
}
