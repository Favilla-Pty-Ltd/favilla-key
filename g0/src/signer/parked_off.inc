/* signer/parked_off.inc: part of src/main.c, in images built without Emberwill (-DFAV_NO_EMBER).
 * Emberwill is parked (docs/PARKED_FEATURES.md) and its code is in g0/parked/, outside this image. What is left here
 * keeps its command numbers taken, refuses every one of them, and accepts none of its registers. Its flash pages
 * are never read or written, so an image that has Emberwill finds them as they were. */

#define G0_REG_EM_OUT      0x1F
#define G0_CMD_EM_HEADER   0x30
#define G0_CMD_EM_SET      0x31
#define G0_CMD_EM_CER_INIT 0x32
#define G0_CMD_EM_CER_FIN  0x33
#define G0_CMD_EM_COMMIT   0x34
#define G0_CMD_EM_PROOF    0x35
#define G0_CMD_EM_LIFE     0x36
#define G0_CMD_EM_STATUS   0x37
#define G0_CMD_EM_RELEASE  0x38
#define G0_CMD_EM_PULSE    0x39
#define G0_CMD_EM_CLEAR    0x3A
#define G0_CMD_EM_AWAY     0x3B
#define G0_CMD_EM_SAVE     0x3C
static uint8_t g_em_out[3]; static uint16_t g_em_out_len = 0;
static void em_glue_boot(void) {}
static void em_glue_tier1(int nostr) { (void)nostr; }
static void em_glue_abort(void) {}
static void em_glue_tick(void) {}
static void em_glue_wipe_transient(void) {}
static int do_em(uint8_t cmd) { (void)cmd; return -1; }
static int em_cmd(uint8_t c) { (void)c; return 0; }
static int em_door_permits(uint8_t c) { return (c >= G0_CMD_EM_HEADER && c <= G0_CMD_EM_SAVE) ? 0 : -1; }
static int em_commit_write(uint8_t reg, const uint8_t *p, size_t plen) { (void)reg; (void)p; (void)plen; return 0; }

/* A doubleword cut short by a power loss raises an ECC double-error NMI when it is read. The key, seed and PIN try
 * records reject the bad bytes themselves, so acknowledge it and go on; without this the chip would stop at every
 * start (29 Dec 2026: this handler was in ember_glue.inc only, so images without Emberwill had none). Anything else
 * that raises an NMI stops the core. */
#ifndef FAV_U3
#define FAV_ECCD_PENDING() (FLASH->ECCR & FLASH_ECCR_ECCD)
#define FAV_ECCD_CLEAR()   (FLASH->ECCR |= FLASH_ECCR_ECCD)
#else
#define FAV_ECCD_PENDING() (FLASH->ECCDR & FLASH_ECCDR_ECCD)
#define FAV_ECCD_CLEAR()   (FLASH->ECCDR = FLASH_ECCDR_ECCD)   /* write 1 to clear */
#endif
void NMI_Handler(void) {
    if (FAV_ECCD_PENDING()) { FAV_ECCD_CLEAR(); return; }
    for (;;) { }
}
