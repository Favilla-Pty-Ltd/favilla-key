/* =============================================================================
 * u3_plat.h: the STM32U375KGU6 signer board (KEYPQ1), Dec 2026
 * =============================================================================
 * The signer firmware in g0/src is built twice from the same files:
 *   - for the G0B1 (PlatformIO, g0/platformio.ini), unchanged, and
 *   - for the U375 (g0/u3/Makefile, -DFAV_U3), with this header in place of
 *     stm32g0xx_hal.h.
 * The I2C protocol (address 0x42, every register and command) is the same on
 * both, so the ESP32 talks to either. Everything chip-specific for the U375
 * is here and in u3_plat.inc; src/ files only choose between the two with
 * #ifdef FAV_U3.
 *
 * Board pins: CHECK AGAINST THE KEYPQ1 SCHEMATIC before the first flash.
 *   PB6  pin 29  I2C1_SCL  (AF4)  to the ESP32 bus
 *   PB7  pin 30  I2C1_SDA  (AF4)  (also BOOT0 at reset: the I2C pull-up holds it high)
 *   SE051 ENA: U3_SE_ENA_PORT / U3_SE_ENA_PIN below
 * ========================================================================== */
#pragma once
#include "stm32u3xx_hal.h"

/* Where the image runs and how big it may be: the linker's FLASH region.
 *   plain (make):          0x08000000, 448 KB, no bootloader (bench only)
 *   booted (make BOOTED=1): behind the locked bootloader, in its slot
 *                          (g0/boot/boot_image.h): 0x08008400, up to the
 *                          slot end less room for the largest signature. */
#ifdef U3_BOOTED
/* TrustZone (4 Dec 2026, option 3): the firmware is the NON-SECURE half;
 * g0/boot/boot_main.c is the secure half and keeps the top 4 KB of SRAM. */
#define U3_IMAGE_BASE    0x08008400u
#define U3_IMAGE_CAP     0x63C00u          /* 0x68000 slot - 0x400 header - 16 KB signature */
#define U3_RAM_TOP       0x2003F000u
#define U3_UPDATE        1                 /* signer updates: u3/u3_update.inc */
#else
#define U3_RAM_TOP       0x20040000u
#define U3_IMAGE_BASE    0x08000000u
#define U3_IMAGE_CAP     0x70000u          /* 448 KB */
#endif
/* The readout-lock IMAGE hash (src/rdp_glue.inc) covers this image, from its base. */
extern uint32_t _sidata, _sdata, _edata;
#define FAV_IMG_BASE     U3_IMAGE_BASE
#define FAV_IMG_LEN()    ((uint32_t)&_sidata - U3_IMAGE_BASE + ((uint32_t)&_edata - (uint32_t)&_sdata))

/* SE051 ENA (SE051_WAKE net). PB0, pin 14, on the KEYPQ1 draft: confirm. */
#ifndef U3_SE_ENA_PORT
#define U3_SE_ENA_PORT   GPIOB
#define U3_SE_ENA_PIN    GPIO_PIN_0
#define U3_SE_ENA_CLK()  __HAL_RCC_GPIOB_CLK_ENABLE()
#endif
#define SE_ENA_PORT      U3_SE_ENA_PORT
#define SE_ENA_PIN       U3_SE_ENA_PIN

/* Reset cause. The G0's PWRRSTF ("power-on or brown-out") is BORRSTF on the
 * U3: set by a power-on and by a brown-out, the same physical event the life
 * token in main.c keys on. */
#define RCC_CSR_PWRRSTF  RCC_CSR_BORRSTF

/* Flash programming. The G0 HAL takes the doubleword itself; the U3 HAL takes
 * the address of the data. key_store.c is shared, so its calls are routed
 * through this one adapter (a doubleword is 8 bytes on both chips). */
static inline HAL_StatusTypeDef u3_flash_prog_dw(uint32_t type, uint32_t addr, uint64_t dw) {
    return HAL_FLASH_Program(type, addr, (uint32_t)&dw);
}
#define HAL_FLASH_Program(t, a, d) u3_flash_prog_dw((t), (a), (d))

/* Readout lock (src/rdp_glue.inc). The U3 option bytes are not mapped as
 * flash: FLASH->OPTR is loaded from them at power-on, and holds a value
 * written since (taking hold at the next power-on), so it is both "next" and,
 * as snapshotted at boot in main(), "now". To verify on the bench: read
 * OPTR after an RDP write and before the power cycle. */
#define FAV_OB_OPTR_PTR         (&FLASH->OPTR)
#define RDP_CLEAR_FLASH_ERRORS() __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS)

/* The TRNG, mixed into main.c's entropy pool (entropy_mix). Clocked from HSI48
 * (SystemClock_Config turns it on), HAL defaults: ST's configuration with the
 * clock-error and seed-error checks on. Returns 1 with 32 fresh bytes, 0 if
 * the RNG reports any error (the caller then adds nothing). The handle is
 * re-initialised after a Stop, since the clocks were set again. */
static int u3_rng_ok_once __attribute__((unused)) = 0;
static inline int u3_rng_read(uint8_t out[32]) {
    static RNG_HandleTypeDef h;
    if (!u3_rng_ok_once) {
        RCC_PeriphCLKInitTypeDef pc = {0};
        pc.PeriphClockSelection = RCC_PERIPHCLK_RNG; pc.RngClockSelection = RCC_RNGCLKSOURCE_HSI48;
        if (HAL_RCCEx_PeriphCLKConfig(&pc) != HAL_OK) return 0;
        __HAL_RCC_RNG_CLK_ENABLE();
        h.Instance = RNG; h.Init.ClockErrorDetection = RNG_CED_ENABLE;
        if (HAL_RNG_Init(&h) != HAL_OK) return 0;
        u3_rng_ok_once = 1;
    }
    for (int i = 0; i < 8; i++) {
        uint32_t w;
        if (HAL_RNG_GenerateRandomNumber(&h, &w) != HAL_OK) { HAL_RNG_DeInit(&h); u3_rng_ok_once = 0; return 0; }
        out[4*i] = (uint8_t)w; out[4*i+1] = (uint8_t)(w >> 8); out[4*i+2] = (uint8_t)(w >> 16); out[4*i+3] = (uint8_t)(w >> 24);
        w = 0;
    }
    return 1;
}

/* The life token's backup registers (TAMP->BKP0R/BKP1R, main.c). On this
 * package VBAT is tied to VDD inside, so like the G0 they keep their value
 * through a reset and lose it when the power goes. */
static inline void u3_bkp_enable(void) {
    __HAL_RCC_PWR_CLK_ENABLE();
    HAL_PWR_EnableBkUpAccess();
    __HAL_RCC_RTCAPB_CLK_ENABLE();      /* TAMP sits behind the RTC APB clock */
}

/* D8, the signer's own light (KEYPQ1, 24 Dec 2026): PA5, lit by a high, so it is dark while the chip
 * resets. On while a key is being used (dispatch) and through the start-up self-test, which shows it works.
 * Only this chip can drive it. */
static inline void u3_led(int on) { HAL_GPIO_WritePin(GPIOA, GPIO_PIN_5, on ? GPIO_PIN_SET : GPIO_PIN_RESET); }
static inline void u3_led_init(void) {
    __HAL_RCC_GPIOA_CLK_ENABLE();
    u3_led(1);
    GPIO_InitTypeDef g = {0};
    g.Pin = GPIO_PIN_5; g.Mode = GPIO_MODE_OUTPUT_PP; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(GPIOA, &g);
}
#define FAV_LED(on)      u3_led(on)
#define FAV_LED_INIT()   u3_led_init()

/* SE051 ENA: the same sequence as the G0 (main.c se_ena_init): output level
 * first, then the mode, so the pin goes from hi-Z (pull-up holding ENA high)
 * straight to driven high with no low glitch. */
static inline void u3_se_ena_init(void) {
    U3_SE_ENA_CLK();
    HAL_GPIO_WritePin(SE_ENA_PORT, SE_ENA_PIN, GPIO_PIN_SET);
    GPIO_InitTypeDef g = {0};
    g.Pin = SE_ENA_PIN; g.Mode = GPIO_MODE_OUTPUT_PP; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(SE_ENA_PORT, &g);
}
