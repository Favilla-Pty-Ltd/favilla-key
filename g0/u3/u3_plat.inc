/* =============================================================================
 * u3_plat.inc: the STM32U375 versions of main.c's chip-specific functions.
 * Included by src/main.c (under #ifdef FAV_U3) just before main(), where the
 * G0's enter_stop_mode() is; every state it touches is declared above it.
 * Each function does what its G0 twin does; the comments say where the U3
 * differs and why.
 * ========================================================================== */

/* ---------------------------------------------------------------------------
 * MPU (ARMv8-M). Same policy as the G0: only the firmware image executes.
 * ARMv8-M regions are base/limit (32-byte granularity, no power-of-two rule)
 * and MUST NOT overlap (an address in two regions faults), so the flash is
 * cut into three regions instead of a big one with holes:
 *   0  image      U3_IMAGE_BASE .. +U3_IMAGE_CAP  RO  execute
 *   1  spare      image end  .. 0x080FAFFF      RO  NO execute
 *   5  booted only: bootloader and image header 0x08000000 .. U3_IMAGE_BASE-1, RO, NO execute
 *   booted only, region 1 then ends at staging; 6 staging + install record RW, NO execute;
 *   7 the rest up to the data pages RO, NO execute (the floor page in it is secure anyway)
 *   2  data pages 0x080F9000 .. 0x080FFFFF      RW  NO execute (HAL_FLASH_Program stores to the address);
 *      13 Dec 2026: from the PIN try log (PL_PAGE_ADDR); the floor page 0x080FA000 inside it is secure, so a
 *      non-secure access faults whatever this region says
 *   3  SRAM       0x20000000 .. U3_RAM_TOP-1     RW  NO execute (booted: the top 4 KB is the bootloader's, secure)
 *   4  periph     0x40000000 .. 0x5FFFFFFF      RW  NO execute, device memory
 * Background: the ARM default map (system memory, OTP, PPB).
 * ------------------------------------------------------------------------- */
#define U3_MPU_ATTR_FLASH  0u   /* Normal, write-through, read-allocate */
#define U3_MPU_ATTR_SRAM   1u   /* Normal, not cacheable */
#define U3_MPU_ATTR_DEV    2u   /* Device nGnRE */
static void u3_mpu_attr(uint8_t n, uint8_t a) {
    MPU_Attributes_InitTypeDef m = {0};
    m.Number = n; m.Attributes = a;
    HAL_MPU_ConfigMemoryAttributes(&m);
}
static void u3_mpu_region(uint8_t num, uint32_t base, uint32_t limit, uint8_t attr, uint8_t ap, uint8_t xn) {
    MPU_Region_InitTypeDef r = {0};
    r.Enable = MPU_REGION_ENABLE; r.Number = num;
    r.BaseAddress = base; r.LimitAddress = limit;
    r.AttributesIndex = attr; r.AccessPermission = ap; r.DisableExec = xn;
    r.IsShareable = MPU_ACCESS_NOT_SHAREABLE;
    HAL_MPU_ConfigRegion(&r);
}
extern const uint32_t g_pfnVectors[];             /* the startup file's vector table: the start of this image */
static void mpu_init(void) {
    SCB->VTOR = (uint32_t)g_pfnVectors;             /* as on the G0: vectors from the real flash address (behind the bootloader when booted) */
    __DSB(); __ISB();
    HAL_MPU_Disable();
    u3_mpu_attr(U3_MPU_ATTR_FLASH, INNER_OUTER(MPU_WRITE_THROUGH | MPU_NON_TRANSIENT | MPU_R_ALLOCATE));
    u3_mpu_attr(U3_MPU_ATTR_SRAM,  INNER_OUTER(MPU_NOT_CACHEABLE));
    u3_mpu_attr(U3_MPU_ATTR_DEV,   MPU_DEVICE_NGNRE);
    u3_mpu_region(0, U3_IMAGE_BASE, U3_IMAGE_BASE + U3_IMAGE_CAP - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RO, MPU_INSTRUCTION_ACCESS_ENABLE);
#ifdef U3_UPDATE
    /* staging and the install record are written by u3_update.inc (stores to the address): RW, never executed */
    u3_mpu_region(1, U3_IMAGE_BASE + U3_IMAGE_CAP, BI_STAGE_ADDR - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RO, MPU_INSTRUCTION_ACCESS_DISABLE);
    u3_mpu_region(6, BI_STAGE_ADDR, BI_CTRL_ADDR + BI_PAGE - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RW, MPU_INSTRUCTION_ACCESS_DISABLE);
    u3_mpu_region(7, BI_CTRL_ADDR + BI_PAGE, PL_PAGE_ADDR - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RO, MPU_INSTRUCTION_ACCESS_DISABLE);
#else
    u3_mpu_region(1, U3_IMAGE_BASE + U3_IMAGE_CAP, PL_PAGE_ADDR - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RO, MPU_INSTRUCTION_ACCESS_DISABLE);
#endif
#if U3_IMAGE_BASE > 0x08000000u
    u3_mpu_region(5, 0x08000000u, U3_IMAGE_BASE - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RO, MPU_INSTRUCTION_ACCESS_DISABLE);
#endif
    u3_mpu_region(2, PL_PAGE_ADDR, KS_PAGE_ADDR + KS_PAGE_SIZE - 1u, U3_MPU_ATTR_FLASH, MPU_REGION_PRIV_RW, MPU_INSTRUCTION_ACCESS_DISABLE);
    u3_mpu_region(3, 0x20000000u, U3_RAM_TOP - 1u, U3_MPU_ATTR_SRAM, MPU_REGION_PRIV_RW, MPU_INSTRUCTION_ACCESS_DISABLE);
    u3_mpu_region(4, 0x40000000u, 0x5FFFFFFFu, U3_MPU_ATTR_DEV,  MPU_REGION_PRIV_RW, MPU_INSTRUCTION_ACCESS_DISABLE);
    HAL_MPU_Enable(MPU_PRIVILEGED_DEFAULT);
}
/* The layout the regions above rest on, checked at compile time. The Emberwill pages stay
 * reserved in an image without Emberwill, so it can come back in an update (src/flash_map.h). */
#include "flash_map.h"
typedef char u3_layout_order[(U3_IMAGE_BASE + U3_IMAGE_CAP <= ES_STATE_B_ADDR && ES_STATE_B_ADDR < ES_STATE_A_ADDR &&
                              ES_STATE_A_ADDR < ES_PLAN_ADDR && ES_PLAN_ADDR < SS_PAGE_ADDR && SS_PAGE_ADDR < KS_PAGE_ADDR &&
                              KS_PAGE_ADDR + KS_PAGE_SIZE == 0x08100000u && KS_PAGE_SIZE == FLASH_PAGE_SIZE) ? 1 : -1];

/* ---------------------------------------------------------------------------
 * Clocks: MSIS from MSIRC0 = 96 MHz (the U3 has no PLL), voltage range 1,
 * 2 flash wait states (RM table in stm32u3xx_hal_rcc.c: 2 WS up to 96 MHz in
 * range 1). MSIK from MSIRC1 = 24 MHz feeds I2C1 at all times, in Run and in
 * Stop, so the address-match wake needs no clock switch (the G0 swaps PCLK
 * and HSI16 around each Stop; the U3's I2C1 has no HSI16 choice).
 * ------------------------------------------------------------------------- */
static void SystemClock_Config(void) {
    __HAL_RCC_PWR_CLK_ENABLE();
    HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1);
    RCC_OscInitTypeDef osc = {0}; RCC_ClkInitTypeDef clk = {0};
    osc.OscillatorType = RCC_OSCILLATORTYPE_MSIS | RCC_OSCILLATORTYPE_MSIK | RCC_OSCILLATORTYPE_HSI48;
    osc.HSI48State = RCC_HSI48_ON;                                                           /* the TRNG's clock */
    osc.MSISState = RCC_MSI_ON; osc.MSISSource = RCC_MSI_RC0; osc.MSISDiv = RCC_MSI_DIV1;   /* 96 MHz */
    osc.MSIKState = RCC_MSI_ON; osc.MSIKSource = RCC_MSI_RC1; osc.MSIKDiv = RCC_MSI_DIV1;  /* 24 MHz */
    HAL_RCC_OscConfig(&osc);
    clk.ClockType = RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
    clk.SYSCLKSource = RCC_SYSCLKSOURCE_MSIS; clk.AHBCLKDivider = RCC_SYSCLK_DIV1;
    clk.APB1CLKDivider = RCC_HCLK_DIV1; clk.APB2CLKDivider = RCC_HCLK_DIV1; clk.APB3CLKDivider = RCC_HCLK_DIV1;
    HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_2);
    RCC->CR |= RCC_CR_MSIKERON;                     /* MSIK stays on for I2C1 in Stop */
    RCC_PeriphCLKInitTypeDef pc = {0};
    pc.PeriphClockSelection = RCC_PERIPHCLK_I2C1; pc.I2c1ClockSelection = RCC_I2C1CLKSOURCE_MSIK;
    HAL_RCCEx_PeriphCLKConfig(&pc);
    u3_rng_ok_once = 0;                             /* the TRNG is set up again on its next use */
}

/* ---------------------------------------------------------------------------
 * I2C1 target on PB6/PB7 (AF4), the same register-select protocol.
 * ------------------------------------------------------------------------- */
void HAL_I2C_MspInit(I2C_HandleTypeDef *h) {
    if (h->Instance != I2C1) return;
    __HAL_RCC_GPIOB_CLK_ENABLE(); __HAL_RCC_I2C1_CLK_ENABLE();
    GPIO_InitTypeDef g = {0}; g.Pin = GPIO_PIN_6 | GPIO_PIN_7; g.Mode = GPIO_MODE_AF_OD;
    g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_HIGH; g.Alternate = GPIO_AF4_I2C1;
    HAL_GPIO_Init(GPIOB, &g);
    HAL_NVIC_SetPriority(I2C1_EV_IRQn, 0, 0); HAL_NVIC_EnableIRQ(I2C1_EV_IRQn);   /* the U3 splits event and error */
    HAL_NVIC_SetPriority(I2C1_ER_IRQn, 0, 0); HAL_NVIC_EnableIRQ(I2C1_ER_IRQn);
}
static void MX_I2C1_Init(void) {
    /* Kernel clock MSIK 24 MHz, PRESC 0 (41.7 ns). As a target only SCLDEL and
     * SDADEL matter: SCLDEL 11 -> 500 ns data setup, SDADEL 1 -> 42 ns hold,
     * the G0's values in the same ratio. SCLH/SCLL are 100 kHz figures for
     * completeness (unused by a target). */
    hi2c1.Instance = I2C1; hi2c1.Init.Timing = 0x00B15F77;
    hi2c1.Init.OwnAddress1 = (G0_I2C_ADDR << 1); hi2c1.Init.AddressingMode = I2C_ADDRESSINGMODE_7BIT;
    hi2c1.Init.DualAddressMode = I2C_DUALADDRESS_DISABLE; hi2c1.Init.OwnAddress2 = 0;
    hi2c1.Init.OwnAddress2Masks = I2C_OA2_NOMASK; hi2c1.Init.GeneralCallMode = I2C_GENERALCALL_DISABLE;
    hi2c1.Init.NoStretchMode = I2C_NOSTRETCH_DISABLE;
    HAL_I2C_Init(&hi2c1);
    HAL_I2CEx_ConfigAnalogFilter(&hi2c1, I2C_ANALOGFILTER_ENABLE);
    HAL_I2CEx_ConfigDigitalFilter(&hi2c1, 0);
}
void SysTick_Handler(void) {
    HAL_IncTick();
#ifdef FAV_PRESS
    press_tick();        /* ENTER, every millisecond, whatever else is running */
#endif
}
void I2C1_EV_IRQHandler(void) { HAL_I2C_EV_IRQHandler(&hi2c1); }
void I2C1_ER_IRQHandler(void) { HAL_I2C_ER_IRQHandler(&hi2c1); }

/* ---------------------------------------------------------------------------
 * Stop mode with the I2C address-match wake. The same rules as the G0's
 * enter_stop_mode() in main.c (read its comment): SRAM is kept, the one-shots
 * and the life token are untouched, only a REAL address match ends the
 * sleep, every exit drives the SE back on, and the clocks are set again
 * before any crypto. Stop 1 here (low-power regulator, SRAM kept). To verify
 * on the bench: the wake on address match and the current in Stop.
 * ------------------------------------------------------------------------- */
static void enter_stop_mode(int se_off) {
    hi2c1.Instance->CR1 |= I2C_CR1_WUPEN;           /* wake-up from Stop on address match */
    HAL_I2C_EnableListen_IT(&hi2c1);
    __HAL_I2C_CLEAR_FLAG(&hi2c1, I2C_FLAG_STOPF);
    g_addr_wake = 0;
    g_status = G0_ST_IDLE;
    if (g_sleep_entries < 255) g_sleep_entries++;
    if (se_off) {
        se_ena_write(0);
        if (g_deep_entries < 255) g_deep_entries++;
    }
    HAL_SuspendTick();
    while (!g_addr_wake) {
        HAL_PWR_EnterSTOPMode(PWR_LOWPOWERMODE_STOP1, PWR_STOPENTRY_WFI);
    }
    HAL_ResumeTick();
    if (g_sleep_wakes < 255) g_sleep_wakes++;
    se_ena_write(1);                                 /* every Stop exit restores the SE */
    SystemClock_Config();                            /* back to 96 MHz */
    hi2c1.Instance->CR1 &= ~I2C_CR1_WUPEN;
}
