/* signer/board.inc: part of src/main.c (included there, in order; not compiled on its own).
 * STM32G0 board code: memory protection, RAM scrub at start, clocks. */

/* ---------------------------------------------------------------------------
 * MPU (16 Sep 2026): no-execute everywhere except the code in flash.
 *
 * The G0's only attacker-facing input is the I2C relay from an ESP32 that may
 * be compromised. Its parsers (lib/scp03 + the MODE_PCR TLV walk) are fuzzed
 * clean (tests/run_fuzz_scp03.sh), but a Cortex-M0+ has no stack canaries, so
 * the MPU is the backstop: if a memory bug is ever found, it faults instead of
 * running attacker code. Regions (higher number wins on overlap):
 *   0  flash    0x08000000 128 KB  RO  execute      the firmware
 *   1  data pages 0x0801D800 10 KB RW  NO execute   v5.1 seed store + K_SE/K_G0/S; 28 Oct 2026 + Emberwill plan/state (16 KB region, 3 low subregions off)
 *   2  SRAM     0x20000000 128 KB  RW  NO execute
 *   3  SRAM     0x20020000  16 KB  RW  NO execute   (144 KB is not a power of two)
 *   4  periph   0x40000000 512 MB  RW  NO execute   device memory
 * Background: the ARM default map (MPU_PRIVILEGED_DEFAULT) for anything not
 * listed — flash alias at 0x00000000, system memory, option bytes. The PPB
 * (SCB/NVIC/SysTick) is always accessible on ARMv6-M regardless of MPU.
 * Flash programming goes through the FLASH peripheral registers, not through
 * stores to the flash address, so RO flash does not break key_store.c.
 * A fault lands in HardFault_Handler (startup default: infinite loop) — the
 * chip stops answering I2C, the ESP32 sees "G0 not responding" and fails
 * closed; a battery pull restores it. Nothing secret is reachable from a
 * halted core.
 * ------------------------------------------------------------------------- */
#ifndef FAV_U3
static uint8_t g_mpu_srd = 0x00;   /* subregion-disable mask for the next mpu_region() call */
static void mpu_region(uint8_t num, uint32_t base, uint8_t size, uint8_t ap, uint8_t xn,
                       uint8_t c, uint8_t b, uint8_t sh) {
    MPU_Region_InitTypeDef r = {0};
    r.Enable = MPU_REGION_ENABLE; r.Number = num; r.BaseAddress = base; r.Size = size;
    r.SubRegionDisable = g_mpu_srd; g_mpu_srd = 0x00; r.TypeExtField = MPU_TEX_LEVEL0;
    r.AccessPermission = ap; r.DisableExec = xn;
    r.IsShareable = sh; r.IsCacheable = c; r.IsBufferable = b;
    HAL_MPU_ConfigRegion(&r);
}
#endif
/* RAM scrub at boot (17 Sep 2026). Startup zeroes .bss only; the stack and
 * heap region keeps whatever the previous life left there. Normally nothing
 * secret survives — every fetch wipes its buffers before returning — but a
 * brownout in the ~800 ms the seed is in RAM skips that wipe, and SRAM
 * retains through a short rail dip. So zero everything between the end of
 * .bss and the current stack frame before any command runs: ~135 KB at
 * 64 MHz, about a millisecond. Runs from main() with the MSP near the top of
 * RAM, so the only live stack is main()'s own frame, protected by the margin. */
extern uint32_t _ebss;
static void ram_scrub_at_boot(void) {
    volatile uint32_t *p = (volatile uint32_t *)&_ebss;
    uint32_t sp = __get_MSP();
    volatile uint32_t *top = (volatile uint32_t *)((sp - 512u) & ~3u);   /* leave main()'s frame + margin */
    while (p < top) *p++ = 0;
}

#ifndef FAV_U3
static void mpu_init(void) {
    /* 16 Sep 2026 bench: the first MPU build locked up — vectors are fetched
     * from 0x00000000 (the flash alias) unless VTOR says otherwise, and that
     * address was outside every region, so the first SysTick faulted and the
     * HardFault vector fetch faulted too. Point VTOR at the real flash. */
    SCB->VTOR = FLASH_BASE;
    __DSB(); __ISB();
    HAL_MPU_Disable();
    mpu_region(0, 0x08000000u, MPU_REGION_SIZE_128KB, MPU_REGION_PRIV_RO,    MPU_INSTRUCTION_ACCESS_ENABLE,
               MPU_ACCESS_CACHEABLE, MPU_ACCESS_NOT_BUFFERABLE, MPU_ACCESS_NOT_SHAREABLE);
    /* Key page is READ/WRITE: HAL_FLASH_Program writes flash by STORING to the
     * flash address (the controller intercepts with PG set), so a read-only
     * region here faults the first key-store write — found 17 Sep 2026 on the
     * first re-onboard after the MPU went in (G0 hung mid-SETKEYS, bus down).
     * Still no-execute: the page holds K_SE/K_G0/S, never code. */
    /* 28 Oct 2026 (Emberwill): the data pages now start at 0x0801D800 (plan +
     * two state pages, src/ember_store.h) below the seed and key pages. ARMv6-M
     * regions are power-of-two sized and aligned, so region 1 is 16 KB at
     * 0x0801C000 with its first three 2 KB subregions disabled: 0x0801C000..
     * 0x0801D7FF stays under region 0 (the image may reach 0x0801D7FF), and
     * 0x0801D800..0x0801FFFF (Emberwill, seed, keys) is RW, no-execute. */
#ifdef FAV_PQV
    /* 6 Dec 2026, vault TEST image: its never-twice record page is 0x0801D000 (pqv_glue.inc), one 2 KB
     * subregion lower. With 0x07 that page stayed under region 0 (read-only), so the first record write
     * faulted (bench: OPEN stuck at step 1, G0 halted) exactly as the key page did on 17 Sep. This image
     * is capped at 118,784 bytes (ends below 0x0801D000), so only 0x0801C000..0x0801CFFF stays read-only. */
    g_mpu_srd = 0x03;
#else
    g_mpu_srd = 0x03;   /* 13 Dec 2026, PIN mods: the PIN try log page 0x0801D000 is read/write too; the image is capped below it (118,784) */
#endif
    mpu_region(1, 0x0801C000u, MPU_REGION_SIZE_16KB,  MPU_REGION_FULL_ACCESS, MPU_INSTRUCTION_ACCESS_DISABLE,
               MPU_ACCESS_CACHEABLE, MPU_ACCESS_NOT_BUFFERABLE, MPU_ACCESS_NOT_SHAREABLE);
    mpu_region(2, 0x20000000u, MPU_REGION_SIZE_128KB, MPU_REGION_FULL_ACCESS, MPU_INSTRUCTION_ACCESS_DISABLE,
               MPU_ACCESS_CACHEABLE, MPU_ACCESS_BUFFERABLE, MPU_ACCESS_SHAREABLE);
    mpu_region(3, 0x20020000u, MPU_REGION_SIZE_16KB,  MPU_REGION_FULL_ACCESS, MPU_INSTRUCTION_ACCESS_DISABLE,
               MPU_ACCESS_CACHEABLE, MPU_ACCESS_BUFFERABLE, MPU_ACCESS_SHAREABLE);
    mpu_region(4, 0x40000000u, MPU_REGION_SIZE_512MB, MPU_REGION_FULL_ACCESS, MPU_INSTRUCTION_ACCESS_DISABLE,
               MPU_ACCESS_NOT_CACHEABLE, MPU_ACCESS_BUFFERABLE, MPU_ACCESS_SHAREABLE);
    /* Background = ARM default map for anything not listed above (the flash
     * alias at 0, system memory, option bytes): peripherals are already
     * no-execute there, and SRAM is covered by regions 2/3 which override it.
     * Strictly safer than faulting on an address this table forgot. */
    HAL_MPU_Enable(MPU_PRIVILEGED_DEFAULT);
}

/* ---------------------------------------------------------------------------
 * Clocks: HSI16 -> PLL -> 64 MHz
 * ------------------------------------------------------------------------- */
static void SystemClock_Config(void) {
    RCC_OscInitTypeDef osc = {0}; RCC_ClkInitTypeDef clk = {0};
    osc.OscillatorType = RCC_OSCILLATORTYPE_HSI; osc.HSIState = RCC_HSI_ON; osc.HSIDiv = RCC_HSI_DIV1;
    osc.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    osc.PLL.PLLState = RCC_PLL_ON; osc.PLL.PLLSource = RCC_PLLSOURCE_HSI; osc.PLL.PLLM = RCC_PLLM_DIV1;
    osc.PLL.PLLN = 8; osc.PLL.PLLP = RCC_PLLP_DIV2; osc.PLL.PLLQ = RCC_PLLQ_DIV2; osc.PLL.PLLR = RCC_PLLR_DIV2;
    HAL_RCC_OscConfig(&osc);
    clk.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_PCLK1;
    clk.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK; clk.AHBCLKDivider = RCC_SYSCLK_DIV1; clk.APB1CLKDivider = RCC_HCLK_DIV1;
    HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_2);
}
#endif
