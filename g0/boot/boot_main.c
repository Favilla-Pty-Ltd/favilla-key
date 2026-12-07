/* =============================================================================
 * boot_main.c: the U375 signer's locked bootloader, TrustZone secure side
 * (issue #112). Owner's ruling 4 Dec 2026: the anti-rollback floor lives in a
 * bootloader-only page under TrustZone and hide protection (option 3).
 * =============================================================================
 * The chip is split in two (TrustZone). This file runs in the SECURE half,
 * the only half that exists at reset. The signer firmware runs in the
 * NON-SECURE half and can never reach the secure half's flash or SRAM.
 *
 * Flash (option bytes set once at provisioning, see g0/boot/PROVISIONING.md):
 *   bank 1 pages 0..6   0x0C000000  this bootloader (secure, hidden after boot, write-protected)
 *   bank 1 page  7      0x0C007000  the hand-over stub, boot_stub.s (secure, write-protected)
 *   bank 1 pages 8..111 0x08008000  the image slot (non-secure)
 *   bank 2 page  122    0x0C0FA000  the floor page (secure, hidden after boot)
 *   bank 2 pages 123..  0x080FB000  the signer's data pages (non-secure)
 * SRAM: the top 4 KB (0x3003F000) stays secure for this code; the rest goes
 * to the firmware (0x20000000..0x2003EFFF).
 *
 * Every power-on and reset:
 *   1. clocks to 96 MHz
 *   2. the floor from its page (boot_floor.c)
 *   2a. an update the owner approved (staged + install record): checked like
 *      any image, copied into the slot, checked again (boot_install.c)
 *   3. boot_check: header, length, version >= floor, the HSS signature over
 *      the measured hash, sane vectors (boot_check.c)
 *   4. good, and the image asks for a higher floor: raise it
 *   5. report to TAMP backup registers (below), for the firmware to show
 *   6. good: hand the chip to the non-secure half, then close the hidden
 *      areas and leave through ST's ROM routine (RSSLIB CloseExitHDP) into the
 *      stub, which jumps to the firmware. Not good: stay here.
 *
 * Report (TAMP BKP, read by the firmware; written before the hand-over):
 *   BKP2..BKP9  measured hash M (32 bytes, LE words)
 *   BKP10       image version         BKP12  floor (after any raise)
 *   BKP11       0x4642 << 16 | key kind (0 TEST, 1 production) << 8 | result
 *   BKP13       locks seen in the option bytes (BL_* bits) and floor events
 *   BKP14       update install result (BU_* in boot_install.h; 0 = none)
 * ========================================================================== */
#include "stm32u3xx_hal.h"
#include "boot_image.h"
#include "boot_floor.h"
#include "boot_install.h"
#include "boot_pubkey.h"     /* BOOT_PUBKEY[60], BOOT_KEY_KIND: generated at build time */
#include <arm_cmse.h>
#include <string.h>

#if !defined(__ARM_FEATURE_CMSE) || (__ARM_FEATURE_CMSE != 3)
#error "the bootloader is built for the secure state (-mcmse)"
#endif

#define BK_TAG          0x4642u                 /* "FB" */
#define FLOOR_PAGE_S    0x0C0FA000u             /* bank 2 page 122, secure alias */
#define STUB_VECTORS_S  0x0C007000u             /* boot_stub.s */
#define NS_RAM_TOP      0x2003F000u             /* the firmware's SRAM ends here; the top 4 KB is secure */

/* BKP13 bits: what the option bytes say (1 = as provisioning requires) */
#define BL_TZEN       (1u << 0)
#define BL_BOOTLOCK   (1u << 1)   /* BOOT_LOCK set and the secure boot address is this bootloader */
#define BL_WM1        (1u << 2)   /* bank 1 secure area = pages 0..7 */
#define BL_HDP1       (1u << 3)   /* hide area 1 on, pages 0..6 */
#define BL_WM2        (1u << 4)   /* bank 2 secure area = page 122 */
#define BL_HDP2       (1u << 5)   /* hide area 2 on, page 122 */
#define BL_WRP        (1u << 6)   /* write protection on pages 0..7, locked */
#define BL_RDP2       (1u << 7)   /* read protection level 2 */
#define BL_RAISED     (1u << 8)   /* this boot raised the floor */
#define BL_RAISE_FAIL (1u << 9)   /* the image asked for a raise and it could not be written */
#define BL_LOCKED_ALL (BL_TZEN | BL_BOOTLOCK | BL_WM1 | BL_HDP1 | BL_WM2 | BL_HDP2 | BL_WRP)

static uint32_t locks_seen(void) {
    const uint32_t o = FLASH->OPTR, sb = FLASH->SBOOT0R;
    const uint32_t w11 = FLASH->SECWM1R1, w12 = FLASH->SECWM1R2, w21 = FLASH->SECWM2R1, w22 = FLASH->SECWM2R2, wrp = FLASH->WRP1AR;
    uint32_t f = 0;
    if (o & FLASH_OPTR_TZEN) f |= BL_TZEN;
    if ((sb & FLASH_SBOOT0R_BOOT_LOCK) && (sb & FLASH_SBOOT0R_ADD) == ((0x0C000000u >> 7) << FLASH_SBOOT0R_ADD_Pos)) f |= BL_BOOTLOCK;
    if ((w11 & 0x7Fu) == 0 && ((w11 >> 16) & 0x7Fu) == 7) f |= BL_WM1;
    if (((w12 >> 24) & 0xFFu) != 0xB4u && ((w12 >> 16) & 0x7Fu) == 6) f |= BL_HDP1;   /* 0xB4 = hide area off (the HAL's value) */
    if ((w21 & 0x7Fu) == 122 && ((w21 >> 16) & 0x7Fu) == 122) f |= BL_WM2;
    if (((w22 >> 24) & 0xFFu) != 0xB4u && ((w22 >> 16) & 0x7Fu) == 122) f |= BL_HDP2;
    if ((wrp & 0x7Fu) == 0 && ((wrp >> 16) & 0x7Fu) == 7 && !(wrp & FLASH_WRP1AR_UNLOCK)) f |= BL_WRP;
    if ((o & 0xFFu) == 0xCCu) f |= BL_RDP2;
    return f;
}

static void clocks(void) {
    __HAL_RCC_PWR_CLK_ENABLE();
    HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1);
    RCC_OscInitTypeDef osc = {0}; RCC_ClkInitTypeDef clk = {0};
    osc.OscillatorType = RCC_OSCILLATORTYPE_MSIS;
    osc.MSISState = RCC_MSI_ON; osc.MSISSource = RCC_MSI_RC0; osc.MSISDiv = RCC_MSI_DIV1;
    HAL_RCC_OscConfig(&osc);
    clk.ClockType = RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
    clk.SYSCLKSource = RCC_SYSCLKSOURCE_MSIS; clk.AHBCLKDivider = RCC_SYSCLK_DIV1;
    clk.APB1CLKDivider = RCC_HCLK_DIV1; clk.APB2CLKDivider = RCC_HCLK_DIV1; clk.APB3CLKDivider = RCC_HCLK_DIV1;
    HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_2);
}

/* ---- the floor page ------------------------------------------------------ */
static volatile uint32_t g_ecc = 0;
void NMI_Handler(void) {                       /* a torn doubleword raises an ECC double error when read */
    if (FLASH->ECCDR & FLASH_ECCDR_ECCD) { FLASH->ECCDR = FLASH_ECCDR_ECCD; g_ecc = 1; return; }
    for (;;) { }
}
static int fl_read(void *c, uint32_t i, uint32_t *lo, uint32_t *hi) {
    (void)c; g_ecc = 0;
    const volatile uint32_t *p = (const volatile uint32_t *)(FLOOR_PAGE_S + 8u * i);
    *lo = p[0]; *hi = p[1];
    __DSB();
    return !g_ecc;
}
static int fl_prog(void *c, uint32_t i, uint32_t lo, uint32_t hi) {
    (void)c;
    uint32_t dw[2] = { lo, hi };
    if (HAL_FLASH_Unlock() != HAL_OK) return -1;
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS);
    const int ok = HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, FLOOR_PAGE_S + 8u * i, (uint32_t)dw) == HAL_OK;
    HAL_FLASH_Lock();
    return ok ? 0 : -1;
}
static const bf_flash_t FLOOR = { fl_read, fl_prog, 0 };

/* ---- the update: slot, staging and install record are non-secure pages,
 * written through the non-secure flash controls (the _NS operations) ------- */
static int ns_erase(void *c, uint32_t addr) {
    (void)c;
    const uint32_t off = addr - 0x08000000u, bank = FLASH_SIZE / 2u;
    FLASH_EraseInitTypeDef e = {0}; uint32_t err = 0;
    e.TypeErase = FLASH_TYPEERASE_PAGES_NS; e.NbPages = 1;
    e.Banks = (off >= bank) ? FLASH_BANK_2 : FLASH_BANK_1;
    e.Page = ((off >= bank) ? off - bank : off) / FLASH_PAGE_SIZE;
    if (HAL_FLASH_Unlock() != HAL_OK) return -1;
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS);
    const int ok = HAL_FLASHEx_Erase(&e, &err) == HAL_OK && err == 0xFFFFFFFFu;
    HAL_FLASH_Lock();
    return ok ? 0 : -1;
}
static int ns_prog(void *c, uint32_t addr, uint32_t lo, uint32_t hi) {
    (void)c;
    uint32_t dw[2] = { lo, hi };
    if (HAL_FLASH_Unlock() != HAL_OK) return -1;
    __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_ALL_ERRORS);
    const int ok = HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD_NS, addr, (uint32_t)dw) == HAL_OK;
    HAL_FLASH_Lock();
    return ok ? 0 : -1;
}
static const bu_flash_t UPDATE = { (const uint8_t *)BI_SLOT_ADDR, (const uint8_t *)BI_STAGE_ADDR, (const uint8_t *)BI_CTRL_ADDR,
                                   ns_erase, ns_prog, 0 };

/* ---- report -------------------------------------------------------------- */
static void report(const uint8_t m[32], uint32_t ver, int rc, uint32_t floor, uint32_t flags, uint32_t upd) {
    __HAL_RCC_PWR_CLK_ENABLE(); __HAL_RCC_RTCAPB_CLK_ENABLE();
    HAL_PWR_EnableBkUpAccess();
    TAMP_S->SECCFGR = 0;                        /* every backup register non-secure: the firmware keeps its life token in BKP0/1 */
    volatile uint32_t *b = &TAMP_NS->BKP2R;     /* BKP2..BKP13 are consecutive */
    for (int i = 0; i < 8; i++) b[i] = (uint32_t)m[4*i] | ((uint32_t)m[4*i+1] << 8) | ((uint32_t)m[4*i+2] << 16) | ((uint32_t)m[4*i+3] << 24);
    b[8] = ver;
    b[9] = ((uint32_t)BK_TAG << 16) | ((uint32_t)BOOT_KEY_KIND << 8) | (uint8_t)rc;
    b[10] = floor;
    b[11] = flags;
    b[12] = upd;
}

/* ---- hand the chip to the non-secure firmware ---------------------------- */
static void sau_region(uint32_t n, uint32_t base, uint32_t limit) {
    SAU->RNR = n;
    SAU->RBAR = base & SAU_RBAR_BADDR_Msk;
    SAU->RLAR = (limit & SAU_RLAR_LADDR_Msk) | SAU_RLAR_ENABLE_Msk;     /* non-secure, not callable */
}
static void handover(void) {
    __disable_irq();
    SysTick->CTRL = 0; SysTick->VAL = 0;
    for (uint32_t i = 0; i < sizeof(NVIC->ICER) / sizeof(NVIC->ICER[0]); i++) {
        NVIC->ICER[i] = 0xFFFFFFFFu; NVIC->ICPR[i] = 0xFFFFFFFFu;
        NVIC->ITNS[i] = 0xFFFFFFFFu;            /* every interrupt goes to the firmware */
    }
    /* SRAM: all non-secure but the top 4 KB of SRAM2 (this code's stack and data) */
    __HAL_RCC_GTZC1_CLK_ENABLE();
    for (uint32_t i = 0; i < 12; i++) GTZC_MPCBB1_S->SECCFGR[i] = 0;
    GTZC_MPCBB2_S->SECCFGR[0] = 0; GTZC_MPCBB2_S->SECCFGR[1] = 0; GTZC_MPCBB2_S->SECCFGR[2] = 0;
    GTZC_MPCBB2_S->SECCFGR[3] = 0xFF000000u;    /* blocks 120..127 (512 bytes each) = 0x3003F000..0x3003FFFF */
    /* pins and the clock, power and backup controls to the firmware */
    __HAL_RCC_GPIOA_CLK_ENABLE(); __HAL_RCC_GPIOB_CLK_ENABLE(); __HAL_RCC_GPIOC_CLK_ENABLE();
    GPIOA_S->SECCFGR = 0; GPIOB_S->SECCFGR = 0; GPIOC_S->SECCFGR = 0;
    RCC_S->SECCFGR = 0; PWR_S->SECCFGR = 0;
    /* what the firmware may address: the non-secure flash alias (secure pages
     * are refused there by the flash controller), its SRAM and peripherals */
    sau_region(0, 0x08000000u, 0x0BFFFFFFu);
    sau_region(1, 0x20000000u, NS_RAM_TOP - 1u);
    sau_region(2, 0x40000000u, 0x4FFFFFFFu);
    SAU->CTRL = SAU_CTRL_ENABLE_Msk;
    SCB->NSACR |= SCB_NSACR_CP10_Msk | SCB_NSACR_CP11_Msk;
    SCB->SHCSR |= SCB_SHCSR_SECUREFAULTENA_Msk;
    /* faults and NMI (the firmware's flash ECC handler) go to the firmware */
    SCB->AIRCR = (0x05FAu << SCB_AIRCR_VECTKEY_Pos) | (SCB->AIRCR & SCB_AIRCR_PRIGROUP_Msk) | SCB_AIRCR_BFHFNMINS_Msk;
    __DSB(); __ISB();
}

void SysTick_Handler(void) { HAL_IncTick(); }

int main(void) {
    HAL_Init();
    clocks();
    uint32_t flags = locks_seen();
    /* the floor page is used only where it is secure and hidden: on a unit
     * that is not provisioned, the secure alias of that page would fault, and
     * a floor the firmware could rewrite would protect nothing */
    const int floor_ok = (flags & (BL_WM2 | BL_HDP2)) == (BL_WM2 | BL_HDP2);
    const uint32_t floor0 = floor_ok ? bf_read(&FLOOR, 0) : 0;
    const uint32_t upd = (uint32_t)bu_run(&UPDATE, BOOT_PUBKEY, floor0, 0x20000000u, NS_RAM_TOP);
    uint8_t m[32]; uint32_t ver = 0, want = 0;
    const int rc = boot_check((const uint8_t *)BI_SLOT_ADDR, BI_SLOT_ADDR, BOOT_PUBKEY, floor0,
                              0x20000000u, NS_RAM_TOP, m, &ver, &want);
    uint32_t floor = floor0;
    if (rc == BI_OK && want > floor0 && floor_ok) {
        if (bf_raise(&FLOOR, want) == 0) flags |= BL_RAISED; else flags |= BL_RAISE_FAIL;
        floor = bf_read(&FLOOR, 0);
    }
    report(m, ver, rc, floor, flags, upd);
    if (rc != BI_OK) for (;;) __WFI();          /* no valid image: stay here, hidden areas still open to nobody but this code */
    handover();
    /* close both hidden areas and leave through ST's ROM routine into the
     * stub; returns only if the areas cannot be closed (not provisioned) */
    (void)RSSLIB_PFUNC->S.CloseExitHDP(RSSLIB_HDP_AREA1_Msk | RSSLIB_HDP_AREA2_Msk, STUB_VECTORS_S);
    /* bench unit without hide protection: go straight to the stub (BKP13 shows the missing locks) */
    const uint32_t *sv = (const uint32_t *)STUB_VECTORS_S;
    __set_MSP(sv[0]);
    ((void (*)(void))sv[1])();
    for (;;) { }
}
