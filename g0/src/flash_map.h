/* flash_map.h: every flash page the signer writes, in one place.
 *
 * STM32G0B1 (128 KB, 2 KB pages). The image is capped at 118,784 bytes (platformio.ini), which ends
 * at 0x0801D000, so firmware can never grow into a data page. Raise the cap only together with this table.
 *   0x0801D000  PL  PIN try log and door references      src/key_store.c
 *   0x0801D800  ES  Emberwill state B   \
 *   0x0801E000  ES  Emberwill state A    > parked, g0/parked/ember_store.c
 *   0x0801E800  ES  Emberwill plan      /
 *   0x0801F000  SS  the wrapped seed, written once       src/key_store.c
 *   0x0801F800  KS  K_SE, K_G0, S, the generation        src/key_store.c
 * The vault TEST image (FAV_PQV, never shipped) has no Emberwill: its try log is at 0x0801E800 and its
 * never-twice records are at 0x0801D000 (g0/parked/pqv_glue.inc).
 *
 * STM32U375 (1 MB, 4 KB pages). The bootloader, the image slot, the staging area and the install record are
 * in g0/boot/boot_image.h. The data pages are at the top of bank 2:
 *   0x080F9000  PL    0x080FA000  the bootloader's version floor (g0/boot/boot_floor.c)
 *   0x080FB000 ES B   0x080FC000  ES A   0x080FD000  ES plan (reserved while Emberwill is parked)
 *   0x080FE000  SS    0x080FF000  KS
 * The order is checked at compile time in u3/u3_plat.inc. */
#pragma once

#ifndef FAV_U3
#define KS_PAGE_ADDR     0x0801F800u
#define KS_PAGE_SIZE     2048u
#define SS_PAGE_ADDR     0x0801F000u
#ifdef FAV_PQV
#define PL_PAGE_ADDR     0x0801E800u
#else
#define PL_PAGE_ADDR     0x0801D000u
#endif
#define ES_PAGE_SIZE     2048u
#define ES_PLAN_ADDR     0x0801E800u
#define ES_STATE_A_ADDR  0x0801E000u
#define ES_STATE_B_ADDR  0x0801D800u
#else
#define KS_PAGE_ADDR     0x080FF000u
#define KS_PAGE_SIZE     4096u
#define SS_PAGE_ADDR     0x080FE000u
#define PL_PAGE_ADDR     0x080F9000u
#define ES_PAGE_SIZE     4096u
#define ES_PLAN_ADDR     0x080FD000u
#define ES_STATE_A_ADDR  0x080FC000u
#define ES_STATE_B_ADDR  0x080FB000u
#endif
