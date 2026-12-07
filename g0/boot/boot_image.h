/* =============================================================================
 * boot_image.h: the signed firmware image for the U375 signer (issue #112)
 * =============================================================================
 * Flash (bank 1):
 *   0x08000000  bootloader, 32 KB. Locked: BOOT_LOCK makes it the only entry,
 *               write protection keeps it as made (option bytes, provisioning).
 *   0x08008000  image slot, 416 KB, to 0x0806FFFF:
 *     +0x000    header, 64 bytes (below), rest of the first 1 KB zero
 *     +0x400    the firmware, starting with its vector table
 *     +0x400 + image_len rounded up to 16:  the HSS signature
 * The data pages stay at the top of bank 2 (src/key_store.h). Under TrustZone
 * (boot_main.c, PROVISIONING.md) the bootloader is secure and hidden after
 * boot, and the anti-rollback floor is in bank 2 page 122 (boot_floor.h).
 *
 * The measured hash ("what is running"):
 *   M = SHA-256("FAVILLA-U3-IMAGE-v1" || header (64 bytes) || firmware)
 * The HSS signature (RFC 8554, lms_verify.h) is over M (32 bytes). The
 * header is inside M, so its version number is signed too.
 * ========================================================================== */
#pragma once
#include <stdint.h>
#include <stddef.h>

#define BI_SLOT_ADDR     0x08008000u
#define BI_SLOT_SIZE     0x68000u            /* 416 KB */
#define BI_IMAGE_OFF     0x400u
#define BI_HDR_LEN       64u
#define BI_MAGIC         0x33555646u         /* "FVU3" little-endian */
#define BI_HDR_VER       1u
#define BI_SIG_MAX       16384u
#define BI_IMAGE_MIN     1024u
#define BI_LABEL         "FAVILLA-U3-IMAGE-v1"

/* Updates (4 Dec 2026). The running firmware writes a new image to the
 * staging area and, after the owner's ENTER press, an install record that
 * names that image's measured hash. At the next start the bootloader checks
 * the staged image like any other (signature, floor) and copies it into the
 * slot (boot_install.c). Both areas are non-secure: whatever is written there,
 * nothing runs unless it is signed and at or above the floor.
 *   bank 2 pages 0..103   0x08080000  staging, the same layout as the slot
 *   bank 2 page  104      0x080E8000  install record (first 48 bytes):
 *       u32 "INST" | u32 version | M (32) | u32 ~"INST" | u32 0  */
#define BI_STAGE_ADDR    0x08080000u
#define BI_CTRL_ADDR     0x080E8000u
#define BI_CTRL_LEN      48u
#define BI_INST_MAGIC    0x54534E49u         /* "INST" little-endian */
#define BI_PAGE          0x1000u

/* header, little-endian u32 words */
#define BI_H_MAGIC   0
#define BI_H_HDRVER  1
#define BI_H_FWVER   2   /* firmware version: must be >= the lowest allowed (anti-rollback) */
#define BI_H_LEN     3   /* firmware length in bytes */
#define BI_H_SIGLEN  4   /* signature length in bytes */
#define BI_H_FLOOR   5   /* the lowest version this image asks the bootloader to allow from now on
                          * (0 = no change). At most its own version. Signed with the rest. */
                         /* words 6..15 reserved, zero */

/* Result codes (0 = good). The bootloader keeps the code for the app to report. */
#define BI_OK         0
#define BI_E_MAGIC    1
#define BI_E_HDR      2
#define BI_E_LEN      3
#define BI_E_ROLLBACK 4
#define BI_E_SIG      5
#define BI_E_VECTORS  6

/* Check the image in a slot (any memory: flash on the chip, a buffer on a
 * host). min_ver: the lowest version allowed. ram_lo/ram_hi: where the stack
 * pointer may start. Fills measured (M) and *fw_ver whenever the header is
 * readable, so a refusal can still be reported. */
int boot_check(const uint8_t *slot, uint32_t slot_addr, const uint8_t pub[60], uint32_t min_ver,
               uint32_t ram_lo, uint32_t ram_hi, uint8_t measured[32], uint32_t *fw_ver, uint32_t *floor_req);
