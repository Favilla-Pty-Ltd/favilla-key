# The signer on the STM32U375KGU6 (KEYPQ1 board)

Issue #112. The same signer firmware as the G0B1 (`g0/src`, `g0/lib`), built for the
STM32U375KGU6 with `-DFAV_U3`. The I2C protocol is unchanged (address 0x42, every
register and command), so the ESP32 firmware talks to either chip.

## Build

```
sh g0/u3/vendor.sh
```

```
make -C g0/u3
```

Output in `g0/u3/build/`: `favilla_u375.elf`, `.bin`, `.hex`, `.map` and `SHA256SUMS`.
CI (`firmware.yml`, job `u3`) builds it on every push with Ubuntu 24.04's
arm-none-eabi-gcc 13.2.1. The image is the same from any folder (checked Dec 2026).

## What is shared and what is not

- Everything in `g0/src` and `g0/lib` is shared. Where the chips differ, the source
  says `#ifdef FAV_U3`; the G0 build is unchanged (its object code was compared
  before and after the port: identical).
- `u3_plat.h`: the HAL include, board pins, the reset-cause name, the flash
  program adapter, the readout-lock hooks, the backup-register and SE ENA setup.
- `u3_plat.inc`: MPU, clocks, I2C target, interrupt handlers, Stop mode.
- `favilla_u375.ld`: ST's template linker script, MEMORY only changed.
- `stm32u3xx_hal_conf.h`: ST's template, unused modules off.

## Left out of this image

- Emberwill and the quantum vault, both parked (`docs/PARKED_FEATURES.md`).
  `make EMBER=1` builds with Emberwill; its three flash pages stay reserved either
  way. The quantum vault (`FAV_PQV`) has not been ported to this chip.
- Our smaller SHA-256 inside libsecp256k1: the U375 has the room, so it runs the
  library's own code (`FAVILLA_UNROLLED_SHA256`).

## Memory

| What | Where |
|---|---|
| Firmware image (cap 448 KB) | 0x08000000 .. 0x0806FFFF |
| Spare, never executed | 0x08070000 .. 0x080FAFFF |
| Emberwill state B, A, plan | 0x080FB000, 0x080FC000, 0x080FD000 |
| Seed store | 0x080FE000 |
| Key store | 0x080FF000 |
| SRAM (one block) | 0x20000000 .. 0x2003FFFF |

The data pages are 4 KB (the U3's page) and sit at the top of bank 2, so the image
can grow, and the locked bootloader can go in at the start of bank 1, without moving
them.

## The locked bootloader (g0/boot)

- `boot_main.c` (6 KB of its 32 KB) checks the image slot on every start and
  runs it only if it is signed: an HSS/LMS signature (RFC 8554, SHA-256 only,
  so a quantum computer does not help an attacker) over the measured hash of
  the header and the firmware. The version in the header is signed too, and an
  image older than the lowest allowed version is refused.
- `lms_verify.c` is tested against RFC 8554's own vectors and against
  signatures from two independent signers (cisco/hash-sigs, the RFC author's
  code, and the hsslms package): `sh g0/boot/tests/run_lms.sh`.
- `boot_check.c` is tested end to end with real signed images:
  `sh g0/boot/tests/run_boot.sh`.
- `make BOOTED=1` links the app behind it and writes the slot and the 32-byte
  hash to sign. Signing is only ever on the Forge, with cisco/hash-sigs:
  `demo sign KEY favilla_u375.digest`, then `fv_image.py attach`.
- CI also makes a bench test set with a throwaway test key that it deletes:
  `favilla_u375_boot_TESTKEY.bin` and `favilla_u375_TESTKEY_signed.bin`. They
  only work together, and nothing signed with that key can be updated.

### TrustZone and the floor (ruling 4 Dec 2026: option 3)

- The bootloader is the secure half of the chip; the signer firmware is the
  non-secure half and runs in 252 KB of SRAM (the top 4 KB stays secure).
- The floor ("the lowest version allowed to boot") is a log in bank 2 page
  122, secure and hidden. Each image carries a signed floor request; when a
  good image asks for a higher floor, the bootloader appends it before the
  firmware starts. Never erased: 512 raises (`boot_floor.c`, tested with a
  power cut at every point: `sh g0/boot/tests/run_floor.sh`).
- At hand-over the bootloader gives SRAM, pins, interrupts, clocks and power
  control to the firmware, then ST's ROM routine closes both hidden areas and
  enters `boot_stub.s`, which jumps into the firmware.
- Option bytes and their order: `g0/boot/PROVISIONING.md`. The bootloader
  checks them at every boot and reports what it saw.

### Updates (built 4 Dec 2026)

- The running signer writes a new image to the staging area (bank 2 pages
  0..103) as the ESP32 sends it, 256 bytes at a time (`u3_update.inc`; the
  wire protocol is at the top of that file).
- PREPARE gives the ESP32 the new version and its fingerprint to show. COMMIT
  waits for a fresh ENTER press read on PA8 (one that starts after the
  request), then writes an install record naming that exact image.
- At the next start the bootloader checks the staged image like any other
  (signature, floor), copies it into the slot, checks the copy and clears the
  record (`g0/boot/boot_install.c`). A power cut at any step is finished at the
  next start: tested at 804 cut points, `sh g0/boot/tests/run_install.sh`.
- BOOT_REPORT hands the ESP32 what the bootloader found: fingerprint,
  version, floor, locks, install result.
- An approved image may be older than the running one, as long as it is at
  or above the floor: that is how a bad release is undone. Raising the floor
  in a security fix is what stops anyone going back below it.

### Rulings still open

1. The LMS parameters: one level of H10 W8 (1,024 signed releases, 1,456-byte
   signature) is the build default.
2. How the ESP32 gets the signer image (built into each ESP32 release, or
   sent by the updater program), and the ESP32 screens for it.

## To check on the first board (nothing here has run on silicon yet)

1. Pins against the schematic: PB6 and PB7 are I2C1 (AF4); SE051 ENA is set to PB0
   in `u3_plat.h`.
2. The ESP32 finds 0x42 and the boot self-test passes (SELFTEST bytes 5 to 7).
3. Onboard, power off, power on: the keys load (key store erase and program on bank 2).
4. Sleep: the KEY's sleep puts the signer in Stop 1 and the next I2C address wakes it.
5. Life token: a battery pull gives a fresh life, a reset does not (BORRSTF).
6. Readout lock: FLASH->OPTR shows the new level after the write, before the power
   cycle.
7. ENTER on PA8: PRESS op 2 STATE, SIG_OUT byte 42 is 1 while ENTER is held and 0 when it is not.
8. The press rule: sign in each mode with one press, then try each with the ESP32 told to skip its own wait. Nothing
   may be signed or opened without a press.

## Done since the first step

- No touch, no signature (29 Dec 2026): `docs/PRESS_RULE.md`.
- The TRNG is mixed into the entropy pool (U375 only: `entropy_mix` in main.c,
  `u3_rng_read` in u3_plat.h), with ST's NIST settings and its error checks.

## Not done yet

- The SHA-256 accelerator: little gain, since nearly all hashing is tiny
  (LMS chains, HMAC) or inside secp256k1.
- The instruction cache is left off on purpose for now: the AES tables would
  then run at speeds that depend on the key. It can be turned on with the AES
  code moved to a table-free version.
- The ESP32 side of updates and of BOOT_REPORT.
