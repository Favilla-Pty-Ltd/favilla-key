# Provisioning the U375 signer (TrustZone, locked bootloader)

Owner's ruling, 4 Dec 2026: the anti-rollback floor lives in a bootloader-only
page under TrustZone and hide protection. These option bytes make that true.
They are set once per board, on the bench or at manufacture, over SWD with
STM32CubeProgrammer. Nothing here has been run on a board yet.

## Layout the option bytes must give

| What | Pages | Address | Security |
|---|---|---|---|
| Bootloader | bank 1, 0..6 | 0x0C000000 | secure, hidden after boot (HDP1), write-protected |
| Hand-over stub | bank 1, 7 | 0x0C007000 | secure, write-protected, not hidden |
| Image slot | bank 1, 8..111 | 0x08008000 | non-secure |
| Spare | bank 1, 112..127; bank 2, 0..121 | | non-secure |
| Floor page | bank 2, 122 | 0x0C0FA000 | secure, hidden after boot (HDP2) |
| Signer data (Emberwill, seed, keys) | bank 2, 123..127 | 0x080FB000 | non-secure |
| SRAM, top 4 KB | | 0x3003F000 | secure (set by the bootloader at each boot) |

## Before anything else: the boot pin (step 0)

**Every board, bench or production, before its first flash and before the first power cycle in the steps below.**

0. **nSWBOOT0 = 0 and nBOOT0 = 1.** Set brown-out level 0 (`BOR_LEV = 0`) in the same go.

Why: PB7 is the I2C data line and also the chip's BOOT0 pin, and the I2C pull-up holds it high at every reset. A new
chip reads that pin, so it starts ST's own bootloader (or, once TrustZone is on, ST's secure services) and never our
code. With these two set, the chip ignores the pin and starts from flash. The brown-out level must be 0 or 1, so that
the signer is the last chip on the board to reset (issue #158).

From a clone of this repo, in the `g0` folder. The first command only reads. The second writes these three option
bytes and nothing else:

```
pio run -e u375 -t showoptions
```

```
pio run -e u375 -t bootpin
```

The KEY checks it at every start. This line in its log must say "ignored (right)":
`[SIGNER] STM32U375 option bytes ...: boot pin ignored (right) | brown-out level 0 | read protection AA | press rule on`

**The first five KEYPQ1 boards stop here** (the owner, 29 Dec 2026), apart from one board that may go on to step 8.
None of them gets steps 9 to 11.

## Option bytes, in this order

1. **TZEN = 1** (TrustZone on). Needs read protection at level 0 (0xAA).
2. **Bank 1 secure area:** start page 0, end page 7.
3. **Hide area 1:** end page 6, enabled.
4. **Bank 2 secure area:** start page 122, end page 122.
5. **Hide area 2:** end page 122, enabled.
6. **Secure boot address 0:** 0x0C000000 (register value 0x0C000000 >> 7 = 0x180000).
7. **Flash** `favilla_u375_boot.hex` (bootloader and stub) and the signed image
   at 0x08008000.
8. Power cycle. The bootloader writes what it found in TAMP backup register 13:
   bits 0 to 6 must all be 1 (0x7F) before the next steps.
   Read back step 0 as well: nSWBOOT0 = 0, nBOOT0 = 1, brown-out level 0 or 1.

**Steps 9 to 11 are permanent. Not on a test board.**

9. **Write protection, bank 1 area A:** start page 0, end page 7, locked.
10. **BOOT_LOCK = 1.** From here the chip can only start at the bootloader.
11. Production only: **read protection level 2** (0xCC). Never set an OEM2 key:
    with one, level 2 could be undone.

The exact field names STM32CubeProgrammer uses for this chip are to be read on
the first board (its option-byte display) before writing a script. The
bootloader checks every one of these at each boot (`locks_seen` in boot_main.c)
and reports them, so a missed step shows.

## A bench unit before steps 9 to 11

Step 0 always applies. It boots and checks signatures as a locked one does. Without hide area 2 or
the bank 2 secure area, the floor page is not used: the floor reads as 0 and
is never raised (a unit that is not locked has no rollback protection).
