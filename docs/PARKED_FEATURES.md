# Parked features

Finished or half finished work that is left out of the first release. Nothing
here is deleted: the code stays in the tree behind a switch. Parked on 23 Dec
2026 with firmware 11io (the owner's ruling, 21 and 23 Dec). App side: issue #149.

| Feature | What it is | Why it is parked |
|---|---|---|
| Emberwill | An inheritance plan: a pre-signed payout the KEY releases after a silence the owner chose | Too much to explain at launch |
| Quantum vault | A bitcoin address locked by hashes, for one deposit, opened once. A test, not reviewed enough to sell | Same, and the open findings in issues #121 and #123 |

## The switches

| Where | Switch | Now |
|---|---|---|
| KEY, ESP32 | `platformio.ini`, `[common] parked_features`: `-DFAVILLA_NO_EMBERWILL` and `-DFAVILLA_NO_QVAULT` | both set, in every build, bench and release |
| KEY, signer (G0) | which image is flashed: `g0` has Emberwill, `g0_pqv` has the quantum vault. No image has both | unchanged by 11io |
| KEY, signer (U375, next board) | `g0/u3/Makefile`: `EMBER=1` puts Emberwill in; the quantum vault is not ported | neither is in the image (issue #160) |
| iPhone app | one switch, `Parked.quantumVault` (issue #149) | asked for, see the issue |
| Android app | nothing to switch, it never had either | |

## What the switches take out of the KEY

**Emberwill** (`FAVILLA_EMBERWILL` in `src/g0_signer.h`)
- BITCOIN door: the fourth card, EMBERWILL
- Settings > Device > Advanced > Emberwill
- the status line at the bottom of the screen, and the loop that follows a plan
- code: `src/ember_mvp.inc`, `src/ember_bench.inc`, the last part of `src/g0_signer.cpp`

**Quantum vault** (`FAVILLA_QVAULT` in `src/g0_signer.h`)
- BITCOIN door > WALLETS > Single-sig > Quantum vault (show, scan, room left)
- a vault's code scanned at SIGN: now refused like any code that is not a wallet or a transaction
- code: `src/multisig_ui.inc`, from "QUANTUM-SAFE VAULT, TEST" to the end of `btcVaultMenu`

## Before parking a KEY that has used them

- **A coin in a quantum vault cannot be spent from a build without the vault.**
  The coin is safe and the vault comes back with the switch: its secrets are
  made from the seed words. Empty test vaults first, or keep one KEY on 11in.
- **An Emberwill plan is not watched or shown** by a build without it. End a
  live plan first.

## Bringing one back

1. `platformio.ini`: delete its line under `parked_features`.
2. Flash the signer image that has it (`g0` or `g0_pqv`). Having both needs signer
   work first: they are two separate G0 images today.
3. Build `favilla_key_fido_pmv` and `favilla_key_fido_release`. The words
   EMBERWILL or Quantum vault should be in `firmware.elf` again.
4. iPhone app, quantum vault only: turn its switch on.
5. Test on a KEY:
   - Emberwill: the card opens, Settings > Device > Advanced shows the status, a plan made
     with `g0_fuse` (the short bench timings) runs to its end.
   - Quantum vault: show a vault, compare the address with the app, deposit a
     small amount, spend it, and see a second spend refused.
6. Update KNOWN_ISSUES, the website and the launch tracker.

## Checked on 23 Dec 2026

- bench build with the two flags deleted: builds, and both menus are back in the image
- bench and release builds with both off: build, and neither name is in the image
- turning Emberwill off had never compiled: its block in `g0_signer.h` ran to the
  end of the file and took the passkey and vault calls with it. Closed properly
  in 11io.
- not checked: 11io on a KEY.
