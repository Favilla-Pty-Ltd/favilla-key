# Reading this firmware as a reviewer

Start here. This page says what the KEY protects, which code protects it, what order to read it in, and what we
would most like checked. Known gaps are in `KNOWN_ISSUES.md`. The register of findings from our own reviews is not in
the public copy: ask at security@favillakey.io.

Checked against the code on 29 December 2026 (drop 11jb, signer v33 on the STM32G0, v34 on the STM32U375).

No independent audit has been done yet.

## The parts

| Part | Chip | Holds | Trusted for |
|---|---|---|---|
| Main chip, `src/` | ESP32-S3 | No wallet, Nostr or vault key. Its own pairing key for the phone and one key for each remote-signing app. For a moment: the PIN as typed, the seed words during setup and restore, a message or password in use | Screen, buttons, camera, radios, USB |
| Signer, `g0/` | STM32G0B1 now, STM32U375 on the next board | K_SE, K_G0, S and the wrapped seed, in its own flash | Every signature, and its own layer on every key |
| Secure element | NXP SE051 | The outer layer of every key, and the PIN checks | Counting wrong PINs, and opening its layer only for the right PIN |

The three doors, NOSTR, BITCOIN and VAULT, are separate power-on lives. One door is open until power is lost.
In BITCOIN the radios are off. What is left is the camera, the buttons and the USB port, where a release image
takes only `attest ...` and `wdt last` (`handleSerialInput` in `key/bench_watchdog.inc`).

A major key needs two things to open: the secure element's layer, which its own door's PIN opens, and the signer's
layer, whose key is made from K_G0 and that same PIN. `DOOR_KEY_RULE.md` has the rule and the policies.

## What we assume

- The main chip may be taken over while it is online. The signer treats everything from it as hostile.
- An attacker may read the bus between the chips, or read one chip's flash.
- A taken-over main chip can lie on the screen. The signer has no screen, so it cannot show the owner what it is
  asked to sign. **The STM32G0 signs whatever its open door allows.** In NOSTR and VAULT, "the owner pressed ENTER"
  is the main chip's word there. The STM32U375 feels ENTER itself and lets go only what was named before the press
  (`PRESS_RULE.md`). In BITCOIN the radios are off and the secure element wants the PIN again for each
  signature, but the main chip holds that PIN while it signs. Multisig is the answer for large amounts.
- Out of scope: an owner who approves something false, and laboratory attacks on the SE051 itself.

## What to read, in order

Line counts are code only, without comments and blank lines (25 December 2026).

| | Where | Lines | Why |
|---|---|---|---|
| 1 | `g0/src/main.c` heading, then `docs/SIGNER_COMMANDS.md` | | What must always hold, and every command by door |
| 2 | `g0/src/signer/i2c.inc`, `dispatch.inc`, `access.inc` | in 3 | The signer's whole attack surface: what a write changes, what a read returns, what each door allows |
| 3 | `g0/src/signer/`, `pk_glue.inc`, `vault_glue.inc`, `rdp_glue.inc`, `vpub_glue.inc` | 2,660 | Everything the signer does |
| 4 | `g0/src/antiexfil.c`, `btc.c`, `key_store.c`, `p256_det.c`, `totp.c`, `bip39_words.c` | 1,411 | Signing cores, BIP-32 and BIP-143, flash |
| 5 | `g0/lib/g0crypto`, `g0/lib/scp03` | 665 | SHA-2, HMAC, RIPEMD-160, PBKDF2, and the session with the secure element. Written by us |
| 6 | `g0/boot/`, `g0/u3/` | 1,037 | U375 only: the locked bootloader, signed updates, board code |

That is the whole signer. The borrowed libraries (libsecp256k1, p256-m, tiny-AES-c) are compared with their public
originals by `sh tools/check_vendored.sh -v`, which prints only the lines we changed.

Then the main chip. `src/main.cpp` is one translation unit in 39 parts under `src/key/`. Most of it is screens.
These files handle secrets or bytes from outside:

| Job | Files in `src/` |
|---|---|
| Making a seed | `seed_entropy.h`, `dice_roll.h`, `quad_entropy.h`, `overlay_entropy.h`, `key/restore.inc`, `bip39.h`, `passphrase.h` |
| PINs and the secure element | `se_signer.cpp`, `mode_pcr.inc`, `door_pin_guard.h`, `key/pin.inc`, `key/unlock.inc`, `key/door_guard.inc` |
| Talking to the signer, and checking it | `g0_signer.cpp`, `antiexfil_host.h`, `curve.cpp` |
| Reading a Bitcoin payment from a QR code | `quirc.c`, `decode.c`, `identify.c`, `ur_psbt.h`, `psbt.h`, `psbt_sign.h`, `multisig.h`, `bitcoin_menu.inc` |
| Requests from a phone | `session_sec.h`, `session_sec_http.h`, `chan_proto.h`, `ble_app.inc`, `key/api.inc`, `key/session.inc` |
| Remote signing over relays | `key/bunker.inc`, `key/bunker_pairing.inc`, `bunker_sign.h`, `nostr_verify.h`, `nostr_canon.h`, `nip_crypto.h` |
| Passkeys and passwords | `fido_hid.h`, `vchan_hid.h`, `passkey_life.inc`, `pk_records.cpp`, `vault_api.inc`, `vault_backup.cpp`, `key/passkeys.inc` |
| Other QR codes | `login_qr.h`, `otpauth.h`, `pair_qr.h`, `recovery_qr.h` |
| Start-up, and the USB console | `key/setup.inc`, `key/bench_watchdog.inc` |

Safe to leave until last: `key/menus.inc`, `key/brand.inc`, `key/feedback.inc`, `key/cipher.inc`, `cipher_*.h`,
`fonts_*.h`, `splash_data.h`, `pwa_data.h` (made from `pwa.html`), and everything named `bench`, `probe`, `rce_sim`
or `ram_test`, which a release build refuses to include (`key/declarations.inc`).

## What we would most like checked

1. **Can a taken-over main chip get a key out of the signer**, or a signature its door should not give?
2. **Anti-exfil signing** (`antiexfil.c`, `antiexfil_host.h`): is the construction right, and does the main chip's check
   catch a signer that cheats? Passkey (P-256) signatures do not have it, and the signer does not check them against
   the public key before they leave.
3. **How keys are made and wrapped**: the key-separation labels, AES-CBC with an IV made from the key, and for the
   Nostr key and the seed no authentication tag, only an 8-byte reference in flash (`signer/seed.inc`,
   `signer/scalar.inc`, `signer/pins.inc`).
4. **The seed**: does every source really get mixed in, and does a failed source stop the setup?
5. **Timing**: AES uses lookup tables, which can leak through timing where memory is cached. The G0 has no data cache.
   The U375 has not been checked.
6. **A payment from a hostile QR code**: parsing, and whether the change address and the fee are proved before they are shown.
7. **PIN tries**: counted in the secure element, and in the signer's try log. Can a power cut give one back?
8. **The U375 bootloader and signed updates**, including the version floor. Not run on a board yet.

## Checking our work

| What | How |
|---|---|
| Build the signer | `pio run -d g0 -e g0`, or `sh g0/u3/vendor.sh && make -C g0/u3` for the U375 |
| Build the main chip | `pio run -e favilla_key_fido_release` |
| Rebuild a release and compare | `REPRODUCE.md`, `tools/verify_release.py` |
| All signer tests | `bash g0/tests/run_all.sh`; add `FUZZ=60` for the fuzzers. `run_host_g0.sh` runs the whole signer on a computer against a fake secure element, with an attacker sending random commands |
| Do the tests notice a missing rule? | `python3 g0/tests/break_it.py` removes one safety rule at a time from the signer and expects a test to fail |
| Main chip fuzzers | `sh fuzz/build.sh && sh fuzz/run_all.sh 600 4` |
| Everything CI runs | `.github/workflows/firmware.yml` |

## Words used in the code

| Word | Meaning |
|---|---|
| Door 1, 2, 3 | NOSTR, BITCOIN, VAULT. Older code calls door 3 PASSKEY, and the PINs daily, spend and passkey |
| Life | From power-on until power is lost |
| Latch, MODE_PCR | A value in the secure element that says which door is open |
| ARM, burn | A PIN session readies the latch for one use; burning ends that use |
| K_SE, K_G0, S | The signer's identity to the secure element, the root of its own layer, and the latch secret |
| P_d, S_d | For door d: the secret kept from a typed PIN, and the stand-in the secure element stores instead of the PIN |
| Generation | Each new wallet uses a fresh set of object ids in the secure element |
| Relay | The main chip carrying encrypted frames between signer and secure element. In Nostr code it means a Nostr relay |
| Drop, 11ab, v33 | Names of past builds: letters for the main chip, `v` for the signer. History only |
| Emberwill, the vault test | Parked features. Not in the images that ship. `PARKED_FEATURES.md` |
