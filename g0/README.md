# The signer

The firmware of the chip that holds and uses the keys: an STM32G0B1KBU6 on every KEY working today, an STM32U375KGU6 on
KEYs for sale. Both are built from `g0/src` and `g0/lib`; what differs for the U375 is in `g0/u3/` (its own README) and
behind `#ifdef FAV_U3`. Protocol version 33.

It has no radio, no screen and no USB. The main chip talks to it over I2C with fixed-length commands, and it treats
everything from the main chip as hostile.

## Read first

| | |
|---|---|
| `docs/AUDIT_GUIDE.md` | what must hold, and what to read in what order |
| `docs/SIGNER_COMMANDS.md` | every command and the door it needs, made from the source |
| `docs/DOOR_KEY_RULE.md` | which PIN opens which key |
| `docs/KNOWN_ISSUES.md` | the gaps we know about |
| `g0/HISTORY.md` | how it was built, version by version |

## What is where

| | |
|---|---|
| `src/main.c`, `src/signer/` | the state machine, the doors, the secure element session, Nostr, Bitcoin, PINs, wiping |
| `src/pk_glue.inc`, `src/vault_glue.inc` | passkeys (P-256), and the records for passwords and codes |
| `src/rdp_glue.inc` | the readout lock |
| `src/antiexfil.c` | the two-step signing for Bitcoin and Nostr, with a number from the main chip in every nonce |
| `src/btc.c`, `src/p256_det.c`, `src/totp.c`, `src/bip39_words.c` | signing cores and word list |
| `src/key_store.c`, `src/flash_map.h` | the pages that hold keys, and where they are |
| `parked/` | Emberwill and the test vault: finished or half finished work that does not ship (`docs/PARKED_FEATURES.md`) |
| `lib/secp256k1`, `lib/p256m`, `lib/tinyaes` | borrowed, compared with their originals by `tools/check_vendored.sh` |
| `lib/g0crypto`, `lib/scp03` | ours: hashes, and the encrypted session with the secure element |

## Build and flash the G0

```
pio run -d g0 -e g0
```

```
pio run -d g0 -e g0 -t upload
```

The upload needs an ST-LINK on the board's Tag-Connect pads. At readout lock level 1 it erases the whole chip
first, keys included; at level 2 it cannot be done. The image is 117,508 bytes of 118,784 (29 Dec 2026); the pages after it hold the PIN try log, the seed and the keys, and the build
fails before it could reach them. The build is reproducible on Linux: `REPRODUCE.md`.

For the U375 see `g0/u3/README.md`. That image has not run on a board yet.

## Tests

```
bash g0/tests/run_all.sh
```

Runs every host test, including the whole signer against a pretend secure element while an attacker sends random commands.
Add `FUZZ=60` in front for the fuzzers. `python3 g0/tests/break_it.py` takes one safety rule out at a time and expects a
test to fail. CI runs all of it.
