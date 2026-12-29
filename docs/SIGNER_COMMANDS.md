# The signer's commands

Made from the source by `g0/tools/command_table.py`; CI fails if it is out of date. Do not edit by hand.

The main chip writes inputs to registers, writes a command, waits, and reads the output. The door columns come from
running the real `door_permits()`: "none" is a power-on where no door has been chosen yet. A Nostr key command sent
then chooses NOSTR by itself (`door_autocommit`).

Emberwill (0x30 to 0x3C) is parked and every one of its commands is refused. Any other value is ignored.

| Id | Command | none | NOSTR | BITCOIN | VAULT | Inputs | What it does | Code |
|---|---|---|---|---|---|---|---|---|
| 0x02 | RESET | yes | yes | yes | yes |  | Drops what is running and wipes the inputs. Always accepted | `wipe_transient` in signer/keys.inc |
| 0x03 | PROVISION | yes | yes |  |  | HASH_IN | Setup: puts this chip's layer on the Nostr key it is given | `do_provision` in signer/keys.inc |
| 0x04 | ECDH | yes | yes |  |  | HASH_IN | Nostr: shared secret with a public key, for messages. The result goes to the main chip | `do_ecdh` in signer/nostr.inc |
| 0x05 | PUBKEY | yes | yes |  |  |  | Nostr: the public key | `do_pubkey` in signer/nostr.inc |
| 0x07 | SETKEYS | yes | yes | yes | yes | KEYS_IN | Setup: stores K_SE, K_G0 and S. Refused while keys are held, once a door is chosen, or after a wipe in the same power-on | `do_setkeys` in signer/keys.inc |
| 0x08 | WIPEKEYS | yes | yes | yes | yes |  | Forgets every key. Only once the secure element's recovery object is proven gone | `wipekeys_gate` in signer/wipe.inc |
| 0x09 | SESSIONTEST | yes | yes |  |  |  | Runs the Nostr key fetch and reports how far it got. Releases nothing secret | `do_sessiontest` in signer/nostr.inc |
| 0x0A | MODERESET | yes | yes | yes | yes |  | Resets the mode latch. Once per power-on | `do_modereset` in signer/latch.inc |
| 0x0B | MODEBTC |  |  | yes |  |  | Opens the Bitcoin latch, only if a PIN session armed it | `do_modebtc` in signer/latch.inc |
| 0x0D | SEEDSEAL | yes | yes | yes | yes | SEED_IN | Setup: puts this chip's layer on the seed. Setup window only | `do_seedseal` in signer/seed.inc |
| 0x0E | DOORKEYS |  |  | yes |  | SEED_IN or ENT_IN, PASS_IN | Bitcoin: account public keys and the state key. Burns the latch | `do_doorkeys` in signer/bitcoin.inc |
| 0x10 | SLEEP | yes | yes | yes | yes |  | Low power, secure element on | `enter_stop_mode` in signer/dispatch.inc |
| 0x11 | DOORNOSTR | yes | yes | yes | yes |  | Chooses the NOSTR door until power is lost | `do_door` in signer/dispatch.inc |
| 0x12 | DOORBTC | yes | yes | yes | yes |  | Chooses the BITCOIN door until power is lost | `do_door` in signer/dispatch.inc |
| 0x13 | ENTSEAL | yes | yes | yes | yes | ENT_IN | Setup: puts this chip's layer on the entropy of a passphrase wallet. Setup window only | `do_entseal` in signer/seed.inc |
| 0x14 | WIPEALL | yes | yes | yes | yes |  | Recovery wipe: deletes a fixed list of objects in the secure element | `do_wipeall` in signer/wipe.inc |
| 0x15 | SEPWR_OFF | yes | yes | yes | yes |  | Secure element power off | `se_ena_write` in signer/state.inc |
| 0x16 | SEPWR_ON | yes | yes | yes | yes |  | Secure element power on. Always accepted | `se_ena_write` in signer/state.inc |
| 0x17 | SLEEPDEEP | yes | yes | yes | yes |  | Low power, secure element off | `enter_stop_mode` in signer/dispatch.inc |
| 0x18 | SEEDSTORE | yes | yes | yes | yes | STORE_IN | Setup: stores the wrapped seed, once | `do_seedstore` in signer/seed.inc |
| 0x19 | SEEDGET | yes | yes | yes | yes |  | The wrapped seed, still encrypted | `do_seedget` in signer/seed.inc |
| 0x1A | DOOR1LOCK | yes | yes | yes | yes |  | Locks the Nostr key in the secure element until the PIN is entered | `do_door1lock` in signer/seed.inc |
| 0x1C | SIGN_INIT | yes | yes |  |  | AE_IN | Nostr: starts a signature. Answers with the nonce point | `do_sign_init` in signer/nostr.inc |
| 0x1D | AE_FINISH | * | * | * | * | AE_T | Finishes the signature that was started. Runs under the door that started it | `do_ae_finish` in signer/nostr.inc |
| 0x1E | BTCSIGN_INIT |  |  | yes |  | BTC_IN, SEED_IN or ENT_IN, AE_IN | Bitcoin: starts the signature of one input. Burns the latch | `do_btcsign_init` in signer/bitcoin.inc |
| 0x1F | MSGSIGN_INIT |  |  | yes |  | BTC_IN, SEED_IN or ENT_IN, AE_IN | Bitcoin: starts the signature of a message. Burns the latch | `do_msgsign_init` in signer/bitcoin.inc |
| 0x20 | DOORPASSKEY | yes | yes | yes | yes |  | Chooses the VAULT door until power is lost | `do_door` in signer/dispatch.inc |
| 0x21 | MODEDOOR |  |  | yes | yes |  | Opens the latch for the door already chosen | `do_modedoor` in signer/latch.inc |
| 0x22 | PKSIGN |  |  |  | yes | PK_IN, PKM_IN | Passkeys: makes a passkey or signs with one (P-256). One command | `do_pksign` in pk_glue.inc |
| 0x23 | PKSCRUB | yes | yes | yes | yes |  | Clears the old passkey scratch object in the secure element | `do_pkscrub` in pk_glue.inc |
| 0x24 | PKMASTER | yes | yes | yes | yes | HASH_IN | Setup: puts this chip's layer on the passkey master. Setup window only, once | `do_pkmaster` in pk_glue.inc |
| 0x25 | UVSET | yes | yes | yes | yes | HASH_IN | User verification: sets the reference | `do_uvset` in pk_glue.inc |
| 0x26 | UVCHECK | yes | yes | yes | yes | HASH_IN | User verification: checks it, and refills the signing budget | `do_uvcheck` in pk_glue.inc |
| 0x27 | UVCLEAR | yes | yes | yes | yes |  | User verification: forgets the reference | `do_uvclear` in pk_glue.inc |
| 0x28 | VAULT |  |  |  | yes | VAULT_IN, PKM_IN | Password and passkey records. See the operations below | `do_vault` in vault_glue.inc |
| 0x2A | RDP | yes | yes | yes | yes | HASH_IN | Readout lock state, and the hash of the running firmware | `do_rdp` in rdp_glue.inc |
| 0x2C | PINKEY | yes | yes | yes | yes | HASH_IN | Turns a typed PIN into the stand-in the secure element stores. The try is logged first | `do_pinkey` in signer/pins.inc |
| 0x2D | PINFORGET | yes | yes | yes | yes |  | Forgets the door secrets (lock, sleep) | `psec_forget` in signer/pins.inc |
| 0x2E | PINCHECK | yes | yes | yes | yes | HASH_IN, PKM_IN | Checks the VAULT PIN against this chip's own layer | `do_pincheck` in pk_glue.inc |

\* AE_FINISH is allowed under the door of the signature it finishes.

## VAULT operations

All of them need the VAULT door. The first byte of VAULT_IN chooses one.

| Op | Name |
|---|---|
| 1 | SEAL |
| 2 | OPEN |
| 3 | TAG |
| 4 | PUBSEAL |
| 5 | IMPORT |
| 6 | LABEL |
| 7 | TOTP |
| 8 | LIMIT |
| 9 | SETLIM |
| 10 | RDPLOCK |
| 11 | FOLDER |
| 12 | HASH |
| 13 | MATCH |
| 14 | VSIGN |
| 15 | MATCH5 |

## Only on the STM32U375

0x2F PRESS, any door, input PRESS_IN: no touch, no signature (`press_glue.inc`, rules in `docs/PRESS_RULE.md`).
The main chip names what a screen is about; the chip samples ENTER on its own pin and then lets each named thing go once.
BTCSIGN_INIT, MSGSIGN_INIT, SIGN_INIT, PKSIGN and the VAULT operations OPEN, TOTP and FOLDER ask it first.

## Retired ids

Not accepted, no handler, never used again.

| Id | Name |
|---|---|
| 0x01 | SIGN |
| 0x06 | CACHEKEY |
| 0x0C | MODEDEL |
| 0x0F | BTCSIGN |
| 0x1B | MSGSIGN |
| 0x29 | VSIGN_INIT |
