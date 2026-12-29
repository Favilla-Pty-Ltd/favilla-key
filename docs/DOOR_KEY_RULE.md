# One door, one PIN

How it is today comes first. The numbered sections are the design and its history, in the order it was built: section 1
describes a hole that was closed on 13 November 2026.

**Rule.** Every major key opens only with its own door's PIN, checked by the
secure element, never only by firmware. A full read of the G0's flash on a
locked KEY gives no major key.

| Door | PIN | Keys it alone opens |
|---|---|---|
| NOSTR | daily | the Nostr key |
| VAULT (passkey) | passkey | the passkey master, and through it every vault record, code, recovery code, the site index and the vault backup publishing key (since issue #131, 19 Dec 2026; see 4) |
| BTC | spend | the seed |

Exception by design: Emberwill release. It needs no PIN because the owner may
be dead. What it releases is transactions already signed at the ceremony (BTC
door, spend PIN), never a key.

## Today (checked 29 December 2026, drop 11jd, signer v33)

| Key | Outer layer, in the secure element | Inner layer, in the signer | From a full read of the signer's flash |
|---|---|---|---|
| Nostr key | NOSTR PIN | made from K_G0 and the NOSTR PIN | nothing opens |
| Seed | BTC PIN | made from K_G0 and the BTC PIN | nothing opens |
| Passkey master, and through it every vault record | VAULT PIN | made from K_G0 and the VAULT PIN | nothing opens |

The secure element never holds a PIN, only a stand-in the signer makes from it. Each chip counts wrong tries by itself and
stops at 10. Both chips read out together leave a 6-digit PIN to guess (section 9).

## 1. Why the rule exists: what a signer flash read gave before 13 November 2026

**Closed.** Kept so the reason for the rule is not lost.

The G0's flash holds K_SE (its identity to the secure element), K_G0 (the inner
layer of every key), S (the door secret) and the Emberwill plan. On a locked
KEY of that time:

| Secret | Path from a G0 flash read | Then |
|---|---|---|
| Nostr key | needs Door 1, unlocked only by a secret the daily PIN alone reads | safe |
| Seed | the seed key decrypts only in a spend-PIN session at BTC | safe |
| Passkey master | K_SE resets the mode latch, S mints V_3, K_PK decrypts for the G0 identity at V_3, PK_MASTER_P is readable by the G0 identity, K_G0 strips the inner layer | exposed, no PIN (closed by section 2) |
| Passkey master (NOSTR copy) | opens with Door 1 unlocked, which is the daily PIN | wrong door's PIN |
| Site index key (NOSTR copy, K_IXN) | daily PIN | wrong door's PIN |
| Vault backup publishing key | under K_PKN, Door 1 | daily PIN (allowed then; moved to the VAULT door by issue #131, see 4) |

The "a PIN armed the latch" check on the passkey path is in the G0's firmware
only. The secure element does not require it, so anyone posing as the G0 skips
it. The seed had the same hole until 19 Oct 2026 and was fixed by giving the
decrypt right to the spend PIN alone; this spec does the same for passkeys.

## 2. Passkey master: the passkey PIN decrypts, the G0 strips

Since 13 December 2026 the inner layer is keyed by the VAULT PIN as well as K_G0 (section 9).

- **PKMASTER (G0)** returns 64 bytes: `inner || tag`, where `inner` =
  AES-256-CBC(K_G0, master IV, S_pk) as now and `tag` = HMAC-SHA256(K_G0,
  "favilla-g0-pk-master-tag" || inner). The ESP32 cannot make a tag, so it
  cannot plant a master or swap in another one.
- **PK_MASTER_P (SE)** = IV16 || AES(K_PK, inner || tag), 80 bytes. Policy:
  passkey PIN READ|WRITE|DELETE, RECOVER DELETE. No G0 entry.
- **K_PK (SE)**: passkey PIN ENC|DEC|WRITE|DELETE at MODE_PCR == V_3, RECOVER
  DELETE. **No G0 entry.**
- **The window** (each PKSIGN or VAULT batch): the passkey PIN session ARMs, the
  G0 mints V_3, the ESP32 reopens the passkey session at V_3, READs
  PK_MASTER_P, DECs it with K_PK and writes the 64 bytes to the G0's new
  register PKM_IN (0x25). The window's close burns V_3, as now.
- **The G0 uses PKM_IN only:** in a PASSKEY life; when the tag checks
  (constant time); and when its own session reads MODE_PCR == V_3. The last
  check keeps every use inside a window the passkey PIN opened: a copy of the
  64 bytes kept from an earlier window is useless once V_3 is burned.
- **The G0 no longer opens any master in its own session.** A flash read gives
  K_SE, K_G0 and S, but K_PK needs the passkey PIN's session.

## 3. No NOSTR copies

Removed: K_PKN, PK_MASTER (the NOSTR copy), K_IXN, the "In NOSTR mode" gate
question and its menu item. The G0 refuses PKSIGN and VAULT outside a PASSKEY
life. In NOSTR mode:

- passkeys and password sign-ins answer "restart in VAULT mode";
- the PWA's Accounts page shows that line instead of the list;
- the app's Accounts page works in VAULT mode over Bluetooth (issue #30).

## 4. Vault backup and restore are in VAULT mode

**Changed 19 Dec 2026 (issue #131, KEY 11ih with G0 v31).** The owner's ruling: backup and
restore live in VAULT mode and only there, so an owner who uses the KEY for
logins never restarts into NOSTR mode to back up or restore. This also removes
the one exception this rule had: the publishing key no longer has a copy under
the daily PIN.

The backup is the records exactly as stored (sealed); building, publishing,
fetching and merging open nothing. Only the publishing key k_pub is needed, to
sign the relay event. k_pub is derived one way from the master (the first
valid HMAC(K_vault, "PUB" || ctr)) and signs only backup events (kind 30078,
d = favilla-vault).

- **VSIGN** is VAULT op 14, PASSKEY life only, inside a passkey window: the
  VAULT PIN is in and the master is handed to the G0 as for every VAULT op.
  The G0 works k_pub out from K_vault on the spot, starts the anti-exfil
  signature and answers R0. AE_FINISH releases the signature, which the G0
  has checked against k_pub; a backup signature finishes in a PASSKEY life
  only, and a Nostr signature never finishes there. Nothing about k_pub is
  stored anywhere.
- **PUBSEAL** (PASSKEY life) gives only the public key and the check value;
  the 32 bytes that used to carry k_pub sealed under K_G0 are zero.
- **0x29 (VSIGN_INIT)** is retired: no code behind it in any life.
- **VPUB** (the SE object, k_pub under K_G0 under the daily key) is no longer
  made or read. A KEY set up before G0 v31 still holds one: the ESP32 deletes
  it at the first daily unlock (the daily PIN may DELETE it), and erases the
  "vseal" bytes in nvs_sec that were waiting to become one.
- The paired Favilla app is the courier, over Bluetooth, in the VAULT life
  with the VAULT PIN in (VAULT_INFO, VAULT_PUT, VAULT_GET, VAULT_DONE; they
  answer S_NOT_HERE in the NOSTR life). The NOSTR life's Wi-Fi link to the
  vault relay is gone.
- The relay's event is read by a small strict scanner and its id and
  signature are checked before anything else reads it (`vault_backup.cpp`):
  the life that takes relay data is now the life that can open records.
- Rollback guard: the KEY remembers the created_at and record count of the
  last backup it published and refuses to merge an older relay copy.

Until G0 v30 (13 Nov to 19 Dec 2026) the backup ran in NOSTR mode: PUBSEAL
gave k_pub sealed under K_G0, the ESP32 kept it in nvs_sec ("vseal") until the
next NOSTR life wrapped it under the daily key into VPUB, and VSIGN_INIT
(0x29) read VPUB and stripped both layers. Sections 6 to 8 below describe that
build where they mention VPUB, "vseal" or `se_vpub_write`.

## 5. Lock state on the KEY

SELFTEST v19 byte 26 = the G0's RDP level (0xAA none, 0xBB level 1, 0xCC level
2). Anything but 0xCC shows DEV UNIT in red on Settings > Device > About, with "The signer chip is
not read-locked." at level 0 or "The signer chip is locked at level 1." (it was on the boot screen
until 16 Dec 2026).

From G0 v25 (drop 11eu) the owner of a dev unit can raise the level from
VAULT > Settings > Readout lock, one way only. See g0/src/rdp_glue.inc and
"Readout lock" in KEY_SCREEN_RULES.md's status list. Byte 26 is the level this
power-on loaded; a level written now takes hold at the next power-on.

## 6. Units and order (November 2026)

- A new secure element generation: every unit is set up again (restore from
  the words). Policies are fixed at creation.
- Flash order: the G0 (v19) first, then the ESP32.
- WIPEALL list: K_PK, PK_MASTER_P, VPUB, then the latch; K_PKN, PK_MASTER and
  K_IXN are gone from new generations and are still deleted if found.

## 7. Tests (November 2026)

- G0 host: PKM_IN refused outside PASSKEY, with a bad tag, or with the latch
  not at V_3; accepted at V_3; the master equals the PKMASTER input; PKSIGN and
  VAULT never touch K_PK or PK_MASTER_P in their own session; VSIGN reads VPUB
  under the daily layer.
- On the bench: a passkey sign-in and a password typing in VAULT mode; both
  refused in NOSTR mode; a backup published and restored in NOSTR mode
  (since issue #131: in VAULT mode, and refused in NOSTR mode; G0 host S12
  and `run_vault_test.sh` section 11).

## 8. As built in November 2026 (drop 11bd, G0 v19): history

- **G0:** `pk_glue.inc` (PKM_IN, the tag, the V_3 check), `main.c` (register
  0x25, PKSIGN and VAULT in a PASSKEY life only, SELFTEST v19 of 27 bytes),
  `vault_glue.inc` (IMPORT in a PASSKEY life only), `vpub_glue.inc` (VPUB under
  the daily wrap). Host tests: pk 63/63, vault 125/125, doors, both fuzzers.
- **ESP32, `g0_signer.cpp`:** PKMASTER read as 64 bytes; `g0_pkm_set` and
  `g0_pkm_clear`; PKM_IN written after the reset and before every PKSIGN and
  VAULT (only to a v19 G0); `g0_doorpin_present` and `g0_rdp_level`.
- **ESP32, `passkey_door.inc`:** K_PK made with no G0 entry; the 80-byte
  PASSKEY copy (two chained one-shots, which is CBC over 64 bytes);
  `se_pk_master_read`; `se_vpub_write` through the daily session. K_PKN,
  K_IXN and the NOSTR copy are no longer made; `se_pk_old_generation` finds a
  KEY set up before v19.
- **ESP32, `passkey_life.inc`:** the window's open hook reads the copy and
  hands it to the G0, the close hook clears it first; first login writes the
  PASSKEY copy only, with no question; `vpubEnsure` keeps the sealed k_pub
  ("vseal" in nvs_sec); the "In NOSTR mode" row is gone; a KEY set up before
  v19 shows "Set up again" in red.
- **ESP32, `main.cpp`:** onboarding keeps 64 bytes and makes K_PK only, with a
  v19 G0; the NOSTR life writes VPUB from "vseal" once per unlock (or on the
  first backup); NOSTR Settings > Device > Advanced > Passkeys offers the backup and says
  where the passkeys are; the rollback guard (status 19); the readout lock in
  the boot log, "DEV UNIT: G0 UNLOCKED" in red on the boot screen and as the
  header of Settings > Device.
- **PWA:** the refusal line reads "Passwords and passkeys open only in VAULT
  mode. Restart the KEY, choose VAULT and enter the passkey PIN."
- **Not done here:** the app's door-aware screens and its Accounts page in a
  NOSTR life (an app issue); the Emberwill outputs check.
- A G0 older than v19 reports no lock (byte 26 absent): no banner, and the
  boot log says "not reported".

## 9. PIN mods: no single chip holds the PIN (13 Dec 2026, issue #128, G0 v29)

Until v28 the SE051 stored and checked the typed PIN itself. Anyone who could read the SE051
(a flaw or back door in it) learned every PIN, and with the KEY in hand had full access: the
G0 worked as usual. Now the PIN has to pass through both chips.

**The stand-in.** The ESP32 sends each typed door PIN to the G0 (PINKEY, door 1 daily, 2 spend,
3 passkey). The G0 answers `S_d = HMAC(K_PIN, "FVPIN1" | d | PIN)[0:8]`, with
`K_PIN = HMAC(K_G0, "favilla-pin-key")`. The SE051's PIN object holds `S_d`, never the PIN, and
still counts 10 wrong tries.

**The inner layers need the PIN too.** PINKEY also leaves the door secret
`P_d = HMAC(K_PIN, "FVPIN2" | d | PIN)` in G0 RAM for the power-on life. The G0's inner layer of
the Nostr scalar (door 1), the seed and entropy container (door 2) and the passkey master
(door 3) is keyed by `K_d = HMAC(K_G0, "favilla-door-inner" | d | P_d)` instead of K_G0. So the
stand-in alone, put on the I2C bus by someone who read it out of the SE051, opens the SE's
layer and nothing else.

**The G0 counts tries itself.** Every PINKEY is written to the G0's own try log
(`PL_PAGE_ADDR`: 0x0801D000 on the G0, 0x0801E800 in the vault test image, 0x080F9000 on the
U375) **before** it answers. At 10 tries with no success after them PINKEY refuses that door
(0xE2) until a wipe. A door's count clears only on the G0's own check after an unwrap: the
result is compared with a write-once 8-byte reference made at onboarding (key page offset
136..159), never on the SE's word, since an SE that lies could otherwise reset it. The
reference gives nothing to someone holding the G0's flash alone: the inner ciphertext it would
be tested against is behind the SE's PIN-gated layer. The passkey door is checked at the door
(PINCHECK), the others at their first use (the unlock's pubkey, the door keys).

**Lock.** PINFORGET on every lock (`clearKeyCache`), and on G0 sleep. The ESP32 keeps the
accepted `S_d` for the life (it already holds the PIN), so the passkey door's repeated session
opens cost the G0 one try per life, not one per open.

**Onboarding order.** SETKEYS (the G0's keys) now comes right after the recovery object and
the BTC secret, **before** the PIN objects, because the stand-ins are made from K_G0. The G0's
SE auth object and the Door-1 PCR stay in the daily session as before. `ks_store` writes a
marker ("FVPM" 01); a wallet made before the PIN mods has none, and PINKEY refuses it (0xE4):
the PIN screen goes to the recovery wipe.

| Who | Gets | Needs on top |
|---|---|---|
| Reads the SE051 (NXP), holds the KEY | the stand-ins, the SE's layers | the PIN; guessing through the G0 stops at 10 |
| Reads the G0 (ST), holds the KEY | K_G0, K_SE, the references | the PIN; guessing through the SE stops at its 10 |
| Reads both | everything stored | a 6-digit PIN guessed offline: accepted by the owner |
| Code running live on the ESP32 or the signer | the PIN as it is typed | not covered by any of this |

Not changed then: the vault backup publishing key (VPUB) kept its K_G0 layer (since issue #131 there is no VPUB, see 4). A BIP-39 passphrase
is still the only protection that no chip can give up. Tests: `bash g0/tests/run_host_g0.sh`
(S5 now refused, S10 the SE051 read out, S11 the try log over 400 unlocks).

**Migration: wipe and restore from the words on every KEY.**
