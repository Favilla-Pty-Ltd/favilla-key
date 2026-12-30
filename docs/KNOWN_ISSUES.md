# Known issues and accepted gaps

Checked against the code on 29 December 2026 (drop 11jf).

For developers and auditors. Each entry says what the gap is, why it is there,
how it is bounded, and what would close it. Drop names (11an etc.) are the
`[BUILD]` line the KEY prints at boot. Started 12 Nov 2026.

## Limits of the design

What the design does not cover, so a reviewer does not have to work it out.

- **The main chip draws the screen and the signer signs a hash.** Hacked main chip firmware could show one
  Bitcoin payment and have another signed during a signing the owner approves. Secure Boot (KEYs for sale) is
  there to stop such firmware running, the radios are off in the Bitcoin door, and multisig means one device
  cannot spend alone.
- **On the STM32G0 the main chip reads the buttons,** and the signer takes its word for a press. The STM32U375 feels
  ENTER on its own wire and signs or opens nothing without it (`PRESS_RULE.md`; built, not run on a board yet).
- **What a hacked main chip can read while it is in control:** messages, a PIN as it is typed, and passwords in
  use. With no open limit set, assume every saved password while the Vault is unlocked. Not the seed, the Nostr
  key or the passkeys.
- **Setup and restore.** The words and the keys made from them pass through the main chip, radio off, and are
  wiped afterwards.
- **Reading out both the secure element and the signer leaves only the PIN,** which could then be guessed on a
  computer. A BIP-39 passphrase asked for each session is not stored on the KEY.
- **A passkey tied to one KEY rests on the secure element alone,** and the signer's press rule does not reach it.
- **No tamper switch.** The PIN travels between the chips inside the KEY unencrypted, so added hardware could
  record it.
- **An unlocked KEY is open** until it sleeps (five minutes by default) or is locked. The motion lock is off by
  default. A paired app can ask for signatures and read messages, within the signing mode and the reading limit.
- **Rollback.** The main chip accepts any image we signed, older ones included. Closing this is required before sale.
- **The first browser connection is trust on first use.**
- **The Nostr door's radio is on before the KEY is unlocked,** so a locked KEY can be seen on the network. The
  hotspot password only lets a phone reach the KEY: pairing and encryption do the protecting.
- **The entropy health check catches a dead source, not a weak one.** Our camera measurements come from one unit,
  at one temperature, with our own tools. Neither source is relied on alone.
- **STM32U375:** whether its AES leaks through timing has not been measured, and its instruction cache is off for now.
- **EAL 6+ is the secure element's rating,** not the KEY's.

## Signing

### Hash-only signing: the KEY cannot read what it signs
`/api/sign-hash` (PWA; the code comments call it /api/sig) and `sign_event_hash` (NIP-46) hand the KEY a 32-byte id and
the kind, tag count and a preview as the client states them. The KEY signs the hash; it cannot check the claims.
- **Auto mode** signs it without a screen. Auto approves every kind anyway, so a false kind gains nothing.
- **Selective and Manual** (Manual is the default) never auto-approve it, whatever kind the client names
  (`signingModeAutoApproveHash`, since 11ev, 26 Nov 2026). The PWA's request goes to a screen that says "Hash only"
  and that the KEY cannot read the event. The NIP-46 request is refused.
- Only a paired, authenticated client can reach either path.

What is left: in Auto mode the owner has no way to know what a hash was. Would close it: parse large events on the KEY
(kind 3 lists run to 170 KB, the `/api/sign` staging is 16 KB). Full-event signing (`/api/sign`, `sign_event`) is not
affected: the KEY computes the id itself and refuses a `pre_id` that does not match (`src/nostr_canon.h`,
`tests/event_id_test.cpp`).

### Events the KEY will not sign
`/api/sign` answers 400 for an event whose id cannot be computed the way
clients compute it: a non-integer `created_at` or `kind`, a float or object
inside `tags`, nesting deeper than 8, a NUL (`\u0000`) in a string, a lone
UTF-16 surrogate. No client is known to produce any of these.

## Signer (G0)
- Signing takes about 1.4 s: two round trips to the isolated signer (init and
  finish, about 550 ms each) plus the host's check and verify. libsecp256k1 is
  pinned at ECMULT_WINDOW_SIZE 2, COMB_BLOCKS 2, COMB_TEETH 5 to fit the G0's
  image (117,508 bytes used of 118,784, 29 Dec 2026). Faster tables are parked until after the audit.
- Passkey signatures (P-256) are weaker in two ways than Nostr and Bitcoin ones. The
  main chip adds nothing to the nonce, so it could not notice a signer that leaked the key
  through its signatures. And the signer does not check the signature against the public key
  before it leaves, so a fault during signing could release a bad one. The nonce mixes the key,
  the message and fresh randomness, so two signatures never share one. Found again while writing
  `AUDIT_GUIDE.md` on 25 Dec 2026. Would close them: a check before release, and the two-step
  commands for passkeys. Measured 29 Dec 2026: working out the public key and verifying costs 728
  bytes on the G0, which fit, and about 2.8 times the signature's own maths, so it is a job for the
  faster U375.
- Conversation keys (ECDH) are cached per session (11al, up to 16 peers plus
  the bunker allow list) and cleared on PIN forget, sleep, wipe and bunker
  stop. The first message to a peer still pays the signer round trip.

## Messaging
- NIP-17 messages have no forward secrecy by design of the NIP; the KEY adds
  none.
- Reading limit (11fz, Settings > Security > Reading limit, on by default):
  each app may decrypt 100 messages in 10 minutes without a prompt; the
  101st puts READ REQUEST up for that app only. Allowing gives it 10 minutes
  with no count; refusing shuts it out for 10 minutes. An app is a NIP-46
  client (by its pubkey) or the paired phone (the `/api/` routes, over Wi-Fi
  or the app channel). Counts are in RAM and start again at every lock. It
  bounds a paired app reading the whole history quickly; an app that reads
  slowly, under the limit, is not stopped (Manual mode asks before any
  reading).

## Wi-Fi route
- Internal RAM headroom is tight when the web server and TLS are both up
  (about 42 KB free after the camera reserve is released; a DM burst dipped to
  2.8 KB once and an allocation failed, 11am bench). The Bluetooth route has
  more room. Watch `[ALLOC] FAILED` in the log.

## Secure element
### A KEY set up before 11iv keeps its older outer keys
Until 11iv (29 Dec 2026) the outer AES keys in the secure element (Nostr, seed and passkey master)
were made with the main chip's generator alone, during setup with the radios off, when Espressif does
not promise it is truly random. They now come from the secure element's generator and the main chip's
hashed together (`favillaRandom`, checked in CI by `tools/check_key_random.py`). An update does not
change keys already made: wipe the KEY and set it up again from the words. No KEY had been sold.
### A KEY can be set up at most 63 times
Every new wallet, made or restored from words, goes into a fresh set of
secure element objects (an object generation, 1 to 63, `SE_GEN_MAX` in
`src/se_signer.h`). The old set is never deleted: from v5.1 only a PIN may
delete its own PIN object and nobody may delete the G0's auth object,
because an object someone else can delete can be recreated with values of
their choosing, which for a PIN is a PIN reset. A wipe destroys the secrets
of the old set; its empty objects stay and guard nothing.
- What uses one: each setup or restore that gets as far as writing its first
  object. A setup that fails before then leaves its slot free.
- What does not free one: a wipe, Delete key, a recovery wipe, a reflash.
- When all 63 are used: setup stops with "All 63 setup slots are used"
  (11fz; the serial log says `no free object generation left`). Making room
  needs a full secure element reset (DeleteAll), which also deletes the
  KEY's device identity (the attestation key and the pairing wrap key), so it
  is a factory job.
- Room in the chip can run out first. Found on the bench, 25 Dec 2026: a KEY
  refused its 34th setup (`6A84`, not enough memory). Wipes had left two objects
  behind each time, the DM key and the latest-copy table (about 2 KB together).
  They are now deleted at the wipe and before the next setup
  (`src/se_space.inc`), and a setup that would not fit is refused before
  anything is written ("The secure chip is full"). How many setups really fit
  after the fix has not been measured; the log prints the free space before and
  after each setup (`[SPACE]`).
- Bounded by: 63 is well past normal use; a bench unit that is wiped and set
  up often is the one that can reach it.

## Backup and restore
- A backup made with a passkey-protected record set (VBR_PASS) cannot be
  restored without the original passkey; the restore screen stops without a
  prompt to supply it.

## Build
- `favilla_key_fido_release` (the ship environment, everything on, bench
  console off) builds in CI on every run but has not yet run on a KEY.
- The STM32U375 signer and its bootloader build and pass their host tests. They have not run on a
  board yet. Every KEY working today has the STM32G0B1.
- The ESP32-S3 bootloader has not been checked for reproducibility (`REPRODUCE.md`).
