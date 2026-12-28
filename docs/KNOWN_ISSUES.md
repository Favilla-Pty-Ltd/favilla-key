# Known issues and accepted gaps

For developers and auditors. Each entry says what the gap is, why it is there,
how it is bounded, and what would close it. Drop names (11an etc.) are the
`[BUILD]` line the KEY prints at boot. Started 12 Nov 2026.

## Signing

### Hash-only signing trusts the client's description of the event
`/api/sign-hash` (PWA; the code comments call it /api/sig) and `sign_event_hash` (NIP-46) hand the KEY a 32-byte id and
the kind, tag count and a preview as the client states them. The KEY signs
the hash; it cannot check the claims. Since 11an the approval screen says so
("Hash only", "The phone sent only the hash of this event, so the KEY cannot
read what it says") instead of presenting the claims as the event, and the
screen no longer shows the previous event's body. The remaining gap: the
auto-approve decision uses the claimed kind, so a client allowed to auto-sign
kind 1 can present a kind 3 hash as kind 1. Bounded by: only a paired,
authenticated client can reach either path; the user chose the auto-approve
kinds. Would close it: parse large events on the KEY (needs more than the
16 KB `/api/sign` staging; kind 3 lists run to 170 KB) or refuse auto-approve
on hash-only requests. Full-event signing (`/api/sign`, `sign_event`) is not
affected: since 11an the KEY computes the id itself and refuses a `pre_id`
that does not match (`src/nostr_canon.h`, `tests/event_id_test.cpp`).

### Events the KEY will not sign
`/api/sign` answers 400 for an event whose id cannot be computed the way
clients compute it: a non-integer `created_at` or `kind`, a float or object
inside `tags`, nesting deeper than 8, a NUL (`\u0000`) in a string, a lone
UTF-16 surrogate. No client is known to produce any of these.

## Signer (G0)
- Signing takes about 1.4 s: two round trips to the isolated signer (init and
  finish, about 550 ms each) plus the host's check and verify. libsecp256k1 is
  pinned at ECMULT_WINDOW_SIZE 2, COMB_BLOCKS 2, COMB_TEETH 5 to fit the 120 KB
  image (118 KB used). Faster tables are parked until after the audit.
- Passkey signatures (P-256) are weaker in two ways than Nostr and Bitcoin ones. The
  main chip adds nothing to the nonce, so it could not notice a signer that leaked the key
  through its signatures. And the signer does not check the signature against the public key
  before it leaves, so a fault during signing could release a bad one. The nonce mixes the key,
  the message and fresh randomness, so two signatures never share one. Found again while writing
  `AUDIT_GUIDE.md` on 25 Dec 2026. Would close them: a check before release (one P-256 verify),
  and the two-step commands for passkeys.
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
  console off) is in CI but has not yet been built on a bench.
