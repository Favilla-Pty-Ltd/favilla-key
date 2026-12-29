# Signer history

Moved out of the source on 25 December 2026, so the code describes what it does now.

## Protocol versions (byte 4 of the self-test report)

- v34 (29 Dec 2026, KEY 11ix and 11iy, STM32U375 only; the STM32G0 stays v33): no touch, no signature. PRESS 0x2F, PRESS_IN 0x2F, SELFTEST byte 27 bit 2, refusals 0xDA (Bitcoin), 0xED (passkeys), 0xF0 (VAULT). `docs/PRESS_RULE.md`
- v33 (22 Dec 2026, issue #147): VAULT op TOTP takes any time, the 20 minute window is gone, no new bytes
- v32 (22 Dec 2026, issue #142): VAULT op 15 MATCH5, the breach check's lists by the first 5 bytes of each suffix, no new bytes
- v31 (19 Dec 2026, issue #131): vault backups are signed in the PASSKEY life - VAULT op 14 VSIGN (k_pub from K_vault), VSIGN_INIT 0x29 retired, PUBSEAL seals nothing, SE_OBJ_VPUB never read, no new bytes
- v30 (15 Dec 2026): VAULT ops HASH 12 and MATCH 13 (hchk.h), the breach check's SHA-1s stay on the G0; SLEEP keeps the door secrets (a dim), no new bytes
- v29 (13 Dec 2026, issue #128, PIN mods): PINKEY 0x2C / PINFORGET 0x2D / PINCHECK 0x2E, the inner layers keyed by the door PINs, the PIN try log page, no new SELFTEST bytes
- v28 (3 Dec 2026, KEY 11ic, issue #111): VAULT op 11 FOLDER, the sealed folder answers from K_vault (seed), PASSKEY life with the master readable, error 0xEF, no new bytes
- v27 (26 Nov 2026, KEY 11fu/11fv, issue #78): CACHEKEY (0x06) retired, no handler, refused at the CMD write; the DM cache key comes from the SE (ESP32 /api/dm/answer); no new bytes
- v26 (26 Nov 2026, KEY 11fd, audit #79): level 2 only with BOR off or its falling level at 0 or 1 (rdp_bor_ok, 0xE8), RDP STATE adds the option word; SCP03 compares MACs and the card cryptogram in constant time
- v25 (25 Nov 2026, KEY 11eu): the owner's readout lock (rdp_glue.inc): VAULT op 10 RDPLOCK (level 1 or 2, gated as SETLIM: straight after a right UVCHECK, PASSKEY life, the master readable) writes the option bytes for the next power-on, never lower; command RDP 0x2A: STATE, and IMAGE = SHA-256 of the G0's own firmware.bin bytes; byte 26 is now the boot snapshot
- v24 (25 Nov 2026, KEY 11ep): the vault limit is the owner's (Settings > Vault > Open limit): VAULT op 8 LIMIT reads it, op 9 SETLIM sets it straight after a right UVCHECK, kept in the key page's tail, default no limit (OPEN/TAG uncounted, VAULT_OUT byte 7 = 0xFF), stricter at once, looser from the next power-on, error 0xED
- v23 (23 Nov 2026, KEY 11dr): v23 (23 Nov 2026, KEY 11dr): RK_MAX 400 - LABEL 800 per power-on life (kept in pairs in BKP1R), import window 450 SEALs, no new bytes
- v22 (23 Nov 2026): SETKEYS refused in the life that ran WIPEKEYS (BKP1R bit 10, audit #60), no new bytes
- v21 (22 Nov 2026): SETKEYS only while the door is UNSET (audit #53), no new bytes
- v20 (20 Nov 2026): Emberwill ceremony check - EM_CER_INIT also returns the sighash and, on a transaction's first input, the unsigned transaction; EM_SET returns the ceremony tip; no signature leaves before release
- v19 (13 Nov 2026, one door one PIN): the passkey master opens only from the passkey session (PKM_IN 0x25, PKMASTER returns inner || tag), PKSIGN and VAULT in a PASSKEY life only, VSIGN reads VPUB under the daily wrap, byte 26 = RDP level
- v18: hedged nonces for the passkey (P-256) and Bitcoin (ECDSA, including Ember) signatures, 7 Nov 2026, no new bytes
- v17: v17: VAULT op TOTP (a code from a kind 3 record; OPEN refuses kind 3, the secret never leaves), 7 Nov 2026, no new bytes
- v16: PKSIGN signs P-256 in the G0 (p256-m, RFC 6979), the SE051 never sees a site key; PKSIGN budget per sitting; word list front-coded; LTO (7 Nov 2026), no new bytes
- v15: VAULT op IMPORT (the import window, Vault spec 7f P4-4) and op LABEL (P4-8), life token word 2 in BKP1R, 3 Nov 2026, no new bytes
- v14: VAULT op PUBSEAL + VSIGN_INIT 0x29 (vault backup publishing key, 2 Nov 2026), WIPEALL 15 objects (+VPUB)
- v13: PKSIGN and VAULT also in a PASSKEY life (K_PK / K_PKN copies), vault budget C+ (2 Nov 2026), no new bytes
- v12: VAULT (2 Nov 2026), no new bytes
- v11: UVSET / UVCHECK / UVCLEAR (31 Oct 2026)
- v10: PKSIGN / PKSCRUB present (restorable passkeys, 30 Oct 2026), no new bytes;  v9: bytes 24..25 = PASSKEY one-shot + generic doors present, byte 19 may read 3 (30 Oct 2026)
- v8: byte 23 = anti-exfil present (27 Oct 2026)
- v4: bytes 16..18 = live one-shot arms + keys_valid (23 Sep 2026)
- v5: byte 19 = door (24 Sep 2026)
- v6: byte 20 = SE ENA level, byte 21 = deep-sleep (SE-cut) entries (13 Oct 2026)

## The heading of main.c until 25 December 2026

Written as the signer was built, step by step. Parts of it describe steps that were later replaced.

```
/* =============================================================================
 * Favilla KEY — STM32G0B1KBU6 isolated Nostr signer
 * STEP 5 of the build order: K_SE/K_G0 persist in flash (last 2 KB page), so a
 * reboot no longer wipes them — onboard once, then reboot/sign freely. RDP-2
 * (step 6) seals the page against readout; until then a bench flash is readable.
 * =============================================================================
 *
 * New in step 3:
 *   RELAY_OUT / RELAY_IN  the blind relay. A command that needs the SE parks a
 *                         complete C-APDU in RELAY_OUT, sets STATUS=NEED_RELAY and
 *                         sleeps; the ESP32 reads it, transceives it with the SE
 *                         verbatim, writes the R-APDU to RELAY_IN. Frames are
 *                         SCP03-protected (lib/scp03) so the ESP32 can neither read
 *                         nor forge them. Six round trips fetch the scalar:
 *                         CreateSession, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE,
 *                         ReadObject(scalar blob), CipherOneShot(daily wrap key, DEC),
 *                         CloseSession.
 *   SESSIONTEST (0x09)    runs the full fetch and reports a 64-byte diagnostic on
 *                         SIG_OUT (layout below) — this is how step 3 is proven on
 *                         silicon WITHOUT switching signing over to it.
 *   fetch_scalar_se()     the real fetch. STEP 4 (committed): fetch_scalar() now
 *                         calls it unconditionally; the step-2 RAM stub is gone,
 *                         so a session/PCR/relay fault fails the op closed.
 *
 * What works after this drop, end to end from the ESP32:
 *   SETKEYS   store K_SE || K_G0, ack SHA256(K_SE||K_G0)        (RAM only — step 5 moves to flash)
 *   PROVISION seal the scalar under K_G0, return 32-byte CT      (and keep the plaintext — see STEP-2 STUB)
 *   PUBKEY    x-only public key of the scalar
 *   SIGN      BIP-340 signature of the 32-byte hash
 *   ECDH      x-coordinate of scalar * peer, peer given x-only
 *   CACHEKEY  RETIRED v27 (26 Nov 2026, KEY 11fu, issue #78): the DM cache key now comes from the SE
 *   WIPEKEYS  zeroize everything
 *   RESET     abort, zeroize transient state, IDLE
 *   SESSIONTEST open the G0's own SE session, fetch + unwrap the scalar, report
 *   The boot self-test from step 1 still runs and still reports on 0x7F.
 *
 * (HISTORICAL) STEP-2 STUB — removed in step 4. fetch_scalar() talks to the SE. It
 * returns the scalar that PROVISION sealed in THIS power cycle, held in RAM.
 * That makes onboarding -> sign -> DMs work today, and it means the scalar
 * evaporates on power loss (so signing fails closed until you re-onboard).
 * Step 3/4 replace fetch_scalar() with the PCR-gated SE read over the blind
 * relay, at which point the RAM copy is deleted from this file. Nothing else
 * in this file changes for that.
 *
 * The three invariants, enforced here:
 *   1. every input is fixed-length; a write of the wrong length is dropped
 *   2. the signing nonce is derived in-chip (BIP-340 with key-bound aux) and,
 *      since 27 Oct 2026, tweaked by a host-committed value the chip learns
 *      only after it has committed to its nonce point (anti-exfil, antiexfil.h)
 *   3. nothing but STATUS, SIG_OUT, SELFTEST and (later) session ciphertext
 *      is ever readable; the key registers are write-only
 *
 * Commands NEVER execute inside the I2C interrupt. The ISR latches the
 * command and main() runs it; STATUS reads BUSY meanwhile.
 *
 * v3 (16 Sep 2026): BITCOIN SIGNING MOVES INTO THIS CHIP. The seed is now
 * plaintext ONLY here. It is stored the same way as the Nostr scalar — two
 * layers, SE outside, this chip inside:
 *     NVS blob (96 B) = IV_lo || AES(K_SEED_SE, AES(K_SEEDWRAP, seed)[0:32])
 *                    || IV_hi || AES(K_SEED_SE, AES(K_SEEDWRAP, seed)[32:64])
 *     K_SEEDWRAP = SHA256(K_G0 || "favilla-g0-seedwrap-key")   (never leaves)
 * v5 (15 Oct 2026): the SE's DEC right on K_SEED_SE (0x20000020) belongs to
 * the SPEND PIN, gated on MODE_PCR == BTC = SHA256(NEUTRAL||S) — a value only
 * this chip can mint (MODEBTC). Before v5 it belonged to THIS chip's auth
 * object, which meant anyone holding K_SE + S + K_G0 (a readout of this chip,
 * or an I2C tap during SETKEYS) could reset the latch, extend S, have the SE
 * strip its layer and strip ours: the whole seed with NO PIN, because the
 * "a PIN armed the door" rule lived only in this firmware. Now the SE itself
 * demands a verified spend PIN for the only operation that opens the seed.
 * The ESP32 does that DEC inside its spend session and receives only the
 * INNER layer (useless without K_SEEDWRAP), and hands it here as SEED_IN.
 * Every fetch (fetch_blob_se) is: own SCP03 session -> READ the latch and
 * require it == BTC (so a cached inner packet is worthless without a fresh,
 * PIN-armed door this boot) -> BURN the latch to SPENT -> close -> strip
 * K_SEEDWRAP locally. The burn still sits before any result is released.
 *   SEEDSEAL  (0x0D) onboarding: 64-byte seed on SEED_IN -> 64-byte inner CT on SIG_OUT
 *   DOORKEYS  (0x0E) BTC-door entry: SEED_IN = NVS blob -> BTC_OUT = master fp,
 *                    BIP-84 + BIP-48 account xpubs, sealed-state key
 *   BTCSIGN   (0x0F) one input: SEED_IN = NVS blob, BTC_IN = 416-byte fixed
 *                    request (btc.h) -> BTC_OUT = pubkey, DER sig, sighash
 * MODEBTC now requires a PIN session to have ARMed the latch first
 * (SHA256(x || "FAVILLA-MODE-ARM"), x in NEUTRAL/SPENT/BTC): the SE verified a
 * PIN since the last burn, so "one spend PIN per signature" is SE-enforced
 * even though this chip does the unwrap.
 * ========================================================================== */
```

## The README until 29 December 2026

Written step by step in September 2026. Most of it describes steps that were later replaced.

~~~
# favilla-g0 — STM32G0B1KBU6 isolated Nostr signer firmware

**27 Oct 2026: anti-exfil signing.** Every signature is now INIT + FINISH with a
host-contributed nonce tweak; SIGN / BTCSIGN / MSGSIGN are retired. Self-test
v8. `src/antiexfil.{h,c}` is the core.

PlatformIO project. Replaces `favilla-g0-stub`. Build and flash exactly as the
stub: `pio run`, then `pio run -t upload` (STLINK-V3SET on the Tag-Connect) or
STM32CubeProgrammer with `.pio/build/g0/firmware.elf`.

## Build order (from the g0-signer record) — where we are

1. libsecp256k1 on the M0+, BIP-340 vectors on-chip — DONE 9 Sep (20/20 on silicon;
   sign ~205 ms, verify ~225 ms, ECDH ~150 ms at 64 MHz)
2. I2C register map + state machine, `fetch_scalar()` stubbed — DONE 9 Sep (first
   G0 signature on silicon)
3. SE05x AESKey (SCP03) session layer over the blind relay — DONE 9 Sep (session test PASS on silicon: 6 relay round trips, scalar round-trips byte-exact, 342 ms)
4. `fetch_scalar()` for real — DONE 9 Sep (offline QR sign path exercised).
5. **K_SE/K_G0 persist in flash** — THIS DROP. src/key_store.{c,h} keeps both
   keys in the last 2 KB page (0x0801F800); SETKEYS writes+verifies before it
   acks; boot loads them; WIPEKEYS erases the page. Image capped to 126 KB so
   firmware can never grow into the key page. A reboot no longer wipes keys —
   onboard once, then reboot/sign freely. RDP-2 (step 6) seals the page.
5. SETKEYS / WIPEKEYS with flash storage
6. RDP = 0xCC — last, after everything passes

## What step 3 does

`lib/scp03` is a transport-agnostic port of the Plug & Trust applet-session
path: CreateSession, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE, then every
command AES-CBC encrypted under S-ENC and CMAC-chained under S-MAC, responses
R-MAC checked and decrypted, CloseSession. The single AES-128 auth key K_SE is
the static ENC/MAC/DEK, exactly as `ex_sss_se05x_prepare_host_AppletScp03Keys`
does it. Every framing choice cites the middleware function it was copied from.
`lib/aes128` is a second, renamed copy of tiny-AES-c (AES-128, ECB+CBC) so it
can coexist with `lib/tinyaes` (AES-256 for K_G0).

`src/main.c` gains the relay (RELAY_OUT / RELAY_IN, ISR-side length checks,
STATUS=NEED_RELAY while a frame is parked, BUSY the instant a reply lands),
an entropy pool for the host challenge (K_SE, tick, SysTick, every card
challenge the SE's TRNG has sent), `fetch_scalar_se()` — the complete step-4
fetch: ReadObject(48-byte blob) + CipherOneShot(daily key, DEC) inside the
session, CloseSession, then AES-256-CBC(K_G0) locally — and CMD 0x09
SESSIONTEST, which runs that fetch and writes a 64-byte diagnostic on SIG_OUT
(see the layout comment above `g_sesdiag`). `fetch_scalar()` still returns the
RAM stub, so a session fault cannot break signing while step 3 is being proven.

Host verification (`tests/run_scp03_test.sh`): CMAC against RFC 4493, then the
whole session against `tests/se_sim.py`, an independent SCP03 card side written
with pycryptodome: open/read/cipher/read/close = 7 APDUs, all PASS; wrong K_SE
fails at the card cryptogram; PCR locked is refused 6986 at ReadObject; a relay
that flips one ciphertext byte fails the R-MAC. Cross-linked for the M0+: ~60 KB.

Expected relay budget per fetch: 6 round trips (ESP32 `G0_MAX_RELAY_STEPS` is 8).

**Object ids** live in `include/se_objects.h` and MUST match `FKIO/src/se_signer.h`
(auth 0x20000030, PCR 0x20000031, daily wrap 0x20000022, scalar 0x20000002,
nsec-import 0x20000003). Confirm those four before the first run. Which of the
two scalar slots is active on a restore-from-nsec wallet is a step-4 decision.

## What step 2 does

`src/main.c` is now the real register map and command state machine
(`g0_proto.h` in FKIO/g0 describes the same thing). SETKEYS, PROVISION,
PUBKEY, SIGN, ECDH, CACHEKEY, WIPEKEYS and RESET all work end to end from the
ESP32. Commands are latched in the I2C ISR and executed from `main()`; STATUS
reads BUSY meanwhile; a command or input is accepted whenever the machine is
IDLE, SIG_READY or ERROR (the ESP32 only sends RESET on failure paths).

**STEP-2 STUB:** `fetch_scalar()` returns the scalar PROVISION sealed in this
power cycle, from RAM. Keys from SETKEYS are RAM too. So after a power cycle
the G0 has nothing and every Nostr op fails closed until you re-onboard.
Steps 3–5 replace exactly `fetch_scalar()` (SE session) and the two key
arrays (flash); nothing else in the file changes.

I2C receive is one byte at a time with an explicit counter: the HAL clears
`XferCount` on the STOP-after-short-write path, so it cannot be used to
recover a write's length. Inputs of the wrong length are dropped
(invariant 1). Only STATUS, SIG_OUT (in SIG_READY) and SELFTEST are readable
(invariant 3). The Schnorr aux_rand is SHA256(K_G0 || msg) — no TRNG on this
chip, so the nonce is key- and message-bound rather than random (invariant 2).

K_G0 wrap: AES-256-CBC, IV = SHA256(K_G0 || "favilla-g0-wrap-iv")[0:16],
32-byte scalar -> 32-byte ciphertext, no padding. Step 4 decrypts the same
way after the SE strips its outer layer. `lib/tinyaes` (kokke/tiny-AES-c,
Unlicense) and `lib/g0crypto` (SHA-256/HMAC/HKDF, verified against Python)
provide the primitives; both are host-tested in `tests/`.

The step-1 self-test still runs at boot (SELFTEST v2) and gates everything:
if it fails, STATUS is ERROR and no command executes.

## What step 1 did

At boot it signs vectors 0–3 (with their aux_rand) and verifies all 15
fixed-length vectors (4 valid, 11 must-fail), then one ECDH round trip.
20 checks total. Result is reported over I2C — there is no UART:

    STATUS   (0x01): 0x00 if 20/20, 0xE0 otherwise
    SELFTEST (0x7F): "G0ST", ver, npass, ntotal, flags, sign_ms, verify_ms, ecdh_ms

The ESP32 build from `FKIO-g0-port-v5` reads 0x7F in `g0_init()` and prints:

    [G0] self-test v1: 20/20 passed, flags=0x00, sign N ms, verify N ms, ecdh N ms

flags: 0x01 a sign vector mismatched, 0x02 a verify result mismatched,
0x04 ECDH mismatch, 0x40 context create failed, 0x80 context buffer too small.

## lib/secp256k1

bitcoin-core/secp256k1 vendored at the commit in `VENDORED_COMMIT.txt`, with
only the three compilation units the library needs. Configured for flash:
`ECMULT_WINDOW_SIZE=2` (128-byte verify table) and `COMB_BLOCKS=2,
COMB_TEETH=5` (2 KB gen table). Total footprint of this firmware: ~51 KB
flash, ~9 KB RAM including an 8 KB stack reserve. The same macros appear in
`platformio.ini` and `library.json` — keep them identical.

`USE_EXTERNAL_DEFAULT_CALLBACKS`: the library's illegal-argument / internal
error callbacks are ours (`main.c`) and trap with `BKPT` — there is nothing
sensible to print to on this chip.

The context is preallocated in a static 512-byte buffer (208 needed). No
malloc anywhere in this firmware, ever. `secp256k1_context_randomize` is not
called yet; in step 3+ it will be seeded from the SE's TRNG over the session.

## Timing expectation

At 64 MHz on an M0+ with the small tables, expect on the order of a few
hundred ms per Schnorr sign and similar per verify. The numbers the ESP32
prints are the sum over 4 signs / 15 verifies.
~~~
