# Audit brief: quantum-safe vault with the search on the phone

6 Dec 2026. For an independent reviewer (a person, or a separate Claude session with
no history of this work). Read `docs/PQSB_SPLIT.md` first for the design in plain words.

**Ask:** check the claims below, try to break each one, and report findings with a
severity, where in the code, and a concrete attack or counter-example. Do not trust
the design study's own reasoning; it was written by the same author as the code.

## 1. What is being audited

A Bitcoin "vault" lock from PQSB (github.com/EspressoSystems/PQSB, Dec 2026): SegWit
PQSB's P2WSH lock with pins, level 80 (79 secret scalars, 9 positions, 4 pins). Its
security rests on hashes, not elliptic-curve keys. The lock design, levels and
forgery bounds are PQSB's. **Our change (the "split"):**

- The search (billions of transaction variants) runs on the phone, which is given
  only the top 51 bits of each secret scalar (`s >> 204`, the "coarse value").
- The KEY's signer chip (STM32G0) holds the seed, derives the scalars, rebuilds the
  transaction, accepts a request only if every position passes on the coarse values
  alone, keeps a never-twice record, and returns the openings after the owner's ENTER
  and spend PIN.

PQSB's own code is not in our repository (no licence); ours is written from their
paper and notes.

## 2. Where everything is

| What | Where |
|---|---|
| Design study | `docs/PQSB_SPLIT.md` |
| The KEY's side (derive, script, coarse test, spend checks, openings) | `g0/parked/pqv.c`, `g0/parked/pqv.h` |
| The G0 command, registers, record page | `g0/parked/pqv_glue.inc`, `g0/src/key_store.c` (`ks_pqv_*`) |
| The ESP32 screens and driver | `src/multisig_ui.inc` (`btcVault*`, `pqv*`), `src/g0_signer.cpp` (`g0_pqv`) |
| The phone's side, reference | `harness/pqsb_split/phone.py` |
| The phone's side, web page | `harness/pqsb_split/web/core.js`, `page.html` |
| Tests | `sh harness/pqsb_split/run.sh` (host, in CI); `g0/tests/host_pqv.c`, `host_pqv_glue.c`; `harness/pqsb_split/web/test.js`, `e2e.js`, `camtest.js`, `fountain_test.js` |
| Vectors | `harness/pqsb_split/vectors.json` (level 64, BIP-39 test mnemonic; never fund it) |

## 3. The maths to check

### C1. The phone cannot open a commitment
A commitment is `HASH160(DER(r, s) || 0x01)`, `r` fixed and public (21 bytes). The
phone knows `s >> 204`. Claim: finding an opening still means searching about 2^204
values of `s` per commitment, so this is no easier than inverting HASH160 (PQSB's
assumption: "more than 2^200 values of its own"). With Grover, about 2^80 steps: the
floor is HASH160 itself (corrected after the first review, V5).
- Check: is there any structure (DER length, low-s rule, the cells of C5, `s` near a
  cell edge) that narrows the unknown part below 2^200?
- `pqv_coarse`, `pqv_derive` in `pqv.c`.

### C2. The forger in flight is no stronger
PQSB bounds a forger who has seen one spend: the arrangements of the 9 revealed
openings and the chance of a digest landing near them (`docs/security.md`,
`docs/pins.md` in their repository). Claim: knowing the coarse values of the other 70
scalars changes nothing, because any new position needs a full opening (C1).
- Check: their bound's proof (their paper and `pqsb-lean/`). Does any step assume the
  unrevealed scalars are uniformly unknown, not just unopenable? Does knowing which
  windows are possible let a forger pick transactions that reuse revealed openings in
  more arrangements than the 120 the cutoff allows?

### C3. The KEY is not a yes/no oracle
Claim: whether the KEY accepts a request depends only on public data and the coarse
values (plus its record), so its answers teach the phone nothing about the low 204
bits.
- `pqv_coarse_test`: proves "every `s` in `[c·2^204, (c+1)·2^204)` passes" or "none
  does", else "undecided", and the KEY refuses undecided (`pqv_spend`).
- Check the interval logic, including the wrap through 0 (it needs `2^204 < a`, so
  `D >= 55`) and the two windows `[a, L]` and `[n−L, n−a]`.
- Check every other refusal path in `pqv_spend` and `do_pqv`: does any depend on the
  full `s`? (Known: A or B being the zero key, chance about 2^-256.)
- Check timing: the G0 code on secrets is not written to be constant-time
  (`u_*`, `m_*` helpers, `memcmp`, the rejection sampling in `pqv_derive`). Can a
  compromised ESP32 learn anything useful from how long a PQV command takes?
- Test: `host_pqv selftest` (200,000 cases at the window edges).

### C4. The coarse cut, P = 204
Claim: 51 bits is enough for the phone's search (about 1 in 1,000 hits is
"undecided" at D = 55, far fewer at 56 to 59) and leaves C1's margin. Check both, and
whether fewer bits would do.

### C5. The cell layout
PQSB draws each scalar in its own cell of the range, the cells in a secret order, so
the windows around ±s stay apart. The coarse values reveal which cell each scalar is
in, so the order is no longer secret. Check whether PQSB's bound or setup relies on
the order being secret.

### C6. Deriving the secrets from the seed
`pqv_derive`: root = HMAC-SHA512("Favilla PQSB lock v1", seed64); per item
HMAC-SHA512(root, tag | lock number | level | item | counter). Fisher-Yates over 79
cells with a 256-bit value reduced mod (i+1); scalars by rejection sampling within
the cell's free part; the co-signature key by rejection.
- Check domain separation (between vaults, levels, items, and from the KEY's other
  keys), uniformity, and that the same words always give the same vault.
- Our script and the secrets' layout were compared once against PQSB's own code
  (byte-identical scripts at the test layout and levels 64, 80, 88; their setup
  checks accept our secrets).

### C7. Never twice
Claim: the KEY reveals openings for at most one transaction per vault. The record is
written to the G0's flash before the openings leave; a torn write is skipped; a full
page is refused before the seed is fetched.
- F1, V1 and V4 (below) broke this claim; they are fixed. V3 is warned, V2 is open.
- Check: after a restore from the words the records are gone. The design relies on
  the phone checking the chain. What else could reset or bypass the record (flashing
  the normal G0 image and back, a second KEY with the same words)?

### C8. What the KEY shows
The owner approves from the ESP32's screen (vault number, every output's address and
amount, fee). On the V4 the ESP32 owns the screen and ENTER, the same trust as normal
Bitcoin signing. Check that what is shown is exactly what the G0 then checks
(`pqvParseReq` in `multisig_ui.inc` against `parse_req` in `pqv.c`).

### C9. Implementation of the lock
Byte-compatibility with PQSB (script, DER, the predicate, T, A, B, pins, the
arrangements count and the 120 cutoff) in `pqv.c`, `phone.py` and `core.js`.
Evidence: spends at the test layout and levels 64, 72 and 80 accepted by Bitcoin
Core 26.0's consensus library (`harness/pqsb_split/verify`). Check the arithmetic mod
n (`u_*`, `m_*`), `der_sig`, `build_script` and `arrangements` by reading, not only by
the tests.

### C10. The level
Level 80 is PQSB's: a forger's chance at most about 2^-80 per try while a spend is in
flight. Our earlier estimate of "about 16 BTC of mining" scaled their level-91 figure
(33,000 BTC) by 2^-11. Check the scaling and whether 80 is a sensible test level.

## 4. Known findings

**F1 (high): the amount is not checked, and the record is keyed by txid. FIXED 6 Dec 2026.**
The request carries the deposit's amount; the KEY cannot see the chain, so it trusts
it. BIP-143 digests include the amount, the txid does not. A hacked phone can:
1. send a request with a wrong amount: the KEY opens it (the owner sees a wrong fee)
   and records that txid; the transaction is invalid;
2. send the same transaction with the right amount: same txid, so the record allows
   it, and the KEY reveals a second set of openings.

Two sets of openings fall outside PQSB's one-spend bound. Proposed fix (same trust
model as the KEY's PSBT signing, issue #57): the request carries the deposit
transaction; the ESP32 checks its txid and takes the amount from it; the G0's record
holds a hash of the whole request (every field, the amount included), so only one
exact request is ever opened.

Fixed as proposed: FVPS v2 carries the deposit transaction; `src/pqv_req.h` checks
its txid, that output `vout` pays this vault's P2WSH and that its value is the
amount, then hands the G0 v1; the record holds SHA-256 of v1 (`pqv_spend`). Tests:
`harness/pqsb_split/test_e2e.py` (the same txid at two amounts: the second refused).

**F2 (design rule): the G0 parses a variable-length request.** The G0 firmware's
standing invariant was "fixed-length input only, no parser on the G0". `parse_req` in
`pqv.c` parses FVPS (bounded, under 248 bytes). Check it for every malformed input
(length fields, counts, output scripts) and say whether the parsing should move to
the ESP32.

### The first review (6 Dec 2026)

| Finding | Status |
|---|---|
| V1 (high): sequence and locktime unchecked | Fixed: `parse_req` returns PQV_E_TIMELOCK (-8) unless sequence bit 31 is set and the locktime is in 500,000,000 + [0, 2^29); `pqvParseReq` refuses the same before any PIN |
| V2 (high, design): openings leave the KEY before broadcast | Open; `docs/PQSB_SPLIT.md` 4.6 |
| V3 (medium): a second deposit is stuck | Warned on the KEY's vault screen |
| V4 (low to medium): records not tied to the wallet | Records are `PQR2` with the program's first 4 bytes; `PQR1` records still block. The page's 42-record life and the normal image's cap are open |
| V5 (note): Grover floor | Corrected above |

## 5. How to run the tests

```
sh harness/pqsb_split/run.sh
```
Needs gcc, python3 (embit for the vectors), cargo. The web tests need Node,
Playwright, and `npm install jsqr@1.4.0 qrcode-generator@1.4.4` in
`harness/pqsb_split/web/libs`.

## 6. Report

For each finding: severity (critical, high, medium, low), the claim it breaks, file
and line, the attack step by step, and a fix. Say plainly which claims you checked and
found sound, and which you could not check.
