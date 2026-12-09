# The optimal split for a quantum-safe vault spend: a study

9 Dec 2026. Status: **study, not a build. Nothing here is on the KEY, the apps or the vault page.**
Our own work, unreviewed. The lock is Espresso Systems' (github.com/EspressoSystems/PQSB); the split is ours
(docs/PQSB_SPLIT.md).

## The question

We want a vault spend that is fast, needs few taps, and is safe even when the phone is hacked and the
attacker can also break ordinary signatures (a quantum attacker). Today the search runs before the KEY sees
the payment, which leaves a gap. This study works through every way to close it and names the one to build.

## 1. What the paper already settles

Espresso's paper proves its security levels (80, 88, 95, 96 bits for the V2 lock) **only for a signer that
draws a fresh uniform 256-bit nonce** and puts it in an OP_RETURN output. Their own measured code, and ours,
instead search over the transaction's sequence and locktime. The paper calls this a "predictable nonce" and
says plainly it is outside the proof (Remark 3, section 4.4).

The paper then gives the exact cost of the predictable nonce for our V2 lock. A chosen-message attacker who
fixes the nonce beats the forgery bound by:

| Level | Bits lost | Effective level |
|---|---|---|
| 64 | 15.9 | 48.1 |
| 72 | 11.9 | 60.1 |
| 80 | 7.9 | 72.1 |
| 88 | 3.9 | 84.1 |
| 96 | none (0.91x) | 96 |

Two things to take from this:

- The loss shrinks by about 4 bits for every 8 levels and is gone by 96. Higher levels are much less exposed.
- **The paper's own fix is a signer-drawn uniform OP_RETURN nonce.** Oren Yomtov's and hvault-fd's repos both
  adopt it. It is the reviewed, gold-standard answer, and it costs about 24 vB per spend.

Our earlier "today" safety figures were too harsh. For the chosen-message case the paper's numbers above are
the right ones.

## 2. The weakness we are actually fixing

The paper's Remark 3 is a chosen-message attacker: it must pick its message, then search. Our firmware issue
#123 is a hacked phone, which is stronger: it can search over both the honest transaction and a theft
transaction at the same time, looking for a pair that opens the same secrets. The hacked-phone cost is not in
the paper. It is at most as safe as the chosen-message case and may be a little worse, because the phone has
more freedom. We do not assert an exact number for it; sizing it properly is the first thing a reviewer
should do.

What everyone agrees on: **none of this bites unless ordinary secp256k1 signatures are broken.** Every vault
spend also carries an ordinary signature, so a theft transaction needs that too. The whole subject is "once a
quantum computer exists".

## 3. The ways, worked through

Writing S for scans at the KEY per spend, and giving the safety against the hardest case (hacked phone plus a
quantum attacker). All safety numbers for the methods below are our own estimates unless marked as the
paper's.

### The two cryptographic cores

- **Nonce (N): the signer draws a fresh random nonce bound to the payment.** This is the paper's fix. The KEY
  must see the payment first (to bind the nonce to it), then draw 32 random bytes, record them, and the search
  runs with them. Reviewed in their model. Costs ~24 vB and one extra scan each way.
- **Room (R): the KEY confines the search to a small fixed stretch of sequence/locktime.** Ours. No extra
  output, no extra scan if the KEY enforces it. The searcher is left about 6 passing transactions instead of
  billions, which takes away the choice the collision needs. Unreviewed, and it does not fit the paper's proof.

### Everything that can go around those cores

| # | Method | S | Safety vs hacked phone (level 88) | Cost / limit |
|---|---|---|---|---|
| A | Today (nothing) | 2 | 84.1 chosen-msg (paper); hacked phone unquantified, lower | fee frozen |
| B | R + short fee ladder | 2 | our estimate ~81 | one output, ~20 fee steps |
| C | R + zero fee, fee paid by a child (hvault idea) | 2, +a normal payment | ~85 | needs a fee coin, newer relay rules |
| D | N by scans (KEY first) | 4 | ~85, and in the paper's model | +24 vB, 2 extra scans |
| E | N over a cable (KEY first, USB) | 0 | ~85, paper's model | a data cable in the BITCOIN door |
| F | N + R together | 4 | highest | both costs |
| G | Level up to soak the loss | 2 | level 95 with A lands ~91 | 25 min search on a big GPU |
| H | KEY builds the payment itself (camera) | 4 | ~85, no phone in the trust path | more on the KEY screen |

### Base-lock speed (independent of the above)

Oren Yomtov's lock is about 10x fewer tries at the same security (one shared CHECKMULTISIG for 7 more
commitments, 4 smaller pins keeping 70% of tries instead of 33%, and flat-slot secrets so the grinder needs
no per-try lookup). Faster search can be spent as more level for the same wait: about 3 more bits. It is
research code. Adopting it is a separate decision from the nonce question and does not conflict with any
method above.

## 4. Does the room really leave only a few answers?

The room is defined as 6 times the expected number of tries (at a real level; the test layouts use a whole
sequence instead, for convenience). So the count of passing transactions in the room is arithmetic, not
something to measure:

- Passing transactions in the room = room size / tries per pass = 6 × expected / expected = **about 6.**
- An honest search finds at least one with chance 1 - e^-6, so it finds none about **1 in 403** times. The
  fix then is to change the fee by one step and search again.

Both follow from the room's size and the Poisson model of the search. The one thing worth confirming is that
the real search follows that Poisson model. Six searches on the V2 test layout, each for a different payment,
found a spend in 3, 6, 5, 14, 3 and 8 tries (mean 8, against an expected 11), every one inside the room. The
spread around the mean is what the Poisson model predicts, and nothing fell outside the room. (The per-try
cost in plain Python is about a second, which is why a full empirical sweep of the room is not practical here;
Espresso measured the tries-per-pass of this lock over 60,000 trials, and our figures use theirs.)

## 5. The recommendation

For UX, speed and safety together:

1. **Build the room on the KEY first (method B/R).** It is the only change that keeps the spend at two scans,
   needs no second coin and no new relay rules, and also covers the app's remote search, which today only the
   vault page protects. It is firmware on the KEY plus the apps enforcing the room (#124).
2. **Use level 88 with a remote GPU as the default.** 12 seconds on a big card, and the predictable-nonce
   loss at 88 is small by the paper's own table.
3. **Offer the paper's nonce fix (method N) as the strong option**, for people who want the reviewed
   guarantee or who hold large amounts. Build it as the cable version (method E) if the air gap can take a
   USB data link, since that keeps the taps down; otherwise as method D.
4. **Watch hvault-fd's zero-fee child (method C).** If it proves out on mainnet it removes the frozen-fee
   limit and lets a stuck spend be bumped, which is a real UX win, and it makes the room fix as strong as the
   nonce fix without the extra output. It needs newer relay rules and is only on regtest/signet today.
5. **Keep Oren's faster lock in view** as a later speed upgrade, decided separately.

What not to do: ship the stronger levels (88, 95) without the KEY enforcing the room, because at those levels
the remote search is the only practical way to search and an unconstrained remote search is exactly the gap.

## 6. What a reviewer must check

- The hacked-phone collision cost for our V2 lock (the paper only did the chosen-message case).
- That the room of 6x expected tries leaves a collision search no cheaper than the level, for both the honest
  phone and the hacked phone.
- Our level, tries and size figures, which are carried from the paper and not re-derived.

## 7. Sources

- Espresso Systems, PQSB paper (introspection-pqsb.tex), Remark 3 and section 4.4; Table of segwit levels.
- Oren Yomtov, pqsb-optimization (faster lock, signer OP_RETURN nonce).
- hvault-fd (zero-fee child, OP_RETURN nonce, regtest/signet).
- Foundation Passport Prime, felt, timowhite88 (searched on device or on a helper; none a KEY-held split).
- Our docs/PQSB_SPLIT.md sections 4.7, 4.9; firmware issues #123, #124.
