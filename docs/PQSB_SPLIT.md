# Quantum-safe vault spends with the search on the phone (design study)

6 Dec 2026. Status: **proposal; outside reviewers have commented on parts of it (4.8, 13.5), which
is not a full review; a host test build exists (section 9).**
Nothing here should hold coins until the authors of PQSB, or another reviewer, have
checked section 4.

## Credit

- **Theirs:** the lock, in both its forms, and the proof of it. Espresso Systems, "Practical
  Quantum Safe Bitcoin", github.com/EspressoSystems/PQSB. Used here unchanged.
- **Ours (Favilla Pty Ltd):** the split. The signer keeps the secrets and gives the phone only
  the top part of each (the public lock, FVPL); the signer's checks before it opens (FVPS, FVPW);
  the search handed to another computer (FVSJ, FVSR; 7 Dec 2026); the room for the nonce
  (9 Dec 2026). Section 5 lists it line by line.
- **First published:** 7 Dec 2026, in github.com/Favilla-Pty-Ltd/favilla-key, and raised with
  the authors at github.com/EspressoSystems/PQSB/issues/7.
- **If you build on the split, please link to this document:**
  github.com/Favilla-Pty-Ltd/favilla-key/blob/main/docs/PQSB_SPLIT.md. The code is GPL-3.0;
  the idea is free to use, and a link is all we ask. Tell us and we will link back.
- **Reviewers, with thanks.** Two people have reviewed parts of the split in public on
  github.com/EspressoSystems/PQSB/issues/7, and what is right in sections 4.8 and 13.5 is largely
  their work:
  - **Axel Bouchaud-Roche** (GitHub AxelBcr) wrote the KEY's at-rest case into the Lean development
    of PQSB (machine-checked, 4.8), corrected our reading of the paper, checked a Lean model of
    `pqv.c` against the compiled code, and answered our questions on the split and the searcher
    that picks in two written notes (13.5).
  - **aster2024** (GitHub) gave the query bounds in the quantum random-oracle model, read the
    strong vault's code, and set out what a proof of it would need (10 Dec 2026, 13.5); and counted
    what a second opening of one lock costs (PQSB issue 57, used in 4.4).

  Their comments are their own and are reported here with their conditions. Naming them is our
  thanks, not their endorsement: neither has approved the split, and the mistakes are ours.
- It has not had a full review (see the status line above). Please say so too if you pass it on.

## 1. In plain words

PQSB ("Practical Quantum Safe Bitcoin", github.com/EspressoSystems/PQSB, Dec 2026)
locks coins so that spending needs no signature a quantum computer can break. The
lock holds the fingerprints (hashes) of many secret numbers. To spend, a computer
tries billions of versions of the transaction until one lines up closely with a
few of the secret numbers, then reveals exactly those few. Spends of both their
designs have been mined on Bitcoin's main network.

Their tool does the search on one computer that holds every secret in a file. Any
device that can run that search can also make its own spend to any address.

The proposal: the phone does the billions of tries, but it is only given the
**top part** of each secret number. That is enough to spot a line-up, and nowhere
near enough to open a fingerprint. The KEY keeps the whole numbers, rebuilds the
transaction, shows where the coins go, and reveals the few openings only after
ENTER. A hacked phone can waste time; it cannot spend.

Like a locksmith given a photo of the key's outline: enough to find the right
door, not enough to cut a key.

## 2. Their design, as used here (theirs, unchanged)

From `qsb2/predicate.py`, `docs/p2wsh.md`, `docs/pins.md`, `docs/legacy.md`,
`docs/security.md` of that repository:

- A secret is a scalar `s`, drawn in its own cell of the range
  `L < s <= (q - 1) / 2`, with over 2^200 possible values of its own. The lock
  commits to the opening `Sigma = (r, s)` (DER, type ALL) as HASH160 (SegWit) or
  SHA1 (Legacy). `r` is fixed and public: the x-coordinate of `R = kG`,
  `k = (q + 1) / 2`, 21 bytes.
- A spend gives digest pairs `(z0, z1)` (sighashes at the script's code
  separators). With `d = 2 (z0 - z1) mod q`, an opening passes a position of
  length `D` when `t = d + e s` (e = +1 or -1), folded to `u = min(t, q - t)`,
  lies in `[a, L]` with `b = D - 28`, `a = 2^(8b - 9)`, `L = 2^(8b - 1) - 1`.
  For D = 55 to 59 that is `u` of 27 to 31 bytes.
- The search varies the transaction's locktime and sequence number (SegWit, and
  Legacy component 0) and, in Legacy components 1 to 3, which public dummy
  signatures are deleted from the script. Every try only needs the public
  transaction, the public script and the scalars.
- The spend reveals, per position: `Sigma`, `T = (r, u)`, keys `A` and `B` made
  from `s`, and (SegWit pins / Legacy lists) tags or list openings. Then the lock
  is used up: a second, different spend would reveal more openings.

## 3. The split (ours)

### What the phone gets, once per lock

- The lock's public data: the script, or what builds it (commitments, the
  co-signature key, Legacy's public dummy signatures).
- For every scalar, its **coarse value** `c = s >> P` with `P = 204`, and the
  vector it belongs to. The phone learns the top 51 of `s`'s 255 bits; 2^204
  values of each scalar stay unknown to it.
- Not the list secrets `x_e` (Legacy), not the co-signature key.

### The phone's search

Exactly their search, with each scalar replaced by the interval
`[c * 2^P, (c + 1) * 2^P)`. A candidate is **clear** when every value in that
interval passes (or fails) the same way, and **unclear** when the interval
straddles an edge `a` or `L`. The phone keeps only nonces where every chosen
position is a clear pass. A hit is unclear with chance about
`2 * 2^204 / 2^(8b - 1)`: about 1 in 1,000 at the strictest length used
(D = 55), 1 in 260,000 at D = 56 and far less at 57 to 59. The search costs the
same as theirs to within a fraction of a percent. Their GPU solvers already look scalars up in a
sorted table with a coarse prefix filter first (`near_keys` in `predicate.py`).

### What the KEY does

1. Receive the spend request: inputs, outputs, fee, the nonce found, and for
   each position the scalar index and sign (Legacy: also the subset ranks).
   The request carries the deposit transaction itself; the KEY checks it hashes
   to the input's txid, pays this vault, and takes the amount from it (audit F1).
   The sequence and locktime must be the phone's fixed "no lock" values (audit V1).
2. Rebuild the transaction itself and compute every digest itself.
3. **Repeat the phone's coarse test** for every position. If any position is
   unclear, refuse without running the exact test (see 4.3).
4. Run the exact test with the whole scalars. Check the pins' or lists' rules
   and the arrangements left (their figures).
5. Show the destination, amount and fee. Wait for ENTER.
6. Check this lock's record: never opened, or opened for this exact request
   (every byte, the amount included). Write the record before revealing anything.
7. Return the openings: per position `Sigma`, `T`, `A`, `B`, plus tags or list
   openings and the co-signature. About 1.2 to 2 KB, ten or so QR frames. The
   phone assembles the full transaction from the public script it holds.

### Where the secrets live

On the signer chip, next to the Bitcoin seed it already holds (the same chip
answers G0_CMD_BTCSIGN today), behind the BITCOIN door's PIN. Each lock's
scalars, list secrets and co-signature key are derived from the seed and a lock
number (HMAC-SHA512 with a fixed label, mapped into the cells), so every lock comes
back from the recovery words.

Exactly (`pqv_derive`, `draw` in `g0/parked/pqv.c`): seed = the BIP-39 seed (PBKDF2-HMAC-SHA512
of the words and the passphrase, 64 bytes); root = HMAC-SHA512(key "Favilla PQSB lock v1",
seed); each value = the first 32 bytes of HMAC-SHA512(root, tag 4 | lock number u32 BE | level |
item u32 BE | counter u32 BE). The lock number and level are in every input, so each vault (and
each level) has its own values; the cell order, the scalars and the co-signature key come from
different tags.

How a value becomes a scalar (the sampler, as the code does it): the cells follow their
formulas (lo = L + 1, hi = (n - 1)/2 - L, width = (hi - lo + 1)/79, spread = width - 2L - 1,
with L of the 59-byte position). The cell order is a Fisher-Yates shuffle from draws under the
tag "perm". For each scalar, a draw under "scal" is read big-endian, masked to the bit length
of `spread`, and kept if it is below `spread`; counters 0 to 64, and the derivation stops with
an error if none passes (the last try is not kept). The scalar is lo + width x cell + that
value. If two of the 79 commitments are equal the derivation stops with an error; it does not
derive again. The co-signature key is the first "ckey" draw that is a valid secp256k1 key.

What this rests on (raised on PQSB issue #7, 7 Dec 2026): PQSB's Proposition 1 assumes each
secret is hard to guess given the others; derived secrets are determined by the seed, so the
argument first replaces them by independent uniform values. An earlier draft said this costs
only "HMAC-SHA512 as a pseudorandom function, the same assumption as BIP-32". That was too
short (corrected by the reviewer on issue #7): the PRF property covers only the last level
(HMAC keyed by the secret root). The root step has a public key and a secret message, and
PBKDF2 has a low-entropy key; neither is covered. The honest statement is in the random-oracle
model: PBKDF2, both HMAC-SHA512 levels, SHA-256 and RIPEMD-160 treated as random oracles (4.8).
And the seed caps a vault at rest: a
guessed seed can be checked against the commitments (and the coarse values, if the phone's
copy is stolen). 12 words: 128 bits classically, about 2^64 Grover steps (each a whole
PBKDF2 and derivation). 24 words: 256 and 2^128. Both caps apply to every coin the seed holds,
not only vaults, but they sit below PQSB's own at-rest figures (about 150 bits, 2^75 quantum)
for 12 words. Vaults for real funds: 24 words. A BIP-39 passphrase adds its own entropy.

## 4. Why the phone cannot spend, and what it does leak

### 4.1 Spending needs whole openings

Every position checks `HASH160(Sigma)` (or SHA1) against a commitment.
`Sigma` contains the whole `s`. The phone knows `s` only to within 2^204
values. Finding the rest means inverting the hash on one of 2^204 candidates per
scalar: their own assumption ("every opening has more than 2^200 values of its
own, so guessing one is no easier than inverting the hash") still holds as
written. The real floor is the hash itself: about 2^87 openings of the right
shape match each commitment, so Grover's search needs about 2^80 steps, with or
without the coarse values (audit V5; an earlier draft said 2^102, which was wrong).

### 4.2 The forger in flight is unchanged

Their bound for a forger who has seen one spend counts arrangements of the
revealed openings and the chance of a digest landing near them. It does not
depend on how much is known about the unrevealed scalars, provided those still
cannot be opened (4.1). The coarse values give no way to open a new position.

### 4.3 The KEY must not be a yes/no oracle

If the KEY answered "passes" or "fails" on its exact test, a hacked phone could
send candidates near an edge and learn the low bits of `s` one answer at a time.
Step 3 stops that: the KEY only runs the exact test on candidates whose result
the coarse value already decides, so its answer tells the phone nothing it did
not know. Every answer also needs ENTER.

### 4.4 Never twice

The record in step 6 is enforced by the KEY, not by the phone. It is lost when a
KEY is restored from the recovery words, so after a restore the app must look up
every lock on the chain and the KEY must refuse a lock the app has not shown as
unspent. A spend that was revealed but never broadcast can only be broadcast
again as the same transaction; its fee cannot be raised.

The record holds the SHA-256 of the whole request, the amount included, and the
first bytes of the lock's program, so it belongs to one wallet: words restored on
the same KEY are not blocked by another wallet's records (audit V4).

A vault address takes one payment. A second coin sent to it can never be opened
by the KEY (the record refuses), and after the first spend it rests at the 2^80
level. The KEY says so when it shows the vault (audit V3); spending every coin of a
vault in one request is not built.

**What a second opening would cost (11 Dec 2026).** aster2024 counted it on
EspressoSystems/PQSB issue 57: once one lock has been opened for two different transactions a
forger can mix the two sets of openings, and for the lock with tags that takes about 18.6 bits
off (14.2 to 20.2 over 32 random pairs), leaving about 61 bits at level 80 and 69 at level 88;
a third opening leaves about 53 and 61. Those are that issue's figures, for the paper's lock,
not checked by us. It is the price of the gap in the first paragraph: the record lives on one
KEY, so the same words on a second KEY could open a vault again (13.5). The same issue notes
that a coin paid to an opened lock is exposed to a forger who can make the co-signature, with no
deadline, and that a deposit replaced after the spend is shown ends the same way; the vault page
does not make a spend until the deposit has confirmed, and never bumps a vault spend's fee.

### 4.6 The window starts when the openings leave the KEY (audit V2)

PQSB's level 80 is priced for a forger who sees the openings in the mempool and
has until the next block. Here the openings exist from the moment the KEY shows
its QR. A hacked phone can keep them and not broadcast: the coin is still unspent,
and the forger has no deadline. At level 80 that is about 2^80 work, roughly 16
BTC of mining by the earlier estimate, spread over as long as it likes.

Scaled from the paper's own comparison (its 91-bit level is about 10,600 blocks of the
whole network's hashing, two header hashes a trial; arithmetic posted on PQSB issue #7): about
4 blocks at level 80, about 1,000 blocks (a week) at 88, about 128,000 blocks (2.4 years) at 95.

The KEY makes and signs level 80 and level 88 (7 Dec 2026). The owner picks the level on the
KEY's screen when the vault is made, never the phone: a hacked phone that asked for 64 would get
a vault 65,536 times easier to forge. The level is part of the derivation, so vault n at 80 and
vault n at 88 are two different vaults, both restorable from the words (try both levels). The
level 88 script is PQSB's `p2wsh_pins.LEVELS[88]` byte for byte (checked against their
`script_of` on the host). The search at 88 is 2^39.79 tries: about 18 minutes on an RTX 3070 Ti,
5 hours on a MacBook M3's GPU (PQSB's figure), about 21 hours on an iPhone 11; the vault test
page searches on the processor only, which is too slow for 88.

So level 80 is a test level. Before real funds: a level whose long-window cost is
out of reach (88 or more, about 256 times the search; 95 for openings that may be held for
days), and a way to shorten the
window that does not trust the phone. The KEY broadcasting itself would do it,
but a Bitcoin life never starts the radios; that is the owner's decision. Until
then: broadcast at once, and treat a vault whose spend was not seen on the chain
within minutes as exposed.

### 4.5 What is weaker than their design

- If the phone is hacked, the attacker holds the top 51 bits of every scalar of
  every lock exported to it. Coins at rest then rest on 2^204 unknown values per
  scalar instead of about 2^247 (a cell's width at their largest vectors). Both are far above the hash's
  own 160 bits.
- More code: the KEY's checks (step 2 to 6) are new and must be right.
- The openings pass through the phone before broadcast (4.6).

### 4.7 Search on another computer (FVSJ, FVSR; 7 Dec 2026)

The phone may hand the search, and only the search, to a computer with a graphics card. Nothing
moves but public numbers, and nothing that comes back is trusted:

**9 Dec 2026: see 4.9.** A searcher that picks the nonce can lower the forgery level against an
attacker who can also break ECDSA. The vault page now keeps the nonce to a fixed room, which takes
that choice away from a searching computer; the apps do not yet, and a hacked phone is not covered.

- **The job (FVSJ), phone to computer**, an animated UR `bytes` code of plain parts (about 2.3 KB,
  16 parts at 150 bytes):
  `"FVSJ" | 1 | lock length u16 LE | FVPL | prev txid 32 (internal order) | prev vout u32 LE | amount u64 LE | n_out u8 | n_out x (value u64 LE | script length u8 | script)`.
  It is what the search needs: the public lock (the top 51 bits of each secret, treated as public
  since the phone is assumed hackable) and the payment. The computer learns the vault and where the
  money goes; it never sees an opening, which the KEY gives only to the phone.
- **The answer (FVSR), computer to phone**, one UR `bytes` code of 35 bytes:
  `"FVSR" | 1 | program, first 4 bytes | sequence u32 LE | locktime u32 LE | 9 x (entry u8 | sign u8, 0 for +, 1 for -)`.
- **The phone's check before it makes the request** (`checkSearchAnswer` in the vault page's core.js):
  the program prefix is this vault's; the sequence has bit 31 and the locktime is in 500,000,000 to
  +2^29-1; the phone's own `exactCheck` on its own payment with that sequence and locktime finds a
  solution, and it is exactly the answer's picks. Anything else is refused and no request is made.
  The request is then made by the phone as after its own search, and the KEY checks it all again.
- A hacked computer can only withhold the answer or waste time: it cannot change the payment, the
  fee, the vault or the time-lock rule, and it learns nothing the phone does not already treat as public.
- **Over Nostr instead of QR** (vault page, 7 Dec 2026). Each page makes its own random Nostr key,
  kept in that browser. The computer shows its npub as its link code; the phone scans it once. A
  message is a kind 8333 rumor `{type, v: 1, id, ...}` (`job` with `job`: FVSJ hex; `status` with
  `state` "accepted" or "searching", `tries`, `rate` (tries a second), `expected` (the usual number
  of tries), `engine` "gpu" or "cpu", and `text` (the same in words); `answer` with `ans`: FVSR hex;
  `error` with `text`). The computer sends "accepted" the moment it starts a job, then where the
  search is every 30 seconds; the phone shows a spinner, the time left (from the numbers, carried
  forward between updates) and says so plainly when nothing has come for 90 seconds, sealed and gift-wrapped to the other
  page's key (NIP-59, NIP-44): a relay sees a wrap addressed to a key, not who sent it or what is in
  it. The phone takes messages only from the computer it linked, only for the job it sent, and still
  checks the answer as above. The computer learns a phone from its first job and shows it (the
  phone's npub, the vault, the amount) before searching; only phones the owner chose to link are
  searched for with no click, and only while "Search as soon as a job arrives" is on. Jobs older
  than two hours are not searched. Default relays nos.lol, relay.damus.io, relay.primal.net
  (editable). relay.favillakey.io refuses gift wraps to keys not on its allow-list, so it is not a
  default for this.
- **Vectors for another implementation** (`harness/pqsb_split/link_vectors.json`, made and checked
  by `web/make_link_vectors.js` from the page's own library, test keys only): BIP-340 signatures with
  a fixed aux, the NIP-44 v2 conversation key and payloads (fixed nonces) of a job, a status, an
  answer and an error, and frozen gift wraps to take (job, answer, status) and to refuse or ignore
  (a stranger's answer, another job id, a broken seal signature, a rumor naming the computer inside
  a stranger's seal, another rumor kind). The answer in them makes the vectors' FVPS v2 byte for byte.
- Tests (`harness/pqsb_split/web`): `nettest.js` (a relay run on the test machine; the link code;
  an unknown phone's job shown and not run; searched on the card and answered over the relay; the
  ESP32's deposit check, the KEY's code and Bitcoin Core take the result; the relay held only gift
  wraps; a linked phone's next job searched with no click; a stranger's answer and the computer's
  answer for another nonce not taken); `test.js` (the job reads back; the answer to the vector makes
  the vector's FVPS byte for byte; a changed pick, sign, nonce, vault, a time-locked nonce and an
  answer for another payment are refused), `remotetest.js` (two pages: the phone shows the job, the
  computer reads it off the QR pictures and searches on WebGPU, the phone reads the answer and makes
  the request; the ESP32's deposit check, the KEY's code and Bitcoin Core take the result).

### 4.9 A searcher that picks the nonce (9 Dec 2026)

**Partly solved (the room for the nonce, below): a searching computer is covered on the vault
page, a hacked phone is not. Found by reading PQSB's updated paper (its remark on predictable nonces) against
this design. Our own reading, not reviewed.**

PQSB's level is the work of a forger who sees one spend and must find another transaction that
the same openings satisfy. That assumes the signer picked the transaction's nonce in a way the
forger could not steer. Their paper says so: with a predictable nonce and a known script, a
chosen-message attacker searches for a pair of transactions in advance (a collision-type search),
and on the 113-commitment lock that beats the stated bound by about 8 bits at level 80 and 4 bits
at level 88. Their answer is a uniform 256-bit nonce in an `OP_RETURN` output, drawn by the
signer after the message is fixed.

Here the signer draws nothing. The phone, or the computer it hands the search to (4.7), picks the
sequence number and the locktime, and may pick any of the many transactions that pass. That is a
stronger attacker than the paper's remark covers:

1. It collects transactions that pay the owner's real destination and pass (the KEY will show
   them honestly and the owner will approve).
2. It collects transactions that pay itself and pass.
3. It looks for one of each that open the same entries at the same positions. A birthday search:
   by our rough count the entries of a spend take about 2^54 values with tags (2^49 with pins),
   so about 2^27 passing transactions of each kind are enough.
4. It hands the KEY the first. The KEY's checks all pass. The openings it returns also satisfy
   the second.

By that count the hash work is about 2^55 at level 80 and 2^64 at level 88, for either lock,
against the 2^80 and 2^88 of the level's name, and it can be done before the spend, with no
deadline. These figures are an estimate of ours and may be wrong in either direction.

**What still stands in the way today:** the co-signature. The second transaction needs the KEY's
ordinary secp256k1 signature over its own digest, and the KEY signs only the first. So the attack
needs ECDSA broken as well: a quantum attacker who also controls the phone or the searcher. That
is exactly the attacker this vault is for, so it counts.

**What it does not touch:** coins at rest (4.1, 4.8); a forger who only watches the mempool
(4.2); an honest phone that searches for itself.

**What follows for now:**

- "The search can be handed to another computer safely" (4.7) is true against theft today and
  against a searcher without a quantum computer. Against a searcher with one, the level is lower
  than its name by the estimate above. A searcher should be a machine the owner controls.
- The same holds for a hacked phone: the split keeps the secrets off it, and the KEY shows the
  true destination, but it does not yet stop this.

**Built, 9 Dec 2026: the room for the nonce (the vault page and the reference; ours, not
reviewed).** The search is easy to steer only because so many transactions pass: over every
sequence and locktime, thousands of millions for one payment. So the nonce is kept to a fixed
room. Nonce k is sequence `1 + k // 2^29` (bit 31 set) and locktime `500,000,000 + k % 2^29`, and
only k below 6 times the level's expected tries is in the room (`nonce_room` in `phone.py`,
`nonceRoom` in the page's `core.js`).

- The page searches only inside the room, on the processor and on the graphics card, as the
  phone and as the searching computer.
- **The phone takes no answer from outside it** (`checkSearchAnswer`), whatever the answer holds.
- About 6 transactions pass in the room (measured on the vectors at 4 times: 3 to 4), so a
  dishonest searcher has about 6 sets of openings to aim a second transaction at, not thousands
  of millions. By the same rough count as above that costs it 2^80 / 6 at level 80: about 2.6
  bits under the level's name, not 25.
- A search finds a spend in the room with chance 1 - e^-6: about 1 search in 400 ends with none,
  and the owner is told to change the fee by a sat or two and search again. Each new payment
  gives the searcher another room, so this should stay rare, and it does.

What this covers: a dishonest searching computer, with an honest phone. **What it does not
cover: a hacked phone.** It can still vary the payment itself (the fee by a sat, the change
address) to make more rooms, and nothing but the phone enforces the room. For that the KEY has
to bind the payment before the search: it is shown the payment, the owner approves, the KEY
draws a random nonce for it, records it, and later opens only for that payment and nonce inside
the room. Not built: it needs a second exchange with the KEY and firmware, and PQSB's own
separation of search and signing (announced as their next update) should be seen first.

The apps do not enforce the room yet (issue #124). Until they do, an app's remote search is
covered only against theft today, as before.

### 4.8 Outside review of the at-rest case (PQSB issues #7 and #21, 7 Dec 2026)

A reviewer on the PQSB repository, Axel Bouchaud-Roche, wrote the KEY's case into the Lean development there
(`PQSB.favilla_at_rest`, `PQSB.favilla_at_rest_distinct`; machine-checked). What follows is
that reviewer's result with its conditions, not a claim of ours.

Conditions: one vault; classical attackers; the random-oracle model (PBKDF2, both HMAC-SHA512
levels, SHA-256 and RIPEMD-160 as random oracles); the hash layer alone (the co-signature is
not modelled); a SegWit lock of at most 110 commitments with cells whose free parts hold at
least 2^200 scalars; and conditional on the sampler, which the reviewer had not seen.

The statement: an attacker who knows the commitments and `s >> 204` of every scalar, and makes
Q classical hash queries, forges at rest with probability at most
`Q (2^-k + 2^-255) + (Q+1) 2^-152 + 2^-147`, where the words and passphrase together take any
one value with probability at most 2^-k. The last term is the chance that two commitments of
one key coincide; it drops out for keys whose commitments are all different (ours: the
derivation refuses otherwise).

What it says for a vault, under those conditions:

| Words | k | Bits against a forger with Q >= 2^20 queries |
| --- | --- | --- |
| 12 | 128 | about 128 (the words are the cap) |
| 24 | 256 | about 152 (the hash route is the cap) |

- The phone's 51 bits cost nothing measurable: at most ((Q+1) 110 + 5995) 2^-190 of the bound.
- The figures do not depend on the level.
- A passphrase counts by its own entropy, jointly with the words; past about 160 bits it does
  not lift the 152.

Not covered by it:

- **The sampler, as written.** The reviewer assumed each try is read whole and kept if it lies
  in the free part of the cell. Ours masks the try to the bit length of the free part, keeps it
  if it is below the free part's size, and adds the cell's offset (3, "How a value becomes a
  scalar"). The reviewer's own words: if the code masks or offsets, the theorem does not apply
  as written. Whether it carries over is an open question put back to the reviewer.
- A spend in flight (the theorem is about the time before the openings are public).
- Quantum queries (Grover on 12 words is about 2^64 iterations; nothing is proved).
- The KEY's answers during a spend (4.3): the model has no KEY to query.
- Other vaults from the same words, and the co-signer public key, which the phone does hold
  (it is in the public lock). The reviewer expects no change, unproved.
- The Legacy lock with this derivation.

On levels, the reviewer's in-flight figures from the paper: about 4 blocks of the whole
network's hashing at level 80 and about 1,060 blocks at the paper's 88-bit lock. Level 80 is a
test level.

## 5. Theirs or ours

| Part | Whose |
|---|---|
| Both lock designs, levels, tries, sizes, the M3 and RTX 5090 times, the forgery bounds, the 150-bit at-rest figure, the 33,000 BTC forgery cost at level 91 | theirs |
| Giving the search only coarse scalars, the clear/unclear rule, the KEY's checks, seed derivation, the never-twice record on the KEY | ours, unreviewed |
| KEY and iPhone times | our estimates, not measured |

## 6. Expected times (estimates)

iPhone GPU taken as 2 to 3 times slower than the M3 laptop's GPU; their solver
has a Metal build. Plus about a minute on the KEY: scan, checks, ENTER, QR back.

| Lock | M3 laptop (theirs) | iPhone search (estimate) |
|---|---|---|
| Legacy 100 | 1 to 2 s | 2 to 6 s |
| Legacy 108 | 7 to 8 s | 15 to 25 s |
| Legacy 116 | 14 to 15 s | 30 to 45 s |
| Legacy 124 | 24 to 26 s | 50 to 80 s |
| SegWit 80 | about 73 s | 2.5 to 4 minutes |

Legacy funding and spends are nonstandard and go to a miner directly. SegWit
spends relay normally.

## 7. Open questions for a reviewer

1. Is 4.2 right: does partial knowledge of unrevealed scalars leave the in-flight
   forgery bound unchanged, for both the pinned SegWit lock and the four-component
   Legacy lock?
2. Is `P = 204` the right cut, or should the phone get fewer bits?
3. Does the cells layout (each scalar in its own cell, in a secret order) leak
   more than intended once the coarse values are known?
4. Anything in the Legacy list selections that the coarse values interact with?
5. Does the at-rest theorem (4.8) carry over to the sampler as coded: masked to the free part's
   bit length, rejected above it, then offset into the cell?

## 8. Not decided

- Licence: their repository states none, so nothing is copied from it. A build
  would be written from the paper.
- Which lock and level, after measuring a real phone and a real KEY.
- Asking the authors: public contact, needs the owner's go.

## 9. Test build (6 Dec 2026)

SegWit lock only, levels 64 to 88 and a test layout. Nothing is wired to a command,
a screen or the app; no coins.

| Part | Where |
|---|---|
| The KEY's side: secrets from the seed, the script, the public lock, the coarse test, the spend checks, the openings | `g0/parked/pqv.c`, `pqv.h` (plain C, the G0's own hashes and libsecp256k1; 6.8 KB on the Cortex-M0+, not linked yet) |
| The KEY's side on a host | `g0/tests/host_pqv.c`, `g0/tests/run_pqv.sh` |
| The phone's side (reference for the apps) | `harness/pqsb_split/phone.py` |
| Bitcoin Core's consensus library (26.0) | `harness/pqsb_split/verify/` |
| End to end | `sh harness/pqsb_split/run.sh`, in CI (job `btc-harness`) |
| Proof of a spend from the chain (the lock, the openings, every signature check, and what the phone held), Python only | `harness/pqsb_split/prove.py` (`--txid`, or `--vectors`), tested by `test_prove.py` |

Formats between the KEY and the phone: FVPL (the public lock, 2,209 bytes), FVPS
(a spend request: v2 from the phone with the deposit transaction attached, about
170 bytes plus the deposit, at most 4,095 as the KEY reads it; v1, the part the
ESP32 hands the G0, about 170 bytes), FVPW (the openings, about 1.5 KB); `pqv.h`,
`src/pqv_req.h`.

What it shows:

- Our script is byte for byte the script their code builds from the same secrets,
  at the test layout and levels 64, 80 and 88, and their own setup checks accept
  the secrets we derive from a seed (checked once here against their code; their
  code is not in the repository or CI).
- The coarse test never disagrees with the exact test, over 200,000 cases drawn at
  the edges of the windows (`host_pqv selftest`).
- The phone, holding only the public lock, finds spends: the test layout in tens of
  tries, level 64 in about 62,000 tries (0.1 s in Python), level 72 in 7.8 million
  (17 s in Python), level 80 (the KEY's level) in 55 minutes of plain Python on two
  cores, opened by the KEY's side and accepted by the consensus library.
- The KEY checks each request, shows amount and fee, writes its record and returns
  the openings; the spend is accepted by Bitcoin Core's consensus library, within
  the relay limits (51 items, none over 80 bytes, script 1,985 bytes, about
  1,061 vB). The same openings paying one satoshi less are refused.
- The KEY refuses: a changed output, another entry at a position, another lock
  number or program, outputs above the amount, a time-locked spend (sequence bit 31
  clear, or a locktime outside 1985 to 2002), and a second, different spend of the
  same lock (at the check and at the reveal), including the same txid at another
  amount. The same request again gives the same openings.
- The ESP32 refuses a request without the deposit transaction, a deposit that does
  not hash to the txid, one whose output is not this vault, and one whose amount is
  not the request's (`harness/pqsb_split/req_v2.c` runs `src/pqv_req.h` on the host).

## 10. On a V4 KEY (test image, 6 Dec 2026)

The V4's G0 is 96% full, so the vault goes in a separate G0 image, env `g0_pqv`:
the vault in, Emberwill out (its glue is stubbed and its pages are never touched,
so flashing env `g0` again brings Emberwill back as it was). Restore point for the
firmware repository: commit d75d8a0.

| Part | Where |
|---|---|
| G0 command 0x2B PQV (PROBE, EXPORT, OPEN), registers 0x26 PQV_IN and 0x27 PQV_OUT (read in pages through its offset), BTC door only, seed through `get_seed()` (spend PIN, latch checked and burned) | `g0/parked/pqv_glue.inc` |
| Never-twice records: one 2 KB page at 0x0801D000, written before the openings leave, each the SHA-256 of the opened request and the start of its lock's program (`PQR2`); the image is capped below it (118,784 bytes; it builds at about 107.7 KB) | `pqv_glue.inc`, `key_store.c` (`ks_pqv_*`) |
| ESP32: the deposit check (FVPS v2 to v1) | `src/pqv_req.h` |
| The command layer on a host, with the page as NOR flash: probe, export, open, the same transaction again, another transaction refused, seed refused, a page with leftovers formatted once, a torn record, a full page refused before the seed, a failed record write | `g0/tests/host_pqv_glue.c`, run by `harness/pqsb_split/run.sh` |
| ESP32: `g0_pqv()` | `src/g0_signer.cpp` |
| ESP32: BITCOIN > Wallets > Single-sig > Quantum vault: Show a vault (0 to 9, then level 80 or 88, picked on the KEY), Scan a vault code (a payment to approve or a spend to sign: the KEY reads which, since 11 Dec 2026; the door's SIGN card takes the same codes) | `src/multisig_ui.inc` |
| Test vectors for both apps (one spend at level 64, accepted by Bitcoin Core's consensus library) | `harness/pqsb_split/vectors.json` |

The KEY shows the vault number, every output's address and amount, and the fee
before ENTER, and asks the spend PIN for every export and every opening, as for a
signature. Signing a vault spend needs a Bitcoin life (radios never started).

## 11. Audit, 6 Dec 2026

An independent review (`docs/PQSB_SPLIT_AUDIT.md` was its brief) found the split's
maths and its oracle claim sound (C1 to C6, C8, C9, F2) and never-twice broken. Status:

| Finding | Severity | Status |
|---|---|---|
| F1: amount trusted, record keyed by txid | High | Fixed: the deposit transaction in the request, checked on the ESP32; the record is the request's hash |
| V1: sequence and locktime unchecked (a hacked phone could hold the openings for months) | High | Fixed: the G0 and the ESP32 refuse anything but the phone's "no lock" values |
| V2: the openings leave the KEY before broadcast | High (design) | Open: 4.6. Level 80 stays a test level |
| V3: a second deposit is stuck and exposed | Medium | Warned on the KEY's vault screen; spending every coin of a vault in one request not built |
| V4: records not tied to the wallet; page never erased; the normal image could reach the page | Low to medium | Records tied to the program. The 42-record page and the normal image's cap are open |
| V5: "2^102 with Grover" | Note | Corrected in 4.1: about 2^80 |

Not built yet: the app's search on the phone's GPU (iPhone, Android), the Legacy
lock, the vault on the U375 (KEYPQ1), where there is room for it in the normal
image.

## 12. The lock with tags (V2, 8 Dec 2026, issue #121)

On 7 Dec 2026 PQSB replaced its SegWit lock with pins by a lock with **tags over groups**
(their `docs/tags.md`, `qsb2/p2wsh_tags.py`). At the level of the same name it needs about 20 times
fewer tries, for a script of 2,686 bytes and a spend of about 1,180 vB (pins: 1,985 bytes, 1,061 vB).
Their implementation is MIT-licensed since the same day. The KEY's code, the phone's and the
simulator's are still our own, written from their notes.

This build makes both. A lock is named by its level byte: with `0x80` set it is the lock with
tags (`0xD0` is level 80, `0xD8` is level 88). On the KEY and the vault page the two are called
**V2** (tags; what a new vault gets) and **V1** (pins; kept so that a vault made from 6 to 8 Dec can
still be shown and spent). The level byte is part of the derivation, so vault n at level 88 V1 and
vault n at level 88 V2 are two different vaults, both from the same words.

### 12.1 What is the same

- The gates, the digests, the predicate and the search are PQSB's `p2wsh.py`, unchanged by the
  new lock. The phone's interval test on coarse values (section 3) is the same test.
- The strictest length is the same: 56 bytes at level 80 and 55 at level 88, 59 elsewhere. So
  `P = 204` gives the same unclear rates (about 1 in 1,000 at 55, 1 in 260,000 at 56).
- The seed derivation, the cells, the co-signature key, the time-lock rule, the never-twice
  record and the deposit proof (FVPS v2) are unchanged. The cells are now cut for 113 scalars.

### 12.2 What is new

| | V1 (pins) | V2 (tags) |
|---|---|---|
| commitments | 79 | 113 |
| positions a spend opens | 9 | 8 |
| tags shown | 4, one a pinned position | 3, one a group (schedule `AllBlCllllf`, joins `422`) |
| most arrangements a spend may leave | 120 | 1 (their cap for levels 64 to 88) |
| tries, level 80 | 2^31.79 | 2^27.46 |
| tries, level 88 | 2^39.79 | 2^35.46 |
| public lock (FVPL) | 2,209 bytes | 3,127 bytes |
| witness items | 51 | 45 |

A group's witness numbers are joined into one number (`w0 - w1 + w2` for group A, `|w0 - w1|`
for B and C), and that number picks a further commitment out of the pool, which has to be opened
by its tag: SHA-256 of an opening that itself stays secret. Not every solution of the search has
tags that fit, and one that does may still leave a forger more than one arrangement of its
openings and tags. Their bound holds only for a spend within the cap.

**Both new tests take no secret.** Whether tags fit, and how many arrangements are left, depend
only on which numbered entries were picked. So:

- the phone, or a searching computer, runs both exactly on each hit and drops a hit that fails
  (about a third pass: their "part kept", 32.7%, already counted in the tries above);
- the request names the three tags' entries after the positions: FVPS gains 3 bytes;
- **the KEY repeats both** (`tag_run`, `tag_arrangements` in `g0/parked/pqv.c`): the tags named must
  be the ones the joined numbers point at, none may be an opened entry, and the spend must leave
  exactly one arrangement. A hacked phone cannot have a weaker spend opened. Refused with
  `PQV_E_PINS`;
- the KEY's answer (FVPW) is the co-signature, the three tags, then `T A opening B number` for
  each position, the last first.

The search answer from a computer (FVSR) does not carry the tags: the phone finds them again from
the entries, the same each time.

### 12.3 What was checked (host, 8 Dec 2026)

- The KEY's script is PQSB's byte for byte at levels 64, 72, 80 and 88: their `TagLock` built
  from the KEY's scalars and key gives the same 2,686 bytes (their `LEVELS`, schedule, joins).
- A spend at the test layout and at level 64, found by the phone's code on coarse values alone,
  opened by the KEY's code, is accepted by Bitcoin Core's consensus library and is within the
  relay limits (45 items, the largest 72 bytes). The same witness with one satoshi less is
  refused.
- The KEY refuses: another entry as any group's tag, the tag of an opened entry, one tag twice,
  a request without its tags, and a spend that passes every position and has tags but leaves two
  arrangements or more.
- The vault page's core gives the same nonce, request, checks and transaction as the reference,
  byte for byte (`vectors_tags.json`), and the page with the signer simulator (the same `pqv.c`
  in WebAssembly) runs a V2 vault end to end.
- The V1 vector is unchanged byte for byte, so vaults made before are not affected.

### 12.4 What was not checked

- **Nothing of V2 has run on a KEY.** The G0 code is 2.1 KB larger (measured for the Cortex-M0+);
  whether the test image still fits under its cap is for the build to say. The arrangement count
  took at most about 15,500 steps on 30 random draws; its time on the G0 is not measured.
- **No V2 spend has been made on mainnet**, by us or by PQSB (their `docs/tags.md`, "What has not
  run"). No spend above level 80 has run at its real lengths anywhere.
- **Their proof** covers this layout's counting and bound in Lean with entries as indices, not
  the script, the hashes or the interpreter. The part kept is simulated, not proved.
- **The outside review (4.8) was of V1.** Its at-rest bound was worked for 79 scalars and
  79 x 51 public bits. For 113 it has to be worked again; until then section 4.8 says nothing
  about V2.
- **Times at level 88** (about a minute on an RTX 3070 Ti, about an hour on a phone) are V1's
  times divided by 20, not measurements.
- Level 95 is not made: its 54-byte position would leave about 1 hit in 4 unclear at `P = 204`.

**Since then (to 11 Dec 2026).** V2 has run on a KEY and on mainnet: the owner reports full
spends of V2 strong vaults with a real KEY as the signer, the search on a computer over the
Nostr link. The level 88 search took about a minute on an RTX 3070 Ti in the browser (about 0.9
billion tries a second, the owner's reading), so that time is now observed, not derived. The
at-rest question for the lock with tags was answered in the first reviewer's second note (13.5):
yes at rest for a model of the KEY's derivation; the KEY's V2 spend in flight is not proved.

### 12.5 Formats

- FVPL v1: the level byte may have `0x80`; then n is 113.
- FVPS v1 and v2: with `0x80`, eight positions (entry, sign), then the three tags' entries.
- FVPW v1: with tags, 44 items as above (the phone appends the script as the 45th).
- FVSJ, FVSR: unchanged in shape; FVSR has eight positions for a V2 vault.
- G0 register `PQV_IN`: the level byte as above. Records are keyed as before (level byte, number,
  program), so a V1 and a V2 vault of the same number and level have separate records.

The apps (iPhone, Android) accept levels 80 and 88 only and will refuse a V2 vault until they are
taught it: a V2 vault is for the vault test page and the simulator for now.

## 13. The strong vault: the KEY first, with change (10 Dec 2026)

**Built in the KEY's firmware (G0 vault test image and ESP32), on the vault test page and in its signer
simulator (10 Dec 2026). Ours, unreviewed, a TEST. The owner chose on 10 Dec 2026 to build this so that
a vault spend can have change, not only one output.** It is PQSB's own answer to 4.9 (a nonce from the
signer that the searcher cannot predict) put into the split, with the room of 4.9 kept as well.

### 13.1 Why, and why it is a kind of vault

The room (4.9) covers a dishonest searching computer but not a hacked phone: the phone can vary the
payment (the fee, a change address) to make many rooms, and it knows everything before the search,
so it can line up a theft transaction in advance. Two things close that:

1. **The KEY binds the payment.** It is shown the whole payment and the owner approves it before any
   search, so the phone cannot change it afterward. One payment, one room.
2. **The KEY gives a nonce for it.** A 256-bit value the phone cannot predict before the approval,
   carried in an `OP_RETURN` output (PQSB's own fix). Because the openings each passing transaction
   selects now depend on that value, the phone cannot line up a theft transaction in advance; it is
   left the few answers in the room, after the nonce is known. By the rough count of 4.9 that is about
   2.6 bits under the level's name for the one approved payment a vault takes (since 12 Dec 2026; it took
   up to three before, see 13.5 and 13.7), the same kind of margin the room gives against a searching computer,
   now against a hacked phone too.

Binding the payment is also what lets a spend carry change: once the KEY fixes every output before the
search, the number of outputs no longer gives a hacked phone room to search.

**It cannot be a switch on a spend.** A first build (earlier on 10 Dec) had a switch on the Send page.
A hacked phone would simply leave it off and spend the old way. So the approval is a property of the
vault: a **strong vault** has secrets of its own, and the KEY's signer opens it only by the strong
path. An ordinary vault (V1 or V2) is unchanged and is not made stronger by any of this.

### 13.2 The strong vault

- Its lock is the lock with tags (section 12), level 80 or 88, derived with its own label
  (`Favilla PQSB strong v1`), so strong vault 3 and ordinary vault 3 share nothing: no secret, no
  address. The ordinary path (G0 ops 1 and 2) can never derive it, so it can never open it.
- Its public lock is **FVPL version 2**: the bytes of version 1 with the version byte 2. That is how a
  phone knows it must ask the KEY first.
- It also has a **nonce key**, 32 bytes from the same derivation, which never leaves the G0.
- The nonce for a payment is `HMAC-SHA512(nonce key, "FVN2" | program | H)[0..32)`, where `H`, the
  **approval hash**, is SHA-256 over the approved outputs, each as `value u64 LE | spk_len u8 | spk`,
  then the coin they spend: `prev txid 32 | vout u32 LE | amount u64 LE` (`pqv_appr_hash`). No random
  draw: the same payment of the same coin always gets the same nonce (so asking twice gives a hacked
  phone nothing new), and a payment that differs in one satoshi, or spends another deposit, gets an
  unrelated one. Without the seed it cannot be predicted.
- Until 12 Dec 2026 `H` covered the outputs only (label `FVNR`). aster2024 (PQSB issue 7) pointed out that
  the coin should be bound too, so the nonce depends on exactly one deposit; it now is.

### 13.3 The exchange before the search

One more round with the KEY (two scans):

**FVPN v1 (phone to KEY): the payment to approve.**
```
"FVPN" | 1 | level u8 | index u32 LE | program 32
       | prev txid 32 (internal order) | vout u32 LE | amount u64 LE
       | 1 | value u64 LE | spk_len u8 | spk                          # one recipient
       | change u8:  0x00 none
                     0x01 into the next strong vault:  change_amount u64 LE
                     0x02 to an address:               change_amount u64 LE | spk_len u8 | spk
       | u16 LE len | raw prev tx                                     # proves the amount, as FVPS v2
```

The ESP32 (`src/pqv_req.h`, `pqv_req_from_fvpn`) proves the amount from the deposit transaction (as
FVPS v2, audit F1), refuses more out than in, and shows the owner the vault, the recipient, the change
and the fee. On ENTER and the spend PIN it sends the G0 **op 3, APPROVE**
(`program 32 | prev txid 32 | vout | amount | value | spk_len | spk | change | [change_amount [| spk_len | spk]]`;
the coin is the one the ESP32 has just proven). The G0:

- derives strong vault `index` and refuses if its program is not the one given, or if the vault has
  already been opened;
- if change is `0x01`, derives strong vault `index + 1`; its P2WSH is the change output;
- hashes the outputs (recipient, then change) and the coin to `H` and writes an approval record
  (`PQA2`: level, index, program, `H`) to its flash page, unless that exact record is already there.
  **One approval a vault** (`0xC4` for any other payment; the same payment again is answered from its
  record): each approved payment is one more room of answers. Until 12 Dec 2026 a vault took three
  (`PQA1` records); aster2024 showed three roughly triple a searcher's chance, so it is one.
  **13 Dec 2026 (the owner):** `0xC4` is no longer the end. The KEY shows a warning (a hacked phone or searching
  computer gets a slightly better chance: with 2 approvals level 80 acts like 79, with 3 like about 78; only go on if
  the phone was not compromised) and asks for a HOLD of ENTER and the spend PIN again; then it sends **op 7**, which
  takes a second and a third approval and refuses a fourth (`0xC5`). The vault still opens once. aster2024's bound
  assumes one approval, so a vault with more is outside what he checked. Reason: a lost record of the approved payment
  (the phone's copy dropped, the fee forgotten) no longer strands the vault. Old `PQA1`
  records are no longer read: their nonces are not this image's, so they can never be opened, and they
  keep nothing on the page;
- returns the nonce, and the change vault's FVPL when there is one.

**FVNR v1 (KEY to phone): the nonce, and the change vault.**
```
"FVNR" | 1 | nonce 32 | change u8 (echo)
       | if change == 0x01:  u16 LE len | the change vault's FVPL (version 2)
```

The phone assembles the outputs in this fixed order:

1. the recipient;
2. the change, if any (the new vault's P2WSH from the FVPL, or the address given);
3. the nonce last: value 0, script `6a 20` then the 32 bytes (an `OP_RETURN`, +43 vB).

It then searches the room over sequence and locktime as before, the outputs (so the nonce) fixed.

**FVPS v3 (phone to KEY): the found spend.** The bytes of FVPS v2 with version `3`. The ESP32 proves
the amount as for v2, shows the payment again, and sends the G0 **op 5, OPEN_STRONG** (the inner
request is the v1 part, as before). The G0 derives the strong vault and, before the usual checks:

- an approval record for exactly these outputs and this coin must exist (`0x8B` if not). This is
  checked **first**, from the request alone, before the keyed nonce is worked out (12 Dec 2026, aster2024):
  the KEY only ever computes a nonce for a payment the owner approved, so a refusal never tells a
  hacked phone anything about the nonce of a payment that was not approved;
- then the last output must be `6a 20` and exactly the nonce for that approval (`0x8A` if not);
- the sequence and locktime must be inside the room for the level (`0x89` if not): 6 times the
  expected tries, 1,107,732,586 nonces at level 80 and 283,579,541,914 at level 88.

Then it opens as an ordinary vault does, with the same never-twice record. A version 2 request names
an ordinary vault, whose derivation never gives a strong vault's program, so it is refused (`0x82`).
**op 4, EXPORT_STRONG** is op 1 for a strong vault.

### 13.4 Change

- `0x01` into the next strong vault keeps the change behind hashes: its deposit is this spend's
  change output, and the phone adds it as a fresh vault (READY until the spend confirms, then LOADED).
  This is the default the owner chose. The owner should not have used that vault number for a strong
  vault before.
- **The change vault's deposit is a vault spend**, about 4,500 bytes with its witness (the openings),
  which is more than the KEY reads in one request. So the phone sends every deposit transaction
  **without its witnesses** (found 10 Dec 2026 on the first change test): the txid and the outputs are
  the same, and those are all the KEY's check uses (`src/pqv_req.h` takes either form). Without them a
  vault spend is a few hundred bytes. `phone.py` `strip_tx`, `core.js` `slimTx`.
- `0x02` to an address is allowed with a plain warning, on the phone and on the KEY, that that change
  is only as safe as an ordinary key.
- `0x00` is the whole-coin spend.

One recipient, one change, one nonce: the request for that is 231 of the 248 bytes the G0 takes.

### 13.5 What it costs, and what is still open

- Two more scans per spend, and about 43 vB for the nonce output (about 1,266 vB with change).
- **An outside review of the split (Axel Bouchaud-Roche's note on EspressoSystems/PQSB issue 7, 10 Dec 2026)** looked at
  the code before the strong vault existed and says, for a searcher that picks among the passing
  answers:
  - the loss is a factor N, the number of passing answers the searcher can choose among, **whoever
    draws the nonce** (machine-checked as an upper bound per try; whether the real locks reach it is
    open). A nonce from the signer does not remove it. What limits it is a cap on N;
  - with about 6 passing answers a payment, that is log2(6 M) bits for M approved payments: 2.6 bits
    for one, **4.2 bits when all three approvals of a vault were used** (a vault takes one since 12 Dec 2026, 13.7) (so about 2^75.8 at level 80
    and 2^83.8 at level 88, by this rough count; 6 is a mean, a payment can hold more);
  - the three things it lists as helping are what the strong vault now does: the KEY binds the
    payment first, the nonce comes from the KEY, and the KEY (not only the phone) refuses an answer
    from outside the room. What it asks for beyond that, a rule the KEY enforces on *which* passing
    answer it opens, is not built: the G0 cannot tell the first passing answer from the fourth
    without doing the search itself;
  - its proof of a nonce per round is for a fresh, uniform, independent draw from 2^256 for every
    try. Ours is one number a payment from the KEY, with the tries counted in sequence and locktime
    inside the room. Before the approval none of the tries can be computed, but they are not
    independent draws, so that theorem does not cover the strong vault as built. Open, and asked;
  - for V2 the proof at rest covers a model of the KEY's derivation; the KEY's V2 spend in flight
    is not proved (only the lock script, for keys the builder draws).
- **A second outside note on the same issue (10 Dec 2026), by aster2024,** gives query bounds for the lock with tags
  in the quantum random-oracle model. They are for the paper's scheme, with one signing request and
  a fresh uniform 256-bit nonce a round, and it says a search done off the signer "requires a
  separate argument", so they do not yet cover the split:
  - in flight, the bound on a forger's chance reaches 1/2 at about 2^38.2 queries at level 80 and
    2^42.2 at level 88 (they matter only once ECDSA has fallen too);
  - at rest, for one vault before any spend, about 2^74.8 queries, under the model's own way of
    drawing secrets (the KEY's seed words and what the phone is given change the hypotheses);
  - 32-byte commitments: 113 entries go over the 3,600-byte standard script limit; 99 entries fit
    (3,569 bytes, about 1,401 vB a spend) with an at-rest figure of about 2^118 in a simpler model
    whose step to the real script is unproved. Not built: it is over the KEY's 2,800-byte limit.
- **The second reviewer then read the strong vault's code (public copy 99471e6, 10 Dec 2026):**
  - one value a payment over a range of counters is not the fresh nonce a trial of the paper's
    Appendix F; it "calls for a separate argument", which looks possible: treat the truncated HMAC
    as a random function (an assumption that has to count what the phone sees), use that the value
    cannot be predicted before it is first released, and check that the transaction digests tell
    the trials of a range apart;
  - the 4.2 bits (18 passing answers over three approvals) is "a rough estimate, not a cap on the
    loss". A first-passing rule would need a trusted search or proof that the earlier tries failed;
  - a proof needs the list of what an approval fixes. As built it fixes the vault (its program) and
    every output (values and scripts, the change included), and the transaction version is always
    2. It does **not** fix the deposit spent (previous txid, output number, amount): with more than
    one coin on a vault's address the phone chooses, and that choice belongs in the count. Sequence
    and locktime are the phone's, inside the room;
  - the one-opening bound assumes no restart or recovery can allow a second, different opening.
    **That does not hold across KEYs**: the records live on the signer chip of one KEY, and words
    restored on another KEY start with no records (4.4). On the same KEY the record page is never
    erased by the firmware, a wipe included; a full erase of the chip by a programmer clears it. The
    check 4.4 asks of the app after a restore is not built. Until it is, a strong vault that has
    been approved or opened on one KEY must not be used from another;
  - what the phone learns from the KEY's refusals has not been analysed.
- Still ours and unreviewed; the hacked-phone margin above is an estimate. PQSB's own
  separation of search and signing, announced as their next update, should be compared when it lands.
- The nonce is made from a key, not drawn. Espresso's Remark 3 asks for a uniform nonce the signer
  draws; a keyed function of the payment is unpredictable to anyone without the seed, but this
  difference is for a reviewer to weigh.
- An ESP32 that is itself hacked can ask the G0 for approvals (three a vault) without the owner. The
  G0 has no screen; this is the same trust the ordinary vault already puts in the ESP32's screen.
- The apps: issue #125.
- **Record room (11 Dec 2026).** The G0 keeps 42 records in one page for the life of the KEY, and the
  page is never erased. A plain opening takes one record. A strong vault takes one for each approval
  and one for its opening, so a strong payment approved once costs two: 21 in the page's life, or 10
  if every payment is changed twice. From its first approval a strong vault's opening has a record
  kept for it (`pqv_page_room`): an approval is refused unless that record and its own are free, and
  a plain opening may not take a kept record. Before this, the last record could go to an approval
  and leave that vault with nowhere to record its opening on this KEY. Op 6 (ROOM) gives the page
  (records in all, blank, kept) with no seed; the KEY shows it under Quantum vault > Room left.
  More room: the vault test image is 111,492 bytes of its 118,784 cap, so two more pages fit under
  the record page, and Emberwill's three pages are unused in this image (252 records, 126 strong
  payments). An image with both Emberwill and the vault is not expected to fit the G0's 128 KB at
  all; the U375 board (issue #112, 1 MB) is where the vault gets real room. Not built.

### 13.6 What is built (10 Dec 2026)

(Section 14 has what the PQSB repository itself said when it was last read.)


- **The G0** (`g0/parked/pqv.c`: `pqv_derive_kind`, `pqv_appr_hash`, `pqv_nonce`, `pqv_strong_hash`,
  `pqv_strong_check`, `pqv_room`, `pqv_coarse_zero`; `g0/parked/pqv_glue.inc`: ops 3, 4, 5 and the `PQA2`
  records). Vault test image only (`g0_pqv`).
- **The ESP32** (`src/multisig_ui.inc`): Quantum vault > Show a vault > lock "Strong vault (V2)";
  Quantum vault > Scan a vault code, or the door's SIGN card (11 Dec 2026: one scan, the KEY reads which code it is): FVPN opens Approve a payment and shows FVNR; FVPS version 3 opens the strong vault's spend.
- **The tests** (`harness/pqsb_split/keyfirst_test.py` in `run.sh`): the real ESP32 check and the real
  G0 glue on the host, every refusal above, one approval a vault, the coin bound (the approved payment
  and its number spending another deposit is refused), "not approved" before "wrong number", the
  zero-key intervals (the KEY, the phone model and the page agree), and each spend accepted by Bitcoin
  Core's consensus library.
- **The vault test page and the simulator** (`web/page.html`, `web/sim.js`, `sim/sim.c`,
  `web/strongtest.js`). The page has no switch: a version 2 lock is a strong vault, and its Send page
  only offers "Show the payment to the KEY". The simulator runs the KEY's own code for the approval,
  the nonce, the room and the open (lock "Strong").
- Not yet tried on a KEY (bench: issue #121).

### 13.6a Vault numbers and record pages (13 Dec 2026)

- Vaults 0 to 99 of each lock and level (was 0 to 9), picked on the KEY with the vault door's fast scroll. A strong
  vault 98 is the last whose change can go into a vault (99).
- The never-twice records run over three pages (0x0801D000, D800, E000; 126 records, about 60 strong vault spends).
  The PIN try log of the PIN mods takes E800 in this image. Each page is formatted when first needed.
- Switching a KEY between the normal G0 image and the vault test image now needs a wipe and restore (the normal
  image's PIN try log is the vault image's first record page).

### 13.7 Changes from aster2024's review (12 Dec 2026)

aster2024 read `pqv.c` and `pqv_glue.inc` at the public repository's `eb3fd1c` and asked for three changes, needed
to place the strong vault under the salted quantum bound for a searcher that picks among passing answers. All three
are in:

1. **The coin is bound.** The approval hash, so the approval record and the nonce, covers the coin spent (13.2).
2. **The approval before the nonce.** Op 5 looks the approval up first and works out the nonce only for an
   approved payment (13.3).
3. **No answer depends on the hidden bits.** An opening key is zero when `e s / 2 = z1` (key A) or `e s / 2 = -z0`
   (key B), that is `s = 2 e z1` or `s = -2 e z0` mod n. Whether that happens depends on the 204 low bits of `s`,
   which the phone does not hold, so before this a refusal could in principle depend on them (about 2^-51 a
   position). Now the coarse step treats an interval that contains such an `s` as undecided, on the KEY
   (`pqv_coarse_zero` in `pqv_spend`) and on the phone (`zero_risk` in `phone.py`, `zeroRisk` in `core.js`), so
   every answer is a function of the coarse values and the request.

His conditions for the bound are one approval, one recipient, the records on one KEY, HMAC treated as a
pseudorandom function, and a KEY that rebuilds the payment from public data and opens only that. On 12 Dec 2026
he confirmed that a fixed change output before the nonce output is covered: change to an ordinary address adds one
check to the single-approval proof, and change into the next strong vault needs one more lemma under joint seed
security for both vaults. The vault now takes one approval. His figures are idealised bounds by his own analysis,
not a review of the whole.

## 14. Upstream, as read on 11 Dec 2026

EspressoSystems/PQSB at `3580b12` (8 Dec 2026; nothing merged since), and its open issues and
pull requests. Theirs, reported here so that this document does not claim more than they do.

- **The lock.** Their file for the lock with tags (`qsb2/p2wsh_tags.py`) last changed on 7 Dec,
  before V2 was built here from it, so V2 is their current lock. They now describe the lock with
  pins (our V1) as "no longer made, still spent".
- **What is proved, in their words.** A separate set of proofs was removed on 7 Dec and what
  rested on it is no longer claimed: the bound for levels 64 to 88 is machine-checked on a model
  with entries as indices, not on the script; a variable `OP_ROLL` that points outside the pool
  is argued in the paper, not machine-checked; the share of the signer's solutions inside the
  cap is simulated.
- **A second spend of one lock** (issue 57): section 4.4 above.
- **A rule that could freeze these locks** (issue 58, by aster2024). A PQSB spend runs ECDSA
  checks inside its script. The proposal to retire ECDSA and Schnorr (BIP-361, its second phase)
  does not say whether checks inside a script whose keys were never shown would still pass; on
  the widest reading PQSB outputs would freeze, and the proposed quantum output type (BIP-360,
  P2MR) runs tapscript only, which has no ECDSA check. So a vault is a bridge: coins in one should
  move to a native post-quantum output before any such deadline. Not decided by anyone yet.
- **Change into a new vault** is asked for there (issue 31, 8 Dec) and offered as code for their
  builder (pull request 55, open). It pays several addresses and sends the rest to a vault with
  fresh secrets, with no signer in it. Two of its rules are not in our page yet: refusing change
  too small to pay for its own later spend, and asking first when that spend would take more than
  half of it.
- **Speeds they publish** for the lock with tags at level 80: 5.4 billion tries a second on one
  RTX 5090 (CUDA), 141 million on a MacBook M3 with its graphics and processor together.

