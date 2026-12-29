# No touch, no signature

STM32U375 signer only (`g0/src/press_glue.inc`, built with `FAV_PRESS`). Checked against the code on 29 December 2026
(drop 11iy, signer v34). Tested on a computer. **It has not run on a board yet.** The STM32G0 has no wire from ENTER and does
not have this rule. A KEY is not sold without it.

## The rule

1. The main chip names exactly what is about to be released (ARM): up to 8 things, each a kind and 32 bytes.
2. The signer then has to feel ENTER itself, on its own pin (PA8). The main chip can read that wire and cannot pull it
   low. ENTER must be up for 30 ms after the ARM and then down for 15 ms, so a button already held does not count.
3. Each thing that was named may then leave the signer once, within 180 seconds. An ARM nobody answers ends after 120.

Locking, sleep, a wipe or a new ARM drops everything approved.

| What | One press covers | What is named |
|---|---|---|
| Bitcoin payment | The payment, all its inputs (8 at most) | Each input's sighash |
| Bitcoin message | That message | Its digest |
| Nostr, Manual | One event | Its id |
| Nostr, Auto or Selective | Turning it on. Then no press | The change itself |
| Passkey sign-in | One sign-in | The hash that is signed |
| New passkey | One passkey, and its first signature | SHA-256 of the site |
| Password, recovery codes | One opening of that record. A sign-in's login and its linked code go together | The sealed record's MAC |
| One-time code | One code | The sealed record's MAC |
| Sealed folder | One opening | SHA-256 of the request |

The signer works out the Bitcoin digests itself, so what it checks is what it signs. A Bitcoin approval is checked before
the BITCOIN latch is spent.

## What needs no press

- Nostr while Auto or Selective is on. The signer keeps that choice in its own flash; a new wallet starts without it. It
  sees an event's id, not the event, so what Selective asks about is the main chip's word.
- A relay sign-in (kind 22242). The signer is given the whole event and checks the kind, so nothing else fits through.
- Reading Nostr messages (ECDH), the names and websites in the lists, sealing a new record, the breach check, and the
  signature on a vault backup.

## What it does not do

- **It does not see the screen.** A taken-over main chip could show one payment and name another, and the owner's press
  would approve the other. Secure Boot and multisig are the answers to that.
- **A passkey tied to one KEY** is signed by the secure element, not by the signer, so this rule does not reach it.
- Someone holding an unlocked KEY can press ENTER.

## On the main chip

`src/key/press.inc` names the thing when its screen goes up, so the press the owner already makes is the one the signer
feels. Where a screen could not name it first, the signer refuses, the KEY shows "Press ENTER" and the job carries on. A
silent passkey check (no user presence asked for) is answered with a signature by nobody, since the signer gives none.
TIDY asks once for every 8 entries. A new one-time code is a press; codes do not roll over by themselves.

## Tests

- `PRESS=-DFAV_PRESS bash g0/tests/run_host_g0.sh`: the real signer code against a hostile main chip (section S17), and
  a random attacker who may send any command but cannot press ENTER.
- `g0/tests/run_pk_test.sh`, `g0/tests/run_vault_test.sh`: passkeys and vault records with the rule on.
- `harness/screens/run.sh`: the page that asks.
- `fuzz/fuzz_ctap.cpp`, `fuzz/fuzz_ctaphid.cpp`: random passkey requests with the rule on. A press the owner made that the signer
  then refuses stops the run.
