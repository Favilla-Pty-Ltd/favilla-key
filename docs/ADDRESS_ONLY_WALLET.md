# Address-only wallet (FVAB v1)

5 Dec 2026. The phone wallet holds numbered addresses from the KEY instead of
the account xpub. A batch gives away only its own addresses: nobody can work out
the next address or any pubkey from it. A pubkey first appears when its coin is
spent, and then it is on-chain anyway. The xpub export stays, for Sparrow and
other wallets ("Watch-only key").

Single-sig only: BIP-84 P2WPKH, account m/84'/0'/0', mainnet. Multisig keeps
its cosigner keys (a multisig wallet needs every cosigner's pubkeys).

## 1. The batch, KEY to phone

On the KEY: BITCOIN > Wallets > Connect the app > Addresses only, then a batch
(until 11iu, 27 Dec 2026: Wallets > Single-sig > Send addresses).
Batch k holds receive addresses 100k to 100k+99 and change addresses 20k to
20k+19. It is one animated QR, UR type `bytes` (the payload is a CBOR byte
string), about 48 frames at 300 ms, fountain-coded like the PSBT QRs.

Payload, all integers little-endian:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `FVAB` |
| 4 | 1 | version, 1 |
| 5 | 1 | network: 0 mainnet |
| 6 | 1 | script: 1 = P2WPKH at m/84'/0'/0' |
| 7 | 1 | 0, reserved |
| 8 | 4 | master key fingerprint |
| 12 | 1 | segment count (the KEY sends 2: receive, then change) |
| | | per segment: |
| +0 | 1 | chain: 0 receive, 1 change |
| +1 | 4 | first index |
| +5 | 2 | count |
| +7 | 20 x count | HASH160(pubkey) for each index in order: the P2WPKH witness program |

The address is bech32 (BIP-173) of witness version 0 and those 20 bytes, `bc1q...`.
Batch 0 is 2,427 bytes. A reader refuses: wrong magic, a version, network or
script it does not know, a segment running past the end, bytes left over.

Test vector: `harness/address_only/vectors.h` (`FVAB_EXPECT`), made by
`harness/address_only/gen.py` with embit from the BIP-39 test mnemonic
("abandon" x11 "about", fingerprint 73c5da0a). Never fund it.

## 2. Spending, phone to KEY

The phone cannot fill PSBT_IN_BIP32_DERIVATION: that record is keyed by the
pubkey it does not have. Instead each input it owns, and its change output,
carry a proprietary key (BIP-174 PSBT_IN_PROPRIETARY / PSBT_OUT_PROPRIETARY):

| | Bytes |
|---|---|
| key | `FC 07 46 41 56 49 4C 4C 41 01` (0xFC, identifier length 7, "FAVILLA", subtype 1) |
| value | fingerprint (4) &#124; chain u32 LE &#124; index u32 LE, 12 bytes |

Everything else as today: PSBTv0, PSBT_IN_WITNESS_UTXO on every input,
PSBT_IN_NON_WITNESS_UTXO when it fits, SIGHASH_ALL, the KEY's limits (8 inputs,
8 outputs, 32 QR frames).

The hint is only a pointer. The KEY derives the pubkey at m/84'/0'/0'/chain/index
from its own account key and signs only if HASH160 of it is the script
actually spent. It shows a change output as change only if it pays exactly
that address; a change hint on any other output is shown as unverified change,
never as safe. A hint with another fingerprint is ignored; a malformed hint, or
two on one input or output, refuses the whole PSBT. A real BIP32_DERIVATION
record, if present, wins over a hint.

## 3. What comes back

As today: when every input is the KEY's, a finalized PSBT
(PSBT_IN_FINAL_SCRIPTWITNESS = signature, pubkey). Otherwise the original PSBT
with PSBT_IN_PARTIAL_SIG added (keyed by the pubkey). Either way the phone now
sees each spent address's pubkey: it must check HASH160(pubkey) equals that
input's address and that the signature verifies for its sighash before it
broadcasts.

## 4. Tests

`sh harness/address_only/run.sh` (UBSan and ASan, 20 checks), in CI.
