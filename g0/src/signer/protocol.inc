/* signer/protocol.inc: part of src/main.c (included there, in order; not compiled on its own).
 * The I2C protocol with the main chip: registers, commands, status values, lengths. */

/* STEP 4 (committed): every scalar op fetches from the SE over the blind relay.
 * The step-2 RAM stub is gone. A session fault now fails the operation closed —
 * which is correct: no key in RAM means no fallback to a key in RAM. */
#define FETCH_SCALAR_FROM_SE 1

/* ---- wire protocol: must match FKIO/src/g0_signer.h byte for byte -------- */
#define G0_I2C_ADDR        0x42
#define G0_REG_CMD         0x00
#define G0_REG_STATUS      0x01
#define G0_REG_HASH_IN     0x10
#define G0_REG_SIG_OUT     0x11
#define G0_REG_KEYS_IN     0x12
#define G0_REG_SEED_IN     0x13   /* v3: W, exactly SEED_IN_LEN (96) — SE-layer ciphertext, or the plaintext seed for SEEDSEAL */
#define G0_REG_BTC_IN      0x14   /* v3: W, exactly BTC_REQ_LEN (416) — fixed-length signing request */
#define G0_REG_BTC_OUT     0x15   /* v3: R, BTC_OUT_LEN (192), readable only in SIG_READY */
#define G0_REG_RELAY_OUT   0x20
#define G0_REG_RELAY_IN    0x21
#define G0_REG_SELFTEST    0x7F

#define G0_CMD_SIGN        0x01   /* RETIRED 27 Oct 2026 (anti-exfil): replaced by SIGN_INIT + AE_FINISH. Not accepted by commit_write, no handler. Id never reused. */
#define G0_CMD_RESET       0x02
#define G0_CMD_PROVISION   0x03
#define G0_CMD_ECDH        0x04
#define G0_CMD_PUBKEY      0x05
#define G0_CMD_CACHEKEY    0x06   /* RETIRED v27 (26 Nov 2026, issue #78): its HKDF(scalar) output reached the phone and the ESP32 could not check it. Not accepted by the CMD write, no handler. Id never reused. */
#define G0_CMD_SETKEYS     0x07
#define G0_CMD_WIPEKEYS    0x08
#define G0_CMD_SESSIONTEST 0x09
#define G0_CMD_MODERESET   0x0A   /* two-door: reset MODE_PCR->NEUTRAL, one-shot per physical boot */
#define G0_CMD_MODEBTC     0x0B   /* two-door (16 Sep 2026): extend MODE_PCR with S -> BTC, one-shot per physical boot */
#define G0_CMD_MODEDEL     0x0C   /* RETIRED 19 Oct 2026 (finding 3): not accepted by commit_write, no handler. Id kept so it is never reused. */
#define G0_CMD_SEEDSEAL    0x0D   /* v3: apply the inner K_SEEDWRAP layer to a 64-byte seed (onboarding) */
#define G0_CMD_DOORKEYS    0x0E   /* v3: fetch seed, burn, return account xpubs + state key */
#define G0_CMD_BTCSIGN     0x0F   /* RETIRED 27 Oct 2026 (anti-exfil): replaced by BTCSIGN_INIT + AE_FINISH. Id never reused. */
#define G0_CMD_SLEEP       0x10   /* power (18 Sep 2026): enter Stop mode, wake on I2C address match. Sent by the ESP32 only just before it deep-sleeps; NEVER self-initiated, so no command is ever interrupted. */
#define G0_CMD_DOORNOSTR   0x11   /* door memory (24 Sep 2026): this physical boot is a NOSTR life */
#define G0_CMD_DOORBTC     0x12   /* door memory (24 Sep 2026): this physical boot is a BITCOIN life */
#define G0_CMD_WIPEALL     0x14   /* v4.1 (24 Sep 2026): recovery wipe over K_RECOVER, fixed order, PIN objects last */
#define G0_CMD_ENTSEAL     0x13   /* v4 (24 Sep 2026): apply the inner K_ENTWRAP layer to an ENTROPY container (per-session passphrase wallets) */
/* ── SE051 deep power-down over ENA (13 Oct 2026, ENA-wired boards) ──────────
 * SE051 ENA (pin 11, net SE051_WAKE) is driven by PB2 (pin 17) with a 1 M pull-up, so a
 * G0 in reset / unprogrammed / hi-Z leaves the SE ON (fail-safe). ENA low =
 * SE Deep Power-down (<5 uA, VOUT->VCC cut; persistent objects untouched,
 * volatile sessions lost). Rules:
 *   SEPWR_OFF / SEPWR_ON are applied IN THE ISR (like RESET) and never touch
 *     g_status, so the ESP32 can send SEPWR_ON as its very first bus
 *     transaction after a wake without creating a stale SIG_READY to clear.
 *     SEPWR_ON is always accepted; SEPWR_OFF only when accepting() (never
 *     mid-command - the relay would be talking to a dead SE).
 *   SLEEPDEEP = SLEEP + ENA low for the whole Stop interval. EVERY Stop exit
 *     raises ENA again (whatever dropped it), so a G0 that wakes for any
 *     reason brings the SE back with it and the ESP32 can never strand the
 *     SE dark by crashing. Plain SLEEP (idle dim) leaves the SE powered: the
 *     ESP32 is awake with a PIN session open and expects it. */
#define G0_CMD_SEPWR_OFF   0x15   /* ENA low now (bench / explicit) */
#define G0_CMD_SEPWR_ON    0x16   /* ENA high now (idempotent; ESP32 boot poke) */
#define G0_CMD_SLEEPDEEP   0x17   /* Stop mode with the SE cut; SE restored on wake */
/* v5.1 (15 Oct 2026). The seed blob moves from the ESP32's NVS into this chip
 * (src/key_store.h, SEED STORE), and Door 1 is locked at every boot. */
#define G0_CMD_SEEDSTORE   0x18   /* STORE_IN -> write-once seed page; needs a SEEDSEAL/ENTSEAL earlier this life */
#define G0_CMD_SEEDGET     0x19   /* BTC_OUT <- "SGET" + kind + outer blob + inner hash (all ciphertext / public) */
#define G0_CMD_DOOR1LOCK   0x1A
#define G0_CMD_MSGSIGN     0x1B   /* RETIRED 27 Oct 2026 (anti-exfil): replaced by MSGSIGN_INIT + AE_FINISH. Id never reused. */
/* ── Generic doors (30 Oct 2026, passkey door spec v1.0 section 4) ──────────
 * A third door, PASSKEY (3), in the same 2-bit field, with the same first-wins
 * rule. MODEDOOR mints V_d for the door THIS chip already holds (never a door
 * the caller names): d = 2 is byte-identical to MODEBTC, d = 3 uses
 * S_3 = SHA256(S || "FAVILLA-DOOR" || 0x03). Door ids above 3 do not exist. */
#define G0_CMD_DOORPASSKEY 0x20   /* this physical boot is a PASSKEY life (radios never start; FIDO only) */
#define G0_CMD_MODEDOOR    0x21   /* mint V_d for the held door d (2 or 3), from an ARMed latch; one-shot per door per physical boot from ARM_N */
/* ── Anti-exfil signing (27 Oct 2026, src/antiexfil.c) ──────────────────────
 * Every secp256k1 signature is two commands (passkey P-256 signatures, PKSIGN, are one). INIT takes the message (or the signing
 * request) plus the host's 32-byte commitment h and answers the nonce point
 * R0; AE_FINISH takes the host's revealed t and answers the signature made
 * with k = k0 + H(R0 || t). One operation may be pending at a time; see
 * g_ae and ae_* below for the rules. There is no
 * one-shot secp256k1 signing command, so there is no way to ask this chip for
 * an uncommitted secp256k1 nonce. */
#define G0_CMD_SIGN_INIT    0x1C   /* Nostr: AE_IN = event id (32) || h (32); SIG_OUT = R0 (33) + zeros */
#define G0_CMD_AE_FINISH    0x1D   /* any pending kind: AE_T = t; SIG_OUT = sig64 (Nostr) or BTC_OUT (Bitcoin) */
#define G0_CMD_BTCSIGN_INIT 0x1E   /* BIP-143 input: BTC_IN = request, SEED_IN/ENT_IN = inner packet, AE_IN = zeros(32) || h; BTC_OUT "BSIG" v3 with R0 */
#define G0_CMD_MSGSIGN_INIT 0x1F   /* BIP-137 message: same registers; BTC_OUT "MSIG" v2 with R0 */
#define G0_CMD_VSIGN_INIT   0x29   /* RETIRED v31 (19 Dec 2026, issue #131): replaced by VAULT op 14 VSIGN in the PASSKEY life. Not accepted by commit_write, no handler. Id never reused. */
#define MSGSIGN_VER        1   /* extend SE_OBJ_PCR_UNLOCK with junk over this chip's session: Door 1 locked */
#define G0_REG_STORE_IN    0x18   /* v5.1: W, exactly STORE_IN_LEN (97) = kind(1) || outer blob(96) */
#define G0_REG_AE_IN       0x19   /* anti-exfil: W, exactly AE_IN_LEN (64) = msg32 || h32 (msg32 is zero for the Bitcoin kinds) */
#define G0_REG_AE_T        0x1A   /* anti-exfil: W, exactly 32 = the host's revealed t */
#define AE_IN_LEN 64
#define AE_TIMEOUT_MS 10000      /* a pending INIT with no FINISH is wiped after this (uptime tick; Stop entry wipes it anyway) */
#define STORE_IN_LEN       97
#ifndef FAV_U3                      /* u3/u3_plat.h sets the U375 board's pin */
#define SE_ENA_PORT        GPIOB      /* SE051_WAKE net: G0 PB2 = UFQFPN32 pin 17 (13 Oct 2026, from the schematic) */
#define SE_ENA_PIN         GPIO_PIN_2
#endif
#define G0_REG_ENT_IN      0x16   /* v4: W, exactly SEED_IN_LEN (96) — SE-layer ciphertext of an entropy container, or the plaintext container for ENTSEAL */
#define G0_REG_PASS_IN     0x17   /* v4: W, exactly PASS_IN_LEN (101) — [len][100 passphrase bytes, zero padded]; opaque to this chip */

#define G0_ST_IDLE         0x00
#define G0_ST_NEED_RELAY   0x01
#define G0_ST_BUSY         0x02
#define G0_ST_SIG_READY    0x03
#define G0_ST_ERROR        0xE0

#define KSE_LEN 16
#define KG0_LEN 32
#define KMODE_LEN 32                                /* S — the BTC-door secret (16 Sep 2026) */
#define KEYS_LEN (KSE_LEN + KG0_LEN + KMODE_LEN + 1)   /* v5.1: 81 = K_SE || K_G0 || S || gen over REG 0x12 */
#ifndef FAV_PRESS
#define SELFTEST_VER 33   /* what each version changed: g0/HISTORY.md */
#else
#define SELFTEST_VER 34   /* the U375 only: a press for everything it releases (press_glue.inc). The G0's image is unchanged */
#endif
#define SESSIONTEST_VER 1
#define RELAY_MAX 512
#define SEED_IN_LEN 96                 /* v5: inner CT(64) || "FVI5" || zero(28). (v3 was the SE blob IV_lo|CT_lo|IV_hi|CT_hi.) */
#define BTC_OUT_LEN 192
#define DOORKEYS_VER 2                 /* v5 (15 Oct 2026): SEED_IN/ENT_IN carry the INNER packet; the SE layer is stripped by the spend PIN */
#define BTCSIGN_VER 3                  /* v3 (27 Oct 2026): anti-exfil; INIT answers R0 at 41..73, FINISH the DER + R0 echo at 152..184 */
#define MSGSIGN_VER_AE 2              /* MSIG v2 (27 Oct 2026): anti-exfil, same split */
/* v5 inner-packet marker at SEED_IN/ENT_IN[64..67]. A v3 ESP32 sends the raw SE
 * blob, whose bytes 64..67 are ciphertext: they will not read "FVI5", so an old
 * ESP32 is refused (0xE6) instead of having its ciphertext treated as the inner
 * layer and silently deriving a wrong wallet. */
static const uint8_t INNER_PKT_MAGIC[4] = { 'F', 'V', 'I', '5' };
#define PASS_MAX 100                   /* v4: BIP-39 passphrase cap (Coldcard/Ledger/Jade) */
#define PASS_IN_LEN (1 + PASS_MAX)     /* v4: length byte + 100 */
#define PASS_BUDGET_PER_LIFE 5         /* v4: passphrases this chip will accept per physical boot (an RCE's guessing oracle) */
#define ENT_MAGIC0 'F'
#define ENT_MAGIC1 'E'
#define ENT_MAGIC2 'N'
#define ENT_MAGIC3 'T'
#define RELAY_TIMEOUT_MS 2500          /* ESP32 gives up at 3000 for the whole op */
