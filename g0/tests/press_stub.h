/* The press rule (src/press_glue.inc) for tests that run one part of the signer on its own: it says yes or no as told,
 * and notes what it was asked, so a test can check that every release asks, and asks about the right thing. */
#pragma once
enum { PR_BTC = 1, PR_MSG, PR_NOSTR, PR_PKSIGN, PR_PKNEW, PR_OPEN, PR_FOLDER, PR_MODE, PR_KINDS };
static int ps_yes = 1, ps_uses = 0, ps_asks = 0; static uint8_t ps_kind = 0, ps_item[32];
static int ps_say(uint8_t k, const uint8_t *i) { ps_kind = k; if (i) memcpy(ps_item, i, 32); return ps_yes; }
static int press_any(uint8_t k) { return ps_say(k, 0); }
static int press_ok(uint8_t k, const uint8_t i[32]) { ps_asks++; return ps_say(k, i); }
static int press_use(uint8_t k, const uint8_t i[32]) { ps_uses++; return ps_say(k, i); }
