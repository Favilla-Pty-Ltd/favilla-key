/* ===========================================================================
 * No touch, no signature (v34, 29 Dec 2026, the owner's ruling: a KEY is not
 * sold without it). STM32U375 only: its board has ENTER on a pin of this chip
 * (PA8, KEYPQ1), which the ESP32 can read but not pull low. Built with
 * FAV_PRESS; without it every check below is a constant 1 (the G0 has no wire).
 *
 * THE RULE. The ESP32 first commits to exactly what is about to be released
 * (ARM). Then this chip must feel ENTER go up and down again: a press that
 * starts after the ARM. Each committed item may then leave once, within
 * PR_OK_MS. Nothing else in the list below ever leaves:
 *   PR_BTC     a Bitcoin input      item = its sighash, worked out here
 *   PR_MSG     a Bitcoin message    item = its digest, worked out here
 *   PR_NOSTR   a Nostr event        item = its id
 *   PR_PKSIGN  a passkey sign-in    item = the hash that is signed
 *   PR_PKNEW   a new passkey        item = SHA-256 of the site
 *   PR_OPEN    a password or recovery-code record opened, a one-time code
 *                                   item = the sealed record's MAC
 *   PR_FOLDER  the sealed folder    item = SHA-256 of the request
 *   PR_MODE    Nostr signing without a press turned on: item = 01 00 .. 00
 * One press may cover up to PR_MAX items (a payment's inputs, a message's
 * copies), all named before the press.
 *
 * WITHOUT A PRESS:
 *   - Nostr, once the owner chose Auto or Selective (MODE, kept in flash; a
 *     new wallet starts without it). This chip sees an id, not the event, so
 *     what Selective asks about is the ESP32's word.
 *   - a relay sign-in (kind 22242): the whole event is handed over and checked
 *     here, so the exemption covers that kind and no other.
 *   - the vault backup's own signature (VSIGN), labels, site tags, breach-check
 *     prefixes, sealing, and shared secrets for reading Nostr messages (ECDH).
 * NOT COVERED: a passkey tied to one KEY is signed by the SE051 itself.
 * WHAT IT CANNOT SAY: this chip feels the press; it does not see the screen.
 *
 * The button is sampled every millisecond in SysTick, so a press is felt while
 * a command runs. A lock (PINFORGET), sleep, a wipe or a new ARM drops
 * everything approved. RESET does not: the ESP32 sends it between commands,
 * and an approval names what it is for.
 *
 * PRESS 0x2F, PRESS_IN 0x2F (exactly 514): op || len (2 BE) || data.
 *   op 1 ARM    data = n || n x (kind || item 32)
 *   op 2 STATE  data empty
 *   op 3 CANCEL data empty
 *   op 4 MODE   data = 0 (ask every time, at once) or 1 (needs PR_MODE approved)
 *   op 5 RELAY  data = the serialized event of a relay sign-in (NIP-01 array)
 * SIG_OUT "PRES" [4]=1 [5]=rc (0 | 0xE1 bad request | 0xE2 not approved |
 *   0xE3 not written | 0xE4 not a relay sign-in) [6]=state (0 none, 1 waiting
 *   for the press, 2 pressed) [7]=items left [8]=kind last refused for want of
 *   a press, 0 none (cleared by reading it) [9..40]=that item [41]=Nostr without
 *   a press [42]=ENTER is down now
 * ========================================================================= */
enum { PR_BTC = 1, PR_MSG, PR_NOSTR, PR_PKSIGN, PR_PKNEW, PR_OPEN, PR_FOLDER, PR_MODE, PR_KINDS };
#ifndef FAV_PRESS
#define press_any(k)      1
#define press_ok(k, i)    1
#define press_use(k, i)   1
#define press_drop()      do { } while (0)
#else
#define G0_CMD_PRESS      0x2F
#define G0_REG_PRESS_IN   0x2F
#define PRESS_IN_LEN      514
#define PR_MAX            8
#define PR_ARM_MS         120000u   /* an ARM nobody answers */
#define PR_OK_MS          180000u   /* from the press to the last item: a PIN is typed in between, and eight inputs take a while */
#define PR_RELAY_MS       10000u
#define PR_UP_MS          30u       /* ENTER seen up for this long after the ARM ... */
#define PR_DOWN_MS        15u       /* ... then down for this long */
static uint8_t g_press_in[PRESS_IN_LEN]; static volatile uint8_t g_press_in_valid = 0;
static struct { uint8_t kind, item[32]; } g_pr[PR_MAX];
static volatile uint8_t g_pr_state = 0;           /* 0 none, 1 waiting, 2 pressed */
static volatile uint32_t g_pr_t = 0;              /* when it was armed, then when it was pressed */
static volatile uint8_t g_pr_ready = 0, g_pr_up = 0, g_pr_dn = 0;
static uint8_t g_pr_miss = 0, g_pr_missed[32];
static uint8_t g_pr_free = 0;                     /* Nostr without a press */
static uint8_t g_pr_relay[32], g_pr_relay_on = 0; static uint32_t g_pr_relay_t = 0;

static int press_down(void) { return HAL_GPIO_ReadPin(GPIOA, GPIO_PIN_8) == GPIO_PIN_RESET; }
static void press_init(void) {
    __HAL_RCC_GPIOA_CLK_ENABLE();
    GPIO_InitTypeDef g = {0}; g.Pin = GPIO_PIN_8; g.Mode = GPIO_MODE_INPUT; g.Pull = GPIO_NOPULL; g.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(GPIOA, &g);
}
/* SysTick, every millisecond. Moves 1 -> 2 and does nothing else. */
static void press_tick(void) {
    if (g_pr_state != 1) return;
    if (!press_down()) { g_pr_dn = 0; if (g_pr_up < PR_UP_MS) g_pr_up++; else g_pr_ready = 1; return; }
    g_pr_up = 0;
    if (!g_pr_ready) return;                      /* held since before the ARM */
    if (++g_pr_dn >= PR_DOWN_MS) { g_pr_t = HAL_GetTick(); g_pr_state = 2; }
}
static void press_drop(void) { g_pr_state = 0; secure_wipe(g_pr, sizeof g_pr); g_pr_relay_on = 0; }
static void press_age(void) {
    const uint8_t s = g_pr_state;
    if (s && (uint32_t)(HAL_GetTick() - g_pr_t) > (s == 1 ? PR_ARM_MS : PR_OK_MS)) press_drop();
}
static int press_find(uint8_t kind, const uint8_t item[32]) {
    int at = -1;
    if (g_pr_state == 2) for (int i = 0; i < PR_MAX; i++) if (g_pr[i].kind == kind && memcmp(g_pr[i].item, item, 32) == 0) at = i;
    return at;
}
static int press_relay_ok(uint8_t kind, const uint8_t item[32]) {
    return kind == PR_NOSTR && g_pr_relay_on && (uint32_t)(HAL_GetTick() - g_pr_relay_t) <= PR_RELAY_MS && memcmp(item, g_pr_relay, 32) == 0;
}
static int press_free(uint8_t kind) { return kind == PR_NOSTR && g_pr_free == 1; }
/* Is there an approval of this kind at all? Asked before a step that cannot be taken back (the seed's latch). */
static int press_any(uint8_t kind) {
    press_age();
    if (g_pr_state == 2) for (int i = 0; i < PR_MAX; i++) if (g_pr[i].kind == kind) return 1;
    return 0;
}
/* May this item be worked on? Notes the item if not, so the ESP32 can ask the owner for exactly it. */
static int press_ok(uint8_t kind, const uint8_t item[32]) {
    press_age();
    if (press_free(kind) || press_relay_ok(kind, item) || press_find(kind, item) >= 0) return 1;
    g_pr_miss = kind; memcpy(g_pr_missed, item, 32);
    return 0;
}
/* The release itself: checked again, and the approval is spent. */
static int press_use(uint8_t kind, const uint8_t item[32]) {
    if (press_free(kind)) return 1;
    if (press_relay_ok(kind, item)) { g_pr_relay_on = 0; return 1; }
    const int i = press_find(kind, item);
    if (i < 0) return 0;
    secure_wipe(&g_pr[i], sizeof g_pr[i]);
    int left = 0; for (int k = 0; k < PR_MAX; k++) left |= g_pr[k].kind;
    if (!left) g_pr_state = 0;
    return 1;
}

/* [0,"<64 hex>",<1 to 10 digits>,22242,[[ ... ]],""] and nothing else. The fixed start means the kind cannot be
 * moved: everything before it is a number, a key in hex and a time. */
static int press_is_relay_signin(const uint8_t *e, size_t n) {
    static const char KIND[] = ",22242,[[\"", END[] = "\"]],\"\"]";
    size_t p = 0;
    if (n < 100 || memcmp(e, "[0,\"", 4)) return 0;
    for (p = 4; p < 68; p++) if (!((e[p] >= '0' && e[p] <= '9') || (e[p] >= 'a' && e[p] <= 'f'))) return 0;
    if (e[p] != '"' || e[p + 1] != ',') return 0;
    p += 2;
    size_t d = 0; while (p < n && e[p] >= '0' && e[p] <= '9') { p++; d++; }
    if (d < 1 || d > 10 || n < p + sizeof(KIND) - 1 + sizeof(END) - 1) return 0;
    return memcmp(e + p, KIND, sizeof(KIND) - 1) == 0 && memcmp(e + n - (sizeof(END) - 1), END, sizeof(END) - 1) == 0;
}
static int do_press(void) {
    const uint8_t op = g_press_in_valid ? g_press_in[0] : 0, *d = g_press_in + 3;
    const size_t n = g_press_in_valid ? (((size_t)g_press_in[1] << 8) | g_press_in[2]) : 0;
    uint8_t rc = 0;
    press_age();
    if (!g_press_in_valid || n > PRESS_IN_LEN - 3) rc = 0xE1;
    else if (op == 1) {
        int ok = n >= 1 && d[0] >= 1 && d[0] <= PR_MAX && n == 1u + 33u * d[0];
        for (int i = 0; ok && i < d[0]; i++) if (d[1 + 33 * i] < 1 || d[1 + 33 * i] >= PR_KINDS) ok = 0;
        press_drop();                             /* a new ARM ends the last, right or wrong */
        if (!ok) rc = 0xE1;
        else {
            for (int i = 0; i < d[0]; i++) { g_pr[i].kind = d[1 + 33 * i]; memcpy(g_pr[i].item, d + 2 + 33 * i, 32); }
            g_pr_ready = 0; g_pr_up = 0; g_pr_dn = 0; g_pr_t = HAL_GetTick();
            __DSB();
            g_pr_state = 1;                       /* last: SysTick may look from here on */
        }
    } else if (op == 2) { if (n) rc = 0xE1; }
    else if (op == 3) { if (n) rc = 0xE1; else press_drop(); }
    else if (op == 4) {
        uint8_t want[32] = {0}; want[0] = 1;
        if (n != 1 || d[0] > 1) rc = 0xE1;
        else if (d[0] == 1 && !press_use(PR_MODE, want)) rc = 0xE2;
        else if (!ks_nfree_store(d[0])) { rc = 0xE3; g_pr_free = 0; }   /* not written: ask every time */
        else g_pr_free = d[0];
    } else if (op == 5) {
        if (!press_is_relay_signin(d, n)) rc = 0xE4;
        else { sha256(d, n, g_pr_relay); g_pr_relay_t = HAL_GetTick(); g_pr_relay_on = 1; }
    } else rc = 0xE1;
    memset(g_sig_out, 0, 64);
    g_sig_out[0] = 'P'; g_sig_out[1] = 'R'; g_sig_out[2] = 'E'; g_sig_out[3] = 'S'; g_sig_out[4] = 1;
    g_sig_out[5] = rc; g_sig_out[6] = g_pr_state;
    for (int i = 0; i < PR_MAX; i++) g_sig_out[7] = (uint8_t)(g_sig_out[7] + (g_pr[i].kind != 0));
    g_sig_out[8] = g_pr_miss; memcpy(g_sig_out + 9, g_pr_missed, 32);
    g_sig_out[41] = g_pr_free; g_sig_out[42] = (uint8_t)press_down();
    g_pr_miss = 0; memset(g_pr_missed, 0, 32);
    secure_wipe(g_press_in, sizeof g_press_in); g_press_in_valid = 0;
    return 0;
}
#endif
