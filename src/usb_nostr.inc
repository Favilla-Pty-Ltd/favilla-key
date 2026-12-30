// usb_nostr.inc: Nostr for websites over USB (11jl, 30 Dec 2026, issue #185). Part of
// passkey_life.inc, after ble_app.inc. The browser extension gives a page window.nostr
// (NIP-07); each website is one NIP-46 app of this KEY with its own client key, let in with
// ENTER (newAppAsk) and kept in the same list as the phone's apps. A request takes the same
// road as one the phone brings over Bluetooth (btbSubmit, btbPump, processNip46Request), so
// the rules, the approval page and the signer are the same: there is no second signing path.
// In the NOSTR Bluetooth life it runs beside the phone, on the app channel's task (11jm); in
// the USB life (Bluetooth turned off) on the channel's own. cg's lock is held; chan_key.h has checked the browser, the mac
// and the counter. The commands are in chan_proto.h.
namespace un {
constexpr size_t PART = chan::MSG_MAX - (1 + chan::ID + 4 + chan::MAC) - 2;   // of a reply, after [total]
constexpr size_t EVENT_MAX = 32768;                                           // as the phone's NIP46
constexpr size_t OUT_MAX = 40000;
static uint8_t* g_in = nullptr; static size_t g_inWant = 0, g_inHave = 0; static int g_inCi = -1;
static uint8_t* g_out = nullptr; static size_t g_outN = 0; static int g_outCi = -1;

static void answer(int ci, uint8_t rsp, uint32_t ctr, const uint8_t* body, size_t bl){
  static uint8_t m[chan::MSG_MAX];   // one task, under cg's lock
  const chan::Client& c = cg::g_key.cl[ci];
  const size_t n = chan::buildRsp(chanc_hmac, c.k, rsp, c.id, ctr, body, bl, m, sizeof m);
  if(n) vchan::sendMsg(m, n);
}
static void ack(int ci, uint32_t ctr, uint8_t st){ answer(ci, chan::R_ACK, ctr, &st, 1); }

static void info(int ci, const chan::Req& r){
  uint8_t b[34] = { chan::S_BAD_REQUEST };
  uint64_t t = 0; if(r.bodyLen == 8) for(int i = 0; i < 8; i++) t = (t << 8) | r.body[i];
  if(t <= 1700000000ull || t >= 4102444800ull){ answer(ci, chan::R_NOSTR_INFO, r.ctr, b, 1); return; }
  const int64_t now = (int64_t)time(nullptr), d = (int64_t)t - now;
  if(now < 1700000000 || d > 2 || d < -2){ struct timeval tv = { (time_t)t, 0 }; settimeofday(&tv, nullptr); LOG_BOOT("[USB] the KEY's clock set from the browser\n"); }
  if(!wallet.exists || !wallet.unlocked){ b[0] = chan::S_LOCKED; answer(ci, chan::R_NOSTR_INFO, r.ctr, b, 1); return; }
  b[0] = chan::S_OK; memcpy(b + 1, wallet.pub, 32); b[33] = ag::mintRoom(nullptr) ? 1 : 0;
  answer(ci, chan::R_NOSTR_INFO, r.ctr, b, sizeof b);
}
static void accept(int ci, const chan::Req& r){
  char nm[chan::MINT_NAME_MAX + 1], sec[chan::ACCEPT_SECRET_MAX + 1], h[65]; uint8_t client[32], st = chan::S_BAD_REQUEST;
  if(!wallet.unlocked) st = chan::S_LOCKED;
  else if(chan::parseAccept(r.body, r.bodyLen, nm, client, sec)){
    toHex(client, 32, h);
    if(!bpClientIsMaster(h)) btbUsbClient(h);   // its answer comes this way
    if(!bpClientIsMaster(h)) st = ag::mintRoom(h) ? ag::mintStart(ag::MINT_USB - ci, nm, client, sec) : (uint8_t)chan::S_FULL;
  }
  mbedtls_platform_zeroize(sec, sizeof sec);
  ack(ci, r.ctr, st);
}
static void result(int ci, const chan::Req& r){
  uint8_t b[65]; size_t n = ag::mintCollect(ag::MINT_USB - ci, b);
  if(b[0] == chan::FOLD_DONE) n = 33;   // the bunker key; a website's request has no link secret
  answer(ci, chan::R_BUNKER_MINT, r.ctr, b, n);
  if(b[0] != chan::FOLD_ASKING) LOG_BOOT("[USB] new website, result to the browser: %s\n", ag::mintWord(b[0]));
  mbedtls_platform_zeroize(b, sizeof b);
}
static void revoke(int ci, const chan::Req& r){
  if(r.bodyLen != 32){ ack(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(!wallet.unlocked){ ack(ci, r.ctr, chan::S_LOCKED); return; }
  char h[65]; toHex(r.body, 32, h);
  const bool ok = bpRevokeSlaveByPubkey(h);
  LOG_BOOT("[USB] the browser removes site %.12s: %s\n", h, ok ? "done" : "not paired");
  ack(ci, r.ctr, ok ? chan::S_OK : chan::S_NO_MATCH);
}
// Whose request it is: the event's "pubkey", so its reply is kept for the cable (btbUsbClient).
static bool client(const char* ev, size_t n){
  static const char K[] = "\"pubkey\":\"";
  for(size_t i = 0; i + sizeof K - 1 + 64 <= n; i++) if(!memcmp(ev + i, K, sizeof K - 1)){ char h[65]; memcpy(h, ev + i + sizeof K - 1, 64); h[64] = 0; btbUsbClient(h); return true; }
  return false;
}
static void event(int ci, const chan::Req& r){
  if(!btbOn()){ ack(ci, r.ctr, chan::S_LOCKED); return; }
  if(!g_in) g_in = (uint8_t*)heap_caps_malloc(EVENT_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!g_in){ ack(ci, r.ctr, chan::S_BUSY); return; }
  size_t off, total, n; const uint8_t* part;
  if(!chan::parsePart(r.body, r.bodyLen, &off, &total, &part, &n) || total > EVENT_MAX){ g_inWant = 0; ack(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(off == 0){ g_inCi = ci; g_inWant = total; g_inHave = 0; }
  if(g_inCi != ci || !g_inWant || total != g_inWant || off != g_inHave){ g_inWant = 0; ack(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  memcpy(g_in + off, part, n); g_inHave += n;
  if(g_inHave < g_inWant){ ack(ci, r.ctr, chan::S_OK); return; }
  uint8_t st = chan::S_OK; const size_t whole = g_inWant; g_inWant = 0;
  if(g_in[0] != '{') st = chan::S_BAD_REQUEST;
  else if(!client((const char*)g_in, whole)) st = chan::S_BAD_REQUEST;
  else if(pendingApproval || currentState == ST_APPROVAL) st = chan::S_BUSY;   // as nip46Request: kept by the browser for later
  else if(!btbSubmit(g_in, whole)) st = chan::S_BUSY;
  if(st) LOG_BOOT("[USB] request from a website refused: %s\n", st == chan::S_BUSY ? "busy" : "not an event");
  ack(ci, r.ctr, st);
}
static void poll(int ci, const chan::Req& r){
  if(r.bodyLen != 2){ ack(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  if(!btbOn()){ ack(ci, r.ctr, chan::S_LOCKED); return; }
  const size_t off = chan::rd16le(r.body);
  if(!g_out) g_out = (uint8_t*)heap_caps_malloc(OUT_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if(!g_out){ ack(ci, r.ctr, chan::S_BUSY); return; }
  if(off == 0){ char* taken[8]; g_outN = btbBuild(g_out, OUT_MAX, taken, true); btbCommit(taken); g_outCi = ci; }   // held here from now on
  if(g_outCi != ci || off > g_outN){ ack(ci, r.ctr, chan::S_BAD_REQUEST); return; }
  uint8_t b[2 + PART]; const size_t n = g_outN - off < PART ? g_outN - off : PART;
  b[0] = (uint8_t)g_outN; b[1] = (uint8_t)(g_outN >> 8); memcpy(b + 2, g_out + off, n);
  answer(ci, chan::R_NIP46, r.ctr, b, 2 + n);
}
static void onReq(int ci, const chan::Req& r){
  if(!nostrCarried()){ ack(ci, r.ctr, chan::S_NOT_HERE); return; }
  switch(r.cmd){
    case chan::C_NOSTR_INFO: info(ci, r); break;
    case chan::C_BUNKER_ACCEPT: accept(ci, r); break;
    case chan::C_BUNKER_MINT_RESULT: result(ci, r); break;
    case chan::C_BUNKER_REVOKE: revoke(ci, r); break;
    case chan::C_NIP46: event(ci, r); break;
    case chan::C_NIP46_POLL: poll(ci, r); break;
    default: ack(ci, r.ctr, chan::S_BAD_REQUEST);
  }
}
struct Reg { Reg(){ cg::g_nostrHook = onReq; } };
static Reg s_reg;
}  // namespace un
