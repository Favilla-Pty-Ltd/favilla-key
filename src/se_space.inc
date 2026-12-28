// se_space.inc - room in the SE051 (25 Dec 2026). Included by se_signer.cpp, in namespace favilla.
//
// Found on the bench: a KEY on its 34th setup answered 6A84 (not enough memory) to
// WriteUserID for the third PIN, long before the 63 setups SE_GEN_MAX allows. The G0's
// WIPEALL works from a fixed list, and two later objects are not on it: the DM key
// (0x3E, 26 Nov) and the latest-copy table (0x3F, 17 Dec, 1,800 bytes). Both give DELETE
// to that wallet's recovery object, which WIPEALL deletes last, so after a wipe nothing
// was left that could remove them and every setup kept about 2 KB for good.
//
// The way back: the recovery object's id is free once a wallet is wiped, and the SE goes
// by id. For a DEAD generation only, make a small auth object there, open a session as it,
// delete the two leftovers, then delete it too. The PIN objects stay, as ruled (v5.1): they
// name no one but themselves, and they mark the generation as used.
//
// Never on a live wallet: the G0 has to answer "no keys", and no key object of that
// generation may be left. The value below is fixed and public on purpose, so a clean-up cut
// short by a power loss can be picked up again; it guards nothing (anyone can make this
// object on a wiped generation, and all it can do there is delete these two leftovers).
static const uint8_t SPACE_CRED[8] = { 'F','V','R','E','C','L','M','1' };

int se_space_free() {   // bytes free for objects; the SE reports 32,767 at most; -1 = no answer
  if (!g_ready) return -1;
  uint8_t t = 0x01;   // persistent memory
  uint8_t pl[8]; size_t p = appendTLV(pl, 0, sizeof(pl), TAG_1, &t, 1);
  uint8_t apdu[24]; size_t al = buildAPDU(apdu, sizeof(apdu), 0x80, INS_MGMT, P1_DEFAULT, 0x22 /* GetFreeMemory */, pl, p, true);
  uint8_t r[32]; int n = sendAPDU(apdu, al, r, sizeof(r));
  if (!checkSW(r, n, "GetFreeMemory") || n < 4 || r[0] != TAG_1) return -1;
  size_t off = 0; const int len = parseTLVLength(r, (size_t)n - 2, &off);
  if (len == 2 && off + 2 <= (size_t)n - 2) return ((int)r[off] << 8) | r[off + 1];
  if (len == 4 && off + 4 <= (size_t)n - 2) return (int)(((uint32_t)r[off] << 24) | ((uint32_t)r[off + 1] << 16) | ((uint32_t)r[off + 2] << 8) | r[off + 3]);
  return -1;
}

// One generation. Returns how many leftovers it deleted, or -1 if some are still there.
static int spaceReclaimGen(uint8_t g) {
  const uint32_t left[2] = { genId(0x2000003Fu, g), genId(0x2000003Eu, g) };
  const uint32_t cred = genId(0x20000035u, g);
  bool has[2]; for (int i = 0; i < 2; i++) has[i] = se_object_exists(left[i]);
  if (!has[0] && !has[1]) return 0;
  // Everything that holds or guards a secret must be gone first.
  static const uint32_t secrets[] = { 0x20000002u, 0x20000003u, 0x20000020u, 0x20000022u, 0x20000033u,
                                      0x20000036u, 0x20000037u, 0x20000038u, 0x20000039u, 0x2000003Au, 0x2000003Bu };
  for (uint32_t s : secrets) if (se_object_exists(genId(s, g))) {
    Serial.printf("[SPACE] generation %u: 0x%08lX is still there, its wipe did not finish - left alone\n", g, (unsigned long)genId(s, g));
    return -1;
  }
  if (!se_object_exists(cred)) {
    uint8_t policy[16]; size_t pp = buildPolicyEntry(policy, 0, sizeof(policy), cred, POLICY_OBJ_ALLOW_WRITE | POLICY_OBJ_ALLOW_DELETE);
    if (!writeUserIDWithPolicy(cred, SPACE_CRED, sizeof SPACE_CRED, 0, policy, pp)) return -1;
  }
  uint8_t sid[8];
  if (!createSession(cred, sid)) return -1;
  if (!verifySessionUserID(sid, SPACE_CRED, sizeof SPACE_CRED)) {   // a real recovery object: that wipe did not finish
    closeSessionInternal(sid);
    Serial.printf("[SPACE] generation %u: its recovery object is not ours - left alone\n", g);
    return -1;
  }
  int gone = 0; bool all = true;
  for (int i = 0; i < 2; i++) if (has[i]) { if (deleteInSession(sid, left[i])) gone++; else all = false; }
  if (!deleteInSession(sid, cred)) { closeSessionInternal(sid); all = false; }   // deleting it ends the session
  return all ? gone : -1;
}

// Clean up behind wiped wallets: one generation, or all of them up to `last` (g = 0).
void se_space_reclaim(uint8_t g, uint8_t last) {
  if (!g_ready || g_pin_session_open) return;
  if (g0_peek_generation() != 0xFF) { Serial.println("[SPACE] the signer holds a wallet, or gave no answer - nothing cleaned"); return; }
  const int before = se_space_free();
  int gone = 0, kept = 0;
  for (uint8_t i = g ? g : 1; i <= (g ? g : last); i++) {
    esp_task_wdt_reset();
    const int n = spaceReclaimGen(i);
    if (n < 0) kept++; else gone += n;
  }
  Serial.printf("[SPACE] clean-up: %d leftover(s) deleted, %d generation(s) not cleaned | free %d -> %d bytes%s\n",
                gone, kept, before, se_space_free(), before == 0x7FFF ? " (the SE reports 32767 at most)" : "");
}
