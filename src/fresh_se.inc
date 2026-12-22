// =============================================================================
// fresh_se.inc - the latest-copy table's SE051 object (issue #87, 17 Dec 2026)
// =============================================================================
// Included INSIDE namespace favilla in se_signer.cpp, after mode_pcr.inc (it
// needs MODE_CONST_SPENT, modeExt, g_mode_btc and the anonymous helpers).
// The table's logic is src/fresh_table.h; this file only moves its bytes.
//
// SE_OBJ_FRESH (0x2000003F + gen) is a BinaryFile of FT_SIZE bytes. Policy:
//   anyone: READ | WRITE, but only while MODE_PCR == SPENT
//   RECOVER: DELETE (the G0's WIPEALL)
// SPENT = SHA256(BTC || "FAVILLA-MODE-SPENT"). BTC is only ever minted by the
// G0 with its secret S, and every seed use burns BTC to SPENT before any result
// is released, so SPENT is the latch's value for the rest of a Bitcoin life and
// can never be reached in a Nostr life (NOSTR is a different branch of the
// extend-only chain, and only the G0's physical-boot reset leaves it).
// So a Nostr life can neither read nor write the table, and nobody can delete
// it but the recovery wipe.
//
// A missing object has no policy to refuse a create. So the object is made at
// onboarding, in the same fresh generation as the PIN objects, and its id is in
// the generation's base list: an object planted at that id beforehand makes
// onboarding skip the whole generation. A KEY onboarded before 17 Dec 2026 has
// none; it is created in its first Bitcoin life after the update (logged as a
// migration). Re-onboarding gives such a KEY the full guarantee.
// =============================================================================

static bool freshSpentValue(uint8_t out[32]) {
  if (!g_mode_vals_valid) modeComputeValues();
  if (ftZero(g_mode_btc, 32)) return false;
  modeExt(g_mode_btc, MODE_CONST_SPENT, out);
  return true;
}

bool se_fresh_exists() { return g_ready && se_object_exists(SE_OBJ_FRESH); }

// Create the object (anonymous create, with its policy and the table header).
bool se_fresh_create(const char* why) {
  if (!g_ready) return false;
  if (se_object_exists(SE_OBJ_FRESH)) return true;
  uint8_t spent[32];
  if (!freshSpentValue(spent)) { Serial.println("[fresh] create refused: BTC value unknown"); return false; }
  uint8_t policy[96]; size_t pp = 0;
  pp = buildPolicyEntryPcr(policy, pp, sizeof(policy), 0x00000000UL,
                           POLICY_OBJ_ALLOW_READ | POLICY_OBJ_ALLOW_WRITE, SE_OBJ_PCR_MODE, spent);
  pp = buildPolicyEntry(policy, pp, sizeof(policy), SE_AUTH_OBJ_RECOVER, POLICY_OBJ_ALLOW_DELETE);
  uint8_t hdr[FT_HDR] = { 'F', 'V', 'F', 'T', FT_VERSION, 0, 0, 0 };
  uint8_t id[4] = { (uint8_t)(SE_OBJ_FRESH >> 24), (uint8_t)(SE_OBJ_FRESH >> 16),
                    (uint8_t)(SE_OBJ_FRESH >> 8),  (uint8_t) SE_OBJ_FRESH };
  uint8_t size[2] = { (uint8_t)(FT_SIZE >> 8), (uint8_t)FT_SIZE };
  uint8_t payload[200]; size_t p = 0;
  p = appendTLV(payload, p, sizeof(payload), TAG_POLICY, policy, pp);
  p = appendTLV(payload, p, sizeof(payload), TAG_1, id, 4);
  p = appendTLV(payload, p, sizeof(payload), TAG_3, size, 2);
  p = appendTLV(payload, p, sizeof(payload), TAG_4, hdr, sizeof hdr);
  uint8_t apdu[240];
  size_t apduLen = buildAPDU(apdu, sizeof(apdu), 0x80, INS_WRITE, P1_BINARY, P2_DEFAULT, payload, p, false);
  uint8_t resp[16];
  int n = sendAPDU(apdu, apduLen, resp, sizeof(resp));
  bool ok = checkSW(resp, n, "WriteBinary(create FRESH)");
  Serial.printf("[fresh] latest-copy table 0x%08lX created (%s): %s\n", (unsigned long)SE_OBJ_FRESH, why, ok ? "ok" : "FAILED");
  return ok;
}

// Read the whole table (FT_SIZE bytes) in chunks. Anonymous: the SE refuses it
// unless MODE_PCR reads SPENT.
bool se_fresh_read(uint8_t* out) {
  if (!g_ready) return false;
  uint8_t id[4] = { (uint8_t)(SE_OBJ_FRESH >> 24), (uint8_t)(SE_OBJ_FRESH >> 16),
                    (uint8_t)(SE_OBJ_FRESH >> 8),  (uint8_t) SE_OBJ_FRESH };
  const uint32_t CH = 200;
  for (uint32_t off = 0; off < FT_SIZE; off += CH) {
    uint32_t len = FT_SIZE - off < CH ? FT_SIZE - off : CH;
    uint8_t o[2] = { (uint8_t)(off >> 8), (uint8_t)off }, l[2] = { (uint8_t)(len >> 8), (uint8_t)len };
    uint8_t payload[24]; size_t p = 0;
    p = appendTLV(payload, p, sizeof(payload), TAG_1, id, 4);
    p = appendTLV(payload, p, sizeof(payload), TAG_2, o, 2);
    p = appendTLV(payload, p, sizeof(payload), TAG_3, l, 2);
    uint8_t apdu[40];
    size_t apduLen = buildAPDU(apdu, sizeof(apdu), 0x80, INS_READ, P1_DEFAULT, P2_DEFAULT, payload, p, true);
    uint8_t resp[CH + 16];
    int n = sendAPDU(apdu, apduLen, resp, sizeof(resp));
    if (!checkSW(resp, n, "ReadObject(FRESH)")) return false;
    size_t bodyLen = (size_t)n - 2, at = 0;
    if (bodyLen < 2 || resp[0] != TAG_1) return false;
    int got = parseTLVLength(resp, bodyLen, &at);
    if (got != (int)len || at + len > bodyLen) return false;
    memcpy(out + off, resp + at, len);
  }
  return true;
}

// Write n bytes at off (one slot or the header: always under one APDU).
bool se_fresh_write(uint32_t off, const uint8_t* d, uint32_t n) {
  if (!g_ready || n > 64 || off + n > FT_SIZE) return false;
  uint8_t id[4] = { (uint8_t)(SE_OBJ_FRESH >> 24), (uint8_t)(SE_OBJ_FRESH >> 16),
                    (uint8_t)(SE_OBJ_FRESH >> 8),  (uint8_t) SE_OBJ_FRESH };
  uint8_t o[2] = { (uint8_t)(off >> 8), (uint8_t)off };
  uint8_t payload[96]; size_t p = 0;
  p = appendTLV(payload, p, sizeof(payload), TAG_1, id, 4);
  p = appendTLV(payload, p, sizeof(payload), TAG_2, o, 2);
  p = appendTLV(payload, p, sizeof(payload), TAG_4, d, n);
  uint8_t apdu[120];
  size_t apduLen = buildAPDU(apdu, sizeof(apdu), 0x80, INS_WRITE, P1_BINARY, P2_DEFAULT, payload, p, false);
  uint8_t resp[16];
  int r = sendAPDU(apdu, apduLen, resp, sizeof(resp));
  return checkSW(resp, r, "WriteBinary(FRESH slot)");
}

// Bench check (serial "fresh test"): run in a NOSTR life, the SE must refuse
// both a read and a write; in a Bitcoin life (latch SPENT) both must work.
// Prints the SWs. Changes nothing (the write rewrites the header as it is).
void se_fresh_bench_check() {
  Serial.println("========== [fresh] bench check ==========");
  Serial.printf("[fresh] object 0x%08lX %s\n", (unsigned long)SE_OBJ_FRESH, se_fresh_exists() ? "exists" : "ABSENT");
  static uint8_t img[FT_SIZE];
  bool rd = se_fresh_read(img);
  Serial.printf("[fresh] read: %s%s\n", rd ? "ALLOWED" : "refused", rd ? (ftValid(img) ? " (header ok)" : " (no header)") : "");
  bool wr = rd && se_fresh_write(0, img, FT_HDR);
  Serial.printf("[fresh] write: %s\n", rd ? (wr ? "ALLOWED" : "refused") : "not tried (read refused)");
  if (rd) {
    int used = 0; for (int i = 0; i < FT_SLOTS; i++) if (ftSeq(ftSlotC(img, i))) used++;
    Serial.printf("[fresh] %d of %d slots in use\n", used, FT_SLOTS);
  }
  Serial.println("[fresh] expected: NOSTR life = read refused; Bitcoin life = read and write ALLOWED");
  Serial.println("==========================================");
}
