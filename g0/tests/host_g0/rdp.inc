/* S9 (v25, 25 Nov 2026): the readout lock across power cycles, through the
 * real bus. The VAULT RDPLOCK gate (PIN check, PASSKEY life, master read) is
 * covered by tests/host_vault.c section 17; here the lock is written with the
 * firmware's own rdp_lock() and the test watches when it takes hold. */
static int rdp_state(uint8_t *now, uint8_t *next) {
    uint8_t q[32] = {0}; memcpy(q, "FAVILLA-RDP-v1", 14); q[16] = 0;
    hreset(); hw(G0_REG_HASH_IN, q, 32);
    if (hcmd(G0_CMD_RDP) != G0_ST_SIG_READY || memcmp(g_sig_out, "RDPL", 4) || g_sig_out[5]) return 0;
    *now = g_sig_out[6]; *next = g_sig_out[7]; return 1;
}
static void s9_rdp(void) {
    printf("S9 readout lock (v25): written now, in force from the next power-on\n");
    setup_user();
    uint8_t now = 0, next = 0;
    g0_power_on(1);
    CHECK(rdp_state(&now, &next) && now == 0xAA && next == 0xAA, "a dev unit: level 0 now and next");
    { uint8_t q[32] = {0}; memcpy(q, "FAVILLA-RDP-v1", 14); q[16] = 1;
      hreset(); hw(G0_REG_HASH_IN, q, 32);
      CHECK(hcmd(G0_CMD_RDP) == G0_ST_SIG_READY && g_sig_out[5] == 0 && g_sig_out[9] == 0x40, "IMAGE over the bus: hashed, length reported"); }
    { uint8_t q[32] = {0}; memcpy(q, "FAVILLA-RDP-v1", 14); q[16] = 2;   /* an old LOCK op: never a lock over this command */
      hreset(); hw(G0_REG_HASH_IN, q, 32); hcmd(G0_CMD_RDP);
      CHECK(g_sig_out[5] == RDP_E_REQ && fake_ob_writes == 0, "RDP command op 2: refused, nothing written"); }
    CHECK(rdp_lock(1) == 0 && rdp_state(&now, &next) && now == 0xAA && next == 0xBB, "level 1 written: now 0, next 1");
    CHECK(g_rdp_boot == 0xAA, "SELFTEST byte 26 (the boot snapshot) still reads level 0 this power-on");
    g0_power_on(1);
    CHECK(rdp_state(&now, &next) && now == 0xBB && next == 0xBB && g_rdp_boot == 0xBB, "after a power cycle: level 1 now");
    CHECK(rdp_lock(1) == RDP_E_LEVEL && rdp_lock(2) == 0 && rdp_state(&now, &next) && now == 0xBB && next == 0xCC, "1 -> 2 written, 1 again refused");
    g0_power_on(1);
    CHECK(rdp_state(&now, &next) && now == 0xCC && g_rdp_boot == 0xCC, "after a power cycle: level 2 now");
    CHECK(rdp_lock(1) == RDP_E_LEVEL && rdp_lock(2) == RDP_E_LEVEL && (fake_ob_optr & 0xFF) == 0xCC, "nothing lowers it");
    fake_ob_optr = 0xFFFFFEAAu; fake_ob_writes = 0; g0_power_on(1);   /* back to a dev unit for the scenarios after this one */
}
