#!/usr/bin/env python3
"""Do the signer's tests notice when a safety rule is missing? Breaks the source in one place at a time, in a
copy, and runs the tests until one fails. A rule that no test notices is printed as MISSED and fails the run.
  python3 tests/break_it.py            all of them (about 25 minutes)
  python3 tests/break_it.py 3 6        numbers 3 to 5 only
Run from g0/. First run, 25 Dec 2026: six were missed; tests/host_g0/bus.inc was written for them.
When a rule is added to the signer, add its line here."""
import os, shutil, subprocess, sys, tempfile
S = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
M = [  # file, the rule, what to put in its place, what that would allow
('src/signer/dispatch.inc','return g_door == DOOR_BTC;                 /* Bitcoin side','return 1;                 /* Bitcoin side','Bitcoin signing in any door'),
('src/signer/dispatch.inc','        return g_door == DOOR_PASSKEY;\n','        return 1;\n','passkeys and vault in any door'),
('src/signer/dispatch.inc','    else                       { g_sesdiag[5] = 0xEE; }','    else                       { g_door = want; }','a second door replaces the first'),
('src/signer/i2c.inc','if (plen == KEYS_LEN && accepting())','if (plen <= KEYS_LEN && accepting())','a short key write is accepted'),
('src/signer/i2c.inc','    default: break;   /* write-only or unknown registers read as 0x00 (invariant 3) */','    default: if (s_tx_idx < 32) src = &g_kg0[s_tx_idx]; break;','unknown registers read K_G0'),
('src/signer/keys.inc','    if (g_keys_valid) return -1;\n','','SETKEYS over live keys'),
('src/signer/keys.inc','    if (g_wiped_life) return -1;\n','','SETKEYS after a wipe in the same power-on'),
('src/signer/seed.inc','if (memcmp(cur, btc, 32) != 0) { step = 9; rc = -104; goto close; }','','the seed opens with no Bitcoin latch'),
('src/signer/seed.inc','if (ss_present() || !g_seal_window) return -1;\n    memcpy(g_sig_out, g_seed_in','memcpy(g_sig_out, g_seed_in','a seed sealed at any time'),
('src/signer/latch.inc','if (cls >= 5 && cls <= 7) { step = 0xEC; rc = 0; goto close; }','if (cls >= 5 && cls <= 7) cls = 2;','the latch opens with no PIN session'),
('src/signer/latch.inc','if (!*arm) { step = 0xEE; rc = 0; goto close; }','','the once-per-power-on latch open, repeated'),
('src/signer/nostr.inc','if (memcmp(h2, g_ae.h, 32) != 0) { code = 0xD8; goto out; }','','a finish value that does not match the commitment'),
('src/signer/nostr.inc','secp256k1_schnorrsig_verify(g_ctx, sig, g_ae.msg, 32, &g_true_pk)','1','a Nostr signature released unchecked'),
('src/signer/pins.inc','if (t >= (int)PL_MAX)  { g_sig_out[5] = 0xE2; return 0; }','','no limit on PIN tries'),
('src/signer/pins.inc','    if (x) return 0;\n','','a wrong PIN accepted by the door check'),
('src/signer/wipe.inc','    if (rc) { scp03_wipe(&s); return 0; }                 /* cannot prove anything','    if (rc) { scp03_wipe(&s); return 1; }                 /* cannot prove anything','keys forgotten without proof'),
('src/signer/seed.inc','if (g_pass_budget == 0)','if (0)','no limit on passphrase tries'),
('src/pk_glue.inc','if (!pk_ct_eq16(tag, g_pk_in + 17))','if (0)','a passkey used on the wrong site'),
('src/vault_glue.inc','op == VLT_OP_OPEN) { if (n < VLT_OVER + 16 || (n - VLT_OVER) % 16 || in[12] == VLT_KIND_TOTP)','op == VLT_OP_OPEN) { if (n < VLT_OVER + 16 || (n - VLT_OVER) % 16)','a one-time-code secret opened as a password'),
]
T = ['run_host_g0', 'run_antiexfil_cmd', 'run_doors_test', 'run_faultsign_test', 'run_finding34_test', 'run_setkeys_door', 'run_v5_test', 'run_pk_test', 'run_vault_test']
env = dict(os.environ, MBT=os.environ.get('MBT', '/tmp/mbt/src'))
a, b = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) > 2 else (0, len(M))
bad = 0
with tempfile.TemporaryDirectory() as d:
    for f, old, new, what in M[a:b]:
        W = os.path.join(d, 'g0'); shutil.rmtree(W, ignore_errors=True)
        shutil.copytree(S, W, ignore=shutil.ignore_patterns('.pio', 'vendor', 'corpus_*', 'build*'))
        p = os.path.join(W, f); t = open(p, encoding='utf-8').read()
        if old not in t: print('GONE    %s: the rule is not in %s any more, update this list' % (what, f)); bad += 1; continue
        open(p, 'w', encoding='utf-8').write(t.replace(old, new, 1))
        for x in T:
            r = subprocess.run(['bash', 'tests/%s.sh' % x], cwd=W, env=env, capture_output=True, text=True, errors='replace')
            if ': error:' in r.stdout + r.stderr: print('BROKEN  %s: the change does not compile' % what, flush=True); bad += 1; break
            if r.returncode: print('caught  %s (%s)' % (what, x), flush=True); break
        else: print('MISSED  %s' % what, flush=True); bad += 1
print('%d tried, %d not caught' % (b - a, bad)); sys.exit(bad != 0)
