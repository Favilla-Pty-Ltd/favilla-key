#!/usr/bin/env python3
"""Writes docs/SIGNER_COMMANDS.md from the signer's source, so the table cannot drift from the code.
The door columns are not typed: the real door_permits() is cut out, compiled and asked about every command.
  python3 g0/tools/command_table.py          write the file
  python3 g0/tools/command_table.py --check  fail if the file is not what the code says (CI)"""
import os, re, subprocess, sys, tempfile
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path.insert(0, os.path.join(R, 'g0', 'tests'))
from signer_src import read
main = read()
inc = lambda n: open(os.path.join(R, 'g0', 'src', n), encoding='utf-8').read()
glue = {n: inc(n) for n in ('pk_glue.inc', 'rdp_glue.inc', 'vault_glue.inc', 'vpub_glue.inc')}
parked_off = inc('signer/parked_off.inc')
every = main + ''.join(glue.values()) + parked_off + inc('press_glue.inc')

WHAT = {  # one line each. A command that is accepted and not listed here stops the script.
 'PROVISION': ('HASH_IN', 'Setup: puts this chip\'s layer on the Nostr key it is given'),
 'ECDH': ('HASH_IN', 'Nostr: shared secret with a public key, for messages. The result goes to the main chip'),
 'PUBKEY': ('', 'Nostr: the public key'),
 'SETKEYS': ('KEYS_IN', 'Setup: stores K_SE, K_G0 and S. Refused while keys are held, once a door is chosen, or after a wipe in the same power-on'),
 'WIPEKEYS': ('', 'Forgets every key. Only once the secure element\'s recovery object is proven gone'),
 'SESSIONTEST': ('', 'Runs the Nostr key fetch and reports how far it got. Releases nothing secret'),
 'MODERESET': ('', 'Resets the mode latch. Once per power-on'),
 'MODEBTC': ('', 'Opens the Bitcoin latch, only if a PIN session armed it'),
 'SEEDSEAL': ('SEED_IN', 'Setup: puts this chip\'s layer on the seed. Setup window only'),
 'DOORKEYS': ('SEED_IN or ENT_IN, PASS_IN', 'Bitcoin: account public keys and the state key. Burns the latch'),
 'SLEEP': ('', 'Low power, secure element on'),
 'DOORNOSTR': ('', 'Chooses the NOSTR door until power is lost'),
 'DOORBTC': ('', 'Chooses the BITCOIN door until power is lost'),
 'DOORPASSKEY': ('', 'Chooses the VAULT door until power is lost'),
 'MODEDOOR': ('', 'Opens the latch for the door already chosen'),
 'PKSIGN': ('PK_IN, PKM_IN', 'Passkeys: makes a passkey or signs with one (P-256). One command'),
 'PKSCRUB': ('', 'Clears the old passkey scratch object in the secure element'),
 'PKMASTER': ('HASH_IN', 'Setup: puts this chip\'s layer on the passkey master. Setup window only, once'),
 'UVSET': ('HASH_IN', 'User verification: sets the reference'),
 'UVCHECK': ('HASH_IN', 'User verification: checks it, and refills the signing budget'),
 'UVCLEAR': ('', 'User verification: forgets the reference'),
 'PINKEY': ('HASH_IN', 'Turns a typed PIN into the stand-in the secure element stores. The try is logged first'),
 'PINFORGET': ('', 'Forgets the door secrets (lock, sleep)'),
 'PINCHECK': ('HASH_IN, PKM_IN', 'Checks the VAULT PIN against this chip\'s own layer'),
 'RDP': ('HASH_IN', 'Readout lock state, and the hash of the running firmware'),
 'VAULT': ('VAULT_IN, PKM_IN', 'Password and passkey records. See the operations below'),
 'ENTSEAL': ('ENT_IN', 'Setup: puts this chip\'s layer on the entropy of a passphrase wallet. Setup window only'),
 'WIPEALL': ('', 'Recovery wipe: deletes a fixed list of objects in the secure element'),
 'SLEEPDEEP': ('', 'Low power, secure element off'),
 'SEEDSTORE': ('STORE_IN', 'Setup: stores the wrapped seed, once'),
 'SEEDGET': ('', 'The wrapped seed, still encrypted'),
 'DOOR1LOCK': ('', 'Locks the Nostr key in the secure element until the PIN is entered'),
 'SIGN_INIT': ('AE_IN', 'Nostr: starts a signature. Answers with the nonce point'),
 'AE_FINISH': ('AE_T', 'Finishes the signature that was started. Runs under the door that started it'),
 'BTCSIGN_INIT': ('BTC_IN, SEED_IN or ENT_IN, AE_IN', 'Bitcoin: starts the signature of one input. Burns the latch'),
 'MSGSIGN_INIT': ('BTC_IN, SEED_IN or ENT_IN, AE_IN', 'Bitcoin: starts the signature of a message. Burns the latch'),
 'RESET': ('', 'Drops what is running and wipes the inputs. Always accepted'),
 'SEPWR_ON': ('', 'Secure element power on. Always accepted'),
 'SEPWR_OFF': ('', 'Secure element power off'),
}
def body(t, a, b='\n}\n'):
    i = t.index(a); return t[i:t.index(b, i) + len(b)]
ids = {n: int(v, 16) for n, v in re.findall(r'#define G0_CMD_(\w+)\s+(0x[0-9A-Fa-f]+)', every)}
cw = body(main, 'static void commit_write(size_t n) {')
cw = re.sub(r'#ifdef (FAV_PQV|U3_UPDATE|FAV_PRESS)\n.*?#endif\n', '', cw, flags=re.S)
accepted = [c for c in dict.fromkeys(re.findall(r'case G0_CMD_(\w+):', cw)) if not c.startswith('EM_')]
missing = [c for c in accepted if c not in WHAT]
extra = [c for c in WHAT if c not in accepted]
if missing or extra: sys.exit('command_table.py: describe %s; no longer accepted: %s' % (missing, extra))
emd = body(parked_off, 'static int em_door_permits(', '\n')
kinds = '\n'.join(re.findall(r'#define AE_KIND_\w+[^\n]*', inc('antiexfil.h')))
c = ('#include <stdint.h>\n#include <stdio.h>\n' + ''.join('#define G0_CMD_%s 0x%02X\n' % kv for kv in ids.items()) +
     '\n'.join(re.findall(r'#define DOOR_(?:UNSET|NOSTR|BTC|PASSKEY)\s+\d', main)) + '\n' + kinds +
     '\nstatic uint8_t g_door; static struct { uint8_t kind, vault; } g_ae;\n' + emd + '\n' +
     body(main, 'static int door_permits(uint8_t cmd) {') +
     'int main(void) { for (int c = 0; c < 256; c++) { printf("%d", c); for (g_door = 0; g_door < 4; g_door++) printf(" %d", door_permits((uint8_t)c)); puts(""); } }\n')
with tempfile.TemporaryDirectory() as d:
    open(d + '/t.c', 'w').write(c)
    subprocess.run(['gcc', '-w', '-o', d + '/t', d + '/t.c'], check=True)
    rows = {int(l.split()[0]): l.split()[1:] for l in subprocess.run([d + '/t'], capture_output=True, text=True, check=True).stdout.splitlines()}
disp = main[main.index('        switch (cmd) {\n        case G0_CMD_SIGN_INIT:'):]
where = {}
for f in sorted(os.listdir(os.path.join(R, 'g0/src/signer'))): where['signer/' + f] = inc('signer/' + f)
where.update(glue)
def handler(n):
    m = re.search(r'case G0_CMD_%s:\s*rc = (\w+)\(' % n, disp)
    fn = m.group(1) if m else {'WIPEKEYS': 'wipekeys_gate', 'PINFORGET': 'psec_forget', 'SLEEP': 'enter_stop_mode', 'SLEEPDEEP': 'enter_stop_mode',
                               'RESET': 'wipe_transient', 'SEPWR_ON': 'se_ena_write', 'SEPWR_OFF': 'se_ena_write'}[n]
    f = [k for k, t in where.items() if re.search(r'^static (?:inline )?\w+ %s\([^;]*\{' % fn, t, re.M)]
    return '`%s` in %s' % (fn, f[0])
o = ['# The signer\'s commands', '',
     'Made from the source by `g0/tools/command_table.py`; CI fails if it is out of date. Do not edit by hand.', '',
     'The main chip writes inputs to registers, writes a command, waits, and reads the output. The door columns come from',
     'running the real `door_permits()`: "none" is a power-on where no door has been chosen yet. A Nostr key command sent',
     'then chooses NOSTR by itself (`door_autocommit`).', '',
     'Emberwill (0x30 to 0x3C) is parked and every one of its commands is refused. Any other value is ignored.', '',
     '| Id | Command | none | NOSTR | BITCOIN | VAULT | Inputs | What it does | Code |', '|---|---|---|---|---|---|---|---|---|']
always = ('RESET', 'SEPWR_ON', 'SEPWR_OFF')
for n in sorted(accepted, key=lambda n: ids[n]):
    d = ['*'] * 4 if n == 'AE_FINISH' else ['yes'] * 4 if n in always else ['yes' if x == '1' else '' for x in rows[ids[n]]]
    o.append('| 0x%02X | %s | %s | %s | %s | %s |' % (ids[n], n, ' | '.join(d), WHAT[n][0], WHAT[n][1], handler(n)))
o += ['', '\\* AE_FINISH is allowed under the door of the signature it finishes.', '', '## VAULT operations', '',
      'All of them need the VAULT door. The first byte of VAULT_IN chooses one.', '', '| Op | Name |', '|---|---|']
o += ['| %s | %s |' % (v, n) for n, v in re.findall(r'#define VLT_OP_(\w+)\s+(\d+)', glue['vault_glue.inc'])]
press = inc('press_glue.inc')
o += ['', '## Only on the STM32U375', '',
      '0x%02X PRESS, any door, input PRESS_IN: no touch, no signature (`press_glue.inc`, rules in `docs/PRESS_RULE.md`).' % ids['PRESS'],
      'The main chip names what a screen is about; the chip samples ENTER on its own pin and then lets each named thing go once.',
      'BTCSIGN_INIT, MSGSIGN_INIT, SIGN_INIT, PKSIGN and the VAULT operations OPEN, TOTP and FOLDER ask it first.']
ret = re.findall(r'#define G0_CMD_(\w+)\s+(0x[0-9A-Fa-f]+)\s+/\* RETIRED ([^*]*?)[:(]', main)
o += ['', '## Retired ids', '', 'Not accepted, no handler, never used again.', '', '| Id | Name |', '|---|---|'] + ['| %s | %s |' % (v, n) for n, v, _ in ret]
t = '\n'.join(o) + '\n'
p = os.path.join(R, 'docs', 'SIGNER_COMMANDS.md')
if '--check' in sys.argv:
    if not os.path.exists(p) or open(p, encoding='utf-8').read() != t: sys.exit('docs/SIGNER_COMMANDS.md is out of date: python3 g0/tools/command_table.py')
    print('signer commands: table matches the code (%d commands)' % len(accepted))
else: open(p, 'w', encoding='utf-8').write(t); print('wrote', len(accepted), 'commands')
