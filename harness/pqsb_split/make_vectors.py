"""Writes vectors.json: one vault spend at level 64, end to end, for the apps' tests (both apps use the same file).

python3 make_vectors.py HOST_PQV VERIFIER REQ_V2
From the BIP-39 test mnemonic ("abandon" x 11, "about"; public, never fund it), lock 7. Deterministic: the same
files every run (the search order is fixed and the co-signature uses RFC 6979)."""
import hashlib, json, os, subprocess, sys, tempfile
import phone
HOST, VERIFY, REQV2 = sys.argv[1], sys.argv[2], sys.argv[3]
SEED = ('5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'
        '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4')
T = tempfile.mkdtemp()
subprocess.run([HOST, 'export', SEED, '7', '64', T + '/lock.bin'], check=True)
lock = phone.PublicLock(open(T + '/lock.bin', 'rb').read())
dep = phone.deposit(lock.spk(), 100_000, 1, b'favilla pqv vector funding')   # the vault is output 1
prev = phone.txid_of(dep)
outs = [(60_000, b'\x00\x14' + hashlib.sha256(b'pay').digest()[:20]), (38_940, b'\x00\x14' + hashlib.sha256(b'change').digest()[:20])]
sp = phone.Spend(lock, prev, 1, 100_000, outs)
sol, tries = sp.search()
req = sp.request(sol)
req2 = sp.request(sol, dep)                              # what the app sends (audit F1): the deposit attached
open(T + '/v2.bin', 'wb').write(req2)
r = subprocess.run([REQV2, T + '/v2.bin', T + '/req.bin'], capture_output=True, text=True)
assert 'result 0' in r.stdout and open(T + '/req.bin', 'rb').read() == req, r.stdout
open(T + '/rec.bin', 'wb').write(b'')
r = subprocess.run([HOST, 'spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin'], capture_output=True, text=True)
assert 'result 0' in r.stdout, r.stdout
ans = open(T + '/ans.bin', 'rb').read()
tx, items = sp.transaction(ans)
v = subprocess.run([VERIFY], input=f'{lock.spk().hex()} 100000 {tx.hex()}\n', capture_output=True, text=True).stdout.strip()
assert v == 'ok', v
z = sp.digests()
out = {
    'about': 'Quantum-safe vault (PQSB split), one spend at level 64 from the BIP-39 test mnemonic, lock 7. '
             'Public test data: never fund it. Formats: g0/src/pqv.h. Design: docs/PQSB_SPLIT.md.',
    'level': 64, 'lock_number': 7,
    'fvpl_hex': open(T + '/lock.bin', 'rb').read().hex(),
    'script_hex': lock.script.hex(), 'program_hex': lock.program.hex(),
    'address': None,
    'script_code_offsets': lock.codes,
    'funding': {'txid_internal_hex': prev.hex(), 'txid_hex': prev[::-1].hex(), 'vout': 1, 'amount': 100_000,
                'tx_hex': dep.hex()},
    'outputs': [{'value': v_, 'spk_hex': s_.hex()} for v_, s_ in outs],
    'sequence': sp.seq, 'locktime': sp.locktime, 'search_tries': tries,
    'digests_hex': ['%064x' % x for x in z],
    'solution': [{'entry': j, 'sign': e} for j, e in sol],
    'fvps_hex': req2.hex(),
    'fvps_v1_hex': req.hex(),
    'record_sha256_hex': hashlib.sha256(req).hexdigest(),
    'fvpw_hex': ans.hex(),
    'witness_hex': [x.hex() for x in items],
    'tx_hex': tx.hex(),
    'checked_by': "Bitcoin Core 26.0's consensus library (harness/pqsb_split/verify), every rule before taproot",
}
from embit import bech32
out['address'] = bech32.encode('bc', 0, lock.program)
json.dump(out, open('vectors.json', 'w'), indent=1)
print('vectors.json:', len(json.dumps(out)), 'bytes;', tries, 'tries; address', out['address'])
