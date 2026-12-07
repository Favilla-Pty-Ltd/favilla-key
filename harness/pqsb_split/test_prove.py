"""prove.py against the vector: all pass, and each kind of tampering fails (run by run.sh)."""
import contextlib, io, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prove, phone
V = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vectors.json')))
tx, dep, fvpl = bytes.fromhex(V['tx_hex']), bytes.fromhex(V['funding']['tx_hex']), bytes.fromhex(V['fvpl_hex'])
fails = 0
def run(t, d, f=fvpl):
    with contextlib.redirect_stdout(io.StringIO()):
        try: return prove.prove(t, d, f)
        except Exception as e: return ['raised ' + type(e).__name__]
def check(ok, what):
    global fails
    print(('  ok   ' if ok else '  FAIL ') + what); fails += not ok
check(run(tx, dep) == [], 'the vector spend: every check passes')
for s in [b'', b'abc', b'x' * 100, bytes(range(256))]:
    check(prove._ripemd160(s) == prove.ripemd160(s), 'our RIPEMD-160 matches the library (%d bytes)' % len(s))
t = bytearray(tx); k = tx.find(bytes.fromhex(V['witness_hex'][3])); t[k + 10] ^= 1
check(len(run(bytes(t), dep)) > 0, 'one flipped bit in an opening: fails')
t = bytearray(tx); k = tx.find(bytes.fromhex(V['witness_hex'][-1])); t[k + 30] ^= 1
check(len(run(bytes(t), dep)) > 0, 'one flipped bit in the script: fails (not the lock)')
d2 = phone.deposit(phone.PublicLock(fvpl).spk(), 99_999, 1, b'favilla pqv vector funding')
check(len(run(tx, d2)) > 0, 'a deposit with another amount: fails (not the coin spent)')
other = bytearray(fvpl); other[76 + 79 * 20 + 3] ^= 1
check(len(run(tx, dep, bytes(other))) > 0, 'an FVPL whose coarse values differ: fails')
print('PROVE PASSED' if not fails else '%d FAILED' % fails); sys.exit(1 if fails else 0)
