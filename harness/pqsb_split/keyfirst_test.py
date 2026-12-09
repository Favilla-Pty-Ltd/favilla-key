"""The strong option end to end (docs/PQSB_SPLIT.md 13): the KEY first, with change.

The crypto of the open is the real signer (g0/src/pqv.c, through tests/host_pqv) exactly as the search-first flow:
the request carries every output, the OP_RETURN nonce among them, and the KEY reveals the openings for it. What this
test adds is the phone side and the KEY's reference model (phone.ReferenceKey): the approve round (FVPN/FVNR), the
nonce in an OP_RETURN, change into a new vault or to an address, and the open's new checks. Bitcoin Core's consensus
library accepts every spend.

  python3 keyfirst_test.py HOST_PQV VERIFIER
"""
import hashlib, os, struct, subprocess, sys, tempfile, time
import phone

HOST, VERIFY = sys.argv[1], sys.argv[2]
SEED = ('5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'
        '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4')
TMP = tempfile.mkdtemp(prefix='pqvkf_')
fails = 0


def check(ok, what):
    global fails
    print(('  ok   ' if ok else '  FAIL ') + what)
    if not ok: fails += 1


def host(*args):
    r = subprocess.run([HOST, *map(str, args)], capture_output=True, text=True)
    code = next((int(l.split()[1]) for l in r.stdout.splitlines() if l.startswith('result ')), None)
    return r.returncode, code, r.stdout


def write(name, b):
    p = os.path.join(TMP, name); open(p, 'wb').write(b); return p


def verify(spk, amount, tx):
    r = subprocess.run([VERIFY], input=f'{spk.hex()} {amount} {tx.hex()}\n', capture_output=True, text=True)
    return r.stdout.strip()


def payee(tag): return b'\x00\x14' + hashlib.sha256(tag).digest()[:20]


def refused(fn, *a):
    """True if the KEY's open_check refuses (raises); False if it accepts. Re-arms nothing."""
    try: fn(*a); return False
    except ValueError: return True


def export_lock(index, level):
    f = os.path.join(TMP, f'lock_{index}_{level}.bin'); host('export', SEED, index, level, f)
    return phone.PublicLock(open(f, 'rb').read())


def open_spend(level, sp, sol):
    """Reveal the openings with the real signer and build the transaction (a fresh record each call)."""
    req = write('kf_req.bin', sp.request(sol))
    rec = write('kf_rec.bin', b'')
    _, code, _ = host('spend', SEED, 7, level, req, rec, os.path.join(TMP, 'kf_ans.bin'))
    if code != 0: return None, code
    tx, items = sp.transaction(open(os.path.join(TMP, 'kf_ans.bin'), 'rb').read())
    return (tx, items), 0


# A fixed nonce so the run is reproducible; the real KEY draws it from its TRNG.
COUNTER = [0]
def test_rng(n):
    COUNTER[0] += 1
    return hashlib.sha256(b'keyfirst test nonce %d' % COUNTER[0]).digest()[:n]


for level in [int(x) for x in os.environ.get('PQV_LEVELS', '0 128').split()]:
    tagged, bits = bool(level & 0x80), level & 0x7f
    print(f'level {bits or "test"}, the lock with {"tags" if tagged else "pins"}')
    lock = export_lock(7, level)
    key = phone.ReferenceKey(SEED, lambda i: export_lock(i, level), rng=test_rng)
    amount = 100_000

    # the deposit, and a reference "prove the amount" like the ESP32/KEY: output `vout` of the deposit pays this vault
    dep = phone.deposit(lock.spk(), amount, 1, b'favilla kf test %d' % level)
    prev = phone.txid_of(dep)
    def prove_amount(prev_tx, prev_txid, vout, _spk=lock.spk()):
        # read output `vout`'s value and scriptPubKey from the raw deposit, as the KEY does
        k = 4 + (2 if prev_tx[4:6] == b'\x00\x01' else 0) + 1 + 36 + 1 + prev_tx[4 + (2 if prev_tx[4:6]==b'\x00\x01' else 0) + 1 + 36] + 4
        nout = prev_tx[k]; k += 1
        for i in range(nout):
            v = struct.unpack('<q', prev_tx[k:k + 8])[0]; ln = prev_tx[k + 8]; s = prev_tx[k + 9:k + 9 + ln]
            if i == vout: return v if s == _spk else -1
            k += 9 + ln
        return -1
    check(prove_amount(dep, prev, 1) == amount, 'the reference amount proof reads the deposit like the KEY')

    # ---- change into a new vault (the default the owner chose) ----
    recipients = [(60_000, payee(b'alice'))]
    change_amount = 38_940                                              # fee = 100000 - 60000 - 38940 = 1060
    fvpn = phone.approve_request(lock, prev, 1, amount, recipients, dep, change=phone.CHANGE_VAULT, change_amount=change_amount)
    fvnr, info = key.approve(fvpn, prove_amount)
    nonce, change_flag, change_lock_blob = phone.parse_nonce_reply(fvnr)
    check(change_flag == phone.CHANGE_VAULT and change_lock_blob is not None, 'the KEY approves and returns a new change vault')
    change_lock = phone.PublicLock(change_lock_blob)
    check(change_lock.index == lock.index + 1, 'the change vault is the next index')
    check(info['fee'] == 1060, 'the KEY worked out the fee (1060)')
    change_out = (change_amount, change_lock.spk())
    outs = phone.keyfirst_outputs(recipients, nonce, change=change_out)
    check(outs[-1] == phone.opreturn(nonce) and len(outs) == 3, 'outputs: recipient, change vault, then the nonce last')
    sp = phone.Spend(lock, prev, 1, amount, outs)
    t0 = time.time(); sol, tries = sp.search(limit=phone.nonce_room(lock))
    check(sol is not None, f'the phone finds a spend in the room ({tries} tries, {time.time()-t0:.1f}s)')
    check(phone.nonce_allowed(lock, sp.seq, sp.locktime), 'its nonce is inside the room')
    # the open's new checks pass for the approved payment
    try:
        rec = key.open_check(lock, sp, recipients, phone.CHANGE_VAULT, change_amount, change_lock.spk())
        ok_open = True
    except ValueError as e:
        ok_open = False; print('   (open_check:', e, ')')
    check(ok_open, 'the KEY matches the spend to the approved payment, nonce and room')
    built, code = open_spend(level, sp, sol)
    check(built is not None, f'the real signer reveals the openings (code {code})')
    if built:
        tx, items = built
        check(verify(lock.spk(), amount, tx) == 'ok', "Bitcoin Core's consensus library accepts the KEY-first spend with change")
        vsize = -(-(3 * (len(tx) - 2 - sum(len(phone.varint(len(x))) + len(x) for x in items) - 1) + len(tx)) // 4)
        print(f'  spend with change: about {vsize} vB, {len(sp.outputs)} outputs')

    # the open refuses a tampered nonce, a wrong payment, and (where the room is not the whole sequence) an out-of-room nonce
    rec.opened = False                                                 # re-arm the approved record for the negative checks
    bad = phone.Spend(lock, prev, 1, amount, outs[:-1] + [phone.opreturn(test_rng(32))]); bad.seq, bad.locktime = sp.seq, sp.locktime
    check(refused(key.open_check, lock, bad, recipients, phone.CHANGE_VAULT, change_amount, change_lock.spk()), 'a different nonce in the last output: refused')
    rec.opened = False
    check(refused(key.open_check, lock, sp, [(60_000, payee(b'mallory'))], phone.CHANGE_VAULT, change_amount, change_lock.spk()), 'a different recipient than approved: no record, refused')
    if phone.nonce_room(lock) < phone.LOCKTIME_COUNT:                  # the real levels have a small room; the test layout uses the whole sequence
        rec.opened = False
        far = phone.Spend(lock, prev, 1, amount, outs); far.seq, far.locktime = sp.seq, phone.LOCKTIME_START + phone.LOCKTIME_COUNT - 1
        check(refused(key.open_check, lock, far, recipients, phone.CHANGE_VAULT, change_amount, change_lock.spk()), 'a nonce outside the room: refused')

    # ---- change to an ordinary address (allowed, with a warning in the UI) ----
    COUNTER[0] += 100
    addr = payee(b'my cold wallet')
    fvpn2 = phone.approve_request(lock, prev, 1, amount, recipients, dep, change=phone.CHANGE_ADDR, change_amount=change_amount, change_spk=addr)
    fvnr2, info2 = key.approve(fvpn2, prove_amount)
    nonce2, flag2, blob2 = phone.parse_nonce_reply(fvnr2)
    check(flag2 == phone.CHANGE_ADDR and blob2 is None, 'change to an address: the KEY makes no vault, just a nonce')
    outs2 = phone.keyfirst_outputs(recipients, nonce2, change=(change_amount, addr))
    sp2 = phone.Spend(lock, prev, 1, amount, outs2); s2, _ = sp2.search(limit=phone.nonce_room(lock))
    b2, c2 = open_spend(level, sp2, s2)
    check(b2 is not None and verify(lock.spk(), amount, b2[0]) == 'ok', 'a spend with ordinary-address change verifies')

    # ---- no change: the whole-coin spend of today, now with the nonce ----
    COUNTER[0] += 100
    fvpn3 = phone.approve_request(lock, prev, 1, amount, [(98_940, payee(b'whole'))], dep, change=phone.CHANGE_NONE)
    fvnr3, _ = key.approve(fvpn3, prove_amount)
    nonce3, flag3, _ = phone.parse_nonce_reply(fvnr3)
    check(flag3 == phone.CHANGE_NONE, 'no-change approve: just a nonce')
    outs3 = phone.keyfirst_outputs([(98_940, payee(b'whole'))], nonce3)
    sp3 = phone.Spend(lock, prev, 1, amount, outs3); s3, _ = sp3.search(limit=phone.nonce_room(lock))
    b3, _ = open_spend(level, sp3, s3)
    check(b3 is not None and verify(lock.spk(), amount, b3[0]) == 'ok', 'a whole-coin spend with the nonce verifies')


print(f'\n{fails} FAILED' if fails else '\nKEYFIRST PASSED')
sys.exit(1 if fails else 0)
