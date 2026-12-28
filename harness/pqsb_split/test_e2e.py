"""End to end: the KEY's side (g0/parked/pqv.c, through tests/host_pqv) and the phone's side (phone.py), each spend
checked by Bitcoin Core's consensus library (verify/). The test layout and level 64 by default (seconds);
PQV_LEVELS="72" takes about a minute in Python, level 80 hours (it needs a GPU in the app).

python3 test_e2e.py HOST_PQV VERIFIER [GLUE [REQ_V2]]
  GLUE: g0/tests/host_pqv_glue, run at level 64 with this test's requests (the vault TEST image's command layer)
  REQ_V2: req_v2.c, the ESP32's check of the request with the deposit attached (src/pqv_req.h, audit F1)
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time

import phone

HOST, VERIFY = sys.argv[1], sys.argv[2]
GLUE = sys.argv[3] if len(sys.argv) > 3 else None
REQV2 = sys.argv[4] if len(sys.argv) > 4 else None
# The BIP-39 test mnemonic ("abandon" x 11, "about"), its seed with no passphrase: public, never fund it.
SEED = ('5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'
        '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4')
TMP = tempfile.mkdtemp(prefix='pqv_')
fails = 0


def check(ok, what):
    global fails
    print(('  ok   ' if ok else '  FAIL ') + what)
    if not ok: fails += 1


def host(*args):
    r = subprocess.run([HOST, *map(str, args)], capture_output=True, text=True)
    code = None
    for line in r.stdout.splitlines():
        if line.startswith('result '): code = int(line.split()[1])
    return r.returncode, code, r.stdout


def write(name, b):
    p = os.path.join(TMP, name)
    open(p, 'wb').write(b)
    return p


def verify(spk, amount, tx):
    r = subprocess.run([VERIFY], input=f'{spk.hex()} {amount} {tx.hex()}\n', capture_output=True, text=True)
    return r.stdout.strip()


def esp32(v2):
    """The ESP32's check: (code, v1 bytes or None)."""
    out = os.path.join(TMP, 'v1.bin')
    if os.path.exists(out): os.remove(out)
    r = subprocess.run([REQV2, write('v2.bin', v2), out], capture_output=True, text=True)
    code = next((int(l.split()[1]) for l in r.stdout.splitlines() if l.startswith('result ')), None)
    return code, (open(out, 'rb').read() if os.path.exists(out) else None)


def payee(tag):
    return b'\x00\x14' + hashlib.sha256(tag).digest()[:20]          # any 20 bytes: a P2WPKH output


# 128 and 192: the lock with tags (0x80 in the level byte) at its test layout and at level 64
for level in [int(x) for x in os.environ.get('PQV_LEVELS', '0 64 128 192').split()]:
    tagged, bits = bool(level & 0x80), level & 0x7f
    print(f'level {bits or "test (59 bytes at every position)"}, the lock with {"tags" if tagged else "pins"}')
    lockf = os.path.join(TMP, f'lock{level}.bin')
    host('export', SEED, 7, level, lockf)
    blob = open(lockf, 'rb').read()
    lock = phone.PublicLock(blob)
    check(len(blob) == 76 + lock.n * 27 and lock.n == (113 if tagged else 79), f'the public lock is {len(blob)} bytes: commitments, key and coarse values only')
    check(len(lock.script) == (2686 if tagged else 1985), f'the phone rebuilds the {len(lock.script):,}-byte script and it matches the program')

    amount = 100_000
    dep = phone.deposit(lock.spk(), amount, 1, b'favilla pqv test funding %d' % level)   # the vault is output 1
    prev = phone.txid_of(dep)
    sp = phone.Spend(lock, prev, 1, amount, [(98_940, payee(b'to'))])
    t0 = time.time()
    sol, tries = sp.search()
    print(f'  search: {tries} tries in {time.time() - t0:.1f} s')
    check(sol is not None, 'the phone finds a spend on coarse values alone')
    check(phone.nonce_allowed(lock, sp.seq, sp.locktime), f'its nonce is inside the room for the nonce ({phone.nonce_index(sp.seq, sp.locktime):,} of {phone.nonce_room(lock):,})')
    req = sp.request(sol)
    if REQV2:
        code, v1 = esp32(sp.request(sol, dep))
        check(code == 0 and v1 == req, 'the ESP32 proves the amount from the deposit and hands the G0 exactly v1')
        check(esp32(req)[0] == 2, 'a request without the deposit (v1): refused, "update the app"')
        lie = phone.Spend(lock, prev, 1, amount - 1000, sp.outputs); lie.seq, lie.locktime, lie.tags = sp.seq, sp.locktime, sp.tags
        check(esp32(lie.request(sol, dep))[0] == 5, 'a request whose amount is not the deposit\'s: refused')
        other = phone.deposit(payee(b'not the vault'), amount, 1, b'favilla pqv test funding %d' % level)
        o = phone.Spend(lock, phone.txid_of(other), 1, amount, sp.outputs); o.seq, o.locktime, o.tags = sp.seq, sp.locktime, sp.tags
        check(esp32(o.request(sol, other))[0] == 4, 'a deposit to another address: refused')
        w = phone.Spend(lock, prev, 0, amount, sp.outputs); w.seq, w.locktime, w.tags = sp.seq, sp.locktime, sp.tags
        check(esp32(w.request(sol, dep))[0] == 4, 'the deposit\'s other output: refused')
        v2 = bytearray(sp.request(sol, dep)); v2[len(v2) - len(dep) + 10] ^= 1      # the deposit's own input
        check(esp32(bytes(v2))[0] == 3, 'a changed deposit transaction (another txid): refused')
        v2 = bytearray(sp.request(sol, dep)); v2[-5] ^= 1                             # its witness: not in the txid
        check(esp32(bytes(v2))[0] == 0, 'a changed witness in the deposit (same txid, same amount): accepted')
        v2 = sp.request(sol, dep)
        check(esp32(v2 + b'\x00')[0] == 1 and esp32(v2[:-1])[0] == 1, 'a byte more or less: refused')
        check(all(esp32(v2[:i])[0] in (1, 2) for i in range(0, 120)), 'every short request: refused, nothing read past the end')
    recf = write(f'rec{level}.bin', b'')
    rc, code, out = host('check', SEED, 7, level, write('req.bin', req), recf)
    check(code == 0 and 'fee 1060' in out, 'the KEY checks it and shows amount and fee before ENTER')
    ansf = os.path.join(TMP, 'ans.bin')
    rc, code, _ = host('spend', SEED, 7, level, os.path.join(TMP, 'req.bin'), recf, ansf)
    check(code == 0, 'after ENTER the KEY writes its record and returns the openings')
    tx, items = sp.transaction(open(ansf, 'rb').read())
    check(verify(lock.spk(), amount, tx) == 'ok', "Bitcoin Core's consensus library accepts the spend")
    vsize = -(-(3 * (len(tx) - 2 - sum(len(phone.varint(len(x))) + len(x) for x in items) - 1) + len(tx)) // 4)
    big = max(len(x) for x in items[:-1])
    check(len(items) == (45 if tagged else 51) and len(items) <= 100 and big <= 80 and len(items[-1]) <= 3600,
          f'relay limits: {len(items)} items, the largest {big} bytes, script {len(items[-1])} bytes')
    print(f'  spend: about {vsize} vB')

    # the same witness paying one satoshi less: refused by the consensus library
    sp2 = phone.Spend(lock, prev, 0, amount, [(98_939, payee(b'to'))]); sp2.seq, sp2.locktime, sp2.tags = sp.seq, sp.locktime, sp.tags
    tx2, _ = sp2.transaction(open(ansf, 'rb').read())
    check(verify(lock.spk(), amount, tx2).startswith('refused'), 'the same openings with one satoshi less are refused')

    # the KEY refuses
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', sp2.request(sol)), write('blank.bin', b''))
    check(code == -4, 'a changed output: the positions no longer pass, refused')
    e0 = len(req) - 2 * lock.h - (3 if tagged else 0)             # where the entries start
    bad = bytearray(req); bad[e0 + 2 * lock.h - 2] = (sol[-1][0] + 1) % lock.n
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
    check(code in (-4, -5), 'another entry at a position: refused')
    bad = bytearray(req); bad[6] ^= 1
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
    check(code == -2, 'another lock number: refused')
    bad = bytearray(req); bad[10] ^= 1
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
    check(code == -2, 'another program: refused')
    over = phone.Spend(lock, prev, 0, amount, [(amount + 1, payee(b'to'))]); over.seq, over.locktime, over.tags = sp.seq, sp.locktime, sp.tags
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', over.request(sol)), write('blank.bin', b''))
    check(code == -3, 'outputs above the amount: refused')
    if tagged:
        # the tags (8 Dec 2026): the KEY takes only the tags the joined numbers point at, and only a spend that
        # leaves a forger no more than the cap of arrangements
        for g in range(3):
            bad = bytearray(req); bad[e0 + 2 * lock.h + g] = next(x for x in range(lock.n) if x not in sp.tags and all(x != j for j, _ in sol))
            rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
            check(code == -5, f'another entry as the tag of group {"ABC"[g]}: refused')
        bad = bytearray(req); bad[e0 + 2 * lock.h] = sol[0][0]
        rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
        check(code == -5, 'the tag of an entry that is opened: refused')
        bad = bytearray(req); bad[e0 + 2 * lock.h + 1] = bad[e0 + 2 * lock.h]
        rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
        check(code == -5, 'one tag named twice: refused')
        rc, code, _ = host('check', SEED, 7, level, write('r.bin', req[:-1]), write('blank.bin', b''))
        check(code == -1, 'a request without its tags: refused')
        if bits == 0:
            # a spend whose tags fit but that leaves a forger two arrangements or more: the phone drops it, and
            # a phone that did not would be refused by the KEY
            wide = phone.Spend(lock, prev, 1, amount, [(97_000, payee(b'wide'))]); found = None
            for lt in range(phone.LOCKTIME_START, phone.LOCKTIME_START + 20000):
                wide.locktime = lt; z = wide.digests()
                cand = [phone.candidates(lock, 2 * (z[i + 1] - z[i]) % phone.N, lock.D[i]) for i in range(lock.h)]
                if not all(cand) or len({c[0][0] for c in cand}) != lock.h: continue
                ent = [c[0][0] for c in cand]; tg = phone.tag_solve(ent)
                if tg and phone.tag_arrangements(ent, tg, 6) > 1: found = ([c[0] for c in cand], tg); break
            check(found is not None, 'found a spend that passes every position, has tags, and leaves more than one arrangement')
            if found:
                wide.tags = found[1]
                rc, code, _ = host('check', SEED, 7, level, write('r.bin', wide.request(found[0])), write('blank.bin', b''))
                check(code == -5, 'the KEY refuses it: more arrangements than the cap')
    # audit V1: a time-locked spend (the openings held for months while the record refuses any other spend)
    for name, seq, lt in [('a relative lock (sequence bit 31 clear, 65,535 blocks)', 0x0000FFFF, sp.locktime),
                          ('a locktime in 2106', sp.seq, 0xFFFF0000), ('locktime 0', sp.seq, 0),
                          ('a locktime just past 2002', sp.seq, phone.LOCKTIME_START + phone.LOCKTIME_COUNT),
                          ('a height locktime', sp.seq, 900_000)]:
        bad = bytearray(req); bad[86:90] = struct.pack('<I', seq); bad[90:94] = struct.pack('<I', lt)
        rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(bad)), write('blank.bin', b''))
        check(code == -8, name + ': refused before any digest')
    edge = bytearray(req); edge[90:94] = struct.pack('<I', phone.LOCKTIME_START + phone.LOCKTIME_COUNT - 1)
    rc, code, _ = host('check', SEED, 7, level, write('r.bin', bytes(edge)), write('blank.bin', b''))
    check(code != -8, 'the last locktime the phone may use (2002) is not a time lock')

    # never twice: the same transaction again is fine, any other is refused, checked and revealed alike
    rc, code, _ = host('spend', SEED, 7, level, os.path.join(TMP, 'req.bin'), recf, os.path.join(TMP, 'ans2.bin'))
    check(code == 0 and open(os.path.join(TMP, 'ans2.bin'), 'rb').read() == open(ansf, 'rb').read(),
          'the same transaction again: the same openings')
    if GLUE and level == 64:
        spb = phone.Spend(lock, prev, 0, amount, [(95_000, payee(b'other'))])
        solb, _ = spb.search()
        reqb = write('reqb.bin', spb.request(solb))
        r = subprocess.run([GLUE, SEED, lockf, ansf, os.path.join(TMP, 'req.bin'), reqb], capture_output=True, text=True)
        for line in r.stdout.splitlines(): print('  ' + line.strip() if not line.startswith('  ') else line)
        check(r.returncode == 0, "the vault TEST image's command layer (records, refusals, paging)")
    if bits == 0:
        sp3 = phone.Spend(lock, prev, 0, amount, [(90_000, payee(b'thief'))])
        sol3, _ = sp3.search()
        rc, code, _ = host('check', SEED, 7, level, write('r3.bin', sp3.request(sol3)), recf)
        check(code == -6, 'a second, different spend of the same lock: refused at the check')
        for name in ('ans3.bin', 'f1b.bin'):                          # left by an earlier level of this run
            if os.path.exists(os.path.join(TMP, name)): os.remove(os.path.join(TMP, name))
        rc, code, _ = host('spend', SEED, 7, level, os.path.join(TMP, 'r3.bin'), recf, os.path.join(TMP, 'ans3.bin'))
        check(code == -6 and not os.path.exists(os.path.join(TMP, 'ans3.bin')), 'and refused at the reveal, nothing written')
        rc, code, _ = host('spend', SEED, 7, level, os.path.join(TMP, 'r3.bin'), write('fresh.bin', b''), os.path.join(TMP, 'ans3.bin'))
        check(code == 0, '(with a blank record the KEY would answer: that is why the record is kept, and checked after a restore)')

        # audit F1: the same transaction (same txid) claimed at two amounts, each passing. The ESP32 refuses the
        # wrong amount; behind it, the G0's record (the hash of the whole request) refuses the second opening.
        a = phone.Spend(lock, prev, 1, amount, [(98_000, payee(b'to'))])
        b = phone.Spend(lock, prev, 1, amount - 1000, a.outputs)
        sq = 1
        while True:
            sa, _ = a.search(start_seq=sq)
            b.seq, b.locktime = a.seq, a.locktime
            z = b.digests()
            cand = [phone.candidates(lock, 2 * (z[i + 1] - z[i]) % phone.N, lock.D[i]) for i in range(lock.h)]
            sb = None
            if all(cand):
                if tagged:
                    got = phone.tag_assign(cand)
                    if got: sb, b.tags = got
                else: sb = phone.assign(cand)
            if sb: break
            sq = (a.seq & 0x7fffffff) + 1
        ra, rb = a.request(sa), b.request(sb)
        check(phone.txid_of(a.transaction(bytes([0x46, 0x56, 0x50, 0x57, 1, 0]))[0]) ==
              phone.txid_of(b.transaction(bytes([0x46, 0x56, 0x50, 0x57, 1, 0]))[0]), 'two requests, one txid, two amounts')
        f1 = write('f1rec.bin', b'')
        rc, code, _ = host('spend', SEED, 7, level, write('ra.bin', rb), f1, os.path.join(TMP, 'f1a.bin'))
        check(code == 0, 'the wrong amount reaches the G0 (as if the ESP32 were hacked): opened once, recorded')
        rc, code, _ = host('spend', SEED, 7, level, write('rb.bin', ra), f1, os.path.join(TMP, 'f1b.bin'))
        check(code == -6 and not os.path.exists(os.path.join(TMP, 'f1b.bin')), 'the same txid at the right amount: refused, no second set of openings')
        if REQV2: check(esp32(b.request(sb, dep))[0] == 5, 'and the ESP32 would have refused the wrong amount before any PIN')

print('PASSED' if not fails else f'{fails} FAILED')
sys.exit(1 if fails else 0)
