"""The strong option end to end (docs/PQSB_SPLIT.md 13): a vault the KEY opens only for a payment it approved first.

Everything on the KEY's side is the firmware's own code on the host: the ESP32's check of the payment
(src/pqv_req.h, through req_v2), the G0's command layer with its record page (g0/parked/pqv_glue.inc ops 3, 4, 5,
through host_pqv_glue) and the lock (g0/parked/pqv.c). The phone's side is phone.py. Bitcoin Core's consensus library
accepts the spend.

  python3 keyfirst_test.py HOST_PQV VERIFIER GLUE REQ_V2
"""
import hashlib, os, shutil, struct, subprocess, sys, tempfile, time
import phone

HOST, VERIFY, GLUE, REQV2 = sys.argv[1:5]
SEED = ('5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'
        '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4')
TMP = tempfile.mkdtemp(prefix='pqvkf_')
LEVEL = 192                                     # the lock with tags at level 64: a search of seconds
fails = 0


def check(ok, what):
    global fails
    print(('  ok   ' if ok else '  FAIL ') + what)
    if not ok: fails += 1


def P(name): return os.path.join(TMP, name)
def write(name, b): open(P(name), 'wb').write(b); return P(name)
def result(out): return next((int(l.split()[1]) for l in out.splitlines() if l.startswith('result ')), None)


def host(*args, strong=True):
    env = dict(os.environ); env.pop('PQV_STRONG', None)
    if strong: env['PQV_STRONG'] = '1'
    return subprocess.run([HOST, *map(str, args)], capture_output=True, text=True, env=env).stdout


def glue(page, op, index, data, level=LEVEL):
    """One command to the G0 as the ESP32 sends it: (rc, payload). The record page lives in the file `page`."""
    r = subprocess.run([GLUE, 'op', SEED, P(page), str(op), str(level), str(index), write('g_in.bin', data), P('g_out.bin')], capture_output=True, text=True)
    return result(r.stdout), open(P('g_out.bin'), 'rb').read()


def esp32_fvpn(fvpn):
    """The ESP32's check of a payment to approve: (code, the G0's APPROVE request or None)."""
    if os.path.exists(P('ap.bin')): os.remove(P('ap.bin'))
    r = subprocess.run([REQV2, 'fvpn', write('fvpn.bin', fvpn), P('ap.bin')], capture_output=True, text=True)
    return result(r.stdout), (open(P('ap.bin'), 'rb').read() if os.path.exists(P('ap.bin')) else None), r.stdout


def esp32_v3(v3):
    """The ESP32's check of the spend request (the deposit proves the amount): (code, the part the G0 gets)."""
    if os.path.exists(P('v1.bin')): os.remove(P('v1.bin'))
    r = subprocess.run([REQV2, write('v3.bin', v3), P('v1.bin')], capture_output=True, text=True)
    return result(r.stdout), (open(P('v1.bin'), 'rb').read() if os.path.exists(P('v1.bin')) else None)


def approve(page, lock, fvpn, op=3):
    """The KEY's whole approval: the ESP32's check, the G0's APPROVE, the reply to the phone (FVNR) as the firmware
    frames it. (rc, FVNR or None). op 7: a further approval, after the owner held ENTER on the KEY's warning."""
    code, ap, _ = esp32_fvpn(fvpn)
    if code != 0: return ('esp32', code), None
    rc, pay = glue(page, op, lock.index, ap)
    if rc != 0: return rc, None
    change = fvpn[86 + 1 + 9 + fvpn[86 + 1 + 8]]
    return 0, b'FVNR' + bytes([1]) + pay[:32] + bytes([change]) + (struct.pack('<H', len(pay) - 32) + pay[32:] if change == phone.CHANGE_VAULT else b'')


def verify(spk, amount, tx):
    return subprocess.run([VERIFY], input=f'{spk.hex()} {amount} {tx.hex()}\n', capture_output=True, text=True).stdout.strip()


def payee(tag): return b'\x00\x14' + hashlib.sha256(tag).digest()[:20]
def ser(outs): return b''.join(struct.pack('<q', v) + bytes([len(s)]) + s for v, s in outs)
def records(page, magic): b = open(P(page), 'rb').read(); return sum(b[8 + 48 * i:12 + 48 * i] == magic for i in range(42))


print('the strong option: a vault opened only for a payment approved first (the lock with tags, level 64)')
host('export', SEED, 7, LEVEL, P('strong7.bin')); host('export', SEED, 7, LEVEL, P('plain7.bin'), strong=False)
lock, plain = phone.PublicLock(open(P('strong7.bin'), 'rb').read()), phone.PublicLock(open(P('plain7.bin'), 'rb').read())
check(lock.strong and lock.blob[4] == 2 and not plain.strong, 'a strong vault\'s public lock is FVPL version 2')
check(lock.program != plain.program and lock.coms[0] != plain.coms[0], 'it has secrets and an address of its own: not the ordinary vault of the same number')
rc, exp = glue('page.bin', 4, 7, b'')
check(rc == 0 and exp == lock.blob, 'the G0 exports it (op 4), the same lock byte for byte')

amount = 100_000
dep = phone.deposit(lock.spk(), amount, 1, b'favilla strong test')
prev = phone.txid_of(dep)
recipients, change_amount = [(60_000, payee(b'alice'))], 38_800           # fee 1,200

# ---- the approval: change into the next strong vault
fvpn = phone.approve_request(lock, prev, 1, amount, recipients, dep, change=phone.CHANGE_VAULT, change_amount=change_amount)
code, ap, out = esp32_fvpn(fvpn)
check(code == 0 and 'fee 1200 change 1' in out and ap[:32] == lock.program, 'the ESP32 proves the amount from the deposit and works out the fee before anything is shown')
bad = bytearray(fvpn); bad[78] ^= 1
check(esp32_fvpn(bytes(bad))[0] == 5, 'a payment whose amount is not the deposit\'s: refused')
other = phone.deposit(payee(b'elsewhere'), amount, 1, b'favilla strong test')
check(esp32_fvpn(phone.approve_request(lock, phone.txid_of(other), 1, amount, recipients, other, change=phone.CHANGE_VAULT, change_amount=change_amount))[0] == 4, 'a deposit to another address: refused')
check(esp32_fvpn(phone.approve_request(lock, prev, 1, amount, [(70_000, payee(b'alice'))], dep, change=phone.CHANGE_VAULT, change_amount=change_amount))[0] == 5, 'a payment and change of more than the vault holds: refused')
check(esp32_fvpn(phone.approve_request(lock, prev, 1, amount, [(30_000, payee(b'alice'))], dep, change=phone.CHANGE_VAULT, change_amount=10_000))[0] == 6, 'fee typo guard: a fee of more than half the vault (60,000 of 100,000 sats): refused')
check(esp32_fvpn(phone.approve_request(lock, prev, 1, amount, [(30_000, payee(b'alice'))], dep, change=phone.CHANGE_VAULT, change_amount=20_000))[0] == 0, 'a fee of exactly half the vault: shown')
big = 1_000_000_000; dep_big = phone.deposit(lock.spk(), big, 1, b'favilla strong test, a big coin')
check(esp32_fvpn(phone.approve_request(lock, phone.txid_of(dep_big), 1, big, [(big // 2, payee(b'alice'))], dep_big, change=phone.CHANGE_VAULT, change_amount=big // 2 - 210_001))[0] == 6, 'fee typo guard: 210,001 sats (over 150 sat/vB of the largest vault spend): refused')
check(esp32_fvpn(phone.approve_request(lock, phone.txid_of(dep_big), 1, big, [(big // 2, payee(b'alice'))], dep_big, change=phone.CHANGE_VAULT, change_amount=big // 2 - 210_000))[0] == 0, 'a fee of 210,000 sats: shown')
check(all(esp32_fvpn(fvpn[:i])[0] == 1 for i in range(0, len(fvpn), 7)), 'every cut payment: refused, nothing read past the end')

rc, fvnr = approve('page.bin', lock, fvpn)
check(rc == 0 and records('page.bin', b'PQA2') == 1, 'the G0 records the approval and answers')
nonce, flag, change_blob = phone.parse_nonce_reply(fvnr)
change_lock = phone.PublicLock(change_blob)
check(flag == phone.CHANGE_VAULT and change_lock.strong and change_lock.index == 8 and change_lock.level == LEVEL, 'with the nonce comes the next strong vault (8), for the change')
host('export', SEED, 8, LEVEL, P('strong8.bin'))
check(change_blob == open(P('strong8.bin'), 'rb').read(), 'it is this wallet\'s strong vault 8, byte for byte')
approved = recipients + [(change_amount, change_lock.spk())]
coin = lambda pv, vo, am: write('coin.bin', pv + struct.pack('<Iq', vo, am))
host('nonce', SEED, 7, LEVEL, write('outs.bin', ser(approved)), coin(prev, 1, amount), P('nonce.bin'))
check(nonce == open(P('nonce.bin'), 'rb').read() and len(nonce) == 32, 'the nonce is made from the vault\'s own nonce key, the approved outputs and the coin they spend')
dep_b = phone.deposit(lock.spk(), amount, 1, b'favilla strong test, another deposit of the same amount'); prev_b = phone.txid_of(dep_b)
rc_b, fvnr_b = approve('freshb.bin', lock, phone.approve_request(lock, prev_b, 1, amount, recipients, dep_b, change=phone.CHANGE_VAULT, change_amount=change_amount))
check(rc_b == 0 and phone.parse_nonce_reply(fvnr_b)[0] != nonce, 'the same payment from another deposit: another nonce (the approval names one coin)')
rc2, fvnr2 = approve('page.bin', lock, fvpn)
check(rc2 == 0 and fvnr2 == fvnr and records('page.bin', b'PQA2') == 1, 'the same payment again: the same nonce, no new record')
check(nonce != phone.parse_nonce_reply(approve('fresh.bin', lock, phone.approve_request(lock, prev, 1, amount, [(60_001, payee(b'alice'))], dep, change=phone.CHANGE_VAULT, change_amount=change_amount - 1))[1])[0],
      'one satoshi moved: another nonce (the phone cannot know a payment\'s nonce before the KEY approves it)')

# ---- the spend
outs = phone.keyfirst_outputs(recipients, nonce, change=approved[1])
sp = phone.Spend(lock, prev, 1, amount, outs)
t0 = time.time(); sol, tries = sp.search(limit=phone.nonce_room(lock))
if sol is None:
    print('  (no spend in the room for this payment: about 1 search in 400; the test needs another payment)'); sys.exit(1)
print(f'  search: {tries} tries in {time.time() - t0:.1f} s, inside the room of {phone.nonce_room(lock):,}')
v3 = sp.request(sol, dep, keyfirst=True)
code, v1 = esp32_v3(v3)
check(v3[4] == 3 and code == 0 and v1 == sp.request(sol), 'the request is version 3; the ESP32 proves the amount and hands the G0 the inner request')
check(len(v1) <= 248, f'it fits the G0\'s register ({len(v1)} of 248 bytes): one recipient, the change vault, the nonce')
shutil.copy(P('page.bin'), P('page0.bin'))                                # the page as it is before the opening

# what the G0 refuses, each on a copy of the page
def refused(name, data, op=5, page=None, index=7):
    shutil.copy(P(page or 'page0.bin'), P('try.bin')); return glue('try.bin', op, index, data)[0]
check(refused('plain', v1, op=2) == 0x80 + 2, 'sent as an ordinary spend (op 2): not that vault, refused')
check(glue('blank.bin', 5, 7, v1)[0] == 0x80 + 11, 'with no approval on record: refused')
swapped = phone.Spend(lock, prev, 1, amount, outs[:-1] + [phone.opreturn(hashlib.sha256(b'x').digest())]); swapped.seq, swapped.locktime, swapped.tags = sp.seq, sp.locktime, sp.tags
check(refused('nonce', swapped.request(sol)) == 0x80 + 10, 'another number in the last output: refused')
none = phone.Spend(lock, prev, 1, amount, outs[:-1]); none.seq, none.locktime, none.tags = sp.seq, sp.locktime, sp.tags
check(refused('none', none.request(sol)) == 0x80 + 10, 'the nonce left out: refused')
thief = recipients[:1] + [(change_amount, payee(b'thief'))]
host('nonce', SEED, 7, LEVEL, write('outs2.bin', ser(thief)), coin(prev, 1, amount), P('nonce2.bin'))  # even with the right nonce for its own outputs (which only the KEY can make)
th = phone.Spend(lock, prev, 1, amount, thief + [phone.opreturn(open(P('nonce2.bin'), 'rb').read())]); th.seq, th.locktime, th.tags = sp.seq, sp.locktime, sp.tags
check(refused('thief', th.request(sol)) == 0x80 + 11, 'a payment that was not approved, even carrying its own correct nonce: refused')
guess = phone.Spend(lock, prev, 1, amount, thief + [phone.opreturn(hashlib.sha256(b'a guessed number').digest())]); guess.seq, guess.locktime, guess.tags = sp.seq, sp.locktime, sp.tags
check(refused('guess', guess.request(sol)) == 0x80 + 11, 'a payment never approved with a guessed number: "not approved", never "wrong number" (the approval is looked up before the nonce is worked out)')
moved = phone.Spend(lock, prev_b, 1, amount, outs); moved.seq, moved.locktime, moved.tags = sp.seq, sp.locktime, sp.tags
check(refused('moved', moved.request(sol)) == 0x80 + 11, 'the approved outputs and their number, spending another deposit of the same vault and amount: refused (the approval names its coin)')
far = phone.Spend(lock, prev, 1, amount, outs); far.seq, far.locktime, far.tags = sp.seq, phone.LOCKTIME_START + phone.nonce_room(lock), sp.tags
check(refused('far', far.request(sol)) == 0x80 + 9, 'the first nonce past the room: refused by the KEY itself')
edge = phone.Spend(lock, prev, 1, amount, outs); edge.seq, edge.locktime, edge.tags = sp.seq, phone.LOCKTIME_START + phone.nonce_room(lock) - 1, sp.tags
check(refused('edge', edge.request(sol)) == 0x80 + 4, 'the last nonce inside the room passes the room check (and fails only on its positions)')

rc, ans = glue('page.bin', 5, 7, v1)
check(rc == 0 and records('page.bin', b'PQR2') == 1, 'the approved payment, its nonce, inside the room: the G0 writes its record and opens')
tx, items = sp.transaction(ans)
check(verify(lock.spk(), amount, tx) == 'ok', "Bitcoin Core's consensus library accepts the spend: the recipient, the change into strong vault 8, the nonce")
vsize = -(-(3 * (len(tx) - 2 - sum(len(phone.varint(len(x))) + len(x) for x in items) - 1) + len(tx)) // 4)
print(f'  spend: about {vsize} vB, {len(sp.outputs)} outputs')
# the change is now strong vault 8's deposit: that deposit is this vault spend, sent to the KEY without its witnesses
slim = phone.strip_tx(tx)
check(phone.txid_of(slim) == phone.txid_of(tx) and len(slim) < 400 < len(tx), f'the spend without its witnesses: the same id, {len(slim)} bytes of {len(tx)}')
f8 = phone.approve_request(change_lock, phone.txid_of(tx), 1, change_amount, [(change_amount - 2_000, payee(b'bob'))], slim)
c8, ap8, _ = esp32_fvpn(f8)
check(c8 == 0 and glue('p8.bin', 3, 8, ap8)[0] == 0, 'strong vault 8 spends its change: the ESP32 proves the amount from the spend without witnesses, the G0 approves')
rc, again = glue('page.bin', 5, 7, v1)
check(rc == 0 and again == ans, 'the same request again: the same openings')
check(approve('page.bin', lock, fvpn)[0] == 0x80 + 6, 'a payment approved after the vault is opened: refused')

# ---- one approval a vault (12 Dec 2026, review on PQSB issue 7), change to an address, no change
host('export', SEED, 3, LEVEL, P('strong3.bin')); L3 = phone.PublicLock(open(P('strong3.bin'), 'rb').read())
dep3 = phone.deposit(L3.spk(), amount, 0, b'favilla strong test 3'); prev3 = phone.txid_of(dep3)
addr = payee(b'my other wallet')
rc, f_addr = approve('p3.bin', L3, phone.approve_request(L3, prev3, 0, amount, recipients, dep3, change=phone.CHANGE_ADDR, change_amount=change_amount, change_spk=addr))
n_addr, fl, blob = phone.parse_nonce_reply(f_addr)
host('nonce', SEED, 3, LEVEL, write('outs3.bin', ser(recipients + [(change_amount, addr)])), coin(prev3, 0, amount), P('nonce3.bin'))
check(rc == 0 and fl == phone.CHANGE_ADDR and blob is None and n_addr == open(P('nonce3.bin'), 'rb').read(), 'change to an address: a nonce for those outputs and that coin, no vault made')
rc, _ = approve('p3.bin', L3, phone.approve_request(L3, prev3, 0, amount, [(98_800, payee(b'alice'))], dep3))
check(rc == 0xC4 and records('p3.bin', b'PQA2') == 1, 'another payment of that vault: refused, one approval a vault (each approval is another room of answers)')
rc, again3 = approve('p3.bin', L3, phone.approve_request(L3, prev3, 0, amount, recipients, dep3, change=phone.CHANGE_ADDR, change_amount=change_amount, change_spk=addr))
check(rc == 0 and again3 == f_addr and records('p3.bin', b'PQA2') == 1, 'the approved payment again: the same answer, no new record')
# 13 Dec 2026 (the owner): a second and third approval, each confirmed on the KEY (op 7), never a fourth
other = lambda v: phone.approve_request(L3, prev3, 0, amount, [(v, payee(b'alice'))], dep3)
rc, f_b = approve('p3.bin', L3, other(98_800), op=7)
check(rc == 0 and records('p3.bin', b'PQA2') == 2 and phone.parse_nonce_reply(f_b)[0] != n_addr, 'confirmed on the KEY (op 7): a second payment approved, its own number, two records')
check(approve('p3.bin', L3, other(98_800))[0] == 0 and records('p3.bin', b'PQA2') == 2, 'that second payment again, by op 3: answered from its record')
check(approve('p3.bin', L3, other(98_700), op=7)[0] == 0 and records('p3.bin', b'PQA2') == 3, 'a third, confirmed: approved')
check(approve('p3.bin', L3, other(98_600), op=7)[0] == 0xC5 and records('p3.bin', b'PQA2') == 3, 'a fourth: refused (0xC5), even confirmed')
check(approve('p3.bin', L3, other(98_600))[0] == 0xC4, 'and by op 3 it is still the warning code, so the KEY can say why')
host('export', SEED, 2, LEVEL, P('strong2.bin')); L2 = phone.PublicLock(open(P('strong2.bin'), 'rb').read())
dep2 = phone.deposit(L2.spk(), amount, 0, b'favilla strong test 2')
rc, f_none = approve('p3.bin', L2, phone.approve_request(L2, phone.txid_of(dep2), 0, amount, [(98_800, payee(b'alice'))], dep2))
check(rc == 0 and phone.parse_nonce_reply(f_none)[1] == phone.CHANGE_NONE, 'no change, another vault: a nonce for the one output')
old = open(P('p3.bin'), 'rb').read().replace(b'PQA2', b'PQA1'); write('p3old.bin', old)   # every approval in the old format
check(glue('p3.bin', 6, 0, b'')[1][2] == 2 and glue('p3old.bin', 6, 0, b'')[1][2] == 0, 'an approval in the old format (PQA1, 10 Dec) keeps nothing: its number is not this image\'s, so it can never be opened')
wrong = bytearray(phone.approve_request(L3, prev3, 0, amount, recipients, dep3)); wrong[6] = 4      # names vault 4, whose program this is not
check(esp32_fvpn(bytes(wrong))[0] == 0 and glue('p3.bin', 3, 4, esp32_fvpn(bytes(wrong))[1])[0] == 0x80 + 2, 'a payment naming another vault number: the G0 refuses (not that vault\'s program)')
check(glue('p3.bin', 3, 3, b'\x00' * 20)[0] == 0xC1 and glue('p3.bin', 4, 3, b'', level=80)[0] == 0xC1, 'a malformed approval, and a strong vault asked of the first lock: bad input')

# ---- room on the record page (11 Dec 2026): 42 records, and an approved vault's opening keeps one
def page_with(name, blank):
    recs = b''.join(b'PQR2' + bytes([1, 0, 0, 0]) + struct.pack('<I', 200 + i) + bytes(36) for i in range(42 - blank))
    write(name, b'PQVREC01' + recs + b'\xff' * (2040 - len(recs)))
host('export', SEED, 5, LEVEL, P('strong5.bin')); L5 = phone.PublicLock(open(P('strong5.bin'), 'rb').read())
dep5 = phone.deposit(L5.spk(), amount, 0, b'favilla strong test 5'); prev5 = phone.txid_of(dep5)
pay5 = lambda v: phone.approve_request(L5, prev5, 0, amount, [(v, payee(b'alice'))], dep5)
check(glue('none.bin', 6, 0, b'') == (0, bytes([42, 42, 0])), 'ROOM on a KEY never used: 42 records, all blank')
page_with('r1.bin', 1)
check(approve('r1.bin', L5, pay5(98_800))[0] == 0xC2 and records('r1.bin', b'PQA2') == 0, 'one record left: an approval is refused (its opening would have nowhere to go), nothing written')
page_with('r2.bin', 2)
check(approve('r2.bin', L5, pay5(98_800))[0] == 0 and glue('r2.bin', 6, 0, b'') == (0, bytes([42, 1, 1])), 'two left: approved, and the one left is kept for its opening')
check(approve('r2.bin', L5, pay5(98_700))[0] == 0xC4 and approve('r2.bin', L5, pay5(98_800))[0] == 0, 'another payment of that vault: refused; the approved one is still answered')
check(approve('r2.bin', L5, pay5(98_700), op=7)[0] == 0xC2, 'a confirmed second approval with no record free beyond the one kept: refused')
page_with('r2b.bin', 3)
check(approve('r2b.bin', L5, pay5(98_800))[0] == 0 and approve('r2b.bin', L5, pay5(98_700), op=7)[0] == 0 and glue('r2b.bin', 6, 0, b'') == (0, bytes([42, 1, 1])),
      'three left: approved, a confirmed second takes one, the last is kept for the opening')
page_with('r3.bin', 3)
check(approve('r3.bin', L5, pay5(98_800))[0] == 0 and approve('r3.bin', L3, phone.approve_request(L3, prev3, 0, amount, [(98_800, payee(b'alice'))], dep3))[0] == 0xC2 and glue('r3.bin', 6, 0, b'') == (0, bytes([42, 2, 1])),
      'three left: one vault approved; another vault\'s approval would leave its opening nowhere: refused, one record kept')

# ---- the zero-key case (review on PQSB issue 7): the KEY and the phone leave out the same rare intervals
import random, json
rnd = random.Random(12)
def zero_key(z0, z1, e, c): return int(subprocess.run([HOST, 'zero', z0.to_bytes(32, 'big').hex(), z1.to_bytes(32, 'big').hex(), str(e), c.to_bytes(7, 'big').hex()], capture_output=True, text=True).stdout.strip())
agree, hits, cases = True, 0, []
for k in range(150):
    z0, z1, e = rnd.randrange(phone.N), rnd.randrange(phone.N), rnd.choice((1, -1))
    s = [(2 * e * z1) % phone.N, (-2 * e * z0) % phone.N, rnd.randrange(phone.N)][k % 3]
    c = s >> phone.P
    if c >= 1 << 51: continue
    want = phone.zero_risk(z1, z0, e, c); hits += want; cases.append((z0, z1, e, c, int(want)))
    if zero_key(z0, z1, e, c) != int(want): agree = False
web = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web')
core = write('core_node.js', open(os.path.join(web, 'bw.js'), 'rb').read() + open(os.path.join(web, 'core.js'), 'rb').read())   # as web/build.sh makes it
js = subprocess.run(['node', '-e', 'const C=require(process.argv[1]);const r=JSON.parse(process.argv[2]).map(([a,b,e,c])=>C.zeroRisk(BigInt(b),BigInt(a),e,BigInt(c))?1:0);console.log(r.join(""))',
                     core, json.dumps([[str(a), str(b), e, str(c)] for a, b, e, c, _ in cases])], capture_output=True, text=True).stdout.strip()
if shutil.which('node') is None: print('  (node is not installed: the page\'s copy is checked by the page tests)')
elif js != ''.join(str(w) for *_, w in cases): agree = False
check(agree and hits >= 25, f'an interval holding a secret whose opening key would be zero: the KEY, the phone model and the page agree ({hits} found)')

print(f'\n{fails} FAILED' if fails else '\nKEYFIRST PASSED')
sys.exit(1 if fails else 0)
