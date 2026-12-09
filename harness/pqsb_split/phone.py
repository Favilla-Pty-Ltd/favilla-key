"""The phone's side of a quantum-safe vault spend (docs/PQSB_SPLIT.md), as a reference for the apps.

6 Dec 2026, test build. It holds only what the KEY exports (FVPL): the commitments, the co-signature key and the top
51 bits of each secret. From those it builds the lock's script, searches for a transaction whose every position
passes on the coarse values alone, sends the KEY a request (FVPS), and builds the spend from the KEY's answer (FVPW).

Our own code, written from the PQSB paper and notes (github.com/EspressoSystems/PQSB; MIT-licensed since 7 Dec 2026,
nothing is copied). The script layouts, the predicate, the pins and the tags are theirs; the coarse search is ours.

Two locks (8 Dec 2026): the lock with pins (79 commitments, 9 positions), and the lock with tags over groups that
replaced it upstream (113 commitments, 8 positions, about 20 times fewer tries), named by its level with 0x80 set.
"""
import bisect
import hashlib
import struct

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
NUM, H, K, P, CUTOFF = 79, 9, 4, 204, 120                # the lock with pins
TAGS, TNUM, TH, TG, TCAP = 0x80, 113, 8, 3, 1            # the lock with tags: schedule AllBlCllllf, joins 422, cap 1
TSCHED, TM = 'AllBlCllllf', (3, 2, 2)
FIRST = {0: 59, 64: 58, 72: 57, 80: 56, 88: 55}
LAYOUTS = {lv: (f,) + (59,) * 8 for lv, f in FIRST.items()}
LAYOUTS.update({TAGS | lv: (f,) + (59,) * 7 for lv, f in FIRST.items()})
LOCKTIME_START, LOCKTIME_COUNT = 500_000_000, 1 << 29     # times from 1985: always in the past
SEQ_NO_RELATIVE = 0x80000000


def sha256(b): return hashlib.sha256(b).digest()
def sha256d(b): return sha256(sha256(b))
def varint(n): return bytes([n]) if n < 0xfd else b'\xfd' + struct.pack('<H', n)


# ---------------------------------------------------------------- the public lock
class PublicLock:
    def __init__(self, blob):
        if blob[:4] != b'FVPL' or blob[4] != 1: raise ValueError('not an FVPL v1 lock')
        self.blob = bytes(blob)
        self.level, self.index = blob[5], struct.unpack('<I', blob[6:10])[0]
        self.program, self.pub = blob[10:42], blob[42:75]
        self.tagged, self.bits = bool(self.level & TAGS), self.level & 0x7f
        self.n, self.h = (TNUM, TH) if self.tagged else (NUM, H)
        if blob[75] != self.n: raise ValueError('unexpected number of commitments')
        n, k = self.n, 76
        self.coms = [blob[k + 20 * j:k + 20 * j + 20] for j in range(n)]; k += 20 * n
        self.coarse = [int.from_bytes(blob[k + 7 * j:k + 7 * j + 7], 'big') for j in range(n)]; k += 7 * n
        if k != len(blob): raise ValueError('trailing bytes')
        self.D = LAYOUTS[self.level]
        self.script, self.codes = (tag_script_of if self.tagged else script_of)(self.coms, self.pub, self.D)
        if sha256(self.script) != self.program: raise ValueError('the script does not match the program')
        # (t_lo offset v, entry, e): t_lo = d + v mod n for the interval of that entry and sign
        w = 1 << P
        tab = []
        for j, c in enumerate(self.coarse):
            tab.append(((c << P) % N, j, 1))
            tab.append(((N - ((c << P) + w - 1)) % N, j, -1))
        tab.sort()
        self.tab, self.vals = tab, [v for v, _, _ in tab]

    def spk(self): return b'\x00\x20' + self.program


def num(v):
    if v == 0: return b'\x00'
    if v <= 16: return bytes([0x50 + v])
    e = bytearray()
    while v: e.append(v & 0xff); v >>= 8
    if e[-1] & 0x80: e.append(0)
    return bytes([len(e)]) + bytes(e)


def script_of(coms, pub, D):
    """SegWit PQSB's lock with pins (their layout, docs/pins.md), and where each digest's script code starts."""
    below = []
    for i in reversed(range(H)):
        if i < K: below.append(('tag', i))
        below += [('T', i), ('A', i), ('H', i), ('B', i), ('idx', i)]
    pool, top = NUM, 0
    depth = lambda lb: top + pool + len(below) - 1 - below.index(lb)
    s = bytearray()
    for j in range(NUM, 0, -1): s += bytes([20]) + coms[j - 1]
    for i in range(H):
        if i < K: s += num(depth(('idx', i))) + b'\x79'
        else: s += num(depth(('idx', i))) + b'\x7a'; below.remove(('idx', i))
        s += b'\x7a'; pool -= 1; top = 1
        s += num(depth(('H', i))) + b'\x79\xa9\x88'; top = 0
        if i < K:
            s += num(depth(('idx', i))) + b'\x7a'; below.remove(('idx', i))
            if i: s += num(i) + b'\x93'
            s += b'\x7a'; pool -= 1; top = 1
            s += num(depth(('tag', i))) + b'\x7a\xa6\x88'; below.remove(('tag', i)); top = 0
    return gates_and_key(s, pool, pub, D)


def gates_and_key(s, pool, pub, D):
    """The end of both scripts: the pool dropped, the gate of each position, the co-signature key."""
    s += b'\x6d' * (pool // 2) + b'\x75' * (pool % 2)
    codes = [0]
    for i in range(len(D)):
        s += b'\x78' + num(3) + b'\x79\xad' + num(3) + b'\x79\x82' + num(D[i]) + b'\x88\x78\xad\xab'
        codes.append(len(s))
        s += b'\xad\xad'
    s += bytes([33]) + pub + b'\xac'
    return bytes(s), codes


# ---------------------------------------------------------------- the lock with tags over groups (their rules)
def tag_events():
    """([type, group, copy, copies left above the pool, position] an event, the positions of each group's copies,
    the event of each group's last lookup). 'T' checks a group's tag, 'l' is a lookup of the group on top, 'f' a
    lookup with a number of its own."""
    st, ev, pos, cp, last = [], [], 0, {}, {}
    for i, c in enumerate(TSCHED):
        if c in 'ABC':
            g = 'ABC'.index(c); st += [(g, j) for j in range(TM[g])]; ev.append(('T', g, None, len(st), None))
        elif c == 'l':
            g, j = st.pop(); ev.append(('l', g, j, len(st), pos)); cp.setdefault(g, {})[j] = pos; last[g] = i; pos += 1
        else:
            ev.append(('f', None, None, len(st), pos)); pos += 1
    return ev, {g: [cp[g][j] for j in range(TM[g])] for g in cp}, last


def tag_join(g, w): return w[0] - w[1] + w[2] if TM[g] == 3 else abs(w[0] - w[1])


def tag_script_of(coms, pub, D):
    """SegWit PQSB's lock with tags over groups (their layout, docs/tags.md), and where each digest's code starts."""
    ev, cp, _ = tag_events()
    below = [('tag', g) for g in range(TG)]
    for i in reversed(range(TH)): below += [('T', i), ('A', i), ('H', i), ('B', i), ('idx', i)]
    pool, top = TNUM, 0
    depth = lambda lb: top + pool + len(below) - 1 - below.index(lb)
    s = bytearray()
    for j in range(TNUM, 0, -1): s += bytes([20]) + coms[j - 1]
    for typ, g, j, above, p in ev:
        if typ == 'T':
            for q in cp[g]: s += num(depth(('idx', q))) + b'\x7a'; below.remove(('idx', q)); top += 1
            s += b'\x6f\x94\x94' if TM[g] == 3 else b'\x6e\x94\x90'; top += 1
            s += b'\x7a'; pool -= 1
            s += num(depth(('tag', g))) + b'\x7a\xa6\x88'; below.remove(('tag', g)); top -= 1
        else:
            if typ == 'f': s += num(depth(('idx', p))) + b'\x7a'; below.remove(('idx', p)); top += 1
            s += b'\x7a'; pool -= 1
            s += num(depth(('H', p))) + b'\x79\xa9\x88'; top -= 1
    assert top == 0
    return gates_and_key(s, pool, pub, D)


def tag_run(entries, tags):
    """The witness number of each position for these openings and these tags' entries, or None when an entry is not
    in the pool when wanted or a group's joined number does not point at its tag. The KEY runs the same."""
    ev, cp, last = tag_events()
    pool, w, trank = list(range(TNUM)), [None] * TH, {}
    for i, (typ, g, j, above, p) in enumerate(ev):
        if typ == 'T':
            if tags[g] not in pool: return None
            trank[g] = (pool.index(tags[g]), above); pool.remove(tags[g])
        else:
            if entries[p] not in pool: return None
            w[p] = pool.index(entries[p]) + above; pool.remove(entries[p])
            if typ == 'l' and i == last[g]:
                r, ab = trank[g]
                if tag_join(g, [w[q] for q in cp[g]]) - ab != r: return None
    return w


def tag_solve(entries):
    """The tags' entries for openings by position, the first that fit, or None. Each group's tag is an entry that
    stays unopened; a choice is dropped as soon as a group's last lookup shows its joined number misses."""
    ev, cp, last = tag_events()
    opens = set(entries)

    def go(i, pool, trank, w, tags):
        if i == len(ev): return tags
        typ, g, j, above, p = ev[i]
        if typ == 'T':
            for t in pool:
                if t in opens: continue
                p2 = list(pool); r = p2.index(t); p2.remove(t)
                got = go(i + 1, p2, {**trank, g: (r, above)}, w, {**tags, g: t})
                if got: return got
            return None
        o = entries[p]
        if o not in pool: return None
        w2 = list(w); w2[p] = pool.index(o) + above
        p2 = list(pool); p2.remove(o)
        if typ == 'l' and i == last[g]:
            r, ab = trank[g]
            if tag_join(g, [w2[q] for q in cp[g]]) - ab != r: return None
        return go(i + 1, p2, trank, w2, tags)
    got = go(0, list(range(TNUM)), {}, [None] * TH, {})
    return [got[g] for g in range(TG)] if got else None


def tag_arrangements(entries, tags, cap=TCAP):
    """How many (order of the openings, aim of the tags) the script takes with only these to show, to cap + 1."""
    ev, cp, last = tag_events()
    found = 0

    def go(i, pool, usedo, usedt, trank, w):
        nonlocal found
        if found > cap: return
        if i == len(ev): found += 1; return
        typ, g, j, above, p = ev[i]
        if typ == 'T':
            for t in tags:
                if t in usedt or t not in pool: continue
                p2 = list(pool); r = p2.index(t); p2.remove(t)
                go(i + 1, p2, usedo, usedt | {t}, {**trank, g: (r, above)}, w)
            return
        for o in entries:
            if o in usedo or o not in pool: continue
            w2 = list(w); w2[p] = pool.index(o) + above
            if typ == 'l' and i == last[g]:
                r, ab = trank[g]
                if tag_join(g, [w2[q] for q in cp[g]]) - ab != r: continue
            p2 = list(pool); p2.remove(o)
            go(i + 1, p2, usedo | {o}, usedt, trank, w2)
    go(0, list(range(TNUM)), frozenset(), frozenset(), {}, [None] * TH)
    return found


def tag_assign(cand):
    """One entry a position, all distinct, with tags that fit and no more than the cap of arrangements left:
    ([(entry, e)], the tags' entries), or None."""
    out = []
    def go(i):
        if i == TH:
            ent = [j for j, _ in out]; tags = tag_solve(ent)
            return tags if tags and tag_arrangements(ent, tags) <= TCAP else None
        for j, e in cand[i]:
            if all(j != x for x, _ in out):
                out.append((j, e)); got = go(i + 1)
                if got: return got
                out.pop()
        return None
    tags = go(0)
    return (list(out), tags) if tags else None


# ---------------------------------------------------------------- the predicate on coarse values
def bounds(D):
    b = D - 28
    return 1 << (8 * b - 9), (1 << (8 * b - 1)) - 1


def coarse_test(d, e, c, D):
    """1 every value of the interval passes, 0 none does, -1 undecided: the KEY runs the same test."""
    w = (1 << P) - 1
    slo = c << P
    tlo = (d + slo) % N if e == 1 else (d - (slo + w)) % N
    thi = tlo + w
    if thi >= N: return 0
    a, L = bounds(D)
    if (a <= tlo and thi <= L) or (N - L <= tlo and thi <= N - a): return 1
    if (thi < a or tlo > L) and (thi < N - L or tlo > N - a): return 0
    return -1


def candidates(lock, d, D):
    """[(entry, e)] that pass on coarse values alone at a position with this d."""
    a, L = bounds(D)
    w = 1 << P
    out = []
    for lo, hi in ((a - w, L), (N - L - w, N - a)):          # t_lo in [lo, hi]  ->  v in [lo - d, hi - d] mod n
        vlo, vhi = (lo - d) % N, (hi - d) % N
        spans = [(vlo, vhi)] if vlo <= vhi else [(vlo, N - 1), (0, vhi)]
        for x, y in spans:
            i = bisect.bisect_left(lock.vals, x)
            while i < len(lock.vals) and lock.vals[i] <= y:
                _, j, e = lock.tab[i]
                if coarse_test(d, e, lock.coarse[j], D) == 1: out.append((j, e))
                i += 1
    return out


# ---------------------------------------------------------------- picks and pins (their rules)
def picks(entries):
    pool, idx, tags = list(range(NUM)), [], []
    for i, e in enumerate(entries):
        if e not in pool: return None
        d = pool.index(e); pool.pop(d); idx.append(d)
        if i < K:
            if d + i >= len(pool) or pool[d + i] in entries[i + 1:]: return None
            tags.append(pool.pop(d + i))
    return idx, tags


def arrangements(gates, tags, used=frozenset(), shown=frozenset()):
    i = len(used)
    if i == K:
        f = 1
        for x in range(2, H - K + 1): f *= x
        return f
    gone, total = used | shown, 0
    for g in set(gates) - used:
        at, skip = g + 1, i
        while at < NUM and (at in gone or skip):
            if at not in gone: skip -= 1
            at += 1
        if at < NUM and at in set(tags) - shown: total += arrangements(gates, tags, used | {g}, shown | {at})
    return total


def assign(cand):
    out = []
    def go(i):
        if i == H:
            got = picks([j for j, _ in out])
            return bool(got) and arrangements([j for j, _ in out], got[1]) <= CUTOFF
        for j, e in cand[i]:
            if all(j != x for x, _ in out):
                out.append((j, e))
                if go(i + 1): return True
                out.pop()
        return False
    return list(out) if go(0) else None


# ---------------------------------------------------------------- the deposit
def txid_of(tx):
    """The txid (internal byte order) of a raw transaction, with or without witnesses."""
    if tx[4:6] != b'\x00\x01': return sha256d(tx)
    k = 6
    def vi():
        nonlocal k
        v = tx[k]; k += 1
        if v == 0xfd: v = struct.unpack('<H', tx[k:k + 2])[0]; k += 2
        elif v == 0xfe: v = struct.unpack('<I', tx[k:k + 4])[0]; k += 4
        elif v == 0xff: v = struct.unpack('<Q', tx[k:k + 8])[0]; k += 8
        return v
    for _ in range(vi()):
        k += 36; n = vi(); k += n + 4
    for _ in range(vi()):
        k += 8; n = vi(); k += n
    return sha256d(tx[:4] + tx[6:k] + tx[-4:])


def deposit(spk, amount, vout=0, tag=b'favilla pqv test deposit'):
    """A deposit for tests: one made-up input, output vout pays spk with amount, others pay elsewhere."""
    outs = [(5_000 + i, b'\x00\x14' + sha256(tag + bytes([i]))[:20]) for i in range(vout)] + [(amount, spk)]
    tx = struct.pack('<i', 2) + b'\x00\x01' + b'\x01' + sha256(tag) + struct.pack('<I', 1) + b'\x00' + struct.pack('<I', 0xfffffffd)
    tx += varint(len(outs)) + b''.join(struct.pack('<q', v) + varint(len(s)) + s for v, s in outs)
    tx += b'\x02' + b'\x47' + bytes(71) + b'\x21' + b'\x02' + bytes(32)
    return tx + struct.pack('<I', 0)


# ---------------------------------------------------------------- the room for the nonce
# 9 Dec 2026, docs/PQSB_SPLIT.md 4.9: whoever runs the search must not be left a choice among the thousands of
# millions of transactions that pass over every sequence and locktime, or it could pick one whose openings also
# satisfy a transaction of its own. So a phone searches, and takes a searcher's answer, only inside a fixed room:
# nonce k is sequence 1 + k // 2^29 (bit 31 set) and locktime 500,000,000 + k % 2^29, for k below ROOM times the
# expected tries. About ROOM transactions pass in it, and a search finds one with chance 1 - e^-ROOM.
ROOM = 6
EXPECTED_TRIES = {False: {0: 2 ** 9, 64: 2 ** 15.79, 72: 2 ** 23.79, 80: 2 ** 31.79, 88: 2 ** 39.79},
                  True: {0: 2 ** 3.46, 64: 2 ** 11.46, 72: 2 ** 19.46, 80: 2 ** 27.46, 88: 2 ** 35.46}}


def nonce_room(lock):
    """How many nonces the room holds. The test layouts (level 0) take one whole sequence."""
    import math
    return LOCKTIME_COUNT if lock.bits == 0 else math.ceil(ROOM * EXPECTED_TRIES[lock.tagged][lock.bits])


def nonce_index(seq, locktime):
    """A nonce's place in the room, or -1 for a nonce that is not of the kind the KEY signs."""
    sq = seq & 0x7fffffff
    if not seq & SEQ_NO_RELATIVE or sq < 1 or not LOCKTIME_START <= locktime < LOCKTIME_START + LOCKTIME_COUNT: return -1
    return (sq - 1) * LOCKTIME_COUNT + (locktime - LOCKTIME_START)


def nonce_allowed(lock, seq, locktime):
    return 0 <= nonce_index(seq, locktime) < nonce_room(lock)


# ---------------------------------------------------------------- the transaction
class Spend:
    def __init__(self, lock, prev_txid, vout, amount, outputs):
        """prev_txid in internal byte order; outputs [(value, scriptPubKey)]."""
        self.lock, self.prev, self.vout, self.amount, self.outputs = lock, prev_txid, vout, amount, outputs
        self.seq, self.locktime, self.tags = SEQ_NO_RELATIVE | 1, LOCKTIME_START, None   # tags: the tags' entries, with a lock with tags

    def outs(self): return b''.join(struct.pack('<q', v) + varint(len(s)) + s for v, s in self.outputs)

    def preimage_head(self, at):
        """The BIP 143 preimage of input 0 up to the locktime, with the script code from `at`."""
        code = self.lock.script[at:]
        outpoint = self.prev + struct.pack('<I', self.vout)
        return (struct.pack('<i', 2) + sha256d(outpoint) + sha256d(struct.pack('<I', self.seq)) + outpoint
                + varint(len(code)) + code + struct.pack('<qI', self.amount, self.seq) + sha256d(self.outs()))

    def digests(self):
        end = struct.pack('<II', self.locktime, 1)
        return [int.from_bytes(sha256d(self.preimage_head(at) + end), 'big') for at in self.lock.codes]

    def search(self, limit=None, start_seq=1, step=1):
        """Find a transaction that passes on coarse values: sets seq and locktime, returns ([(entry, e)], tries)."""
        lock, tries = self.lock, 0
        f = min(range(lock.h), key=lambda i: lock.D[i])               # the strictest position first
        for sq in range(start_seq, 1 << 31, step):              # step > 1: one share of a parallel search
            self.seq = SEQ_NO_RELATIVE | sq
            h1 = hashlib.sha256(self.preimage_head(lock.codes[f]))
            h0 = hashlib.sha256(self.preimage_head(lock.codes[f + 1]))
            for lt in range(LOCKTIME_START, LOCKTIME_START + LOCKTIME_COUNT):
                tries += 1
                end = struct.pack('<II', lt, 1)
                x = h1.copy(); x.update(end); y = h0.copy(); y.update(end)
                z1 = int.from_bytes(sha256(x.digest()), 'big'); z0 = int.from_bytes(sha256(y.digest()), 'big')
                if candidates(lock, 2 * (z0 - z1) % N, lock.D[f]):
                    self.locktime = lt
                    z = self.digests()
                    cand = [candidates(lock, 2 * (z[i + 1] - z[i]) % N, lock.D[i]) for i in range(lock.h)]
                    if all(cand):
                        if lock.tagged:
                            got = tag_assign(cand)
                            if got: self.tags = got[1]; return got[0], tries
                        else:
                            sol = assign(cand)
                            if sol: return sol, tries
                if limit and tries >= limit: return None, tries

    def request(self, sol, prev_tx=None, keyfirst=False):
        """FVPS v2 with the deposit transaction prev_tx (raw bytes, what the KEY accepts since 6 Dec 2026, audit F1);
        without it v1, the part the KEY's ESP32 hands its G0 after proving the amount. keyfirst makes it v3 (docs 13):
        the same bytes, but the KEY must match it to a payment it approved and to the nonce it drew (needs prev_tx)."""
        if keyfirst and prev_tx is None: raise ValueError('a v3 (KEY-first) request carries the deposit transaction')
        ver = 3 if keyfirst else (1 if prev_tx is None else 2)
        b = b'FVPS' + bytes([ver, self.lock.level]) + struct.pack('<I', self.lock.index) + self.lock.program
        b += self.prev + struct.pack('<IqII', self.vout, self.amount, self.seq, self.locktime)
        b += bytes([len(self.outputs)]) + b''.join(struct.pack('<q', v) + bytes([len(s)]) + s for v, s in self.outputs)
        b += b''.join(bytes([j, 0 if e == 1 else 1]) for j, e in sol)
        if self.lock.tagged: b += bytes(self.tags)
        if prev_tx is not None:
            if txid_of(prev_tx) != self.prev: raise ValueError('the deposit transaction is not the one spent')
            b += struct.pack('<H', len(prev_tx)) + prev_tx
        return b

    def transaction(self, answer):
        """The signed transaction from the KEY's FVPW answer, the script appended."""
        if answer[:4] != b'FVPW' or answer[4] != 1: raise ValueError('not an FVPW v1 answer')
        n, k, items = answer[5], 6, []
        for _ in range(n):
            ln = answer[k]; items.append(answer[k + 1:k + 1 + ln]); k += 1 + ln
        if k != len(answer): raise ValueError('trailing bytes')
        items.append(self.lock.script)
        tx = struct.pack('<i', 2) + b'\x00\x01' + b'\x01' + self.prev + struct.pack('<I', self.vout) + b'\x00'
        tx += struct.pack('<I', self.seq) + bytes([len(self.outputs)]) + self.outs()
        tx += varint(len(items)) + b''.join(varint(len(x)) + x for x in items)
        return tx + struct.pack('<I', self.locktime), items


# ---------------------------------------------------------------- the strong option: the KEY first, with change (docs 13)
# The KEY is shown the whole payment and the owner approves it, then the KEY draws a uniform nonce it carries in an
# OP_RETURN output, before any search. The phone cannot change the payment or predict the nonce, so it cannot steer the
# search or line up a theft in advance, and a spend may now carry change. The crypto of the open is unchanged: the KEY
# reveals the openings for the transaction it is given (here the existing host signer), the request carrying every
# output, the OP_RETURN among them. What is new on the KEY is binding the payment and the nonce (the record), built in C.
NONCE_LEN = 32
CHANGE_NONE, CHANGE_VAULT, CHANGE_ADDR = 0, 1, 2


def opreturn(nonce):
    """The nonce output: value 0, script OP_RETURN PUSH32 <nonce> (43 vB)."""
    if len(nonce) != NONCE_LEN: raise ValueError('the nonce is 32 bytes')
    return (0, b'\x6a\x20' + nonce)


def keyfirst_outputs(recipients, nonce, change=None):
    """The outputs of a KEY-first spend, in the order the KEY recomputes: the recipient outputs, then the change
    output if any, then the nonce output last. change is None, or (value, scriptPubKey)."""
    outs = list(recipients)
    if change is not None: outs.append(change)
    outs.append(opreturn(nonce))
    return outs


def approve_request(lock, prev_txid, vout, amount, recipients, prev_tx, change=CHANGE_NONE, change_amount=0, change_spk=None):
    """FVPN v1 (docs 13.2): the payment the phone asks the KEY to approve, before any search. Recipient outputs only;
    the change is named by a flag, not built yet (the KEY builds a new-vault change)."""
    if txid_of(prev_tx) != prev_txid: raise ValueError('the deposit transaction is not the one spent')
    b = b'FVPN' + bytes([1, lock.level]) + struct.pack('<I', lock.index) + lock.program
    b += prev_txid + struct.pack('<Iq', vout, amount)
    b += bytes([len(recipients)]) + b''.join(struct.pack('<q', v) + bytes([len(s)]) + s for v, s in recipients)
    b += bytes([change])
    if change != CHANGE_NONE:
        b += struct.pack('<q', change_amount)
        if change == CHANGE_ADDR: b += bytes([len(change_spk)]) + change_spk
    return b + struct.pack('<H', len(prev_tx)) + prev_tx


def parse_nonce_reply(blob):
    """FVNR v1 (docs 13.2): the KEY's nonce, and the change vault's FVPL when the change goes into a new vault.
    Returns (nonce, change_flag, change_lock_blob_or_None)."""
    if blob[:4] != b'FVNR' or blob[4] != 1: raise ValueError('not an FVNR v1 reply')
    nonce = blob[5:5 + NONCE_LEN]; change = blob[5 + NONCE_LEN]; k = 6 + NONCE_LEN
    lock_blob = None
    if change == CHANGE_VAULT:
        ln = struct.unpack('<H', blob[k:k + 2])[0]; lock_blob = blob[k + 2:k + 2 + ln]; k += 2 + ln
    if k != len(blob): raise ValueError('trailing bytes')
    return nonce, change, lock_blob


class ApprovedRecord:
    """What the KEY keeps between the approve (FVPN) and the open (FVPS v3): the nonce it drew, the change vault it
    made, and the payment it approved, so it opens only for exactly that. Keyed by the payment's fingerprint."""
    __slots__ = ('nonce', 'change', 'change_index', 'fee', 'fingerprint', 'opened')
    def __init__(self, nonce, change, change_index, fee, fingerprint):
        self.nonce, self.change, self.change_index, self.fee = nonce, change, change_index, fee
        self.fingerprint, self.opened = fingerprint, False


def payment_fingerprint(lock, prev_txid, vout, amount, recipients, change, change_amount, change_spk):
    """A hash of everything the owner approved, so the open can be matched to it and nothing else."""
    h = hashlib.sha256()
    h.update(lock.program + prev_txid + struct.pack('<Iq', vout, amount) + bytes([len(recipients)]))
    for v, s in recipients: h.update(struct.pack('<q', v) + bytes([len(s)]) + s)
    h.update(bytes([change]) + struct.pack('<q', change_amount) + (change_spk or b''))
    return h.digest()


class ReferenceKey:
    """The KEY's side of the strong option, as a reference for the firmware and the apps (not the real signer: the
    open's crypto stays with g0/src/pqv.c). It draws the nonce, makes a new-vault change, keeps the record, and
    enforces at the open that the spend is the approved payment, with the drawn nonce, inside the room."""
    def __init__(self, seed_hex, derive_lock, rng=None):
        self.seed = seed_hex; self.derive_lock = derive_lock       # derive_lock(index) -> PublicLock, as the KEY would make it
        self.records = {}                                          # fingerprint -> ApprovedRecord
        import os as _os
        self.rng = rng or (lambda n: _os.urandom(n))

    def approve(self, fvpn, prove_amount):
        """Handle FVPN: prove the amount, (the owner approves), draw the nonce, make the change vault, record, FVNR.
        prove_amount(prev_tx, prev_txid, vout) -> the amount the deposit pays, as the ESP32/KEY check it."""
        if fvpn[:4] != b'FVPN' or fvpn[4] != 1: raise ValueError('not an FVPN v1 request')
        level, index = fvpn[5], struct.unpack('<I', fvpn[6:10])[0]; program = fvpn[10:42]
        prev_txid = fvpn[42:74]; vout, amount = struct.unpack('<Iq', fvpn[74:86]); k = 86
        nouts = fvpn[k]; k += 1; recipients = []
        for _ in range(nouts):
            v = struct.unpack('<q', fvpn[k:k + 8])[0]; ln = fvpn[k + 8]; s = fvpn[k + 9:k + 9 + ln]
            recipients.append((v, s)); k += 9 + ln
        change = fvpn[k]; k += 1; change_amount, change_spk = 0, None
        if change != CHANGE_NONE:
            change_amount = struct.unpack('<q', fvpn[k:k + 8])[0]; k += 8
            if change == CHANGE_ADDR: ln = fvpn[k]; change_spk = fvpn[k + 1:k + 1 + ln]; k += 1 + ln
        plen = struct.unpack('<H', fvpn[k:k + 2])[0]; prev_tx = fvpn[k + 2:k + 2 + plen]; k += 2 + plen
        if k != len(fvpn): raise ValueError('trailing bytes in FVPN')
        if txid_of(prev_tx) != prev_txid or prove_amount(prev_tx, prev_txid, vout) != amount:
            raise ValueError('the deposit does not prove the amount')               # the KEY refuses before approval
        spent = sum(v for v, _ in recipients) + (change_amount if change != CHANGE_NONE else 0)
        if spent > amount: raise ValueError('the outputs are more than the amount')
        fee = amount - spent
        change_lock = None; change_index = None
        if change == CHANGE_VAULT:
            change_index = index + 1; change_lock = self.derive_lock(change_index); change_spk = change_lock.spk()
        fp = payment_fingerprint(_Prog(program), prev_txid, vout, amount,
                                 recipients, change, change_amount, change_spk)
        nonce = self.rng(NONCE_LEN)
        self.records[fp] = ApprovedRecord(nonce, change, change_index, fee, fp)
        out = b'FVNR' + bytes([1]) + nonce + bytes([change])
        if change == CHANGE_VAULT: out += struct.pack('<H', len(change_lock.blob)) + change_lock.blob
        return out, {'recipients': recipients, 'change': change, 'change_amount': change_amount,
                     'change_spk': change_spk, 'change_lock': change_lock, 'fee': fee, 'nonce': nonce}

    def open_check(self, lock, sp, recipients, change, change_amount, change_spk):
        """What a v3 open must satisfy beyond the v2 checks (docs 13.2): an approved record, the drawn nonce in the
        last output, the approved outputs, and a nonce inside the room. Returns the record, or raises."""
        fp = payment_fingerprint(lock, sp.prev, sp.vout, sp.amount, recipients, change, change_amount, change_spk)
        rec = self.records.get(fp)
        if rec is None: raise ValueError('no approved record for this payment')
        if rec.opened: raise ValueError('already opened')
        if sp.outputs[-1] != opreturn(rec.nonce): raise ValueError('the last output is not the nonce the KEY drew')
        if not nonce_allowed(lock, sp.seq, sp.locktime): raise ValueError('the nonce is outside the room')
        rec.opened = True
        return rec


class _Prog:
    """A stand-in carrying only .program, so payment_fingerprint can be taken from an FVPN before the lock is rebuilt."""
    __slots__ = ('program',)
    def __init__(self, program): self.program = program
