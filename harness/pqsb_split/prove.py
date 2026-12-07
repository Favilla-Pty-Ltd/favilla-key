"""Prove a quantum-safe vault spend from the chain (docs/PQSB_SPLIT.md), with nothing but Python 3.

6 Dec 2026. Give it a spend's txid (it fetches the spend and the deposit from mempool.space, a public site that
sees the lookup) or the two raw transactions, and optionally the vault's public lock (FVPL, the 2,209 bytes the
phone was given). It prints each check as PASS or FAIL:

  1. the coin was locked by this script: SHA-256 of the witness script is the vault address's program
  2. the script is SegWit PQSB's lock with pins: rebuilt from its own 79 commitments and key at a known level,
     byte for byte
  3. the spend opened 9 commitments: each opening's HASH160 is one of the 79, and each pin's RIPEMD-160 is too
  4. every signature check of every position, and the co-signature, over the BIP-143 digests of this spend
     (Bitcoin's own nodes ran these too; they are repeated here so nothing is taken on trust)
  5. with the FVPL: the script rebuilt from the FVPL is the one on the chain, and for each opened secret the
     top 51 bits are what the phone was given, the other 204 bits were never on the phone

  python3 prove.py --txid TXID [--fvpl HEX_OR_FILE]
  python3 prove.py --tx HEX_OR_FILE --deposit HEX_OR_FILE [--fvpl HEX_OR_FILE]
  python3 prove.py --vectors            (the public test vector in vectors.json, offline)

Our own code (no libraries); the script layout is PQSB's (github.com/EspressoSystems/PQSB), rebuilt by phone.py.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phone  # noqa: E402

N = phone.N
P_FIELD = 2 ** 256 - 2 ** 32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


# ---------------------------------------------------------------- hashes
def ripemd160(b):
    try:
        return hashlib.new('ripemd160', b).digest()
    except ValueError:                       # some OpenSSL builds leave it out: our own
        return _ripemd160(b)


def _ripemd160(msg):
    f = [lambda x, y, z: x ^ y ^ z, lambda x, y, z: (x & y) | (~x & z), lambda x, y, z: (x | ~y) ^ z,
         lambda x, y, z: (x & z) | (y & ~z), lambda x, y, z: x ^ (y | ~z)]
    rl = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    rr = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    sl = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    sr = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    kl, kr = [0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E], [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0]
    rol = lambda x, n: ((x << n) | (x >> (32 - n))) & 0xffffffff
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    m = msg + b'\x80' + b'\x00' * ((55 - len(msg)) % 64) + struct.pack('<Q', 8 * len(msg))
    for o in range(0, len(m), 64):
        x = struct.unpack('<16I', m[o:o + 64])
        al, bl, cl, dl, el = h; ar, br, cr, dr, er = h
        for j in range(80):
            r = j // 16
            t = rol((al + (f[r](bl, cl, dl) & 0xffffffff) + x[rl[j]] + kl[r]) & 0xffffffff, sl[j]) + el
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t & 0xffffffff
            t = rol((ar + (f[4 - r](br, cr, dr) & 0xffffffff) + x[rr[j]] + kr[r]) & 0xffffffff, sr[j]) + er
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t & 0xffffffff
        t = (h[1] + cl + dr) & 0xffffffff
        h[1] = (h[2] + dl + er) & 0xffffffff; h[2] = (h[3] + el + ar) & 0xffffffff
        h[3] = (h[4] + al + br) & 0xffffffff; h[4] = (h[0] + bl + cr) & 0xffffffff; h[0] = t
    return struct.pack('<5I', *h)


def hash160(b): return ripemd160(hashlib.sha256(b).digest())


# ---------------------------------------------------------------- secp256k1, verify only
def _add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P_FIELD == 0: return None
    if p == q: m = 3 * p[0] * p[0] * pow(2 * p[1], -1, P_FIELD)
    else: m = (q[1] - p[1]) * pow(q[0] - p[0], -1, P_FIELD)
    x = (m * m - p[0] - q[0]) % P_FIELD
    return x, (m * (p[0] - x) - p[1]) % P_FIELD


def _mul(k, p):
    r = None
    while k:
        if k & 1: r = _add(r, p)
        p = _add(p, p); k >>= 1
    return r


def lift(pub):
    if len(pub) != 33 or pub[0] not in (2, 3): return None
    x = int.from_bytes(pub[1:], 'big'); y2 = (x ** 3 + 7) % P_FIELD
    y = pow(y2, (P_FIELD + 1) // 4, P_FIELD)
    if y * y % P_FIELD != y2: return None
    return (x, y if y % 2 == pub[0] % 2 else P_FIELD - y)


def der(sig):
    """Strict DER with sighash ALL: (r, s), or None."""
    if len(sig) < 9 or sig[-1] != 1 or sig[0] != 0x30 or sig[1] != len(sig) - 3: return None
    k, out = 2, []
    for _ in range(2):
        if sig[k] != 2: return None
        n = sig[k + 1]; v = sig[k + 2:k + 2 + n]
        if not n or v[0] & 0x80 or (n > 1 and v[0] == 0 and not v[1] & 0x80): return None
        out.append(int.from_bytes(v, 'big')); k += 2 + n
    return tuple(out) if k == len(sig) - 1 else None


def verify(pub, z, sig):
    q, rs = lift(pub), der(sig)
    if not q or not rs: return False
    r, s = rs
    if not (0 < r < N and 0 < s < N): return False
    w = pow(s, -1, N)
    p = _add(_mul(z * w % N, G), _mul(r * w % N, q))
    return p is not None and p[0] % N == r


# ---------------------------------------------------------------- transactions
def parse_tx(tx):
    k = 4; segwit = tx[4:6] == b'\x00\x01'
    if segwit: k = 6

    def vi():
        nonlocal k
        v = tx[k]; k += 1
        if v == 0xfd: v = struct.unpack('<H', tx[k:k + 2])[0]; k += 2
        elif v == 0xfe: v = struct.unpack('<I', tx[k:k + 4])[0]; k += 4
        elif v == 0xff: v = struct.unpack('<Q', tx[k:k + 8])[0]; k += 8
        return v
    ins, outs = [], []
    for _ in range(vi()):
        prev, vout = tx[k:k + 32], struct.unpack('<I', tx[k + 32:k + 36])[0]; k += 36
        n = vi(); k += n; seq = struct.unpack('<I', tx[k:k + 4])[0]; k += 4
        ins.append({'prev': prev, 'vout': vout, 'seq': seq, 'witness': []})
    for _ in range(vi()):
        v = struct.unpack('<q', tx[k:k + 8])[0]; k += 8; n = vi(); outs.append((v, tx[k:k + n])); k += n
    if segwit:
        for i in ins:
            for _ in range(vi()):
                n = vi(); i['witness'].append(tx[k:k + n]); k += n
    lt = struct.unpack('<I', tx[k:k + 4])[0]
    if k + 4 != len(tx): raise ValueError('extra bytes after the transaction')
    return {'version': struct.unpack('<i', tx[:4])[0], 'ins': ins, 'outs': outs, 'locktime': lt,
            'txid': phone.txid_of(tx)}


def fetch(txid):
    url = 'https://mempool.space/api/tx/%s/hex' % txid
    with urllib.request.urlopen(url, timeout=30) as r:
        return bytes.fromhex(r.read().decode().strip())


def load(v):
    """Hex, a file of hex, or the iPhone app's descriptor form fvpl(<hex>)."""
    if v and os.path.exists(v): v = open(v).read()
    if not v: return None
    v = ''.join(v.split())
    if v.startswith('fvpl(') and v.endswith(')'): v = v[5:-1]
    try:
        return bytes.fromhex(v)
    except ValueError:
        sys.exit('Not hex: %r... Paste the copied text itself (the vault lock is 4,418 hex characters starting 4656504c), or a file holding it.' % v[:20])


# ---------------------------------------------------------------- the proof
class Lock:
    """The lock as read from the chain, in the shape phone.Spend needs."""
    def __init__(self, script, codes): self.script, self.codes = script, codes


def prove(spend_raw, deposit_raw, fvpl=None):
    fails = []

    def check(ok, what):
        print(('  PASS  ' if ok else '  FAIL  ') + what)
        if not ok: fails.append(what)
        return ok

    tx, dep = parse_tx(spend_raw), parse_tx(deposit_raw)
    print('spend   %s' % tx['txid'][::-1].hex())
    print('deposit %s' % dep['txid'][::-1].hex())
    vin = next((i for i, x in enumerate(tx['ins']) if x['prev'] == dep['txid']), None)
    if not check(vin is not None, 'the spend spends the deposit'): return fails
    inp = tx['ins'][vin]
    value, spk = dep['outs'][inp['vout']]
    print('vault   output %d of the deposit, %d sats' % (inp['vout'], value))

    print('\n1. The lock')
    w = inp['witness']
    script = w[-1] if w else b''
    check(len(spk) == 34 and spk[:2] == b'\x00\x20', 'the vault output is P2WSH (an address that is the hash of a script)')
    check(hashlib.sha256(script).digest() == spk[2:], 'SHA-256 of the %d-byte witness script is that address: this script, and only this one, was the lock' % len(script))

    print('\n2. It is SegWit PQSB\'s lock with pins')
    coms = [script[21 * (phone.NUM - 1 - j) + 1:21 * (phone.NUM - j)] for j in range(phone.NUM)]
    ok_pushes = all(script[21 * j] == 20 for j in range(phone.NUM))
    pub = script[-34:-1] if len(script) > 35 and script[-35] == 33 else b''
    level = None
    for lv, D in phone.LAYOUTS.items():
        try:
            s2, codes = phone.script_of(coms, pub, D)
        except Exception:
            continue
        if s2 == script: level, layout, codes = lv, D, codes; break
    check(ok_pushes and level is not None,
          'the script is rebuilt byte for byte from its own 79 commitments and its key, at level %s' %
          (level if level else '?') + (' (test layout)' if level == 0 else ''))
    if level is None: return fails
    print('        79 commitments of 20 bytes (HASH160), 9 positions, the first 4 pinned; position lengths %s' % list(layout))

    print('\n3. The openings')
    items = w[:-1]
    expect = 1 + 4 * 6 + 5 * 5
    if not check(len(items) == expect, '%d witness items below the script (the co-signature, then per position: pin, T, A, opening, B, pick)' % len(items)):
        return fails
    pos, k = {}, 1
    for i in reversed(range(phone.H)):
        tag = None
        if i < phone.K: tag = items[k]; k += 1
        T, A, Sg, B, idx = items[k:k + 5]; k += 5
        pos[i] = {'tag': tag, 'T': T, 'A': A, 'S': Sg, 'B': B}
    opened = []
    for i in range(phone.H):
        h = hash160(pos[i]['S'])
        j = coms.index(h) if h in coms else None
        opened.append(j)
        check(j is not None, 'position %d: its opening hashes (HASH160) to commitment %s' % (i, j))
    check(len(set(opened)) == phone.H, 'nine different commitments opened, of 79')
    for i in range(phone.K):
        r = ripemd160(pos[i]['tag'])
        check(r in coms, 'pin %d: RIPEMD-160 of its 32-byte tag is commitment %s (the tag is SHA-256 of that commitment\'s opening, not the opening)' % (i, coms.index(r) if r in coms else None))
    check(all(len(pos[i]['T']) == layout[i] for i in range(phone.H)), 'each position\'s T has exactly that position\'s length')

    print('\n4. The signature checks, over this spend\'s own digests')
    sp = phone.Spend(Lock(script, codes), inp['prev'], inp['vout'], value, tx['outs'])
    sp.seq, sp.locktime = inp['seq'], tx['locktime']
    if tx['version'] != 2 or len(tx['ins']) != 1:
        print('        (the digests are worked out for a version 2 transaction with one input, as the KEY makes them)')
    z = sp.digests()
    allok = True
    for i in range(phone.H):
        p = pos[i]
        ok = (verify(p['A'], z[i], p['S']) and verify(p['B'], z[i], p['T']) and
              verify(p['B'], z[i + 1], p['S']) and verify(p['A'], z[i + 1], p['T']))
        allok &= ok
        if not ok: check(False, 'position %d: the four signature checks' % i)
    check(allok, 'all 36 signature checks of the 9 positions hold')
    check(verify(pub, z[9], items[0]), 'the co-signature holds under the key in the script (the ordinary layer)')
    check(inp['seq'] & 0x80000000 and phone.LOCKTIME_START <= tx['locktime'] < phone.LOCKTIME_START + phone.LOCKTIME_COUNT,
          'no time lock (sequence bit 31 set, locktime %d, in 1985 to 2002)' % tx['locktime'])

    if fvpl:
        print('\n5. What the phone held (the FVPL)')
        lock = phone.PublicLock(fvpl)
        check(lock.script == script, 'the script rebuilt from the FVPL is the one on the chain (vault %d, level %d)' % (lock.index, lock.level))
        for i, j in enumerate(opened):
            r, s = der(pos[i]['S'])
            check(s >> phone.P == lock.coarse[j],
                  'commitment %2d: the phone had s >> 204 = %014x; the chain shows the whole s; the low 204 bits were never on the phone' % (j, lock.coarse[j]))
        print('        The other 70 secrets: 51 of 255 bits on the phone, never opened.')

    print('\n' + ('ALL PASS' if not fails else '%d FAILED' % len(fails)))
    return fails


def main():
    a = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    a.add_argument('--txid'); a.add_argument('--tx'); a.add_argument('--deposit'); a.add_argument('--fvpl')
    a.add_argument('--vectors', action='store_true')
    o = a.parse_args()
    if o.vectors:
        V = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vectors.json')))
        f = prove(bytes.fromhex(V['tx_hex']), bytes.fromhex(V['funding']['tx_hex']), bytes.fromhex(V['fvpl_hex']))
    elif o.txid:
        print('Fetching from mempool.space (a public site; it sees which transactions you look up).')
        raw = fetch(o.txid)
        t = parse_tx(raw)
        prevs = [x['prev'][::-1].hex() for x in t['ins']]
        dep = None
        for p in prevs:
            d = fetch(p)
            if any(len(s) == 34 and s[:2] == b'\x00\x20' for _, s in parse_tx(d)['outs']): dep = d; break
        f = prove(raw, dep or fetch(prevs[0]), load(o.fvpl))
    elif o.tx and o.deposit:
        f = prove(load(o.tx), load(o.deposit), load(o.fvpl))
    else:
        a.print_help(); sys.exit(2)
    sys.exit(1 if f else 0)


if __name__ == '__main__':
    main()
