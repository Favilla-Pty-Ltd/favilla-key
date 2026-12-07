#!/usr/bin/env python3
"""g0_ramscan.py: look for a seed's secrets in a dump of the G0's RAM or flash.

11fn (26 Nov 2026, issue #77, the G0 half): the ESP32 has `mem scan`; the G0
has no console, so its memory is read from outside with an ST-LINK (dev units
only: RDP level 0) and searched here, on the PC.

    python tools/g0_ramscan.py g0_ram.bin [g0_flash.bin ...]

The words of the THROWAWAY seed on the KEY are asked for with hidden input
(never on the command line, so they stay out of the shell history). From them
it works out, with no passphrase:

    entropy, word indices (2-byte LE), BIP-39 seed (both halves),
    BIP-32 master key and chain code, the Nostr key on both paths
    (NIP-06 m/44'/1237'/0'/0/0, and the pre-Dec 2026 Favilla m/44'/1237'/0'/0'/0'),
    BIP-84 account key and chain code m/84'/0'/0',
    BIP-48 multisig account key and chain code m/48'/0'/0'/2'

and searches every file for each one's first 16 bytes at any byte offset, in
both byte orders (a 32-byte key may sit in RAM as little-endian words).
Standard library only (a small secp256k1 point multiply for the two
unhardened NIP-06 steps). The self-test checks NIP-06's own test vector.

    python tools/g0_ramscan.py --selftest

plants every needle in random data and checks that each one is found.
NEVER use it with a seed that guards anything.
"""
import getpass, hashlib, hmac, os, re, sys

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
H = 0x80000000


def wordlist():
    here = os.path.dirname(os.path.abspath(__file__))
    src = open(os.path.join(here, "..", "src", "bip39_wordlist.h"), encoding="utf-8").read()
    words = re.findall(r'"([a-z]+)"', src)
    if len(words) != 2048:
        sys.exit(f"wordlist: found {len(words)} words in src/bip39_wordlist.h, expected 2048")
    return words


def entropy_of(words, wl):
    idx = [wl.index(w) for w in words]
    bits = "".join(f"{i:011b}" for i in idx)
    ent_bits = len(bits) * 32 // 33
    ent = int(bits[:ent_bits], 2).to_bytes(ent_bits // 8, "big")
    cs = len(bits) - ent_bits
    want = int(bits[ent_bits:], 2)
    got = hashlib.sha256(ent).digest()[0] >> (8 - cs)
    if want != got:
        raise ValueError("checksum does not match: check the words")
    return ent, idx


P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)


def point(k):
    r, q, n = None, G, int.from_bytes(k, "big")
    while n:
        if n & 1:
            r = _add(r, q)
        q = _add(q, q)
        n >>= 1
    return r


def ser_p(k):
    x, y = point(k)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def ckd(k, c, i):
    data = (b"\x00" + k if i >= H else ser_p(k)) + i.to_bytes(4, "big")
    d = hmac.new(c, data, hashlib.sha512).digest()
    k2 = (int.from_bytes(d[:32], "big") + int.from_bytes(k, "big")) % N
    return k2.to_bytes(32, "big"), d[32:]


def path(k, c, p):
    for i in p:
        k, c = ckd(k, c, i)
    return k, c


def needles(words):
    wl = wordlist()
    ent, idx = entropy_of(words, wl)
    seed = hashlib.pbkdf2_hmac("sha512", " ".join(words).encode(), b"mnemonic", 2048)
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    mk, mc = I[:32], I[32:]
    # The KEY used m/44'/1237'/0'/0'/0' until 11fo (all hardened), and NIP-06
    # m/44'/1237'/0'/0/0 from 11fo on: search for both.
    nk, _ = path(mk, mc, [H + 44, H + 1237, H + 0, H + 0, H + 0])   # pre-Dec 2026 Favilla path
    sn, _ = path(mk, mc, [H + 44, H + 1237, H + 0, 0, 0])           # NIP-06 (11fo on)
    ak, ac = path(mk, mc, [H + 84, H + 0, H + 0])
    sk, sc = path(mk, mc, [H + 48, H + 0, H + 0, H + 2])
    out = [
        ("entropy", ent[:16]),
        ("word indices (LE)", b"".join(i.to_bytes(2, "little") for i in idx)[:16]),
        ("BIP-39 seed (first half)", seed[:16]), ("BIP-39 seed (second half)", seed[32:48]),
        ("BIP-32 master key", mk), ("BIP-32 master chain", mc),
        ("Nostr key (pre-Dec 2026)", nk), ("Nostr key (NIP-06)", sn),
        ("BIP-84 account key", ak), ("BIP-84 account chain", ac),
        ("BIP-48 multisig key", sk), ("BIP-48 multisig chain", sc),
    ]
    if len(ent) > 16:
        out.insert(1, ("entropy (second half)", ent[16:32]))
    res = []
    for name, b in out:
        res.append((name, b[:16]))
        if len(b) >= 32:
            res.append((name + " (byte-reversed)", b[::-1][:16]))
    return res


def scan(data, ndl):
    hits = []
    for name, n in ndl:
        start = 0
        while True:
            at = data.find(n, start)
            if at < 0:
                break
            hits.append((name, at))
            start = at + 1
    return hits


def selftest():
    words = ("abandon " * 11 + "about").split()
    ndl = needles(words)
    # The BIP-39 test vector: seed for "abandon x11 about" with no passphrase
    seed = hashlib.pbkdf2_hmac("sha512", " ".join(words).encode(), b"mnemonic", 2048)
    assert seed.hex().startswith("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"), "BIP-39 vector"
    v = "leader monkey parrot ring guide accident before fence cannon height naive bean"
    vs = hashlib.pbkdf2_hmac("sha512", v.encode(), b"mnemonic", 2048)
    vI = hmac.new(b"Bitcoin seed", vs, hashlib.sha512).digest()
    assert path(vI[:32], vI[32:], [H + 44, H + 1237, H, 0, 0])[0].hex() == \
        "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a", "NIP-06 vector"
    blob = bytearray(os.urandom(144 * 1024))
    for i, (_, n) in enumerate(ndl):
        off = 97 + i * 1031
        blob[off:off + 16] = n
    hits = scan(bytes(blob), ndl)
    found = {h[0] for h in hits}
    missing = [n for n, _ in ndl if n not in found]
    clean = scan(os.urandom(144 * 1024), ndl)
    print(f"selftest: {len(ndl)} needles, {len(found)} found in the planted blob, {len(clean)} in clean random data")
    if missing or clean:
        print("selftest FAILED:", missing, clean)
        return 1
    print("selftest PASS")
    return 0


def main(argv):
    if "--selftest" in argv:
        return selftest()
    files = [a for a in argv if not a.startswith("-")]
    if not files:
        print(__doc__)
        return 2
    raw = getpass.getpass("Words of the THROWAWAY seed (hidden, space separated): ")
    # A Ctrl+V into a hidden prompt on Windows arrives as a literal \x16 (and
    # right-click paste can bring \r): keep letters and spaces only.
    words = "".join(ch if ch.isalpha() else " " for ch in raw.lower()).split()
    raw = None
    if len(words) not in (12, 15, 18, 21, 24):
        print(f"{len(words)} words read: need 12 or 24")
        return 2
    try:
        ndl = needles(words)
    except ValueError as e:
        print(e)
        return 2
    words = None
    total = 0
    for f in files:
        data = open(f, "rb").read()
        hits = scan(data, ndl)
        total += len(hits)
        print(f"{f}: {len(data)} bytes, {len(hits)} hit(s)")
        for name, at in hits[:40]:
            print(f"   HIT {name:34s} at offset 0x{at:06x}")
    print("RESULT:", "none found. No copy of the seed, its entropy or its keys in any file." if total == 0 else f"{total} cop{'y' if total == 1 else 'ies'} found. Send this output.")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
