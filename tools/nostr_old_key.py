#!/usr/bin/env python3
"""nostr_old_key.py: the nsec a KEY set up before Dec 2026 made from its words.

Until 11fo the KEY took the Nostr key from the words on m/44'/1237'/0'/0'/0'
(all five steps hardened). NIP-06, and the KEY from 11fo on, use
m/44'/1237'/0'/0/0. So the same words now give a different npub. If your
Nostr account came from the words on an older KEY, this prints its nsec, so
it can be kept with the words and brought back with Import nsec.

    python tools/nostr_old_key.py

Run it OFFLINE, on your own computer. The words are asked for with hidden
input (never on the command line). It prints both npubs, so you can see which
one is your account, then the nsec of the old one. If the "qrcode" package is
installed it also draws the nsec as a QR code in the terminal for the KEY to
scan. Clear the screen afterwards. Standard library only otherwise.
"""
import getpass, hashlib, hmac, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from g0_ramscan import H, entropy_of, path, point, wordlist  # noqa: E402

CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(v):
    g = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    c = 1
    for x in v:
        b = c >> 25
        c = (c & 0x1FFFFFF) << 5 ^ x
        for i in range(5):
            c ^= g[i] if (b >> i) & 1 else 0
    return c


def bech32(hrp, data):
    acc = bits = 0
    out = []
    for x in data:
        acc = (acc << 8) | x
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    e = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    p = _polymod(e + out + [0] * 6) ^ 1
    return hrp + "1" + "".join(CH[d] for d in out + [(p >> 5 * (5 - i)) & 31 for i in range(6)])


def keys(words):
    entropy_of(words, wordlist())   # checks every word and the checksum
    seed = hashlib.pbkdf2_hmac("sha512", " ".join(words).encode(), b"mnemonic", 2048)
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    old, _ = path(I[:32], I[32:], [H + 44, H + 1237, H, H, H])
    std, _ = path(I[:32], I[32:], [H + 44, H + 1237, H, 0, 0])
    return old, std


def npub(k):
    return bech32("npub", point(k)[0].to_bytes(32, "big"))


def selftest():
    v = "leader monkey parrot ring guide accident before fence cannon height naive bean".split()
    old, std = keys(v)
    ok = std.hex() == "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a" and \
        old.hex() == "0abe8fbc1793eeea6d8fca5a981442389e22310402e6dbe0058eaf468d0ea46c"
    print("selftest", "PASS" if ok else "FAILED")
    return 0 if ok else 1


def main(argv):
    if "--selftest" in argv:
        return selftest()
    raw = getpass.getpass("Your seed words (hidden, space separated): ")
    words = "".join(ch if ch.isalpha() else " " for ch in raw.lower()).split()
    raw = None
    if len(words) not in (12, 15, 18, 21, 24):
        print(f"{len(words)} words read: need 12 or 24")
        return 2
    try:
        old, std = keys(words)
    except ValueError as e:
        print(e)
        return 2
    words = None
    print()
    print("Your Nostr account from these words:")
    print("  on a KEY set up before Dec 2026:  ", npub(old))
    print("  on the standard NIP-06 path:      ", npub(std))
    print()
    print("If the first one is the account people follow, this is its nsec. Keep it")
    print("with your words, offline. It is your Nostr account: anyone with it is you.")
    print()
    nsec = bech32("nsec", old)
    print("  ", nsec)
    try:
        import qrcode  # optional
        q = qrcode.QRCode(border=2)
        q.add_data(nsec)
        q.make(fit=True)
        print()
        q.print_ascii(invert=True)
    except ImportError:
        pass
    nsec = old = std = None
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
