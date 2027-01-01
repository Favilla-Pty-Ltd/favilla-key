#!/usr/bin/env python3
"""The 7 words the KEY makes from 30 dice rolls (docs/PASSPHRASE_CARD.md, "From dice"), worked out away from the KEY.

  python3 tools/passphrase_from_dice.py 314153265351413263415265341256

For checking the KEY with TEST rolls. Rolls typed into a computer are no longer secret: do not use their words.
"""
import hashlib, os, re, sys

def words(rolls):
    wl = re.findall(r'"([a-z]+)"', open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../src/bip39_wordlist.h')).read())
    bits = f"{int.from_bytes(hashlib.sha256(rolls.encode()).digest(), 'big'):0256b}"[:66]
    check = hashlib.sha256(b'FAVILLA-PASSPHRASE-V1' + int(bits + '0' * 6, 2).to_bytes(9, 'big')).digest()
    return [wl[int(bits[i:i + 11], 2)] for i in range(0, 66, 11)] + [wl[int.from_bytes(check[:2], 'big') >> 5]]

if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch('[1-6]{30}', sys.argv[1]): sys.exit(__doc__)
    print(' '.join(words(sys.argv[1])))
