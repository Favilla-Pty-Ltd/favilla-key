# Seeds with the answers from embit (an independent Bitcoin library): one line per seed,
#   seed hex | nostr key | npub hex | addresses m/84'/0'/0'/0/0..2 and /1/0
# The first two are published: BIP-84's own test words, and NIP-06's.
import os, sys, random
from embit import bip32, bip39, script
n = int(sys.argv[1]) if len(sys.argv) > 1 else 300
random.seed(160)
H = 0x80000000
def line(seed):
    r = bip32.HDKey.from_seed(seed)
    k = r.derive([H + 44, H + 1237, H, 0, 0]).key
    a = r.derive([H + 84, H, H])
    ad = [script.p2wpkh(a.derive(p).key.get_public_key()).address() for p in ([0, 0], [0, 1], [0, 2], [1, 0])]
    return " ".join([seed.hex(), k.secret.hex(), k.get_public_key().xonly().hex()] + ad)
A = line(bip39.mnemonic_to_seed("abandon " * 11 + "about"))
assert "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" in A        # BIP-84's published first address
B = line(bip39.mnemonic_to_seed("leader monkey parrot ring guide accident before fence cannon height naive bean"))
assert "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917" in B   # NIP-06's published pubkey
print(A); print(B)
for _ in range(n): print(line(random.randbytes(64)))
