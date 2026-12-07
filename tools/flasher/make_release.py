#!/usr/bin/env python3
"""make_release.py - the manifest for a public KEY firmware release.

    python tools/flasher/make_release.py <image .bin> <drop, e.g. 11hp> [notes]

Writes manifest.json next to the image. Upload BOTH files as assets of a new
release in the public releases repo (tag e.g. key-11hp). The updater takes the
newest release and checks the image against this sha256 and size; a signed image
is also checked against the Favilla public key once that is built in. An
unsigned image (the dev units, no Secure Boot) is allowed and marked
"signed": false; a KEY with Secure Boot refuses it.
"""
import hashlib
import json
import os
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    path, drop = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    if len(data) < 64 or data[0] != 0xE9:
        print("REFUSED: %s is not an ESP32 app image" % path)
        return 1
    signed = len(data) >= 8192 and len(data) % 4096 == 0 and data[-4096] == 0xE7
    if not signed:
        print("NOTE: %s is not signed. Only KEYs without Secure Boot (the dev units) can take it." % path)
    m = {"drop": drop, "image": os.path.basename(path), "sha256": hashlib.sha256(data).hexdigest(),
         "size": len(data), "signed": signed, "notes": sys.argv[3] if len(sys.argv) > 3 else ""}
    out = os.path.join(os.path.dirname(os.path.abspath(path)), "manifest.json")
    json.dump(m, open(out, "w"), indent=2)
    print("wrote %s\n%s" % (out, json.dumps(m, indent=2)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
