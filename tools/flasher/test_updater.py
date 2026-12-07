"""Tests for favilla_updater.py (no KEY, no network). Run: python tools/flasher/test_updater.py

Makes a throwaway Secure Boot v2 key, a fake ESP32-S3 app image with an app
descriptor, signs it with espsecure, and checks what the updater decides.
"""
import hashlib
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import favilla_updater as fu  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("ok    " if cond else "FAIL  ") + what)
    if not cond:
        fails += 1


def fake_image(chip=fu.CHIP_ID_ESP32S3, size=200000):
    hdr = bytearray(24)
    hdr[0] = 0xE9
    hdr[1] = 1
    struct.pack_into("<H", hdr, 12, chip)
    seg = struct.pack("<II", 0x3C000020, 256)
    desc = bytearray(256)
    struct.pack_into("<I", desc, 0, fu.APP_DESC_MAGIC)
    desc[16:16 + 6] = b"11hp-1"
    desc[48:48 + 11] = b"favilla_key"
    desc[80:80 + 8] = b"12:00:00"
    desc[96:96 + 11] = b"Dec  2 2026"
    body = bytes(hdr) + seg + bytes(desc)
    return body + os.urandom(size - len(body))


def main():
    d = tempfile.mkdtemp()
    img = fake_image()
    info = fu.inspect_image(img)
    check(not info.problems, "a good S3 image has no problems")
    check(info.version == "11hp-1" and info.project == "favilla_key", "app descriptor read (version, project)")
    check("Dec  2 2026" in info.date, "build date read")
    check(not info.signed, "an unsigned image is not taken as signed")
    check(fu.inspect_image(fake_image(chip=0)).problems, "an image for another chip is refused")
    check(fu.inspect_image(b"\x00" * 100).problems, "a file that is not an app image is refused")
    big = fu.inspect_image(img[:64] + b"\0" * (fu.APP_MAX + 1 - 64))
    check(any("too big" in p for p in big.problems), "an image bigger than app0 is refused")

    # A throwaway key, a signed copy, and the public half.
    key, pub = os.path.join(d, "k.pem"), os.path.join(d, "pub.pem")
    raw, signed = os.path.join(d, "fw.bin"), os.path.join(d, "fws.bin")
    open(raw, "wb").write(img)
    c, _ = fu.run_esp("espsecure", ["generate_signing_key", "--version", "2", "--scheme", "rsa3072", key])
    check(c == 0, "throwaway signing key made")
    c, _ = fu.run_esp("espsecure", ["extract_public_key", "--version", "2", "--keyfile", key, pub])
    check(c == 0, "public key extracted")
    c, _ = fu.run_esp("espsecure", ["sign_data", "--version", "2", "--keyfile", key, "--output", signed, raw])
    check(c == 0, "image signed")
    sdata = open(signed, "rb").read()
    check(fu.inspect_image(sdata).signed, "a signed image is seen as signed (layout)")
    ok, _ = fu.verify_signature(signed, pub)
    check(ok, "the signature verifies with the public key")
    key2, pub2 = os.path.join(d, "k2.pem"), os.path.join(d, "pub2.pem")
    fu.run_esp("espsecure", ["generate_signing_key", "--version", "2", "--scheme", "rsa3072", key2])
    fu.run_esp("espsecure", ["extract_public_key", "--version", "2", "--keyfile", key2, pub2])
    ok, _ = fu.verify_signature(signed, pub2)
    check(not ok, "the signature does not verify with another key")
    tampered = bytearray(sdata)
    tampered[5000] ^= 1
    tp = os.path.join(d, "t.bin")
    open(tp, "wb").write(tampered)
    ok, _ = fu.verify_signature(tp, pub)
    check(not ok, "a tampered image does not verify")

    m = {"sha256": hashlib.sha256(sdata).hexdigest(), "size": len(sdata)}
    check(fu.check_manifest(m, sdata) == [], "manifest matches its image")
    check(fu.check_manifest(m, bytes(tampered)) != [], "manifest refuses a different image")
    check(fu.check_manifest({"sha256": "xyz"}, sdata) != [], "manifest without a valid sha256 refused")

    ui = fu.inspect_image(img)
    si = fu.inspect_image(sdata)
    check(fu.release_signature_problems(ui, False, False) == [], "no key built in: an unsigned dev release may go to a KEY without Secure Boot")
    check(fu.release_signature_problems(si, False, False) == [], "no key built in: a signed release is not refused (checksum only)")
    check(fu.release_signature_problems(si, True, False) != [], "key built in: a signed release that does not verify is refused")
    check(fu.release_signature_problems(si, True, True) == [], "key built in: a verified release is fine")
    check(fu.release_signature_problems(ui, True, False) == [], "key built in: an unsigned dev release is still allowed (Secure Boot KEYs refuse it at write)")

    t = "Security Information:\nSecure Boot: Enabled\nFlash Encryption: Disabled\n"
    check(fu.parse_security(t) == (True, False), "security info parsed (SB on, FE off)")
    check(fu.parse_security("garbage") == (None, None), "unreadable security info gives None")

    # The write percentage comes from esptool's own progress lines.
    from contextlib import redirect_stdout
    from esptool.logger import log as esplog
    seen = []
    tee = fu._ProgressTee(seen.append)
    with redirect_stdout(tee):
        esplog.print("Compressed 4781312 bytes to 2900000...")
        for i in (0, 1000, 2900000):
            esplog.progress_bar(cur_iter=i, total_iters=2900000, prefix="Writing at 0x00010000 ",
                                suffix=" %d/2900000 bytes..." % i)
        esplog.print("Hash of data verified.")
    check(len(seen) == 3 and seen[0] == 0.0 and seen[-1] == 100.0, "write percentage read from esptool's progress lines")
    txt = tee.getvalue()
    check(txt.count("Writing at") == 1 and "Hash of data verified" in txt, "the log keeps only the last progress line")

    print("%d FAILED" % fails if fails else "updater: all passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
