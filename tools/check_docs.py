#!/usr/bin/env python3
"""The documents a reviewer reads must match the code. Fails if one of them
  - names a file, function or constant that is not in the repository
  - points at a file that is left out of the public copy (tools/public_exclude.txt)
  - gives a number this script can work out, and it is wrong (parts, tests, signer version, image limit)
Run from the top of the repo:  python3 tools/check_docs.py"""
import glob, os, re, subprocess, sys
DOCS = ["README.md", "SECURITY.md", "REPRODUCE.md", "g0/README.md", "g0/u3/README.md", "docs/AUDIT_GUIDE.md", "docs/KNOWN_ISSUES.md",
        "docs/DOOR_KEY_RULE.md", "docs/SIGNER_COMMANDS.md", "docs/PARKED_FEATURES.md", "docs/ADDRESS_ONLY_WALLET.md", "docs/BROWSER_LINK.md",
        "docs/BLE_PASSKEY_PROTOCOL.md", "docs/KEY_SCREEN_RULES.md", "docs/PASSWORD_SCREENS.md", "docs/PASSPHRASE_CARD.md"]
# Named on purpose though not ours or no longer here.
ALLOW = {"ASCredentialIdentityStore", "ASOneTimeCodeCredential", "ASPasskeyRegistrationCredential", "se_vpub_write", "firmware.bin", "firmware.elf"}
read = lambda f: open(f, encoding="utf-8", errors="replace").read()
files = [f for f in subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], text=True).split("\n") if f and os.path.exists(f)]
names = {}
for f in files: names.setdefault(os.path.basename(f), []).append(f)
code = "\n".join(read(f) for f in files if re.match(r"(src|g0|extension|tools|fuzz|tests|harness|scripts)/|platformio\.ini|\.github/", f)
                 and re.search(r"\.(c|h|cpp|inc|py|sh|js|mjs|html|ini|yml|json|ld)$|Makefile$", f) and "pwa_data" not in f and "fonts_" not in f and f != "tools/check_docs.py")
hidden = [l.strip() for l in read("tools/public_exclude.txt").split("\n") if l.strip() and l[0] != "#"] if os.path.exists("tools/public_exclude.txt") else []
bad = []
for d in DOCS:
    for n, line in enumerate(read(d).split("\n"), 1):
        for t in re.findall(r"`([^`]+)`", line):
            if t in ALLOW: continue
            if re.fullmatch(r"[\w./-]+\.(?:c|h|inc|cpp|py|sh|md|html|js|mjs|json|yml|ini|ld)", t):
                hits = [f for f in names.get(os.path.basename(t), []) if ("/" + f).endswith("/" + re.sub(r"^\./", "", t))]
                if not hits: bad.append((d, n, t, "is not in the repository"))
                elif all(any(f == h or f.startswith(h + "/") for h in hidden) for f in hits): bad.append((d, n, t, "is not in the public copy"))
            elif re.fullmatch(r"[A-Za-z_]\w{5,}(?:\(\))?", t) and ("_" in t or re.search("[a-z][A-Z]", t)) and t.rstrip("()") not in code:
                bad.append((d, n, t, "is not in the code"))
def number(doc, pattern, want, what):
    m = re.search(pattern, read(doc))
    if not m: bad.append((doc, 0, what, "is not stated any more: change tools/check_docs.py with it"))
    elif int(m.group(1).replace(",", "")) != want: bad.append((doc, 0, what, "says %s, it is %d" % (m.group(1), want)))
number("docs/AUDIT_GUIDE.md", r"in (\d+) parts under `src/key/`", len(glob.glob("src/key/*.inc")), "parts of main.cpp")
limit = int(re.search(r"^board_upload\.maximum_size\s*=\s*(\d+)", read("g0/platformio.ini"), re.M).group(1))
number("docs/KNOWN_ISSUES.md", r"bytes used of ([\d,]+)", limit, "G0 image limit"); number("g0/README.md", r"bytes of ([\d,]+)", limit, "G0 image limit")
ver = int(re.search(r"#define SELFTEST_VER (\d+)", read("g0/src/signer/protocol.inc")).group(1))
number("docs/AUDIT_GUIDE.md", r"signer v(\d+)", ver, "signer version"); number("docs/DOOR_KEY_RULE.md", r"signer v(\d+)", ver, "signer version"); number("g0/README.md", r"Protocol version (\d+)", ver, "signer version")
for b in bad: print("%s:%d: %s %s" % b)
print("documents: " + ("%d problem(s)" % len(bad) if bad else "%d checked, ok" % len(DOCS))); sys.exit(1 if bad else 0)
