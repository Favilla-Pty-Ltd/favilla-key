#!/usr/bin/env python3
"""#169: no key is made from the main chip's own generator alone. During setup the radios are off, when Espressif does
not promise it is truly random; a key comes from favillaRandom (SE051 and main chip hashed together) or from the SE051.

Fails if esp_random or esp_fill_random fills something named as a key, or if one of the functions that make the outer
wrap keys stops using favillaRandom.   python3 tools/check_key_random.py [--selftest]"""
import glob, re, sys
KEYISH = r"(?:\w*[kK]ey\w*|\w*[sS]ecret\w*|\w*[pP]riv\w*|\w*[sS]eed\w*|\w*[sS]calar\w*|sk|kse|kg0)"
BAD = [re.compile(r"esp_fill_random\s*\(\s*&?" + KEYISH + r"\s*(?:\[[^\]]*\])?\s*[,+]"),
       re.compile(r"\b" + KEYISH + r"\s*\[[^\]]*\]\s*=[^;=]*esp_random\s*\("),
       re.compile(r"\b" + KEYISH + r"\s*\[\s*\w+\s*\];[^}]{0,120}?=\s*esp_random\s*\(", re.S)]   # the loop these keys used until 11iv
ALLOWED = {"probeAesCreate"}   # a bench probe's throwaway objects, deleted at its end
MAKERS = {"src/se_signer.cpp": ["se_provision_wrap_key_core", "se_provision_pair_wrap_key"], "src/passkey_door.inc": ["pk2bKeyCreate"]}

def body(text, name):
    for m in re.finditer(r"^(?:static )?bool " + name + r"\s*\(", text, re.M):
        brace, semi = text.find("{", m.end()), text.find(";", m.end())
        if brace != -1 and (semi == -1 or brace < semi): return text[m.start():text.index("\n}", brace)]
    return ""

def bad(text):
    out = []
    for r in BAD:
        for m in r.finditer(text):
            fn = re.findall(r"^[\w][\w :*&]*?(\w+)\([^;]*?\)\s*\{", text[:m.start()], re.M)
            line = text[:m.end()].count("\n") + 1; start = text.rfind("\n", 0, m.end()) + 1
            if text[start:].lstrip().startswith("//") or (fn and fn[-1] in ALLOWED): continue
            out.append(line)
    return sorted(set(out))

if "--selftest" in sys.argv:
    old = "bool f() {\n  uint8_t key[32];\n  for (int i = 0; i < 32; i += 4) {\n    uint32_t r = esp_random();\n    key[i] = r;\n  }\n}\n"
    assert bad(old) and bad("bool f() {\n  uint8_t key[32]; esp_fill_random(key, 32);\n}\n") and bad("void g() {\n  esp_fill_random(privKey + 4, 8);\n}\n")
    assert not bad("void g() {\n  uint8_t iv[16]; esp_fill_random(iv, 16);\n}\n") and not bad("static bool probeAesCreate(int a) {\n  uint8_t key[32]; esp_fill_random(key, 32);\n}\n")
    print("selftest: ok")
fail = 0
for f in sorted(glob.glob("src/*.cpp") + glob.glob("src/*.h") + glob.glob("src/*.inc") + glob.glob("src/key/*.inc")):
    for n in bad(open(f, encoding="utf-8", errors="replace").read()): fail += 1; print("%s:%d: a key from the main chip's generator alone" % (f, n))
for f, names in MAKERS.items():
    t = open(f, encoding="utf-8").read()
    for n in names:
        b = body(t, n)
        if "favillaRandom(key, 32)" not in b or "esp_random" in b or "esp_fill_random" in b: fail += 1; print("%s: %s does not make its key with favillaRandom" % (f, n))
print("key randomness: " + ("%d problem(s)" % fail if fail else "ok")); sys.exit(1 if fail else 0)
