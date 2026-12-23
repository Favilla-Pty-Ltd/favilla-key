#!/usr/bin/env python3
"""Check (or, with --fix, rewrite) the script hashes in src/pwa.html's Content-Security-Policy.

The page allows only the inline scripts whose SHA-256 is listed, so one changed
character in a block stops it running with no error on screen. Run with --fix
after any edit to a script, then tools/gen_pwa_data.py.
  python3 tools/pwa_csp.py [--fix] [src/pwa.html]
"""
import base64, hashlib, re, sys
args = [a for a in sys.argv[1:] if a != '--fix']; path = args[0] if args else 'src/pwa.html'
html = open(path, encoding='utf-8', newline='').read()
m = re.search(r'<meta http-equiv="Content-Security-Policy" content="(.*?)">', html, re.S)
start = m.end()
# a browser hashes the block with its line ends as \n
blocks = [b.replace('\r\n', '\n') for b in re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', html[start:], re.S)]
want = ["'sha256-%s'" % base64.b64encode(hashlib.sha256(b.encode()).digest()).decode() for b in blocks]
have = re.findall(r"'sha256-[^']+'", m.group(1))
missing = [h for h in want if h not in have]; stale = [h for h in have if h not in want]
print('%d scripts, %d hashes, %d missing, %d stale' % (len(want), len(have), len(missing), len(stale)))
if '--fix' in sys.argv and (missing or stale):
    csp = m.group(1); a = csp.index(have[0]); b = csp.rindex(have[-1]) + len(have[-1])
    csp = csp[:a] + ' '.join(dict.fromkeys(want)) + csp[b:]
    open(path, 'w', encoding='utf-8', newline='').write(html[:m.start(1)] + csp + html[m.end(1):]); print('fixed')
elif missing: sys.exit(1)
