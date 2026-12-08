#!/usr/bin/env python3
"""The vault page for favillakey.io: vault-test.html (build.sh) with the site's own fonts, its icon and, in the
footer, a link to /quantum/. Writes <site repo>/site/quantum/vault-test/index.html and changes nothing else.
    python3 publish_site.py /path/to/favillakey-site
Pushing the site repo's main deploys it live."""
import sys, pathlib
here = pathlib.Path(__file__).parent
src = (here / 'vault-test.html').read_text(encoding='utf-8')
def swap(s, a, b):
    assert s.count(a) == 1, 'expected once: ' + a[:60]
    return s.replace(a, b)
out = swap(src, '<link rel="preconnect" href="https://fonts.googleapis.com">\n<link href="https://fonts.googleapis.com/css2?family=Archivo:wght@300;400;600;700&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">',
           '<link rel="stylesheet" href="/fonts/fonts.css">\n<link rel="icon" href="/favicon.svg" type="image/svg+xml">')
out = swap(out, "font:16px/1.5 Archivo,system-ui,sans-serif;margin:0;overflow-x:clip}", "font:16px/1.5 'Archivo',system-ui,sans-serif;margin:0;overflow-x:clip}")
out = swap(out, '<footer><a href="https://favillakey.io/">favillakey.io</a>', '<footer><a href="/quantum/">About the quantum vault</a> &nbsp;·&nbsp; <a href="/">favillakey.io</a>')
assert 'fonts.googleapis.com' not in out and 'cdnjs' not in out and 'jsdelivr' not in out, 'the site copy must load nothing from another host'
dst = pathlib.Path(sys.argv[1]) / 'site' / 'quantum' / 'vault-test' / 'index.html'
dst.write_text(out, encoding='utf-8'); print('wrote', dst, len(out.encode()), 'bytes')
