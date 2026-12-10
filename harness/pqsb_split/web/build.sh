#!/bin/sh
# The vault test bench page (one self-contained HTML file) from page.html, bw.js and core.js.
# Tests: node test.js (the core against ../vectors.json), node test.js ../vectors_tags.json (the lock with tags);
# node roomtest.js (the room for the nonce, docs/PQSB_SPLIT.md 4.9); node strongtest.js (the strong option, 13: the KEY
# first, with change, against the simulator); node gputest.js (the graphics-card search on
# WebGPU SwiftShader against the processor); node videotest.js; node e2e.js (the page in Chromium with
# Playwright, the KEY's code ../host_pqv.bin and Bitcoin Core's rules ../verify; needs npm jsqr@1.4.0
# qrcode-generator@1.4.4 and nostr-tools@2.26.0 in libs/; ws@8.18.0 for nettest.js).
set -e
cd "$(dirname "$0")"
(cd ../sim && sh build.sh >/dev/null)
cat bw.js core.js > core_node.js
python3 -c "
import re,base64
words=' '.join(re.findall(r'\\x22([a-z]+)\\x22', open('../../../src/bip39_wordlist.h').read())); assert len(words.split())==2048
simjs=open('sim.js').read().replace('/*WORDS*/',words).replace('/*WASM*/',base64.b64encode(open('../sim/sim.wasm','rb').read()).decode())
c=open('bw.js').read()+'\n'+open('core.js').read()+'\n'+open('gpu.js').read()
open('vault-test-bench.html','w').write(open('page.html').read().replace('/*CORE*/',c).replace('/*SIM*/',simjs))"
# The website version: a whole document, the two QR libraries inside it (no outside scripts),
# for an https site where the camera works. Needs libs/ as above.
python3 - <<'PY'
import re
p=open('vault-test-bench.html').read()
head_end=p.index('<style>'); style_end=p.index('</style>')+len('</style>')
head=p[:style_end]; body=p[style_end:]
jsqr=open('libs/node_modules/jsqr/dist/jsQR.js').read(); qrg=open('libs/node_modules/qrcode-generator/qrcode.js').read()
body=body.replace('<script src="https://cdnjs.cloudflare.com/ajax/libs/jsQR/1.4.0/jsQR.min.js"></script>',
  '<script>/* jsQR 1.4.0, Apache License 2.0, github.com/cozmo/jsQR */\n'+jsqr+'\n</script>')
body=body.replace('<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcode-generator/1.4.4/qrcode.min.js"></script>',
  '<script>/* qrcode-generator 1.4.4, MIT License, Kazuhiko Arase, github.com/kazuhikoarase/qrcode-generator */\n'+qrg+'\n</script>')
ntl=open('libs/node_modules/nostr-tools/lib/nostr.bundle.js').read()
body=body.replace('<script src="https://cdn.jsdelivr.net/npm/nostr-tools@2.26.0/lib/nostr.bundle.js"></script>',
  '<script>/* nostr-tools 2.26.0, Unlicense, github.com/nbd-wtf/nostr-tools (with @noble and @scure, MIT) */\n'+ntl+'\n</script>')
assert 'cdnjs' not in body and 'cdn.jsdelivr' not in body
out='<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n<meta name="robots" content="noindex,nofollow">\n'+head+'\n</head>\n<body>\n'+body+'\n</body>\n</html>\n'
open('vault-test.html','w').write(out); print('vault-test.html', len(out), 'bytes')
PY
