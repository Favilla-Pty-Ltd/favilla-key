// Shared by the page tests: the page with its libraries served locally, and the owner's steps on it.
const fs = require('fs'); const C = require('./core_node.js');
const LIB = __dirname + '/libs/node_modules/';
function multipart(payload, fb = 160) {   // as the KEY: plain parts
  const msg = C.cborBstr(payload), n = Math.ceil(msg.length / fb), fl = Math.ceil(msg.length / n), ck = C.crc32(msg), out = [];
  const cu = v => v < 24 ? [v] : v < 256 ? [24, v] : v < 65536 ? [25, v >> 8, v & 255] : [26, v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  for (let i = 0; i < n; i++) { const fr = new Uint8Array(fl); fr.set(msg.subarray(i * fl, Math.min(msg.length, (i + 1) * fl)));
    out.push(`UR:BYTES/${i + 1}-${n}/` + C.bwEncode(new Uint8Array([0x85, ...cu(i + 1), ...cu(n), ...cu(msg.length), ...cu(ck), ...((h => (h[0] |= 0x40, h))(cu(fl))), ...fr])).toUpperCase()); }
  return out;
}
let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
async function page(b, opts = {}) {
  const pg = await b.newPage({ viewport: opts.viewport || { width: 1280, height: 900 } });
  pg.on('pageerror', e => { console.log('  PAGE ERROR', e.message); fails++; });
  await pg.route('**/jsQR.min.js', r => r.fulfill({ body: fs.readFileSync(LIB + 'jsqr/dist/jsQR.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('**/qrcode.min.js', r => r.fulfill({ body: fs.readFileSync(LIB + 'qrcode-generator/qrcode.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('**/nostr.bundle.js', r => r.fulfill({ body: fs.readFileSync(LIB + 'nostr-tools/lib/nostr.bundle.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('https://fonts.**', r => r.abort()); await pg.route('https://mempool.space/**', r => r.abort());
  if (opts.relay) await pg.addInitScript(r => { try { const k = 'favilla-vault-link-v1', s = JSON.parse(localStorage.getItem(k) || '{}'); if (!s.relays || s.relays[0] !== r) { s.relays = [r]; localStorage.setItem(k, JSON.stringify(s)); } } catch (e) {} }, opts.relay);
  await pg.goto(opts.url || 'file://' + __dirname + '/vault-test-bench.html'); return pg;
}
// the scanner sheet, given the code's text (one part per line), as pasting it
async function scanText(pg, text) {
  await pg.evaluate(() => document.getElementById('scMore').click());   // the other ways are behind Other options (opened by itself when there is no camera)
  await pg.click('#scPasteShow'); await pg.fill('#scText', text); await pg.click('#scRead');
}
async function addVault(pg, fvplHex) {
  await pg.click('#addVault'); await scanText(pg, multipart(C.unhex(fvplHex)).join('\n'));
  await pg.waitForSelector('#vChip', { timeout: 30000 });
}
async function depositByHand(pg, txid, raw) {
  await pg.click('#depByHand'); if (txid) await pg.fill('#fTxid', txid); await pg.fill('#fRaw', raw); await pg.click('#depUse');
}
async function payment(pg, { pay, btc, change, rate }) {
  await pg.waitForSelector('#payAddr');
  await pg.fill('#payAddr', pay);
  if (btc) { if (await pg.isChecked('#whole')) await pg.click('#whole'); await pg.fill('#payBtc', btc); await pg.fill('#chgAddr', change); }
  await pg.click('[data-fee="3"]'); await pg.fill('#feeCustom', String(rate));
}
// every part of a moving code on the page, read off its pictures as a camera would
async function grab(pg, sel) {
  const seen = new Map();
  for (let i = 0; i < 300; i++) {
    const t = await pg.evaluate(s => { const img = document.querySelector(s + ' img'); if (!img || !img.complete) return null; const c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight; const x = c.getContext('2d'); x.drawImage(img, 0, 0); const r = jsQR(x.getImageData(0, 0, c.width, c.height).data, c.width, c.height); return r && r.data; }, sel);
    if (t) { seen.set(t, true); const m = /\/(\d+)-(\d+)\//.exec(t); if (!m || seen.size >= +m[2]) break; }
    await pg.waitForTimeout(100);
  }
  return [...seen.keys()];
}
function decode(parts) { const col = new C.URCollector(); for (const p of parts) col.add(p); return col.done; }
module.exports = { multipart, ok, fails: () => fails, page, scanText, addVault, depositByHand, payment, grab, decode };
