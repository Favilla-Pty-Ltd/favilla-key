// Pay to and the rest-to box: paste and scan buttons inside them. A pasted address, a bitcoin: link with an amount
// (the whole-coin switch goes off and the amount is filled in BTC), an upper-case BC1 address, a bad one refused; a
// photo of a QR picked in the scanner; the live camera (Chromium's fake camera).
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
const qrg = require('./libs/node_modules/qrcode-generator/qrcode.js');
const T = __dirname + '/t/addr'; fs.mkdirSync(T, { recursive: true });
const qrPng = (text, file) => { const q = qrg(0, 'M'); q.addData(text); q.make(); fs.writeFileSync(file + '.gif', Buffer.from(q.createDataURL(8, 4).split(',')[1], 'base64'));
  execFileSync('python3', ['-c', `from PIL import Image\nImage.open('${file}.gif').convert('L').save('${file}.png')`]); return file + '.png'; };
async function toSend(b, opts) { const pg = await t.page(b, opts); await t.addVault(pg, V.fvpl_hex); await t.depositByHand(pg, '', V.funding.tx_hex); await pg.waitForSelector('#payAddr'); return pg; }
(async () => {
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  let b = await chromium.launch(); let pg = await toSend(b);
  const clip = async x => pg.evaluate(x => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => x } }); }, x);
  ok(await pg.isVisible('[data-paste="payAddr"]') && await pg.isVisible('[data-scan="payAddr"]'), 'paste and scan buttons sit in Pay to');
  await clip('  ' + a0 + '\n'); await pg.click('[data-paste="payAddr"]');
  ok((await pg.inputValue('#payAddr')) === a0, 'paste: a plain address, trimmed');
  await clip(`bitcoin:${a0.toUpperCase()}?amount=0.0006&label=test`); await pg.click('[data-paste="payAddr"]');
  ok((await pg.inputValue('#payAddr')) === a0 && !(await pg.isChecked('#whole')) && (await pg.inputValue('#payBtc')) === '0.0006', 'paste: a bitcoin: link, upper case: the address, the whole-coin switch off, 0.0006 BTC filled in');
  await clip('bc1qnotanaddress'); await pg.click('[data-paste="payAddr"]');
  ok((await pg.textContent('#addrMsg')).includes('Not a Bitcoin address') && (await pg.inputValue('#payAddr')) === a0, 'paste: not an address, refused, the box kept');
  await clip(`bitcoin:${a1}?amount=0.5`); await pg.click('[data-paste="chgAddr"]');
  ok((await pg.inputValue('#chgAddr')) === a1 && (await pg.inputValue('#payBtc')) === '0.0006', "paste into the rest-to box: the address, and a link's amount does not touch the payment");
  await pg.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => { throw new Error('denied'); } } }); });
  await pg.click('[data-paste="payAddr"]');
  ok((await pg.textContent('#addrMsg')).includes('Ctrl+V'), 'a clipboard the browser will not read: says to paste by hand');
  await pg.fill('#payAddr', ''); await pg.click('[data-scan="payAddr"]');
  ok(await pg.isVisible('#scanner'), 'scan: the scanner opens');
  await pg.setInputFiles('#scFile', qrPng('bitcoin:' + a0.toUpperCase(), T + '/addr'));
  await pg.waitForFunction(a => document.getElementById('payAddr').value === a, a0, { timeout: 15000 }).catch(() => {});
  ok((await pg.inputValue('#payAddr')) === a0 && await pg.isHidden('#scanner'), 'scan: a photo of the QR picked, read, the scanner closed');
  await b.close();
  const y4m = T + '/cam.y4m';
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-loop', '1', '-i', qrPng(a1.toUpperCase(), T + '/chg'), '-t', '3', '-vf', 'scale=w=400:h=400:force_original_aspect_ratio=decrease,pad=640:480:(ow-iw)/2:(oh-ih)/2:white,format=yuv420p', '-r', '15', y4m]);
  b = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', '--use-file-for-fake-video-capture=' + y4m] });
  pg = await toSend(b); await pg.click('#whole');
  await pg.click('[data-scan="chgAddr"]'); await pg.click('#scCam');
  await pg.waitForFunction(a => document.getElementById('chgAddr').value === a, a1, { timeout: 20000 }).catch(() => {});
  ok((await pg.inputValue('#chgAddr')) === a1 && await pg.isHidden('#scanner'), 'scan with the camera: the address read, the scanner closed');
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'ADDRESS PASSED'); process.exit(t.fails() ? 1 : 0);
})();
