// The live camera path: Chromium's fake camera plays the KEY's animated QR (vault, then openings) from y4m files.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync, spawn } = require('child_process'); const http = require('http');
const C = require('./core_node.js'); const V = require('../vectors.json');
const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1' + '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const T = __dirname + '/t/cam', HB = __dirname + '/../host_pqv.bin', VF = __dirname + '/../verify/target/release/pqv_verify';
const qrg = require('./libs/node_modules/qrcode-generator/qrcode.js');
const URK = process.env.URFRAMES;   // the KEY's own encoder (src/ur_psbt.h on the host): real plain and mixed frames
const keyFrames = (payload, drop) => execFileSync(URK, { input: C.hex(payload) + '\n' }).toString().trim().split('\n').filter(f => +f.split('/')[1].split('-')[0] !== drop);
function multipart(payload, fb = 160) { const msg = C.cborBstr(payload), n = Math.ceil(msg.length / fb), fl = Math.ceil(msg.length / n), ck = C.crc32(msg), out = [];
  const cu = v => v < 24 ? [v] : v < 256 ? [24, v] : v < 65536 ? [25, v >> 8, v & 255] : [26, v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  for (let i = 0; i < n; i++) { const fr = new Uint8Array(fl); fr.set(msg.subarray(i * fl, Math.min(msg.length, (i + 1) * fl)));
    out.push(`UR:BYTES/${i + 1}-${n}/` + C.bwEncode(new Uint8Array([0x85, ...cu(i + 1), ...cu(n), ...cu(msg.length), ...cu(ck), ...((h => (h[0] |= 0x40, h))(cu(fl))), ...fr])).toUpperCase()); } return out; }
function y4m(name, parts) {          // each part 0.3 s, three passes, 640x480 white with the code centred
  const dir = T + '/' + name; fs.mkdirSync(dir, { recursive: true }); let k = 0;
  for (let pass = 0; pass < 2; pass++) for (const p of parts) { const q = qrg(0, 'L'); q.addData(p, 'Alphanumeric'); q.make();
    fs.writeFileSync(`${dir}/f${String(k++).padStart(4, '0')}.gif`, Buffer.from(q.createDataURL(4, 8).split(',')[1], 'base64')); }
  execFileSync('python3', ['-c', `import glob\nfrom PIL import Image\nfor f in glob.glob('${dir}/*.gif'): Image.open(f).convert('L').save(f[:-4] + '.png')`]);
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', '10/3', '-i', dir + '/f%04d.png', '-vf', 'scale=w=440:h=440:force_original_aspect_ratio=decrease,pad=640:480:(ow-iw)/2:(oh-ih)/2:white,format=yuv420p', '-r', '15', T + '/' + name + '.y4m']);
  return T + '/' + name + '.y4m'; }
let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end(fs.readFileSync(__dirname + '/vault-test.html')); }).listen(8123);
async function withCam(file, fn) { const b = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', '--use-file-for-fake-video-capture=' + file] });
  const ctx = await b.newContext(); await ctx.route('https://fonts.**', r => r.abort()); const pg = await ctx.newPage(); pg.on('pageerror', e => { console.log('  PAGE ERROR', e.message); fails++; });
  await pg.goto('http://localhost:8123/'); try { return await fn(pg); } finally { await b.close(); } }
(async () => {
  let st;
  await withCam(y4m('lock', keyFrames(C.unhex(V.fvpl_hex), 5)), async pg => {
    ok(await pg.evaluate(() => typeof jsQR === 'function' && typeof qrcode === 'function'), 'the QR libraries are inside the file (no outside scripts)');
    await pg.click('#lockCam');
    await pg.waitForFunction(() => document.getElementById('vTitle').textContent.startsWith('Vault'), null, { timeout: 60000 });
    ok((await pg.textContent('#vAddr')) === V.address && (await pg.isHidden('#lockCamBox')), 'live camera: the vault read from the KEY\'s frames with part 5 never shown, camera closed');
    const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2));
    await pg.fill('#fTxid', C.hex(C.unhex(V.funding.txid_internal_hex).reverse())); await pg.fill('#fRaw', V.funding.tx_hex); await pg.fill('#payAddr', a0); await pg.fill('#feeRate', '2');
    await pg.click('#goSearch'); await pg.waitForSelector('#reqQr img', { timeout: 120000 });
    st = await pg.evaluate(() => localStorage.getItem('favilla-vault-test-v1'));
  });
  const rec = JSON.parse(st), req = C.unhex(rec.spends['64:7'].req);
  fs.writeFileSync(T + '/v2.bin', req); fs.writeFileSync(T + '/rec.bin', '');
  ok(execFileSync(__dirname + '/../req_v2.bin', [T + '/v2.bin', T + '/req.bin']).toString().includes('result 0'), 'the ESP32\'s check proves the deposit');
  const out = execFileSync(HB, ['spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin']).toString(); ok(out.includes('result 0'), 'the KEY\'s code opens the request');
  await withCam(y4m('ans', keyFrames(fs.readFileSync(T + '/ans.bin'), 5)), async pg => {
    await pg.evaluate(s => localStorage.setItem('favilla-vault-test-v1', s), st); await pg.reload();
    await pg.click('#ansCam');
    await pg.waitForFunction(() => document.getElementById('txHex').value.length > 0 || /FAIL/.test(document.getElementById('checks').textContent), null, { timeout: 60000 });
    const tx = await pg.inputValue('#txHex'); ok(!(await pg.textContent('#checks')).includes('FAIL') && tx, 'live camera: the openings read (part 5 never shown) and every check passes');
    const v = execFileSync(VF, { input: `0020${V.program_hex} 100000 ${tx}\n` }).toString().trim(); ok(v === 'ok', "Bitcoin Core's consensus library accepts the transaction");
  });
  srv.close(); console.log(fails ? fails + ' FAILED' : 'CAMERA PATH PASSED');
})();
