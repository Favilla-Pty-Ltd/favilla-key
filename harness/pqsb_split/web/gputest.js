// The graphics-card search (gpu.js) in Chromium's WebGPU on SwiftShader (a software graphics card: slow,
// but the same WGSL and the same WebGPU calls as a real card). 1. The card's d for many locktimes equals
// the processor's, and its filter passes exactly the locktimes the processor's does, at level 80 and 88.
// 2. The whole page on the card: the vector vault found, the KEY's code takes the request, Bitcoin Core
// takes the transaction. 3. A card that disagrees with the processor is not used: the page says so and
// searches on the processor.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors.json');
const HB = __dirname + '/../host_pqv.bin', VF = __dirname + '/../verify/target/release/pqv_verify', RV2 = __dirname + '/../req_v2.bin';
const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1' + '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const T = __dirname + '/t/gpu'; fs.mkdirSync(T, { recursive: true });
function multipart(payload, fb = 160) { const msg = C.cborBstr(payload), n = Math.ceil(msg.length / fb), fl = Math.ceil(msg.length / n), ck = C.crc32(msg), out = [];
  const cu = v => v < 24 ? [v] : v < 256 ? [24, v] : v < 65536 ? [25, v >> 8, v & 255] : [26, v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  for (let i = 0; i < n; i++) { const fr = new Uint8Array(fl); fr.set(msg.subarray(i * fl, Math.min(msg.length, (i + 1) * fl)));
    out.push(`UR:BYTES/${i + 1}-${n}/` + C.bwEncode(new Uint8Array([0x85, ...cu(i + 1), ...cu(n), ...cu(msg.length), ...cu(ck), ...((h => (h[0] |= 0x40, h))(cu(fl))), ...fr])).toUpperCase()); } return out; }
let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
const ARGS = ['--enable-unsafe-webgpu', '--use-webgpu-adapter=swiftshader', '--enable-features=Vulkan', '--use-vulkan=swiftshader', '--disable-vulkan-surface'];
async function page(b) {
  const pg = await b.newPage({ viewport: { width: 1280, height: 900 } });
  pg.on('pageerror', e => { console.log('  PAGE ERROR', e.message); fails++; });
  await pg.route('**/jsQR.min.js', r => r.fulfill({ body: fs.readFileSync('libs/node_modules/jsqr/dist/jsQR.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('**/qrcode.min.js', r => r.fulfill({ body: fs.readFileSync('libs/node_modules/qrcode-generator/qrcode.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('**/nostr.bundle.js', r => r.fulfill({ body: fs.readFileSync('libs/node_modules/nostr-tools/lib/nostr.bundle.js', 'utf8'), contentType: 'text/javascript' }));
  await pg.route('https://fonts.**', r => r.abort()); await pg.route('https://mempool.space/**', r => r.abort());
  await pg.goto('file://' + __dirname + '/vault-test-bench.html'); return pg;
}
const TL = require('./tlib.js');
async function toSearch(pg) {
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await TL.addVault(pg, V.fvpl_hex); await TL.depositByHand(pg, '', V.funding.tx_hex); await TL.payment(pg, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
}
(async () => {
  const b = await chromium.launch({ args: ARGS, channel: 'chromium' });
  // 1. the card against the processor, on locks at 80 and 88 (seed 11...11, vault 1, made by the KEY's own code)
  const S = '11'.repeat(64), pg = await page(b);
  ok(await pg.evaluate(() => !!navigator.gpu), 'WebGPU is offered (SwiftShader)');
  for (const lv of [80, 88]) {
    execFileSync(HB, ['export', S, '1', String(lv), T + '/l.fvpl']);
    const r = await pg.evaluate(async ([fvpl, txh]) => {
      const L = parseLock(unhex(fvpl)), g = await gpuOpen();
      const sp = makeSpend(L, new Uint8Array(32).fill(7), 0, 100000, [[90000, L.spk]]);
      sp.seq = (SEQBIT | 3) >>> 0; const line = await gpuSelfTest(g, sp);
      // the real filter over 2^16 locktimes at a few places, card against processor
      const f = L.D.indexOf(Math.min(...L.D)), tab = filterTable(L, L.D[f]); g.setTable(tab);
      const m1 = midOf(headOf(sp, L.codes[f], sp.seq)), m0 = midOf(headOf(sp, L.codes[f + 1], sp.seq)); g.setMids(m0, m1);
      let same = true, gpuN = 0, cpuN = 0, n = 0;
      for (const lt0 of [LT0, LT0 + 77777777, LT0 + LTN - 65536]) {
        const r = await g.run(lt0, 65536, 0); const want = [];
        for (let i = 0; i < 65536; i++) if (tableHas(tab, cpuD(m0, m1, lt0 + i))) want.push(lt0 + i);
        gpuN += r.count; cpuN += want.length; n += 65536; if (r.lts.join() !== want.join()) same = false;
      }
      // every d, a whole debug window at the top of the range (the last locktimes)
      const top = LT0 + LTN - 1024, gd = await g.run(top, 1024, 1); let dsame = true;
      for (let i = 0; i < 1024; i++) if (gd[i] !== cpuD(m0, m1, top + i)) dsame = false;
      g.destroy(); return { line, same, gpuN, cpuN, n, dsame };
    }, [C.hex(fs.readFileSync(T + '/l.fvpl')), '']);
    ok(r.line.includes('match'), `level ${lv}: the self-test passes (${r.line})`);
    ok(r.same && r.gpuN === r.cpuN, `level ${lv}: the card's filter passes exactly the processor's locktimes over ${r.n.toLocaleString()} (${r.gpuN} passed)`);
    ok(r.dsame, `level ${lv}: every d of the last 1,024 locktimes of the range matches`);
  }
  // a wide filter, so many locktimes pass: the vector vault (level 64) over 2^18
  const w = await pg.evaluate(async fvpl => {
    const L = parseLock(unhex(fvpl)), g = await gpuOpen(), sp = makeSpend(L, new Uint8Array(32).fill(9), 1, 100000, [[90000, L.spk]]);
    sp.seq = (SEQBIT | 1) >>> 0; const f = L.D.indexOf(Math.min(...L.D)), tab = filterTable(L, L.D[f]); g.setTable(tab);
    const m1 = midOf(headOf(sp, L.codes[f], sp.seq)), m0 = midOf(headOf(sp, L.codes[f + 1], sp.seq)); g.setMids(m0, m1);
    const r = await g.run(LT0, 1 << 18, 0), want = []; for (let i = 0; i < (1 << 18); i++) if (tableHas(tab, cpuD(m0, m1, LT0 + i))) want.push(LT0 + i);
    g.destroy(); return { n: r.count, m: want.length, same: r.lts.join() === want.join() };
  }, V.fvpl_hex);
  // the locktime's four bytes at every place in the tail, across the block boundary too (heads of every length mod 64)
  const offs = await pg.evaluate(async () => {
    const g = await gpuOpen(), bad = []; let n = 0;
    for (let off = 0; off < 64; off++) {
      const h0 = new Uint8Array(192 + off).map((_, i) => (i * 37 + off) & 255), h1 = new Uint8Array(128 + ((off + 29) % 64)).map((_, i) => (i * 11 + 3) & 255);
      const m0 = midOf(h0), m1 = midOf(h1); g.setMids(m0, m1);
      const gd = await g.run(LT0 + off * 1000003, 64, 1);
      for (let i = 0; i < 64; i++, n++) if (gd[i] !== cpuD(m0, m1, LT0 + off * 1000003 + i)) bad.push(off);
    }
    g.destroy(); return { bad: [...new Set(bad)], n };
  });
  ok(!offs.bad.length, `the locktime at every offset 0 to 63 in the tail (one and two blocks): ${offs.n.toLocaleString()} digests match` + (offs.bad.length ? ' except at ' + offs.bad.join(',') : ''));
  ok(w.same && w.n === w.m && w.n > 100, `level 64, a wide filter: the card passes the same ${w.m} locktimes of 262,144 as the processor`);
  await pg.close();
  // 2. the whole page on the card
  const p2 = await page(b); await toSearch(p2);
  ok(await p2.isChecked('#useGpu'), 'the graphics card is ticked when the browser offers one');
  const t0 = Date.now(); await p2.click('#findSpend');
  await p2.waitForSelector('#progNote', { timeout: 30000 }).catch(() => {});
  let gm = ''; for (let i = 0; i < 100 && !gm; i++) { gm = await p2.evaluate(() => (document.getElementById('progNote') || {}).textContent || ''); if (!gm) await p2.waitForTimeout(50); }
  await p2.waitForSelector('#reqQr img', { timeout: 600000 });
  const sm = await p2.textContent('main');
  console.log('  ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s: ' + gm + ' / ' + (sm.match(/Found[^.]*\./) || [''])[0]);
  ok(gm.startsWith('Checked:') && sm.includes('Found on the graphics card'), 'the page checked the card, then found the solution on it');
  const rec = await p2.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')));
  const req = C.unhex(rec.spends['64:7'].req);
  fs.writeFileSync(T + '/v2.bin', req); try { fs.unlinkSync(T + '/req.bin'); } catch (e) {}
  ok(execFileSync(RV2, [T + '/v2.bin', T + '/req.bin']).toString().includes('result 0'), "the ESP32's deposit check takes the card's request");
  fs.writeFileSync(T + '/rec.bin', '');
  const out = execFileSync(HB, ['spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin']).toString();
  ok(out.includes('result 0'), "the KEY's code accepts the request the card found");
  await p2.click('#scanKeyAnswer'); await TL.scanText(p2, multipart(fs.readFileSync(T + '/ans.bin')).join('\n'));
  await p2.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await p2.inputValue('#txHex');
  ok(txh.length > 0 && execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "Bitcoin Core's consensus library accepts the transaction");
  await p2.screenshot({ path: T + '/found.png', fullPage: true });
  await p2.close();
  // 3. a card that disagrees: the processor's d is changed in the page, so the self-test fails
  const p3 = await page(b); await toSearch(p3);
  await p3.evaluate(() => { const real = cpuD; window.cpuD = (a, b, lt) => lt % 512 === 100 ? (real(a, b, lt) + 1) % 2 ** 48 : real(a, b, lt); });
  await p3.click('#findSpend');
  let gm3 = ''; for (let i = 0; i < 4800 && !/Not used/.test(gm3); i++) { gm3 = await p3.evaluate(() => (document.getElementById('progNote') || {}).textContent || ''); if (!/Not used/.test(gm3)) await p3.waitForTimeout(25); }
  await p3.waitForSelector('#reqQr img', { timeout: 120000 });
  const sm3 = await p3.textContent('main');
  ok(gm3.includes('Not used') && gm3.includes('differs') && sm3.includes('processor worker'), 'a card that disagrees is not used: said plainly, and the search runs on the processor (' + gm3 + ')');
  await b.close(); console.log(fails ? fails + ' FAILED' : 'GPU PASSED'); process.exit(fails ? 1 : 0);
})();
