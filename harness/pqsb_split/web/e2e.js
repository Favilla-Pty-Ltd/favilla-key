// The page as the owner uses it, against the KEY's own code and Bitcoin Core's rules: add the vault from the
// KEY's moving code, the deposit (by hand: no mempool.space in the test), the payment, the search here, the
// request as the KEY reads it, the KEY's answer (a changed one first), then the send (mempool.space blocked:
// NOT SENT said plainly). Phone and laptop widths without sideways scrolling.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
const HB = __dirname + '/../host_pqv.bin', VF = __dirname + '/../verify/target/release/pqv_verify';
const RV2 = __dirname + '/../req_v2.bin', URR = __dirname + '/urk/urread';
const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1' + '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const T = __dirname + '/t'; fs.mkdirSync(T, { recursive: true });
(async () => {
  const b = await chromium.launch(); const pg = await t.page(b, { viewport: { width: 400, height: 860 } });
  ok((await pg.textContent('main')).includes('No vault yet'), 'the first page: no vault yet, one button');
  await t.addVault(pg, V.fvpl_hex);
  ok((await pg.textContent('#barName')) === 'Vault 7' && (await pg.textContent('#vDetail')).includes('Level 64') && (await pg.textContent('#vChip')) === 'READY' && (await pg.textContent('#vAddr')) === V.address, 'the vault from the KEY\'s moving code: READY, its address');
  const prevDisp = C.hex(C.unhex(V.funding.txid_internal_hex).reverse());
  const badRaw = C.unhex(V.funding.tx_hex); badRaw[10] ^= 1;
  await t.depositByHand(pg, prevDisp, C.hex(badRaw));
  ok((await pg.textContent('#depMsg')).includes('is not ' + prevDisp.slice(0, 8)), 'a raw deposit that is not this id: refused');
  await pg.fill('#fRaw', V.funding.tx_hex); await pg.click('#depUse');
  await pg.waitForSelector('#payAddr');
  ok((await pg.textContent('#vChip')) === 'LOADED' && (await pg.textContent('main')).includes('0.00100000 BTC'), 'the deposit taken: LOADED, 0.001 BTC');
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await t.payment(pg, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  ok((await pg.textContent('#feeSats')).includes('1,092 sats'), 'the fee: 1,092 sats at 1 sat/vB');
  const t0 = Date.now(); await pg.click('#findSpend');
  await pg.waitForSelector('#reqQr img', { timeout: 120000 });
  ok(!(await pg.$('#removeVault')) && (await pg.textContent('.vfoot')).includes('stays on this page'), 'a vault with a spend request made cannot be removed from the page');
  console.log('  search: ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s; ' + (await pg.textContent('main')).match(/Found[^.]*\./)[0]);
  ok((await pg.textContent('#vChip')) === 'OPEN', 'found: OPEN, the request for the KEY shown');
  const rec = await pg.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')));
  const req = C.unhex(rec.spends['64:7'].req);
  const frames = await t.grab(pg, '#reqQr');
  ok(C.hex(t.decode(frames)) === C.hex(req) && req[4] === 2, `the moving request (${frames.length} parts) is the kept request, version 2 with the deposit`);
  ok(execFileSync(URR, { input: frames.join('\n') + '\n' }).toString().trim() === C.hex(req), "the KEY's own UR reader takes the same frames");
  fs.writeFileSync(T + '/v2.bin', req); try { fs.unlinkSync(T + '/req.bin'); } catch (e) {}
  ok(execFileSync(RV2, [T + '/v2.bin', T + '/req.bin']).toString().includes('result 0'), "the ESP32's check: the deposit proves 100,000 sats to this vault");
  fs.writeFileSync(T + '/rec.bin', '');
  const out = execFileSync(HB, ['spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin']).toString();
  ok(out.includes('result 0') && out.includes('fee 1092'), "the KEY's code accepts the page's request (fee 1,092)");
  const ans = fs.readFileSync(T + '/ans.bin');
  const bad = Buffer.from(ans); bad[200] ^= 1;
  await pg.click('#scanKeyAnswer'); await t.scanText(pg, t.multipart(bad).join('\n'));
  await pg.waitForFunction(() => document.getElementById('scMsg').textContent.length > 0, null, { timeout: 30000 });
  ok((await pg.textContent('#scMsg')).includes('FAILED') && !(await pg.$('#txHex')), 'a changed answer: FAILED, nothing built or sent: ' + (await pg.textContent('#scMsg')).slice(0, 70));
  await pg.fill('#scText', t.multipart(ans).join('\n')); await pg.click('#scRead');
  await pg.waitForSelector('#sendNow', { timeout: 60000 });
  await pg.waitForFunction(() => /NOT SENT/.test(document.getElementById('sendMsg').textContent), null, { timeout: 20000 });
  ok((await pg.textContent('#vChip')) === 'NOT SENT' && (await pg.textContent('#sendMsg')).includes('NOT SENT'), 'the real answer: every check passes, sent at once; no network here, so NOT SENT, said plainly');
  const txh = await pg.inputValue('#txHex');
  const v = execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim();
  ok(v === 'ok', "Bitcoin Core's consensus library accepts the page's transaction");
  for (const w of [400, 720, 1280]) { await pg.setViewportSize({ width: w, height: 900 }); const sw = await pg.evaluate(() => document.documentElement.scrollWidth); ok(sw <= w, `no sideways scroll at ${w}px (${sw})`); await pg.screenshot({ path: T + `/shot${w}.png`, fullPage: true }); }
  // back to the list: the vault's card says where it stands
  await pg.click('#back'); ok((await pg.textContent('[data-vault="64:7"]')).includes('NOT SENT'), 'the vault list: the card says NOT SENT');
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'PAGE PASSED'); process.exit(t.fails() ? 1 : 0);
})();
