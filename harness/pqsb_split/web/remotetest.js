// Search on my computer by QR, both ends in Chromium: the phone shows the job, the computer reads it off the
// pictures and searches on WebGPU (SwiftShader), the phone reads the answer (a changed one and another vault's
// first, refused), checks it and makes the request; the KEY's code and Bitcoin Core take the result.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
const HB = __dirname + '/../host_pqv.bin', VF = __dirname + '/../verify/target/release/pqv_verify', RV2 = __dirname + '/../req_v2.bin';
const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1' + '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const T = __dirname + '/t/remote'; fs.mkdirSync(T, { recursive: true });
const ARGS = ['--enable-unsafe-webgpu', '--use-webgpu-adapter=swiftshader', '--enable-features=Vulkan', '--use-vulkan=swiftshader', '--disable-vulkan-surface'];
(async () => {
  const b = await chromium.launch({ args: ARGS, channel: 'chromium' });
  const phone = await t.page(b, { viewport: { width: 400, height: 860 } }), pc = await t.page(b);
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await t.addVault(phone, V.fvpl_hex); await t.depositByHand(phone, '', V.funding.tx_hex); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer'); await phone.click('#viaQr'); await phone.waitForSelector('#jobQr img');
  const jobParts = await t.grab(phone, '#jobQr');
  ok(jobParts.length >= 10, `the phone shows the search job as a moving code (${jobParts.length} parts)`);
  await pc.click('#pcOpen'); await pc.click('#pcScanJob'); await t.scanText(pc, jobParts.join('\n'));
  await pc.waitForFunction(() => document.getElementById('pcFacts').textContent.includes('Vault'), null, { timeout: 30000 });
  const facts = await pc.textContent('#pcFacts');
  ok(facts.includes('Vault 7 · level 64') && facts.includes('100,000 sats') && facts.includes('60,000 sats to ' + a0), 'the computer reads the job: vault, amount and payment shown');
  await pc.click('#pcGo'); await pc.waitForSelector('#pcAns img', { timeout: 600000 });
  console.log('  ' + await pc.textContent('#pcGpuMsg') + ' / ' + await pc.textContent('#pcMsg'));
  ok((await pc.textContent('#pcMsg')).includes('on the graphics card'), 'the computer found it on the graphics card and shows the answer');
  const ansParts = await t.grab(pc, '#pcAns'); const ans = t.decode(ansParts);
  ok(ansParts.length === 1 && ans.length === 35, 'the answer is one small code (35 bytes)');
  const bad = ans.slice(); bad[13] ^= 1; const other = ans.slice(); other[5] ^= 1;
  await phone.click('#scanPcAnswer'); await t.scanText(phone, t.multipart(bad).join('\n'));
  await phone.waitForFunction(() => document.getElementById('scMsg').textContent.length > 0);
  ok((await phone.textContent('#scMsg')).includes('does not open'), 'a changed answer is refused: ' + (await phone.textContent('#scMsg')).slice(0, 80));
  await phone.fill('#scText', t.multipart(other).join('\n')); await phone.click('#scRead');
  await phone.waitForFunction(() => document.getElementById('scMsg').textContent.includes('another vault'), null, { timeout: 5000 }).catch(() => {});
  ok((await phone.textContent('#scMsg')).includes('another vault') && !(await phone.$('#reqQr')), "another vault's answer is refused, and no request is made");
  await phone.fill('#scText', ansParts.join('\n')); await phone.click('#scRead');
  await phone.waitForSelector('#reqQr img', { timeout: 30000 });
  ok((await phone.textContent('main')).includes('Found by your computer'), 'the phone takes the answer and makes the request');
  const rec = await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')));
  const req = C.unhex(rec.spends['64:7'].req);
  fs.writeFileSync(T + '/v2.bin', req); try { fs.unlinkSync(T + '/req.bin'); } catch (e) {}
  ok(execFileSync(RV2, [T + '/v2.bin', T + '/req.bin']).toString().includes('result 0'), "the ESP32's deposit check takes it");
  fs.writeFileSync(T + '/rec.bin', '');
  ok(execFileSync(HB, ['spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin']).toString().includes('result 0'), "the KEY's code accepts the request");
  await phone.click('#scanKeyAnswer'); await t.scanText(phone, t.multipart(fs.readFileSync(T + '/ans.bin')).join('\n'));
  await phone.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await phone.inputValue('#txHex');
  ok(txh.length > 0 && execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "Bitcoin Core's consensus library accepts the transaction");
  await pc.screenshot({ path: T + '/pc.png', fullPage: true }); await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'REMOTE PASSED'); process.exit(t.fails() ? 1 : 0);
})();
