// The simulated KEY (sim.js, the KEY's own vault code built for the browser) against the vault page, as two phones:
// words restored, a vault shown and added, the spend found, the request approved on the simulator, its answer
// scanned, and Bitcoin Core's rules take the transaction. Then never twice, and the words screens.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors_tags.json') /* the simulator's default: a V2 vault, the lock with tags */; const t = require('./tlib.js'); const ok = t.ok;
const VF = __dirname + '/../verify/target/release/pqv_verify';
const WORDS = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
(async () => {
  const b = await chromium.launch();
  const S = await t.page(b, { viewport: { width: 400, height: 860 } }), W = await t.page(b, { viewport: { width: 400, height: 860 } });
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await S.click('#simOpen');
  ok((await S.textContent('main')).includes('Never type the words of a real wallet'), 'the simulator opens on its warning: throwaway money, never a real wallet\'s words');
  await S.fill('#simWords', WORDS.replace('about', 'above')); await S.click('#simRestore');
  ok((await S.textContent('#simMsg')).includes('checksum'), 'words that fail their checksum are refused');
  await S.click('#simNew24'); const w24 = (await S.textContent('#simShown')).match(/\d+\. [a-z]+/g).map(x => x.split(' ')[1]);
  ok(w24.length === 24 && w24.every(w => /^[a-z]{3,8}$/.test(w)), 'Make 24 new words: 24 words shown');
  await S.click('#simWordsDone'); await S.click('#simForget'); await S.click('#simForget');
  await S.click('#simNew12'); ok((await S.textContent('#simShown')).match(/\d+\. [a-z]+/g).length === 12, 'Make 12 new words: 12 words shown');
  await S.click('#simWordsDone'); await S.click('#simForget'); await S.click('#simForget');
  await S.fill('#simWords', '  ' + WORDS.toUpperCase().replace(/ /g, '  ') + ' '); await S.click('#simRestore');
  await S.waitForSelector('#simShow');
  ok(!(await S.$('[data-pick="Level64"]')) && !!(await S.$('[data-pick="Level80"]')) && !!(await S.$('[data-pick="Level88"]')), 'restored; the menu offers levels 80 and 88 only, as a KEY does');
  await S.evaluate(() => __vault.sim().levels.push(64)); await S.click('#back'); await S.click('#simOpen');     // level 64 for the test: a quick search
  await S.selectOption('#simIndex', '7'); await S.click('[data-pick="Level64"]'); await S.click('[data-pick="LockV2"]'); await S.click('#simShow');   // 17 Dec 2026: Strong is the default now; this test spends a V2 vault made before
  const lockParts = await t.grab(S, '#simLockQr');
  for (const pg of [S, W]) await pg.evaluate(() => { window.__clip = ''; Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async x => { window.__clip = x; }, readText: async () => window.__clip } }); });
  await S.click('#simLockCopy'); const lockText = await S.evaluate(() => window.__clip);
  ok(C.hex(t.decode(lockText.split('\n'))) === C.hex(t.decode(lockParts)), 'Copy as text on the shown vault: the same vault as the moving code, a part a line');
  ok(C.hex(t.decode(lockParts)) === V.fvpl_hex && (await S.textContent('#simAddr')) === V.address, 'Show a vault: the moving code is the KEY\'s public lock for these words, byte for byte, and its address');
  await W.click('#addVault'); await t.scanText(W, lockText); await W.waitForSelector('#vChip');
  await t.depositByHand(W, '', V.funding.tx_hex); await t.payment(W, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await W.click('#findSpend'); await W.waitForSelector('#reqQr img', { timeout: 300000 });
  const reqParts = await t.grab(W, '#reqQr');
  await S.click('#simShowDone'); await S.click('#simSign'); await t.scanText(S, reqParts.join('\n')); await S.waitForSelector('#simEnter');
  const ap = await S.textContent('main');
  ok(ap.includes('FROM VAULT 7, LEVEL 64') && ap.includes('HOLDS 100,000 sats') && ap.includes('60,000 sats to') && ap.includes(a0) && ap.includes(a1) && ap.includes('Fee '), 'Sign a vault spend: the approval shows the vault, what it holds, both addresses, amounts and the fee');
  ok(Object.keys(await S.evaluate(() => __vault.sim().state.recs)).length === 0, 'nothing is recorded or shown before ENTER');
  await S.click('#simEnter'); await S.waitForSelector('#simAnsQr img');
  ok(Object.keys(await S.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-sim-v1')).recs)).length === 1, 'ENTER: the never-twice record is kept');
  const ansParts = await t.grab(S, '#simAnsQr');
  await W.click('#reqCopy'); ok(C.hex(t.decode((await W.evaluate(() => window.__clip)).split('\n'))) === C.hex(t.decode(reqParts)), 'the request for the KEY copies as text too');
  await S.click('#simAnsCopy'); ok(C.hex(t.decode((await S.evaluate(() => window.__clip)).split('\n'))) === C.hex(t.decode(ansParts)), 'and so does the simulator\'s answer');
  await W.click('#scanKeyAnswer'); await t.scanText(W, ansParts.join('\n')); await W.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await W.inputValue('#txHex');
  ok(execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "the vault page takes the simulator's answer, and Bitcoin Core's consensus library accepts the transaction");
  // never twice: another payment from the same vault
  const W2 = await t.page(b, { viewport: { width: 400, height: 860 } });
  await W2.click('#addVault'); await t.scanText(W2, lockParts.join('\n')); await W2.waitForSelector('#vChip');
  await t.depositByHand(W2, '', V.funding.tx_hex); await t.payment(W2, { pay: a0, btc: '0.0005', change: a1, rate: 1 });
  await W2.click('#findSpend'); await W2.waitForSelector('#reqQr img', { timeout: 300000 });
  const req2 = await t.grab(W2, '#reqQr');
  await S.click('#simAnsDone'); await S.click('#simSign'); await t.scanText(S, req2.join('\n')); await S.waitForTimeout(1500);
  ok((await S.textContent('#scMsg')).includes('already opened') && !(await S.$('#simEnter')), 'another payment from the opened vault is refused: ' + (await S.textContent('#scMsg')).slice(0, 60));
  await S.fill('#scText', reqParts.join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter', { timeout: 10000 });
  await S.click('#simEnter'); await S.waitForSelector('#simAnsQr img');
  ok(C.hex(t.decode(await t.grab(S, '#simAnsQr'))) === C.hex(t.decode(ansParts)), 'the same request again: the same answer');
  await S.reload(); await S.click('#simOpen'); await S.click('#simShowWords');
  ok((await S.textContent('#simShown')).includes('12. about'), 'the test wallet is still there when the page is opened again');
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'SIMULATED KEY PASSED'); process.exit(t.fails() ? 1 : 0);
})();
