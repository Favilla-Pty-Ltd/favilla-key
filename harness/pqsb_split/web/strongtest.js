// A strong vault on the vault page (docs/PQSB_SPLIT.md 13), as two phones: the simulated KEY makes a strong vault
// (FVPL version 2), the payment is shown to it before any search, it records the approval, gives the payment's number
// and makes the change vault, the page searches with the number in the payment, the KEY's own code opens only for
// that payment, and Bitcoin Core's rules take the transaction.
const { chromium } = require('playwright'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors_tags.json'); const t = require('./tlib.js'); const ok = t.ok;
const VF = __dirname + '/../verify/target/release/pqv_verify', SHOTS = process.env.SHOTS;
const WORDS = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const shot = async (pg, name) => { if (SHOTS) await pg.waitForTimeout(900); if (SHOTS) await pg.screenshot({ path: SHOTS + '/' + name + '.png', fullPage: true }); };
(async () => {
  const b = await chromium.launch();
  const S = await t.page(b, { viewport: { width: 400, height: 860 } }), W = await t.page(b, { viewport: { width: 400, height: 860 } });
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await S.click('#simOpen'); await S.fill('#simWords', WORDS); await S.click('#simRestore'); await S.waitForSelector('#simShow');
  await S.evaluate(() => __vault.sim().levels.push(64)); await S.click('#back'); await S.click('#simOpen');
  // the KEY: a strong vault 7, level 64
  await S.selectOption('#simIndex', '7'); await S.click('[data-pick="Level64"]'); await S.click('[data-pick="LockStrong"]'); await S.click('#simShow'); await S.waitForSelector('#simLockQr img');
  const lockParts = await t.grab(S, '#simLockQr'), fvpl = t.decode(lockParts), L = C.parseLock(fvpl);
  ok(fvpl[4] === 2 && L.strong && L.index === 7 && C.hex(L.program) !== V.program_hex, 'the KEY shows strong vault 7 (FVPL version 2): secrets of its own, another address than ordinary vault 7');
  await shot(S, 'strong-0-key-vault');
  await S.click('#simShowDone');
  // a deposit of 100,000 sats to it
  const dep = C.hex(new Uint8Array([2, 0, 0, 0, 1, ...new Uint8Array(32).fill(0x11), 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0xa0, 0x86, 1, 0, 0, 0, 0, 0, 34, 0, 32, ...L.program, 0, 0, 0, 0]));
  await t.addVault(W, C.hex(fvpl));
  ok((await W.textContent('#barName')) === 'Vault 7' && (await W.textContent('#vDetail')).includes('Level 64 · strong'), 'the page takes it and names it a strong vault');
  await t.depositByHand(W, '', dep);
  await W.waitForSelector('#payAddr');
  ok(!(await W.$('#strong')) && await W.isVisible('#askKey') && !(await W.isVisible('#findSpend')) && await W.isVisible('#strongCard'), 'no switch: a strong vault\'s payment goes to the KEY before any search, and the page cannot search first');
  await W.fill('#payAddr', a0); await W.click('#whole'); await W.fill('#payBtc', '0.0006'); await W.click('[data-fee="3"]'); await W.fill('#feeCustom', '1');
  ok(!(await W.isVisible('#chgAddr')) && (await W.textContent('#chgNote')).includes('New strong vault 8'), 'the change goes into new strong vault 8');
  await shot(W, 'strong-1-form');
  ok((await W.textContent('#fromCard')).includes('Vault 7 · level 64 · strong') && (await W.textContent('#fromCard')).includes('100,000 sats') && /^1 sat\/vB · [\d,]+ sats · [\d.]+% of the vault/.test(await W.textContent('#feeSats')), 'Send: the From card names the vault and its amount; the fee says its rate, sats and share: ' + await W.textContent('#feeSats'));
  await W.fill('#feeCustom', '200'); ok((await W.textContent('#feeSats')).includes('over 150 sat/vB'), 'fee typo guard: a rate over 150 sat/vB is refused');
  await W.fill('#feeCustom', '60'); ok((await W.textContent('#feeSats')).includes('more than half the vault'), 'fee typo guard: a fee over half the vault is refused');
  await W.fill('#feeCustom', '1'); ok(!(await W.textContent('#feeSats')).includes('check the fee'), 'a sane fee is taken again');
  await W.click('#chgAddrPick'); ok(await W.isVisible('#chgAddr') && (await W.textContent('#chgNote')).includes('only as safe as an ordinary key'), 'An address instead: the address box, and a plain warning that it is only as safe as an ordinary key');
  await W.click('#chgVault');
  await W.click('#askKey'); await W.waitForSelector('#apQr img');
  const payParts = await t.grab(W, '#apQr'), fvpn = t.decode(payParts);
  ok(new TextDecoder().decode(fvpn.subarray(0, 4)) === 'FVPN' && (await W.textContent('main')).includes('change into new strong vault 8'), 'the payment for the KEY (FVPN), with the change into new strong vault 8');
  await shot(W, 'strong-2-for-key');
  // the KEY: refuses a changed deposit, shows the payment, records the approval on ENTER
  const lie = fvpn.slice(); lie[78] ^= 1;
  await S.click('#simApprove'); await t.scanText(S, t.multipart(lie).join('\n')); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('not the amount'), 'the KEY refuses a payment whose amount the deposit does not prove');
  await S.fill('#scText', payParts.join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter1');
  const ap = await S.textContent('main');
  ok(ap.includes('FROM STRONG VAULT 7, LEVEL 64') && ap.includes('HOLDS 100,000 sats') && ap.includes('60,000 sats to') && ap.includes(a0) && ap.includes('change into strong vault 8') && ap.includes('Fee '), 'Approve a payment: the strong vault, what it holds, the address, the change into strong vault 8 and the fee');
  ok(Object.keys(await S.evaluate(() => __vault.sim().state.ap2)).length === 0, 'nothing is kept before ENTER');
  await shot(S, 'strong-3-key-approve');
  await S.click('#simEnter1'); await S.waitForSelector('#simNonceQr img');
  const recs = await S.evaluate(p => __vault.sim().state.ap2[p], C.hex(L.program));
  ok(Array.isArray(recs) && recs.length === 1 && /^[0-9a-f]{64}$/.test(recs[0]), 'ENTER: the approval is recorded (the approval hash: outputs and coin)');
  const nonceParts = await t.grab(S, '#simNonceQr'), nonceHex = C.hex(t.decode(nonceParts).subarray(5, 37));
  await shot(S, 'strong-4-key-number');
  // approved again: the same number, no second record
  await S.click('#simNonceDone'); await S.click('#simApprove'); await t.scanText(S, payParts.join('\n')); await S.waitForSelector('#simEnter1'); await S.click('#simEnter1'); await S.waitForSelector('#simNonceQr img');
  ok(C.hex(t.decode(await t.grab(S, '#simNonceQr')).subarray(5, 37)) === nonceHex && (await S.evaluate(p => __vault.sim().state.ap2[p].length, C.hex(L.program))) === 1, 'the same payment approved again: the same number, one record');
  // 13 Dec 2026: a different payment for the same vault: warned, confirmed with a second tap, a second record, its own number
  const otherPay = fvpn.slice(); otherPay[87] ^= 1;
  await S.click('#simNonceDone'); await S.click('#simApprove'); await t.scanText(S, t.multipart(otherPay).join('\n')); await S.waitForSelector('#simEnterMore');
  ok((await S.textContent('main')).includes('approved before') && !(await S.$('#simEnter1')), 'another payment: the KEY warns, no plain approve button');
  await S.click('#simEnterMore'); await S.click('#simEnterMore'); await S.waitForSelector('#simNonceQr img');
  ok((await S.evaluate(p => __vault.sim().state.ap2[p].length, C.hex(L.program))) === 2 && C.hex(t.decode(await t.grab(S, '#simNonceQr')).subarray(5, 37)) !== nonceHex, 'confirmed: a second record, and its own number');
  // the page: the number, the new vault, the search
  await W.click('#scanNonce'); await t.scanText(W, nonceParts.join('\n')); await W.waitForSelector('#apDone');
  const st = await W.evaluate(() => ({ v: Object.keys(__vault.store().vaults), a: Object.values(__vault.store().appr)[0] }));
  ok(st.v.includes('s192:8') && st.a.spend.outs.length === 3 && st.a.spend.outs[2][1] === '6a20' + nonceHex && st.a.spend.outs[2][0] === 0, 'the page has the new strong vault 8, and the payment now ends with the KEY\'s number');
  ok((await W.textContent('main')).includes('The KEY\'s own number'), 'the summary names the KEY\'s number, not an address');
  await shot(W, 'strong-5-approved');
  await W.click('#findSpend'); await W.waitForSelector('#reqQr img', { timeout: 300000 });
  const reqParts = await t.grab(W, '#reqQr'), req = t.decode(reqParts);
  ok(req[4] === 3, 'the request is version 3: a strong vault\'s spend');
  // the KEY refuses anything but the approved payment with its number, found in the room
  const tryReq = async r => { await S.fill('#scText', t.multipart(r).join('\n')); await S.click('#scRead'); await S.waitForTimeout(800); return S.textContent('#scMsg'); };
  const asV2 = req.slice(); asV2[4] = 2;
  await S.click('#simNonceDone'); await S.click('#simSign'); await t.scanText(S, t.multipart(asV2).join('\n')); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('another vault'), 'the same spend sent as an ordinary vault\'s (version 2): refused, the ordinary secrets do not make this vault');
  const at = C.hex(req).indexOf('6a20' + nonceHex) / 2, other = req.slice(); other[at + 5] ^= 1;
  ok((await tryReq(other)).includes('not the number this KEY gave'), 'another number in the last output: refused');
  const far = req.slice(); far[90] = 0xff; far[91] = 0xff; far[92] = 0xff;      // a locktime far up the sequence: outside the room
  ok((await tryReq(far)).includes('outside the room'), 'a spend from outside the room: refused by the KEY\'s own code');
  await S.fill('#scText', reqParts.join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter');
  const op = await S.textContent('main');
  ok(op.includes('FROM STRONG VAULT 7') && op.includes('APPROVED BEFORE THE SEARCH') && op.includes('The KEY\'s own number') && op.includes(a0), 'Sign a vault spend: a strong vault, marked as approved before the search, the number shown as the KEY\'s own');
  await shot(S, 'strong-6-key-open');
  await S.click('#simEnter'); await S.waitForSelector('#simAnsQr img');
  const ansParts = await t.grab(S, '#simAnsQr');
  await W.click('#scanKeyAnswer'); await t.scanText(W, ansParts.join('\n')); await W.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await W.inputValue('#txHex');
  ok(execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...L.program]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "Bitcoin Core's consensus library accepts the transaction: recipient, change into strong vault 8, the KEY's number");
  const L8 = C.parseLock(C.unhex(await W.evaluate(() => __vault.store().vaults['s192:8'])));
  ok(L8.strong && txh.includes('0020' + C.hex(L8.program)) && txh.includes('6a20' + nonceHex), 'the transaction pays the new strong vault and carries the number');
  ok(Object.keys(await W.evaluate(() => __vault.store().appr)).length === 0, 'the approval is cleared once the request is made');
  await shot(W, 'strong-7-sent');
  // the KEY, after opening: no more approvals for this vault
  await S.click('#simAnsDone'); await S.click('#simApprove'); await t.scanText(S, payParts.join('\n')); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('already opened'), 'after the vault is opened the KEY approves nothing more for it');
  // the chain now holds the spend: the home page finds the change in vault 8 without the vault being opened
  const sid = C.hex(C.readTx(C.unhex(txh)).txid.slice().reverse());
  await W.route('https://mempool.space/api/address/' + L8.address + '/txs', r => r.fulfill({ contentType: 'application/json', body: JSON.stringify([{ txid: sid, status: { confirmed: true }, vout: [{ scriptpubkey_address: a0, value: 60000 }, { scriptpubkey_address: L8.address, value: 1 }, { value: 0 }] }]) }));
  await W.route('https://mempool.space/api/tx/' + sid + '/hex', r => r.fulfill({ body: txh }));
  await W.click('#back'); await W.waitForFunction(() => !!__vault.store().deps['s192:8'], null, { timeout: 15000 });
  const d8 = await W.evaluate(() => __vault.store().deps['s192:8']); await shot(W, 'strong-8-home');
  ok(d8.tx === sid && d8.vout === 1 && d8.amount > 30000 && d8.amount < 40000, 'the home page finds the change in strong vault 8 by itself: this spend, output 1, ' + d8.amount + ' sats');
  ok(/Vault 8 · level 64 · strong0\.000/.test((await W.textContent('main')).replace(/\s+/g, '')) || (await W.textContent('[data-vault="s192:8"]')).includes('0.000'), 'its card shows the amount, not "Takes one deposit"');
  // the change can be spent on: its deposit is the vault spend, which goes to the KEY without its witnesses
  await W.click('[data-vault="s192:8"]'); await W.waitForSelector('#payAddr'); await W.fill('#payAddr', a1); await W.click('[data-fee="3"]'); await W.fill('#feeCustom', '1');
  await W.click('#askKey'); await W.waitForSelector('#apQr img');
  const f8 = t.decode(await t.grab(W, '#apQr'));
  ok(f8.length < 600 && txh.length / 2 > 1000, 'vault 8\'s payment for the KEY carries its deposit without witnesses: ' + f8.length + ' bytes, the spend itself is ' + txh.length / 2);
  await S.fill('#scText', t.multipart(f8).join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter1');
  ok((await S.textContent('main')).includes('FROM STRONG VAULT 8') && (await S.textContent('main')).includes('HOLDS ' + d8.amount.toLocaleString('en-US') + ' sats'), 'the KEY proves vault 8\'s amount from it and shows the payment to approve');
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'STRONG PASSED'); process.exit(t.fails() ? 1 : 0);
})();
