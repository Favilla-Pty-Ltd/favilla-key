// The strong option on the vault page (docs/PQSB_SPLIT.md 13), as two phones: the payment is shown to the simulated
// KEY before any search, the KEY draws its number and makes the change vault, the page searches with the number in
// the payment, the KEY opens only for that payment, and Bitcoin Core's rules take the transaction.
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
  await S.evaluate(() => __vault.sim().levels.push(64));
  await t.addVault(W, V.fvpl_hex); await t.depositByHand(W, '', V.funding.tx_hex);
  // the send form: off by default, then the strong option with the change into a new vault
  await W.waitForSelector('#payAddr');
  ok(!(await W.isChecked('#strong')) && await W.isVisible('#findSpend') && !(await W.isVisible('#askKey')), 'the strong option is off until asked for: the page sends as before');
  await W.fill('#payAddr', a0); await W.click('#whole'); await W.fill('#payBtc', '0.0006'); await W.click('[data-fee="3"]'); await W.fill('#feeCustom', '1');
  await W.click('#strong');
  ok(await W.isVisible('#askKey') && !(await W.isVisible('#findSpend')) && !(await W.isVisible('#chgAddr')) && (await W.textContent('#chgNote')).includes('New vault 8'), 'strong on: the change goes into new vault 8, and the payment goes to the KEY before any search');
  await shot(W, 'strong-1-form');
  await W.click('#chgAddrPick'); ok(await W.isVisible('#chgAddr') && (await W.textContent('#chgNote')).includes('not quantum-safe'), 'An address instead: the address box, and a plain warning that it is not quantum-safe');
  await W.click('#chgVault');
  await W.click('#askKey'); await W.waitForSelector('#apQr img');
  const payParts = await t.grab(W, '#apQr'), fvpn = t.decode(payParts);
  ok(new TextDecoder().decode(fvpn.subarray(0, 4)) === 'FVPN' && (await W.textContent('main')).includes('change into new vault 8'), 'the payment for the KEY (FVPN), with the change into new vault 8');
  await shot(W, 'strong-2-for-key');
  // the KEY: refuses a changed deposit, shows the payment, draws its number on ENTER
  const lie = fvpn.slice(); lie[78] ^= 1;
  await S.click('#simApprove'); await t.scanText(S, t.multipart(lie).join('\n')); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('not the amount'), 'the KEY refuses a payment whose amount the deposit does not prove');
  await S.fill('#scText', payParts.join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter1');
  const ap = await S.textContent('main');
  ok(ap.includes('FROM VAULT 7, LEVEL 64, V2') && ap.includes('HOLDS 100,000 sats') && ap.includes('60,000 sats to') && ap.includes(a0) && ap.includes('change into new vault 8') && ap.includes('Fee '), 'Approve a payment: the vault, what it holds, the address, the change into new vault 8 and the fee');
  ok(Object.keys(await S.evaluate(() => __vault.sim().state.appr)).length === 0, 'nothing is drawn or kept before ENTER');
  await shot(S, 'strong-3-key-approve');
  await S.click('#simEnter1'); await S.waitForSelector('#simNonceQr img');
  const nonceHex = await S.evaluate(p => __vault.sim().state.appr[p].nonce, V.program_hex);
  ok(/^[0-9a-f]{64}$/.test(nonceHex), 'ENTER: the KEY draws a 32-byte number and keeps it with the approved payment');
  const nonceParts = await t.grab(S, '#simNonceQr');
  await shot(S, 'strong-4-key-number');
  // the page: the number, the new vault, the search
  await W.click('#scanNonce'); await t.scanText(W, nonceParts.join('\n')); await W.waitForSelector('#apDone');
  const st = await W.evaluate(() => ({ v: Object.keys(__vault.store().vaults), a: Object.values(__vault.store().appr)[0] }));
  ok(st.v.includes('192:8') && st.a.spend.outs.length === 3 && st.a.spend.outs[2][1] === '6a20' + nonceHex && st.a.spend.outs[2][0] === 0, 'the page has the new vault 8, and the payment now ends with the KEY\'s number');
  ok((await W.textContent('main')).includes('The KEY\'s own number'), 'the summary names the KEY\'s number, not an address');
  await shot(W, 'strong-5-approved');
  await W.click('#findSpend'); await W.waitForSelector('#reqQr img', { timeout: 300000 });
  const reqParts = await t.grab(W, '#reqQr'), req = t.decode(reqParts);
  ok(req[4] === 3, 'the request is version 3: the KEY must match it to the approved payment');
  // the KEY refuses anything but the approved payment with its number
  const asV2 = req.slice(); asV2[4] = 2;
  await S.click('#simNonceDone'); await S.click('#simSign'); await t.scanText(S, t.multipart(asV2).join('\n')); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('approved for this vault first'), 'the same spend sent the old way (version 2): refused, a payment was approved first');
  const at = C.hex(req).indexOf('6a20' + nonceHex) / 2, other = req.slice(); other[at + 5] ^= 1;
  await S.fill('#scText', t.multipart(other).join('\n')); await S.click('#scRead'); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('not the number this KEY drew'), 'another number in the last output: refused');
  const far = req.slice(); far[90] = 0xff; far[91] = 0xff; far[92] = 0xff;      // a locktime far up the sequence: outside the room
  await S.fill('#scText', t.multipart(far).join('\n')); await S.click('#scRead'); await S.waitForTimeout(800);
  ok((await S.textContent('#scMsg')).includes('outside the room'), 'a spend from outside the room: refused by the KEY itself');
  await S.fill('#scText', reqParts.join('\n')); await S.click('#scRead'); await S.waitForSelector('#simEnter');
  const op = await S.textContent('main');
  ok(op.includes('APPROVED BEFORE THE SEARCH') && op.includes('The KEY\'s own number') && op.includes(a0), 'Sign a vault spend: marked as approved before the search, the number shown as the KEY\'s own');
  await shot(S, 'strong-6-key-open');
  await S.click('#simEnter'); await S.waitForSelector('#simAnsQr img');
  const ansParts = await t.grab(S, '#simAnsQr');
  await W.click('#scanKeyAnswer'); await t.scanText(W, ansParts.join('\n')); await W.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await W.inputValue('#txHex');
  ok(execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "Bitcoin Core's consensus library accepts the transaction: recipient, change into vault 8, the KEY's number");
  const L8 = await W.evaluate(() => __vault.store().vaults['192:8']);
  ok(txh.includes('0020' + C.hex(C.parseLock(C.unhex(L8)).program)) && txh.includes('6a20' + nonceHex), 'the transaction pays the new vault and carries the number');
  ok(Object.keys(await W.evaluate(() => __vault.store().appr)).length === 0, 'the approval is cleared once the request is made');
  await shot(W, 'strong-7-sent');
  await W.click('#back'); await shot(W, 'strong-8-home');
  ok((await W.textContent('main')).includes('Vault 8'), 'the home page lists the new vault 8, ready for its change');
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'STRONG PASSED'); process.exit(t.fails() ? 1 : 0);
})();
