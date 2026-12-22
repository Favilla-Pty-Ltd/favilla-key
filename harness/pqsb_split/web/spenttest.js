// A vault spent from another device: the page asks mempool.space whether the deposit's output is spent and
// shows SPENT (on the vault's page and on its card), with no payment form.
const { chromium } = require('playwright'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
(async () => {
  const b = await chromium.launch(); const p = await t.page(b, { viewport: { width: 400, height: 860 } });
  let spent = false, asked = 0; const by = 'ab'.repeat(32);
  await p.route('https://mempool.space/api/tx/*/outspend/*', r => { asked++; r.fulfill({ contentType: 'application/json', body: JSON.stringify(spent ? { spent: true, txid: by, vin: 0, status: { confirmed: true } } : { spent: false }) }); });
  await t.addVault(p, V.fvpl_hex); await t.depositByHand(p, '', V.funding.tx_hex);
  await p.waitForTimeout(800);
  ok(asked >= 1 && (await p.textContent('#vChip')) === 'LOADED' && await p.isVisible('#payAddr'), 'not spent: LOADED, with the payment form');
  spent = true; await p.evaluate(() => __vault.askAgain());
  await p.click('#back'); await p.waitForSelector('#homeTabs', { timeout: 5000 });
  const tabs = await p.textContent('#homeTabs');
  ok(tabs.includes('Active · 0') && tabs.includes('Spent · 1') && !(await p.$('[data-vault]')) && (await p.textContent('main')).includes('No vault in use') && await p.isVisible('#addVault'), 'spent from another device: the home page gains two tabs, the vault leaves Active (0) for Spent (1), and Active still offers Add a vault');
  await p.click('[data-tab="Spent"]'); await p.waitForSelector('[data-vault]');
  ok(!(await p.$('#addVault')), 'the Spent tab lists it and has no Add a vault button');
  ok((await p.textContent('[data-vault]')).includes('Spent'), 'spent from another device: the card on the home page turns SPENT, with no balance');
  await p.click('[data-vault]');
  ok((await p.textContent('#vChip')) === 'SPENT' && !(await p.$('#payAddr')) && (await p.textContent('#sentId')) === by && (await p.textContent('main')).includes('another device'), 'its page says Spent, from another device, with the spending transaction and no payment form');
  await p.reload(); await p.waitForSelector('#vChip');
  ok((await p.textContent('#vChip')) === 'SPENT', 'and it stays SPENT when the page is opened again');
  ok((await p.getAttribute('#homeLink', 'href')) === 'https://favillakey.io/' && (await p.$$('#homeLink .ember rect')).length === 25, 'the Favilla mark in the bar (5 by 5) is the way back to favillakey.io');
  await p.click('#removeVault'); ok(!!(await p.$('#vChip')), 'Remove this vault asks for a second tap first');
  await p.click('#removeVault'); await p.waitForSelector('#addVault');
  const st = await p.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')));
  ok(!(await p.$('[data-vault]')) && Object.keys(st.vaults).length === 0 && Object.keys(st.deps).length === 0, 'a spent vault is removed: gone from the home page and from storage');
  await p.reload(); await p.waitForSelector('#addVault'); ok(!(await p.$('[data-vault]')), 'and it stays gone when the page is opened again');
  // a vault in use can be removed too, and added again from the KEY
  spent = false; await t.addVault(p, V.fvpl_hex); await t.depositByHand(p, '', V.funding.tx_hex);
  ok((await p.textContent('#vChip')) === 'LOADED' && await p.isVisible('#removeVault') && (await p.textContent('.vfoot')).includes('Add the vault again from the KEY'), 'a loaded vault has Remove this vault under its page, and says it can be added again');
  await p.click('#removeVault'); await p.click('#removeVault'); await p.waitForSelector('#addVault');
  ok(!(await p.$('[data-vault]')), 'a loaded vault is removed from the list');
  await t.addVault(p, V.fvpl_hex); ok((await p.textContent('#vChip')) === 'READY' || (await p.textContent('#vChip')) === 'LOADED', 'and added again from the KEY: ' + await p.textContent('#vChip'));
  // a second coin on the vault's address: listed, and warned about on the vault's page and on its card
  let extra = [];
  await p.route('https://mempool.space/api/address/*/utxo', r => r.fulfill({ contentType: 'application/json', body: JSON.stringify(extra) }));
  await p.click('#back'); await p.click('[data-vault]'); await t.depositByHand(p, '', V.funding.tx_hex); await p.waitForTimeout(600);
  ok(!(await p.$('#strayCard')), 'one coin on the address: no warning');
  extra = [{ txid: 'cd'.repeat(32), vout: 1, value: 4321, status: { confirmed: true } }];
  await p.click('#vRead'); await p.waitForSelector('#strayCard', { timeout: 8000 });
  ok((await p.textContent('#strayCard')).includes('2 coins on this vault') && (await p.textContent('#strayCard')).includes('4,321 sats') && (await p.textContent('#strayCard')).includes('never be spent through the KEY'), 'a second coin: the vault page warns, with the amount that is stuck');
  await p.click('#strayCoins'); await p.waitForSelector('#stray0');
  ok((await p.textContent('#stray0')).includes('STUCK') && !!(await p.$('#coin0')), 'the Coins tab lists the vault\'s coin and the stuck one');
  await p.click('#back'); await p.waitForSelector('[data-vault]');
  ok((await p.textContent('[data-vault]')).includes('2 coins: only one can be spent'), 'and the card on the home page says so');
  // the same coin once the vault has been spent: a plain warning that it is stuck and exposed
  await p.click('[data-vault]'); spent = true; await p.evaluate(() => __vault.askAgain()); await p.waitForTimeout(800);
  await p.click('#vRead'); await p.waitForTimeout(1500);
  const sc = (await p.$('#strayCard')) ? await p.textContent('#strayCard') : '';
  ok((await p.textContent('#vChip')) === 'SPENT' && sc.includes('1 coin paid in after this vault was opened') && sc.includes('4,321 sats is stuck') && sc.includes('openings are on the chain') && sc.includes('Never pay into a spent vault'), 'a coin on a spent vault: stuck, exposed, never pay in again: ' + sc.slice(0, 120));
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'SPENT PASSED'); process.exit(t.fails() ? 1 : 0);
})();
