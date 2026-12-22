// Every screen of the page at a phone's width: its buttons the same size and in line, one solid button a screen.
const { chromium } = require('playwright'); const t = require('./tlib.js'); const V = require('../vectors.json'); const C = require('./core_node.js');
(async () => { const b = await chromium.launch(); const p = await t.page(b, { viewport: { width: 390, height: 844 } });
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  // on every screen: every button the same width and left edge, the rows of a set the same height, a pair of choices the same size
  const look = async name => { await p.waitForTimeout(500); const r = await p.evaluate(() => { const vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && !e.closest('[hidden]'); };
      const scope = [...document.querySelectorAll('.sheet')].find(s => !s.hidden) || document.querySelector('.col');
      const box = q => [...scope.querySelectorAll(q)].filter(vis).map(e => { const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.width), Math.round(r.height)]; });
      return { btn: box('.btn'), tile: box('.tile'), choice: box('.choice'), solid: [...scope.querySelectorAll('.btn:not(.alt):not(:disabled)')].filter(vis).length, wide: document.documentElement.scrollWidth > innerWidth }; });
    const same = (a, i) => new Set(a.map(x => x[i])).size <= 1, bad = [];
    if (!same(r.btn, 0) || !same(r.btn, 1)) bad.push('buttons differ in width: ' + r.btn.map(x => x[1]).join(', '));
    if (!same(r.tile, 2)) bad.push('rows differ in height: ' + r.tile.map(x => x[2]).join(', '));
    if (!same(r.choice, 1) || !same(r.choice, 2)) bad.push('choices differ: ' + r.choice.map(x => x[1] + 'x' + x[2]).join(', '));
    if (r.solid > 1) bad.push(r.solid + ' solid buttons (one a screen)');
    if (r.wide) bad.push('the page scrolls sideways');
    t.ok(!bad.length, name + (bad.length ? ': ' + bad.join('; ') : `: ${r.btn.length} button(s), ${r.tile.length + r.choice.length} row(s), all in line`)); };
  try {
  t.ok(await p.isVisible('#testCard') && (await p.textContent('#testCard')).includes('not reviewed yet') && (await p.textContent('#testCard')).includes('Quantum hygiene'), 'the home page says plainly it is a test, not reviewed');
  await look('home'); await p.click('#addVault'); await look('scanner'); await p.reload();
  // pasted code text with its line breaks lost, and with breaks in the middle of a part: read the same
  for (const [how, f] of [['joined into one line', x => x.join('')], ['wrapped at 40 letters', x => x.join('\n').replace(/(.{40})/g, '$1\n')], ['joined by marks no eye sees', x => x.join('\u200b\ufffc')], ['joined by a written-out line break', x => x.join('\\n')]]) {
    await p.click('#addVault'); await t.scanText(p, f(t.multipart(C.unhex(V.fvpl_hex)))); const okk = await p.waitForSelector('#vChip', { timeout: 8000 }).then(() => true, () => false);
    t.ok(okk, 'pasted code text, ' + how + ': the vault is read'); await p.evaluate(() => { localStorage.clear(); }); await p.reload(); }
  await t.addVault(p, V.fvpl_hex); await look('vault ready');
  // the app's look (14 Dec 2026): back, the vault's name and (i) in the bar; name, chip, detail and plain lines; (i) opens what the vault is
  t.ok(await p.isVisible('#back') && (await p.textContent('#barName')) === 'Vault 7' && await p.isVisible('#infoBtn') && !(await p.isVisible('#settingsBtn')) && (await p.textContent('#vDetail')) === 'Level 64 · V1 lock' && (await p.textContent('#vPlain')) === 'Takes one deposit', 'a vault\'s bar: back, its name, (i); its head: name, chip, details, then the plain line');
  await p.click('#infoBtn'); await p.waitForSelector('#viAddr'); t.ok((await p.textContent('#viAddr')) === V.address && (await p.textContent('#vinfoBody')).includes('V1, the first lock'), '(i): the vault\'s address and lock in one place'); await look('vault info'); await p.click('#vinfoClose');
  t.ok(await p.evaluate(() => { const r = document.getElementById('vQr').getBoundingClientRect(); return r.bottom <= innerHeight && r.width >= 130 && Math.abs(r.width - r.height) < 2; }) && await p.isVisible('#testTag') && !(await p.textContent('main')).includes('Not reviewed yet'), 'the receive code is square and whole on the first screen; TEST is a small tag in the bar'); await p.click('#depByHand').catch(() => {}); await look('vault by hand');
  await t.depositByHand(p, '', V.funding.tx_hex); await look('vault loaded');
  await p.evaluate(() => { document.getElementById('vChip').dataset.same = '1'; });
  for (const [tab, has] of [['History', '#histIn'], ['Coins', '#coin0'], ['Receive', null], ['Send', '#payAddr']]) { await p.click('#tab' + tab); if (has) await p.waitForSelector(has); await look('vault tab ' + tab); }
  t.ok(await p.evaluate(() => document.getElementById('vChip').dataset.same === '1' && document.querySelector('#tabSend').classList.contains('on')), 'a tab changes the page in place: the head is not drawn again');
  await p.waitForTimeout(900);   // the balance runs up to its figure
  t.ok((await p.textContent('.bal')) === '0.00100000 BTC' && (await p.textContent('main')).includes('100,000 sats'), 'the balance as the app shows it, in BTC and in sats');
  await t.payment(p, { pay: a0, btc: '0.0006', change: a1, rate: 1 }); await look('send filled');
  await p.click('#onComputer'); await look('remote choose'); await p.click('#viaQr'); await look('remote qr');
  await p.click('#searchHere'); await p.waitForSelector('#reqQr img', { timeout: 200000 }); await look('request');
  await p.click('#back'); await p.click('#pcOpen'); await look('pc');
  await p.click('#back'); await p.click('#simOpen'); await look('sim setup'); await p.click('#simNew12'); await look('sim words'); await p.click('#simWordsDone'); await look('sim menu');
  await p.click('#simShow'); await p.waitForSelector('#simLockQr img'); await look('sim show'); await p.click('#simShowDone');
  await p.click('#back'); await p.click('#settingsBtn'); await look('settings');
  } catch (e) { t.ok(false, 'the walk stopped: ' + e.message.slice(0, 160)); }
  // the link that opens straight on Remote searcher, and the graphics card line shown before any job
  const sp = await t.page(b, { url: 'file://' + __dirname + '/vault-test-bench.html#searcher' });
  await sp.waitForSelector('#pcStage', { timeout: 8000 }); await sp.waitForFunction(() => (document.getElementById('pcGpuReady') || {}).textContent, null, { timeout: 8000 });
  const gl = await sp.textContent('#pcGpuReady');
  t.ok(/graphics card|Software graphics|No graphics card/i.test(gl), '#searcher opens Remote searcher with no click, and says what graphics card the page was offered: ' + gl.slice(0, 70));
  // the speed test: no phone, no KEY, no job; it reports tries a second and the level 88 V2 average
  { const sp_ = await b.newPage(); await sp_.goto('file://' + __dirname + '/vault-test-bench.html#searcher'); await sp_.waitForSelector('#spGo', { timeout: 8000 });
    await sp_.evaluate(() => { document.getElementById('useGpu').checked = false; }); await sp_.click('#spGo');
    const r = await sp_.waitForFunction(() => /tries a second/.test(document.getElementById('spMsg').textContent) && document.getElementById('spMsg').textContent, null, { timeout: 90000 }).then(h => h.jsonValue(), () => sp_.textContent('#spMsg'));
    t.ok(/^Processor: [\d.,]+ (thousand|million|billion) tries a second\. A level 88 V2 search takes about [\d.]+ billion tries/.test(r) && !(await sp_.isHidden('#spCopy')), 'the speed test runs on its own and gives a speed and the level 88 average: ' + r.slice(0, 110));
    await sp_.close(); }
  // a browser that never answers about its graphics card (a virtual display): the page says so, it does not sit silent
  const st = await b.newPage(); await st.addInitScript(() => { Object.defineProperty(navigator, 'gpu', { value: { requestAdapter: () => new Promise(() => {}) }, configurable: true }); });
  await st.goto('file://' + __dirname + '/vault-test-bench.html#searcher'); await st.waitForSelector('#pcStage', { timeout: 8000 });
  const sl = await st.waitForFunction(() => (document.getElementById('pcGpuReady') || {}).textContent, null, { timeout: 15000 }).then(() => st.textContent('#pcGpuReady'), () => '');
  t.ok(/check stalled/.test(sl) && /normal window/.test(sl), 'a graphics card check that never answers is called stalled after 8 seconds, with what to do: ' + sl.slice(0, 60));
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'UI PASSED'); process.exit(t.fails() ? 1 : 0); })();
